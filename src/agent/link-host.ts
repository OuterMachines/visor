import { timingSafeEqual } from "node:crypto"
import type * as Net from "node:net"
import { Clock, Deferred, Duration, Effect, Schema, type Scope } from "effect"
import { type VisorError, visorError } from "#visor/shared/errors"

export const AGENT_LINK_PROTOCOL = "visor.link.v1"

const LINK_FRAME_BYTES = 65_536
const LINK_SPARES = 4
const LINK_PING_EVERY_MS = 10_000
const LINK_STREAM_WAIT_MS = 15_000
const LINK_CONNECT_POLL = Duration.millis(50)

const OpeningSchema = Schema.Struct({
  protocol: Schema.Literal(AGENT_LINK_PROTOCOL),
  kind: Schema.Literals(["resume", "stream"]),
  instanceId: Schema.String,
  credential: Schema.String,
  streamId: Schema.optional(Schema.String),
})

const ControlSchema = Schema.Struct({ kind: Schema.String })

const decodeOpening = Schema.decodeUnknownOption(
  Schema.fromJsonString(OpeningSchema),
)
const decodeControl = Schema.decodeUnknownOption(
  Schema.fromJsonString(ControlSchema),
)

export type AgentLink = {
  readonly instanceId: string
  readonly credential: string
  readonly connected: (withinMs: number) => Effect.Effect<void, VisorError>
  readonly openStream: Effect.Effect<Net.Socket, VisorError>
  readonly alive: Effect.Effect<boolean>
  readonly release: (reason: string) => Effect.Effect<void>
  readonly end: (reason: string) => Effect.Effect<void>
}

export type AgentLinkHost = {
  readonly expect: (input: {
    readonly instanceId: string
    readonly credential: string
  }) => Effect.Effect<AgentLink, never, Scope.Scope>
  readonly accept: (socket: Net.Socket) => void
}

type HostFrame =
  | { readonly kind: "ping" }
  | { readonly kind: "pong" }
  | { readonly kind: "stream"; readonly streamId: string }
  | { readonly kind: "release"; readonly reason: string }
  | { readonly kind: "refused"; readonly reason: string }
  | {
      readonly kind: "welcome"
      readonly instanceId: string
      readonly spares: number
      readonly placeId: string
      readonly name: string
      readonly epoch: number
      readonly refill: "place"
    }

const encodeFrame = (value: HostFrame) => {
  const payload = Buffer.from(JSON.stringify(value), "utf8")
  const frame = Buffer.alloc(4 + payload.byteLength)
  frame.writeUInt32BE(payload.byteLength, 0)
  payload.copy(frame, 4)
  return frame
}

const sameText = (left: string, right: string) => {
  const a = Buffer.from(left, "utf8")
  const b = Buffer.from(right, "utf8")
  return a.byteLength === b.byteLength && timingSafeEqual(a, b)
}

type FrameReader = (chunk: Buffer) => ReadonlyArray<Buffer> | "too_large"

const makeFrameReader = (): FrameReader => {
  let buffered = Buffer.alloc(0)
  return (chunk) => {
    buffered = Buffer.concat([buffered, chunk])
    const frames: Array<Buffer> = []
    while (buffered.byteLength >= 4) {
      const length = buffered.readUInt32BE(0)
      if (length === 0 || length > LINK_FRAME_BYTES) return "too_large"
      if (buffered.byteLength < 4 + length) break
      frames.push(buffered.subarray(4, 4 + length))
      buffered = buffered.subarray(4 + length)
    }
    return frames
  }
}

type LinkState = {
  readonly instanceId: string
  readonly credential: string
  control: Net.Socket | undefined
  epoch: number
  streams: number
  spares: Array<Net.Socket>
  readonly waiting: Map<string, Deferred.Deferred<Net.Socket, VisorError>>
  ended: boolean
  endedBecause: string | undefined
}

const endSocket = (socket: Net.Socket) => {
  socket.destroy()
}

const dropSpares = (state: LinkState) => {
  for (const spare of state.spares) endSocket(spare)
  state.spares = []
}

const attachControl = (state: LinkState, socket: Net.Socket) => {
  if (state.control !== undefined && state.control !== socket)
    endSocket(state.control)
  dropSpares(state)
  state.control = socket
  state.epoch += 1
  const read = makeFrameReader()
  const send = (value: HostFrame) => {
    if (!socket.destroyed) socket.write(encodeFrame(value))
  }
  const ping = setInterval(() => send({ kind: "ping" }), LINK_PING_EVERY_MS)
  const closed = () => {
    clearInterval(ping)
    if (state.control === socket) {
      state.control = undefined
      dropSpares(state)
    }
  }
  socket.on("close", closed)
  socket.on("error", () => socket.destroy())
  socket.on("data", (chunk: Buffer) => {
    const frames = read(chunk)
    if (frames === "too_large") {
      socket.destroy()
      return
    }
    for (const frame of frames) {
      const control = decodeControl(frame.toString("utf8"))
      if (control._tag === "None") continue
      if (control.value.kind === "ping") send({ kind: "pong" })
      if (control.value.kind === "leaving") socket.end()
    }
  })
  send({
    kind: "welcome",
    instanceId: state.instanceId,
    spares: LINK_SPARES,
    placeId: "",
    name: "",
    epoch: state.epoch,
    refill: "place",
  })
  socket.resume()
}

const attachStream = (
  state: LinkState,
  streamId: string,
  socket: Net.Socket,
) => {
  const waiting = state.waiting.get(streamId)
  if (waiting !== undefined) {
    state.waiting.delete(streamId)
    Deferred.doneUnsafe(waiting, Effect.succeed(socket))
    return
  }
  if (!streamId.startsWith("spare:") || state.control === undefined) {
    endSocket(socket)
    return
  }
  state.spares.push(socket)
  socket.once("close", () => {
    state.spares = state.spares.filter((spare) => spare !== socket)
  })
  socket.on("error", () => socket.destroy())
}

const linkError = (message: string) =>
  visorError({ code: "transport_failed", message, retryable: true })

const endedError = (reason: string) =>
  visorError({ code: "transport_failed", message: reason, retryable: false })

const endLink = (state: LinkState, reason: string | undefined) => {
  state.ended = true
  state.endedBecause = reason
  dropSpares(state)
  if (state.control !== undefined) endSocket(state.control)
  state.control = undefined
  for (const waiting of state.waiting.values())
    Deferred.doneUnsafe(
      waiting,
      Effect.fail(
        endedError(
          reason ??
            `VM instance ${state.instanceId} ended before its agent opened the stream.`,
        ),
      ),
    )
  state.waiting.clear()
}

const makeLink = (state: LinkState): AgentLink => {
  const connected = (withinMs: number) =>
    Effect.gen(function* () {
      const deadline = (yield* Clock.currentTimeMillis) + withinMs
      for (;;) {
        if (state.endedBecause !== undefined)
          yield* Effect.fail(endedError(state.endedBecause))
        if (state.control !== undefined && !state.control.destroyed) return
        if (state.ended)
          yield* Effect.fail(
            linkError(
              `VM instance ${state.instanceId} ended before its agent dialed in.`,
            ),
          )
        if ((yield* Clock.currentTimeMillis) > deadline)
          yield* Effect.fail(
            linkError(
              `The agent of VM instance ${state.instanceId} did not dial in within ${String(Math.round(withinMs / 1_000))} s.`,
            ),
          )
        yield* Effect.sleep(LINK_CONNECT_POLL)
      }
    })
  const openStream = Effect.gen(function* () {
    for (;;) {
      const spare = state.spares.shift()
      if (spare === undefined) break
      if (!spare.destroyed) return spare
    }
    yield* connected(LINK_STREAM_WAIT_MS)
    const control = state.control
    if (control === undefined)
      return yield* Effect.fail(
        linkError(`VM instance ${state.instanceId} has no agent connection.`),
      )
    state.streams += 1
    const streamId = `stream:${String(state.epoch)}:${String(state.streams)}`
    const arrived = yield* Deferred.make<Net.Socket, VisorError>()
    state.waiting.set(streamId, arrived)
    control.write(encodeFrame({ kind: "stream", streamId }))
    return yield* Deferred.await(arrived).pipe(
      Effect.timeoutOrElse({
        duration: Duration.millis(LINK_STREAM_WAIT_MS),
        orElse: () => {
          state.waiting.delete(streamId)
          return Effect.fail(
            linkError(
              `The agent of VM instance ${state.instanceId} did not open a stream within ${String(LINK_STREAM_WAIT_MS / 1_000)} s.`,
            ),
          )
        },
      }),
    )
  })
  return {
    instanceId: state.instanceId,
    credential: state.credential,
    connected,
    openStream,
    alive: Effect.sync(
      () => state.control !== undefined && !state.control.destroyed,
    ),
    release: (reason) =>
      Effect.sync(() => {
        const control = state.control
        if (control !== undefined && !control.destroyed)
          control.end(encodeFrame({ kind: "release", reason }))
      }),
    end: (reason) => Effect.sync(() => endLink(state, reason)),
  }
}

export const makeAgentLinkHost = (): AgentLinkHost => {
  const links = new Map<string, LinkState>()
  const refuse = (socket: Net.Socket, reason: string) => {
    socket.end(encodeFrame({ kind: "refused", reason }))
  }
  const opened = (socket: Net.Socket, frame: Buffer) => {
    const opening = decodeOpening(frame.toString("utf8"))
    if (opening._tag === "None") {
      refuse(socket, "visor could not read this connection's opening.")
      return
    }
    const state = links.get(opening.value.instanceId)
    if (
      state === undefined ||
      state.ended ||
      !sameText(opening.value.credential, state.credential)
    ) {
      refuse(socket, "visor does not know this VM instance.")
      return
    }
    if (opening.value.kind === "resume") attachControl(state, socket)
    else attachStream(state, opening.value.streamId ?? "", socket)
  }
  const accept = (socket: Net.Socket) => {
    const read = makeFrameReader()
    const first = (chunk: Buffer) => {
      const frames = read(chunk)
      if (frames === "too_large") {
        socket.destroy()
        return
      }
      const [frame] = frames
      if (frame === undefined) return
      socket.off("data", first)
      socket.pause()
      opened(socket, frame)
    }
    socket.on("error", () => socket.destroy())
    socket.on("data", first)
  }
  const expect: AgentLinkHost["expect"] = (input) =>
    Effect.acquireRelease(
      Effect.sync(() => {
        const state: LinkState = {
          instanceId: input.instanceId,
          credential: input.credential,
          control: undefined,
          epoch: 0,
          streams: 0,
          spares: [],
          waiting: new Map(),
          ended: false,
          endedBecause: undefined,
        }
        links.set(input.instanceId, state)
        return state
      }),
      (state) =>
        Effect.sync(() => {
          links.delete(state.instanceId)
          endLink(state, state.endedBecause)
        }),
    ).pipe(Effect.map(makeLink))
  return { expect, accept }
}
