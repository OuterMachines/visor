import { PositiveIntegerSchema, RefSchema } from "#visor/shared/primitives"
import { type VisorError, visorError } from "#visor/shared/errors"
import { Deferred, Effect, Result, Schema, type Scope, Semaphore } from "effect"
import { EXEC_EGRESS_MAX_FRAME_DATA_BYTES } from "#visor/agent/egress"
import * as Base64 from "effect/encoding/Base64"

export const EXEC_PORT_PROTOCOL = "visor.port.v1"
export const EXEC_PORT_RESPONSE_PROTOCOL = "visor.port-response.v1"
export const EXEC_PORT_MAX_STREAMS = 256
const EXEC_PORT_WAIT_MS = 1_000
const EXEC_PORT_PAUSED_WAIT_MS = 25
const EXEC_PORT_HIGH_WATER_BYTES = 4 * 1_048_576
const EXEC_PORT_SENDS = 4
const EXEC_PORT_SEND_RETRY_MS = { minimum: 2, maximum: 50 }

const StreamIdSchema = Schema.Int.check(Schema.isGreaterThanOrEqualTo(1))
const PortSchema = Schema.Int.check(
  Schema.isBetween({ minimum: 1, maximum: 65_535 }),
)
const Base64Schema = Schema.String.check(
  Schema.isPattern(/^[A-Za-z0-9+/]*={0,2}$/u),
)

const PortIdentityFields = {
  protocol: Schema.Literal(EXEC_PORT_PROTOCOL),
  commandId: RefSchema,
  leaseId: RefSchema,
  epoch: PositiveIntegerSchema,
}

const PortWriteSchema = Schema.Struct({
  streamId: StreamIdSchema,
  data: Base64Schema,
  close: Schema.Boolean,
})

export const ExecPortRequestSchema = Schema.Union([
  Schema.Struct({
    ...PortIdentityFields,
    action: Schema.Literal("port_dial"),
    port: PortSchema,
  }),
  Schema.Struct({
    ...PortIdentityFields,
    action: Schema.Literal("port_exchange"),
    streams: Schema.Array(PortWriteSchema),
    paused: Schema.Array(StreamIdSchema),
    waitMs: Schema.Int.check(
      Schema.isBetween({ minimum: 0, maximum: EXEC_PORT_WAIT_MS }),
    ),
  }),
  Schema.Struct({
    ...PortIdentityFields,
    action: Schema.Literal("port_send"),
    streams: Schema.Array(PortWriteSchema),
  }),
  Schema.Struct({
    ...PortIdentityFields,
    action: Schema.Literal("port_reset"),
    streamId: StreamIdSchema,
  }),
])
export type ExecPortRequest = typeof ExecPortRequestSchema.Type

export type ExecPortConnection = {
  readonly write: (bytes: Uint8Array) => Effect.Effect<void, VisorError>
  readonly end: Effect.Effect<void, VisorError>
  readonly read: Effect.Effect<Uint8Array | null, VisorError>
  readonly close: Effect.Effect<void>
}

export type ExecPortRefusal =
  | "nothing_listens"
  | "timed_out"
  | "too_many_connections"

export type ExecPortDialed =
  | { readonly kind: "open"; readonly connection: ExecPortConnection }
  | { readonly kind: "refused"; readonly refusal: ExecPortRefusal }

type ExecPortCall = ExecPortRequest extends infer Request
  ? Request extends ExecPortRequest
    ? Omit<Request, "protocol" | "commandId" | "leaseId" | "epoch">
    : never
  : never

const PortReportSchema = Schema.Struct({
  streamId: StreamIdSchema,
  opened: Schema.Boolean,
  accepted: Schema.Int.check(Schema.isGreaterThanOrEqualTo(0)),
  data: Base64Schema,
  closed: Schema.Boolean,
  reset: Schema.Boolean,
})

export const ExecPortResponseSchema = Schema.Struct({
  protocol: Schema.Literal(EXEC_PORT_RESPONSE_PROTOCOL),
  commandId: RefSchema,
  leaseId: RefSchema,
  epoch: PositiveIntegerSchema,
  action: Schema.Literals([
    "port_dial",
    "port_exchange",
    "port_send",
    "port_reset",
  ]),
  streamId: Schema.Int.check(Schema.isGreaterThanOrEqualTo(0)),
  refused: Schema.Literals([
    "",
    "nothing_listens",
    "timed_out",
    "too_many_connections",
  ]),
  streams: Schema.Array(PortReportSchema),
})
export type ExecPortResponse = typeof ExecPortResponseSchema.Type

const protocolFailure = (message: string, cause?: unknown) =>
  visorError({ code: "transport_failed", message, cause })

const encodeRequest = (value: unknown) =>
  Schema.decodeUnknownEffect(ExecPortRequestSchema, {
    onExcessProperty: "error",
  })(value).pipe(
    Effect.mapError((cause) =>
      protocolFailure("A port request violated its schema.", cause),
    ),
  )

const decodeResponse = Schema.decodeUnknownEffect(ExecPortResponseSchema, {
  onExcessProperty: "error",
})

type PortStream = {
  readonly streamId: number
  readonly chunks: Array<Uint8Array | null>
  buffered: number
  failure: VisorError | null
  waiting: Deferred.Deferred<void> | null
  readonly writes: Semaphore.Semaphore
  ended: boolean
}

export type ExecPortWireValue = Schema.Schema.Type<typeof Schema.Json>

export type ExecPortSharedExchange = {
  readonly waitMs: number
  readonly idleMs: { readonly minimum: number; readonly maximum: number }
}

export type ExecPortRelayInput<E> = {
  readonly fence: { readonly leaseId: string; readonly epoch: number }
  readonly sharedExchange?: ExecPortSharedExchange
  readonly commandId: () => Effect.Effect<string>
  readonly exchange: (
    request: ExecPortRequest,
  ) => Effect.Effect<ExecPortWireValue, E>
}

export const makeExecPortRelay = <E>(input: ExecPortRelayInput<E>) =>
  Effect.gen(function* () {
    const scope = yield* Effect.scope
    const streams = new Map<number, PortStream>()
    const sends = yield* Semaphore.make(EXEC_PORT_SENDS)
    const shared = input.sharedExchange
    let polling = false
    let idleMs = shared?.idleMs.minimum ?? 0

    const ask = (request: ExecPortCall) =>
      Effect.gen(function* () {
        const framed = yield* encodeRequest({
          protocol: EXEC_PORT_PROTOCOL,
          commandId: yield* input.commandId(),
          leaseId: input.fence.leaseId,
          epoch: input.fence.epoch,
          ...request,
        })
        const answered = yield* input
          .exchange(framed)
          .pipe(
            Effect.mapError((cause) =>
              protocolFailure(
                `The exec server did not answer ${framed.action}: it may be older than its host and not carry ports yet.`,
                cause,
              ),
            ),
          )
        const response = yield* decodeResponse(answered).pipe(
          Effect.mapError((cause) =>
            protocolFailure(
              `The exec server answered ${framed.action} in a shape the host cannot read.`,
              cause,
            ),
          ),
        )
        if (
          response.action !== framed.action ||
          response.commandId !== framed.commandId
        )
          return yield* protocolFailure(
            `The exec server answered ${response.action} to ${framed.action}.`,
          )
        return response
      })

    const wake = (stream: PortStream) => {
      const waiting = stream.waiting
      stream.waiting = null
      if (waiting !== null) Deferred.doneUnsafe(waiting, Effect.void)
    }

    const fail = (stream: PortStream, failure: VisorError) => {
      stream.failure ??= failure
      wake(stream)
    }

    const deliver = (stream: PortStream, chunk: Uint8Array | null) => {
      if (stream.ended) return
      if (chunk === null) stream.ended = true
      else stream.buffered += chunk.byteLength
      stream.chunks.push(chunk)
      wake(stream)
    }

    const poll = Effect.gen(function* () {
      while (true) {
        if (streams.size === 0) {
          polling = false
          return
        }
        const paused = [...streams.values()]
          .filter((stream) => stream.buffered >= EXEC_PORT_HIGH_WATER_BYTES)
          .map((stream) => stream.streamId)
        const response = yield* Effect.result(
          ask({
            action: "port_exchange",
            streams: [],
            paused,
            waitMs:
              paused.length > 0
                ? EXEC_PORT_PAUSED_WAIT_MS
                : (shared?.waitMs ?? EXEC_PORT_WAIT_MS),
          }),
        )
        if (Result.isFailure(response)) {
          for (const stream of streams.values()) fail(stream, response.failure)
          streams.clear()
          continue
        }
        for (const report of response.success.streams) {
          const stream = streams.get(report.streamId)
          if (stream === undefined) continue
          const data = Base64.decode(report.data)
          if (Result.isSuccess(data) && data.success.byteLength > 0)
            deliver(stream, data.success)
          if (report.closed && !report.reset) deliver(stream, null)
          if (report.reset) {
            fail(
              stream,
              protocolFailure("The connection inside the guest was reset."),
            )
            streams.delete(stream.streamId)
          }
        }
        if (shared === undefined) continue
        const moved = response.success.streams.some(
          (report) => report.data.length > 0 || report.closed || report.reset,
        )
        if (moved) {
          idleMs = shared.idleMs.minimum
          continue
        }
        yield* Effect.sleep(idleMs)
        idleMs = Math.min(idleMs * 2, shared.idleMs.maximum)
      }
    })

    const ensurePolling = Effect.suspend(() => {
      if (polling) return Effect.void
      polling = true
      return Effect.forkIn(
        poll.pipe(
          Effect.onInterrupt(() =>
            Effect.sync(() => {
              polling = false
            }),
          ),
        ),
        scope,
      ).pipe(Effect.asVoid)
    })

    const send = (stream: PortStream, bytes: Uint8Array, close: boolean) =>
      stream.writes.withPermits(1)(
        Effect.gen(function* () {
          let remaining = bytes
          let delay = EXEC_PORT_SEND_RETRY_MS.minimum
          while (true) {
            if (stream.failure !== null) return yield* stream.failure
            const chunk = remaining.subarray(
              0,
              EXEC_EGRESS_MAX_FRAME_DATA_BYTES,
            )
            const last = chunk.byteLength === remaining.byteLength
            const response = yield* sends.withPermits(1)(
              ask({
                action: "port_send",
                streams: [
                  {
                    streamId: stream.streamId,
                    data: Base64.encode(chunk),
                    close: close && last,
                  },
                ],
              }),
            )
            const report = response.streams.find(
              (candidate) => candidate.streamId === stream.streamId,
            )
            if (report === undefined || report.reset) {
              const failure = protocolFailure(
                "The connection inside the guest was closed.",
              )
              fail(stream, failure)
              return yield* failure
            }
            remaining = remaining.subarray(report.accepted)
            if (shared !== undefined) idleMs = shared.idleMs.minimum
            if (remaining.byteLength === 0 && (!close || last)) return true
            if (report.accepted === 0) {
              yield* Effect.sleep(delay)
              delay = Math.min(delay * 2, EXEC_PORT_SEND_RETRY_MS.maximum)
            } else delay = EXEC_PORT_SEND_RETRY_MS.minimum
          }
        }),
      )

    const read = (
      stream: PortStream,
    ): Effect.Effect<Uint8Array | null, VisorError> =>
      Effect.gen(function* () {
        while (true) {
          if (stream.chunks.length > 0) {
            const chunk = stream.chunks.shift() ?? null
            if (chunk !== null) {
              const wasPaused = stream.buffered >= EXEC_PORT_HIGH_WATER_BYTES
              stream.buffered -= chunk.byteLength
              if (wasPaused && stream.buffered < EXEC_PORT_HIGH_WATER_BYTES)
                yield* ensurePolling
            }
            return chunk
          }
          if (stream.failure !== null) return yield* stream.failure
          if (stream.ended) return null
          const waiting = yield* Deferred.make<void>()
          stream.waiting = waiting
          yield* Deferred.await(waiting)
        }
      })

    const close = (stream: PortStream) =>
      Effect.gen(function* () {
        if (!streams.has(stream.streamId)) return
        streams.delete(stream.streamId)
        fail(stream, protocolFailure("The connection was closed."))
        yield* ask({ action: "port_reset", streamId: stream.streamId }).pipe(
          Effect.ignore,
        )
      })

    const connect = (
      port: number,
    ): Effect.Effect<ExecPortDialed, VisorError, Scope.Scope> =>
      Effect.gen(function* () {
        const dialed = yield* ask({ action: "port_dial", port })
        if (dialed.refused !== "" || dialed.streamId === 0)
          return {
            kind: "refused" as const,
            refusal: (dialed.refused === ""
              ? "nothing_listens"
              : dialed.refused) satisfies ExecPortRefusal,
          }
        const stream: PortStream = {
          streamId: dialed.streamId,
          chunks: [],
          buffered: 0,
          failure: null,
          waiting: null,
          writes: yield* Semaphore.make(1),
          ended: false,
        }
        streams.set(stream.streamId, stream)
        yield* Effect.addFinalizer(() => close(stream))
        yield* ensurePolling
        const connection: ExecPortConnection = {
          write: (bytes) => send(stream, bytes, false).pipe(Effect.asVoid),
          end: send(stream, new Uint8Array(0), true).pipe(Effect.asVoid),
          read: read(stream),
          close: close(stream),
        }
        return { kind: "open" as const, connection }
      })

    yield* Effect.addFinalizer(() =>
      Effect.forEach([...streams.values()], close, { discard: true }),
    )
    return { connect }
  })
