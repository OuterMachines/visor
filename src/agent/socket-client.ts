import { BunSocket } from "@effect/platform-bun"
import {
  VisorError,
  visorError,
  withDelivery,
  type VisorFailure,
} from "#visor/shared/errors"
import {
  encodeFrame,
  encodeTextFrame,
  type FrameError,
  makeFrameReader,
} from "#visor/shared/frame"
import {
  Cause,
  Clock,
  Deferred,
  Effect,
  Exit,
  Option,
  Queue,
  Result,
  Schema,
  Scope,
  Semaphore,
  type Types,
} from "effect"
import * as Net from "node:net"
import * as Socket from "effect/socket/Socket"
import type { ExecEgressRequest } from "#visor/agent/egress"
import type { ExecPortRequest } from "#visor/agent/ports"
import type { ExecScriptRequest } from "#visor/agent/script"
import type { ExecWorkspaceRequest } from "#visor/agent/workspace"
import {
  requireExecProcessResponse,
  type ExecOutput,
  type ExecProcessRequest,
  type ExecProcessResponse,
} from "#visor/agent/process"
import {
  EXEC_PROCESS_PROTOCOL_VERSION,
  type ExecServerCommand,
  atExecCapacity,
  execAtCapacity,
  execCapacityGaveUp,
  execRefusalAtCapacity,
  execRefusalMessage,
  execRefusalUnstarted,
  execServerRefusal,
  retryAtExecCapacity,
  type ExecFenceMetadata,
} from "#visor/agent/protocol"
import { runSocket } from "#visor/shared/socket"
import type { ExecRunRequest } from "#visor/agent/exec"

export type ExecServerFrame =
  | ExecFenceMetadata
  | ExecServerCommand
  | ExecProcessRequest
  | ExecEgressRequest
  | ExecPortRequest
  | ExecWorkspaceRequest
  | ExecScriptRequest
  | ExecRunRequest

export const EXEC_SERVER_FRAME_BYTES = 1_048_576
export const UNIX_SOCKET_PATH_BYTES = 103
const STREAM_STDOUT = 1
const STREAM_STDERR = 2
const STREAM_EXIT = 3
const STREAM_INPUT_WRITTEN = 4
const STREAM_PING = 5
const STREAM_PONG = 6
const STREAM_INPUT_REFUSED = 7
const STREAM_STDIN = 1
const STREAM_CLOSE_STDIN = 2
const STREAM_ACKNOWLEDGE = 3
const STREAM_END = 4

const decodeJson = Schema.decodeUnknownEffect(
  Schema.fromJsonString(Schema.Unknown),
)

const decodeExit = Schema.decodeUnknownResult(
  Schema.fromJsonString(
    Schema.Struct({
      exitCode: Schema.NullOr(Schema.Int),
      exitSignal: Schema.optional(Schema.String),
      jobs: Schema.optional(Schema.Boolean),
      timedOut: Schema.optional(Schema.Boolean),
    }),
  ),
)

const failure = (message: string, cause?: unknown) =>
  visorError({ code: "transport_failed", message, cause })

const decodeAnswer = (action: string, payload: Uint8Array) =>
  Effect.gen(function* () {
    const answer = yield* decodeJson(new TextDecoder().decode(payload))
    const refusal = execServerRefusal(answer)
    if (Option.isSome(refusal))
      return yield* execRefusalAtCapacity(refusal.value)
        ? execAtCapacity(action)
        : visorError({
            code: execRefusalUnstarted(refusal.value)
              ? "resource_exhausted"
              : "validation_failed",
            message: execRefusalMessage(action, refusal.value),
          })
    return answer
  })

export const asExecServerError = (message: string) => (cause: unknown) =>
  cause instanceof VisorError ? cause : failure(message, cause)

export const execServerJsonFrame = (value: ExecServerFrame) =>
  encodeTextFrame(JSON.stringify(value))

const frameReader = (input: {
  readonly onAnswer: (payload: Uint8Array) => void
  readonly onFrame: (kind: number, payload: Uint8Array) => void
  readonly onUnreadable: (failure: FrameError) => void
  readonly onLaterAnswer?: (() => void) | undefined
}) => {
  const onLaterAnswer = input.onLaterAnswer
  const frames = makeFrameReader({
    maxFrameBytes: EXEC_SERVER_FRAME_BYTES,
    tagged: (frameIndex) => onLaterAnswer === undefined && frameIndex > 0,
    framesViewPushedChunks: true,
  })
  let answered = false
  let unreadable = false
  return (chunk: Uint8Array) => {
    if (unreadable) return
    Result.match(frames.push(chunk), {
      onFailure: (failure) => {
        unreadable = true
        input.onUnreadable(failure)
      },
      onSuccess: (received) => {
        for (const frame of received) {
          if (frame.tag !== undefined) input.onFrame(frame.tag, frame.payload)
          else if (!answered) {
            answered = true
            input.onAnswer(frame.payload)
          } else onLaterAnswer?.()
        }
      },
    })
  }
}

const EXEC_SERVER_NOT_REACHED = "The exec server could not be reached."
const EXEC_SERVER_UNANSWERED =
  "The exec server closed the connection before it answered."

export const execServerUnreached = (error: VisorFailure) =>
  error.code === "transport_failed" &&
  error.delivery !== "unanswered" &&
  error.message === EXEC_SERVER_NOT_REACHED

export type ExecServerAnswerWithin = {
  readonly ms: number
  readonly name: string
}

export type ExecServerSocketTarget<E = never> = {
  readonly path: string
  readonly opening?: Uint8Array
  readonly openTimeoutMs?: number
  readonly dial?: Effect.Effect<Net.Socket, E>
  readonly answerWithin?: ExecServerAnswerWithin
}

const unansweredWithin = (within: ExecServerAnswerWithin) =>
  visorError({
    code: "transport_failed",
    message: `${within.name} did not answer within ${String(Math.round(within.ms / 1_000))} s.`,
    retryable: false,
  })

const LOCAL_OPEN_TIMEOUT_MS = 5_000

const socketTarget = <E>(
  target: string | ExecServerSocketTarget<E>,
): ExecServerSocketTarget<E> =>
  typeof target === "string" ? { path: target } : target

const dialedDuplex = <E>(dial: Effect.Effect<Net.Socket, E>) =>
  Effect.acquireRelease(
    dial.pipe(
      Effect.mapError(
        (cause) =>
          new Socket.SocketError({
            reason: new Socket.SocketOpenError({ kind: "Unknown", cause }),
          }),
      ),
    ),
    (socket) => Effect.sync(() => socket.destroy()),
  )

const connect = <E>(target: ExecServerSocketTarget<E>) =>
  target.dial === undefined
    ? BunSocket.makeNet({
        path: target.path,
        openTimeout: target.openTimeoutMs ?? LOCAL_OPEN_TIMEOUT_MS,
      })
    : BunSocket.fromDuplex(dialedDuplex(target.dial), {
        openTimeout: target.openTimeoutMs ?? LOCAL_OPEN_TIMEOUT_MS,
      })

const stopOfUnansweredSpawn = (
  frame: ExecServerFrame,
): ExecProcessRequest | undefined =>
  "action" in frame &&
  frame.action === "spawn" &&
  frame.protocol === EXEC_PROCESS_PROTOCOL_VERSION
    ? {
        protocol: frame.protocol,
        commandId: frame.commandId,
        leaseId: frame.leaseId,
        epoch: frame.epoch,
        processId: frame.processId,
        action: "stop",
        stdoutOffset: 0,
        stderrOffset: 0,
      }
    : undefined

const STOP_AGAIN_MS = 3_000
const STOP_RETRY_FIRST_MS = 1_000
const STOP_RETRY_MOST_MS = 15_000
const STOP_ASKS_UNKNOWN = 2

const stopMayHaveMissed = (stop: ExecProcessRequest) =>
  Effect.logWarning(
    "The exec server did not answer the stop of a process whose start went unanswered, so that process may run there.",
    { processId: stop.processId },
  )

const stopWhenServerIsBack = <E>(input: {
  readonly target: ExecServerSocketTarget<E>
  readonly stop: ExecProcessRequest
  readonly preceding: ReadonlyArray<ExecServerFrame>
  readonly until: number
}): Effect.Effect<void> => {
  const processId = input.stop.processId
  const askOnce = (left: number) =>
    retryAtExecCapacity(
      exchangeExecServerOnce(input.target, input.stop, input.preceding),
    ).pipe(
      Effect.flatMap((response) =>
        requireExecProcessResponse(input.stop, response).pipe(
          Effect.mapError((cause) =>
            visorError({
              code: "validation_failed",
              message: cause.message,
              cause,
            }),
          ),
        ),
      ),
      Effect.timeoutOrElse({
        duration: left,
        orElse: () => Effect.fail(failure(EXEC_SERVER_UNANSWERED)),
      }),
      Effect.result,
    )
  const attempt = (
    waitMs: number,
    unknownAnswers: number,
  ): Effect.Effect<void> =>
    Effect.gen(function* () {
      const left = input.until - (yield* Clock.currentTimeMillis)
      if (left <= 0) return yield* stopMayHaveMissed(input.stop)
      const answered = yield* askOnce(left)
      if (Result.isSuccess(answered)) {
        if (answered.success.pid !== null)
          return yield* Effect.logInfo(
            "A process whose start went unanswered ran once its exec server was back, so it was stopped.",
            { processId, pid: answered.success.pid },
          )
        if (unknownAnswers + 1 >= STOP_ASKS_UNKNOWN)
          return yield* Effect.logInfo(
            "An exec server that was back had not started a process whose start went unanswered.",
            { processId },
          )
        yield* Effect.sleep(STOP_AGAIN_MS)
        return yield* attempt(STOP_RETRY_FIRST_MS, unknownAnswers + 1)
      }
      const refused = answered.failure
      if (refused.code !== "transport_failed")
        return yield* Effect.logWarning(
          "The exec server refused the stop of a process whose start went unanswered, so that process may run there.",
          { processId, message: refused.message },
        )
      yield* Effect.sleep(waitMs)
      return yield* attempt(
        Math.min(waitMs * 2, STOP_RETRY_MOST_MS),
        unknownAnswers,
      )
    })
  return attempt(STOP_RETRY_FIRST_MS, 0)
}

const exchangeExecServerOnce = <E>(
  target: ExecServerSocketTarget<E>,
  frame: ExecServerFrame,
  preceding: ReadonlyArray<ExecServerFrame>,
) =>
  Effect.gen(function* () {
    const connection = yield* Scope.make()
    const lateStop = stopOfUnansweredSpawn(frame)
    let held = false
    const exchanged = Effect.gen(function* () {
      const socket = yield* connect(target)
      const { write } = yield* socket.writer
      const connected = yield* Deferred.make<void>()
      let sent = false
      const answer = yield* Deferred.make<Uint8Array, VisorError>()
      const stopAnswered = yield* Deferred.make<boolean>()
      yield* runSocket(
        socket,
        frameReader({
          onAnswer: (payload) => {
            Deferred.doneUnsafe(answer, Effect.succeed(payload))
          },
          onFrame: () => undefined,
          onUnreadable: (unreadable) => {
            Deferred.doneUnsafe(
              answer,
              Effect.fail(
                failure(
                  "The exec server answered with a frame the host cannot read.",
                  unreadable,
                ),
              ),
            )
          },
          onLaterAnswer:
            lateStop === undefined
              ? undefined
              : () => {
                  Deferred.doneUnsafe(stopAnswered, Effect.succeed(true))
                },
        }),
        { onOpen: Deferred.succeed(connected, undefined).pipe(Effect.asVoid) },
      ).pipe(
        Effect.ignore,
        Effect.andThen(
          Effect.suspend(() =>
            Deferred.fail(
              answer,
              failure(sent ? EXEC_SERVER_UNANSWERED : EXEC_SERVER_NOT_REACHED),
            ),
          ),
        ),
        Effect.andThen(Deferred.succeed(stopAnswered, false)),
        Effect.forkScoped,
      )
      const opening = target.opening
      const sending = Effect.suspend(() => {
        sent = true
        const frames = [...preceding, frame].map(execServerJsonFrame)
        return Effect.forEach(
          opening === undefined ? frames : [opening, ...frames],
          write,
          { discard: true },
        )
      })
      const within = target.answerWithin
      const answered =
        within === undefined
          ? Deferred.await(answer)
          : Deferred.await(answer).pipe(
              Effect.timeoutOrElse({
                duration: within.ms,
                orElse: () => Effect.fail(unansweredWithin(within)),
              }),
            )
      const stopWhenAnswered = (stop: ExecProcessRequest) =>
        Effect.gen(function* () {
          held = true
          const until =
            (yield* Clock.currentTimeMillis) + EXEC_SERVER_QUIET_HOLD_MS
          const onThisConnection = Effect.gen(function* () {
            if (yield* Deferred.isDone(stopAnswered)) return "closed" as const
            yield* write(execServerJsonFrame(stop)).pipe(Effect.ignore)
            yield* Effect.logInfo(
              "A process start went unanswered, so its exec server was asked to stop that process when it takes the start.",
              { processId: stop.processId },
            )
            return (yield* Deferred.await(stopAnswered))
              ? ("answered" as const)
              : ("closed" as const)
          })
          yield* onThisConnection.pipe(
            Effect.timeoutOrElse({
              duration: EXEC_SERVER_QUIET_HOLD_MS,
              orElse: () => Effect.succeed("unanswered" as const),
            }),
            Effect.ensuring(Scope.close(connection, Exit.void)),
            Effect.flatMap((outcome) =>
              outcome === "answered"
                ? Effect.void
                : outcome === "closed"
                  ? stopWhenServerIsBack({ target, stop, preceding, until })
                  : stopMayHaveMissed(stop),
            ),
            Effect.forkDetach,
          )
        })
      const payload = yield* Effect.raceFirst(
        Deferred.await(connected).pipe(
          Effect.andThen(sending),
          Effect.andThen(answered),
        ),
        Deferred.await(answer),
      ).pipe(
        Effect.onExit((exit) =>
          lateStop === undefined || Exit.isSuccess(exit) || !sent
            ? Effect.void
            : stopWhenAnswered(lateStop),
        ),
        Effect.mapError(asExecServerError(EXEC_SERVER_UNANSWERED)),
        Effect.mapError((cause) =>
          withDelivery(cause, sent ? "unanswered" : "not_sent"),
        ),
      )
      return yield* decodeAnswer(
        "action" in frame ? frame.action : "fence",
        payload,
      )
    })
    return yield* exchanged.pipe(
      Scope.provide(connection),
      Effect.onExit((exit) =>
        held ? Effect.void : Scope.close(connection, exit),
      ),
    )
  }).pipe(Effect.mapError(asExecServerError(EXEC_SERVER_NOT_REACHED)))

export const exchangeExecServer = <E = never>(
  target: string | ExecServerSocketTarget<E>,
  frame: ExecServerFrame,
  preceding: ReadonlyArray<ExecServerFrame> = [],
) =>
  retryAtExecCapacity(
    exchangeExecServerOnce(socketTarget(target), frame, preceding),
  )

const STREAM_INPUT_WINDOW_BYTES = 262_144
const STREAM_ACKNOWLEDGE_STEP_BYTES = 262_144
const STREAM_OUTPUT_WINDOW_BYTES = 1_048_576
const STREAM_RESUME_PAUSE_MS = 100
const STREAM_GONE_PAUSE_MS = 500
const STREAM_HOLD_MS = 60_000
const STREAM_COALESCE_BYTES = 1_048_576
const STREAM_PING_EVERY_MS = 120_000
const STREAM_PING_WAIT_MS = 60_000
const STREAM_PINGS_MISSED = 3
const STREAM_UNANSWERED_OPENS = 3

export type ExecServerAttach = ExecProcessRequest & {
  readonly action: "attach"
}

type StreamConnection = {
  readonly socket: Net.Socket
  readonly welcome: ExecProcessResponse
  readonly closed: Effect.Effect<void>
}

const uint64Frame = (kind: number, values: ReadonlyArray<number>) => {
  const payload = new Uint8Array(8 * values.length)
  const view = new DataView(payload.buffer)
  values.forEach((value, index) => view.setBigUint64(8 * index, BigInt(value)))
  return encodeFrame(payload, kind)
}

const EXEC_SERVER_GONE_CODES: ReadonlySet<string> = new Set([
  "ENOENT",
  "ECONNREFUSED",
])

const PEER_CLOSE_CODES: ReadonlySet<string> = new Set(["ECONNRESET", "EPIPE"])

const closedByPeer = (cause: Error | undefined) =>
  cause === undefined ||
  ("code" in cause &&
    typeof cause.code === "string" &&
    PEER_CLOSE_CODES.has(cause.code))

const execServerGone = (cause: Error | undefined) =>
  cause !== undefined &&
  "code" in cause &&
  typeof cause.code === "string" &&
  EXEC_SERVER_GONE_CODES.has(cause.code)

const STREAM_CLOSED_UNANSWERED =
  "The exec server closed the stream before it answered."

export type ExecServerDialed = {
  readonly socket: Net.Socket
  readonly openingSent: boolean
  readonly received: Uint8Array
}

export type ExecServerDial<E = never> = (
  opening: ExecServerAttach,
) => Effect.Effect<ExecServerDialed, VisorError | E>

export const execServerNotReached = (cause: Error) => unreachable(cause)

const unreachable = (cause: Error) =>
  visorError({
    code: "transport_failed",
    message: EXEC_SERVER_NOT_REACHED,
    retryable: !execServerGone(cause),
    cause,
  })

const NOTHING_RECEIVED = new Uint8Array(0)

export const dialExecServerSocket =
  <E = never>(target: string | ExecServerSocketTarget<E>): ExecServerDial<E> =>
  () =>
    connectExecServerSocket(socketTarget(target)).pipe(
      Effect.map((socket) => ({
        socket,
        openingSent: false,
        received: NOTHING_RECEIVED,
      })),
    )

const connectDialedSocket = <E>(
  target: ExecServerSocketTarget<E>,
  dial: Effect.Effect<Net.Socket, E>,
): Effect.Effect<Net.Socket, VisorError | E> =>
  dial.pipe(
    Effect.tap((socket) =>
      Effect.sync(() => {
        socket.on("error", () => undefined)
        if (target.opening !== undefined) socket.write(target.opening)
      }),
    ),
    Effect.timeoutOrElse({
      duration: target.openTimeoutMs ?? LOCAL_OPEN_TIMEOUT_MS,
      orElse: () => Effect.fail(unreachable(new Error("Connection timed out"))),
    }),
  )

const connectExecServerSocket = <E>(
  target: ExecServerSocketTarget<E>,
): Effect.Effect<Net.Socket, VisorError | E> =>
  target.dial === undefined
    ? connectNamedSocket(target)
    : connectDialedSocket(target, target.dial)

const connectNamedSocket = <E>(target: ExecServerSocketTarget<E>) =>
  Effect.callback<Net.Socket, VisorError>((resume) => {
    const socket = Net.createConnection({ path: target.path })
    const opening = target.opening
    const refused = (cause: Error) => {
      socket.destroy()
      resume(Effect.fail(unreachable(cause)))
    }
    socket.once("error", refused)
    socket.once("connect", () => {
      socket.off("error", refused)
      socket.on("error", () => undefined)
      if (opening !== undefined) socket.write(opening)
      resume(Effect.succeed(socket))
    })
    return Effect.sync(() => {
      if (socket.connecting) socket.destroy()
    })
  }).pipe(
    Effect.timeoutOrElse({
      duration: target.openTimeoutMs ?? LOCAL_OPEN_TIMEOUT_MS,
      orElse: () => Effect.fail(unreachable(new Error("Connection timed out"))),
    }),
  )

const connectStream = <E>(input: {
  readonly dial: ExecServerDial<E>
  readonly request: ExecServerAttach
  readonly answerWithinMs: number
  readonly onFrame: (
    socket: Net.Socket,
    kind: number,
    payload: Uint8Array,
  ) => void
  readonly onUnreadable: (failure: VisorError) => void
  readonly track: (socket: Net.Socket) => void
}) =>
  Effect.gen(function* () {
    const dialed = yield* Effect.uninterruptibleMask((restore) =>
      restore(input.dial(input.request)).pipe(
        Effect.tap((taken) => Effect.sync(() => input.track(taken.socket))),
      ),
    )
    const socket = dialed.socket
    const answer = Deferred.makeUnsafe<Uint8Array, VisorError>()
    const errored = Deferred.makeUnsafe<Error>()
    const closed = Deferred.makeUnsafe<void>()
    const read = frameReader({
      onAnswer: (payload) => {
        Deferred.doneUnsafe(answer, Exit.succeed(payload))
      },
      onFrame: (kind, payload) => input.onFrame(socket, kind, payload),
      onUnreadable: (unreadable) => {
        const broken = failure(
          "The exec server sent a frame the host cannot read.",
          unreadable,
        )
        Deferred.doneUnsafe(answer, Exit.fail(broken))
        input.onUnreadable(broken)
        socket.destroy()
      },
    })
    if (dialed.received.byteLength > 0) read(dialed.received)
    socket.on("data", read)
    socket.resume()
    socket.on("error", (cause) => {
      Deferred.doneUnsafe(errored, Exit.succeed(cause))
    })
    socket.once("close", () => {
      Deferred.doneUnsafe(closed, Exit.void)
    })
    if (socket.destroyed) Deferred.doneUnsafe(closed, Exit.void)
    const notStreamed = (cause: Error | undefined) =>
      visorError({
        code: "transport_failed",
        message: closedByPeer(cause)
          ? STREAM_CLOSED_UNANSWERED
          : "The exec server did not stream the process.",
        retryable: !execServerGone(cause),
        cause,
      })
    const closedUnanswered = Deferred.await(closed).pipe(
      Effect.andThen(Deferred.isDone(answer)),
      Effect.flatMap((heard) =>
        heard
          ? Deferred.await(answer)
          : Deferred.isDone(errored).pipe(
              Effect.flatMap((failed) =>
                failed ? Deferred.await(errored) : Effect.succeed(undefined),
              ),
              Effect.flatMap((cause) => Effect.fail(notStreamed(cause))),
            ),
      ),
    )
    const opened = Effect.sync(() => {
      if (!dialed.openingSent && !socket.destroyed)
        socket.write(execServerJsonFrame(input.request))
    }).pipe(
      Effect.andThen(Deferred.await(answer)),
      Effect.raceFirst(closedUnanswered),
    )
    const welcome = yield* opened.pipe(
      Effect.timeoutOrElse({
        duration: Math.max(0, input.answerWithinMs),
        orElse: () =>
          Effect.fail(
            visorError({
              code: "transport_failed",
              message: `The exec server did not answer the stream's opening within ${String(input.answerWithinMs)} ms.`,
              retryable: true,
            }),
          ),
      }),
      Effect.flatMap((payload) =>
        decodeAnswer(input.request.action, payload).pipe(
          Effect.mapError(
            asExecServerError(
              "The exec server answered with a frame the host cannot read.",
            ),
          ),
        ),
      ),
      Effect.flatMap((response) =>
        requireExecProcessResponse(input.request, response).pipe(
          Effect.mapError((cause) =>
            visorError({
              code: "validation_failed",
              message: cause.message,
              cause,
            }),
          ),
        ),
      ),
      Effect.onError(() => Effect.sync(() => socket.destroy())),
    )
    const connection: StreamConnection = {
      socket,
      welcome,
      closed: Deferred.await(closed),
    }
    return connection
  })

export const EXEC_SERVER_QUIET_MS = 15_000
export const EXEC_SERVER_QUIET_HOLD_MS = 15 * 60_000

export type ExecServerAttachOptions<E = never> = {
  readonly resumeWhileGone?: {
    readonly forMs: number
    readonly alive: Effect.Effect<boolean>
  }
  readonly holdWhileQuiet?: {
    readonly forMs: number
    readonly quiet: Effect.Effect<boolean>
  }
  readonly keep?: (next: ExecOutput) => Effect.Effect<void, E>
  readonly skipped?: (
    channel: "stdout" | "stderr",
    bytes: number,
  ) => Effect.Effect<void, E>
  readonly openingFrom?: number
  readonly adoptInput?: true
  readonly parked?: true
  readonly stopsSilently?: Effect.Effect<boolean>
}

export const isExecInputRefused = (error: VisorFailure) =>
  typeof error.cause === "object" &&
  error.cause !== null &&
  "inputRefusedAfter" in error.cause

export const attachExecServerProcess = <E extends VisorFailure = never>(
  target: string | ExecServerDial<E>,
  attachRequest: ExecServerAttach,
  options: ExecServerAttachOptions<E> = {},
) =>
  Effect.gen(function* () {
    const scope = yield* Effect.scope
    const output = yield* Queue.unbounded<ExecOutput, VisorError | E>()
    const writes = yield* Semaphore.make(1)
    const received = {
      stdout: attachRequest.stdoutOffset,
      stderr: attachRequest.stderrOffset,
    }
    const consumed = { ...received }
    const acknowledged = { ...received }
    let current: Net.Socket | undefined
    let holdMs = STREAM_HOLD_MS
    let resumes = 0
    let exited = false
    let ended = false
    let lost: VisorError | E | undefined
    let inputSent = 0
    let inputWritten = 0
    let inputRefusedAfter: number | undefined
    let inputClosed = false
    let unconfirmed: Array<{
      readonly offset: number
      readonly bytes: Uint8Array
    }> = []
    let changed = Deferred.makeUnsafe<void>()
    const signal = () => {
      const waiting = changed
      changed = Deferred.makeUnsafe<void>()
      Deferred.doneUnsafe(waiting, Exit.void)
    }
    const send = (frame: Uint8Array) => {
      if (current !== undefined && !current.destroyed) current.write(frame)
    }
    const opened = new Set<Net.Socket>()
    const track = (socket: Net.Socket) => {
      opened.add(socket)
      socket.once("close", () => opened.delete(socket))
    }
    const destroyAllBut = (kept: Net.Socket | undefined) => {
      for (const socket of opened) if (socket !== kept) socket.destroy()
    }
    const fail = (broken: VisorError | E) => {
      if (lost !== undefined || exited) return
      lost = broken
      Queue.failCauseUnsafe(output, Cause.fail(broken))
      destroyAllBut(undefined)
      signal()
    }
    const endStream = () => {
      if (ended) return
      ended = true
      send(encodeFrame(new Uint8Array(0), STREAM_END))
      current?.end()
      signal()
    }
    const pongs = new WeakMap<Net.Socket, number>()
    const keepalive = (socket: Net.Socket) =>
      Effect.gen(function* () {
        let nonce = 0
        let missed = 0
        yield* Effect.sleep(STREAM_PING_EVERY_MS)
        while (!socket.destroyed) {
          nonce += 1
          const sent = nonce
          socket.write(uint64Frame(STREAM_PING, [sent]))
          yield* Effect.sleep(STREAM_PING_WAIT_MS)
          if (socket.destroyed) return
          missed = pongs.get(socket) === sent ? 0 : missed + 1
          if (missed >= STREAM_PINGS_MISSED) {
            socket.destroy()
            return
          }
          yield* Effect.sleep(STREAM_PING_EVERY_MS - STREAM_PING_WAIT_MS)
        }
      })
    const nonceOf = (payload: Uint8Array) =>
      payload.byteLength === 8
        ? Number(
            new DataView(payload.buffer, payload.byteOffset, 8).getBigUint64(0),
          )
        : undefined
    const onFrame = (socket: Net.Socket, kind: number, payload: Uint8Array) => {
      if (kind === STREAM_PING || kind === STREAM_PONG) {
        const nonce = nonceOf(payload)
        if (nonce === undefined) {
          fail(
            failure("The exec server sent a keepalive the host cannot read."),
          )
          return
        }
        if (kind === STREAM_PING) {
          if (!socket.destroyed) socket.write(uint64Frame(STREAM_PONG, [nonce]))
        } else pongs.set(socket, nonce)
        return
      }
      if (kind === STREAM_STDOUT || kind === STREAM_STDERR) {
        if (lost !== undefined) return
        const channel = kind === STREAM_STDOUT ? "stdout" : "stderr"
        received[channel] += payload.byteLength
        if (
          received[channel] - acknowledged[channel] >
          STREAM_OUTPUT_WINDOW_BYTES
        ) {
          fail(
            failure(
              `The exec server sent more of the process's ${channel} than the host had taken: an exec server sends at most ${String(STREAM_OUTPUT_WINDOW_BYTES)} bytes past what the host acknowledged, so the host stopped reading the process and kept no more of its output.`,
              {
                channel,
                received: received[channel],
                acknowledged: acknowledged[channel],
              },
            ),
          )
          return
        }
        Queue.offerUnsafe(output, { kind: channel, payload })
        return
      }
      if (kind === STREAM_INPUT_WRITTEN && payload.byteLength === 8) {
        const written = Number(
          new DataView(payload.buffer, payload.byteOffset, 8).getBigUint64(0),
        )
        if (written > inputSent) {
          fail(failure("The exec server confirmed input the host never sent."))
          return
        }
        if (written > inputWritten) {
          inputWritten = written
          unconfirmed = unconfirmed.filter(
            (chunk) => chunk.offset + chunk.bytes.byteLength > written,
          )
        }
        signal()
        return
      }
      if (kind === STREAM_INPUT_REFUSED && payload.byteLength === 8) {
        if (exited) return
        inputRefusedAfter = Number(
          new DataView(payload.buffer, payload.byteOffset, 8).getBigUint64(0),
        )
        unconfirmed = []
        signal()
        return
      }
      if (kind !== STREAM_EXIT) {
        fail(
          failure("The exec server sent a frame it does not define.", {
            kind,
            bytes: payload.byteLength,
          }),
        )
        return
      }
      const decoded = decodeExit(new TextDecoder().decode(payload))
      if (Result.isFailure(decoded)) {
        fail(
          failure(
            "The exec server sent an exit record the host cannot read.",
            decoded.failure,
          ),
        )
        return
      }
      const exit = { value: decoded.success }
      const end: Types.Mutable<Extract<ExecOutput, { kind: "exit" }>> = {
        kind: "exit",
        exitCode: exit.value.exitCode,
      }
      if (exit.value.exitSignal !== undefined)
        end.exitSignal = exit.value.exitSignal
      if (exit.value.jobs === true) end.jobs = true
      if (exit.value.timedOut === true) end.timedOut = true
      Queue.offerUnsafe(output, end)
      exited = true
      endStream()
    }
    const welcomed = (connection: StreamConnection) =>
      Effect.gen(function* () {
        const { welcome } = connection
        if (options.adoptInput === true && inputSent === 0) {
          inputSent = welcome.offset
          inputWritten = welcome.offset
        }
        if (welcome.offset < inputWritten || welcome.offset > inputSent)
          yield* Effect.fail(
            failure(
              "The exec server resumed the process's input at a byte the host did not send.",
            ),
          )
        const { socket } = connection
        holdMs = welcome.holdMs ?? holdMs
        for (const channel of ["stdout", "stderr"] as const) {
          const at =
            channel === "stdout" ? welcome.stdoutOffset : welcome.stderrOffset
          if (at <= received[channel]) continue
          const skipped = at - received[channel]
          if (options.skipped !== undefined)
            yield* options.skipped(channel, skipped)
          else
            yield* Effect.logWarning(
              "An exec server no longer held part of a process's output, so the host resumed it where the exec server still had it.",
              { channel, skipped, resumedAt: at },
            )
          received[channel] = at
          consumed[channel] = Math.max(consumed[channel], at)
        }
        if (consumed.stdout > 0 || consumed.stderr > 0)
          socket.write(
            uint64Frame(STREAM_ACKNOWLEDGE, [consumed.stdout, consumed.stderr]),
          )
        acknowledged.stdout = consumed.stdout
        acknowledged.stderr = consumed.stderr
        for (const chunk of unconfirmed) {
          const from = Math.max(0, welcome.offset - chunk.offset)
          if (from < chunk.bytes.byteLength)
            socket.write(encodeFrame(chunk.bytes.subarray(from), STREAM_STDIN))
        }
        if (inputClosed)
          socket.write(encodeFrame(new Uint8Array(0), STREAM_CLOSE_STDIN))
        current = socket
        if (ended) {
          socket.end(encodeFrame(new Uint8Array(0), STREAM_END))
          signal()
          return
        }
        yield* keepalive(socket).pipe(
          Effect.raceFirst(connection.closed),
          Effect.forkIn(scope),
        )
        signal()
      })
    const dial: ExecServerDial<E> =
      typeof target === "string" ? dialExecServerSocket(target) : target
    const firstOpening = options.openingFrom ?? 0
    let openings = firstOpening
    const open = (request: ExecServerAttach, answerWithinMs: number) =>
      connectStream({
        dial,
        request: { ...request, opening: ++openings },
        answerWithinMs,
        onFrame,
        onUnreadable: fail,
        track,
      })
    const opening = (
      deadline: number,
    ): Effect.Effect<StreamConnection, VisorError | E> =>
      Effect.gen(function* () {
        const left = deadline - (yield* Clock.currentTimeMillis)
        const attempt = yield* open(
          openings === firstOpening
            ? attachRequest
            : { ...attachRequest, resume: true },
          left,
        ).pipe(Effect.result)
        if (attempt._tag === "Success") return attempt.success
        if (
          (attempt.failure.code !== "resource_exhausted" &&
            attempt.failure.code !== "transport_failed") ||
          !attempt.failure.retryable ||
          left <= STREAM_RESUME_PAUSE_MS
        )
          return yield* Effect.fail(
            atExecCapacity(attempt.failure)
              ? execCapacityGaveUp(attempt.failure)
              : attempt.failure,
          )
        yield* Effect.sleep(STREAM_RESUME_PAUSE_MS)
        return yield* opening(deadline)
      })
    const first = yield* opening(
      (yield* Clock.currentTimeMillis) + STREAM_HOLD_MS,
    )
    yield* Effect.addFinalizer(() =>
      Effect.gen(function* () {
        if (
          options.parked === true ||
          (options.stopsSilently !== undefined &&
            (yield* options.stopsSilently))
        ) {
          destroyAllBut(undefined)
          return
        }
        endStream()
        current?.destroySoon()
        destroyAllBut(current)
      }),
    )
    if (
      first.welcome.state !== "running" &&
      first.welcome.state !== "draining"
    ) {
      first.socket.destroy()
      return yield* failure("The exec server did not stream the process.")
    }
    yield* welcomed(first)
    const resume = (firstDeadline: number) =>
      Effect.gen(function* () {
        let unanswered = 0
        let goneSince: number | undefined
        let deadline = firstDeadline
        const closedAt = firstDeadline - holdMs
        while (true) {
          if (lost !== undefined || ended)
            return yield* Effect.fail(
              lost ?? failure("The process's stream was ended."),
            )
          resumes += 1
          const attempt = yield* open(
            {
              ...attachRequest,
              commandId: `${attachRequest.commandId}:resume:${String(resumes)}`,
              stdoutOffset: received.stdout,
              stderrOffset: received.stderr,
              resume: true,
            },
            deadline - (yield* Clock.currentTimeMillis),
          ).pipe(Effect.result)
          if (attempt._tag === "Success") return attempt.success
          unanswered =
            attempt.failure.message === STREAM_CLOSED_UNANSWERED
              ? unanswered + 1
              : 0
          if (unanswered >= STREAM_UNANSWERED_OPENS)
            return yield* Effect.fail(
              failure(
                "The process's stream closed and its exec server is gone: the relay to it closed every new stream before the exec server answered.",
                attempt.failure,
              ),
            )
          const gone =
            attempt.failure.code === "transport_failed" &&
            execServerGone(
              attempt.failure.cause instanceof Error
                ? attempt.failure.cause
                : undefined,
            )
          const now = yield* Clock.currentTimeMillis
          goneSince = gone ? (goneSince ?? now) : undefined
          const whileGone = options.resumeWhileGone
          if (
            gone &&
            (whileGone === undefined ||
              now - (goneSince ?? now) >= whileGone.forMs ||
              !(yield* whileGone.alive))
          )
            return yield* Effect.fail(
              failure(
                "The process's stream closed and its exec server is gone.",
                attempt.failure,
              ),
            )
          if (!attempt.failure.retryable && !gone)
            return yield* Effect.fail(
              attempt.failure.code === "transport_failed"
                ? failure(
                    "The process's stream closed and its exec server is gone.",
                    attempt.failure,
                  )
                : attempt.failure,
            )
          const holding = options.holdWhileQuiet
          if (
            now >= deadline &&
            holding !== undefined &&
            now - closedAt < holding.forMs &&
            (yield* holding.quiet)
          )
            deadline = now + holdMs
          if (now >= deadline)
            return yield* Effect.fail(
              failure(
                `The process's stream closed and the exec server could not be reached again within ${String(holdMs)} ms.`,
                attempt.failure,
              ),
            )
          yield* Effect.sleep(
            gone ? STREAM_GONE_PAUSE_MS : STREAM_RESUME_PAUSE_MS,
          )
        }
      })
    yield* Effect.gen(function* () {
      let connection = first
      while (true) {
        yield* connection.closed
        if (current === connection.socket) current = undefined
        signal()
        if (exited || ended || lost !== undefined) return
        const deadline = (yield* Clock.currentTimeMillis) + holdMs
        connection = yield* resume(deadline)
        if (lost !== undefined) {
          connection.socket.destroy()
          return
        }
        if (exited || ended) {
          connection.socket.end(encodeFrame(new Uint8Array(0), STREAM_END))
          return
        }
        yield* welcomed(connection)
      }
    }).pipe(
      Effect.catch((broken: VisorError | E) => Effect.sync(() => fail(broken))),
      Effect.forkScoped,
    )
    const taken = (next: ExecOutput) =>
      Effect.sync(() => {
        if (next.kind === "exit") return
        consumed[next.kind] += next.payload.byteLength
        if (
          current !== undefined &&
          (consumed.stdout - acknowledged.stdout >=
            STREAM_ACKNOWLEDGE_STEP_BYTES ||
            consumed.stderr - acknowledged.stderr >=
              STREAM_ACKNOWLEDGE_STEP_BYTES)
        ) {
          acknowledged.stdout = consumed.stdout
          acknowledged.stderr = consumed.stderr
          send(
            uint64Frame(STREAM_ACKNOWLEDGE, [consumed.stdout, consumed.stderr]),
          )
        }
      })
    const refusedInput = (message: string) =>
      Effect.suspend(() =>
        exited ? Effect.void : Effect.fail(failure(message, lost)),
      )
    const write = (payload: Uint8Array) =>
      writes.withPermits(1)(
        Effect.gen(function* () {
          let at = 0
          while (at < payload.byteLength) {
            if (exited) return
            if (inputRefusedAfter !== undefined) {
              yield* Effect.fail(
                failure(
                  `The process closed its input after ${String(inputRefusedAfter)} bytes were delivered to it, so it did not take the rest of what was written to it.`,
                  { inputRefusedAfter },
                ),
              )
              return
            }
            if (lost !== undefined || ended || inputClosed) {
              yield* refusedInput("The process's input could not be sent.")
              return
            }
            const waiting = changed
            const room = STREAM_INPUT_WINDOW_BYTES - (inputSent - inputWritten)
            if (room <= 0 || current === undefined) {
              yield* Deferred.await(waiting)
              continue
            }
            const bytes = payload.slice(
              at,
              at + Math.min(room, EXEC_SERVER_FRAME_BYTES),
            )
            unconfirmed.push({ offset: inputSent, bytes })
            inputSent += bytes.byteLength
            at += bytes.byteLength
            send(encodeFrame(bytes, STREAM_STDIN))
          }
        }),
      )
    const closeInput = writes.withPermits(1)(
      Effect.suspend(() => {
        if (exited || inputClosed || inputRefusedAfter !== undefined)
          return Effect.void
        if (lost !== undefined || ended)
          return refusedInput("The process's input could not be closed.")
        inputClosed = true
        send(encodeFrame(new Uint8Array(0), STREAM_CLOSE_STDIN))
        return Effect.void
      }),
    )
    let held: ExecOutput | undefined
    const coalesced = (first: ExecOutput) => {
      if (first.kind === "exit") return first
      const parts = [first.payload]
      let size = first.payload.byteLength
      while (size < STREAM_COALESCE_BYTES) {
        const more =
          Queue.sizeUnsafe(output) > 0 ? Queue.takeUnsafe(output) : undefined
        if (more === undefined || Exit.isFailure(more)) break
        if (more.value.kind !== first.kind) {
          held = more.value
          break
        }
        parts.push(more.value.payload)
        size += more.value.payload.byteLength
      }
      if (parts.length === 1) return first
      const payload = new Uint8Array(size)
      let at = 0
      for (const part of parts) {
        payload.set(part, at)
        at += part.byteLength
      }
      return { kind: first.kind, payload }
    }
    const next = Effect.suspend(() => {
      const waiting = held
      held = undefined
      return waiting === undefined
        ? Queue.take(output)
        : Effect.succeed(waiting)
    }).pipe(
      Effect.map(coalesced),
      Effect.tap((value) =>
        options.keep === undefined ? Effect.void : options.keep(value),
      ),
      Effect.tap(taken),
    )
    return {
      output: next,
      write,
      closeInput,
    }
  })
