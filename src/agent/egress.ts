import { PositiveIntegerSchema, RefSchema } from "#visor/shared/primitives"
import { Clock, Effect, Exit, Result, Schema, Semaphore } from "effect"
import { ExecProcessProtocolError } from "#visor/agent/process"
import {
  EXEC_PROCESS_PROTOCOL_VERSION,
  EXEC_PROCESS_RESPONSE_PROTOCOL_VERSION,
} from "#visor/agent/protocol"
import * as Base64 from "effect/encoding/Base64"

export const EXEC_EGRESS_CAPABILITY = "visor.egress.v1"
export const EXEC_EGRESS_FAILED = "exec_egress_failed"
export const EXEC_EGRESS_PROXY_PORT = 18_080
export const EXEC_EGRESS_MAX_STREAMS = 64
const EXEC_EGRESS_FRAME_BYTES = 1_048_576
const EXEC_EGRESS_FRAME_OVERHEAD_BYTES = 131_072
export const EXEC_EGRESS_MAX_FRAME_DATA_BYTES =
  ((EXEC_EGRESS_FRAME_BYTES - EXEC_EGRESS_FRAME_OVERHEAD_BYTES) / 4) * 3
const EXEC_EGRESS_WAIT_MS = 25
const EXEC_EGRESS_MAX_WAIT_MS = 1_000
const EXEC_EGRESS_IDLE_DELAY_MS = { minimum: 5, open: 100, quiescent: 500 }
const EXEC_EGRESS_RELAY_SENDS = 4
export const EXEC_EGRESS_MAX_AUTHORITY_BYTES = 16_384
export const EXEC_EGRESS_MAX_ROUTE_GRANTS = 64
export const EXEC_EGRESS_MAX_ENVIRONMENT = 16 + 6 * EXEC_EGRESS_MAX_ROUTE_GRANTS
export const EXEC_EGRESS_MAX_ENVIRONMENT_BYTES = 131_072
export const EXEC_EGRESS_NO_PROXY = "localhost,127.0.0.1,::1"

export type ExecEgressEnvironmentNames = {
  readonly names: ReadonlyArray<string>
  readonly patterns?: ReadonlyArray<RegExp>
}

export const execEgressEnvironmentNameAllowed = (
  allowed: ExecEgressEnvironmentNames,
  name: string,
) =>
  allowed.names.includes(name) ||
  (allowed.patterns ?? []).some((pattern) => pattern.test(name))

const chunkBytes = (data: string) =>
  (data.length / 4) * 3 - (data.endsWith("==") ? 2 : data.endsWith("=") ? 1 : 0)

const base64Schema = (maximumBytes: number) =>
  Schema.String.check(
    Schema.isMaxLength(4 * Math.ceil(maximumBytes / 3)),
    Schema.isPattern(/^[A-Za-z0-9+/]*={0,2}$/u),
    Schema.makeFilter((value) =>
      value.length % 4 === 0 && chunkBytes(value) <= maximumBytes
        ? undefined
        : `Expected at most ${maximumBytes} base64-encoded bytes.`,
    ),
  )
const ChunkSchema = base64Schema(EXEC_EGRESS_MAX_FRAME_DATA_BYTES)
const StreamIdSchema = Schema.Int.check(
  Schema.isGreaterThanOrEqualTo(1),
  Schema.makeFilter((value) =>
    Number.isSafeInteger(value) ? undefined : "Expected a safe integer.",
  ),
)
const EgressIdentityFields = {
  protocol: Schema.Literal(EXEC_PROCESS_PROTOCOL_VERSION),
  commandId: RefSchema,
  leaseId: RefSchema,
  epoch: PositiveIntegerSchema,
  egressId: Schema.optional(RefSchema),
}

export const execEgressEnvironmentIssue = (
  entries: ReadonlyArray<{ readonly name: string; readonly value: string }>,
) => {
  if (entries.length > EXEC_EGRESS_MAX_ENVIRONMENT)
    return `Exec server egress environment carries ${entries.length} entries; at most ${EXEC_EGRESS_MAX_ENVIRONMENT} fit.`
  const bytes = entries.reduce(
    (total, entry) =>
      total +
      new TextEncoder().encode(entry.name).byteLength +
      new TextEncoder().encode(entry.value).byteLength,
    0,
  )
  if (bytes > EXEC_EGRESS_MAX_ENVIRONMENT_BYTES)
    return `Exec server egress environment carries ${bytes} bytes; at most ${EXEC_EGRESS_MAX_ENVIRONMENT_BYTES} fit.`
  if (new Set(entries.map((entry) => entry.name)).size !== entries.length)
    return "Exec server egress environment names must be unique."
  return undefined
}

export const ExecEgressEnvironmentEntrySchema = Schema.Struct({
  name: Schema.String.check(Schema.isPattern(/^[^=\0]+$/u)),
  value: Schema.String.check(
    Schema.isMaxLength(4096),
    Schema.makeFilter((value) =>
      value.includes("\0")
        ? "Exec server egress environment values cannot contain NUL."
        : undefined,
    ),
  ),
})
export type ExecEgressEnvironmentEntry = Schema.Schema.Type<
  typeof ExecEgressEnvironmentEntrySchema
>

export const ExecEgressWriteSchema = Schema.Struct({
  streamId: StreamIdSchema,
  data: ChunkSchema,
  close: Schema.Boolean,
})
export type ExecEgressWrite = Schema.Schema.Type<typeof ExecEgressWriteSchema>

const ExecEgressWritesSchema = Schema.Array(ExecEgressWriteSchema).check(
  Schema.isMaxLength(EXEC_EGRESS_MAX_STREAMS),
  Schema.makeFilter((writes) =>
    new Set(writes.map((write) => write.streamId)).size === writes.length
      ? undefined
      : "Exec server egress writes name each stream at most once.",
  ),
  Schema.makeFilter((writes) =>
    writes.reduce((total, write) => total + chunkBytes(write.data), 0) <=
    EXEC_EGRESS_MAX_FRAME_DATA_BYTES
      ? undefined
      : "Exec server egress writes exceed the frame data bound.",
  ),
)

export const EXEC_EGRESS_MAX_SERVICES = 64

export const ExecEgressServiceSchema = Schema.Struct({
  host: Schema.String.check(
    Schema.isPattern(
      /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/u,
    ),
  ),
  address: Schema.String.check(
    Schema.isPattern(
      /^127\.77\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)$/u,
    ),
  ),
  port: Schema.Int.check(Schema.isBetween({ minimum: 1, maximum: 65_535 })),
}).annotate({
  description:
    "A service its caller names: the exec server answers its host at its address and port inside the guest and carries each connection to the egress proxy as a CONNECT to the host and port.",
})
export type ExecEgressService = Schema.Schema.Type<
  typeof ExecEgressServiceSchema
>

export const ExecEgressRequestSchema = Schema.Union([
  Schema.Struct({
    ...EgressIdentityFields,
    action: Schema.Literal("egress_open"),
    port: Schema.Int.check(
      Schema.isGreaterThanOrEqualTo(1024),
      Schema.isLessThanOrEqualTo(65_535),
    ),
    certificateAuthority: base64Schema(EXEC_EGRESS_MAX_AUTHORITY_BYTES).check(
      Schema.isMinLength(4),
    ),
    environment: Schema.Array(ExecEgressEnvironmentEntrySchema).check(
      Schema.isMaxLength(EXEC_EGRESS_MAX_ENVIRONMENT),
      Schema.makeFilter(execEgressEnvironmentIssue),
    ),
    services: Schema.optionalKey(
      Schema.Array(ExecEgressServiceSchema).check(
        Schema.isMinLength(1),
        Schema.isMaxLength(EXEC_EGRESS_MAX_SERVICES),
      ),
    ),
  }),
  Schema.Struct({
    ...EgressIdentityFields,
    action: Schema.Literal("egress_exchange"),
    waitMs: Schema.Int.check(
      Schema.isGreaterThanOrEqualTo(0),
      Schema.isLessThanOrEqualTo(EXEC_EGRESS_MAX_WAIT_MS),
    ),
    streams: ExecEgressWritesSchema,
  }),
  Schema.Struct({
    ...EgressIdentityFields,
    action: Schema.Literal("egress_send"),
    streams: ExecEgressWritesSchema,
  }),
  Schema.Struct({
    ...EgressIdentityFields,
    action: Schema.Literal("egress_close"),
  }),
])
export type ExecEgressRequest = Schema.Schema.Type<
  typeof ExecEgressRequestSchema
>

export const ExecEgressStreamReportSchema = Schema.Struct({
  streamId: StreamIdSchema,
  opened: Schema.Boolean,
  accepted: Schema.Int.check(
    Schema.isGreaterThanOrEqualTo(0),
    Schema.isLessThanOrEqualTo(EXEC_EGRESS_MAX_FRAME_DATA_BYTES),
  ),
  data: ChunkSchema,
  closed: Schema.Boolean,
  reset: Schema.Boolean,
})
export type ExecEgressStreamReport = Schema.Schema.Type<
  typeof ExecEgressStreamReportSchema
>

export const ExecEgressResponseSchema = Schema.Struct({
  protocol: Schema.Literal(EXEC_PROCESS_RESPONSE_PROTOCOL_VERSION),
  commandId: RefSchema,
  leaseId: RefSchema,
  epoch: PositiveIntegerSchema,
  action: Schema.Literals([
    "egress_open",
    "egress_exchange",
    "egress_send",
    "egress_close",
  ]),
  state: Schema.Literals(["listening", "closed"]),
  port: Schema.Int.check(
    Schema.isGreaterThanOrEqualTo(0),
    Schema.isLessThanOrEqualTo(65_535),
  ),
  streams: Schema.Array(ExecEgressStreamReportSchema).check(
    Schema.isMaxLength(EXEC_EGRESS_MAX_STREAMS * 2),
  ),
})
export type ExecEgressResponse = Schema.Schema.Type<
  typeof ExecEgressResponseSchema
>

const egressResponseViolation = (message: string) =>
  new ExecProcessProtocolError({ message })

const egressResponseMatches = (
  request: ExecEgressRequest,
  response: ExecEgressResponse,
) => {
  const differing = (
    [
      ["command", request.commandId, response.commandId],
      ["lease", request.leaseId, response.leaseId],
      ["epoch", request.epoch, response.epoch],
      ["action", request.action, response.action],
    ] as const
  ).filter(([, asked, answered]) => asked !== answered)
  if (differing.length > 0)
    return `Exec server egress response did not match its exact command and fence: ${differing.map(([name, asked, answered]) => `${name} ${String(asked)} was answered as ${String(answered)}`).join("; ")}.`
  const streams = response.streams
  if (
    streams.some(
      (report, index) =>
        index > 0 && report.streamId <= streams[index - 1]!.streamId,
    )
  )
    return "Exec server egress stream reports must be ordered and unique."
  if (
    streams.reduce((total, report) => total + chunkBytes(report.data), 0) >
    EXEC_EGRESS_MAX_FRAME_DATA_BYTES
  )
    return "Exec server egress response exceeded its frame data bound."
  switch (request.action) {
    case "egress_open":
      return response.state === "listening" &&
        response.port === request.port &&
        streams.length === 0
        ? undefined
        : "Exec server egress listener did not open on its requested loopback port."
    case "egress_close":
      return response.state === "closed" && streams.length === 0
        ? undefined
        : "Exec server egress listener did not close."
    default: {
      if (response.state !== "listening")
        return "Exec server egress listener closed during an exchange."
      const writes = new Map(
        request.streams.map((write) => [write.streamId, write] as const),
      )
      for (const report of streams) {
        const write = writes.get(report.streamId)
        if (report.accepted > (write ? chunkBytes(write.data) : 0))
          return "Exec server egress acknowledged bytes it was not sent."
      }
      return undefined
    }
  }
}

export const requireExecEgressResponse = (
  request: ExecEgressRequest,
  response: ExecEgressWireValue,
) =>
  Schema.decodeUnknownEffect(ExecEgressResponseSchema, {
    onExcessProperty: "error",
  })(response).pipe(
    Effect.mapError(() =>
      egressResponseViolation(
        "Exec server egress response violated its bounded protocol.",
      ),
    ),
    Effect.flatMap((decoded) => {
      const violation = egressResponseMatches(request, decoded)
      return violation === undefined
        ? Effect.succeed(decoded)
        : Effect.fail(egressResponseViolation(violation))
    }),
  )

export type ExecEgressWireValue = Schema.Schema.Type<typeof Schema.Json>

export type ExecEgressHostConnection = {
  readonly write: (bytes: Uint8Array) => Effect.Effect<void>
  readonly readable: Effect.Effect<void>
  readonly take: (maximumBytes: number) => Effect.Effect<{
    readonly data: Uint8Array
    readonly ended: boolean
  }>
  readonly end: Effect.Effect<void>
  readonly close: Effect.Effect<void>
}

export type ExecEgressBridgeInput<E, R, E2, R2> = {
  readonly fence: { readonly leaseId: string; readonly epoch: number }
  readonly commandId: () => Effect.Effect<string>
  readonly exchange: (
    request: ExecEgressRequest,
  ) => Effect.Effect<ExecEgressWireValue, E, R>
  readonly connect: Effect.Effect<ExecEgressHostConnection, E2, R2>
}

type BridgeStream = {
  readonly streamId: number
  readonly connection: ExecEgressHostConnection | null
  pending: Uint8Array
  hostEnded: boolean
  closeSent: boolean
  execClosed: boolean
}

const concatenate = (left: Uint8Array, right: Uint8Array) => {
  if (left.byteLength === 0) return right
  if (right.byteLength === 0) return left
  const joined = new Uint8Array(left.byteLength + right.byteLength)
  joined.set(left, 0)
  joined.set(right, left.byteLength)
  return joined
}

const encodeRequest = (value: unknown) =>
  Schema.decodeUnknownEffect(ExecEgressRequestSchema, {
    onExcessProperty: "error",
  })(value).pipe(
    Effect.mapError(() =>
      egressResponseViolation(
        "Exec server egress request violated its schema.",
      ),
    ),
  )

export const openExecEgress = <E, R>(input: {
  readonly fence: { readonly leaseId: string; readonly epoch: number }
  readonly commandId: string
  readonly port: number
  readonly certificateAuthorityPem: string
  readonly environment: ReadonlyArray<ExecEgressEnvironmentEntry>
  readonly environmentNames: ExecEgressEnvironmentNames
  readonly services?: ReadonlyArray<ExecEgressService>
  readonly exchange: (
    request: ExecEgressRequest,
  ) => Effect.Effect<ExecEgressWireValue, E, R>
}) =>
  Effect.gen(function* () {
    if (
      input.environment.some(
        (entry) =>
          !execEgressEnvironmentNameAllowed(input.environmentNames, entry.name),
      )
    )
      return yield* egressResponseViolation(
        "Exec server egress request violated its schema.",
      )
    const request = yield* encodeRequest({
      protocol: EXEC_PROCESS_PROTOCOL_VERSION,
      commandId: input.commandId,
      leaseId: input.fence.leaseId,
      epoch: input.fence.epoch,
      action: "egress_open",
      port: input.port,
      certificateAuthority: Base64.encode(
        new TextEncoder().encode(input.certificateAuthorityPem),
      ),
      environment: [...input.environment],
      ...(input.services === undefined || input.services.length === 0
        ? {}
        : { services: [...input.services] }),
    })
    return yield* requireExecEgressResponse(
      request,
      yield* input.exchange(request),
    )
  })

const rotateAfter = <A extends { readonly streamId: number }>(
  values: ReadonlyArray<A>,
  cursor: number,
) => {
  const ordered = [...values].sort(
    (left, right) => left.streamId - right.streamId,
  )
  const start = ordered.findIndex((value) => value.streamId > cursor)
  return start <= 0
    ? ordered
    : [...ordered.slice(start), ...ordered.slice(0, start)]
}

type ExecEgressExchanged = {
  readonly toGuestBytes: number
  readonly fromGuestBytes: number
  readonly durationMs: number
}

export const runExecEgressBridge = <E, R, E2, R2>(
  input: ExecEgressBridgeInput<E, R, E2, R2> & {
    readonly observe?: (exchanged: ExecEgressExchanged) => Effect.Effect<void>
  },
) =>
  Effect.gen(function* () {
    const streams = new Map<number, BridgeStream>()
    let cursor = 0
    let idleDelay = 0
    const finish = (stream: BridgeStream) =>
      Effect.gen(function* () {
        if (stream.connection) yield* stream.connection.close
        streams.delete(stream.streamId)
      })
    yield* Effect.addFinalizer(() =>
      Effect.forEach(
        [...streams.values()],
        (stream) => stream.connection?.close ?? Effect.void,
        { discard: true },
      ),
    )
    while (true) {
      let frameBytes = 0
      let served: number | undefined
      const writes: Array<ExecEgressWrite> = []
      for (const stream of rotateAfter([...streams.values()], cursor)) {
        if (stream.closeSent) continue
        if (writes.length === EXEC_EGRESS_MAX_STREAMS) break
        if (stream.connection && !stream.hostEnded) {
          const room =
            EXEC_EGRESS_MAX_FRAME_DATA_BYTES - stream.pending.byteLength
          if (room > 0) {
            const taken = yield* stream.connection.take(room)
            stream.pending = concatenate(stream.pending, taken.data)
            stream.hostEnded = taken.ended
          }
        }
        const size = Math.min(
          stream.pending.byteLength,
          EXEC_EGRESS_MAX_FRAME_DATA_BYTES - frameBytes,
        )
        const closing =
          (stream.hostEnded || stream.connection === null) &&
          size === stream.pending.byteLength
        if (size === 0 && !closing) continue
        if (size > 0) served ??= stream.streamId
        frameBytes += size
        writes.push({
          streamId: stream.streamId,
          data: Base64.encode(stream.pending.subarray(0, size)),
          close: closing,
        })
      }
      if (served !== undefined) cursor = served
      const request = yield* encodeRequest({
        protocol: EXEC_PROCESS_PROTOCOL_VERSION,
        commandId: yield* input.commandId(),
        leaseId: input.fence.leaseId,
        epoch: input.fence.epoch,
        action: "egress_exchange",
        waitMs: EXEC_EGRESS_WAIT_MS,
        streams: writes,
      })
      const sentAt = yield* Clock.currentTimeMillis
      const response = yield* requireExecEgressResponse(
        request,
        yield* input.exchange(request),
      )
      if (input.observe !== undefined)
        yield* input.observe({
          toGuestBytes: frameBytes,
          fromGuestBytes: response.streams.reduce(
            (total, report) => total + chunkBytes(report.data),
            0,
          ),
          durationMs: (yield* Clock.currentTimeMillis) - sentAt,
        })
      let active = false
      const reports = new Map(
        response.streams.map((report) => [report.streamId, report] as const),
      )
      for (const write of writes) {
        const stream = streams.get(write.streamId)
        const report = reports.get(write.streamId)
        if (!stream || !report) continue
        if (report.accepted > 0) active = true
        stream.pending = stream.pending.subarray(report.accepted)
        if (write.close && report.accepted === chunkBytes(write.data)) {
          stream.closeSent = true
          active = true
        }
      }
      for (const report of response.streams) {
        let stream = streams.get(report.streamId)
        if (report.opened && !stream) {
          const connection = yield* input.connect.pipe(
            Effect.map((value): ExecEgressHostConnection | null => value),
            Effect.catch(() => Effect.succeed(null)),
          )
          stream = {
            streamId: report.streamId,
            connection,
            pending: new Uint8Array(0),
            hostEnded: connection === null,
            closeSent: false,
            execClosed: false,
          }
          streams.set(report.streamId, stream)
          active = true
        }
        if (!stream) continue
        const data = Base64.decode(report.data)
        if (Result.isSuccess(data) && data.success.byteLength > 0) {
          active = true
          if (stream.connection) yield* stream.connection.write(data.success)
        }
        if (report.closed && !stream.execClosed) {
          stream.execClosed = true
          active = true
          if (stream.connection) yield* stream.connection.end
        }
        if (report.reset) {
          active = true
          yield* finish(stream)
        }
      }
      for (const stream of streams.values())
        if (stream.execClosed && stream.closeSent) yield* finish(stream)
      if (active) {
        idleDelay = 0
        yield* Effect.yieldNow
      } else {
        idleDelay = Math.min(
          Math.max(idleDelay * 2, EXEC_EGRESS_IDLE_DELAY_MS.minimum),
          streams.size === 0
            ? EXEC_EGRESS_IDLE_DELAY_MS.quiescent
            : EXEC_EGRESS_IDLE_DELAY_MS.open,
        )
        yield* Effect.sleep(idleDelay)
      }
    }
  })

type RelayStream = {
  readonly streamId: number
  readonly connection: ExecEgressHostConnection | null
  closeSent: boolean
  execClosed: boolean
}

export const runExecEgressRelayBridge = <E, R, E2, R2>(
  input: ExecEgressBridgeInput<E, R, E2, R2>,
) =>
  Effect.gen(function* () {
    const streams = new Map<number, RelayStream>()
    const sends = yield* Semaphore.make(EXEC_EGRESS_RELAY_SENDS)
    const scope = yield* Effect.scope
    const finish = (stream: RelayStream) =>
      Effect.gen(function* () {
        if (streams.get(stream.streamId) !== stream) return
        streams.delete(stream.streamId)
        if (stream.connection) yield* stream.connection.close
      })
    yield* Effect.addFinalizer(() =>
      Effect.forEach(
        [...streams.values()],
        (stream) => stream.connection?.close ?? Effect.void,
        { discard: true },
      ),
    )
    const send = (stream: RelayStream, data: Uint8Array, close: boolean) =>
      Effect.gen(function* () {
        let remaining = data
        while (true) {
          const chunk = remaining.subarray(0, EXEC_EGRESS_MAX_FRAME_DATA_BYTES)
          const last = chunk.byteLength === remaining.byteLength
          const request = yield* encodeRequest({
            protocol: EXEC_PROCESS_PROTOCOL_VERSION,
            commandId: yield* input.commandId(),
            leaseId: input.fence.leaseId,
            epoch: input.fence.epoch,
            action: "egress_send",
            streams: [
              {
                streamId: stream.streamId,
                data: Base64.encode(chunk),
                close: close && last,
              },
            ],
          })
          const response = yield* sends.withPermits(1)(
            input
              .exchange(request)
              .pipe(
                Effect.flatMap((value) =>
                  requireExecEgressResponse(request, value),
                ),
              ),
          )
          const report = response.streams.find(
            (candidate) => candidate.streamId === stream.streamId,
          )
          if (report === undefined || report.reset) return false
          remaining = remaining.subarray(report.accepted)
          if (remaining.byteLength === 0 && (!close || last)) return true
          if (report.accepted === 0)
            yield* Effect.sleep(EXEC_EGRESS_IDLE_DELAY_MS.minimum)
        }
      })
    const pump = (stream: RelayStream, connection: ExecEgressHostConnection) =>
      Effect.gen(function* () {
        while (true) {
          yield* connection.readable
          const taken = yield* connection.take(EXEC_EGRESS_MAX_FRAME_DATA_BYTES)
          const sent = yield* send(stream, taken.data, taken.ended)
          if (!sent || taken.ended) {
            stream.closeSent = sent
            if (!sent || stream.execClosed) yield* finish(stream)
            return
          }
        }
      }).pipe(Effect.catch(() => finish(stream)))
    while (true) {
      const request = yield* encodeRequest({
        protocol: EXEC_PROCESS_PROTOCOL_VERSION,
        commandId: yield* input.commandId(),
        leaseId: input.fence.leaseId,
        epoch: input.fence.epoch,
        action: "egress_exchange",
        waitMs: EXEC_EGRESS_MAX_WAIT_MS,
        streams: [],
      })
      const response = yield* requireExecEgressResponse(
        request,
        yield* input.exchange(request),
      )
      for (const report of response.streams) {
        let stream = streams.get(report.streamId)
        if (report.opened && !stream) {
          const connection = yield* input.connect.pipe(
            Effect.map((value): ExecEgressHostConnection | null => value),
            Effect.catch(() => Effect.succeed(null)),
          )
          const opened: RelayStream = {
            streamId: report.streamId,
            connection,
            closeSent: false,
            execClosed: false,
          }
          streams.set(report.streamId, opened)
          stream = opened
          if (connection === null) {
            opened.closeSent = yield* send(opened, new Uint8Array(0), true)
          } else yield* Effect.forkIn(pump(opened, connection), scope)
        }
        if (!stream) continue
        const data = Base64.decode(report.data)
        if (
          Result.isSuccess(data) &&
          data.success.byteLength > 0 &&
          stream.connection
        )
          yield* stream.connection.write(data.success)
        if (report.closed && !stream.execClosed) {
          stream.execClosed = true
          if (stream.connection) yield* stream.connection.end
        }
        if (report.reset) yield* finish(stream)
      }
      for (const stream of streams.values())
        if (stream.execClosed && stream.closeSent) yield* finish(stream)
    }
  })

export type ExecEgressSupervisorInput<E, R, E2, R2, E3, R3> =
  ExecEgressBridgeInput<E, R, E2, R2> & {
    readonly concurrent?: boolean
    readonly reopen: Effect.Effect<unknown, E3, R3>
    readonly maximumConsecutiveFailures?: number
    readonly retryDelayMs?: number
  }

export const closeExecEgress = <E, R>(input: {
  readonly fence: { readonly leaseId: string; readonly epoch: number }
  readonly commandId: string
  readonly exchange: (
    request: ExecEgressRequest,
  ) => Effect.Effect<ExecEgressWireValue, E, R>
}) =>
  Effect.gen(function* () {
    const request = yield* encodeRequest({
      protocol: EXEC_PROCESS_PROTOCOL_VERSION,
      commandId: input.commandId,
      leaseId: input.fence.leaseId,
      epoch: input.fence.epoch,
      action: "egress_close",
    })
    return yield* requireExecEgressResponse(
      request,
      yield* input.exchange(request),
    )
  })

export const superviseExecEgressBridge = <E, R, E2, R2, E3, R3>(
  input: ExecEgressSupervisorInput<E, R, E2, R2, E3, R3>,
) =>
  Effect.gen(function* () {
    const maximumFailures = input.maximumConsecutiveFailures ?? 3
    const retryDelay = input.retryDelayMs ?? 1_000
    const giveUp = <F>(failure: F) =>
      Effect.gen(function* () {
        const closed = yield* Effect.exit(
          closeExecEgress({
            fence: input.fence,
            commandId: yield* input.commandId(),
            exchange: input.exchange,
          }),
        )
        if (Exit.isFailure(closed))
          yield* Effect.logWarning(
            "Exec server egress listener could not be closed after the bridge stopped.",
          )
        return yield* Effect.fail(failure)
      })
    let failures = 0
    let opened = true
    while (true) {
      if (!opened) {
        const reopened = yield* Effect.result(input.reopen)
        if (Result.isFailure(reopened)) {
          failures += 1
          if (
            reopened.failure instanceof ExecProcessProtocolError ||
            failures >= maximumFailures
          )
            return yield* giveUp(reopened.failure)
          yield* Effect.logWarning(
            "Exec server egress listener reopen failed; retrying.",
            reopened.failure instanceof Error
              ? reopened.failure.message
              : String(reopened.failure),
          )
          yield* Effect.sleep(retryDelay * 2 ** (failures - 1))
          continue
        }
        opened = true
      }
      let progressed = false
      const ended = yield* (
        input.concurrent === true
          ? runExecEgressRelayBridge
          : runExecEgressBridge
      )({
        ...input,
        exchange: (request) =>
          input.exchange(request).pipe(
            Effect.tap(() =>
              Effect.sync(() => {
                progressed = true
              }),
            ),
          ),
      }).pipe(Effect.scoped, Effect.flip)
      failures = progressed ? 1 : failures + 1
      if (
        ended instanceof ExecProcessProtocolError ||
        failures >= maximumFailures
      )
        return yield* giveUp(ended)
      yield* Effect.logWarning(
        "Exec server egress bridge exchange failed; resetting its streams.",
        ended instanceof Error ? ended.message : String(ended),
      )
      opened = false
      yield* Effect.sleep(retryDelay * 2 ** (failures - 1))
    }
  })
