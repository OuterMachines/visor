import { PositiveIntegerSchema, RefSchema } from "#visor/shared/primitives"
import type { VisorError } from "#visor/shared/errors"
import {
  Clock,
  Duration,
  Effect,
  Option,
  Result,
  Schema,
  type Scope,
} from "effect"
import { type ExecServerAttach } from "#visor/agent/socket-client"
import {
  EXEC_PROCESS_MAX_CHUNK_BYTES,
  ExecProcessProtocolError,
  type ExecOutput,
} from "#visor/agent/process"
import {
  EXEC_PROCESS_PROTOCOL_VERSION,
  EXEC_PROCESS_RESPONSE_PROTOCOL_VERSION,
} from "#visor/agent/protocol"
import * as Base64 from "effect/encoding/Base64"

export const EXEC_SCRIPT_CAPABILITY = "visor.script.v1"
export const EXEC_SCRIPT_MAX_BYTES = 131_072
export const EXEC_SCRIPT_MAX_TIMEOUT_MS = 7_200_000
export const EXEC_SCRIPT_MAX_GRACE_MS = 30_000

const base64Schema = (maximumBytes: number) =>
  Schema.String.check(
    Schema.isPattern(
      /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/u,
    ),
    Schema.isMaxLength(4 * Math.ceil(maximumBytes / 3)),
    Schema.makeFilter((value) => {
      const decoded = Base64.decode(value)
      return Result.isSuccess(decoded) &&
        decoded.success.byteLength <= maximumBytes
        ? undefined
        : `Expected at most ${maximumBytes} base64-encoded bytes.`
    }),
  )

const ScriptSchema = base64Schema(EXEC_SCRIPT_MAX_BYTES).check(
  Schema.isMinLength(4),
  Schema.makeFilter((value) => {
    const decoded = Base64.decode(value)
    return Result.isSuccess(decoded) && !decoded.success.includes(0)
      ? undefined
      : "Exec server scripts cannot contain NUL bytes."
  }),
)
const OutputSchema = base64Schema(EXEC_PROCESS_MAX_CHUNK_BYTES)

const ScriptIdentityFields = {
  protocol: Schema.Literal(EXEC_PROCESS_PROTOCOL_VERSION),
  commandId: RefSchema,
  leaseId: RefSchema,
  epoch: PositiveIntegerSchema,
}

export const ExecScriptRequestSchema = Schema.Union([
  Schema.Struct({
    ...ScriptIdentityFields,
    action: Schema.Literal("script_spawn"),
    processId: RefSchema,
    script: ScriptSchema,
    timeoutMs: Schema.Int.check(
      Schema.isGreaterThanOrEqualTo(1),
      Schema.isLessThanOrEqualTo(EXEC_SCRIPT_MAX_TIMEOUT_MS),
    ),
  }),
  Schema.Struct({
    ...ScriptIdentityFields,
    action: Schema.Literal("script_stop"),
    processId: RefSchema,
  }),
  Schema.Struct({
    ...ScriptIdentityFields,
    action: Schema.Literal("script_quiesce"),
    graceMs: Schema.Int.check(
      Schema.isGreaterThanOrEqualTo(1),
      Schema.isLessThanOrEqualTo(EXEC_SCRIPT_MAX_GRACE_MS),
    ),
  }),
])
export type ExecScriptRequest = Schema.Schema.Type<
  typeof ExecScriptRequestSchema
>

const CountSchema = Schema.Int.check(Schema.isGreaterThanOrEqualTo(0))

export const ExecScriptResponseSchema = Schema.Struct({
  protocol: Schema.Literal(EXEC_PROCESS_RESPONSE_PROTOCOL_VERSION),
  commandId: RefSchema,
  leaseId: RefSchema,
  epoch: PositiveIntegerSchema,
  action: Schema.Literals(["script_spawn", "script_stop", "script_quiesce"]),
  processId: Schema.NullOr(RefSchema),
  state: Schema.Literals(["running", "draining", "exited", "quiesced"]),
  stdout: OutputSchema,
  stderr: OutputSchema,
  exitCode: Schema.NullOr(Schema.Int.check(Schema.isGreaterThanOrEqualTo(-1))),
  timedOut: Schema.Boolean,
  terminated: CountSchema,
  killed: CountSchema,
})
export type ExecScriptResponse = Schema.Schema.Type<
  typeof ExecScriptResponseSchema
>

export type ExecScriptWireValue = Schema.Schema.Type<typeof Schema.Json>

const violation = (message: string) => new ExecProcessProtocolError({ message })

const responseIssue = (
  request: ExecScriptRequest,
  response: ExecScriptResponse,
) => {
  if (
    response.commandId !== request.commandId ||
    response.leaseId !== request.leaseId ||
    response.epoch !== request.epoch ||
    response.action !== request.action
  )
    return "Exec server script response did not match its exact command and fence."
  if (request.action === "script_quiesce")
    return response.state === "quiesced" &&
      response.processId === null &&
      response.exitCode === null
      ? undefined
      : "Exec server script quiesce response is malformed."
  if (response.processId !== request.processId || response.state === "quiesced")
    return "Exec server script response named another section process."
  if ((response.state === "exited") !== (response.exitCode !== null))
    return "Only an exited exec server script carries an exit code."
  if (
    request.action === "script_spawn" &&
    (response.state !== "running" ||
      response.stdout !== "" ||
      response.stderr !== "")
  )
    return "Exec server script spawn did not enter its running state."
  return undefined
}

export const requireExecScriptResponse = (
  request: ExecScriptRequest,
  response: unknown,
) =>
  Schema.decodeUnknownEffect(ExecScriptResponseSchema, {
    onExcessProperty: "error",
  })(response).pipe(
    Effect.mapError(() =>
      violation("Exec server script response violated its bounded protocol."),
    ),
    Effect.flatMap((decoded) => {
      const issue = responseIssue(request, decoded)
      return issue === undefined
        ? Effect.succeed(decoded)
        : Effect.fail(violation(issue))
    }),
  )

const encodeRequest = (value: unknown) =>
  Schema.decodeUnknownEffect(ExecScriptRequestSchema, {
    onExcessProperty: "error",
  })(value).pipe(
    Effect.mapError(() =>
      violation("Exec server script request violated its bounded schema."),
    ),
  )

export type ExecScriptAttach<F = VisorError> = (
  request: ExecServerAttach,
) => Effect.Effect<
  { readonly output: Effect.Effect<ExecOutput, F> },
  F,
  Scope.Scope
>

const SCRIPT_STOP_WAIT = Duration.seconds(10)

export type ExecScriptOutcome = {
  readonly exitCode: number
  readonly timedOut: boolean
}

export const runExecScript = <E, R, E2, R2, F = VisorError>(input: {
  readonly fence: { readonly leaseId: string; readonly epoch: number }
  readonly processId: string
  readonly script: string
  readonly timeoutMs: number
  readonly exchange: (
    request: ExecScriptRequest,
  ) => Effect.Effect<ExecScriptWireValue, E, R>
  readonly attach: ExecScriptAttach<F>
  readonly onOutput: (
    stream: "stdout" | "stderr",
    bytes: Uint8Array,
  ) => Effect.Effect<void, E2, R2>
  readonly hostGraceMs?: number
}) =>
  Effect.gen(function* () {
    const send = (
      fields:
        | {
            readonly action: "script_spawn"
            readonly script: string
            readonly timeoutMs: number
          }
        | { readonly action: "script_stop" },
    ) =>
      Effect.gen(function* () {
        const request = yield* encodeRequest({
          protocol: EXEC_PROCESS_PROTOCOL_VERSION,
          commandId: `${input.processId}:${fields.action}`,
          leaseId: input.fence.leaseId,
          epoch: input.fence.epoch,
          processId: input.processId,
          ...fields,
        })
        return yield* requireExecScriptResponse(
          request,
          yield* input.exchange(request),
        )
      })
    const startedAt = yield* Clock.currentTimeMillis
    const hostDeadline =
      startedAt + input.timeoutMs + (input.hostGraceMs ?? 30_000)
    yield* send({
      action: "script_spawn",
      script: Base64.encode(new TextEncoder().encode(input.script)),
      timeoutMs: input.timeoutMs,
    })
    return yield* Effect.scoped(
      Effect.gen(function* () {
        const attached = yield* input
          .attach({
            protocol: EXEC_PROCESS_PROTOCOL_VERSION,
            commandId: `${input.processId}:attach`,
            leaseId: input.fence.leaseId,
            epoch: input.fence.epoch,
            processId: input.processId,
            action: "attach",
            stdoutOffset: 0,
            stderrOffset: 0,
          })
          .pipe(
            Effect.tapError(() =>
              send({ action: "script_stop" }).pipe(
                Effect.catchCause((cause) =>
                  Effect.logWarning(
                    "A script whose output stream did not open was not stopped cleanly.",
                    { processId: input.processId, cause },
                  ),
                ),
              ),
            ),
          )
        const read = Effect.gen(function* () {
          while (true) {
            const next = yield* attached.output
            if (next.kind === "exit") return next
            yield* input.onOutput(next.kind, next.payload)
          }
        })
        const outcome = (
          exit: Extract<ExecOutput, { readonly kind: "exit" }>,
          stopped: boolean,
        ): ExecScriptOutcome => ({
          exitCode: exit.exitCode ?? -1,
          timedOut: exit.timedOut === true || stopped,
        })
        const left = hostDeadline - (yield* Clock.currentTimeMillis)
        const exited = yield* read.pipe(
          Effect.timeoutOption(Duration.millis(Math.max(0, left))),
        )
        if (Option.isSome(exited)) return outcome(exited.value, false)
        yield* send({ action: "script_stop" })
        const stopped = yield* read.pipe(Effect.timeoutOption(SCRIPT_STOP_WAIT))
        if (Option.isNone(stopped))
          return yield* Effect.fail(
            violation(
              "Exec server script did not exit after its host deadline.",
            ),
          )
        return outcome(stopped.value, true)
      }),
    )
  })

export const quiesceExecScripts = <E, R>(input: {
  readonly fence: { readonly leaseId: string; readonly epoch: number }
  readonly commandId: string
  readonly graceMs: number
  readonly exchange: (
    request: ExecScriptRequest,
  ) => Effect.Effect<ExecScriptWireValue, E, R>
}) =>
  Effect.gen(function* () {
    const request = yield* encodeRequest({
      protocol: EXEC_PROCESS_PROTOCOL_VERSION,
      commandId: input.commandId,
      leaseId: input.fence.leaseId,
      epoch: input.fence.epoch,
      action: "script_quiesce",
      graceMs: input.graceMs,
    })
    const response = yield* requireExecScriptResponse(
      request,
      yield* input.exchange(request),
    )
    return { terminated: response.terminated, killed: response.killed }
  })

export const isExecScriptRequest = (request: {
  readonly action: string
}): boolean =>
  request.action === "script_spawn" ||
  request.action === "script_stop" ||
  request.action === "script_quiesce"
