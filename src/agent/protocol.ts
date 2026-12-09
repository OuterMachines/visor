import { Clock, Duration, Effect, Predicate, Result, Schema } from "effect"
import {
  PositiveIntegerSchema,
  RefSchema,
  Sha256Schema,
} from "#visor/shared/primitives"
import {
  type VisorError,
  visorError,
  type VisorFailure,
} from "#visor/shared/errors"

export const EXEC_PROCESS_PROTOCOL_VERSION = "visor.process.v1" as const
export const EXEC_COMMAND_PROTOCOL_VERSION = "visor.command.v1" as const
export const EXEC_FENCE_PROTOCOL_VERSION = "visor.fence.v1" as const
export const EXEC_WORKSPACE_PROTOCOL_VERSION = "visor.workspace.v1" as const
export const EXEC_PROCESS_RESPONSE_PROTOCOL_VERSION =
  "visor.process-response.v1" as const
export const EXEC_RUN_PROTOCOL_VERSION = "visor.exec.v1" as const
export const EXEC_RESPONSE_PROTOCOL_VERSION = "visor.response.v1" as const
export const EXEC_RUN_RESPONSE_PROTOCOL_VERSION =
  "visor.exec-response.v1" as const

const strictDecodeOptions = { onExcessProperty: "error" as const }

export type ExecServerHostProtocolBoundaryValue = Schema.Schema.Type<
  typeof Schema.Unknown
>

export const ExecFenceMetadataSchema = Schema.Struct({
  protocol: Schema.Literal(EXEC_FENCE_PROTOCOL_VERSION),
  leaseId: RefSchema,
  epoch: PositiveIntegerSchema,
  tokenHash: Sha256Schema,
})

export type ExecFenceMetadata = Schema.Schema.Type<
  typeof ExecFenceMetadataSchema
>

export const ExecServerCommandSchema = Schema.Struct({
  protocol: Schema.Literal(EXEC_COMMAND_PROTOCOL_VERSION),
  commandId: RefSchema,
  action: Schema.Literals([
    "admit",
    "wake",
    "launch_attempt",
    "quiesce",
    "sample",
    "release",
    "verify_runtime",
  ]),
  leaseId: RefSchema,
  epoch: PositiveIntegerSchema,
  hostTimeUnixMs: Schema.optional(
    Schema.Int.check(Schema.isGreaterThanOrEqualTo(0)),
  ),
})

export type ExecServerCommand = Schema.Schema.Type<
  typeof ExecServerCommandSchema
>

export const ExecServerResponseSchema = Schema.Struct({
  protocol: Schema.Literal(EXEC_RESPONSE_PROTOCOL_VERSION),
  commandId: RefSchema,
  leaseId: RefSchema,
  epoch: PositiveIntegerSchema,
  disposition: Schema.Literal("accepted"),
  execServerDigest: Schema.optional(Sha256Schema),
})

export type ExecServerResponse = Schema.Schema.Type<
  typeof ExecServerResponseSchema
>

export class ExecServerHostProtocolError extends Schema.TaggedError<ExecServerHostProtocolError>()(
  "ExecServerHostProtocolError",
  {
    code: Schema.Literals(["schema_refused", "lease_epoch_mismatch"]),
    message: Schema.String,
  },
) {}

export const decodeExecFenceMetadata = (
  boundaryValue: ExecServerHostProtocolBoundaryValue,
) =>
  Schema.decodeUnknownEffect(
    ExecFenceMetadataSchema,
    strictDecodeOptions,
  )(boundaryValue)

export const decodeExecServerCommand = (
  boundaryValue: ExecServerHostProtocolBoundaryValue,
) =>
  Schema.decodeUnknownEffect(
    ExecServerCommandSchema,
    strictDecodeOptions,
  )(boundaryValue)

export const decodeExecServerResponse = (
  boundaryValue: ExecServerHostProtocolBoundaryValue,
) =>
  Schema.decodeUnknownEffect(
    ExecServerResponseSchema,
    strictDecodeOptions,
  )(boundaryValue)

export const requireExecServerResponseCurrentness = (input: {
  readonly expectedFence: ExecFenceMetadata
  readonly response: ExecServerHostProtocolBoundaryValue
}): Effect.Effect<ExecServerResponse, ExecServerHostProtocolError> =>
  decodeExecServerResponse(input.response).pipe(
    Effect.mapError(
      () =>
        new ExecServerHostProtocolError({
          code: "schema_refused",
          message: "Exec server response was refused.",
        }),
    ),
    Effect.flatMap((response) =>
      response.leaseId === input.expectedFence.leaseId &&
      response.epoch === input.expectedFence.epoch
        ? Effect.succeed(response)
        : Effect.fail(
            new ExecServerHostProtocolError({
              code: "lease_epoch_mismatch",
              message:
                "Exec server response did not echo the committed lease epoch.",
            }),
          ),
    ),
  )

export const ExecRefusalSchema = Schema.Struct({
  protocol: Schema.Literal("visor.refusal.v1"),
  commandId: Schema.optional(Schema.String),
  code: Schema.String,
  reason: Schema.String,
})

export type ExecRefusal = typeof ExecRefusalSchema.Type

export const execServerRefusal = Schema.decodeUnknownOption(ExecRefusalSchema)

export const execRefusalMessage = (action: string, refusal: ExecRefusal) =>
  refusal.reason === refusal.code
    ? `The exec server refused ${action} (${refusal.code}).`
    : `The exec server refused ${action}: ${refusal.reason} (${refusal.code}).`

export const EXEC_SERVER_REQUESTS_AT_ONCE = 32
export const EXEC_SERVER_STREAMS_AT_ONCE = 256
const EXEC_CAPACITY_HOLD_MS = 60_000
const EXEC_CAPACITY_PAUSE = Duration.millis(250)

export const execRefusalUnstarted = (refusal: ExecRefusal) =>
  refusal.code === "start_unanswered"

export const execRefusalAtCapacity = (refusal: ExecRefusal) =>
  refusal.code === "capacity_refused"

export const execAtCapacity = (action: string) =>
  visorError({
    code: "resource_exhausted",
    retryable: true,
    message: `The exec server refused ${action}: it already held its ${String(EXEC_SERVER_REQUESTS_AT_ONCE)} requests or ${String(EXEC_SERVER_STREAMS_AT_ONCE)} running commands at once (capacity_refused).`,
  })

export const execCapacityGaveUp = (cause: VisorFailure) =>
  visorError({
    code: "resource_exhausted",
    message: `${cause.message.replace(/\.$/u, "")}, and still did after ${String(EXEC_CAPACITY_HOLD_MS / 1000)} seconds of trying again, so this call did not run. The commands already running there go on.`,
    cause,
  })

export const atExecCapacity = (cause: unknown): cause is VisorFailure =>
  Predicate.hasProperty(cause, "code") &&
  cause.code === "resource_exhausted" &&
  Predicate.hasProperty(cause, "retryable") &&
  cause.retryable === true &&
  Predicate.hasProperty(cause, "message") &&
  Predicate.isString(cause.message)

export const retryAtExecCapacity = <A, E, R>(
  attempt: Effect.Effect<A, E, R>,
): Effect.Effect<A, E | VisorError, R> =>
  Effect.gen(function* () {
    const until = (yield* Clock.currentTimeMillis) + EXEC_CAPACITY_HOLD_MS
    while (true) {
      const tried = yield* Effect.result(attempt)
      if (Result.isSuccess(tried)) return tried.success
      const cause = tried.failure
      if (!atExecCapacity(cause)) return yield* Effect.fail(cause)
      if ((yield* Clock.currentTimeMillis) >= until)
        return yield* execCapacityGaveUp(cause)
      yield* Effect.sleep(EXEC_CAPACITY_PAUSE)
    }
  })

export const decodeExecServerBoundaryCommand = (
  boundaryValue: ExecServerHostProtocolBoundaryValue,
) => decodeExecServerCommand(boundaryValue)
