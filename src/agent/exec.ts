import { PositiveIntegerSchema, RefSchema } from "#visor/shared/primitives"
import {
  EXEC_RUN_PROTOCOL_VERSION,
  EXEC_RUN_RESPONSE_PROTOCOL_VERSION,
  type ExecServerHostProtocolBoundaryValue,
  type ExecFenceMetadata,
} from "#visor/agent/protocol"
import { Effect, Schema } from "effect"
import * as Base64 from "effect/encoding/Base64"
import * as Hex from "effect/encoding/Hex"

export const EXEC_EXEC_MAX_ARGUMENTS = 64
export const EXEC_EXEC_MAX_ARGUMENT_BYTES = 4_096
export const EXEC_EXEC_MAX_TIMEOUT_MS = 120_000
export const EXEC_EXEC_MAX_OUTPUT_BYTES = 32_768

const strictDecodeOptions = { onExcessProperty: "error" as const }
const textEncoder = new TextEncoder()

const ExecRunArgumentSchema = Schema.String.check(
  Schema.makeFilter((value) =>
    value.includes("\u0000") ||
    textEncoder.encode(value).byteLength > EXEC_EXEC_MAX_ARGUMENT_BYTES
      ? "Exec server exec arguments must be bounded and free of NUL bytes."
      : undefined,
  ),
)

const Base64Schema = Schema.String.check(
  Schema.isPattern(
    /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/u,
  ),
)

export const ExecRunRequestSchema = Schema.Struct({
  protocol: Schema.Literal(EXEC_RUN_PROTOCOL_VERSION),
  commandId: RefSchema,
  leaseId: RefSchema,
  epoch: PositiveIntegerSchema,
  argv: Schema.Array(ExecRunArgumentSchema).check(
    Schema.isMinLength(1),
    Schema.isMaxLength(EXEC_EXEC_MAX_ARGUMENTS),
    Schema.makeFilter((argv) =>
      argv[0] === ""
        ? "Exec server exec requires a named executable."
        : undefined,
    ),
  ),
  timeoutMs: Schema.Int.check(
    Schema.isGreaterThanOrEqualTo(1),
    Schema.isLessThanOrEqualTo(EXEC_EXEC_MAX_TIMEOUT_MS),
  ),
  maxOutputBytes: Schema.Int.check(
    Schema.isGreaterThanOrEqualTo(1),
    Schema.isLessThanOrEqualTo(EXEC_EXEC_MAX_OUTPUT_BYTES),
  ),
})

export type ExecRunRequest = Schema.Schema.Type<typeof ExecRunRequestSchema>

export const ExecRunResponseSchema = Schema.Struct({
  protocol: Schema.Literal(EXEC_RUN_RESPONSE_PROTOCOL_VERSION),
  commandId: RefSchema,
  leaseId: RefSchema,
  epoch: PositiveIntegerSchema,
  disposition: Schema.Literals(["completed", "timed_out"]),
  exitCode: Schema.Int.check(Schema.isGreaterThanOrEqualTo(-1)),
  stdout: Base64Schema,
  stderr: Base64Schema,
  truncated: Schema.Boolean,
})

export type ExecRunResponse = Schema.Schema.Type<typeof ExecRunResponseSchema>

export type ExecRunOutcome = {
  readonly commandId: string
  readonly disposition: "completed" | "timed_out"
  readonly exitCode: number
  readonly stdout: Uint8Array
  readonly stderr: Uint8Array
  readonly truncated: boolean
}

export class ExecRunProtocolError extends Schema.TaggedError<ExecRunProtocolError>()(
  "ExecRunProtocolError",
  {
    code: Schema.Literals([
      "request_refused",
      "response_refused",
      "lease_epoch_mismatch",
      "command_mismatch",
    ]),
    message: Schema.String,
  },
) {}

export const decodeExecRunRequest = (
  boundaryValue: ExecServerHostProtocolBoundaryValue,
) =>
  Schema.decodeUnknownEffect(
    ExecRunRequestSchema,
    strictDecodeOptions,
  )(boundaryValue)

export const decodeExecRunResponse = (
  boundaryValue: ExecServerHostProtocolBoundaryValue,
) =>
  Schema.decodeUnknownEffect(
    ExecRunResponseSchema,
    strictDecodeOptions,
  )(boundaryValue)

export const makeExecRunRequest = (input: {
  readonly fence: ExecFenceMetadata
  readonly commandId: string
  readonly argv: ReadonlyArray<string>
  readonly timeoutMs: number
  readonly maxOutputBytes: number
}): Effect.Effect<ExecRunRequest, ExecRunProtocolError> =>
  decodeExecRunRequest({
    protocol: EXEC_RUN_PROTOCOL_VERSION,
    commandId: input.commandId,
    leaseId: input.fence.leaseId,
    epoch: input.fence.epoch,
    argv: input.argv,
    timeoutMs: input.timeoutMs,
    maxOutputBytes: input.maxOutputBytes,
  }).pipe(
    Effect.mapError(
      () =>
        new ExecRunProtocolError({
          code: "request_refused",
          message: "Exec server exec request was refused by its bounds.",
        }),
    ),
  )

const decodeOutput = (
  value: string,
): Effect.Effect<Uint8Array, ExecRunProtocolError> => {
  const decoded = Base64.decode(value)
  return decoded._tag === "Success"
    ? Effect.succeed(decoded.success)
    : Effect.fail(
        new ExecRunProtocolError({
          code: "response_refused",
          message: "Exec server exec output was not valid base64.",
        }),
      )
}

export const requireExecRunResponse = (input: {
  readonly request: ExecRunRequest
  readonly response: ExecServerHostProtocolBoundaryValue
}): Effect.Effect<ExecRunOutcome, ExecRunProtocolError> =>
  decodeExecRunResponse(input.response).pipe(
    Effect.mapError(
      () =>
        new ExecRunProtocolError({
          code: "response_refused",
          message: "Exec server exec response was refused.",
        }),
    ),
    Effect.flatMap((response) => {
      if (
        response.leaseId !== input.request.leaseId ||
        response.epoch !== input.request.epoch
      ) {
        return Effect.fail(
          new ExecRunProtocolError({
            code: "lease_epoch_mismatch",
            message:
              "Exec server exec response did not echo the committed lease epoch.",
          }),
        )
      }
      if (response.commandId !== input.request.commandId) {
        return Effect.fail(
          new ExecRunProtocolError({
            code: "command_mismatch",
            message:
              "Exec server exec response did not echo the issued command.",
          }),
        )
      }
      return Effect.all({
        stdout: decodeOutput(response.stdout),
        stderr: decodeOutput(response.stderr),
      }).pipe(
        Effect.map(
          ({ stdout, stderr }): ExecRunOutcome => ({
            commandId: response.commandId,
            disposition: response.disposition,
            exitCode: response.exitCode,
            stdout,
            stderr,
            truncated: response.truncated,
          }),
        ),
      )
    }),
  )

const MACOS_GUEST_ENTROPY_RESEED_SCRIPT =
  'open(my $random, ">", "/dev/random") or exit 2; binmode($random); print {$random} pack("H*", $ARGV[0]) or exit 3; close($random) or exit 4;'

export const macosGuestEntropyReseed = (entropyHex: string) => [
  "perl",
  "-e",
  MACOS_GUEST_ENTROPY_RESEED_SCRIPT,
  entropyHex,
]

export const visorInitEntropyReseed = (entropyHex: string) => [
  "/sbin/visor-init",
  "reseed",
  entropyHex,
]

export const makeGuestEntropyReseedRequest = (input: {
  readonly fence: ExecFenceMetadata
  readonly commandId: string
  readonly entropy: Uint8Array
  readonly argv: (entropyHex: string) => ReadonlyArray<string>
}) =>
  makeExecRunRequest({
    fence: input.fence,
    commandId: input.commandId,
    argv: [...input.argv(Hex.encode(input.entropy))],
    timeoutMs: 10_000,
    maxOutputBytes: 1_024,
  })

export const requireGuestEntropyReseeded = (outcome: ExecRunOutcome) =>
  outcome.disposition === "completed" && outcome.exitCode === 0
    ? Effect.void
    : Effect.fail(
        new ExecRunProtocolError({
          code: "response_refused",
          message: `The restored VM did not take fresh entropy (${outcome.disposition}, exit ${String(outcome.exitCode)}).`,
        }),
      )

export const GUEST_ENTROPY_RESEED_TRIES = 3

export const reseedGuestEntropy = <E, R, F, S>(input: {
  readonly fence: ExecFenceMetadata
  readonly commandId: string
  readonly argv: (entropyHex: string) => ReadonlyArray<string>
  readonly entropy: Effect.Effect<Uint8Array, E, R>
  readonly run: (request: ExecRunRequest) => Effect.Effect<ExecRunOutcome, F, S>
}): Effect.Effect<void, E | F | ExecRunProtocolError, R | S> =>
  Effect.gen(function* () {
    for (let tried = 1; ; tried += 1) {
      const request = yield* makeGuestEntropyReseedRequest({
        fence: input.fence,
        commandId:
          tried === 1 ? input.commandId : `${input.commandId}:${String(tried)}`,
        entropy: yield* input.entropy,
        argv: input.argv,
      })
      const outcome = yield* input.run(request)
      if (
        outcome.disposition !== "timed_out" ||
        tried === GUEST_ENTROPY_RESEED_TRIES
      )
        return yield* requireGuestEntropyReseeded(outcome)
    }
  })
