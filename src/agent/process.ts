import { PositiveIntegerSchema, RefSchema } from "#visor/shared/primitives"
import {
  EXEC_PROCESS_PROTOCOL_VERSION,
  EXEC_PROCESS_RESPONSE_PROTOCOL_VERSION,
  type ExecFenceMetadata,
} from "#visor/agent/protocol"
import { Effect, FileSystem, Option, Schema } from "effect"
import * as Base64 from "effect/encoding/Base64"

export const EXEC_PROCESS_MAX_CHUNK_BYTES = 16_384
export const EXEC_PROCESS_MAX_INSTALL_CHUNK_BYTES = 784_896
export const EXEC_PROCESS_MAX_ADMISSION_BYTES = 65_536
export const EXEC_GUEST_ENVIRONMENT = [
  "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
  "HOME=/root",
  "LANG=C.UTF-8",
] as const
export const EXEC_PROCESS_INSTALL_CHUNK_CAPABILITY =
  "visor.process-install-chunk.v1"
export const EXEC_PROCESS_DEADLINE_CAPABILITY = "visor.process-deadline.v1"
export const EXEC_PROCESS_TTY_CAPABILITY = "visor.process-tty.v1"
const base64ChunkSchema = (maximumBytes: number) =>
  Schema.String.check(
    Schema.isPattern(
      /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/u,
    ),
    Schema.isMaxLength(4 * Math.ceil(maximumBytes / 3)),
  )
const ChunkSchema = base64ChunkSchema(EXEC_PROCESS_MAX_CHUNK_BYTES)
const DigestSchema = Schema.String.check(
  Schema.isPattern(/^sha256:[a-f0-9]{64}$/u),
)
const IdentityFields = {
  protocol: Schema.Literal(EXEC_PROCESS_PROTOCOL_VERSION),
  commandId: RefSchema,
  leaseId: RefSchema,
  epoch: PositiveIntegerSchema,
  processId: RefSchema,
}

const OutputOffsetSchema = Schema.Int.check(
  Schema.isGreaterThanOrEqualTo(0),
  Schema.isLessThanOrEqualTo(Number.MAX_SAFE_INTEGER),
)
const AbsolutePathSchema = Schema.String.check(Schema.isPattern(/^\/[^\0]*$/u))
const LaunchTextSchema = Schema.String.check(Schema.isPattern(/^[^\0]*$/u))
const McpServersSchema = Schema.Struct({
  boundary: Schema.Array(LaunchTextSchema).check(Schema.isMaxLength(4_096)),
  packStore: Schema.optional(AbsolutePathSchema),
})
const LaunchFields = {
  mcpServers: Schema.optional(McpServersSchema),
  admission: base64ChunkSchema(EXEC_PROCESS_MAX_ADMISSION_BYTES).check(
    Schema.isMinLength(1),
  ),
  timeoutMs: Schema.Int.check(Schema.isGreaterThanOrEqualTo(1)),
  arguments: Schema.Array(LaunchTextSchema).check(Schema.isMaxLength(4_096)),
  environment: Schema.Array(
    Schema.String.check(Schema.isPattern(/^[^=\0][^=\0]*=[^\0]*$/u)),
  ).check(Schema.isMaxLength(4_096)),
  cwd: AbsolutePathSchema,
  backgroundJobs: Schema.optional(Schema.Literal("kept")),
}

const TerminalSideSchema = Schema.Int.check(
  Schema.isGreaterThanOrEqualTo(1),
  Schema.isLessThanOrEqualTo(65_535),
)
const TerminalSizeFields = {
  columns: TerminalSideSchema,
  rows: TerminalSideSchema,
}
export const ExecProcessTerminalSchema = Schema.Struct({
  ...TerminalSizeFields,
  term: Schema.optional(
    Schema.String.check(Schema.isPattern(/^[A-Za-z0-9._+-]{1,64}$/u)),
  ),
})

export type ExecProcessTerminal = Schema.Schema.Type<
  typeof ExecProcessTerminalSchema
>

const OutputOffsetFields = {
  stdoutOffset: OutputOffsetSchema,
  stderrOffset: OutputOffsetSchema,
}

export const ExecProcessRequestSchema = Schema.Union([
  Schema.Struct({
    ...IdentityFields,
    action: Schema.Literal("install"),
    artifactDigest: DigestSchema,
    offset: Schema.Int.check(
      Schema.isGreaterThanOrEqualTo(0),
      Schema.isLessThanOrEqualTo(536_870_912),
    ),
    data: base64ChunkSchema(EXEC_PROCESS_MAX_INSTALL_CHUNK_BYTES),
    final: Schema.Boolean,
  }),
  Schema.Struct({
    ...IdentityFields,
    action: Schema.Literal("spawn"),
    egressId: Schema.optional(RefSchema),
    artifactDigest: DigestSchema,
    tty: Schema.optional(ExecProcessTerminalSchema),
    ...LaunchFields,
  }),
  Schema.Struct({
    ...IdentityFields,
    action: Schema.Literal("spawn"),
    executable: AbsolutePathSchema,
    commandRules: Schema.optional(
      Schema.Union([
        Schema.Struct({ profile: Schema.NonEmptyString }),
        Schema.Struct({
          readViews: Schema.Array(AbsolutePathSchema),
          writablePaths: Schema.Array(AbsolutePathSchema),
        }),
      ]),
    ),
    commandHost: Schema.optional(Schema.Literal(true)),
    jobEnvironment: Schema.optional(Schema.Literal(true)),
    tty: Schema.optional(ExecProcessTerminalSchema),
    ...LaunchFields,
  }),
  Schema.Struct({
    ...IdentityFields,
    action: Schema.Literal("spawn"),
    imageDefaults: Schema.Literal(true),
    executable: LaunchTextSchema.check(Schema.isMinLength(1)),
    cwd: Schema.optional(AbsolutePathSchema),
    tty: Schema.optional(ExecProcessTerminalSchema),
    arguments: LaunchFields.arguments,
    environment: LaunchFields.environment,
    admission: LaunchFields.admission,
    timeoutMs: LaunchFields.timeoutMs,
    backgroundJobs: LaunchFields.backgroundJobs,
  }),
  Schema.Struct({
    ...IdentityFields,
    action: Schema.Literal("spawn"),
    within: RefSchema,
    egressId: Schema.optional(RefSchema),
    admission: LaunchFields.admission,
    timeoutMs: LaunchFields.timeoutMs,
    arguments: Schema.Array(LaunchTextSchema).check(
      Schema.isMinLength(1),
      Schema.isMaxLength(4_096),
    ),
    environment: LaunchFields.environment,
    cwd: LaunchFields.cwd,
    backgroundJobs: LaunchFields.backgroundJobs,
  }),
  Schema.Struct({
    ...IdentityFields,
    action: Schema.Literal("stop"),
    ...OutputOffsetFields,
  }),
  Schema.Struct({
    ...IdentityFields,
    action: Schema.Literal("attach"),
    ...OutputOffsetFields,
    resume: Schema.optional(Schema.Literal(true)),
    opening: Schema.optional(
      Schema.Int.check(Schema.isGreaterThanOrEqualTo(1)),
    ).annotate({
      description:
        "Counts the reader's openings of this stream: the exec server refuses one at or below the last it took, so an opening the reader gave up on can never take the stream or end the process.",
    }),
  }),
  Schema.Struct({
    ...IdentityFields,
    action: Schema.Literal("resize"),
    ...TerminalSizeFields,
  }),
  Schema.Struct({
    ...IdentityFields,
    action: Schema.Literals(["inspect", "sample", "hand_over"]),
  }),
])

export type ExecProcessRequest = Schema.Schema.Type<
  typeof ExecProcessRequestSchema
>

export const ExecProcessResponseSchema = Schema.Struct({
  protocol: Schema.Literal(EXEC_PROCESS_RESPONSE_PROTOCOL_VERSION),
  commandId: RefSchema,
  leaseId: RefSchema,
  epoch: PositiveIntegerSchema,
  processId: RefSchema,
  state: Schema.Literals(["ready", "running", "draining", "exited"]),
  pid: Schema.NullOr(PositiveIntegerSchema),
  artifactDigest: Schema.NullOr(DigestSchema),
  offset: Schema.Int.check(Schema.isGreaterThanOrEqualTo(0)),
  stdout: ChunkSchema,
  stderr: ChunkSchema,
  stdoutOffset: OutputOffsetSchema,
  stderrOffset: OutputOffsetSchema,
  exitCode: Schema.NullOr(Schema.Int.check(Schema.isGreaterThanOrEqualTo(-1))),
  exitSignal: Schema.optional(Schema.String.check(Schema.isMaxLength(32))),
  holdMs: Schema.optional(Schema.Int.check(Schema.isGreaterThanOrEqualTo(0))),
  rssBytes: Schema.optional(Schema.Int.check(Schema.isGreaterThanOrEqualTo(0))),
  cpuTimeMs: Schema.optional(
    Schema.Int.check(Schema.isGreaterThanOrEqualTo(0)),
  ),
  jobs: Schema.optional(Schema.Boolean),
}).check(
  Schema.makeFilter((response) =>
    (response.state === "exited") === (response.exitCode !== null)
      ? undefined
      : "Only an exited exec server process has a terminal exit code.",
  ),
)

export type ExecProcessResponse = Schema.Schema.Type<
  typeof ExecProcessResponseSchema
>

export class ExecProcessProtocolError extends Schema.TaggedError<ExecProcessProtocolError>()(
  "ExecProcessProtocolError",
  { message: Schema.String },
) {}

const processResponseViolation = () =>
  new ExecProcessProtocolError({
    message: "Exec server process response violated its bounded protocol.",
  })

const bindProcessResponse = (
  request: ExecProcessRequest,
  decoded: ExecProcessResponse,
) => {
  const validOffsets =
    !("stdoutOffset" in request) ||
    (request.action === "attach"
      ? decoded.stdoutOffset >= request.stdoutOffset &&
        decoded.stderrOffset >= request.stderrOffset
      : decoded.stdoutOffset === request.stdoutOffset &&
        decoded.stderrOffset === request.stderrOffset)
  return validOffsets &&
    decoded.commandId === request.commandId &&
    decoded.leaseId === request.leaseId &&
    decoded.epoch === request.epoch &&
    decoded.processId === request.processId
    ? Effect.succeed(decoded)
    : Effect.fail(
        new ExecProcessProtocolError({
          message:
            "Exec server process response did not match its exact command and fence.",
        }),
      )
}

export const requireExecProcessResponse = (
  request: ExecProcessRequest,
  response: unknown,
) =>
  Schema.decodeUnknownEffect(ExecProcessResponseSchema, {
    onExcessProperty: "error",
  })(response).pipe(
    Effect.mapError(processResponseViolation),
    Effect.flatMap((decoded) => bindProcessResponse(request, decoded)),
  )

export type ExecArtifactFile = {
  readonly executablePath: string
  readonly sha256: string
  readonly byteCount: number
}

export type ExecOutput =
  | {
      readonly kind: "stdout" | "stderr"
      readonly payload: Uint8Array
    }
  | {
      readonly kind: "exit"
      readonly exitCode: number | null
      readonly exitSignal?: string
      readonly jobs?: true
      readonly timedOut?: true
    }

export const installExecArtifact = <E>(input: {
  readonly artifact: ExecArtifactFile
  readonly fence: Pick<ExecFenceMetadata, "leaseId" | "epoch">
  readonly processId: string
  readonly chunkBytes: number
  readonly exchange: (
    request: ExecProcessRequest,
  ) => Effect.Effect<Schema.Json, E>
}) =>
  Effect.scoped(
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem
      const chunkBytes = Math.min(
        input.chunkBytes,
        EXEC_PROCESS_MAX_INSTALL_CHUNK_BYTES,
      )
      const { byteCount, sha256: artifactDigest } = input.artifact
      const file = yield* fs.open(input.artifact.executablePath, { flag: "r" })
      let offset = 0
      while (offset < byteCount) {
        const chunk = yield* file.readAlloc(
          Math.min(chunkBytes, byteCount - offset),
        )
        if (Option.isNone(chunk) || chunk.value.byteLength === 0)
          return yield* new ExecProcessProtocolError({
            message: "The artifact ended before its pinned byte count.",
          })
        const request: ExecProcessRequest = {
          protocol: EXEC_PROCESS_PROTOCOL_VERSION,
          commandId: `install:${input.processId}:${String(offset)}`,
          leaseId: input.fence.leaseId,
          epoch: input.fence.epoch,
          processId: input.processId,
          action: "install",
          artifactDigest,
          offset,
          data: Base64.encode(chunk.value),
          final: offset + chunk.value.byteLength === byteCount,
        }
        const installed = yield* input
          .exchange(request)
          .pipe(
            Effect.flatMap((response) =>
              requireExecProcessResponse(request, response),
            ),
          )
        offset += chunk.value.byteLength
        if (installed.offset !== offset || installed.state !== "ready")
          return yield* new ExecProcessProtocolError({
            message:
              "The exec server did not acknowledge the upload at its exact byte offset.",
          })
      }
      return yield* Effect.void
    }),
  )
