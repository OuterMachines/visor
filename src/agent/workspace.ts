import { PositiveIntegerSchema, RefSchema } from "#visor/shared/primitives"
import { Effect, Result, Schema } from "effect"
import * as Base64 from "effect/encoding/Base64"
import { EXEC_WORKSPACE_PROTOCOL_VERSION } from "#visor/agent/protocol"

export const EXEC_WORKSPACE_MAX_PAGE_ENTRIES = 128
export const EXEC_WORKSPACE_MAX_BATCH_CHUNKS = 32
export const EXEC_WORKSPACE_MAX_CLASHES = 128
export const EXEC_WORKSPACE_MAX_FRAME_BYTES = 1_048_576
const EXEC_WORKSPACE_FRAME_OVERHEAD_BYTES = 2_048

export const execWorkspaceStreamChunkBytes = (maxFrameBytes: number) =>
  Math.floor((maxFrameBytes - EXEC_WORKSPACE_FRAME_OVERHEAD_BYTES) / 4) * 3

const Digest = Schema.String.check(Schema.isPattern(/^sha256:[a-f0-9]{64}$/u))
const Offset = Schema.Int.check(
  Schema.isGreaterThanOrEqualTo(0),
  Schema.isLessThanOrEqualTo(Number.MAX_SAFE_INTEGER),
)
const LinkTarget = Schema.NonEmptyString.check(
  Schema.isMaxLength(4096),
  Schema.isPattern(/^(?!\/)[^\u0000\\]+$/u),
)
export const ExecWorkspacePathSchema = Schema.NonEmptyString.check(
  Schema.isMaxLength(4096),
  Schema.isPattern(
    /^(?!\/)(?!.*(?:^|\/)\.{1,2}(?:\/|$))(?!.*\/\/)(?!.*\/$)[^\u0000\\]+$/u,
  ),
)
const FolderName = Schema.String.check(
  Schema.isMinLength(1),
  Schema.isMaxLength(64),
  Schema.isPattern(/^[a-z0-9][a-z0-9_-]*$/u),
)
const Mode = Schema.Int.check(
  Schema.isGreaterThanOrEqualTo(0),
  Schema.isLessThanOrEqualTo(0o777),
)
const chunkBytes = (value: string) =>
  (value.length / 4) * 3 -
  (value.endsWith("==") ? 2 : value.endsWith("=") ? 1 : 0)
const maximumStreamChunkBytes = execWorkspaceStreamChunkBytes(
  EXEC_WORKSPACE_MAX_FRAME_BYTES,
)
const Chunk = Schema.String.check(
  Schema.isMaxLength(4 * Math.ceil(maximumStreamChunkBytes / 3)),
  Schema.makeFilter((value) =>
    value.length % 4 === 0
      ? undefined
      : "Exec server workspace frames carry whole four-character base64 groups.",
  ),
  Schema.makeFilter((value) =>
    value.indexOf("\r") === -1 &&
    value.indexOf("\n") === -1 &&
    Result.isSuccess(Base64.decode(value))
      ? undefined
      : "Exec server workspace frames carry base64 text only.",
  ),
)
export const ExecWorkspaceDiskSerialSchema = Schema.String.check(
  Schema.isMinLength(1),
  Schema.isMaxLength(64),
  Schema.isPattern(/^[A-Za-z0-9_.:-]+$/u),
)
const Identity = {
  protocol: Schema.Literal(EXEC_WORKSPACE_PROTOCOL_VERSION),
  commandId: RefSchema,
  leaseId: RefSchema,
  epoch: PositiveIntegerSchema,
  workspaceId: RefSchema,
}

export const ExecWorkspaceOpenFailureReasonSchema = Schema.Literals([
  "it is too large for this VM's free disk",
  "the copy stopped",
  "the Folder was removed",
])

export type ExecWorkspaceOpenFailureReason = Schema.Schema.Type<
  typeof ExecWorkspaceOpenFailureReasonSchema
>

export const ExecWorkspaceEntrySchema = Schema.Union([
  Schema.Struct({
    kind: Schema.Literal("directory"),
    path: ExecWorkspacePathSchema,
    mode: Mode,
  }),
  Schema.Struct({
    kind: Schema.Literal("file"),
    path: ExecWorkspacePathSchema,
    mode: Mode,
    byteLength: Offset,
    contentDigest: Digest,
  }),
  Schema.Struct({
    kind: Schema.Literal("symlink"),
    path: ExecWorkspacePathSchema,
    target: LinkTarget,
  }),
])

export const ExecWorkspaceRequestSchema = Schema.Union([
  Schema.Struct({
    ...Identity,
    action: Schema.Literals(["discard", "pending"]),
  }),
  Schema.Struct({
    ...Identity,
    action: Schema.Literal("fail"),
    reason: ExecWorkspaceOpenFailureReasonSchema,
  }),
  Schema.Struct({
    ...Identity,
    action: Schema.Literal("defer"),
    inputFingerprint: Digest,
  }),
  Schema.Struct({
    ...Identity,
    action: Schema.Literal("prepare"),
    inputFingerprint: Digest,
    within: Schema.optional(RefSchema),
    name: Schema.optional(FolderName),
    reopen: Schema.optional(Schema.Literal(true)),
    takeOver: Schema.optional(Schema.Literal(true)),
    disk: Schema.optional(ExecWorkspaceDiskSerialSchema),
    diskFresh: Schema.optional(Schema.Literal(true)),
  }),
  Schema.Struct({
    ...Identity,
    action: Schema.Literals(["extract", "apply"]),
    offset: Offset,
    data: Chunk,
    final: Schema.Boolean,
  }),
  Schema.Struct({
    ...Identity,
    action: Schema.Literal("room"),
    offset: Offset,
  }),
  Schema.Struct({
    ...Identity,
    action: Schema.Literals(["lacks", "holds"]),
    data: Chunk.check(Schema.isMinLength(4)),
  }),
  Schema.Struct({
    ...Identity,
    action: Schema.Literal("seal"),
    data: Chunk,
  }),
  Schema.Struct({
    ...Identity,
    action: Schema.Literals(["survey", "thaw"]),
  }),
  Schema.Struct({
    ...Identity,
    action: Schema.Literal("letGo"),
    disk: ExecWorkspaceDiskSerialSchema,
  }),
  Schema.Struct({
    ...Identity,
    action: Schema.Literal("archive"),
    offset: Offset,
    acknowledged: Schema.optional(RefSchema),
    since: Schema.optional(RefSchema),
  }),
]).check(
  Schema.makeFilter((request) =>
    request.action !== "prepare" ||
    request.diskFresh === undefined ||
    request.disk !== undefined
      ? undefined
      : "Exec server workspaces make a new disk only when they name one.",
  ),
  Schema.makeFilter((request) =>
    request.action !== "prepare" ||
    (request.within === undefined) === (request.name === undefined)
      ? undefined
      : "Exec server workspaces are put in another workspace under a name, or neither.",
  ),
  Schema.makeFilter((request) =>
    (request.action !== "extract" && request.action !== "apply") ||
    chunkBytes(request.data) > 0 ||
    request.final
      ? undefined
      : "Exec server workspace extraction frames require bytes until the final frame.",
  ),
  Schema.makeFilter((request) =>
    request.action !== "archive" ||
    request.acknowledged === undefined ||
    request.offset === 0
      ? undefined
      : "Exec server workspace captures acknowledge the previous stream only when a new stream starts.",
  ),
  Schema.makeFilter((request) =>
    request.action !== "archive" ||
    request.since === undefined ||
    request.offset === 0
      ? undefined
      : "Exec server workspace captures name the capture they continue only when a new stream starts.",
  ),
)

export type ExecWorkspaceRequest = Schema.Schema.Type<
  typeof ExecWorkspaceRequestSchema
>

export const ExecWorkspaceExtractBatchSchema = Schema.NonEmptyArray(
  ExecWorkspaceRequestSchema,
).check(
  Schema.isMaxLength(EXEC_WORKSPACE_MAX_BATCH_CHUNKS),
  Schema.makeFilter((requests) => {
    const first = requests[0]
    if (first.action !== "extract" && first.action !== "apply")
      return "Workspace batches carry one extraction or change stream."
    let offset = first.offset
    const identities = new Set<string>()
    for (const [index, request] of requests.entries()) {
      if (
        request.action !== first.action ||
        (request.action !== "extract" && request.action !== "apply") ||
        request.leaseId !== first.leaseId ||
        request.epoch !== first.epoch ||
        request.workspaceId !== first.workspaceId ||
        request.offset !== offset ||
        identities.has(request.commandId) ||
        (request.final && index !== requests.length - 1)
      )
        return "Workspace batches require unique commands and contiguous bytes of one fenced stream."
      identities.add(request.commandId)
      offset += chunkBytes(request.data)
    }
    return undefined
  }),
)

export type ExecWorkspaceExtractBatch = Schema.Schema.Type<
  typeof ExecWorkspaceExtractBatchSchema
>

export const ExecWorkspaceResponseSchema = Schema.Struct({
  protocol: Schema.Literal("visor.workspace-response.v1"),
  commandId: RefSchema,
  leaseId: RefSchema,
  epoch: PositiveIntegerSchema,
  workspaceId: RefSchema,
  root: Schema.String.check(
    Schema.isMaxLength(4096),
    Schema.isPattern(
      /^(?:\/(?!\.\.?(?:\/|$))[A-Za-z0-9._-]+)*\/[a-f0-9]{64}(?:\/[a-z0-9][a-z0-9_-]{0,63})?$/u,
    ),
  ),
  rootMode: Schema.optional(Mode),
  availableBytes: Schema.optional(Offset),
  storeRoomBytes: Schema.optional(Offset),
  offset: Offset,
  data: Chunk,
  final: Schema.optional(Schema.Boolean),
  since: Schema.optional(RefSchema),
  entries: Schema.Array(ExecWorkspaceEntrySchema).check(
    Schema.isMaxLength(EXEC_WORKSPACE_MAX_PAGE_ENTRIES),
  ),
  nextCursor: Schema.NullOr(ExecWorkspacePathSchema),
  loadState: Schema.optional(
    Schema.Literals(["deferred", "requested", "ready", "failed", "closed"]),
  ),
  pendingWorkspaces: Schema.optional(
    Schema.Array(RefSchema).check(Schema.isMaxLength(256)),
  ),
  failedWorkspaces: Schema.optional(
    Schema.Array(RefSchema).check(Schema.isMaxLength(256)),
  ),
  clashes: Schema.optional(
    Schema.Array(ExecWorkspacePathSchema).check(
      Schema.isMaxLength(EXEC_WORKSPACE_MAX_CLASHES),
    ),
  ),
})

export type ExecWorkspaceResponse = Schema.Schema.Type<
  typeof ExecWorkspaceResponseSchema
>

export class ExecWorkspaceProtocolError extends Schema.TaggedError<ExecWorkspaceProtocolError>()(
  "ExecWorkspaceProtocolError",
  { message: Schema.String },
) {}

export class ExecWorkspaceStorageInsufficient extends Schema.TaggedError<ExecWorkspaceStorageInsufficient>()(
  "ExecWorkspaceStorageInsufficient",
  {
    code: Schema.Literal("storage_insufficient"),
    message: Schema.String,
    requiredBytes: Schema.Number,
    availableBytes: Schema.Number,
  },
) {}

export const requireExecWorkspaceResponse = (
  request: ExecWorkspaceRequest,
  response: unknown,
) =>
  Schema.decodeUnknownEffect(ExecWorkspaceResponseSchema, {
    onExcessProperty: "error",
  })(response).pipe(
    Effect.mapError(
      () =>
        new ExecWorkspaceProtocolError({
          message:
            "Exec server workspace response violated its bounded protocol.",
        }),
    ),
    Effect.flatMap((decoded) =>
      decoded.commandId === request.commandId &&
      decoded.leaseId === request.leaseId &&
      decoded.epoch === request.epoch &&
      decoded.workspaceId === request.workspaceId
        ? Effect.succeed(decoded)
        : Effect.fail(
            new ExecWorkspaceProtocolError({
              message:
                "Exec server workspace response did not match its exact command, workspace, and fence.",
            }),
          ),
    ),
  )
