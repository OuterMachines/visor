import { Schema } from "effect"
import { FIRECRACKER_FOLDER_SLOTS } from "#visor/firecracker/folder-disk-layout"
import { ExecFenceMetadataSchema } from "#visor/agent/protocol"
import { RefSchema, Sha256Schema } from "#visor/shared/primitives"
import { CellCustodianReferenceSchema } from "#visor/firecracker/cell-custodian"
import {
  FirecrackerVmsConfigSchema,
  VmDiskBytesSchema,
  VmSizeSchema,
  VmStartSchema,
} from "#visor/firecracker/vms"
import { VmLeaseSchema } from "#visor/firecracker/lease"
import { LinuxCellCustodianHostConfigSchema } from "#visor/firecracker/linux-host-adapter"
import { LinuxHostKernelConfigSchema } from "#visor/firecracker/linux-host-kernel"

export const FIRECRACKER_BROKER_LOCATOR_SCHEMA_VERSION =
  "visor.firecracker-broker-locator.v1" as const
export const FIRECRACKER_PRIVILEGED_BROKER_CONFIG_SCHEMA_VERSION =
  "visor.firecracker-broker-config.v1" as const

export const FIRECRACKER_BROKER_PROTOCOL = "visor.firecracker-broker.v28"
export const FIRECRACKER_BROKER_MAX_BYTES = 1_048_576
const canonicalPath = Schema.makeFilter((value: string) =>
  value.split("/").some((part) => part === "." || part === "..")
    ? "Paths must be canonical."
    : undefined,
)
export const FirecrackerPrivatePathSchema = Schema.String.check(
  Schema.isPattern(/^\/(?:[A-Za-z0-9_.-]+\/)*[A-Za-z0-9_.-]+$/u),
  canonicalPath,
)
export const FirecrackerPackageFilePathSchema = Schema.String.check(
  Schema.isPattern(/^\/(?:[A-Za-z0-9_.@+-]+\/)*[A-Za-z0-9_.@+-]+$/u),
  canonicalPath,
)
export const FirecrackerBrokerLocatorSchema = Schema.Struct({
  schemaVersion: Schema.Literal(FIRECRACKER_BROKER_LOCATOR_SCHEMA_VERSION),
  socketPath: FirecrackerPrivatePathSchema,
  credentialPath: FirecrackerPrivatePathSchema,
  gatewayUid: Schema.Int.check(Schema.isGreaterThan(0)),
  releaseRoot: FirecrackerPrivatePathSchema,
  imageManifestSha256: Schema.String.check(
    Schema.isPattern(/^sha256:[a-f0-9]{64}$/u),
  ),
})
export const FirecrackerBrokerConfigurationSchema = Schema.Struct({
  schemaVersion: Schema.Literal(
    FIRECRACKER_PRIVILEGED_BROKER_CONFIG_SCHEMA_VERSION,
  ),
  locator: FirecrackerBrokerLocatorSchema,
  vms: FirecrackerVmsConfigSchema,
  host: LinuxCellCustodianHostConfigSchema,
  kernel: LinuxHostKernelConfigSchema,
  caller: Schema.Json,
})
export type FirecrackerBrokerConfiguration = Schema.Schema.Type<
  typeof FirecrackerBrokerConfigurationSchema
>

const generation = Schema.Int.check(
  Schema.isGreaterThan(0),
  Schema.isLessThanOrEqualTo(Number.MAX_SAFE_INTEGER),
)
const boundVm = Schema.Struct({
  placeId: RefSchema,
  generation,
})
const setupKey = Schema.String.check(Schema.isPattern(/^sha256:[a-f0-9]{64}$/u))
const FirecrackerSetupBuildIdSchema = Schema.String.check(
  Schema.isPattern(/^[a-f0-9]{32}$/u),
)
export const FirecrackerLaunchSetupSchema = Schema.Struct({
  snapshotKey: Schema.NullOr(setupKey),
  setupDigest: setupKey,
  bootSections: Schema.Array(
    Schema.Struct({
      label: Schema.String.check(
        Schema.isMinLength(1),
        Schema.isMaxLength(256),
      ),
      script: Schema.String.check(Schema.isMinLength(1)),
    }),
  ),
})
export type FirecrackerLaunchSetup = Schema.Schema.Type<
  typeof FirecrackerLaunchSetupSchema
>
const FirecrackerAgentFileSchema = Schema.Struct({
  path: FirecrackerPackageFilePathSchema,
  bytes: Schema.Int.check(Schema.isGreaterThan(0)),
})
const DialTokenSchema = Schema.String.check(
  Schema.isPattern(/^[A-Za-z0-9_-]{1,256}$/u),
)
const GatewaySocketPathSchema = Schema.String.check(
  Schema.isPattern(/^\/[^\0]*$/u),
  Schema.isMaxLength(106),
)
export const FirecrackerVmDialSchema = Schema.Struct({
  instanceId: DialTokenSchema,
  credential: Schema.optional(DialTokenSchema),
  handoverSocketPath: Schema.optional(GatewaySocketPathSchema),
  notifySocketPath: Schema.optional(GatewaySocketPathSchema),
})

export const FirecrackerAgentFilesSchema = Schema.Struct({
  runtime: FirecrackerAgentFileSchema,
  execServer: FirecrackerAgentFileSchema,
})
export type FirecrackerAgentFilesRequest = Schema.Schema.Type<
  typeof FirecrackerAgentFilesSchema
>
export const FirecrackerSetupSnapshotSummarySchema = Schema.Struct({
  snapshotRef: setupKey,
  planDigest: setupKey,
  createdAtEpochMs: Schema.Int,
  metadata: Schema.Array(Schema.Json),
  allocatedBytes: Schema.optional(
    Schema.Int.check(Schema.isGreaterThanOrEqualTo(0)),
  ),
})
export const FirecrackerVmListedSchema = Schema.Struct({
  places: Schema.Array(
    Schema.Struct({
      ...boundVm.fields,
      fence: generation,
      spare: Schema.Boolean,
    }),
  ),
})
const NamespaceSchema = Schema.String.check(
  Schema.isMinLength(1),
  Schema.isMaxLength(4096),
)
export const FirecrackerImageIdSchema = Schema.String.check(
  Schema.isPattern(/^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/u),
)
export const FirecrackerImportedImageReferenceSchema = Schema.Struct({
  namespace: NamespaceSchema,
  imageId: FirecrackerImageIdSchema,
  sha256: Sha256Schema,
})
export type FirecrackerImportedImageReference =
  typeof FirecrackerImportedImageReferenceSchema.Type
export const FIRECRACKER_CONSOLE_TAIL_LINES = 40
const leasedVm = Schema.Struct({
  ...boundVm.fields,
  lease: VmLeaseSchema,
})
const FolderSlotSchema = Schema.Int.check(
  Schema.isGreaterThanOrEqualTo(1),
  Schema.isLessThanOrEqualTo(FIRECRACKER_FOLDER_SLOTS),
)
const FolderKeySchema = Schema.String.check(Schema.isPattern(/^[a-f0-9]{64}$/u))
export const FirecrackerFolderDiskAttachedSchema = Schema.Union([
  Schema.Struct({ attached: Schema.Literal(false) }),
  Schema.Struct({
    attached: Schema.Literal("taken"),
    serial: Schema.NullOr(Schema.String),
  }),
  Schema.Struct({
    attached: Schema.Literal(true),
    serial: Schema.String,
    image: Schema.NullOr(
      Schema.Struct({ imageId: Schema.String, label: Schema.String }),
    ),
  }),
])
export const FirecrackerFolderImageSavedSchema = Schema.Union([
  Schema.Struct({ saved: Schema.Literal(false), reason: Schema.String }),
  Schema.Struct({
    saved: Schema.Literal(true),
    imageId: Schema.String,
    allocatedBytes: Schema.Int,
  }),
])
const FirecrackerBrokerOperationSchema = Schema.Union([
  Schema.Struct({
    operation: Schema.Literal("snapshot_get"),
    key: setupKey,
  }),
  Schema.Struct({
    operation: Schema.Literal("snapshot_begin"),
    buildId: FirecrackerSetupBuildIdSchema,
    deadlineEpochMs: Schema.Int,
    prebuild: Schema.Boolean,
    runtimeSha256: Sha256Schema,
    execServerSha256: Sha256Schema,
    agentFiles: FirecrackerAgentFilesSchema,
    dial: FirecrackerVmDialSchema,
    uplink: Schema.optional(Schema.Literal(false)),
    image: Schema.optional(FirecrackerImportedImageReferenceSchema),
  }),
  Schema.Struct({
    operation: Schema.Literal("build_network"),
    buildId: FirecrackerSetupBuildIdSchema,
    lease: VmLeaseSchema,
    socketPath: FirecrackerPrivatePathSchema,
  }),
  Schema.Struct({
    operation: Schema.Literal("snapshot_commit"),
    buildId: FirecrackerSetupBuildIdSchema,
    key: setupKey,
    namespace: NamespaceSchema,
    planDigest: setupKey,
    metadata: Schema.Array(Schema.Json),
  }),
  Schema.Struct({
    operation: Schema.Literal("snapshot_abort"),
    buildId: FirecrackerSetupBuildIdSchema,
  }),
  Schema.Struct({ operation: Schema.Literal("host_check") }),
  Schema.Struct({
    operation: Schema.Literal("readonly_disk_ensure"),
    runtimeSha256: Sha256Schema,
    execServerSha256: Sha256Schema,
    agentFiles: FirecrackerAgentFilesSchema,
  }),
  Schema.Struct({
    operation: Schema.Literal("vm_create"),
    ...boundVm.fields,
    fence: generation,
    namespace: NamespaceSchema,
    size: Schema.optional(VmSizeSchema),
    diskBytes: Schema.optional(VmDiskBytesSchema),
    setup: Schema.optional(FirecrackerLaunchSetupSchema),
    runtimeSha256: Sha256Schema,
    execServerSha256: Sha256Schema,
    agentFiles: FirecrackerAgentFilesSchema,
    spare: Schema.optional(Schema.Literal(true)),
    dial: FirecrackerVmDialSchema,
    image: Schema.optional(FirecrackerImportedImageReferenceSchema),
  }),
  Schema.Struct({
    operation: Schema.Literal("image_add"),
    namespace: NamespaceSchema,
    imageId: FirecrackerImageIdSchema,
    disk: Schema.Struct({
      path: FirecrackerPrivatePathSchema,
      sha256: Sha256Schema,
      bytes: Schema.Int.check(Schema.isGreaterThan(0)),
    }),
  }),
  Schema.Struct({
    operation: Schema.Literal("image_remove"),
    namespace: NamespaceSchema,
    imageId: FirecrackerImageIdSchema,
  }),
  Schema.Struct({
    operation: Schema.Literal("vm_console"),
    ...leasedVm.fields,
  }),
  Schema.Struct({
    operation: Schema.Literal("vm_save"),
    ...leasedVm.fields,
    wait: Schema.optional(Schema.Literal(true)),
  }),
  Schema.Struct({
    operation: Schema.Literal("vm_pause"),
    ...leasedVm.fields,
  }),
  Schema.Struct({
    operation: Schema.Literal("vm_resume"),
    ...leasedVm.fields,
  }),
  Schema.Struct({
    operation: Schema.Literal("save_remove"),
    key: setupKey,
  }),
  Schema.Struct({
    operation: Schema.Literal("save_get"),
    key: setupKey,
  }),
  Schema.Struct({
    operation: Schema.Literal("vm_claim"),
    ...leasedVm.fields,
    namespace: NamespaceSchema,
  }),
  Schema.Struct({
    operation: Schema.Literal("vm_sample"),
    ...leasedVm.fields,
  }),
  Schema.Struct({
    operation: Schema.Literal("lease_renew"),
    ...leasedVm.fields,
  }),
  Schema.Struct({
    operation: Schema.Literal("lease_transfer"),
    ...leasedVm.fields,
  }),
  Schema.Struct({
    operation: Schema.Literal("vm_network"),
    ...leasedVm.fields,
    socketPath: FirecrackerPrivatePathSchema,
  }),
  Schema.Struct({
    operation: Schema.Literal("vm_delete"),
    reference: CellCustodianReferenceSchema,
    lease: Schema.optional(VmLeaseSchema),
  }),
  Schema.Struct({ operation: Schema.Literal("vm_list") }),
  Schema.Struct({
    operation: Schema.Literal("disk_attach"),
    ...leasedVm.fields,
    slot: FolderSlotSchema,
    folderKey: FolderKeySchema,
    want: Schema.Literals(["image", "image_or_fresh", "fresh"]),
  }),
  Schema.Struct({
    operation: Schema.Literal("disk_detach"),
    ...leasedVm.fields,
    slot: FolderSlotSchema,
  }),
  Schema.Struct({
    operation: Schema.Literal("disk_save"),
    ...leasedVm.fields,
    slot: FolderSlotSchema,
    folderKey: FolderKeySchema,
    label: Schema.String.check(Schema.isMaxLength(16_384)),
  }),
])
export const FirecrackerBrokerRequestSchema = Schema.Struct({
  protocol: Schema.Literal(FIRECRACKER_BROKER_PROTOCOL),
  requestId: Schema.String.check(Schema.isPattern(/^[a-f0-9]{32}$/u)),
  credential: Schema.String.check(Schema.isPattern(/^[a-f0-9]{64}$/u)),
  issuedAtEpochMs: Schema.Int,
  deadlineEpochMs: Schema.Int,
  operation: FirecrackerBrokerOperationSchema,
})
export type FirecrackerBrokerRequest = Schema.Schema.Type<
  typeof FirecrackerBrokerRequestSchema
>
export const FIRECRACKER_BROKER_REQUEST_LIFETIME_MS = 60_000
export const FIRECRACKER_SETTLED_CELL_HOLD_MS =
  2 * FIRECRACKER_BROKER_REQUEST_LIFETIME_MS
export const FIRECRACKER_VM_LEASE_MS = 120_000
export const FIRECRACKER_DIAL_LEASE_MS = 16 * 60_000

export const FirecrackerBootFailureSchema = Schema.Struct({
  label: Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(256)),
  exitCode: Schema.NullOr(Schema.Int),
  timedOut: Schema.Boolean,
})
export type FirecrackerBootFailure = Schema.Schema.Type<
  typeof FirecrackerBootFailureSchema
>

export const FirecrackerVmOpenedSchema = Schema.Struct({
  generation,
  fence: generation,
  environmentDigest: Sha256Schema,
  start: VmStartSchema,
  execFence: ExecFenceMetadataSchema,
  lease: VmLeaseSchema,
  vmProcessId: Schema.optional(Schema.Int.check(Schema.isGreaterThan(0))),
})
export const FirecrackerVmSavedSchema = Schema.Struct({
  saved: Schema.Literal(true),
  key: Schema.optional(setupKey),
  allocatedBytes: Schema.optional(
    Schema.Int.check(Schema.isGreaterThanOrEqualTo(0)),
  ),
})
export const FirecrackerSaveRemovedSchema = Schema.Struct({
  removed: Schema.Boolean,
})
export const FirecrackerImageAddedSchema = Schema.Struct({
  added: Schema.Boolean,
  allocatedBytes: Schema.Int.check(Schema.isGreaterThanOrEqualTo(0)),
})
export const FirecrackerImageRemovedSchema = Schema.Struct({
  removed: Schema.Boolean,
})
export const FirecrackerVmConsoleSchema = Schema.Struct({
  running: Schema.Boolean,
  lines: Schema.Array(Schema.String.check(Schema.isMaxLength(4096))).check(
    Schema.isMaxLength(FIRECRACKER_CONSOLE_TAIL_LINES),
  ),
})
export const FirecrackerSaveKeptSchema = Schema.Struct({
  kept: Schema.Boolean,
})
export const FirecrackerLeaseTransferredSchema = Schema.Struct({
  lease: VmLeaseSchema,
})
export const FirecrackerSnapshotBegunSchema = Schema.Struct({
  buildId: FirecrackerSetupBuildIdSchema,
  lease: VmLeaseSchema,
  execFence: ExecFenceMetadataSchema,
  vmProcessId: Schema.optional(Schema.Int.check(Schema.isGreaterThan(0))),
})
export const FirecrackerBrokerProtocolEnvelopeSchema = Schema.Struct({
  protocol: Schema.String,
})
export const FirecrackerBrokerResponseSchema = Schema.Struct({
  protocol: Schema.Literal(FIRECRACKER_BROKER_PROTOCOL),
  requestId: Schema.String,
  result: Schema.Union([
    Schema.Struct({ status: Schema.Literal("accepted"), value: Schema.Json }),
    Schema.Struct({
      status: Schema.Literal("refused"),
      code: Schema.String.check(Schema.isMaxLength(128)),
      message: Schema.optional(Schema.String.check(Schema.isMaxLength(1024))),
      bootFailure: Schema.optional(FirecrackerBootFailureSchema),
    }),
  ]),
})
export const FirecrackerBrokerPeerRequestSchema = Schema.Struct({
  peerUid: Schema.Int.check(Schema.isGreaterThan(0)),
  peerPid: Schema.Int.check(Schema.isGreaterThan(0)),
  request: FirecrackerBrokerRequestSchema,
})
export class FirecrackerPrivilegedBrokerError extends Schema.TaggedError<FirecrackerPrivilegedBrokerError>()(
  "FirecrackerPrivilegedBrokerError",
  {
    code: Schema.String,
    message: Schema.String,
    detail: Schema.optional(Schema.String),
    bootFailure: Schema.optional(FirecrackerBootFailureSchema),
  },
) {}
