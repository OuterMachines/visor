import { Schema } from "effect"

const PositiveInt = Schema.Int.check(Schema.isGreaterThanOrEqualTo(1))
const NonNegativeInt = Schema.Int.check(Schema.isGreaterThanOrEqualTo(0))
const AbsolutePath = Schema.String.check(
  Schema.isPattern(/^\/(?!.*\0).{0,4095}$/u),
)
const Name = Schema.String.check(
  Schema.isPattern(/^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/u),
)
const Id = (prefix: string) =>
  Schema.String.check(
    Schema.isPattern(new RegExp(`^${prefix}_[a-z2-7]{26}$`, "u")),
  )

export const VmIdSchema = Id("vm")
export const ImageIdSchema = Id("img")
export const SnapshotIdSchema = Id("snap")
export const SaveIdSchema = Id("save")
export const BuildIdSchema = Id("build")
export const NameSchema = Name
export const NamespaceSchema = Name
export const DEFAULT_NAMESPACE = "default"

export const HypervisorSchema = Schema.Literals(["apple", "firecracker"])
export type Hypervisor = typeof HypervisorSchema.Type

export const ErrorCodeSchema = Schema.Literals([
  "transport_failed",
  "validation_failed",
  "resource_exhausted",
  "shutdown",
  "provider_unavailable",
  "not_found",
  "lease_refused",
  "conflict",
])

export const ErrorBodySchema = Schema.Struct({
  error: Schema.Struct({
    code: ErrorCodeSchema,
    message: Schema.String,
    retryable: Schema.Boolean,
  }),
})

export const LeaseSchema = Schema.Struct({
  leaseId: Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(256)),
  epoch: PositiveInt,
  token: Schema.String.check(Schema.isPattern(/^[A-Za-z0-9_-]{43}$/u)),
  expiresAtEpochMs: Schema.optional(NonNegativeInt),
})
export type Lease = typeof LeaseSchema.Type

export const NetworkSchema = Schema.Union([
  Schema.Struct({ mode: Schema.Literal("none") }),
  Schema.Struct({ mode: Schema.Literal("proxy"), address: Schema.String }),
  Schema.Struct({
    mode: Schema.Literal("swap"),
    upstream: Schema.optional(Schema.String),
    prefix: Schema.optional(
      Schema.String.check(Schema.isPattern(/^[a-z][a-z0-9]{2,31}$/u)),
    ),
  }),
])
export type Network = typeof NetworkSchema.Type

export const SnapshotNetworkSchema = Schema.Union([
  Schema.Struct({ mode: Schema.Literal("nat") }),
  Schema.Struct({
    mode: Schema.Literal("swap"),
    upstream: Schema.optional(Schema.String),
  }),
])
export type SnapshotNetwork = typeof SnapshotNetworkSchema.Type

export const VmNetworkSchema = Schema.Union([
  ...NetworkSchema.members,
  Schema.Struct({ mode: Schema.Literal("nat") }),
])
export type VmNetwork = typeof VmNetworkSchema.Type

export const FolderSchema = Schema.Struct({
  host: AbsolutePath,
  guest: AbsolutePath,
  readOnly: Schema.optional(Schema.Boolean),
})
export type Folder = typeof FolderSchema.Type

export const FolderInfoSchema = Schema.Struct({
  host: AbsolutePath,
  guest: AbsolutePath,
  readOnly: Schema.Boolean,
  mode: Schema.Literals(["share", "disk"]),
})
export type FolderInfo = typeof FolderInfoSchema.Type

export const ReadOnlyDiskSchema = Schema.Struct({
  path: AbsolutePath,
  name: Name,
})
export type ReadOnlyDisk = typeof ReadOnlyDiskSchema.Type

export const GuestPlatformSchema = Schema.Literals(["linux", "macos"])
export type GuestPlatform = typeof GuestPlatformSchema.Type

export const RecipeSchema = Schema.Literals(["ubuntu-24.04", "macos"])
export type Recipe = typeof RecipeSchema.Type
export const ArchitectureSchema = Schema.Literals(["arm64", "x64"])
export type Architecture = typeof ArchitectureSchema.Type

export const ImageInfoSchema = Schema.Struct({
  id: ImageIdSchema,
  name: Schema.String,
  source: Schema.String,
  sourceDigest: Schema.optional(Schema.String),
  recipe: Schema.optional(RecipeSchema),
  platform: Schema.optional(GuestPlatformSchema),
  architecture: ArchitectureSchema,
  hypervisor: HypervisorSchema,
  digest: Schema.String,
  bytes: NonNegativeInt,
  createdAt: Schema.String,
})
export type ImageInfo = typeof ImageInfoSchema.Type

export const ImageBuildInputSchema = Schema.Struct({
  recipe: RecipeSchema,
  architecture: Schema.optional(ArchitectureSchema),
  ipsw: Schema.optional(AbsolutePath),
})
export type ImageBuildInput = typeof ImageBuildInputSchema.Type

export const ImageImportInputSchema = Schema.Struct({
  source: Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(4_096)),
  name: Schema.optional(Name),
})
export type ImageImportInput = typeof ImageImportInputSchema.Type

export const HostCheckSchema = Schema.Struct({
  hypervisor: HypervisorSchema,
  ready: Schema.Boolean,
  problems: Schema.Array(Schema.String),
  architecture: ArchitectureSchema,
  cpus: PositiveInt,
  memoryBytes: NonNegativeInt,
  maxVms: NonNegativeInt,
  installed: Schema.Struct({
    helper: Schema.Boolean,
    images: Schema.Array(ImageInfoSchema),
  }),
})
export type HostCheck = typeof HostCheckSchema.Type

export const VmStateSchema = Schema.Literals(["running", "paused", "stopped"])
export type VmState = typeof VmStateSchema.Type

export const VmInfoSchema = Schema.Struct({
  id: VmIdSchema,
  name: Schema.optional(Name),
  namespace: Name,
  hypervisor: HypervisorSchema,
  platform: Schema.optional(GuestPlatformSchema),
  image: ImageIdSchema,
  snapshot: Schema.optional(SnapshotIdSchema),
  save: Schema.optional(SaveIdSchema),
  state: VmStateSchema,
  cpus: PositiveInt,
  memoryMiB: PositiveInt,
  diskGiB: PositiveInt,
  network: VmNetworkSchema,
  folders: Schema.Array(FolderInfoSchema),
  leaseId: Schema.String,
  leaseEpoch: PositiveInt,
  createdAt: Schema.String,
  expiresAt: Schema.optional(Schema.String),
})
export type VmInfo = typeof VmInfoSchema.Type

export const VmCreateInputSchema = Schema.Struct({
  image: Schema.optional(Schema.String),
  snapshot: Schema.optional(Schema.String),
  name: Schema.optional(Name),
  namespace: Schema.optional(Name),
  cpus: Schema.optional(PositiveInt),
  memoryMiB: Schema.optional(PositiveInt),
  diskGiB: Schema.optional(PositiveInt),
  network: Schema.optional(NetworkSchema),
  folders: Schema.optional(Schema.Array(FolderSchema)),
  readOnlyDisks: Schema.optional(Schema.Array(ReadOnlyDiskSchema)),
  ttlMs: Schema.optional(PositiveInt),
})
export type VmCreateInput = typeof VmCreateInputSchema.Type

export const VmLeasedSchema = Schema.Struct({
  vm: VmInfoSchema,
  lease: LeaseSchema,
})
export type VmLeased = typeof VmLeasedSchema.Type

export const VmListInputSchema = Schema.Struct({
  namespace: Schema.optional(Name),
})

export const VmStatsSchema = Schema.Struct({
  vm: VmIdSchema,
  state: VmStateSchema,
  cpus: PositiveInt,
  memoryBytes: NonNegativeInt,
  diskBytes: NonNegativeInt,
  diskAllocatedBytes: NonNegativeInt,
  network: Schema.Literals(["none", "proxy", "swap", "nat"]),
  agentConnected: Schema.Boolean,
})
export type VmStats = typeof VmStatsSchema.Type

export const SaveInfoSchema = Schema.Struct({
  id: SaveIdSchema,
  name: Schema.optional(Name),
  namespace: Name,
  vm: VmIdSchema,
  image: ImageIdSchema,
  snapshot: Schema.optional(SnapshotIdSchema),
  hypervisor: HypervisorSchema,
  cpus: PositiveInt,
  memoryMiB: PositiveInt,
  diskGiB: PositiveInt,
  network: NetworkSchema,
  bytes: NonNegativeInt,
  createdAt: Schema.String,
})
export type SaveInfo = typeof SaveInfoSchema.Type

export const VmSaveInputSchema = Schema.Struct({ name: Schema.optional(Name) })

export const VmRestoreInputSchema = Schema.Struct({
  save: Schema.String,
  name: Schema.optional(Name),
  namespace: Schema.optional(Name),
  folders: Schema.optional(Schema.Array(FolderSchema)),
  network: Schema.optional(NetworkSchema),
  ttlMs: Schema.optional(PositiveInt),
})
export type VmRestoreInput = typeof VmRestoreInputSchema.Type

export const VmForkInputSchema = Schema.Struct({
  save: Schema.String,
  count: PositiveInt.check(Schema.isLessThanOrEqualTo(16)),
  namespace: Schema.optional(Name),
  folders: Schema.optional(Schema.Array(FolderSchema)),
  network: Schema.optional(NetworkSchema),
  ttlMs: Schema.optional(PositiveInt),
})
export type VmForkInput = typeof VmForkInputSchema.Type

export const LeaseRenewInputSchema = Schema.Struct({
  expiresAtEpochMs: NonNegativeInt,
})

export const SnapshotInfoSchema = Schema.Struct({
  id: SnapshotIdSchema,
  name: Schema.optional(Name),
  namespace: Name,
  image: ImageIdSchema,
  hypervisor: HypervisorSchema,
  secrets: Schema.Array(
    Schema.Struct({
      placeholder: Schema.String,
      site: Schema.String,
      paths: Schema.Array(Schema.String),
      methods: Schema.Array(Schema.String),
    }),
  ),
  bytes: NonNegativeInt,
  createdAt: Schema.String,
})
export type SnapshotInfo = typeof SnapshotInfoSchema.Type

export const SnapshotBeginInputSchema = Schema.Struct({
  image: Schema.String,
  network: SnapshotNetworkSchema,
  name: Schema.optional(Name),
  namespace: Schema.optional(Name),
  cpus: Schema.optional(PositiveInt),
  memoryMiB: Schema.optional(PositiveInt),
  diskGiB: Schema.optional(PositiveInt),
})
export type SnapshotBeginInput = typeof SnapshotBeginInputSchema.Type

export const SnapshotBegunSchema = Schema.Struct({
  vm: VmInfoSchema,
  lease: LeaseSchema,
  buildId: BuildIdSchema,
})
export type SnapshotBegun = typeof SnapshotBegunSchema.Type

export const SpareKeepInputSchema = Schema.Struct({
  image: Schema.optional(Schema.String),
  snapshot: Schema.optional(Schema.String),
  count: NonNegativeInt.check(Schema.isLessThanOrEqualTo(8)),
  namespace: Schema.optional(Name),
})
export type SpareKeepInput = typeof SpareKeepInputSchema.Type

export const SpareClaimInputSchema = Schema.Struct({
  image: Schema.optional(Schema.String),
  snapshot: Schema.optional(Schema.String),
  name: Schema.optional(Name),
  namespace: Schema.optional(Name),
})
export type SpareClaimInput = typeof SpareClaimInputSchema.Type

export const SecretAddInputSchema = Schema.Struct({
  site: Schema.String.check(Schema.isMinLength(1)),
  value: Schema.String.check(Schema.isMinLength(1)),
  paths: Schema.optional(Schema.Array(Schema.String)),
  methods: Schema.optional(Schema.Array(Schema.String)),
  placeholder: Schema.optional(Schema.String),
})
export type SecretAddInput = typeof SecretAddInputSchema.Type

export const SecretAddedSchema = Schema.Struct({ placeholder: Schema.String })

export const SecretInfoSchema = Schema.Struct({
  placeholder: Schema.String,
  site: Schema.String,
  paths: Schema.Array(Schema.String),
  methods: Schema.Array(Schema.String),
  bound: Schema.Boolean,
})
export type SecretInfo = typeof SecretInfoSchema.Type

export const EnvironmentSchema = Schema.Record(Schema.String, Schema.String)

export const ExecInputSchema = Schema.Struct({
  argv: Schema.Array(Schema.String).check(Schema.isMinLength(1)),
  env: Schema.optional(EnvironmentSchema),
  cwd: Schema.optional(AbsolutePath),
  stdin: Schema.optional(Schema.Uint8ArrayFromBase64),
  timeoutMs: Schema.optional(PositiveInt),
})
export type ExecInput = typeof ExecInputSchema.Type

export const ExitSchema = Schema.Struct({
  exitCode: Schema.NullOr(Schema.Int),
  signal: Schema.optional(Schema.String),
})
export type Exit = typeof ExitSchema.Type

export const ExecResultSchema = Schema.Struct({
  exitCode: Schema.NullOr(Schema.Int),
  signal: Schema.optional(Schema.String),
  stdout: Schema.Uint8ArrayFromBase64,
  stderr: Schema.Uint8ArrayFromBase64,
  timedOut: Schema.optional(Schema.Boolean),
})
export type ExecResult = typeof ExecResultSchema.Type

export const TerminalSizeSchema = Schema.Struct({
  columns: PositiveInt.check(Schema.isLessThanOrEqualTo(1_000)),
  rows: PositiveInt.check(Schema.isLessThanOrEqualTo(1_000)),
  term: Schema.optional(Schema.String),
})

export const SpawnInputSchema = Schema.Struct({
  argv: Schema.Array(Schema.String).check(Schema.isMinLength(1)),
  env: Schema.optional(EnvironmentSchema),
  cwd: Schema.optional(AbsolutePath),
  tty: Schema.optional(TerminalSizeSchema),
})
export type SpawnInput = typeof SpawnInputSchema.Type

export const SignalSchema = Schema.Literals([
  "HUP",
  "INT",
  "QUIT",
  "KILL",
  "USR1",
  "USR2",
  "TERM",
  "CONT",
  "STOP",
  "TSTP",
  "WINCH",
])
export type Signal = typeof SignalSchema.Type

export const CopyInputSchema = Schema.Struct({
  from: AbsolutePath,
  to: AbsolutePath,
})
export type CopyInput = typeof CopyInputSchema.Type

export const CopyResultSchema = Schema.Struct({ bytes: NonNegativeInt })

export const SurveyEntrySchema = Schema.Struct({
  path: Schema.String,
  type: Schema.Literals(["file", "directory", "symlink", "other"]),
  bytes: NonNegativeInt,
  mode: NonNegativeInt,
  modifiedAt: Schema.String,
})
export type SurveyEntry = typeof SurveyEntrySchema.Type

export const PortForwardInputSchema = Schema.Struct({
  guestPort: PositiveInt.check(Schema.isLessThanOrEqualTo(65_535)),
  hostPort: Schema.optional(
    NonNegativeInt.check(Schema.isLessThanOrEqualTo(65_535)),
  ),
})
export type PortForwardInput = typeof PortForwardInputSchema.Type

export const PortForwardSchema = Schema.Struct({ address: Schema.String })

export const VersionSchema = Schema.Struct({
  visor: Schema.String,
  protocol: Schema.Literal("visor.serve.v0"),
})
