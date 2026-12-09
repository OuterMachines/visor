import {
  FirecrackerOwnedCommandSchema,
  type FirecrackerOwnedOperation,
  type FirecrackerOwnedCellContext,
  type FirecrackerJsonValue,
} from "#visor/firecracker/host-broker"
import {
  NonNegativeIntegerSchema,
  PositiveIntegerSchema,
  RefSchema,
  Sha256Schema,
} from "#visor/shared/primitives"
import {
  Cause,
  Clock,
  Context,
  Effect,
  Layer,
  Option,
  PubSub,
  Ref,
  Schema,
  Semaphore,
  Stream,
  type Scope,
} from "effect"
import {
  FirecrackerCellAdmissionSchema,
  type FirecrackerCellAdmission,
  type FirecrackerPinnedArtifact,
  type FirecrackerResourceReservation,
} from "#visor/firecracker/cell-contract"
import {
  CellResourceCeilingSchema,
  cellMemoryCeilingBytes,
  type CellResourceCeiling,
} from "#visor/firecracker/cell-slice"
import { strictBoundaryDecodeOptions } from "#visor/firecracker/schema-boundary"

export const FIRECRACKER_CELL_CUSTODIAN_SCHEMA_VERSION =
  "visor.firecracker-cell-custodian.v1" as const

const CellCustodianSchemaVersion = Schema.Literal(
  FIRECRACKER_CELL_CUSTODIAN_SCHEMA_VERSION,
)

const JailerIdSchema = Schema.String.check(
  Schema.makeFilter((value) =>
    /^[A-Za-z0-9_-]{1,64}$/.test(value)
      ? undefined
      : "Jailer identity must be a bounded portable identifier.",
  ),
)

const CellCustodianJailerIdentitySchema = Schema.Struct({
  jailerId: JailerIdSchema,
  uid: PositiveIntegerSchema,
  gid: PositiveIntegerSchema,
})

export const FirecrackerBaseDiskSchema = Schema.Struct({
  path: Schema.String.check(
    Schema.isPattern(/^\/(?:[A-Za-z0-9_.-]+\/)*[A-Za-z0-9_.-]+$/u),
    Schema.makeFilter((value) =>
      value.split("/").some((part) => part === "." || part === "..")
        ? "Base disk paths must be canonical."
        : undefined,
    ),
  ),
  sha256: Sha256Schema,
})
export type FirecrackerBaseDisk = Schema.Schema.Type<
  typeof FirecrackerBaseDiskSchema
>

export const CellCustodianAllocationRequestSchema = Schema.Struct({
  schemaVersion: CellCustodianSchemaVersion,
  requestFingerprint: Sha256Schema,
  admission: FirecrackerCellAdmissionSchema,
  jailer: CellCustodianJailerIdentitySchema,
  cleanupTimeoutMs: PositiveIntegerSchema,
  readOnlyDisk: Schema.String.check(Schema.isPattern(/^\//u)),
  baseDisk: Schema.optional(FirecrackerBaseDiskSchema),
  machineState: Schema.optional(
    Schema.Struct({
      snapshotPath: Schema.String.check(Schema.isPattern(/^\//u)),
      memoryPath: Schema.String.check(Schema.isPattern(/^\//u)),
    }),
  ),
}).check(
  Schema.makeFilter((request) => {
    const admission = request.admission
    const artifacts = Object.values(admission.artifacts)
    if (
      artifacts.some(
        (artifact) => artifact.architecture !== admission.architecture,
      )
    ) {
      return "All pinned artifacts must match the admitted architecture."
    }
    if (
      admission.artifacts.firecracker.version !==
      admission.artifacts.jailer.version
    ) {
      return "Firecracker and Jailer versions must match."
    }
    if (
      admission.execFenceInstall.cellId !== admission.placeId ||
      (admission.execFenceInstall.reason === "admit"
        ? admission.execFenceInstall.metadata.epoch !== admission.fence
        : admission.execFenceInstall.metadata.epoch <= admission.fence ||
          request.machineState === undefined)
    ) {
      return "Exec server fencing must bind the admitted place and fence."
    }
    if (
      admission.slice.ceiling.memoryMaxBytes !==
      cellMemoryCeilingBytes(admission.reservation.memoryBytes)
    ) {
      return "The VM memory ceiling must be its non-overcommitted reservation and the VMM's headroom."
    }
    return undefined
  }),
)

export type CellCustodianAllocationRequest = Schema.Schema.Type<
  typeof CellCustodianAllocationRequestSchema
>

export const CellCustodianReferenceSchema = Schema.Struct({
  schemaVersion: CellCustodianSchemaVersion,
  placeId: RefSchema,
  generation: PositiveIntegerSchema,
  fence: PositiveIntegerSchema,
})

export type CellCustodianReference = Schema.Schema.Type<
  typeof CellCustodianReferenceSchema
>

export const CellCustodianHostErrorCodeSchema = Schema.Literals([
  "capacity_exhausted",
  "privilege_unavailable",
  "kvm_unavailable",
  "jailer_unavailable",
  "host_operation_failed",
])

export type CellCustodianHostErrorCode = Schema.Schema.Type<
  typeof CellCustodianHostErrorCodeSchema
>

const CellCustodianCleanupStepSchema = Schema.Literals([
  "kill_cgroup",
  "wait_cgroup_empty",
  "release_block_device",
  "remove_api_socket",
  "remove_cgroup",
  "remove_jail_root",
  "remove_network_namespace",
])

const CellCustodianCleanupFailureSchema = Schema.Struct({
  step: CellCustodianCleanupStepSchema,
  code: CellCustodianHostErrorCodeSchema,
})

const CellCustodianCleanupFailureRetentionLimit = 16
const CellCustodianCleanupFailureRetentionPolicy = "retain_earliest_16"
const CellCustodianMaximumPrivateCausesPerIdentity =
  CellCustodianCleanupFailureRetentionLimit + 1
const CellCustodianMaximumRetainedVmIdentities = Math.floor(
  Number.MAX_SAFE_INTEGER / CellCustodianMaximumPrivateCausesPerIdentity,
)

const CellCustodianCleanupFailuresSchema = Schema.Array(
  CellCustodianCleanupFailureSchema,
).check(Schema.isMaxLength(CellCustodianCleanupFailureRetentionLimit))

const CellCustodianCleanupFailureHistorySchema = Schema.Struct({
  retentionPolicy: Schema.Literal(CellCustodianCleanupFailureRetentionPolicy),
  totalObserved: NonNegativeIntegerSchema,
  omittedCount: NonNegativeIntegerSchema,
  truncated: Schema.Boolean,
})

const CellCustodianConfigSchema = Schema.Struct({
  maximumRetainedVmIdentities: NonNegativeIntegerSchema.check(
    Schema.isLessThanOrEqualTo(CellCustodianMaximumRetainedVmIdentities),
  ),
  maximumActiveVmIdentities: NonNegativeIntegerSchema,
  settledIdentityHoldMs: NonNegativeIntegerSchema,
}).check(
  Schema.makeFilter((configuration) =>
    configuration.maximumActiveVmIdentities <=
    configuration.maximumRetainedVmIdentities
      ? undefined
      : "Active place capacity cannot exceed retained identity capacity.",
  ),
)

type CellCustodianConfig = Schema.Schema.Type<typeof CellCustodianConfigSchema>

const CellCustodianRetentionCensusSchema = Schema.Struct({
  maximumRetainedVmIdentities: NonNegativeIntegerSchema,
  maximumActiveVmIdentities: NonNegativeIntegerSchema,
  retainedVmIdentities: NonNegativeIntegerSchema,
  activeVmIdentities: NonNegativeIntegerSchema,
  terminalVmIdentities: NonNegativeIntegerSchema,
  remainingVmIdentities: NonNegativeIntegerSchema,
  retainedPrivateCauses: NonNegativeIntegerSchema,
  maximumRetainedPrivateCauses: NonNegativeIntegerSchema,
  saturated: Schema.Boolean,
}).check(
  Schema.makeFilter((census) => {
    if (
      census.maximumRetainedVmIdentities >
        CellCustodianMaximumRetainedVmIdentities ||
      census.maximumActiveVmIdentities > census.maximumRetainedVmIdentities ||
      census.retainedVmIdentities !==
        census.activeVmIdentities + census.terminalVmIdentities ||
      census.retainedVmIdentities > census.maximumRetainedVmIdentities ||
      census.activeVmIdentities > census.maximumActiveVmIdentities ||
      census.remainingVmIdentities !==
        census.maximumRetainedVmIdentities - census.retainedVmIdentities ||
      census.maximumRetainedPrivateCauses !==
        census.maximumRetainedVmIdentities *
          CellCustodianMaximumPrivateCausesPerIdentity ||
      census.retainedPrivateCauses > census.maximumRetainedPrivateCauses ||
      census.saturated !== (census.remainingVmIdentities === 0)
    ) {
      return "Cell-custodian retention census accounting must be exact."
    }
    return undefined
  }),
)

export type CellCustodianRetentionCensus = Schema.Schema.Type<
  typeof CellCustodianRetentionCensusSchema
>

const CellCustodianReceiptFields = Schema.Struct({
  schemaVersion: CellCustodianSchemaVersion,
  providerId: Schema.Literal("visor-firecracker"),
  requestFingerprint: Sha256Schema,
  placeId: RefSchema,
  generation: PositiveIntegerSchema,
  fence: PositiveIntegerSchema,
  state: Schema.Literals(["active", "released", "fenced", "cleanup_failed"]),
  cgroupTopology: Schema.Literal("vm_cgroup"),
  cgroupCeilings: Schema.Struct({
    vm: CellResourceCeilingSchema,
  }),
  jailer: Schema.Struct({
    jailerId: JailerIdSchema,
    uid: PositiveIntegerSchema,
    gid: PositiveIntegerSchema,
    privilegeDrop: Schema.Literal(true),
    firecrackerRuntime: Schema.Literal("vanilla_pinned"),
    processLaunch: Schema.Literal("argv"),
  }),
  custody: Schema.Struct({
    hostHandles: Schema.Literal("gateway_private"),
    fenceTarget: Schema.Literal("whole_slice"),
    fenceAction: Schema.Literal("cgroup.kill"),
    supervision: Schema.Literal("vm_exit_fences_slice"),
  }),
  cleanupFailure: Schema.NullOr(CellCustodianCleanupFailureSchema),
  cleanupFailures: CellCustodianCleanupFailuresSchema,
  cleanupFailureHistory: CellCustodianCleanupFailureHistorySchema,
  retentionAtPublication: CellCustodianRetentionCensusSchema,
})

export const CellCustodianReceiptSchema = CellCustodianReceiptFields.check(
  Schema.makeFilter((receipt) => {
    const retainedCount = receipt.cleanupFailures.length
    const history = receipt.cleanupFailureHistory
    const expectedRetainedCount = Math.min(
      history.totalObserved,
      CellCustodianCleanupFailureRetentionLimit,
    )
    const expectedOmittedCount = history.totalObserved - retainedCount
    if (
      retainedCount !== expectedRetainedCount ||
      history.omittedCount !== expectedOmittedCount ||
      history.truncated !== expectedOmittedCount > 0
    ) {
      return "Cleanup failure history accounting must be exact."
    }
    if (history.totalObserved === 0) {
      return receipt.cleanupFailure === null
        ? undefined
        : "An empty cleanup history cannot report a latest failure."
    }
    if (receipt.cleanupFailure === null) {
      return "A non-empty cleanup history must report its latest failure."
    }
    if (history.totalObserved <= CellCustodianCleanupFailureRetentionLimit) {
      const latestRetained = receipt.cleanupFailures.at(-1)
      if (
        latestRetained?.step !== receipt.cleanupFailure.step ||
        latestRetained.code !== receipt.cleanupFailure.code
      ) {
        return "An unsaturated cleanup history must end with its latest failure."
      }
    }
    return undefined
  }),
)

export type CellCustodianReceipt = Schema.Schema.Type<
  typeof CellCustodianReceiptSchema
>

export type CellCustodianBoundaryValue = Schema.Schema.Type<
  typeof Schema.Unknown
>

export class CellCustodianHostError extends Schema.TaggedError<CellCustodianHostError>()(
  "CellCustodianHostError",
  {
    code: CellCustodianHostErrorCodeSchema,
    operation: Schema.String,
    message: Schema.String,
    cause: Schema.optionalKey(Schema.Defect()),
  },
) {}

export class CellCustodianError extends Schema.TaggedError<CellCustodianError>()(
  "CellCustodianError",
  {
    code: Schema.Union([
      Schema.Literal("schema_refused"),
      Schema.Literal("stale_generation"),
      Schema.Literal("stale_fence"),
      Schema.Literal("allocation_identity_conflict"),
      Schema.Literal("retention_capacity_exhausted"),
      Schema.Literal("current_generation_conflict"),
      Schema.Literal("cell_not_found"),
      Schema.Literal("cleanup_incomplete"),
      CellCustodianHostErrorCodeSchema,
    ]),
    message: Schema.String,
    placeId: Schema.NullOr(RefSchema),
    generation: Schema.NullOr(PositiveIntegerSchema),
    fence: Schema.NullOr(PositiveIntegerSchema),
    step: Schema.NullOr(Schema.String),
    cleanupFailure: Schema.NullOr(
      Schema.Struct({
        step: Schema.String,
        code: Schema.String,
      }),
    ),
  },
) {}

export interface CellCustodianHostExecutableHandle {
  readonly handle: string
}

export interface CellCustodianHostCgroupHandle {
  readonly handle: string
}

export interface CellCustodianHostJailRootHandle {
  readonly handle: string
}

export interface CellCustodianHostNetworkNamespaceHandle {
  readonly handle: string
}

export interface CellCustodianHostProcessHandle {
  readonly handle: string
}

export interface CellCustodianHostApiSocketHandle {
  readonly handle: string
}

export interface CellCustodianHostBlockDeviceHandle {
  readonly handle: string
}

export interface CellCustodianHostSpawnResult {
  readonly process: CellCustodianHostProcessHandle
  readonly apiSocket: CellCustodianHostApiSocketHandle | null
  readonly blockDevice: CellCustodianHostBlockDeviceHandle | null
}

export type CellCustodianHostArgument =
  | { readonly kind: "literal"; readonly value: string }
  | {
      readonly kind: "executable_path"
      readonly executable: CellCustodianHostExecutableHandle
    }
  | {
      readonly kind: "jail_root_path"
      readonly jailRoot: CellCustodianHostJailRootHandle
    }
  | {
      readonly kind: "network_namespace_path"
      readonly networkNamespace: CellCustodianHostNetworkNamespaceHandle
    }

export interface CellCustodianHostPreflightRequest {
  readonly architecture: FirecrackerCellAdmission["architecture"]
  readonly reservation: FirecrackerResourceReservation
  readonly vmCeiling: CellResourceCeiling
  readonly artifacts: FirecrackerCellAdmission["artifacts"]
  readonly jailer: CellCustodianAllocationRequest["jailer"]
}

export interface CellCustodianHostSpawnRequest {
  readonly role: "vm"
  readonly invocation: "argv"
  readonly executable: CellCustodianHostExecutableHandle
  readonly argv: ReadonlyArray<CellCustodianHostArgument>
  readonly cgroup: CellCustodianHostCgroupHandle
}

export interface CellCustodianHostApi {
  readonly performOperation: (
    context: FirecrackerOwnedCellContext,
    operation: FirecrackerOwnedOperation,
  ) => Effect.Effect<FirecrackerJsonValue, CellCustodianHostError>

  readonly preflight: (
    request: CellCustodianHostPreflightRequest,
  ) => Effect.Effect<void, CellCustodianHostError>
  readonly resolveExecutable: (request: {
    readonly role: "firecracker" | "jailer"
    readonly artifact: FirecrackerPinnedArtifact
  }) => Effect.Effect<CellCustodianHostExecutableHandle, CellCustodianHostError>
  readonly createCgroup: (request: {
    readonly cellRef: string
  }) => Effect.Effect<CellCustodianHostCgroupHandle, CellCustodianHostError>
  readonly writeCgroupCeiling: (request: {
    readonly cgroup: CellCustodianHostCgroupHandle
    readonly ceiling: CellResourceCeiling
  }) => Effect.Effect<void, CellCustodianHostError>
  readonly createJailRoot: (request: {
    readonly cellRef: string
    readonly jailerId: string
    readonly uid: number
    readonly gid: number
    readonly baseDisk: string | null
    readonly diskBytes: number
    readonly readOnlyDisk: string
    readonly machineState: {
      readonly snapshotPath: string
      readonly memoryPath: string
    } | null
  }) => Effect.Effect<CellCustodianHostJailRootHandle, CellCustodianHostError>
  readonly createNetworkNamespace: (request: {
    readonly cellRef: string
  }) => Effect.Effect<
    CellCustodianHostNetworkNamespaceHandle,
    CellCustodianHostError
  >
  readonly spawnAtomically: (
    request: CellCustodianHostSpawnRequest,
  ) => Effect.Effect<CellCustodianHostSpawnResult, CellCustodianHostError>
  readonly awaitProcessExit: (
    process: CellCustodianHostProcessHandle,
  ) => Effect.Effect<void, CellCustodianHostError>
  readonly killCgroup: (
    cgroup: CellCustodianHostCgroupHandle,
  ) => Effect.Effect<void, CellCustodianHostError>
  readonly awaitCgroupEmpty: (request: {
    readonly cgroup: CellCustodianHostCgroupHandle
    readonly timeoutMs: number
  }) => Effect.Effect<void, CellCustodianHostError>
  readonly releaseBlockDevice: (
    blockDevice: CellCustodianHostBlockDeviceHandle,
  ) => Effect.Effect<void, CellCustodianHostError>
  readonly removeApiSocket: (
    apiSocket: CellCustodianHostApiSocketHandle,
  ) => Effect.Effect<void, CellCustodianHostError>
  readonly removeCgroup: (
    cgroup: CellCustodianHostCgroupHandle,
  ) => Effect.Effect<void, CellCustodianHostError>
  readonly removeJailRoot: (
    jailRoot: CellCustodianHostJailRootHandle,
  ) => Effect.Effect<void, CellCustodianHostError>
  readonly removeNetworkNamespace: (
    networkNamespace: CellCustodianHostNetworkNamespaceHandle,
  ) => Effect.Effect<void, CellCustodianHostError>
}

export class CellCustodianHost extends Context.Service<
  CellCustodianHost,
  CellCustodianHostApi
>()("@outermachines/visor/firecracker/CellCustodianHost") {}

interface CellCustodianHandles {
  readonly jailerExecutable?: CellCustodianHostExecutableHandle
  readonly firecrackerExecutable?: CellCustodianHostExecutableHandle
  readonly cgroup?: CellCustodianHostCgroupHandle
  readonly jailRoot?: CellCustodianHostJailRootHandle
  readonly networkNamespace?: CellCustodianHostNetworkNamespaceHandle
  readonly vmProcess?: CellCustodianHostProcessHandle
  readonly apiSocket?: CellCustodianHostApiSocketHandle
  readonly blockDevice?: CellCustodianHostBlockDeviceHandle
}

type CellCustodianLiveRecordState = "allocating" | "active" | "cleanup_failed"

type CellCustodianHostOperation =
  | "perform_owned_operation"
  | "preflight"
  | "resolve_jailer"
  | "resolve_firecracker"
  | "create_cgroup"
  | "write_cgroup_ceiling"
  | "create_jail_root"
  | "create_network_namespace"
  | "spawn_jailer"
  | "await_vm_exit"
  | "kill_cgroup"
  | "wait_cgroup_empty"
  | "release_block_device"
  | "remove_api_socket"
  | "remove_cgroup"
  | "remove_jail_root"
  | "remove_network_namespace"

interface CellCustodianPrivateHostFailure {
  readonly operation: CellCustodianHostOperation
  readonly cause: Cause.Cause<CellCustodianHostError>
}

type CellCustodianCleanupFailure = Schema.Schema.Type<
  typeof CellCustodianCleanupFailureSchema
>

interface CellCustodianIdentity {
  readonly placeId: string
  readonly generation: number
  readonly fence: number
  readonly requestFingerprint: string
}

interface CellCustodianRecordBase {
  readonly operationGate: Semaphore.Semaphore
  readonly identity: CellCustodianIdentity
  readonly receipt: CellCustodianReceipt | null
  readonly allocationFailure: CellCustodianError | null
  readonly privateFirstHostFailure: CellCustodianPrivateHostFailure | null
  readonly privateCleanupFailures: ReadonlyArray<CellCustodianPrivateHostFailure>
}

interface CellCustodianLiveRecord extends CellCustodianRecordBase {
  readonly kind: "live"
  readonly request: CellCustodianAllocationRequest
  readonly state: CellCustodianLiveRecordState
  readonly handles: CellCustodianHandles
  readonly latestCleanupFailure: CellCustodianCleanupFailure | null
  readonly cleanupFailureTotalObserved: number
  readonly cleanupFailures: ReadonlyArray<CellCustodianCleanupFailure>
}

interface CellCustodianTerminalRecord extends CellCustodianRecordBase {
  readonly kind: "terminal"
  readonly state: "released" | "fenced"
  readonly settledAtEpochMs: number
}

type CellCustodianRecord = CellCustodianLiveRecord | CellCustodianTerminalRecord

type CellCustodianRecords = ReadonlyMap<string, CellCustodianRecord>

const retainEarliestCleanupFailure = <A>(
  retained: ReadonlyArray<A>,
  failure: A,
): ReadonlyArray<A> =>
  retained.length >= CellCustodianCleanupFailureRetentionLimit
    ? retained
    : [...retained, failure]

const cellCustodianIdentity = (
  request: CellCustodianAllocationRequest,
): CellCustodianIdentity => ({
  placeId: request.admission.placeId,
  generation: request.admission.generation,
  fence: request.admission.fence,
  requestFingerprint: request.requestFingerprint,
})

const sameCellCustodianIdentity = (
  left: CellCustodianIdentity,
  right: CellCustodianIdentity,
) =>
  left.placeId === right.placeId &&
  left.generation === right.generation &&
  left.fence === right.fence &&
  left.requestFingerprint === right.requestFingerprint

const compactTerminalRecord = (
  record: CellCustodianLiveRecord,
  state: CellCustodianTerminalRecord["state"],
  receipt: CellCustodianReceipt | null,
  settledAtEpochMs: number,
): CellCustodianTerminalRecord => ({
  kind: "terminal",
  operationGate: record.operationGate,
  identity: record.identity,
  state,
  receipt,
  allocationFailure: record.allocationFailure,
  privateFirstHostFailure: record.privateFirstHostFailure,
  privateCleanupFailures: record.privateCleanupFailures,
  settledAtEpochMs,
})

export interface CellCustodianApi {
  readonly executeHostOperation: (
    boundaryValue: CellCustodianBoundaryValue,
  ) => Effect.Effect<FirecrackerJsonValue, CellCustodianError>

  readonly allocate: (
    boundaryValue: CellCustodianBoundaryValue,
  ) => Effect.Effect<CellCustodianReceipt, CellCustodianError>
  readonly release: (
    boundaryValue: CellCustodianBoundaryValue,
  ) => Effect.Effect<CellCustodianReceipt, CellCustodianError>
  readonly fence: (
    boundaryValue: CellCustodianBoundaryValue,
  ) => Effect.Effect<CellCustodianReceipt, CellCustodianError>
  readonly recoverCleanup: (
    boundaryValue: CellCustodianBoundaryValue,
  ) => Effect.Effect<CellCustodianReceipt, CellCustodianError>
  readonly observeCurrent: (
    placeId: string,
  ) => Effect.Effect<CellCustodianReceipt | null, CellCustodianError>
  readonly observe: (
    boundaryValue: CellCustodianBoundaryValue,
  ) => Effect.Effect<CellCustodianReceipt, CellCustodianError>
  readonly retentionCensus: Effect.Effect<
    CellCustodianRetentionCensus,
    CellCustodianError
  >
  readonly vmsEnded: Stream.Stream<CellCustodianEndedVm>
}

export type CellCustodianEndedVm = {
  readonly placeId: string
  readonly generation: number
  readonly fence: number
}

export class CellCustodian extends Context.Service<
  CellCustodian,
  CellCustodianApi
>()("@outermachines/visor/firecracker/CellCustodian") {}

const decodeAllocationRequest = Schema.decodeUnknownEffect(
  CellCustodianAllocationRequestSchema,
  strictBoundaryDecodeOptions,
)

const decodeReference = Schema.decodeUnknownEffect(
  CellCustodianReferenceSchema,
  strictBoundaryDecodeOptions,
)

const decodeReceipt = Schema.decodeUnknownEffect(
  CellCustodianReceiptSchema,
  strictBoundaryDecodeOptions,
)

const decodeRetentionCensus = Schema.decodeUnknownEffect(
  CellCustodianRetentionCensusSchema,
  strictBoundaryDecodeOptions,
)

const decodeCellCustodianConfig = Schema.decodeUnknownEffect(
  CellCustodianConfigSchema,
  strictBoundaryDecodeOptions,
)

const boundaryError = () =>
  new CellCustodianError({
    code: "schema_refused",
    message: "Firecracker cell-custodian input was refused.",
    placeId: null,
    generation: null,
    fence: null,
    step: "decode",
    cleanupFailure: null,
  })

const referenceError = (
  code:
    | "stale_generation"
    | "stale_fence"
    | "current_generation_conflict"
    | "cell_not_found",
  reference: CellCustodianReference,
) =>
  new CellCustodianError({
    code,
    message: "Firecracker cell reference is not the exact current generation.",
    placeId: reference.placeId,
    generation: reference.generation,
    fence: reference.fence,
    step: "currentness",
    cleanupFailure: null,
  })

const allocationIdentityError = (request: CellCustodianAllocationRequest) =>
  new CellCustodianError({
    code: "allocation_identity_conflict",
    message:
      "Firecracker cell allocation identity conflicts with the retained generation.",
    placeId: request.admission.placeId,
    generation: request.admission.generation,
    fence: request.admission.fence,
    step: "request_fingerprint",
    cleanupFailure: null,
  })

const retentionCapacityError = (request: CellCustodianAllocationRequest) =>
  new CellCustodianError({
    code: "retention_capacity_exhausted",
    message:
      "Firecracker cell retained-identity capacity is exhausted: every identity the broker keeps is live or closed too recently to forget.",
    placeId: request.admission.placeId,
    generation: request.admission.generation,
    fence: request.admission.fence,
    step: "retained_identity_capacity",
    cleanupFailure: null,
  })

const activeCapacityError = (request: CellCustodianAllocationRequest) =>
  new CellCustodianError({
    code: "capacity_exhausted",
    message: "Firecracker cell active capacity is exhausted.",
    placeId: request.admission.placeId,
    generation: request.admission.generation,
    fence: request.admission.fence,
    step: "active_identity_capacity",
    cleanupFailure: null,
  })

const hostError = (
  request: CellCustodianAllocationRequest,
  step: CellCustodianHostOperation,
  error: CellCustodianHostError,
) =>
  new CellCustodianError({
    code: error.code,
    message: {
      capacity_exhausted:
        "Firecracker cell admission exceeded available host capacity.",
      privilege_unavailable:
        "Firecracker cell operation requires unavailable host privilege.",
      kvm_unavailable:
        "Firecracker cell operation requires an available KVM capability.",
      jailer_unavailable:
        "Firecracker cell operation requires the admitted Jailer capability.",
      host_operation_failed: ["bounded_artifact_digest"].includes(
        error.operation,
      )
        ? `Firecracker cell host operation failed at ${error.operation}.`
        : "Firecracker cell host operation failed.",
    }[error.code],
    placeId: request.admission.placeId,
    generation: request.admission.generation,
    fence: request.admission.fence,
    step,
    cleanupFailure: null,
  })

const literalArgument = (value: string): CellCustodianHostArgument => ({
  kind: "literal",
  value,
})

const retainVmLaunchHandles = (
  launch: CellCustodianHostSpawnResult,
): Partial<CellCustodianHandles> => {
  if (launch.apiSocket === null) {
    return launch.blockDevice === null
      ? { vmProcess: launch.process }
      : { vmProcess: launch.process, blockDevice: launch.blockDevice }
  }
  return launch.blockDevice === null
    ? { vmProcess: launch.process, apiSocket: launch.apiSocket }
    : {
        vmProcess: launch.process,
        apiSocket: launch.apiSocket,
        blockDevice: launch.blockDevice,
      }
}

const makeReceipt = (
  record: CellCustodianLiveRecord,
  state: CellCustodianReceipt["state"],
  retentionAtPublication: CellCustodianRetentionCensus,
): Effect.Effect<CellCustodianReceipt, CellCustodianError> =>
  decodeReceipt({
    schemaVersion: FIRECRACKER_CELL_CUSTODIAN_SCHEMA_VERSION,
    providerId: "visor-firecracker",
    requestFingerprint: record.request.requestFingerprint,
    placeId: record.request.admission.placeId,
    generation: record.request.admission.generation,
    fence: record.request.admission.fence,
    state,
    cgroupTopology: "vm_cgroup",
    cgroupCeilings: {
      vm: record.request.admission.slice.ceiling,
    },
    jailer: {
      jailerId: record.request.jailer.jailerId,
      uid: record.request.jailer.uid,
      gid: record.request.jailer.gid,
      privilegeDrop: true,
      firecrackerRuntime: "vanilla_pinned",
      processLaunch: "argv",
    },
    custody: {
      hostHandles: "gateway_private",
      fenceTarget: "whole_slice",
      fenceAction: "cgroup.kill",
      supervision: "vm_exit_fences_slice",
    },
    cleanupFailure: record.latestCleanupFailure,
    cleanupFailures: record.cleanupFailures,
    cleanupFailureHistory: {
      retentionPolicy: CellCustodianCleanupFailureRetentionPolicy,
      totalObserved: record.cleanupFailureTotalObserved,
      omittedCount:
        record.cleanupFailureTotalObserved - record.cleanupFailures.length,
      truncated:
        record.cleanupFailureTotalObserved > record.cleanupFailures.length,
    },
    retentionAtPublication,
  }).pipe(Effect.mapError(boundaryError))

const makeCellCustodianService = (
  host: CellCustodianHostApi,
  configuration: CellCustodianConfig,
  serviceScope: Scope.Scope,
): Effect.Effect<CellCustodianApi, never, Scope.Scope> =>
  Effect.gen(function* () {
    const records = yield* Ref.make<CellCustodianRecords>(new Map())
    const lifecycle = yield* Semaphore.make(1)
    const vmsEnded = yield* PubSub.unbounded<CellCustodianEndedVm>()

    const retentionCensus = (override?: {
      readonly placeId: string
      readonly kind: CellCustodianRecord["kind"]
    }) =>
      Ref.get(records).pipe(
        Effect.flatMap((state) => {
          let activeVmIdentities = 0
          let terminalVmIdentities = 0
          let retainedPrivateCauses = 0
          for (const record of state.values()) {
            const kind =
              override?.placeId === record.identity.placeId
                ? override.kind
                : record.kind
            if (kind === "live") {
              activeVmIdentities += 1
            } else {
              terminalVmIdentities += 1
            }
            retainedPrivateCauses +=
              (record.privateFirstHostFailure === null ? 0 : 1) +
              record.privateCleanupFailures.length
          }
          const retainedVmIdentities = state.size
          return decodeRetentionCensus({
            maximumRetainedVmIdentities:
              configuration.maximumRetainedVmIdentities,
            maximumActiveVmIdentities: configuration.maximumActiveVmIdentities,
            retainedVmIdentities,
            activeVmIdentities,
            terminalVmIdentities,
            remainingVmIdentities:
              configuration.maximumRetainedVmIdentities - retainedVmIdentities,
            retainedPrivateCauses,
            maximumRetainedPrivateCauses:
              configuration.maximumRetainedVmIdentities *
              CellCustodianMaximumPrivateCausesPerIdentity,
            saturated:
              retainedVmIdentities ===
              configuration.maximumRetainedVmIdentities,
          }).pipe(Effect.mapError(boundaryError))
        }),
      )

    const readRecord = (placeId: string) =>
      Ref.get(records).pipe(Effect.map((state) => state.get(placeId)))

    const writeRecord = (record: CellCustodianRecord) =>
      Ref.update(records, (state) => {
        const next = new Map(state)
        next.set(record.identity.placeId, record)
        return next
      })

    const forgetLongestSettledIdentity = Clock.currentTimeMillis.pipe(
      Effect.flatMap((now) =>
        Ref.modify(records, (state) => {
          let longestSettled: CellCustodianTerminalRecord | undefined
          for (const record of state.values())
            if (
              record.kind === "terminal" &&
              now - record.settledAtEpochMs >=
                configuration.settledIdentityHoldMs &&
              (longestSettled === undefined ||
                record.settledAtEpochMs < longestSettled.settledAtEpochMs)
            )
              longestSettled = record
          if (longestSettled === undefined) return [false, state] as const
          const next = new Map(state)
          next.delete(longestSettled.identity.placeId)
          return [true, next] as const
        }),
      ),
    )

    const updateHandles = (
      placeId: string,
      additions: Partial<CellCustodianHandles>,
    ) =>
      Ref.update(records, (state) => {
        const record = state.get(placeId)
        if (record === undefined || record.kind === "terminal") {
          return state
        }
        const next = new Map(state)
        next.set(placeId, {
          ...record,
          handles: { ...record.handles, ...additions },
        })
        return next
      })

    const retainHostFailure = (
      identity: CellCustodianIdentity,
      operation: CellCustodianHostOperation,
      error: CellCustodianHostError,
      cleanupStep: CellCustodianCleanupFailure["step"] | null,
    ) =>
      Ref.update(records, (state) => {
        const record = state.get(identity.placeId)
        if (
          record === undefined ||
          record.kind === "terminal" ||
          !sameCellCustodianIdentity(record.identity, identity)
        ) {
          return state
        }
        const privateFailure = {
          operation,
          cause: Cause.fail(error),
        }
        const next = new Map(state)
        if (cleanupStep === null) {
          next.set(identity.placeId, {
            ...record,
            privateFirstHostFailure:
              record.privateFirstHostFailure ?? privateFailure,
          })
          return next
        }
        const publicCleanupFailure = {
          step: cleanupStep,
          code: error.code,
        }
        next.set(identity.placeId, {
          ...record,
          privateFirstHostFailure:
            record.privateFirstHostFailure ?? privateFailure,
          privateCleanupFailures: retainEarliestCleanupFailure(
            record.privateCleanupFailures,
            privateFailure,
          ),
          latestCleanupFailure: publicCleanupFailure,
          cleanupFailureTotalObserved: record.cleanupFailureTotalObserved + 1,
          cleanupFailures: retainEarliestCleanupFailure(
            record.cleanupFailures,
            publicCleanupFailure,
          ),
        })
        return next
      })

    const runHost = <A>(
      request: CellCustodianAllocationRequest,
      step: CellCustodianHostOperation,
      operation: Effect.Effect<A, CellCustodianHostError>,
      cleanupStep: CellCustodianCleanupFailure["step"] | null = null,
    ): Effect.Effect<A, CellCustodianError> =>
      operation.pipe(
        Effect.catch((error) =>
          retainHostFailure(
            cellCustodianIdentity(request),
            step,
            error,
            cleanupStep,
          ).pipe(Effect.andThen(Effect.fail(hostError(request, step, error)))),
        ),
      )

    const cleanupRecord = (
      record: CellCustodianLiveRecord,
      completedState: "released" | "fenced" | null,
    ): Effect.Effect<CellCustodianReceipt | null, CellCustodianError> => {
      const request = record.request
      const placeId = request.admission.placeId
      const cleanupStep = (
        step: CellCustodianCleanupFailure["step"],
        operation: Effect.Effect<void, CellCustodianHostError>,
      ) =>
        operation.pipe(
          Effect.catch((error) => {
            const failure = { step, code: error.code }
            return retainHostFailure(record.identity, step, error, step).pipe(
              Effect.andThen(
                Effect.fail({
                  failure,
                }),
              ),
            )
          }),
        )
      const cleanup = Effect.gen(function* () {
        if (record.handles.cgroup !== undefined) {
          yield* cleanupStep(
            "kill_cgroup",
            host.killCgroup(record.handles.cgroup),
          )
          yield* cleanupStep(
            "wait_cgroup_empty",
            host.awaitCgroupEmpty({
              cgroup: record.handles.cgroup,
              timeoutMs: request.cleanupTimeoutMs,
            }),
          )
        }
        if (record.handles.blockDevice !== undefined) {
          yield* cleanupStep(
            "release_block_device",
            host.releaseBlockDevice(record.handles.blockDevice),
          )
        }
        if (record.handles.apiSocket !== undefined) {
          yield* cleanupStep(
            "remove_api_socket",
            host.removeApiSocket(record.handles.apiSocket),
          )
        }
        if (record.handles.cgroup !== undefined) {
          yield* cleanupStep(
            "remove_cgroup",
            host.removeCgroup(record.handles.cgroup),
          )
        }
        if (record.handles.jailRoot !== undefined) {
          yield* cleanupStep(
            "remove_jail_root",
            host.removeJailRoot(record.handles.jailRoot),
          )
        }
        if (record.handles.networkNamespace !== undefined) {
          yield* cleanupStep(
            "remove_network_namespace",
            host.removeNetworkNamespace(record.handles.networkNamespace),
          )
        }
        if (completedState === null) {
          const retained = yield* readRecord(placeId)
          if (retained !== undefined && retained.kind === "live") {
            yield* writeRecord(
              compactTerminalRecord(
                retained,
                "fenced",
                null,
                yield* Clock.currentTimeMillis,
              ),
            )
          }
          return null
        }
        const current = yield* readRecord(placeId)
        const retained =
          current === undefined || current.kind === "terminal"
            ? record
            : current
        const census = yield* retentionCensus({
          placeId,
          kind: "terminal",
        })
        const receipt = yield* makeReceipt(retained, completedState, census)
        yield* writeRecord(
          compactTerminalRecord(
            retained,
            completedState,
            receipt,
            yield* Clock.currentTimeMillis,
          ),
        )
        return receipt
      })
      return cleanup.pipe(
        Effect.catch((error) =>
          "failure" in error
            ? Effect.gen(function* () {
                const current = yield* readRecord(placeId)
                const retained =
                  current === undefined || current.kind === "terminal"
                    ? record
                    : current
                const census = yield* retentionCensus()
                const receipt = yield* makeReceipt(
                  retained,
                  "cleanup_failed",
                  census,
                )
                yield* writeRecord({
                  ...retained,
                  state: "cleanup_failed",
                  receipt,
                })
                return yield* Effect.fail(
                  new CellCustodianError({
                    code: "cleanup_incomplete",
                    message:
                      "Firecracker cell cleanup did not prove an empty reclaimed slice.",
                    placeId,
                    generation: request.admission.generation,
                    fence: request.admission.fence,
                    step: error.failure.step,
                    cleanupFailure: error.failure,
                  }),
                )
              })
            : Effect.fail(error),
        ),
      )
    }

    const requireCurrentRecord = (
      reference: CellCustodianReference,
    ): Effect.Effect<CellCustodianRecord, CellCustodianError> =>
      Effect.gen(function* () {
        const record = yield* readRecord(reference.placeId)
        if (record === undefined) {
          return yield* Effect.fail(referenceError("cell_not_found", reference))
        }
        const current = record.identity
        if (reference.generation < current.generation) {
          return yield* Effect.fail(
            referenceError("stale_generation", reference),
          )
        }
        if (reference.generation > current.generation) {
          return yield* Effect.fail(
            referenceError("current_generation_conflict", reference),
          )
        }
        if (reference.fence < current.fence) {
          return yield* Effect.fail(referenceError("stale_fence", reference))
        }
        if (reference.fence > current.fence) {
          return yield* Effect.fail(
            referenceError("current_generation_conflict", reference),
          )
        }
        return record
      })

    const withCellOperation = <A, E, R>(
      reference: CellCustodianReference,
      operation: Effect.Effect<A, E, R>,
    ): Effect.Effect<A, E | CellCustodianError, R> =>
      requireCurrentRecord(reference).pipe(
        Effect.flatMap((record) =>
          record.operationGate.withPermits(1)(operation),
        ),
      )

    const fenceAfterChildExit = (identity: CellCustodianIdentity) =>
      lifecycle.withPermits(1)(
        Effect.gen(function* () {
          const record = yield* readRecord(identity.placeId)
          if (
            record === undefined ||
            record.kind === "terminal" ||
            !sameCellCustodianIdentity(record.identity, identity) ||
            record.state !== "active"
          ) {
            return
          }
          yield* withCellOperation(
            {
              schemaVersion: FIRECRACKER_CELL_CUSTODIAN_SCHEMA_VERSION,
              ...identity,
            },
            Effect.gen(function* () {
              const current = yield* readRecord(identity.placeId)
              if (
                current === undefined ||
                current.kind === "terminal" ||
                !sameCellCustodianIdentity(current.identity, identity) ||
                current.state !== "active"
              )
                return
              yield* cleanupRecord(current, "fenced")
            }),
          ).pipe(Effect.ignore)
        }),
      )

    const vmEnded = (identity: CellCustodianIdentity) =>
      PubSub.publish(vmsEnded, {
        placeId: identity.placeId,
        generation: identity.generation,
        fence: identity.fence,
      })

    const supervise = (
      identity: CellCustodianIdentity,
      operation: "await_vm_exit",
      process: CellCustodianHostProcessHandle,
    ) =>
      host.awaitProcessExit(process).pipe(
        Effect.matchEffect({
          onFailure: (error) =>
            retainHostFailure(identity, operation, error, null).pipe(
              Effect.andThen(vmEnded(identity)),
              Effect.andThen(fenceAfterChildExit(identity)),
            ),
          onSuccess: () =>
            vmEnded(identity).pipe(
              Effect.andThen(fenceAfterChildExit(identity)),
            ),
        }),
      )

    const construct = (
      request: CellCustodianAllocationRequest,
    ): Effect.Effect<CellCustodianReceipt, CellCustodianError> =>
      Effect.gen(function* () {
        const placeId = request.admission.placeId
        yield* runHost(
          request,
          "preflight",
          host.preflight({
            architecture: request.admission.architecture,
            reservation: request.admission.reservation,
            vmCeiling: request.admission.slice.ceiling,
            artifacts: request.admission.artifacts,
            jailer: request.jailer,
          }),
        )
        const jailerExecutable = yield* runHost(
          request,
          "resolve_jailer",
          host.resolveExecutable({
            role: "jailer",
            artifact: request.admission.artifacts.jailer,
          }),
        )
        yield* updateHandles(placeId, { jailerExecutable })
        const firecrackerExecutable = yield* runHost(
          request,
          "resolve_firecracker",
          host.resolveExecutable({
            role: "firecracker",
            artifact: request.admission.artifacts.firecracker,
          }),
        )
        yield* updateHandles(placeId, { firecrackerExecutable })
        const cgroup = yield* runHost(
          request,
          "create_cgroup",
          host.createCgroup({
            cellRef: request.admission.slice.sliceRef,
          }),
        )
        yield* updateHandles(placeId, { cgroup })
        yield* runHost(
          request,
          "write_cgroup_ceiling",
          host.writeCgroupCeiling({
            cgroup,
            ceiling: request.admission.slice.ceiling,
          }),
        )
        const jailRoot = yield* runHost(
          request,
          "create_jail_root",
          host.createJailRoot({
            cellRef: request.admission.slice.sliceRef,
            jailerId: request.jailer.jailerId,
            uid: request.jailer.uid,
            gid: request.jailer.gid,
            baseDisk: request.baseDisk?.path ?? null,
            diskBytes: request.admission.reservation.diskBytes,
            readOnlyDisk: request.readOnlyDisk,
            machineState: request.machineState ?? null,
          }),
        )
        yield* updateHandles(placeId, { jailRoot })
        const networkNamespace = yield* runHost(
          request,
          "create_network_namespace",
          host.createNetworkNamespace({
            cellRef: request.admission.slice.sliceRef,
          }),
        )
        yield* updateHandles(placeId, { networkNamespace })
        const vmLaunch = yield* runHost(
          request,
          "spawn_jailer",
          host.spawnAtomically({
            role: "vm",
            invocation: "argv",
            executable: jailerExecutable,
            cgroup,
            argv: [
              literalArgument("--id"),
              literalArgument(request.jailer.jailerId),
              literalArgument("--exec-file"),
              {
                kind: "executable_path",
                executable: firecrackerExecutable,
              },
              literalArgument("--uid"),
              literalArgument(String(request.jailer.uid)),
              literalArgument("--gid"),
              literalArgument(String(request.jailer.gid)),
              literalArgument("--chroot-base-dir"),
              { kind: "jail_root_path", jailRoot },
              literalArgument("--netns"),
              { kind: "network_namespace_path", networkNamespace },
              literalArgument("--new-pid-ns"),
            ],
          }),
        )
        if (vmLaunch.apiSocket === null || vmLaunch.blockDevice === null) {
          return yield* Effect.fail(
            new CellCustodianError({
              code: "host_operation_failed",
              message:
                "Jailer launch did not return private API-socket and block-device custody.",
              placeId,
              generation: request.admission.generation,
              fence: request.admission.fence,
              step: "retain_vm_handles",
              cleanupFailure: null,
            }),
          )
        }
        yield* updateHandles(placeId, retainVmLaunchHandles(vmLaunch))
        const current = yield* readRecord(placeId)
        if (current === undefined || current.kind === "terminal") {
          return yield* Effect.fail(
            new CellCustodianError({
              code: "host_operation_failed",
              message: "Firecracker cell custody state was lost during launch.",
              placeId,
              generation: request.admission.generation,
              fence: request.admission.fence,
              step: "publish_active",
              cleanupFailure: null,
            }),
          )
        }
        const census = yield* retentionCensus()
        const receipt = yield* makeReceipt(current, "active", census)
        yield* writeRecord({ ...current, state: "active", receipt })
        yield* Effect.forkIn(
          supervise(current.identity, "await_vm_exit", vmLaunch.process),
          serviceScope,
        )
        return receipt
      })

    const allocate = (boundaryValue: CellCustodianBoundaryValue) =>
      decodeAllocationRequest(boundaryValue).pipe(
        Effect.mapError(boundaryError),
        Effect.flatMap((request) =>
          lifecycle.withPermits(1)(
            Effect.gen(function* () {
              const placeId = request.admission.placeId
              const existing = yield* readRecord(placeId)
              if (existing !== undefined) {
                const current = existing.identity
                if (request.admission.generation < current.generation) {
                  return yield* Effect.fail(
                    referenceError("stale_generation", {
                      schemaVersion: FIRECRACKER_CELL_CUSTODIAN_SCHEMA_VERSION,
                      placeId,
                      generation: request.admission.generation,
                      fence: request.admission.fence,
                    }),
                  )
                }
                if (
                  request.admission.generation === current.generation &&
                  request.admission.fence < current.fence
                ) {
                  return yield* Effect.fail(
                    referenceError("stale_fence", {
                      schemaVersion: FIRECRACKER_CELL_CUSTODIAN_SCHEMA_VERSION,
                      placeId,
                      generation: request.admission.generation,
                      fence: request.admission.fence,
                    }),
                  )
                }
                if (
                  request.admission.generation === current.generation &&
                  request.admission.fence === current.fence
                ) {
                  if (
                    request.requestFingerprint !==
                    existing.identity.requestFingerprint
                  ) {
                    return yield* Effect.fail(allocationIdentityError(request))
                  }
                  if (existing.allocationFailure !== null) {
                    return yield* Effect.fail(existing.allocationFailure)
                  }
                  if (existing.receipt !== null) {
                    return existing.receipt
                  }
                  return yield* Effect.fail(
                    referenceError("current_generation_conflict", {
                      schemaVersion: FIRECRACKER_CELL_CUSTODIAN_SCHEMA_VERSION,
                      placeId,
                      generation: request.admission.generation,
                      fence: request.admission.fence,
                    }),
                  )
                }
                if (existing.kind === "live") {
                  return yield* Effect.fail(
                    referenceError("current_generation_conflict", {
                      schemaVersion: FIRECRACKER_CELL_CUSTODIAN_SCHEMA_VERSION,
                      placeId,
                      generation: request.admission.generation,
                      fence: request.admission.fence,
                    }),
                  )
                }
              }
              const census = yield* retentionCensus()
              if (
                existing === undefined &&
                census.retainedVmIdentities >=
                  configuration.maximumRetainedVmIdentities &&
                !(yield* forgetLongestSettledIdentity)
              ) {
                return yield* Effect.fail(retentionCapacityError(request))
              }
              if (
                census.activeVmIdentities >=
                configuration.maximumActiveVmIdentities
              ) {
                return yield* Effect.fail(activeCapacityError(request))
              }
              const record: CellCustodianLiveRecord = {
                kind: "live",
                operationGate: yield* Semaphore.make(1),
                identity: cellCustodianIdentity(request),
                request,
                state: "allocating",
                handles: {},
                receipt: null,
                allocationFailure: null,
                privateFirstHostFailure: null,
                privateCleanupFailures: [],
                latestCleanupFailure: null,
                cleanupFailureTotalObserved: 0,
                cleanupFailures: [],
              }
              yield* writeRecord(record)
              return yield* construct(request).pipe(
                Effect.onError((cause) =>
                  Effect.gen(function* () {
                    const failed = yield* readRecord(placeId)
                    if (failed === undefined || failed.kind === "terminal")
                      return
                    const constructionError = Cause.findErrorOption(cause)
                    const terminalFailure = {
                      ...failed,
                      allocationFailure:
                        failed.allocationFailure ??
                        (Option.isSome(constructionError)
                          ? constructionError.value
                          : new CellCustodianError({
                              code: "host_operation_failed",
                              message:
                                "Firecracker cell construction stopped before the cell was active.",
                              placeId,
                              generation: request.admission.generation,
                              fence: request.admission.fence,
                              step: "construct",
                              cleanupFailure: null,
                            })),
                    }
                    yield* writeRecord(terminalFailure)
                    yield* cleanupRecord(terminalFailure, null).pipe(
                      Effect.ignore,
                    )
                  }),
                ),
              )
            }),
          ),
        ),
      )

    const executeHostOperation = (boundaryValue: CellCustodianBoundaryValue) =>
      Schema.decodeUnknownEffect(
        FirecrackerOwnedCommandSchema,
        strictBoundaryDecodeOptions,
      )(boundaryValue).pipe(
        Effect.mapError(boundaryError),
        Effect.flatMap(({ target, command }) =>
          withCellOperation(
            {
              schemaVersion: FIRECRACKER_CELL_CUSTODIAN_SCHEMA_VERSION,
              placeId: target.placeId,
              generation: target.generation,
              fence: target.fence,
            },
            Effect.gen(function* () {
              const reference: CellCustodianReference = {
                schemaVersion: FIRECRACKER_CELL_CUSTODIAN_SCHEMA_VERSION,
                placeId: target.placeId,
                generation: target.generation,
                fence: target.fence,
              }
              const record = yield* requireCurrentRecord(reference)
              if (
                record.kind !== "live" ||
                record.state !== "active" ||
                record.request.admission.slice.sliceRef !== target.sliceRef ||
                record.request.jailer.jailerId !== target.jailerId
              )
                return yield* Effect.fail(boundaryError())
              const { jailRoot, apiSocket, cgroup, networkNamespace } =
                record.handles
              if (
                jailRoot === undefined ||
                apiSocket === undefined ||
                cgroup === undefined ||
                networkNamespace === undefined
              )
                return yield* Effect.fail(boundaryError())
              return yield* runHost(
                record.request,
                "perform_owned_operation",
                host.performOperation(
                  {
                    placeId: target.placeId,
                    generation: target.generation,
                    fence: target.fence,
                    networkNamespace: networkNamespace.handle,
                    jailRoot: jailRoot.handle,
                    apiSocket: apiSocket.handle,
                    cgroup: cgroup.handle,
                    memoryBytes:
                      record.request.admission.reservation.memoryBytes,
                  },
                  command,
                ),
              )
            }),
          ),
        ),
      )

    const transition = (
      boundaryValue: CellCustodianBoundaryValue,
      completedState: "released" | "fenced",
    ) =>
      decodeReference(boundaryValue).pipe(
        Effect.mapError(boundaryError),
        Effect.flatMap((reference) =>
          lifecycle.withPermits(1)(
            withCellOperation(
              reference,
              Effect.gen(function* () {
                const record = yield* requireCurrentRecord(reference)
                if (record.kind === "terminal") {
                  if (record.receipt === null) {
                    return yield* Effect.fail(boundaryError())
                  }
                  return record.receipt
                }
                const receipt = yield* cleanupRecord(record, completedState)
                if (receipt === null) {
                  return yield* Effect.fail(boundaryError())
                }
                return receipt
              }),
            ),
          ),
        ),
      )

    const observeCurrent = (placeId: string) =>
      lifecycle.withPermits(1)(
        Effect.gen(function* () {
          const record = yield* readRecord(placeId)
          if (record === undefined) return null
          if (record.receipt === null)
            return yield* Effect.fail(
              new CellCustodianError({
                code: "host_operation_failed",
                message: "Firecracker cell has no published custody receipt.",
                placeId,
                generation: record.identity.generation,
                fence: record.identity.fence,
                step: "observe",
                cleanupFailure: null,
              }),
            )
          return record.receipt
        }),
      )

    const observe = (boundaryValue: CellCustodianBoundaryValue) =>
      decodeReference(boundaryValue).pipe(
        Effect.mapError(boundaryError),
        Effect.flatMap((reference) =>
          lifecycle.withPermits(1)(
            Effect.gen(function* () {
              const record = yield* requireCurrentRecord(reference)
              if (record.receipt === null) {
                return yield* Effect.fail(
                  new CellCustodianError({
                    code: "host_operation_failed",
                    message:
                      "Firecracker cell has no published custody receipt.",
                    placeId: reference.placeId,
                    generation: reference.generation,
                    fence: reference.fence,
                    step: "observe",
                    cleanupFailure: null,
                  }),
                )
              }
              return record.receipt
            }),
          ),
        ),
      )

    yield* Effect.addFinalizer(() =>
      lifecycle.withPermits(1)(
        Effect.gen(function* () {
          const state = yield* Ref.get(records)
          for (const record of state.values()) {
            if (record.kind === "live") {
              const reference: CellCustodianReference = {
                schemaVersion: FIRECRACKER_CELL_CUSTODIAN_SCHEMA_VERSION,
                ...record.identity,
              }
              yield* withCellOperation(
                reference,
                Effect.gen(function* () {
                  const current = yield* requireCurrentRecord(reference)
                  if (current.kind === "live")
                    yield* cleanupRecord(current, "fenced")
                }),
              ).pipe(Effect.ignore)
            }
          }
        }),
      ),
    )

    return CellCustodian.of({
      allocate,
      executeHostOperation,
      release: (boundaryValue) => transition(boundaryValue, "released"),
      fence: (boundaryValue) => transition(boundaryValue, "fenced"),
      recoverCleanup: (boundaryValue) => transition(boundaryValue, "fenced"),
      observe,
      observeCurrent,
      retentionCensus: retentionCensus(),
      vmsEnded: Stream.fromPubSub(vmsEnded),
    })
  })

export const makeCellCustodian = (
  host: CellCustodianHostApi,
  configuration: CellCustodianConfig,
): Effect.Effect<CellCustodianApi, CellCustodianError, Scope.Scope> =>
  Effect.gen(function* () {
    const decodedConfiguration = yield* decodeCellCustodianConfig(
      configuration,
    ).pipe(Effect.mapError(boundaryError))
    const scope = yield* Effect.scope
    return yield* makeCellCustodianService(host, decodedConfiguration, scope)
  })

export const CellCustodianLive = (configuration: CellCustodianConfig) =>
  Layer.effect(
    CellCustodian,
    Effect.gen(function* () {
      const decodedConfiguration = yield* decodeCellCustodianConfig(
        configuration,
      ).pipe(Effect.mapError(boundaryError))
      const host = yield* CellCustodianHost
      const scope = yield* Effect.scope
      return yield* makeCellCustodianService(host, decodedConfiguration, scope)
    }),
  )
