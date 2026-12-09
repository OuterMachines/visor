import {
  MANAGED_GUEST_IMAGE_BYTES,
  managedGuestBootPrefix,
  managedGuestSetupBootArgument,
  ManagedGuestImageManifestSchema,
} from "#visor/firecracker/guest-image"
import { bindFirecrackerManagedImage } from "#visor/firecracker/image-runtime"
import { planExecFenceInstall } from "#visor/agent/fence"
import {
  PositiveIntegerSchema,
  RefSchema,
  Sha256Schema,
} from "#visor/shared/primitives"
import { sha256 } from "#visor/shared/crypto"
import { Data, Effect, Predicate, Schema } from "effect"
import {
  FIRECRACKER_READ_ONLY_DISK_JAIL_PATH,
  planFirecrackerBoot,
  planFirecrackerRestore,
} from "#visor/firecracker/boot-plan"
import { type FirecrackerCellAdmission } from "#visor/firecracker/cell-contract"
import {
  CellCustodian,
  type FirecrackerBaseDisk,
  type CellCustodianAllocationRequest,
  type CellCustodianApi,
  type CellCustodianError,
  type CellCustodianReference,
  FIRECRACKER_CELL_CUSTODIAN_SCHEMA_VERSION,
} from "#visor/firecracker/cell-custodian"
import {
  cellMemoryCeilingBytes,
  makeCellSlicePlan,
} from "#visor/firecracker/cell-slice"
import {
  planFirecrackerEgressRoute,
  planFirecrackerNetworkSlot,
  type FirecrackerEgressPolicySnapshot,
} from "#visor/firecracker/egress-route"
import {
  FirecrackerHostBroker,
  type FirecrackerCellTarget,
  type FirecrackerHostBrokerApi,
  type FirecrackerJsonValue,
} from "#visor/firecracker/host-broker"
import {
  decideFirecrackerEligibility,
  FirecrackerHostProbe,
  type FirecrackerHostProbeApi,
} from "#visor/firecracker/host-eligibility"
import {
  executeFirecrackerBootPlan,
  executeFirecrackerRestorePlan,
  type FirecrackerPlanExecutionError,
} from "#visor/firecracker/plan-executor"
import { FirecrackerArtifactPackSchema } from "#visor/firecracker/artifact-pack"
import { strictBoundaryDecodeOptions } from "#visor/firecracker/schema-boundary"
import {
  FIRECRACKER_STATE_FLIP_DEADLINE_MAX_MS,
  FirecrackerRateLimiterPatchSchema,
  type FirecrackerCompatibilityIdentity,
  FIRECRACKER_COMPATIBILITY_IDENTITY_SCHEMA_VERSION,
} from "#visor/firecracker/boot-compatibility"
import {
  EXEC_COMMAND_PROTOCOL_VERSION,
  EXEC_FENCE_PROTOCOL_VERSION,
} from "#visor/agent/protocol"
import { issueVmLease } from "#visor/firecracker/lease"
import * as Hex from "effect/encoding/Hex"

export const FIRECRACKER_VMS_CONFIG_SCHEMA_VERSION =
  "visor.firecracker-provider-config.v2" as const

const FIRECRACKER_MEBIBYTE_BYTES = 1_048_576
const FIRECRACKER_GIBIBYTE_BYTES = 1_073_741_824
export const FIRECRACKER_RETAINED_VM_LIMIT = 1024
export const FIRECRACKER_ACTIVE_CELL_LIMIT = 8
const FIRECRACKER_CPU_PERIOD_MICROS = 100_000

export const FIRECRACKER_VM_DISK_DEFAULT_BYTES = 64 * FIRECRACKER_GIBIBYTE_BYTES
export const FIRECRACKER_VM_DISK_MAXIMUM_BYTES =
  256 * FIRECRACKER_GIBIBYTE_BYTES

export const FIRECRACKER_VM_SIZES = {
  cpuCount: { minimum: 1, maximum: 8 },
  memoryBytes: {
    minimum: 512 * FIRECRACKER_MEBIBYTE_BYTES,
    maximum: 16_384 * FIRECRACKER_MEBIBYTE_BYTES,
  },
} as const

const PositiveInteger = Schema.Int.check(Schema.isGreaterThan(0))

export const VmSizeSchema = Schema.Struct({
  memoryBytes: PositiveInteger.check(
    Schema.makeFilter((value) =>
      value % FIRECRACKER_MEBIBYTE_BYTES === 0
        ? undefined
        : "VM memory must be a whole number of MiB.",
    ),
  ),
  cpuCount: PositiveInteger,
})
export type VmSize = Schema.Schema.Type<typeof VmSizeSchema>

export const VmDiskBytesSchema = PositiveInteger.check(
  Schema.makeFilter((value) =>
    value % FIRECRACKER_GIBIBYTE_BYTES === 0 &&
    value >= FIRECRACKER_VM_DISK_DEFAULT_BYTES &&
    value <= FIRECRACKER_VM_DISK_MAXIMUM_BYTES
      ? undefined
      : "A VM's disk is a whole number of GiB from 64 GiB to 256 GiB.",
  ),
)

export const VmStartSchema = Schema.Struct({
  restored: Schema.Boolean,
  restoreFailure: Schema.optional(Schema.String.check(Schema.isMinLength(1))),
})
export type VmStart = Schema.Schema.Type<typeof VmStartSchema>

const JailPathSchema = Schema.Trim.check(
  Schema.isMinLength(1),
  Schema.isMaxLength(2_048),
  Schema.isPattern(/^\//u),
)

export const FirecrackerVmsConfigSchema = Schema.Struct({
  schemaVersion: Schema.Literal(FIRECRACKER_VMS_CONFIG_SCHEMA_VERSION),
  managedImage: ManagedGuestImageManifestSchema,
  artifactPack: FirecrackerArtifactPackSchema,
  host: Schema.Struct({
    cpuTemplate: Schema.NullOr(RefSchema),
    cpuModelFingerprint: Sha256Schema,
    smt: Schema.Literal(false),
  }),
  jailer: Schema.Struct({
    uidBase: Schema.Int.check(Schema.isGreaterThanOrEqualTo(1_000)),
    gidBase: Schema.Int.check(Schema.isGreaterThanOrEqualTo(1_000)),
  }),
  vsockGuestCid: Schema.Int.check(Schema.isGreaterThanOrEqualTo(3)),
  cleanupTimeoutMs: PositiveIntegerSchema,
  stateFlipDeadlineMs: PositiveIntegerSchema.check(
    Schema.isLessThanOrEqualTo(FIRECRACKER_STATE_FLIP_DEADLINE_MAX_MS),
  ),
  rateLimiterPatches: Schema.Array(FirecrackerRateLimiterPatchSchema),
  jailPaths: Schema.Struct({
    guestKernel: JailPathSchema,
    privateDisk: JailPathSchema,
    vsock: JailPathSchema,
  }),
})

export type FirecrackerVmsConfig = Schema.Schema.Type<
  typeof FirecrackerVmsConfigSchema
>

type MachineRestore = {
  readonly disk: FirecrackerBaseDisk
  readonly snapshotPath: string
  readonly memoryPath: string
  readonly leaseId: string
  readonly epoch: number
  readonly tokenHash: string
}

type VmBoundaryValue = Schema.Schema.Type<typeof Schema.Unknown>

export class FirecrackerVmError extends Data.TaggedError("FirecrackerVmError")<{
  readonly code: string
  readonly message: string
  readonly retryable: boolean
  readonly cause?: VmBoundaryValue
}> {}

const vmError = (
  code: string,
  message: string,
  cause?: VmBoundaryValue,
  retryable = false,
) =>
  new FirecrackerVmError(
    cause === undefined
      ? { code, message, retryable }
      : { code, message, retryable, cause },
  )

const textEncoder = new TextEncoder()

const digestText = (text: string) =>
  sha256(textEncoder.encode(text)).pipe(
    Effect.map((bytes) => `sha256:${Hex.encode(bytes)}`),
    Effect.orDie,
  )

const sortedKeysReplacer = (
  _key: string,
  value: FirecrackerJsonValue,
): FirecrackerJsonValue => {
  if (Array.isArray(value) || !Predicate.isObject(value)) return value
  const sorted: Record<string, FirecrackerJsonValue> = {}
  for (const key of Object.keys(value).sort()) {
    const entry = value[key]
    if (Schema.is(Schema.Json)(entry)) sorted[key] = entry
  }
  return sorted
}

export const canonicalJsonText = (value: FirecrackerJsonValue) =>
  JSON.stringify(value, sortedKeysReplacer)

const digestJson = (value: FirecrackerJsonValue) =>
  digestText(canonicalJsonText(value))

const hostUnavailable = (message: string, cause?: VmBoundaryValue) =>
  vmError("host_unavailable", message, cause, true)

const validationFailed = (message: string, cause?: VmBoundaryValue) =>
  vmError("validation_failed", message, cause)

const admissionRefused = (message: string) =>
  vmError("admission_refused", message)

const launchFailed = (message: string, cause?: VmBoundaryValue) =>
  vmError("launch_failed", message, cause)

const custodianLaunchError = (error: CellCustodianError) => {
  switch (error.code) {
    case "retention_capacity_exhausted":
    case "capacity_exhausted":
      return vmError("resource_exhausted", error.message, error, true)
    case "kvm_unavailable":
    case "jailer_unavailable":
    case "privilege_unavailable":
      return hostUnavailable(error.message, error)
    case "schema_refused":
      return validationFailed(error.message, error)
    default:
      return launchFailed(error.message, error)
  }
}

const planExecutionError = (error: FirecrackerPlanExecutionError) =>
  launchFailed(
    `Firecracker ${error.plan} plan failed at ${error.step}: ${error.message}`,
    error,
  )

export const firecrackerMemoryReservationBytes = (bytes: number) =>
  Math.max(1, Math.ceil(bytes / FIRECRACKER_MEBIBYTE_BYTES)) *
  FIRECRACKER_MEBIBYTE_BYTES

const decodeConfig = Schema.decodeUnknownEffect(
  FirecrackerVmsConfigSchema,
  strictBoundaryDecodeOptions,
)

export const firecrackerMachineIdentity = (input: {
  readonly config: FirecrackerVmsConfig
  readonly namespace: string
  readonly setupDigest: string | null
  readonly imageSha256: string | null
  readonly runtimeSha256: string
  readonly execServerSha256: string
  readonly resources: CellResources
}) =>
  firecrackerVmDigest({
    compatibility: compatibilityIdentity(input.config),
    config: input.config,
    setupDigest: input.setupDigest,
    imageSha256: input.imageSha256,
    execServerSha256: input.execServerSha256,
  }).pipe(
    Effect.map((environmentDigest) => ({
      namespace: input.namespace,
      environmentDigest,
      runtimeSha256: input.runtimeSha256,
      vcpuCount: Math.max(1, Math.ceil(input.resources.cpuMillis / 1_000)),
      memoryBytes: firecrackerMemoryReservationBytes(
        input.resources.memoryBytes,
      ),
      diskBytes: input.resources.diskBytes,
    })),
  )

const digestOfParts = (parts: Readonly<Record<string, string | null>>) =>
  sha256(
    textEncoder.encode(
      JSON.stringify(
        Object.keys(parts)
          .sort()
          .map((key) => [key, parts[key]]),
      ),
    ),
  ).pipe(
    Effect.map((bytes) => `sha256:${Hex.encode(bytes)}`),
    Effect.mapError((cause) =>
      validationFailed("A VM digest could not be computed.", cause),
    ),
  )

const firecrackerVmDigest = (input: {
  readonly compatibility: FirecrackerCompatibilityIdentity
  readonly config: FirecrackerVmsConfig
  readonly setupDigest: string | null
  readonly imageSha256: string | null
  readonly execServerSha256: string
}) =>
  digestOfParts({
    firecracker: input.compatibility.firecracker.digest,
    jailer: input.config.artifactPack.artifacts.jailer.digest,
    kernel: input.compatibility.guestKernelDigest,
    rootfs: input.imageSha256 ?? input.compatibility.rootfsDigest,
    execServer: input.execServerSha256,
    setup: input.setupDigest,
  })

const compatibilityIdentity = (
  config: FirecrackerVmsConfig,
): FirecrackerCompatibilityIdentity => ({
  schemaVersion: FIRECRACKER_COMPATIBILITY_IDENTITY_SCHEMA_VERSION,
  providerId: "visor-firecracker",
  architecture: config.artifactPack.architecture,
  firecracker: {
    version: config.artifactPack.artifacts.firecracker.version,
    digest: config.artifactPack.artifacts.firecracker.digest,
  },
  guestKernelDigest: config.artifactPack.artifacts.guestKernel.digest,
  rootfsDigest: config.artifactPack.artifacts.rootfs.digest,
  execServer: {
    protocolVersion: EXEC_COMMAND_PROTOCOL_VERSION,
  },
  cpuTemplate: config.host.cpuTemplate,
  cpuModelFingerprint: config.host.cpuModelFingerprint,
  smt: config.host.smt,
  storageFormat: "ext4_private_generation",
})

interface CellIdentity {
  readonly placeId: string
  readonly generation: number
  readonly fence: number
}

export interface CellResources {
  readonly cpuMillis: number
  readonly memoryBytes: number
  readonly processCount: number
  readonly diskBytes: number
}

interface AllocationInput {
  readonly identity: CellIdentity
  readonly launchId: string
  readonly resources: CellResources
  readonly slotIndex: number
  readonly execFenceInstall: FirecrackerCellAdmission["execFenceInstall"]
  readonly baseDisk: FirecrackerBaseDisk | null
  readonly readOnlyDisk: string
  readonly machineState: {
    readonly snapshotPath: string
    readonly memoryPath: string
  } | null
}

const FIRECRACKER_DIAL_PORT = 10242

export type FirecrackerCellDial = {
  readonly listen: (input: {
    readonly target: FirecrackerCellTarget
    readonly uid: number
    readonly gid: number
  }) => Effect.Effect<void, FirecrackerVmError>
}

interface BootCellInput {
  readonly dial: FirecrackerCellDial
  readonly identity: CellIdentity
  readonly launchId: string
  readonly resources: CellResources
  readonly slotIndex: number
  readonly egressPolicy: FirecrackerEgressPolicySnapshot
  readonly extraBootArguments: ReadonlyArray<string>
  readonly baseDisk: FirecrackerBaseDisk | null
  readonly readOnlyDisk: string
  readonly uplink: boolean
}

export const FIRECRACKER_CELL_RESOURCES: CellResources = {
  cpuMillis: 2_000,
  memoryBytes: 2_147_483_648,
  processCount: 64,
  diskBytes: Math.max(
    MANAGED_GUEST_IMAGE_BYTES,
    FIRECRACKER_VM_DISK_DEFAULT_BYTES,
  ),
}

export const firecrackerCellResources = (
  size: VmSize | undefined,
  diskBytes?: number,
): Effect.Effect<CellResources, FirecrackerVmError> => {
  const disk = {
    diskBytes: Math.max(
      MANAGED_GUEST_IMAGE_BYTES,
      diskBytes ?? FIRECRACKER_CELL_RESOURCES.diskBytes,
    ),
  }
  if (size === undefined)
    return Effect.succeed({ ...FIRECRACKER_CELL_RESOURCES, ...disk })
  const fits =
    size.memoryBytes >= FIRECRACKER_VM_SIZES.memoryBytes.minimum &&
    size.memoryBytes <= FIRECRACKER_VM_SIZES.memoryBytes.maximum &&
    size.cpuCount >= FIRECRACKER_VM_SIZES.cpuCount.minimum &&
    size.cpuCount <= FIRECRACKER_VM_SIZES.cpuCount.maximum
  return fits
    ? Effect.succeed({
        ...FIRECRACKER_CELL_RESOURCES,
        ...disk,
        cpuMillis: size.cpuCount * 1_000,
        memoryBytes: size.memoryBytes,
      })
    : Effect.fail(
        vmError(
          "size_refused",
          "vm_size_unavailable: the requested VM size is outside the sizes a Firecracker VM offers.",
        ),
      )
}

export const requireFirecrackerEligibleHost = (
  config: FirecrackerVmsConfig,
  probe: FirecrackerHostProbeApi,
) =>
  Effect.gen(function* () {
    const data = yield* probe.observe.pipe(
      Effect.mapError((error) =>
        hostUnavailable("Firecracker host data could not be observed.", error),
      ),
    )
    const eligibility = yield* decideFirecrackerEligibility({
      facts: data,
      artifactPack: config.artifactPack,
    }).pipe(
      Effect.mapError((error) =>
        hostUnavailable("Firecracker eligibility could not be decided.", error),
      ),
    )
    if (eligibility.disposition === "ineligible") {
      return yield* Effect.fail(
        hostUnavailable(
          `Firecracker host is ineligible: ${eligibility.refusals.join(", ")}.`,
        ),
      )
    }
    return eligibility
  })

const makeFirecrackerVmService = (
  config: FirecrackerVmsConfig,
  cellPrefix: string,
  custodian: CellCustodianApi,
  probe: FirecrackerHostProbeApi,
  broker: FirecrackerHostBrokerApi,
) =>
  Effect.gen(function* () {
    const compatibility = compatibilityIdentity(config)

    const requireEligibleHost = requireFirecrackerEligibleHost(config, probe)

    const buildAllocation = (
      input: AllocationInput,
    ): Effect.Effect<
      {
        readonly allocation: CellCustodianAllocationRequest
        readonly target: FirecrackerCellTarget
      },
      FirecrackerVmError
    > =>
      Effect.gen(function* () {
        const resources = input.resources
        const vcpuCount = Math.max(1, Math.ceil(resources.cpuMillis / 1_000))
        const memoryBytes = firecrackerMemoryReservationBytes(
          resources.memoryBytes,
        )
        const vmCeiling = {
          cpuQuotaMicros: Math.max(
            1,
            Math.ceil(
              (resources.cpuMillis * FIRECRACKER_CPU_PERIOD_MICROS) / 1_000,
            ),
          ),
          cpuPeriodMicros: FIRECRACKER_CPU_PERIOD_MICROS,
          memoryMaxBytes: cellMemoryCeilingBytes(memoryBytes),
          processMax: resources.processCount,
        }
        const { placeId, generation, fence } = input.identity
        const sliceRef = `${cellPrefix}:${placeId}:g${generation}:f${fence}`
        const slice = yield* makeCellSlicePlan({
          sliceRef,
          ceiling: vmCeiling,
        }).pipe(
          Effect.mapError((error) => validationFailed(error.message, error)),
        )
        const requestFingerprint = yield* digestJson({
          launchId: input.launchId,
          placeId,
          generation,
          fence,
          slotIndex: input.slotIndex,
        })
        const jailerId = `cell-${requestFingerprint.slice(7, 39)}`
        const admission: FirecrackerCellAdmission = {
          operation: "allocate_cell",
          providerId: "visor-firecracker",
          placeId,
          generation,
          fence,
          architecture: config.artifactPack.architecture,
          workspaceIsolationOwner: "place_owned",
          reservation: {
            vcpuCount,
            memoryBytes,
            diskBytes: resources.diskBytes,
            overcommit: false,
          },
          slice,
          artifacts: config.artifactPack.artifacts,
          execFenceInstall: input.execFenceInstall,
        }
        const custody: CellCustodianAllocationRequest = {
          schemaVersion: FIRECRACKER_CELL_CUSTODIAN_SCHEMA_VERSION,
          requestFingerprint,
          admission,
          jailer: {
            jailerId,
            uid: config.jailer.uidBase + input.slotIndex,
            gid: config.jailer.gidBase + input.slotIndex,
          },
          cleanupTimeoutMs: config.cleanupTimeoutMs,
          readOnlyDisk: input.readOnlyDisk,
        }
        const disked: CellCustodianAllocationRequest =
          input.baseDisk === null
            ? custody
            : { ...custody, baseDisk: input.baseDisk }
        const allocation: CellCustodianAllocationRequest =
          input.machineState === null
            ? disked
            : { ...disked, machineState: input.machineState }
        const target: FirecrackerCellTarget = {
          placeId,
          generation,
          fence,
          sliceRef,
          jailerId,
        }
        return { allocation, target }
      })

    const referenceOf = (
      target: FirecrackerCellTarget,
    ): CellCustodianReference => ({
      schemaVersion: FIRECRACKER_CELL_CUSTODIAN_SCHEMA_VERSION,
      placeId: target.placeId,
      generation: target.generation,
      fence: target.fence,
    })

    const releaseCell = (
      target: FirecrackerCellTarget,
      uplinkSlot: number | null,
    ) =>
      (uplinkSlot === null
        ? Effect.void
        : broker.network.detachSetupUplink(uplinkSlot).pipe(Effect.result)
      ).pipe(
        Effect.andThen(broker.network.releaseRoute(target).pipe(Effect.result)),
        Effect.andThen(custodian.release(referenceOf(target))),
        Effect.asVoid,
        Effect.catchIf(
          (error) => error.code === "cell_not_found",
          () => Effect.void,
        ),
        Effect.orDie,
      )

    const applyEgress = (
      target: FirecrackerCellTarget,
      slotIndex: number,
      policy: FirecrackerEgressPolicySnapshot,
      uplink: boolean,
    ) =>
      Effect.gen(function* () {
        const slot = yield* planFirecrackerNetworkSlot({
          slotIndex,
          uplink,
        }).pipe(
          Effect.mapError((error) => validationFailed(error.message, error)),
        )
        const route = yield* planFirecrackerEgressRoute({
          operation: "plan_egress_route",
          placeId: target.placeId,
          generation: target.generation,
          fence: target.fence,
          slot,
          policy,
        }).pipe(
          Effect.mapError((error) => validationFailed(error.message, error)),
        )
        yield* broker.network
          .applyRoute(target, route)
          .pipe(
            Effect.mapError((error) =>
              launchFailed(
                `Firecracker egress route could not be programmed: ${error.message}`,
                error,
              ),
            ),
          )
        if (uplink)
          yield* broker.network
            .attachSetupUplink(target, slotIndex)
            .pipe(
              Effect.mapError((error) =>
                launchFailed(
                  `The setup VM's uplink and its rules could not be installed, so setup did not run: ${error.message}`,
                  error,
                ),
              ),
            )
        return slot
      })

    const bootCell = (input: BootCellInput) =>
      Effect.gen(function* () {
        yield* requireEligibleHost
        const issued = yield* issueVmLease({ epoch: input.identity.fence })
        const execFenceInstall = yield* planExecFenceInstall({
          cellId: input.identity.placeId,
          reason: "admit",
          previous: null,
          next: issued.fence,
        }).pipe(Effect.mapError((error) => admissionRefused(error.message)))
        const { allocation, target } = yield* buildAllocation({
          identity: input.identity,
          launchId: input.launchId,
          resources: input.resources,
          slotIndex: input.slotIndex,
          execFenceInstall,
          baseDisk: input.baseDisk,
          readOnlyDisk: input.readOnlyDisk,
          machineState: null,
        })
        const custody = yield* custodian
          .allocate(allocation)
          .pipe(Effect.mapError(custodianLaunchError))
        yield* Effect.gen(function* () {
          const slot = yield* applyEgress(
            target,
            input.slotIndex,
            input.egressPolicy,
            input.uplink,
          )
          yield* input.dial.listen({
            target,
            uid: allocation.jailer.uid,
            gid: allocation.jailer.gid,
          })
          const plan = yield* planFirecrackerBoot({
            operation: "plan_boot",
            managedImage: config.managedImage,
            admission: allocation.admission,
            slot,
            compatibility,
            vsockGuestCid: config.vsockGuestCid,
            paths: {
              guestKernelPath: config.jailPaths.guestKernel,
              privateDiskPath: config.jailPaths.privateDisk,
              readOnlyDiskPath: FIRECRACKER_READ_ONLY_DISK_JAIL_PATH,
              vsockUdsPath: config.jailPaths.vsock,
            },
            extraBootArguments: [...input.extraBootArguments],
            rateLimiterPatches: config.rateLimiterPatches,
            stateFlipDeadlineMs: config.stateFlipDeadlineMs,
            dialPort: FIRECRACKER_DIAL_PORT,
          }).pipe(
            Effect.mapError((error) => validationFailed(error.message, error)),
          )
          return yield* executeFirecrackerBootPlan({ plan, target }).pipe(
            Effect.mapError(planExecutionError),
            Effect.provideService(FirecrackerHostBroker, broker),
          )
        }).pipe(
          Effect.onError(() =>
            releaseCell(target, input.uplink ? input.slotIndex : null),
          ),
        )
        return {
          allocation,
          target,
          custody,
          execFenceInstall,
          lease: issued.lease,
        }
      })

    const restoreCell = (
      input: BootCellInput & { readonly restore: MachineRestore },
    ) =>
      Effect.gen(function* () {
        yield* requireEligibleHost
        const issued = yield* issueVmLease({
          leaseId: input.restore.leaseId,
          epoch: input.restore.epoch + input.identity.fence,
        })
        const execFenceInstall = yield* planExecFenceInstall({
          cellId: input.identity.placeId,
          reason: "wake",
          previous: {
            protocol: EXEC_FENCE_PROTOCOL_VERSION,
            leaseId: input.restore.leaseId,
            epoch: input.restore.epoch,
            tokenHash: input.restore.tokenHash,
          },
          next: issued.fence,
        }).pipe(Effect.mapError((error) => admissionRefused(error.message)))
        const { allocation, target } = yield* buildAllocation({
          identity: input.identity,
          launchId: input.launchId,
          resources: input.resources,
          slotIndex: input.slotIndex,
          execFenceInstall,
          baseDisk: input.restore.disk,
          readOnlyDisk: input.readOnlyDisk,
          machineState: {
            snapshotPath: input.restore.snapshotPath,
            memoryPath: input.restore.memoryPath,
          },
        })
        const custody = yield* custodian
          .allocate(allocation)
          .pipe(Effect.mapError(custodianLaunchError))
        yield* Effect.gen(function* () {
          yield* applyEgress(target, input.slotIndex, input.egressPolicy, false)
          yield* input.dial.listen({
            target,
            uid: allocation.jailer.uid,
            gid: allocation.jailer.gid,
          })
          const plan = yield* planFirecrackerRestore({
            admission: allocation.admission,
            rateLimiterPatches: config.rateLimiterPatches,
            stateFlipDeadlineMs: config.stateFlipDeadlineMs,
          }).pipe(
            Effect.mapError((error) => validationFailed(error.message, error)),
          )
          yield* executeFirecrackerRestorePlan({ plan, target }).pipe(
            Effect.mapError(planExecutionError),
            Effect.provideService(FirecrackerHostBroker, broker),
          )
        }).pipe(Effect.onError(() => releaseCell(target, null)))
        return {
          allocation,
          target,
          custody,
          execFenceInstall,
          lease: issued.lease,
        }
      })

    const openVmCell = (input: {
      readonly identity: CellIdentity
      readonly resources: CellResources
      readonly slotIndex: number
      readonly egressPolicy: FirecrackerEgressPolicySnapshot
      readonly launchId: string
      readonly baseDisk: FirecrackerBaseDisk | null
      readonly restore: MachineRestore | undefined
      readonly setupDigest: string | null
      readonly imageSha256: string | null
      readonly execServerSha256: string
      readonly readOnlyDisk: string
      readonly dial: FirecrackerCellDial
    }) =>
      Effect.gen(function* () {
        const cellInput: BootCellInput = {
          dial: input.dial,
          identity: input.identity,
          launchId: input.launchId,
          resources: input.resources,
          slotIndex: input.slotIndex,
          egressPolicy: input.egressPolicy,
          extraBootArguments: [],
          baseDisk: input.baseDisk,
          readOnlyDisk: input.readOnlyDisk,
          uplink: false,
        }
        const restore = input.restore
        const started =
          restore === undefined
            ? {
                booted: yield* bootCell(cellInput),
                start: { restored: false },
              }
            : yield* restoreCell({ ...cellInput, restore }).pipe(
                Effect.map((booted) => ({
                  booted,
                  start: { restored: true },
                })),
                Effect.catch((error) =>
                  bootCell({
                    ...cellInput,
                    identity: {
                      ...cellInput.identity,
                      fence: cellInput.identity.fence + 1,
                    },
                  }).pipe(
                    Effect.map((booted) => ({
                      booted,
                      start: {
                        restored: false,
                        restoreFailure: `The VM did not restore from the memory saved for it, so it booted instead: ${error.message}`,
                      },
                    })),
                  ),
                ),
              )
        const start: VmStart = started.start
        return {
          target: started.booted.target,
          lease: started.booted.lease,
          execFence: started.booted.execFenceInstall.metadata,
          start,
          environmentDigest: yield* firecrackerVmDigest({
            compatibility,
            config,
            setupDigest: input.setupDigest,
            imageSha256: input.imageSha256,
            execServerSha256: input.execServerSha256,
          }),
          release: releaseCell(started.booted.target, null),
        }
      })

    const bootSetupCell = (input: {
      readonly dial: FirecrackerCellDial
      readonly buildId: string
      readonly slotIndex: number
      readonly readOnlyDisk: string
      readonly egressPolicy: FirecrackerEgressPolicySnapshot
      readonly uplink: boolean
      readonly baseDisk: FirecrackerBaseDisk | null
    }) =>
      bootCell({
        dial: input.dial,
        identity: {
          placeId: `setup-${input.buildId}`,
          generation: 1,
          fence: 1,
        },
        launchId: `setup-${input.buildId}`,
        resources: FIRECRACKER_CELL_RESOURCES,
        slotIndex: input.slotIndex,
        egressPolicy: input.egressPolicy,
        extraBootArguments: [
          managedGuestSetupBootArgument(
            managedGuestBootPrefix(config.managedImage),
          ),
        ],
        baseDisk: input.baseDisk,
        readOnlyDisk: input.readOnlyDisk,
        uplink: input.uplink,
      }).pipe(
        Effect.map((booted) => ({
          target: booted.target,
          lease: booted.lease,
          execFence: booted.execFenceInstall.metadata,
          release: releaseCell(
            booted.target,
            input.uplink ? input.slotIndex : null,
          ),
        })),
      )

    const fence = (reference: CellCustodianReference) =>
      custodian.fence(reference).pipe(
        Effect.asVoid,
        Effect.catch((error) => {
          switch (error.code) {
            case "cell_not_found":
            case "stale_generation":
            case "stale_fence":
              return Effect.void
            case "current_generation_conflict":
              return Effect.fail(
                validationFailed(
                  "Firecracker recovery handle is ahead of broker custody.",
                  error,
                ),
              )
            default:
              return Effect.fail(
                vmError(
                  "shutdown",
                  "Firecracker could not fence an unsettled execution cell.",
                  error,
                ),
              )
          }
        }),
      )

    return {
      vmCells: { open: openVmCell, fence },
      setupCells: { boot: bootSetupCell },
    }
  })

export const makeFirecrackerVms = (
  configuration: FirecrackerVmsConfig,
  cellPrefix: string,
) =>
  Effect.gen(function* () {
    const config = yield* decodeConfig(configuration).pipe(
      Effect.mapError(() =>
        validationFailed("The Firecracker VM configuration was refused."),
      ),
    )
    yield* bindFirecrackerManagedImage({
      image: config.managedImage,
      pack: config.artifactPack,
    }).pipe(
      Effect.mapError(() =>
        validationFailed("The artifact pack does not bind its guest image."),
      ),
    )
    const custodian = yield* CellCustodian
    const probe = yield* FirecrackerHostProbe
    const broker = yield* FirecrackerHostBroker
    return yield* makeFirecrackerVmService(
      config,
      cellPrefix,
      custodian,
      probe,
      broker,
    )
  })

export type FirecrackerVms = Effect.Success<
  ReturnType<typeof makeFirecrackerVms>
>
