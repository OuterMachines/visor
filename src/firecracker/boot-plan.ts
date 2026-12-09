import {
  ManagedGuestImageManifestSchema,
  managedGuestBootPrefix,
} from "#visor/firecracker/guest-image"
import { managedFirecrackerBootArguments } from "#visor/firecracker/image-runtime"
import { ExecFenceMetadataSchema } from "#visor/agent/protocol"
import { PositiveIntegerSchema, RefSchema } from "#visor/shared/primitives"
import { Effect, Schema } from "effect"
import {
  FIRECRACKER_FOLDER_SLOTS,
  firecrackerFolderSlotDrive,
  firecrackerFolderSlotJailPath,
  firecrackerFolderSlotNumbers,
} from "#visor/firecracker/folder-disk-layout"
import { FirecrackerCellAdmissionSchema } from "#visor/firecracker/cell-contract"
import {
  FIRECRACKER_GUEST_NETWORK,
  FirecrackerNetworkSlotSchema,
} from "#visor/firecracker/egress-route"
import { strictBoundaryDecodeOptions } from "#visor/firecracker/schema-boundary"
import {
  FIRECRACKER_STATE_FLIP_DEADLINE_MAX_MS,
  FirecrackerCompatibilityIdentitySchema,
  FirecrackerRateLimiterPatchSchema,
} from "#visor/firecracker/boot-compatibility"

const FIRECRACKER_BOOT_PLAN_SCHEMA_VERSION =
  "visor.firecracker-boot-plan.v3" as const
const FIRECRACKER_RESTORE_PLAN_SCHEMA_VERSION =
  "visor.firecracker-restore-plan.v2" as const

const FIRECRACKER_MAX_VCPUS = 32
const FIRECRACKER_MEBIBYTE = 1_048_576
const FIRECRACKER_MINIMUM_GUEST_CID = 3

const JailPathSchema = Schema.Trim.check(
  Schema.isMinLength(1),
  Schema.isMaxLength(2_048),
  Schema.isPattern(/^\//u),
)

const BootArgumentSchema = Schema.String.check(
  Schema.isMinLength(1),
  Schema.isMaxLength(256),
  Schema.isPattern(/^[A-Za-z0-9_.=:,/@+-]+$/u),
)

export const FIRECRACKER_READ_ONLY_DISK_JAIL_PATH = "/agent.ext4"

const FirecrackerBootRequestSchema = Schema.Struct({
  operation: Schema.Literal("plan_boot"),
  managedImage: ManagedGuestImageManifestSchema,
  admission: FirecrackerCellAdmissionSchema,
  slot: FirecrackerNetworkSlotSchema,
  compatibility: FirecrackerCompatibilityIdentitySchema,
  vsockGuestCid: Schema.Int.check(
    Schema.isGreaterThanOrEqualTo(FIRECRACKER_MINIMUM_GUEST_CID),
  ),
  paths: Schema.Struct({
    guestKernelPath: JailPathSchema,
    privateDiskPath: JailPathSchema,
    readOnlyDiskPath: JailPathSchema,
    vsockUdsPath: JailPathSchema,
  }),
  extraBootArguments: Schema.Array(BootArgumentSchema),
  rateLimiterPatches: Schema.Array(FirecrackerRateLimiterPatchSchema),
  stateFlipDeadlineMs: PositiveIntegerSchema.check(
    Schema.isLessThanOrEqualTo(FIRECRACKER_STATE_FLIP_DEADLINE_MAX_MS),
  ),
  dialPort: PositiveIntegerSchema,
})

type FirecrackerBootRequest = Schema.Schema.Type<
  typeof FirecrackerBootRequestSchema
>

const FirecrackerApiCallSchema = Schema.Struct({
  method: Schema.Literals(["PUT", "PATCH"]),
  path: RefSchema,
})

const MachineConfigBodySchema = Schema.Struct({
  vcpu_count: Schema.Int.check(
    Schema.isGreaterThanOrEqualTo(1),
    Schema.isLessThanOrEqualTo(FIRECRACKER_MAX_VCPUS),
  ),
  mem_size_mib: PositiveIntegerSchema,
  smt: Schema.Literal(false),
  track_dirty_pages: Schema.Literal(true),
  cpu_template: Schema.NullOr(RefSchema),
})

const FirecrackerBootPlanBootSteps = [
  Schema.Struct({
    step: Schema.Literal("configure_machine"),
    api: FirecrackerApiCallSchema,
    body: MachineConfigBodySchema,
  }),
  Schema.Struct({
    step: Schema.Literal("configure_boot_source"),
    api: FirecrackerApiCallSchema,
    body: Schema.Struct({
      kernel_image_path: JailPathSchema,
      boot_args: Schema.String.check(Schema.isMinLength(1)),
    }),
  }),
  Schema.Struct({
    step: Schema.Literal("attach_private_task_disk"),
    api: FirecrackerApiCallSchema,
    body: Schema.Struct({
      drive_id: Schema.Literal("task"),
      path_on_host: JailPathSchema,
      is_root_device: Schema.Literal(true),
      is_read_only: Schema.Literal(false),
    }),
    privateToVm: Schema.Literal(true),
  }),
  Schema.Struct({
    step: Schema.Literal("attach_agent_disk"),
    api: FirecrackerApiCallSchema,
    body: Schema.Struct({
      drive_id: Schema.Literal("agent"),
      path_on_host: JailPathSchema,
      is_root_device: Schema.Literal(false),
      is_read_only: Schema.Literal(true),
    }),
  }),
  Schema.Struct({
    step: Schema.Literal("attach_folder_slots"),
    drives: Schema.Array(
      Schema.Struct({
        api: FirecrackerApiCallSchema,
        body: Schema.Struct({
          drive_id: Schema.String.check(Schema.isPattern(/^folder_[1-9]$/u)),
          path_on_host: JailPathSchema,
          is_root_device: Schema.Literal(false),
          is_read_only: Schema.Literal(false),
        }),
      }),
    ).check(Schema.isMaxLength(FIRECRACKER_FOLDER_SLOTS)),
  }),
  Schema.Struct({
    step: Schema.Literal("attach_network_interface"),
    api: FirecrackerApiCallSchema,
    body: Schema.Struct({
      iface_id: Schema.Literal("eth0"),
      guest_mac: Schema.Literal(FIRECRACKER_GUEST_NETWORK.guestMac),
      host_dev_name: Schema.Literal("tap0"),
    }),
    networkNamespace: RefSchema,
  }),
  Schema.Struct({
    step: Schema.Literal("configure_vsock"),
    api: FirecrackerApiCallSchema,
    body: Schema.Struct({
      guest_cid: Schema.Int.check(
        Schema.isGreaterThanOrEqualTo(FIRECRACKER_MINIMUM_GUEST_CID),
      ),
      uds_path: JailPathSchema,
    }),
  }),
  Schema.Struct({
    step: Schema.Literal("apply_rate_limiters"),
    patches: Schema.Array(FirecrackerRateLimiterPatchSchema),
  }),
  Schema.Struct({
    step: Schema.Literal("start_instance"),
    api: FirecrackerApiCallSchema,
    body: Schema.Struct({ action_type: Schema.Literal("InstanceStart") }),
    deadlineMs: PositiveIntegerSchema,
  }),
] as const

export const FirecrackerBootPlanSchema = Schema.Struct({
  schemaVersion: Schema.Literal(FIRECRACKER_BOOT_PLAN_SCHEMA_VERSION),
  providerId: Schema.Literal("visor-firecracker"),
  placeId: RefSchema,
  generation: PositiveIntegerSchema,
  fence: PositiveIntegerSchema,
  architecture: Schema.Literals(["aarch64", "x86_64"]),
  execFence: ExecFenceMetadataSchema,
  steps: Schema.Tuple(FirecrackerBootPlanBootSteps),
})

export type FirecrackerBootPlan = Schema.Schema.Type<
  typeof FirecrackerBootPlanSchema
>

type FirecrackerBootBoundaryValue = Schema.Schema.Type<typeof Schema.Unknown>

export const FirecrackerRestorePlanSchema = Schema.Struct({
  schemaVersion: Schema.Literal(FIRECRACKER_RESTORE_PLAN_SCHEMA_VERSION),
  placeId: RefSchema,
  generation: PositiveIntegerSchema,
  fence: PositiveIntegerSchema,
  execFence: ExecFenceMetadataSchema,
  load: Schema.Struct({
    api: FirecrackerApiCallSchema,
    body: Schema.Struct({
      snapshot_path: JailPathSchema,
      mem_backend: Schema.Struct({
        backend_type: Schema.Literal("File"),
        backend_path: JailPathSchema,
      }),
      enable_diff_snapshots: Schema.Literal(false),
      resume_vm: Schema.Literal(true),
    }),
    deadlineMs: PositiveIntegerSchema,
  }),
  rateLimiterPatches: Schema.Array(FirecrackerRateLimiterPatchSchema),
})

export type FirecrackerRestorePlan = Schema.Schema.Type<
  typeof FirecrackerRestorePlanSchema
>

export const FIRECRACKER_MACHINE_SNAPSHOT_JAIL_PATH = "/machine.snap"
export const FIRECRACKER_MACHINE_MEMORY_JAIL_PATH = "/machine.mem"

export const planFirecrackerRestore = (input: {
  readonly admission: Schema.Schema.Type<typeof FirecrackerCellAdmissionSchema>
  readonly rateLimiterPatches: ReadonlyArray<
    Schema.Schema.Type<typeof FirecrackerRateLimiterPatchSchema>
  >
  readonly stateFlipDeadlineMs: number
}) =>
  Effect.gen(function* () {
    const admission = input.admission
    const install = admission.execFenceInstall
    if (install.reason !== "wake")
      return yield* Effect.fail(
        bootError(
          "exec_fence_not_admit",
          "A restored VM rotates its exec server fence with wake.",
        ),
      )
    return yield* Schema.decodeUnknownEffect(
      FirecrackerRestorePlanSchema,
      strictBoundaryDecodeOptions,
    )({
      schemaVersion: FIRECRACKER_RESTORE_PLAN_SCHEMA_VERSION,
      placeId: admission.placeId,
      generation: admission.generation,
      fence: admission.fence,
      execFence: install.metadata,
      load: {
        api: { method: "PUT", path: "/snapshot/load" },
        body: {
          snapshot_path: FIRECRACKER_MACHINE_SNAPSHOT_JAIL_PATH,
          mem_backend: {
            backend_type: "File",
            backend_path: FIRECRACKER_MACHINE_MEMORY_JAIL_PATH,
          },
          enable_diff_snapshots: false,
          resume_vm: true,
        },
        deadlineMs: input.stateFlipDeadlineMs,
      },
      rateLimiterPatches: input.rateLimiterPatches,
    }).pipe(
      Effect.mapError(() =>
        bootError("schema_refused", "Firecracker restore plan was refused."),
      ),
    )
  })

class FirecrackerBootPlanError extends Schema.TaggedError<FirecrackerBootPlanError>()(
  "FirecrackerBootPlanError",
  {
    code: Schema.Literals([
      "schema_refused",
      "exec_fence_not_admit",
      "memory_not_mebibyte_aligned",
      "vcpu_count_unsupported",
      "artifact_compatibility_mismatch",
      "architecture_mismatch",
    ]),
    message: Schema.String,
  },
) {}

const bootError = (code: FirecrackerBootPlanError["code"], message: string) =>
  new FirecrackerBootPlanError({ code, message })

const decodeBootPlan = Schema.decodeUnknownEffect(
  FirecrackerBootPlanSchema,
  strictBoundaryDecodeOptions,
)

const machineConfigBody = (
  request: FirecrackerBootRequest,
): Schema.Schema.Type<typeof MachineConfigBodySchema> => ({
  vcpu_count: request.admission.reservation.vcpuCount,
  mem_size_mib:
    request.admission.reservation.memoryBytes / FIRECRACKER_MEBIBYTE,
  smt: false,
  track_dirty_pages: true,
  cpu_template: request.compatibility.cpuTemplate,
})

export const planFirecrackerBoot = (
  boundaryValue: FirecrackerBootBoundaryValue,
): Effect.Effect<FirecrackerBootPlan, FirecrackerBootPlanError> =>
  Schema.decodeUnknownEffect(
    FirecrackerBootRequestSchema,
    strictBoundaryDecodeOptions,
  )(boundaryValue).pipe(
    Effect.mapError(() =>
      bootError("schema_refused", "Firecracker boot request was refused."),
    ),
    Effect.flatMap((request) =>
      Effect.gen(function* () {
        const admission = request.admission
        const install = admission.execFenceInstall
        if (install.reason !== "admit") {
          return yield* Effect.fail(
            bootError(
              "exec_fence_not_admit",
              "A fresh boot installs an admit exec server fence; wake belongs to restore.",
            ),
          )
        }
        if (admission.reservation.memoryBytes % FIRECRACKER_MEBIBYTE !== 0) {
          return yield* Effect.fail(
            bootError(
              "memory_not_mebibyte_aligned",
              "Firecracker guest memory must be a whole number of mebibytes.",
            ),
          )
        }
        if (admission.reservation.vcpuCount > FIRECRACKER_MAX_VCPUS) {
          return yield* Effect.fail(
            bootError(
              "vcpu_count_unsupported",
              `Firecracker guests are bounded to ${FIRECRACKER_MAX_VCPUS} vCPUs.`,
            ),
          )
        }
        if (admission.architecture !== request.compatibility.architecture) {
          return yield* Effect.fail(
            bootError(
              "architecture_mismatch",
              "Boot compatibility identity must match the admitted architecture.",
            ),
          )
        }
        const artifacts = admission.artifacts
        const compatibility = request.compatibility
        if (
          artifacts.firecracker.digest !== compatibility.firecracker.digest ||
          artifacts.firecracker.version !== compatibility.firecracker.version ||
          artifacts.guestKernel.digest !== compatibility.guestKernelDigest ||
          artifacts.rootfs.digest !== compatibility.rootfsDigest
        ) {
          return yield* Effect.fail(
            bootError(
              "artifact_compatibility_mismatch",
              "Admitted pinned artifacts do not match the boot compatibility identity.",
            ),
          )
        }
        const managedArguments = yield* managedFirecrackerBootArguments(
          request.managedImage,
          admission.generation,
        ).pipe(
          Effect.mapError(() =>
            bootError(
              "artifact_compatibility_mismatch",
              "Managed guest boot identity was refused.",
            ),
          ),
        )
        const bootPrefix = managedGuestBootPrefix(request.managedImage)
        if (
          request.extraBootArguments.some(
            (argument) =>
              argument.startsWith(`${bootPrefix}.generation=`) ||
              argument.startsWith(`${bootPrefix}.dial=`) ||
              /^(?:root|init)=/u.test(argument),
          ) ||
          request.managedImage.kernel.sha256 !== artifacts.guestKernel.digest ||
          request.managedImage.rootfs.sha256 !== artifacts.rootfs.digest
        )
          return yield* Effect.fail(
            bootError(
              "artifact_compatibility_mismatch",
              "Boot request substituted managed guest artifacts, init, root or generation.",
            ),
          )
        const bootArguments = [
          ...managedArguments,
          request.slot.kernelBootArgument,
          `${bootPrefix}.dial=${String(request.dialPort)}`,
          ...request.extraBootArguments,
        ].join(" ")
        return yield* decodeBootPlan({
          schemaVersion: FIRECRACKER_BOOT_PLAN_SCHEMA_VERSION,
          providerId: "visor-firecracker",
          placeId: admission.placeId,
          generation: admission.generation,
          fence: admission.fence,
          architecture: admission.architecture,
          execFence: install.metadata,
          steps: [
            {
              step: "configure_machine",
              api: { method: "PUT", path: "/machine-config" },
              body: machineConfigBody(request),
            },
            {
              step: "configure_boot_source",
              api: { method: "PUT", path: "/boot-source" },
              body: {
                kernel_image_path: request.paths.guestKernelPath,
                boot_args: bootArguments,
              },
            },
            {
              step: "attach_private_task_disk",
              api: { method: "PUT", path: "/drives/task" },
              body: {
                drive_id: "task",
                path_on_host: request.paths.privateDiskPath,
                is_root_device: true,
                is_read_only: false,
              },
              privateToVm: true,
            },
            {
              step: "attach_agent_disk",
              api: { method: "PUT", path: "/drives/agent" },
              body: {
                drive_id: "agent",
                path_on_host: request.paths.readOnlyDiskPath,
                is_root_device: false,
                is_read_only: true,
              },
            },
            {
              step: "attach_folder_slots",
              drives: firecrackerFolderSlotNumbers.map((slot) => ({
                api: {
                  method: "PUT" as const,
                  path: `/drives/${firecrackerFolderSlotDrive(slot)}`,
                },
                body: {
                  drive_id: firecrackerFolderSlotDrive(slot),
                  path_on_host: firecrackerFolderSlotJailPath(slot),
                  is_root_device: false as const,
                  is_read_only: false as const,
                },
              })),
            },
            {
              step: "attach_network_interface",
              api: { method: "PUT", path: "/network-interfaces/eth0" },
              body: {
                iface_id: "eth0",
                guest_mac: FIRECRACKER_GUEST_NETWORK.guestMac,
                host_dev_name: "tap0",
              },
              networkNamespace: request.slot.networkNamespace,
            },
            {
              step: "configure_vsock",
              api: { method: "PUT", path: "/vsock" },
              body: {
                guest_cid: request.vsockGuestCid,
                uds_path: request.paths.vsockUdsPath,
              },
            },
            {
              step: "apply_rate_limiters",
              patches: request.rateLimiterPatches,
            },
            {
              step: "start_instance",
              api: { method: "PUT", path: "/actions" },
              body: { action_type: "InstanceStart" },
              deadlineMs: request.stateFlipDeadlineMs,
            },
          ],
        }).pipe(
          Effect.mapError(() =>
            bootError("schema_refused", "Firecracker boot plan was refused."),
          ),
        )
      }),
    ),
  )
