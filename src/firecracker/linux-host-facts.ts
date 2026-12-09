import { Clock, Effect, Layer, Schema } from "effect"
import { FileSystem } from "effect/FileSystem"
import { Path } from "effect/Path"
import {
  decodeFirecrackerHostFacts,
  FirecrackerHostArchitectureSchema,
  FirecrackerHostFactsError,
  FirecrackerHostPlatformSchema,
  FirecrackerHostProbe,
  type FirecrackerHostFacts,
  type FirecrackerHostProbeApi,
  FIRECRACKER_HOST_FACTS_SCHEMA_VERSION,
} from "#visor/firecracker/host-eligibility"
import { strictBoundaryDecodeOptions } from "#visor/firecracker/schema-boundary"

const AbsolutePathSchema = Schema.Trim.check(
  Schema.isMinLength(1),
  Schema.isMaxLength(2_048),
  Schema.isPattern(/^\//u),
)

export const LinuxHostFactsConfigSchema = Schema.Struct({
  platform: FirecrackerHostPlatformSchema,
  architecture: FirecrackerHostArchitectureSchema,
  kvmDevicePath: AbsolutePathSchema,
  cgroupUnifiedRoot: AbsolutePathSchema,
  procRoot: AbsolutePathSchema,
  sysRoot: AbsolutePathSchema,
})

export type LinuxHostFactsConfig = Schema.Schema.Type<
  typeof LinuxHostFactsConfigSchema
>

export const LINUX_HOST_FACTS_DEFAULT_ROOTS = {
  kvmDevicePath: "/dev/kvm",
  cgroupUnifiedRoot: "/sys/fs/cgroup",
  procRoot: "/proc",
  sysRoot: "/sys",
} as const

const hypervisorProductNames = ["KVM", "QEMU", "Virtual Machine", "VMware"]

export const makeLinuxHostProbe = (
  configuration: LinuxHostFactsConfig,
): Effect.Effect<
  FirecrackerHostProbeApi,
  FirecrackerHostFactsError,
  FileSystem | Path
> =>
  Effect.gen(function* () {
    const decodedConfiguration = yield* Schema.decodeUnknownEffect(
      LinuxHostFactsConfigSchema,
      strictBoundaryDecodeOptions,
    )(configuration).pipe(
      Effect.mapError(
        () =>
          new FirecrackerHostFactsError({
            code: "schema_refused",
            message: "Linux host-facts configuration was refused.",
          }),
      ),
    )
    const fileSystem = yield* FileSystem
    const path = yield* Path

    const exists = (target: string) =>
      fileSystem.exists(target).pipe(Effect.orElseSucceed(() => false))

    const accessible = (target: string, mode: "readable" | "writable") =>
      fileSystem.access(target, { [mode]: true }).pipe(
        Effect.as(true),
        Effect.orElseSucceed(() => false),
      )

    const readTrimmed = (target: string) =>
      fileSystem.readFileString(target).pipe(
        Effect.map((contents) => contents.trim()),
        Effect.option,
      )

    const observeKvm = Effect.gen(function* () {
      const devicePath = decodedConfiguration.kvmDevicePath
      const present = yield* exists(devicePath)
      if (!present) {
        return { devicePath, present, readable: false, writable: false }
      }
      const readable = yield* accessible(devicePath, "readable")
      const writable = yield* accessible(devicePath, "writable")
      return { devicePath, present, readable, writable }
    })

    const observeCgroup = Effect.gen(function* () {
      const unifiedRoot = decodedConfiguration.cgroupUnifiedRoot
      const controllersPath = path.join(unifiedRoot, "cgroup.controllers")
      const controllers = yield* readTrimmed(controllersPath)
      if (controllers._tag === "None") {
        return { unifiedRoot, present: false, controllers: [] }
      }
      return {
        unifiedRoot,
        present: true,
        controllers: controllers.value
          .split(/\s+/u)
          .filter((controller) => controller.length > 0)
          .sort(),
      }
    })

    const observeNestedVirtualization = Effect.gen(function* () {
      if (decodedConfiguration.architecture === "x86_64") {
        const cpuInfo = yield* readTrimmed(
          path.join(decodedConfiguration.procRoot, "cpuinfo"),
        )
        return (
          cpuInfo._tag === "Some" &&
          /\bflags\s*:.*\bhypervisor\b/u.test(cpuInfo.value)
        )
      }
      const deviceTreeHypervisor = yield* exists(
        path.join(
          decodedConfiguration.sysRoot,
          "firmware/devicetree/base/hypervisor",
        ),
      )
      if (deviceTreeHypervisor) {
        return true
      }
      const productName = yield* readTrimmed(
        path.join(decodedConfiguration.sysRoot, "class/dmi/id/product_name"),
      )
      return (
        productName._tag === "Some" &&
        hypervisorProductNames.some((name) => productName.value.includes(name))
      )
    })

    const observe: Effect.Effect<
      FirecrackerHostFacts,
      FirecrackerHostFactsError
    > = Effect.gen(function* () {
      const kernelRelease = yield* readTrimmed(
        path.join(decodedConfiguration.procRoot, "sys/kernel/osrelease"),
      )
      const kvm = yield* observeKvm
      const cgroup = yield* observeCgroup
      const nestedVirtualization = yield* observeNestedVirtualization
      const observedAtMillis = yield* Clock.currentTimeMillis
      return yield* decodeFirecrackerHostFacts({
        schemaVersion: FIRECRACKER_HOST_FACTS_SCHEMA_VERSION,
        platform: decodedConfiguration.platform,
        architecture: decodedConfiguration.architecture,
        kernelRelease:
          kernelRelease._tag === "Some" && kernelRelease.value.length > 0
            ? kernelRelease.value
            : null,
        kvm,
        cgroup,
        nestedVirtualization,
        observedAt: new Date(observedAtMillis).toISOString(),
      })
    })

    return { observe }
  })

export const LinuxHostProbeLive = (configuration: LinuxHostFactsConfig) =>
  Layer.effect(FirecrackerHostProbe, makeLinuxHostProbe(configuration))
