import { NonNegativeIntegerSchema, RefSchema } from "#visor/shared/primitives"
import { Context, Effect, Schema } from "effect"
import { FirecrackerArchitectureSchema } from "#visor/firecracker/cell-contract"
import {
  FirecrackerArtifactPackSchema,
  type FirecrackerArtifactPack,
} from "#visor/firecracker/artifact-pack"
import { strictBoundaryDecodeOptions } from "#visor/firecracker/schema-boundary"

const FIRECRACKER_ELIGIBILITY_SCHEMA_VERSION =
  "visor.firecracker-eligibility.v1" as const
export const FIRECRACKER_HOST_FACTS_SCHEMA_VERSION =
  "visor.firecracker-host-facts.v1" as const

export const FIRECRACKER_MINIMUM_KERNEL = { major: 5, minor: 14 } as const

export const FIRECRACKER_REQUIRED_CGROUP_CONTROLLERS: ReadonlyArray<string> = [
  "cpu",
  "memory",
  "pids",
]

export const FirecrackerHostPlatformSchema = Schema.Literals([
  "linux",
  "darwin",
  "windows",
  "other",
])

export const FirecrackerHostArchitectureSchema = Schema.Literals([
  "aarch64",
  "x86_64",
  "other",
])

export const FirecrackerHostFactsSchema = Schema.Struct({
  schemaVersion: Schema.Literal(FIRECRACKER_HOST_FACTS_SCHEMA_VERSION),
  platform: FirecrackerHostPlatformSchema,
  architecture: FirecrackerHostArchitectureSchema,
  kernelRelease: Schema.NullOr(RefSchema),
  kvm: Schema.Struct({
    devicePath: RefSchema,
    present: Schema.Boolean,
    readable: Schema.Boolean,
    writable: Schema.Boolean,
  }),
  cgroup: Schema.Struct({
    unifiedRoot: RefSchema,
    present: Schema.Boolean,
    controllers: Schema.Array(RefSchema),
  }),
  nestedVirtualization: Schema.Boolean,
  observedAt: RefSchema,
})

export type FirecrackerHostFacts = Schema.Schema.Type<
  typeof FirecrackerHostFactsSchema
>

export const FirecrackerEligibilityRefusalSchema = Schema.Literals([
  "platform_not_linux",
  "architecture_unsupported",
  "kernel_release_unknown",
  "kernel_too_old",
  "kvm_device_missing",
  "kvm_device_inaccessible",
  "cgroup_v2_unavailable",
  "cgroup_controllers_missing",
  "artifacts_unavailable",
  "artifacts_architecture_mismatch",
])

export type FirecrackerEligibilityRefusal = Schema.Schema.Type<
  typeof FirecrackerEligibilityRefusalSchema
>

const KernelVersionSchema = Schema.Struct({
  major: NonNegativeIntegerSchema,
  minor: NonNegativeIntegerSchema,
})

export const FirecrackerEligibilitySchema = Schema.Union([
  Schema.Struct({
    schemaVersion: Schema.Literal(FIRECRACKER_ELIGIBILITY_SCHEMA_VERSION),
    disposition: Schema.Literal("eligible"),
    architecture: FirecrackerArchitectureSchema,
    kernelRelease: RefSchema,
    kernelVersion: KernelVersionSchema,
    nestedVirtualization: Schema.Boolean,
    artifactPack: FirecrackerArtifactPackSchema,
    refusals: Schema.Array(FirecrackerEligibilityRefusalSchema).check(
      Schema.isMaxLength(0),
    ),
  }),
  Schema.Struct({
    schemaVersion: Schema.Literal(FIRECRACKER_ELIGIBILITY_SCHEMA_VERSION),
    disposition: Schema.Literal("ineligible"),
    architecture: FirecrackerHostArchitectureSchema,
    kernelRelease: Schema.NullOr(RefSchema),
    nestedVirtualization: Schema.Boolean,
    refusals: Schema.Array(FirecrackerEligibilityRefusalSchema).check(
      Schema.isMinLength(1),
    ),
  }),
])

export type FirecrackerEligibility = Schema.Schema.Type<
  typeof FirecrackerEligibilitySchema
>

const FirecrackerEligibilityRequestSchema = Schema.Struct({
  facts: FirecrackerHostFactsSchema,
  artifactPack: Schema.NullOr(FirecrackerArtifactPackSchema),
})

type FirecrackerEligibilityBoundaryValue = Schema.Schema.Type<
  typeof Schema.Unknown
>

export class FirecrackerEligibilityError extends Schema.TaggedError<FirecrackerEligibilityError>()(
  "FirecrackerEligibilityError",
  {
    code: Schema.Literals(["schema_refused", "host_ineligible"]),
    message: Schema.String,
    refusals: Schema.Array(FirecrackerEligibilityRefusalSchema),
  },
) {}

const kernelVersionPattern = /^(\d+)\.(\d+)/u

export const parseKernelVersion = (
  kernelRelease: string,
): { readonly major: number; readonly minor: number } | null => {
  const match = kernelVersionPattern.exec(kernelRelease)
  if (match === null) {
    return null
  }
  const major = Number(match[1])
  const minor = Number(match[2])
  return Number.isSafeInteger(major) && Number.isSafeInteger(minor)
    ? { major, minor }
    : null
}

const kernelMeetsFloor = (version: {
  readonly major: number
  readonly minor: number
}) =>
  version.major > FIRECRACKER_MINIMUM_KERNEL.major ||
  (version.major === FIRECRACKER_MINIMUM_KERNEL.major &&
    version.minor >= FIRECRACKER_MINIMUM_KERNEL.minor)

const collectRefusals = (
  facts: FirecrackerHostFacts,
  artifactPack: FirecrackerArtifactPack | null,
): ReadonlyArray<FirecrackerEligibilityRefusal> => {
  const refusals: Array<FirecrackerEligibilityRefusal> = []
  if (facts.platform !== "linux") {
    refusals.push("platform_not_linux")
  }
  if (facts.architecture === "other") {
    refusals.push("architecture_unsupported")
  }
  const kernelVersion =
    facts.kernelRelease === null
      ? null
      : parseKernelVersion(facts.kernelRelease)
  if (kernelVersion === null) {
    refusals.push("kernel_release_unknown")
  } else if (!kernelMeetsFloor(kernelVersion)) {
    refusals.push("kernel_too_old")
  }
  if (!facts.kvm.present) {
    refusals.push("kvm_device_missing")
  } else if (!facts.kvm.readable || !facts.kvm.writable) {
    refusals.push("kvm_device_inaccessible")
  }
  if (!facts.cgroup.present) {
    refusals.push("cgroup_v2_unavailable")
  } else if (
    FIRECRACKER_REQUIRED_CGROUP_CONTROLLERS.some(
      (controller) => !facts.cgroup.controllers.includes(controller),
    )
  ) {
    refusals.push("cgroup_controllers_missing")
  }
  if (artifactPack === null) {
    refusals.push("artifacts_unavailable")
  } else if (artifactPack.architecture !== facts.architecture) {
    refusals.push("artifacts_architecture_mismatch")
  }
  return refusals
}

const decodeEligibility = Schema.decodeUnknownEffect(
  FirecrackerEligibilitySchema,
  strictBoundaryDecodeOptions,
)

export const decideFirecrackerEligibility = (
  boundaryValue: FirecrackerEligibilityBoundaryValue,
): Effect.Effect<FirecrackerEligibility, FirecrackerEligibilityError> =>
  Schema.decodeUnknownEffect(
    FirecrackerEligibilityRequestSchema,
    strictBoundaryDecodeOptions,
  )(boundaryValue).pipe(
    Effect.mapError(
      () =>
        new FirecrackerEligibilityError({
          code: "schema_refused",
          message: "Firecracker eligibility request was refused.",
          refusals: [],
        }),
    ),
    Effect.flatMap(({ facts, artifactPack }) => {
      const refusals = collectRefusals(facts, artifactPack)
      const kernelVersion =
        facts.kernelRelease === null
          ? null
          : parseKernelVersion(facts.kernelRelease)
      const eligible =
        refusals.length === 0 &&
        artifactPack !== null &&
        facts.kernelRelease !== null &&
        kernelVersion !== null &&
        facts.architecture !== "other"
      return decodeEligibility(
        eligible
          ? {
              schemaVersion: FIRECRACKER_ELIGIBILITY_SCHEMA_VERSION,
              disposition: "eligible",
              architecture: facts.architecture,
              kernelRelease: facts.kernelRelease,
              kernelVersion,
              nestedVirtualization: facts.nestedVirtualization,
              artifactPack,
              refusals: [],
            }
          : {
              schemaVersion: FIRECRACKER_ELIGIBILITY_SCHEMA_VERSION,
              disposition: "ineligible",
              architecture: facts.architecture,
              kernelRelease: facts.kernelRelease,
              nestedVirtualization: facts.nestedVirtualization,
              refusals,
            },
      ).pipe(
        Effect.mapError(
          () =>
            new FirecrackerEligibilityError({
              code: "schema_refused",
              message: "Firecracker eligibility decision was refused.",
              refusals,
            }),
        ),
      )
    }),
  )

export const requireFirecrackerEligibility = (
  boundaryValue: FirecrackerEligibilityBoundaryValue,
): Effect.Effect<
  Extract<FirecrackerEligibility, { readonly disposition: "eligible" }>,
  FirecrackerEligibilityError
> =>
  decideFirecrackerEligibility(boundaryValue).pipe(
    Effect.flatMap((eligibility) =>
      eligibility.disposition === "eligible"
        ? Effect.succeed(eligibility)
        : Effect.fail(
            new FirecrackerEligibilityError({
              code: "host_ineligible",
              message: `Firecracker host is ineligible: ${eligibility.refusals.join(", ")}.`,
              refusals: eligibility.refusals,
            }),
          ),
    ),
  )

export class FirecrackerHostFactsError extends Schema.TaggedError<FirecrackerHostFactsError>()(
  "FirecrackerHostFactsError",
  {
    code: Schema.Literals(["observation_failed", "schema_refused"]),
    message: Schema.String,
  },
) {}

export interface FirecrackerHostProbeApi {
  readonly observe: Effect.Effect<
    FirecrackerHostFacts,
    FirecrackerHostFactsError
  >
}

export class FirecrackerHostProbe extends Context.Service<
  FirecrackerHostProbe,
  FirecrackerHostProbeApi
>()("@outermachines/visor/firecracker/FirecrackerHostProbe") {}

export const decodeFirecrackerHostFacts = (
  boundaryValue: FirecrackerEligibilityBoundaryValue,
) =>
  Schema.decodeUnknownEffect(
    FirecrackerHostFactsSchema,
    strictBoundaryDecodeOptions,
  )(boundaryValue).pipe(
    Effect.mapError(
      () =>
        new FirecrackerHostFactsError({
          code: "schema_refused",
          message: "Firecracker host facts were refused.",
        }),
    ),
  )

export const mapProcessPlatform = (
  platform: string,
): Schema.Schema.Type<typeof FirecrackerHostPlatformSchema> => {
  switch (platform) {
    case "linux":
      return "linux"
    case "darwin":
      return "darwin"
    case "win32":
      return "windows"
    default:
      return "other"
  }
}

export const mapProcessArchitecture = (
  architecture: string,
): Schema.Schema.Type<typeof FirecrackerHostArchitectureSchema> => {
  switch (architecture) {
    case "arm64":
    case "aarch64":
      return "aarch64"
    case "x64":
    case "x86_64":
      return "x86_64"
    default:
      return "other"
  }
}
