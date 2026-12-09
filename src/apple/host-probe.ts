import { Clock, Context, Effect, Layer, Schema } from "effect"
import { APPLE_VIRTUALIZATION_HOST_OS_FLOOR } from "#visor/apple/guest-profiles"
import { runBoundedHostCommand } from "#visor/apple/host-command"
import { captureProcessSpawner } from "#visor/shared/host-process"

export const VM_MEMORY_GRANULE_BYTES = 1_048_576
export const VM_MINIMUM_CPU_COUNT = 1
export const VM_MINIMUM_MEMORY_BYTES = 1_073_741_824

export const VIRTUALIZATION_CAPACITY_POLICY_SCHEMA_VERSION =
  "visor-apple-capacity-policy.v1" as const
const VIRTUALIZATION_HOST_FACTS_SCHEMA_VERSION =
  "visor-apple-host-facts.v1" as const
const VIRTUALIZATION_LIVE_CAPACITY_SCHEMA_VERSION =
  "visor-apple-live-capacity.v1" as const

const sysctlExecutable = "/usr/sbin/sysctl"
const dfExecutable = "/bin/df"

const NonNegativeIntegerSchema = Schema.Int.check(
  Schema.isGreaterThanOrEqualTo(0),
)
const PositiveIntegerSchema = Schema.Int.check(Schema.isGreaterThanOrEqualTo(1))

export const AppleVirtualizationHostFactsSchema = Schema.Struct({
  schemaVersion: Schema.Literal(VIRTUALIZATION_HOST_FACTS_SCHEMA_VERSION),
  chipBrand: Schema.String.check(
    Schema.isMinLength(1),
    Schema.isMaxLength(128),
  ),
  chipGeneration: Schema.NullOr(PositiveIntegerSchema),
  architecture: Schema.Literals(["arm64", "other"]),
  osProductVersion: Schema.String.check(
    Schema.isPattern(/^[0-9]{1,3}(?:\.[0-9]{1,3}){0,2}$/u),
  ),
  logicalCpuCount: PositiveIntegerSchema,
  physicalCpuCount: PositiveIntegerSchema,
  memoryBytes: PositiveIntegerSchema,
  stateRoot: Schema.String,
  stateRootFreeBytes: NonNegativeIntegerSchema,
  observedAtEpochMs: NonNegativeIntegerSchema,
})

export type AppleVirtualizationHostFacts = Schema.Schema.Type<
  typeof AppleVirtualizationHostFactsSchema
>

export const AppleVirtualizationHostFloorRefusalCodeSchema = Schema.Literals([
  "unsupported_host",
  "os_below_floor",
])

export const AppleVirtualizationHostFloorSchema = Schema.Union([
  Schema.Struct({
    _tag: Schema.Literal("eligible"),
    chipGeneration: Schema.NullOr(PositiveIntegerSchema),
    osProductVersion: Schema.String,
  }),
  Schema.Struct({
    _tag: Schema.Literal("refused"),
    code: AppleVirtualizationHostFloorRefusalCodeSchema,
    message: Schema.String,
  }),
])

export type AppleVirtualizationHostFloor = Schema.Schema.Type<
  typeof AppleVirtualizationHostFloorSchema
>

export class AppleVirtualizationHostProbeError extends Schema.TaggedError<AppleVirtualizationHostProbeError>()(
  "AppleVirtualizationHostProbeError",
  {
    code: Schema.Literals(["host_observation_failed", "host_facts_invalid"]),
    message: Schema.String,
  },
) {}

export interface AppleVirtualizationHostProbeServiceApi {
  readonly observe: (
    stateRoot: string,
  ) => Effect.Effect<
    AppleVirtualizationHostFacts,
    AppleVirtualizationHostProbeError
  >
}

export class AppleVirtualizationHostProbeService extends Context.Service<
  AppleVirtualizationHostProbeService,
  AppleVirtualizationHostProbeServiceApi
>()("@outermachines/visor/apple/HostProbeService") {}

const decodeFacts = Schema.decodeUnknownEffect(
  AppleVirtualizationHostFactsSchema,
  { onExcessProperty: "error" },
)

function parseChipGeneration(chipBrand: string) {
  const match = /^Apple M(\d{1,3})(?:\s|$)/u.exec(chipBrand)
  const generation = match?.[1] === undefined ? null : Number(match[1])
  return generation !== null &&
    Number.isSafeInteger(generation) &&
    generation > 0
    ? generation
    : null
}

function parseInteger(line: string | undefined) {
  const trimmed = line?.trim() ?? ""
  return /^\d{1,20}$/u.test(trimmed) && Number.isSafeInteger(Number(trimmed))
    ? Number(trimmed)
    : null
}

function parseAvailableKilobytes(output: string) {
  const lines = output
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line.length > 0)
  const last = lines.at(-1)
  if (lines.length < 2 || last === undefined) return null
  const columns = last.split(/\s+/u)
  return parseInteger(columns[3])
}

const makeHostProbeService = Effect.gen(function* () {
  const provideChildProcesses = yield* captureProcessSpawner

  const observe: AppleVirtualizationHostProbeServiceApi["observe"] = (
    stateRoot,
  ) =>
    Effect.gen(function* () {
      const failure = (message: string) =>
        new AppleVirtualizationHostProbeError({
          code: "host_observation_failed",
          message,
        })
      const sysctl = yield* provideChildProcesses(
        runBoundedHostCommand({
          executable: sysctlExecutable,
          arguments_: [
            "-n",
            "machdep.cpu.brand_string",
            "hw.optional.arm64",
            "kern.osproductversion",
            "hw.ncpu",
            "hw.physicalcpu",
            "hw.memsize",
          ],
        }),
      ).pipe(
        Effect.mapError(() =>
          failure("Apple Virtualization host facts could not be observed."),
        ),
      )
      const lines = sysctl.stdout.split("\n").map((line) => line.trim())
      const [chipBrand, arm64Flag, osProductVersion] = lines
      const disk = yield* provideChildProcesses(
        runBoundedHostCommand({
          executable: dfExecutable,
          arguments_: ["-k", stateRoot],
        }),
      ).pipe(
        Effect.mapError(() =>
          failure(
            "Apple Virtualization private state root capacity could not be observed.",
          ),
        ),
      )
      const availableKilobytes = parseAvailableKilobytes(disk.stdout)
      const observedAtEpochMs = yield* Clock.currentTimeMillis
      if (chipBrand === undefined || availableKilobytes === null) {
        return yield* Effect.fail(
          failure("Apple Virtualization host facts were incomplete."),
        )
      }
      return yield* decodeFacts({
        schemaVersion: VIRTUALIZATION_HOST_FACTS_SCHEMA_VERSION,
        chipBrand,
        chipGeneration: parseChipGeneration(chipBrand),
        architecture: arm64Flag === "1" ? "arm64" : "other",
        osProductVersion,
        logicalCpuCount: parseInteger(lines[3]),
        physicalCpuCount: parseInteger(lines[4]),
        memoryBytes: parseInteger(lines[5]),
        stateRoot,
        stateRootFreeBytes: availableKilobytes * 1_024,
        observedAtEpochMs,
      }).pipe(
        Effect.mapError(
          () =>
            new AppleVirtualizationHostProbeError({
              code: "host_facts_invalid",
              message:
                "Apple Virtualization host facts failed strict decoding.",
            }),
        ),
      )
    })

  return AppleVirtualizationHostProbeService.of({ observe })
})

export const appleVirtualizationHostProbeLive = Layer.effect(
  AppleVirtualizationHostProbeService,
  makeHostProbeService,
)

export function observeAppleVirtualizationHost(stateRoot: string) {
  return Effect.flatMap(AppleVirtualizationHostProbeService, (service) =>
    service.observe(stateRoot),
  )
}

function osVersionParts(version: string) {
  const [major, minor] = version.split(".").map((part) => Number(part))
  return { major: major ?? 0, minor: minor ?? 0 }
}

export function evaluateAppleVirtualizationHostFloor(
  facts: AppleVirtualizationHostFacts,
): AppleVirtualizationHostFloor {
  if (facts.architecture !== "arm64") {
    return {
      _tag: "refused",
      code: "unsupported_host",
      message: `Apple Virtualization requires an Apple-silicon macOS host; observed ${facts.chipBrand}.`,
    }
  }
  const os = osVersionParts(facts.osProductVersion)
  if (
    os.major < APPLE_VIRTUALIZATION_HOST_OS_FLOOR.major ||
    (os.major === APPLE_VIRTUALIZATION_HOST_OS_FLOOR.major &&
      os.minor < APPLE_VIRTUALIZATION_HOST_OS_FLOOR.minor)
  ) {
    return {
      _tag: "refused",
      code: "os_below_floor",
      message: `Apple Virtualization requires macOS ${String(APPLE_VIRTUALIZATION_HOST_OS_FLOOR.major)}.${String(APPLE_VIRTUALIZATION_HOST_OS_FLOOR.minor)} or newer; observed ${facts.osProductVersion}.`,
    }
  }
  return {
    _tag: "eligible",
    chipGeneration: facts.chipGeneration,
    osProductVersion: facts.osProductVersion,
  }
}

export const APPLE_VIRTUALIZATION_HOST_DISK_RESERVE_BYTES = 2_147_483_648

export const AppleVirtualizationCapacityPolicySchema = Schema.Struct({
  schemaVersion: Schema.Literal(VIRTUALIZATION_CAPACITY_POLICY_SCHEMA_VERSION),
  perPlace: Schema.Struct({
    cpuCount: PositiveIntegerSchema,
    memoryBytes: PositiveIntegerSchema,
    writableDiskBytes: PositiveIntegerSchema,
  }),
  hostReserve: Schema.Struct({
    cpuCount: NonNegativeIntegerSchema,
    memoryBytes: NonNegativeIntegerSchema,
    diskBytes: NonNegativeIntegerSchema,
  }),
  networkMode: Schema.Literals(["none", "nat"]),
  maximumPlaces: Schema.optional(PositiveIntegerSchema),
})

export type AppleVirtualizationCapacityPolicy = Schema.Schema.Type<
  typeof AppleVirtualizationCapacityPolicySchema
>

const SizeBoundsSchema = Schema.Struct({
  minimum: NonNegativeIntegerSchema,
  maximum: NonNegativeIntegerSchema,
})

export const AppleVirtualizationLiveCapacitySchema = Schema.Struct({
  schemaVersion: Schema.Literal(VIRTUALIZATION_LIVE_CAPACITY_SCHEMA_VERSION),
  offeredPlaces: NonNegativeIntegerSchema,
  boundedBy: Schema.Literals(["memory", "disk", "guest_limit"]),
  perPlace: AppleVirtualizationCapacityPolicySchema.fields.perPlace,
  hostBudget: Schema.Struct({
    cpuCount: NonNegativeIntegerSchema,
    memoryBytes: NonNegativeIntegerSchema,
  }),
  placeSizes: Schema.Struct({
    memoryBytes: SizeBoundsSchema,
    cpuCount: SizeBoundsSchema,
  }),
  networkMode: Schema.Literals(["none", "nat"]),
  observedAtEpochMs: NonNegativeIntegerSchema,
})

export type AppleVirtualizationLiveCapacity = Schema.Schema.Type<
  typeof AppleVirtualizationLiveCapacitySchema
>

export function computeAppleVirtualizationLiveCapacity(input: {
  readonly facts: AppleVirtualizationHostFacts
  readonly policy: AppleVirtualizationCapacityPolicy
}): AppleVirtualizationLiveCapacity {
  const { facts, policy } = input
  const hostBudget = {
    cpuCount: Math.max(0, facts.logicalCpuCount - policy.hostReserve.cpuCount),
    memoryBytes: Math.max(
      0,
      facts.memoryBytes - policy.hostReserve.memoryBytes,
    ),
  }
  const memory = Math.floor(
    hostBudget.memoryBytes / policy.perPlace.memoryBytes,
  )
  const diskRoom = facts.stateRootFreeBytes > policy.hostReserve.diskBytes
  const maximum = policy.maximumPlaces ?? memory
  const bound = !diskRoom
    ? { boundedBy: "disk" as const, count: 0 }
    : maximum < memory
      ? { boundedBy: "guest_limit" as const, count: maximum }
      : { boundedBy: "memory" as const, count: memory }
  return {
    schemaVersion: VIRTUALIZATION_LIVE_CAPACITY_SCHEMA_VERSION,
    offeredPlaces: bound.count,
    boundedBy: bound.boundedBy,
    perPlace: policy.perPlace,
    hostBudget,
    placeSizes: {
      memoryBytes: {
        minimum: VM_MINIMUM_MEMORY_BYTES,
        maximum:
          hostBudget.memoryBytes -
          (hostBudget.memoryBytes % VM_MEMORY_GRANULE_BYTES),
      },
      cpuCount: {
        minimum: VM_MINIMUM_CPU_COUNT,
        maximum: hostBudget.cpuCount,
      },
    },
    networkMode: policy.networkMode,
    observedAtEpochMs: facts.observedAtEpochMs,
  }
}
