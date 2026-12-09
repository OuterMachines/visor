import { gunzipSync } from "node:zlib"
import { Effect, FileSystem, Path, Schedule, Stream } from "effect"
import { HttpClient } from "effect/http"
import { digestFile } from "#visor/apple/digest"
import {
  type AppleLinuxDebianIndexError,
  type AppleLinuxDebianPackage,
  mergeDebianCandidates,
  parseDebianPackagesIndex,
  parseDebianReleaseSha256,
  requireResolvedDebianClosure,
  resolveDebianClosure,
} from "#visor/apple/linux-template/debian"
import {
  MANAGED_GUEST_BUILDER_IMAGE,
  type ManagedGuestInit,
  type ManagedGuestKernel,
  type ManagedGuestNames,
  type ManagedGuestRecipe,
} from "#visor/firecracker/guest-image"
import { VISOR_AGENT_DISK_LABEL } from "#visor/disk/read-only-disk"
import {
  type ManagedGuestArchitecture,
  MANAGED_GUEST_BUILD_INPUTS_FILE,
  MANAGED_GUEST_BUILDER_PACKAGES,
  MANAGED_GUEST_EXCLUDED_PACKAGES,
  MANAGED_GUEST_UBUNTU_CODENAME,
  MANAGED_GUEST_UBUNTU_COMPONENTS,
  MANAGED_GUEST_UBUNTU_ROOT,
  MANAGED_GUEST_UBUNTU_SNAPSHOT,
  MANAGED_GUEST_UBUNTU_SNAPSHOT_URL,
  managedGuestUbuntuArchiveUrl,
  MANAGED_GUEST_UBUNTU_SUITES,
  lockManagedGuestBuildInputs,
  managedGuestDebianArchitecture,
  managedGuestImagePackages,
  managedGuestUbuntuIndexPath,
  managedGuestUbuntuReleasePath,
} from "#visor/firecracker/guest-inputs"
import { visorError } from "#visor/shared/errors"

const DOWNLOADS_AT_ONCE = 8

export const VISOR_FIRECRACKER_VERSION = "v1.13.2"

export const VISOR_FIRECRACKER_RELEASES = {
  x64: {
    architecture: "x86_64",
    url: `https://github.com/firecracker-microvm/firecracker/releases/download/${VISOR_FIRECRACKER_VERSION}/firecracker-${VISOR_FIRECRACKER_VERSION}-x86_64.tgz`,
    sha256: "a6db3b451f500dfd82989447febf54b5c8bb8929e4ee7c7f84a9695f130da547",
    bytes: 7_543_731,
  },
  arm64: {
    architecture: "aarch64",
    url: `https://github.com/firecracker-microvm/firecracker/releases/download/${VISOR_FIRECRACKER_VERSION}/firecracker-${VISOR_FIRECRACKER_VERSION}-aarch64.tgz`,
    sha256: "a64c0b913b29b8ea4b5990ecb94a92cb7cb4eb850015b69aa1680d25d9cb41bf",
    bytes: 7_235_196,
  },
} as const

export const VISOR_MANAGED_GUEST_NAMES: ManagedGuestNames = {
  bootPrefix: "visor",
  agentDisk: {
    format: "visor.agent-disk.v1",
    agentPath: "agent/visor-agent",
    label: VISOR_AGENT_DISK_LABEL,
  },
  hostname: "visor",
  diskLabel: "visor-fc",
  stateFolder: "/var/lib/visor",
  fenceFile: "/var/lib/visor/agent-fence.json",
  agentProgram: "/usr/sbin/visor-agent",
  buildSourcesName: "visor",
}

const VISOR_FIRECRACKER_EXTRA_PACKAGES = ["e2fsprogs"]

export const visorFirecrackerRecipe = (input: {
  readonly packages: ReadonlyArray<string>
  readonly kernel: ManagedGuestKernel
  readonly init: Extract<ManagedGuestInit, { readonly kind: "visor-init" }>
}): ManagedGuestRecipe => ({
  names: VISOR_MANAGED_GUEST_NAMES,
  packages: [
    ...input.packages,
    ...VISOR_FIRECRACKER_EXTRA_PACKAGES.filter(
      (name) => !input.packages.includes(name),
    ),
  ],
  kernel: input.kernel,
  init: input.init,
  imageCommands: () => [],
})

export const pinsMatchFirecrackerMechanics = (pins: {
  readonly builderImage: string
  readonly ubuntu: {
    readonly snapshot: string
    readonly url: string
    readonly codename: string
    readonly suites: ReadonlyArray<string>
    readonly components: ReadonlyArray<string>
  }
}) =>
  pins.builderImage === MANAGED_GUEST_BUILDER_IMAGE &&
  pins.ubuntu.snapshot === MANAGED_GUEST_UBUNTU_SNAPSHOT &&
  pins.ubuntu.url === MANAGED_GUEST_UBUNTU_SNAPSHOT_URL &&
  pins.ubuntu.codename === MANAGED_GUEST_UBUNTU_CODENAME &&
  pins.ubuntu.suites.join(" ") === MANAGED_GUEST_UBUNTU_SUITES.join(" ") &&
  pins.ubuntu.components.join(" ") === MANAGED_GUEST_UBUNTU_COMPONENTS.join(" ")

const fetchError = (message: string, cause?: unknown) =>
  visorError({ code: "transport_failed", message, retryable: true, cause })

const client = Effect.map(HttpClient.HttpClient, (http) =>
  http.pipe(HttpClient.followRedirects(10), HttpClient.filterStatusOk),
)

const retrying = <A, E, R>(effect: Effect.Effect<A, E, R>) =>
  effect.pipe(
    Effect.retry(
      Schedule.min([
        Schedule.exponential("2 seconds"),
        Schedule.spaced("30 seconds"),
      ]).pipe(Schedule.upTo({ duration: "10 minutes" })),
    ),
  )

const getBytes = (url: string) =>
  Effect.gen(function* () {
    const http = yield* client
    const response = yield* http.get(url)
    return new Uint8Array(yield* response.arrayBuffer)
  }).pipe(
    retrying,
    Effect.mapError((cause) =>
      fetchError(`visor could not fetch ${url}.`, cause),
    ),
  )

const matchesFile = (target: string, sha256Hex: string, bytes: number) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    if (!(yield* fs.exists(target))) return false
    const actual = yield* digestFile({ path: target })
    return actual.digest === `sha256:${sha256Hex}` && actual.bytes === bytes
  }).pipe(Effect.orElseSucceed(() => false))

export const downloadPinned = (input: {
  readonly url: string
  readonly mirrorUrl?: string
  readonly target: string
  readonly sha256Hex: string
  readonly bytes: number
}) =>
  Effect.gen(function* () {
    if (yield* matchesFile(input.target, input.sha256Hex, input.bytes))
      return undefined
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const http = yield* client
    const partial = `${input.target}.partial`
    yield* fs.makeDirectory(path.dirname(input.target), { recursive: true })
    const response = yield* Effect.firstSuccessOf(
      [
        input.url,
        ...(input.mirrorUrl === undefined ? [] : [input.mirrorUrl]),
      ].map((url) => http.get(url)),
    )
    yield* Stream.run(response.stream, fs.sink(partial))
    if (!(yield* matchesFile(partial, input.sha256Hex, input.bytes))) {
      yield* fs.remove(partial, { force: true })
      return yield* Effect.fail(
        fetchError(
          `${input.url} does not match its pinned sha256 ${input.sha256Hex} and size ${String(input.bytes)}.`,
        ),
      )
    }
    return yield* fs.rename(partial, input.target)
  }).pipe(
    retrying,
    Effect.mapError((cause) =>
      cause._tag === "VisorError"
        ? cause
        : fetchError(`visor could not download ${input.url}.`, cause),
    ),
  )

const decompress = (target: string, compressed: Uint8Array) =>
  Effect.try({
    try: () => new TextDecoder().decode(gunzipSync(compressed)),
    catch: (cause) => fetchError(`${target} is not valid gzip data.`, cause),
  })

const pruneUnlisted = (inputsRoot: string, kept: ReadonlyArray<string>) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const keep = new Set([...kept, MANAGED_GUEST_BUILD_INPUTS_FILE])
    for (const entry of yield* fs.readDirectory(inputsRoot, {
      recursive: true,
    })) {
      const relative = entry.split(path.sep).join("/")
      const info = yield* fs.stat(path.join(inputsRoot, entry))
      if (info.type === "File" && !keep.has(relative))
        yield* fs.remove(path.join(inputsRoot, entry))
    }
  })

export const fetchVisorFirecrackerInputs = (input: {
  readonly inputsRoot: string
  readonly architecture: ManagedGuestArchitecture
  readonly recipe: ManagedGuestRecipe
}) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const debianArchitecture = managedGuestDebianArchitecture(
      input.architecture,
    )
    yield* fs.makeDirectory(input.inputsRoot, { recursive: true, mode: 0o700 })
    const kept: Array<string> = []
    const indexed = yield* Effect.forEach(
      MANAGED_GUEST_UBUNTU_SUITES,
      (suite) =>
        Effect.gen(function* () {
          const release = yield* getBytes(
            `${MANAGED_GUEST_UBUNTU_SNAPSHOT_URL}/dists/${suite}/InRelease`,
          )
          const releasePath = managedGuestUbuntuReleasePath(suite)
          yield* fs.makeDirectory(
            path.dirname(path.join(input.inputsRoot, releasePath)),
            { recursive: true },
          )
          yield* fs.writeFile(path.join(input.inputsRoot, releasePath), release)
          kept.push(releasePath)
          const hashes = parseDebianReleaseSha256(
            new TextDecoder().decode(release),
          )
          return yield* Effect.forEach(
            MANAGED_GUEST_UBUNTU_COMPONENTS,
            (component) =>
              Effect.gen(function* () {
                const relative = `${component}/binary-${debianArchitecture}/Packages.gz`
                const entry = hashes.find((file) => file.path === relative)
                if (entry === undefined)
                  return yield* Effect.fail(
                    fetchError(`${suite} InRelease does not list ${relative}.`),
                  )
                const indexPath = managedGuestUbuntuIndexPath(
                  input.architecture,
                  suite,
                  component,
                )
                const target = path.join(input.inputsRoot, indexPath)
                yield* downloadPinned({
                  url: `${MANAGED_GUEST_UBUNTU_SNAPSHOT_URL}/dists/${suite}/${relative}`,
                  target,
                  sha256Hex: entry.sha256,
                  bytes: entry.bytes,
                })
                kept.push(indexPath)
                const text = yield* decompress(
                  target,
                  yield* fs.readFile(target),
                )
                return parseDebianPackagesIndex({ text, suite, component })
              }),
          )
        }),
    )
    const candidates = mergeDebianCandidates(
      indexed.flat(2),
      debianArchitecture,
    )
    const base = [...candidates.values()]
      .filter((entry) => entry.essential || entry.priority === "required")
      .map((entry) => entry.name)
    const resolved: Effect.Effect<
      ReadonlyArray<AppleLinuxDebianPackage>,
      AppleLinuxDebianIndexError
    > = requireResolvedDebianClosure(
      resolveDebianClosure({
        candidates,
        roots: [
          ...base,
          ...managedGuestImagePackages(input.recipe.packages),
          ...MANAGED_GUEST_BUILDER_PACKAGES,
        ],
      }),
    )
    const packages = yield* resolved.pipe(
      Effect.mapError((cause) =>
        visorError({
          code: "validation_failed",
          message: `The image's packages do not resolve in the pinned Ubuntu snapshot: ${cause.message}`,
          cause,
        }),
      ),
    )
    const excluded = packages.filter((entry) =>
      MANAGED_GUEST_EXCLUDED_PACKAGES.some((name) => name === entry.name),
    )
    if (excluded.length > 0)
      return yield* Effect.fail(
        visorError({
          code: "validation_failed",
          message: `Excluded packages entered the image's dependency closure: ${excluded.map((entry) => entry.name).join(", ")}.`,
        }),
      )
    yield* Effect.forEach(
      packages,
      (entry) =>
        downloadPinned({
          url: `${MANAGED_GUEST_UBUNTU_SNAPSHOT_URL}/${entry.filename}`,
          mirrorUrl: `${managedGuestUbuntuArchiveUrl(input.architecture)}/${entry.filename}`,
          target: path.join(
            input.inputsRoot,
            MANAGED_GUEST_UBUNTU_ROOT,
            entry.filename,
          ),
          sha256Hex: entry.sha256,
          bytes: entry.size,
        }),
      { concurrency: DOWNLOADS_AT_ONCE },
    )
    for (const entry of packages)
      kept.push(`${MANAGED_GUEST_UBUNTU_ROOT}/${entry.filename}`)
    yield* pruneUnlisted(input.inputsRoot, kept)
    return yield* lockManagedGuestBuildInputs({
      inputsRoot: input.inputsRoot,
      architecture: input.architecture,
      recipePackages: input.recipe.packages,
    }).pipe(
      Effect.mapError((cause) =>
        visorError({
          code: "validation_failed",
          message: cause.message,
          cause,
        }),
      ),
    )
  }).pipe(
    Effect.mapError((cause) =>
      cause._tag === "VisorError"
        ? cause
        : fetchError(
            `visor could not gather the image's inputs: ${cause.message}`,
            cause,
          ),
    ),
  )
