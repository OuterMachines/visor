import { Data, Effect, Schema } from "effect"
import { FileSystem } from "effect/FileSystem"
import { Path } from "effect/Path"
import { sha256 } from "#visor/shared/crypto"
import * as Hex from "effect/encoding/Hex"

const FIRECRACKER_GUEST_BUILD_INPUTS_SCHEMA_VERSION =
  "visor.firecracker-guest-build-inputs.v1" as const

export type ManagedGuestArchitecture = "arm64" | "x64"

export const MANAGED_GUEST_UBUNTU_SNAPSHOT = "20261209T000000Z"
export const MANAGED_GUEST_UBUNTU_SNAPSHOT_URL = `https://snapshot.ubuntu.com/ubuntu/${MANAGED_GUEST_UBUNTU_SNAPSHOT}`
export const managedGuestUbuntuArchiveUrl = (
  architecture: ManagedGuestArchitecture,
) =>
  architecture === "arm64"
    ? "https://ports.ubuntu.com/ubuntu-ports"
    : "https://archive.ubuntu.com/ubuntu"
export const MANAGED_GUEST_UBUNTU_CODENAME = "noble"
export const MANAGED_GUEST_UBUNTU_SUITES = [
  "noble",
  "noble-updates",
  "noble-security",
] as const
export const MANAGED_GUEST_UBUNTU_COMPONENTS = ["main", "universe"] as const
export const MANAGED_GUEST_UBUNTU_ROOT = "ubuntu"
export const MANAGED_GUEST_UBUNTU_KEYRING =
  "/usr/share/keyrings/ubuntu-archive-keyring.gpg"
export const MANAGED_GUEST_BUILD_INPUTS_FILE = "build-inputs.json"

export const MANAGED_GUEST_EXTRA_INPUT_ROOT = "tools"

export const MANAGED_GUEST_BASE_PACKAGES = [
  "apt",
  "bash",
  "ca-certificates",
  "iproute2",
] as const

export const managedGuestImagePackages = (
  recipePackages: ReadonlyArray<string>,
) => [...MANAGED_GUEST_BASE_PACKAGES, ...recipePackages]

export const MANAGED_GUEST_BUILDER_PACKAGES = [
  "mmdebstrap",
  "e2fsprogs",
  "xz-utils",
] as const

export const MANAGED_GUEST_EXCLUDED_PACKAGES = [
  "systemd-sysv",
  "snapd",
  "docker.io",
  "tailscale",
  "ubuntu-server",
  "ubuntu-standard",
  "unminimize",
] as const

export const managedGuestDebianArchitecture = (
  architecture: ManagedGuestArchitecture,
) => (architecture === "arm64" ? "arm64" : "amd64")

export const managedGuestUbuntuIndexPath = (
  architecture: ManagedGuestArchitecture,
  suite: string,
  component: string,
) =>
  `${MANAGED_GUEST_UBUNTU_ROOT}/dists/${suite}/${component}/binary-${managedGuestDebianArchitecture(architecture)}/Packages.gz`

export const managedGuestUbuntuReleasePath = (suite: string) =>
  `${MANAGED_GUEST_UBUNTU_ROOT}/dists/${suite}/InRelease`

const InputPathSchema = Schema.String.check(
  Schema.isPattern(
    /^(?:ubuntu\/(?:dists|pool)|tools)(?:\/[A-Za-z0-9][A-Za-z0-9._+~-]*)+$/u,
  ),
)

const LockedFileSchema = Schema.Struct({
  path: InputPathSchema,
  sha256Digest: Schema.String.check(Schema.isPattern(/^sha256:[a-f0-9]{64}$/u)),
  bytes: Schema.Int.check(Schema.isGreaterThan(0)),
})
type ManagedGuestLockedFile = Schema.Schema.Type<typeof LockedFileSchema>

export const ManagedGuestBuildInputsSchema = Schema.Struct({
  schemaVersion: Schema.Literal(FIRECRACKER_GUEST_BUILD_INPUTS_SCHEMA_VERSION),
  architecture: Schema.Literals(["arm64", "x64"]),
  snapshot: Schema.Literal(MANAGED_GUEST_UBUNTU_SNAPSHOT),
  indexes: Schema.Array(LockedFileSchema).check(Schema.isMinLength(1)),
  packages: Schema.Array(LockedFileSchema).check(Schema.isMinLength(1)),
})
type ManagedGuestBuildInputs = Schema.Schema.Type<
  typeof ManagedGuestBuildInputsSchema
>

class ManagedGuestBuildInputsError extends Data.TaggedError(
  "ManagedGuestBuildInputsError",
)<{ readonly message: string }> {}

const inputsError = (message: string) =>
  Effect.fail(new ManagedGuestBuildInputsError({ message }))

const managedGuestDebianPackageName = (relative: string) =>
  (relative.split("/").at(-1) ?? "").split("_")[0] ?? ""

const classifyInput = (relative: string) => {
  if (!Schema.is(InputPathSchema)(relative)) return null
  if (relative.startsWith(`${MANAGED_GUEST_UBUNTU_ROOT}/dists/`))
    return relative.endsWith("/InRelease") || relative.endsWith("/Packages.gz")
      ? ("indexes" as const)
      : null
  return relative.endsWith(".deb") ||
    relative.startsWith(`${MANAGED_GUEST_EXTRA_INPUT_ROOT}/`)
    ? ("packages" as const)
    : null
}

const digestFile = (target: string) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem
    const bytes = yield* fs.readFile(target)
    const digest = yield* sha256(bytes)
    return {
      sha256Digest: `sha256:${Hex.encode(digest)}`,
      bytes: bytes.byteLength,
    }
  })

const listInputFiles = (root: string) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem
    const path = yield* Path
    const entries = (yield* fs.readDirectory(root, { recursive: true }))
      .map((entry) => entry.split(path.sep).join("/"))
      .filter((entry) => entry !== MANAGED_GUEST_BUILD_INPUTS_FILE)
      .sort()
    const files: Array<string> = []
    for (const entry of entries) {
      const info = yield* fs.stat(path.join(root, entry))
      if (info.type === "Directory") continue
      if (info.type !== "File")
        return yield* inputsError(`Build input ${entry} is not a regular file.`)
      files.push(entry)
    }
    return files
  })

const requireSnapshotIndexes = (
  architecture: ManagedGuestArchitecture,
  indexes: ReadonlyArray<ManagedGuestLockedFile>,
) => {
  const present = new Set(indexes.map((index) => index.path))
  const missing = MANAGED_GUEST_UBUNTU_SUITES.flatMap((suite) => [
    managedGuestUbuntuReleasePath(suite),
    ...MANAGED_GUEST_UBUNTU_COMPONENTS.map((component) =>
      managedGuestUbuntuIndexPath(architecture, suite, component),
    ),
  ]).filter((required) => !present.has(required))
  return missing.length === 0
    ? Effect.void
    : inputsError(
        `The build inputs lack Ubuntu snapshot indexes: ${missing.join(", ")}.`,
      )
}

const requirePackages = (
  inputs: ManagedGuestBuildInputs,
  recipePackages: ReadonlyArray<string>,
) => {
  const present = new Set(
    inputs.packages.map((file) => managedGuestDebianPackageName(file.path)),
  )
  const missing = [
    ...managedGuestImagePackages(recipePackages),
    ...MANAGED_GUEST_BUILDER_PACKAGES,
  ].filter((name) => !present.has(name))
  return missing.length === 0
    ? Effect.succeed(inputs)
    : inputsError(
        `The pinned Ubuntu build inputs lack required packages: ${missing.join(", ")}.`,
      )
}

export const lockManagedGuestBuildInputs = (input: {
  readonly inputsRoot: string
  readonly architecture: ManagedGuestArchitecture
  readonly recipePackages: ReadonlyArray<string>
}) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem
    const path = yield* Path
    const indexes: Array<ManagedGuestLockedFile> = []
    const packages: Array<ManagedGuestLockedFile> = []
    for (const relative of yield* listInputFiles(input.inputsRoot)) {
      const inputClass = classifyInput(relative)
      if (inputClass === null)
        return yield* inputsError(
          `Build input ${relative} is neither a snapshot index nor a .deb.`,
        )
      const locked = {
        path: relative,
        ...(yield* digestFile(path.join(input.inputsRoot, relative))),
      }
      if (inputClass === "indexes") indexes.push(locked)
      else packages.push(locked)
    }
    yield* requireSnapshotIndexes(input.architecture, indexes)
    const inputs = yield* Schema.decodeUnknownEffect(
      ManagedGuestBuildInputsSchema,
    )({
      schemaVersion: FIRECRACKER_GUEST_BUILD_INPUTS_SCHEMA_VERSION,
      architecture: input.architecture,
      snapshot: MANAGED_GUEST_UBUNTU_SNAPSHOT,
      indexes,
      packages,
    }).pipe(
      Effect.mapError(
        () =>
          new ManagedGuestBuildInputsError({
            message:
              "The build input directory needs snapshot indexes and .deb packages.",
          }),
      ),
    )
    yield* requirePackages(inputs, input.recipePackages)
    yield* fs.writeFileString(
      path.join(input.inputsRoot, MANAGED_GUEST_BUILD_INPUTS_FILE),
      `${JSON.stringify(inputs)}\n`,
    )
    return inputs
  })

export const verifyManagedGuestBuildInputs = (input: {
  readonly inputsRoot: string
  readonly architecture: ManagedGuestArchitecture
  readonly recipePackages: ReadonlyArray<string>
}) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem
    const path = yield* Path
    const text = yield* fs.readFileString(
      path.join(input.inputsRoot, MANAGED_GUEST_BUILD_INPUTS_FILE),
    )
    const inputs = yield* Schema.decodeUnknownEffect(
      Schema.fromJsonString(ManagedGuestBuildInputsSchema),
      { onExcessProperty: "error" },
    )(text).pipe(
      Effect.mapError(
        () =>
          new ManagedGuestBuildInputsError({
            message: `The build input directory has no valid ${MANAGED_GUEST_BUILD_INPUTS_FILE}.`,
          }),
      ),
    )
    if (inputs.architecture !== input.architecture)
      return yield* inputsError(
        `The build inputs are locked for ${inputs.architecture}, not ${input.architecture}.`,
      )
    const locked = [...inputs.indexes, ...inputs.packages]
    for (const file of inputs.indexes)
      if (classifyInput(file.path) !== "indexes")
        return yield* inputsError(`Locked input ${file.path} is not an index.`)
    for (const file of inputs.packages)
      if (classifyInput(file.path) !== "packages")
        return yield* inputsError(`Locked input ${file.path} is not a .deb.`)
    const recorded = locked.map((file) => file.path).sort()
    const present = yield* listInputFiles(input.inputsRoot)
    if (present.join("\0") !== recorded.join("\0"))
      return yield* inputsError(
        "The local build inputs differ from their lock.",
      )
    yield* requireSnapshotIndexes(input.architecture, inputs.indexes)
    for (const file of locked) {
      const actual = yield* digestFile(path.join(input.inputsRoot, file.path))
      if (
        actual.sha256Digest !== file.sha256Digest ||
        actual.bytes !== file.bytes
      )
        return yield* inputsError(`Pinned build input ${file.path} changed.`)
    }
    yield* requirePackages(inputs, input.recipePackages)
    const lockDigest = yield* digestFile(
      path.join(input.inputsRoot, MANAGED_GUEST_BUILD_INPUTS_FILE),
    )
    return { inputs, lockSha256: lockDigest.sha256Digest }
  })
