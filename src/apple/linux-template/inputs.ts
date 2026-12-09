import { Data, Effect, Schema } from "effect"
import { FileSystem } from "effect/FileSystem"
import { Path } from "effect/Path"
import {
  AppleVirtualizationSha256DigestSchema,
  digestFile,
} from "#visor/apple/digest"

const APPLE_LINUX_BUILD_INPUTS_SCHEMA_VERSION =
  "visor-apple-linux-build-inputs.v1" as const

export const APPLE_LINUX_BUILD_IMAGE =
  "ubuntu@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391"
export const APPLE_LINUX_BUILD_INPUTS_FILE = "build-inputs.json"
export const APPLE_LINUX_UBUNTU_SNAPSHOT = "20261209T000000Z"
export const APPLE_LINUX_UBUNTU_SNAPSHOT_URL = `https://snapshot.ubuntu.com/ubuntu/${APPLE_LINUX_UBUNTU_SNAPSHOT}`
export const APPLE_LINUX_UBUNTU_ARCHIVE_URL =
  "https://ports.ubuntu.com/ubuntu-ports"
export const APPLE_LINUX_UBUNTU_CODENAME = "noble"
export const APPLE_LINUX_UBUNTU_SUITES = [
  "noble",
  "noble-updates",
  "noble-security",
] as const
export const APPLE_LINUX_UBUNTU_COMPONENTS = ["main", "universe"] as const
export const APPLE_LINUX_UBUNTU_ARCHITECTURE = "arm64"
export const APPLE_LINUX_UBUNTU_ROOT = "ubuntu"

export const appleLinuxUbuntuIndexPath = (suite: string, component: string) =>
  `${APPLE_LINUX_UBUNTU_ROOT}/dists/${suite}/${component}/binary-${APPLE_LINUX_UBUNTU_ARCHITECTURE}/Packages.gz`
export const appleLinuxUbuntuReleasePath = (suite: string) =>
  `${APPLE_LINUX_UBUNTU_ROOT}/dists/${suite}/InRelease`

const InputPathSchema = Schema.String.check(
  Schema.isPattern(
    /^(?:ubuntu\/(?:dists|pool)|tools)(?:\/[A-Za-z0-9][A-Za-z0-9._+~-]*)+$/u,
  ),
)

const LockedFileSchema = Schema.Struct({
  path: InputPathSchema,
  sha256Digest: AppleVirtualizationSha256DigestSchema,
  bytes: Schema.Int.check(Schema.isGreaterThan(0)),
})
export type AppleLinuxLockedFile = Schema.Schema.Type<typeof LockedFileSchema>

export const AppleLinuxBuildInputsSchema = Schema.Struct({
  schemaVersion: Schema.Literal(APPLE_LINUX_BUILD_INPUTS_SCHEMA_VERSION),
  image: Schema.Literal(APPLE_LINUX_BUILD_IMAGE),
  platform: Schema.Literal("linux/arm64"),
  snapshot: Schema.Literal(APPLE_LINUX_UBUNTU_SNAPSHOT),
  indexes: Schema.Array(LockedFileSchema).check(Schema.isMinLength(1)),
  packages: Schema.Array(LockedFileSchema).check(Schema.isMinLength(1)),
})
export type AppleLinuxBuildInputs = Schema.Schema.Type<
  typeof AppleLinuxBuildInputsSchema
>

export class AppleLinuxBuildInputsError extends Data.TaggedError(
  "AppleLinuxBuildInputsError",
)<{ readonly message: string }> {}

const inputsError = (message: string) =>
  Effect.fail(new AppleLinuxBuildInputsError({ message }))

type InputClass = "indexes" | "packages"

const classifyInput = (
  relative: string,
  extraInputRoots: ReadonlyArray<string>,
): InputClass | null => {
  if (!Schema.is(InputPathSchema)(relative)) return null
  if (relative.startsWith(`${APPLE_LINUX_UBUNTU_ROOT}/dists/`))
    return relative.endsWith("/InRelease") || relative.endsWith("/Packages.gz")
      ? "indexes"
      : null
  return relative.endsWith(".deb") ||
    extraInputRoots.some((root) => relative.startsWith(`${root}/`))
    ? "packages"
    : null
}

export const appleLinuxDebianPackageName = (relative: string) =>
  (relative.split("/").at(-1) ?? "").split("_")[0] ?? ""

function listInputFiles(root: string) {
  return Effect.gen(function* () {
    const fs = yield* FileSystem
    const path = yield* Path
    const entries = (yield* fs.readDirectory(root, { recursive: true }))
      .map((entry) => entry.split(path.sep).join("/"))
      .filter((entry) => entry !== APPLE_LINUX_BUILD_INPUTS_FILE)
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
}

function requireSnapshotIndexes(indexes: ReadonlyArray<AppleLinuxLockedFile>) {
  const present = new Set(indexes.map((index) => index.path))
  const missing = APPLE_LINUX_UBUNTU_SUITES.flatMap((suite) => [
    appleLinuxUbuntuReleasePath(suite),
    ...APPLE_LINUX_UBUNTU_COMPONENTS.map((component) =>
      appleLinuxUbuntuIndexPath(suite, component),
    ),
  ]).filter((required) => !present.has(required))
  return missing.length === 0
    ? Effect.void
    : inputsError(
        `The build inputs lack Ubuntu snapshot indexes: ${missing.join(", ")}.`,
      )
}

export function lockAppleLinuxBuildInputs(
  inputsRoot: string,
  extraInputRoots: ReadonlyArray<string>,
) {
  return Effect.gen(function* () {
    const fs = yield* FileSystem
    const path = yield* Path
    const indexes: Array<AppleLinuxLockedFile> = []
    const packages: Array<AppleLinuxLockedFile> = []
    for (const relative of yield* listInputFiles(inputsRoot)) {
      const inputClass = classifyInput(relative, extraInputRoots)
      if (inputClass === null)
        return yield* inputsError(
          `Build input ${relative} is neither a snapshot index nor a .deb.`,
        )
      const file = yield* digestFile({ path: path.join(inputsRoot, relative) })
      const locked = {
        path: relative,
        sha256Digest: file.digest,
        bytes: file.bytes,
      }
      if (inputClass === "indexes") indexes.push(locked)
      else packages.push(locked)
    }
    yield* requireSnapshotIndexes(indexes)
    const inputs = yield* Schema.decodeUnknownEffect(
      AppleLinuxBuildInputsSchema,
    )({
      schemaVersion: APPLE_LINUX_BUILD_INPUTS_SCHEMA_VERSION,
      image: APPLE_LINUX_BUILD_IMAGE,
      platform: "linux/arm64",
      snapshot: APPLE_LINUX_UBUNTU_SNAPSHOT,
      indexes,
      packages,
    }).pipe(
      Effect.mapError(
        () =>
          new AppleLinuxBuildInputsError({
            message:
              "The build input directory needs snapshot indexes and .deb packages.",
          }),
      ),
    )
    yield* fs.writeFileString(
      path.join(inputsRoot, APPLE_LINUX_BUILD_INPUTS_FILE),
      `${JSON.stringify(inputs)}\n`,
    )
    return inputs
  })
}

export function verifyAppleLinuxBuildInputs(
  inputsRoot: string,
  extraInputRoots: ReadonlyArray<string>,
) {
  return Effect.gen(function* () {
    const fs = yield* FileSystem
    const path = yield* Path
    const inputs = yield* fs
      .readFileString(path.join(inputsRoot, APPLE_LINUX_BUILD_INPUTS_FILE))
      .pipe(
        Effect.flatMap(
          Schema.decodeUnknownEffect(
            Schema.fromJsonString(AppleLinuxBuildInputsSchema),
          ),
        ),
        Effect.mapError(
          () =>
            new AppleLinuxBuildInputsError({
              message: `The build input directory has no valid ${APPLE_LINUX_BUILD_INPUTS_FILE}.`,
            }),
        ),
      )
    const groups = [
      ["indexes", inputs.indexes],
      ["packages", inputs.packages],
    ] as const
    for (const [inputClass, files] of groups)
      for (const file of files)
        if (classifyInput(file.path, extraInputRoots) !== inputClass)
          return yield* inputsError(
            `Locked input ${file.path} is not recorded as ${inputClass}.`,
          )
    const locked = groups.flatMap(([, files]) => files)
    const recorded = locked.map((file) => file.path).sort()
    const present = yield* listInputFiles(inputsRoot)
    if (present.join("\0") !== recorded.join("\0")) {
      const recordedSet = new Set(recorded)
      const presentSet = new Set(present)
      const missing = recorded.filter((file) => !presentSet.has(file))
      const unlisted = present.filter((file) => !recordedSet.has(file))
      return yield* inputsError(
        `The local build inputs differ from their lock (missing: ${missing.join(", ") || "none"}; unlisted: ${unlisted.join(", ") || "none"}).`,
      )
    }
    yield* requireSnapshotIndexes(inputs.indexes)
    for (const file of locked) {
      const actual = yield* digestFile({
        path: path.join(inputsRoot, file.path),
      })
      if (actual.digest !== file.sha256Digest || actual.bytes !== file.bytes)
        return yield* inputsError(`Pinned build input ${file.path} changed.`)
    }
    return inputs
  })
}
