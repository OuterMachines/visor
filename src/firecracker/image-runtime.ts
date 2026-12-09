import { Effect, FileSystem, Option, Path, Schema } from "effect"
import {
  hashManagedGuestFile,
  managedGuestBootPrefix,
  ManagedGuestImageManifestSchema,
  readManagedGuestInputText,
} from "#visor/firecracker/guest-image"
import { FirecrackerArtifactPackSchema } from "#visor/firecracker/artifact-pack"
import {
  fileIdentityOf,
  keptOnlyByThisUser,
  readVerifiedDigests,
  type VerifiedDigests,
  writeVerifiedDigests,
} from "#visor/firecracker/verified-digests"

export class FirecrackerManagedImageError extends Schema.TaggedError<FirecrackerManagedImageError>()(
  "FirecrackerManagedImageError",
  {
    code: Schema.Literals([
      "manifest_refused",
      "artifact_changed",
      "pack_mismatch",
      "generation_refused",
    ]),
    message: Schema.String,
  },
) {}
const fail = (code: FirecrackerManagedImageError["code"], message: string) =>
  new FirecrackerManagedImageError({ code, message })
type FirecrackerManagedImage = Schema.Schema.Type<
  typeof ManagedGuestImageManifestSchema
>

export const bindFirecrackerManagedImage = (input: {
  readonly image: FirecrackerManagedImage
  readonly pack: Schema.Schema.Type<typeof FirecrackerArtifactPackSchema>
}) =>
  Effect.gen(function* () {
    const image = yield* Schema.decodeUnknownEffect(
      ManagedGuestImageManifestSchema,
      { onExcessProperty: "error" },
    )(input.image).pipe(
      Effect.mapError(() =>
        fail("manifest_refused", "Managed guest image manifest was refused."),
      ),
    )
    const pack = yield* Schema.decodeUnknownEffect(
      FirecrackerArtifactPackSchema,
      { onExcessProperty: "error" },
    )(input.pack).pipe(
      Effect.mapError(() =>
        fail("pack_mismatch", "Managed runtime pack binding was refused."),
      ),
    )
    if (
      pack.architecture !==
        (image.platform === "linux/arm64" ? "aarch64" : "x86_64") ||
      pack.artifacts.rootfs.digest !== image.rootfs.sha256 ||
      pack.artifacts.guestKernel.digest !== image.kernel.sha256
    )
      return yield* Effect.fail(
        fail(
          "pack_mismatch",
          "Managed pack kernel and rootfs must match the exact image manifest.",
        ),
      )
    return image
  })

export const managedFirecrackerBootArguments = (
  image: FirecrackerManagedImage,
  generation: number,
) =>
  Effect.gen(function* () {
    if (!Number.isSafeInteger(generation) || generation <= 0)
      return yield* Effect.fail(
        fail(
          "generation_refused",
          "Managed guest boot requires an admitted positive safe generation.",
        ),
      )
    const admitted = yield* Schema.decodeUnknownEffect(
      ManagedGuestImageManifestSchema,
      { onExcessProperty: "error" },
    )(image).pipe(
      Effect.mapError(() =>
        fail("manifest_refused", "Managed guest boot manifest was refused."),
      ),
    )
    return [
      ...admitted.kernelCommandLine.split(" "),
      `${managedGuestBootPrefix(admitted)}.generation=${generation}`,
    ]
  })

type ManagedImageFileDigest = {
  readonly sha256: string
  readonly bytes: number
}

const loadManagedImage = <E>(
  root: string,
  digestOf: (
    target: string,
    pinned: ManagedImageFileDigest,
  ) => Effect.Effect<ManagedImageFileDigest, E, FileSystem.FileSystem>,
) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    if (
      !path.isAbsolute(root) ||
      path.normalize(root) !== root ||
      (yield* fs.realPath(root)) !== root
    )
      return yield* Effect.fail(
        fail("manifest_refused", "Managed guest image root is not canonical."),
      )
    const manifestPath = path.join(root, "manifest.json")
    if ((yield* fs.realPath(manifestPath)) !== manifestPath)
      return yield* Effect.fail(
        fail(
          "manifest_refused",
          "Managed guest image manifest traverses a symbolic link.",
        ),
      )
    const manifest = yield* readManagedGuestInputText(manifestPath).pipe(
      Effect.flatMap(
        Schema.decodeUnknownEffect(
          Schema.fromJsonString(ManagedGuestImageManifestSchema),
          { onExcessProperty: "error" },
        ),
      ),
    )
    for (const artifact of [manifest.kernel, manifest.rootfs]) {
      const target = path.join(root, artifact.fileName)
      if ((yield* fs.realPath(target)) !== target)
        return yield* Effect.fail(
          fail(
            "artifact_changed",
            "Managed image artifact traverses a symbolic link.",
          ),
        )
      const actual = yield* digestOf(target, artifact)
      if (actual.sha256 !== artifact.sha256 || actual.bytes !== artifact.bytes)
        return yield* Effect.fail(
          fail(
            "artifact_changed",
            "Managed image artifact differs from its pinned manifest.",
          ),
        )
    }
    return manifest
  }).pipe(
    Effect.mapError((error) =>
      error instanceof FirecrackerManagedImageError
        ? error
        : fail(
            "manifest_refused",
            "Managed image could not be loaded from its installed release.",
          ),
    ),
  )

export const loadFirecrackerManagedImage = (root: string) =>
  loadManagedImage(root, (target, pinned) =>
    hashManagedGuestFile(target, pinned.bytes),
  )

const FIRECRACKER_IMAGE_VERIFIED_DIGESTS_FILE = "verified-image.json"

export const loadInstalledFirecrackerManagedImage = (
  root: string,
  stateRoot: string,
) =>
  Effect.gen(function* () {
    const path = yield* Path.Path
    const recordPath = path.join(
      stateRoot,
      FIRECRACKER_IMAGE_VERIFIED_DIGESTS_FILE,
    )
    const kept = yield* keptOnlyByThisUser(stateRoot)
    const remembered = kept ? yield* readVerifiedDigests(recordPath) : {}
    let record: VerifiedDigests = {}
    let readBytes = 0
    const image = yield* loadManagedImage(root, (target, pinned) =>
      Effect.gen(function* () {
        const identity = yield* fileIdentityOf(target)
        const known = remembered[target]
        if (
          Option.isSome(identity) &&
          known?.identity === identity.value &&
          known.sha256 === pinned.sha256
        ) {
          record = { ...record, [target]: known }
          return pinned
        }
        const actual = yield* hashManagedGuestFile(target, pinned.bytes)
        readBytes += actual.bytes
        if (Option.isSome(identity))
          record = {
            ...record,
            [target]: { identity: identity.value, sha256: actual.sha256 },
          }
        return actual
      }),
    )
    if (kept && readBytes > 0)
      yield* writeVerifiedDigests(recordPath, record).pipe(
        Effect.catch((cause) =>
          Effect.logWarning(
            `The privileged Firecracker worker could not keep the record of its VM image check at ${recordPath}, so it reads the image in full again at its next start.`,
            cause.message,
          ),
        ),
      )
    return { image, readBytes }
  })
