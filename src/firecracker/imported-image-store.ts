import { createHash } from "node:crypto"
import { Clock, Effect, FileSystem, Option, Path, Ref, Schema } from "effect"
import type { ChildProcessSpawner } from "effect/process"
import {
  copyCallerFile,
  type FirecrackerCallerFile,
} from "#visor/firecracker/caller-file"
import { hashManagedGuestFile } from "#visor/firecracker/guest-image"
import { IMPORTED_IMAGE_DISK } from "#visor/firecracker/imported-image-layout"
import {
  FirecrackerImageIdSchema,
  FirecrackerPrivilegedBrokerError,
} from "#visor/firecracker/protocol"
import {
  fileIdentityOf,
  readVerifiedDigests,
  writeVerifiedDigests,
} from "#visor/firecracker/verified-digests"
import { Sha256Schema } from "#visor/shared/primitives"
import { availableVolumeBytes } from "#visor/shared/volume"

const IMPORTED_IMAGE_SCHEMA_VERSION = "visor.firecracker-imported-image.v1"
const IMPORTED_IMAGE_ENTRY = "entry.json"
const VERIFIED_FILE = "verified.json"
const STAGING_PREFIX = ".staging-"
const IMPORTED_IMAGE_FREE_SPACE_FLOOR_BYTES = 2_147_483_648
const READ_DEADLINE_MINUTES = 10

export const FIRECRACKER_IMPORTED_IMAGE_MAX_BYTES = 68_719_476_736

const ImportedImageEntrySchema = Schema.Struct({
  schemaVersion: Schema.Literal(IMPORTED_IMAGE_SCHEMA_VERSION),
  namespace: Schema.String,
  imageId: FirecrackerImageIdSchema,
  disk: Schema.Struct({
    sha256: Sha256Schema,
    bytes: Schema.Int.check(Schema.isGreaterThan(0)),
  }),
  createdAtEpochMs: Schema.Int,
})
type ImportedImageEntry = typeof ImportedImageEntrySchema.Type

const decodeEntry = Schema.decodeUnknownEffect(
  Schema.fromJsonString(ImportedImageEntrySchema),
  { onExcessProperty: "error" },
)
const encodeEntry = Schema.encodeEffect(
  Schema.fromJsonString(ImportedImageEntrySchema),
)

const refused = (code: string, message: string) =>
  new FirecrackerPrivilegedBrokerError({ code, message })

const namespaceFolder = (namespace: string) =>
  createHash("sha256").update(namespace).digest("hex")

export type FirecrackerImportedImage = {
  readonly namespace: string
  readonly imageId: string
  readonly sha256: string
}

export const makeFirecrackerImportedImageStore = (input: {
  readonly root: string
  readonly callerUid: number
  readonly spawner: ChildProcessSpawner.ChildProcessSpawner["Service"]
}) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    yield* fs.makeDirectory(input.root, { recursive: true, mode: 0o700 })
    yield* fs.chmod(input.root, 0o700)
    const local = <A, E, R>(effect: Effect.Effect<A, E, R>) =>
      effect.pipe(
        Effect.provideService(FileSystem.FileSystem, fs),
        Effect.provideService(Path.Path, path),
      )
    const holds = yield* Ref.make(new Map<string, number>())
    const directoryOf = (image: {
      readonly namespace: string
      readonly imageId: string
    }) => path.join(input.root, namespaceFolder(image.namespace), image.imageId)
    const holdKey = (image: {
      readonly namespace: string
      readonly imageId: string
    }) => `${namespaceFolder(image.namespace)}/${image.imageId}`
    const adjustHold = (key: string, change: number) =>
      Ref.update(holds, (current) => {
        const next = new Map(current)
        const count = (next.get(key) ?? 0) + change
        if (count > 0) next.set(key, count)
        else next.delete(key)
        return next
      })
    const held = (key: string) =>
      Ref.get(holds).pipe(Effect.map((current) => current.has(key)))
    const readEntry = (directory: string) =>
      fs
        .readFileString(path.join(directory, IMPORTED_IMAGE_ENTRY))
        .pipe(Effect.flatMap(decodeEntry), Effect.option)
    const rememberDigest = (directory: string, sha256: string) =>
      Effect.gen(function* () {
        const identity = yield* fileIdentityOf(
          path.join(directory, IMPORTED_IMAGE_DISK),
        )
        if (Option.isNone(identity)) return
        yield* writeVerifiedDigests(path.join(directory, VERIFIED_FILE), {
          [IMPORTED_IMAGE_DISK]: { identity: identity.value, sha256 },
        })
      })
    const diskMatches = (directory: string, entry: ImportedImageEntry) =>
      Effect.gen(function* () {
        const disk = path.join(directory, IMPORTED_IMAGE_DISK)
        const identity = yield* fileIdentityOf(disk)
        const remembered = (yield* readVerifiedDigests(
          path.join(directory, VERIFIED_FILE),
        ))[IMPORTED_IMAGE_DISK]
        if (
          Option.isSome(identity) &&
          remembered?.identity === identity.value &&
          remembered.sha256 === entry.disk.sha256
        )
          return true
        const actual = yield* hashManagedGuestFile(disk, entry.disk.bytes).pipe(
          Effect.option,
        )
        if (
          Option.isNone(actual) ||
          actual.value.sha256 !== entry.disk.sha256 ||
          actual.value.bytes !== entry.disk.bytes
        )
          return false
        yield* rememberDigest(directory, entry.disk.sha256)
        return true
      })
    const allocatedBytes = (filePath: string) =>
      fs.stat(filePath).pipe(
        Effect.map((info) =>
          Option.match(info.blocks, {
            onNone: () => Number(info.size),
            onSome: (blocks) => Number(blocks) * 512,
          }),
        ),
        Effect.orElseSucceed(() => 0),
      )

    const checkAll = Effect.gen(function* () {
      let kept = 0
      let dropped = 0
      for (const space of yield* fs.readDirectory(input.root)) {
        const spaceFolder = path.join(input.root, space)
        if (!/^[a-f0-9]{64}$/u.test(space)) {
          yield* fs.remove(spaceFolder, { recursive: true, force: true })
          continue
        }
        for (const name of yield* fs.readDirectory(spaceFolder)) {
          const directory = path.join(spaceFolder, name)
          const entry = yield* readEntry(directory)
          if (
            name.startsWith(STAGING_PREFIX) ||
            Option.isNone(entry) ||
            entry.value.imageId !== name ||
            namespaceFolder(entry.value.namespace) !== space ||
            !(yield* diskMatches(directory, entry.value))
          ) {
            yield* fs.remove(directory, { recursive: true, force: true })
            if (!name.startsWith(STAGING_PREFIX)) dropped += 1
            continue
          }
          kept += 1
        }
      }
      return { kept, dropped }
    })

    const add = (image: {
      readonly namespace: string
      readonly imageId: string
      readonly disk: FirecrackerCallerFile
    }) =>
      Effect.gen(function* () {
        const directory = directoryOf(image)
        const existing = yield* readEntry(directory)
        if (Option.isSome(existing)) {
          if (
            existing.value.disk.sha256 !== image.disk.sha256 ||
            existing.value.disk.bytes !== image.disk.bytes
          )
            return yield* Effect.fail(
              refused(
                "image_exists",
                `The broker already keeps another image ${image.imageId} in this namespace.`,
              ),
            )
          if (yield* diskMatches(directory, existing.value))
            return {
              added: false,
              allocatedBytes: yield* allocatedBytes(
                path.join(directory, IMPORTED_IMAGE_DISK),
              ),
            }
        }
        const available = yield* availableVolumeBytes(input.root).pipe(
          Effect.option,
        )
        if (
          Option.isSome(available) &&
          available.value <
            image.disk.bytes + IMPORTED_IMAGE_FREE_SPACE_FLOOR_BYTES
        )
          return yield* Effect.fail(
            refused(
              "image_space",
              `An image of ${String(image.disk.bytes)} bytes does not fit beside the ${String(IMPORTED_IMAGE_FREE_SPACE_FLOOR_BYTES)}-byte free-space floor: the volume has ${String(available.value)} bytes free.`,
            ),
          )
        const spaceFolder = path.dirname(directory)
        yield* fs.makeDirectory(spaceFolder, { recursive: true, mode: 0o700 })
        const staging = yield* fs.makeTempDirectory({
          directory: spaceFolder,
          prefix: STAGING_PREFIX,
        })
        return yield* Effect.gen(function* () {
          const disk = path.join(staging, IMPORTED_IMAGE_DISK)
          yield* copyCallerFile({
            file: image.disk,
            target: disk,
            callerUid: input.callerUid,
            maximumBytes: FIRECRACKER_IMPORTED_IMAGE_MAX_BYTES,
            sparse: true,
            deadlineMinutes: READ_DEADLINE_MINUTES,
            code: "image_file",
            spawner: input.spawner,
          })
          yield* fs.chmod(disk, 0o600)
          const entry: ImportedImageEntry = {
            schemaVersion: IMPORTED_IMAGE_SCHEMA_VERSION,
            namespace: image.namespace,
            imageId: image.imageId,
            disk: { sha256: image.disk.sha256, bytes: image.disk.bytes },
            createdAtEpochMs: yield* Clock.currentTimeMillis,
          }
          yield* fs.writeFileString(
            path.join(staging, IMPORTED_IMAGE_ENTRY),
            `${yield* encodeEntry(entry)}\n`,
            { mode: 0o600 },
          )
          yield* rememberDigest(staging, entry.disk.sha256)
          if (yield* held(holdKey(image)))
            return yield* Effect.fail(
              refused(
                "image_in_use",
                `A VM is starting from image ${image.imageId} right now.`,
              ),
            )
          yield* fs.remove(directory, { recursive: true, force: true })
          yield* fs.rename(staging, directory)
          return {
            added: true,
            allocatedBytes: yield* allocatedBytes(
              path.join(directory, IMPORTED_IMAGE_DISK),
            ),
          }
        }).pipe(
          Effect.ensuring(
            fs
              .remove(staging, { recursive: true, force: true })
              .pipe(Effect.ignore),
          ),
        )
      })

    const using = <A, E, R>(
      image: FirecrackerImportedImage,
      use: (disk: {
        readonly path: string
        readonly sha256: string
      }) => Effect.Effect<A, E, R>,
    ) =>
      Effect.acquireUseRelease(
        adjustHold(holdKey(image), 1),
        () =>
          Effect.gen(function* () {
            const directory = directoryOf(image)
            const entry = yield* readEntry(directory)
            if (
              Option.isNone(entry) ||
              entry.value.namespace !== image.namespace ||
              entry.value.disk.sha256 !== image.sha256
            )
              return yield* Effect.fail(
                refused(
                  "image_missing",
                  `The broker keeps no image ${image.imageId} with ${image.sha256}; import it again.`,
                ),
              )
            if (!(yield* diskMatches(directory, entry.value)))
              return yield* Effect.fail(
                refused(
                  "image_changed",
                  `The broker's copy of image ${image.imageId} no longer matches ${image.sha256}, so no VM boots from it; import it again.`,
                ),
              )
            return yield* use({
              path: path.join(directory, IMPORTED_IMAGE_DISK),
              sha256: entry.value.disk.sha256,
            })
          }),
        () => adjustHold(holdKey(image), -1),
      )

    const remove = (image: {
      readonly namespace: string
      readonly imageId: string
    }) =>
      Effect.gen(function* () {
        if (yield* held(holdKey(image))) return "held" as const
        const directory = directoryOf(image)
        if (!(yield* fs.exists(directory))) return "absent" as const
        yield* fs.remove(directory, { recursive: true, force: true })
        return "removed" as const
      })

    return {
      checkAll: local(checkAll),
      add: (image: Parameters<typeof add>[0]) => local(add(image)),
      using: <A, E, R>(
        image: FirecrackerImportedImage,
        use: (disk: {
          readonly path: string
          readonly sha256: string
        }) => Effect.Effect<A, E, R>,
      ) => local(using(image, use)),
      remove: (image: Parameters<typeof remove>[0]) => local(remove(image)),
      root: input.root,
    }
  })
