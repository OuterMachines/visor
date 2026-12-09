import { CryptoHasher } from "bun"
import { constants } from "node:fs"
import { copyFile } from "node:fs/promises"
import { Clock, Effect, FileSystem, Option, Path, Schema } from "effect"
import { randomUUIDv4 } from "#visor/shared/crypto"
import { FirecrackerPrivilegedBrokerError } from "#visor/firecracker/protocol"

const FOLDER_IMAGE_RECORD_SCHEMA_VERSION =
  "visor.firecracker-folder-image.v1" as const
const FOLDER_IMAGES_KEPT = 2
const FOLDER_IMAGE_UNUSED_MS = 30 * 24 * 60 * 60 * 1000
const HEX_KEY = /^[a-f0-9]{64}$/u

const FolderImageRecordSchema = Schema.Struct({
  schemaVersion: Schema.Literal(FOLDER_IMAGE_RECORD_SCHEMA_VERSION),
  namespace: Schema.String,
  folderKey: Schema.String.check(Schema.isPattern(HEX_KEY)),
  imageId: Schema.String.check(Schema.isPattern(/^[a-f0-9]{32}$/u)),
  label: Schema.String,
  createdAtEpochMs: Schema.Int,
  usedAtEpochMs: Schema.Int,
  allocatedBytes: Schema.Int,
}).pipe(Schema.encodeKeys({ namespace: "ownerPrincipalRef" }))
type FolderImageRecord = Schema.Schema.Type<typeof FolderImageRecordSchema>

const FolderImageRecordJson = Schema.fromJsonString(FolderImageRecordSchema)

const refused = (code: string, message: string) =>
  new FirecrackerPrivilegedBrokerError({ code, message })

type FirecrackerFolderImage = {
  readonly path: string
  readonly record: FolderImageRecord
}

const namespaceFolderOf = (namespace: string) =>
  new CryptoHasher("sha256").update(namespace).digest("hex")

export const makeFirecrackerFolderImageStore = (input: {
  readonly root: string
}) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    yield* fs.makeDirectory(input.root, { recursive: true, mode: 0o700 })
    yield* fs.chmod(input.root, 0o700)
    for (const name of yield* fs.readDirectory(input.root))
      if (name.startsWith(".staging-") || name.startsWith(".probe-"))
        yield* fs.remove(path.join(input.root, name), {
          recursive: true,
          force: true,
        })
    const clones = yield* Effect.gen(function* () {
      const probe = path.join(input.root, `.probe-${String(process.pid)}`)
      yield* fs.writeFile(probe, new Uint8Array([1]), { mode: 0o600 })
      const cloned = yield* Effect.tryPromise({
        try: () =>
          copyFile(probe, `${probe}.clone`, constants.COPYFILE_FICLONE_FORCE),
        catch: () => false,
      }).pipe(
        Effect.as(true),
        Effect.orElseSucceed(() => false),
      )
      yield* fs.remove(probe, { force: true })
      yield* fs.remove(`${probe}.clone`, { force: true })
      return cloned
    }).pipe(Effect.orElseSucceed(() => false))
    if (!clones)
      yield* Effect.logInfo(
        `The disk holding ${input.root} cannot clone files, so this computer keeps no Folder disk images and its VM Tasks start from the entries base instead.`,
      )
    const folderOf = (namespace: string, folderKey: string) =>
      path.join(input.root, namespaceFolderOf(namespace), folderKey)
    const recordsIn = (folder: string) =>
      Effect.gen(function* () {
        const names = yield* fs
          .readDirectory(folder)
          .pipe(Effect.orElseSucceed((): ReadonlyArray<string> => []))
        const found = yield* Effect.forEach(
          names.filter((name) => name.endsWith(".json")),
          (name) =>
            fs
              .readFileString(path.join(folder, name))
              .pipe(
                Effect.flatMap(
                  Schema.decodeUnknownEffect(FolderImageRecordJson),
                ),
                Effect.option,
              ),
        )
        return found
          .flatMap(Option.toArray)
          .sort((left, right) => right.createdAtEpochMs - left.createdAtEpochMs)
      })
    const imagePath = (folder: string, record: FolderImageRecord) =>
      path.join(folder, `${record.imageId}.ext4`)
    const writeRecord = (folder: string, record: FolderImageRecord) =>
      Effect.gen(function* () {
        const at = path.join(folder, `${record.imageId}.json`)
        const pending = `${at}.pending`
        yield* fs.writeFileString(
          pending,
          yield* Schema.encodeEffect(FolderImageRecordJson)(record),
          { mode: 0o600 },
        )
        yield* fs.rename(pending, at)
      })
    const drop = (folder: string, record: FolderImageRecord) =>
      Effect.all([
        fs.remove(imagePath(folder, record), { force: true }),
        fs.remove(path.join(folder, `${record.imageId}.json`), {
          force: true,
        }),
      ]).pipe(Effect.asVoid)
    const newest = (namespace: string, folderKey: string) =>
      Effect.gen(function* () {
        if (!clones || !HEX_KEY.test(folderKey))
          return Option.none<FirecrackerFolderImage>()
        const folder = folderOf(namespace, folderKey)
        for (const record of yield* recordsIn(folder)) {
          if (record.namespace !== namespace) continue
          const at = imagePath(folder, record)
          const info = yield* fs.stat(at).pipe(Effect.option)
          if (
            Option.isNone(info) ||
            info.value.type !== "File" ||
            (yield* fs.realPath(at)) !== at
          )
            continue
          const touched = {
            ...record,
            usedAtEpochMs: yield* Clock.currentTimeMillis,
          }
          yield* writeRecord(folder, touched).pipe(Effect.ignore)
          return Option.some({ path: at, record: touched })
        }
        return Option.none<FirecrackerFolderImage>()
      })
    const stage = Effect.gen(function* () {
      const name = `.staging-${(yield* randomUUIDv4).replaceAll("-", "")}`
      const at = path.join(input.root, name)
      yield* fs.makeDirectory(at, { mode: 0o700 })
      return at
    })
    const pruneUnused = (now: number) =>
      Effect.gen(function* () {
        for (const owner of yield* fs
          .readDirectory(input.root)
          .pipe(Effect.orElseSucceed((): ReadonlyArray<string> => [])))
          if (!owner.startsWith("."))
            for (const key of yield* fs
              .readDirectory(path.join(input.root, owner))
              .pipe(Effect.orElseSucceed((): ReadonlyArray<string> => []))) {
              const folder = path.join(input.root, owner, key)
              for (const record of yield* recordsIn(folder))
                if (now - record.usedAtEpochMs > FOLDER_IMAGE_UNUSED_MS)
                  yield* drop(folder, record)
            }
      })
    const publish = (published: {
      readonly namespace: string
      readonly folderKey: string
      readonly staging: string
      readonly label: string
    }) =>
      Effect.gen(function* () {
        if (!HEX_KEY.test(published.folderKey))
          return yield* Effect.fail(
            refused("folder_key", "The Folder disk key is not a sha256."),
          )
        const folder = folderOf(published.namespace, published.folderKey)
        yield* fs.makeDirectory(folder, { recursive: true, mode: 0o700 })
        const now = yield* Clock.currentTimeMillis
        const imageId = (yield* randomUUIDv4).replaceAll("-", "")
        const record: FolderImageRecord = {
          schemaVersion: FOLDER_IMAGE_RECORD_SCHEMA_VERSION,
          namespace: published.namespace,
          folderKey: published.folderKey,
          imageId,
          label: published.label,
          createdAtEpochMs: now,
          usedAtEpochMs: now,
          allocatedBytes: 0,
        }
        const at = imagePath(folder, record)
        yield* fs.rename(path.join(published.staging, "disk.ext4"), at)
        yield* fs.chmod(at, 0o400)
        const info = yield* fs.stat(at)
        const kept = {
          ...record,
          allocatedBytes: Option.match(info.blocks, {
            onNone: () => Number(info.size),
            onSome: (blocks) => Number(blocks) * 512,
          }),
        }
        yield* writeRecord(folder, kept)
        for (const older of (yield* recordsIn(folder)).slice(
          FOLDER_IMAGES_KEPT,
        ))
          yield* drop(folder, older)
        yield* pruneUnused(now).pipe(Effect.ignore)
        return kept
      }).pipe(
        Effect.ensuring(
          fs
            .remove(published.staging, { recursive: true, force: true })
            .pipe(Effect.ignore),
        ),
      )
    return { clones, newest, stage, publish }
  })
