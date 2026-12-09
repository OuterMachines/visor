import { Clock, Deferred, Effect, Option, Ref, Result, Schema } from "effect"
import { FileSystem } from "effect/FileSystem"
import { Path } from "effect/Path"
import type { ChildProcessSpawner } from "effect/process"
import { digestFile } from "#visor/apple/digest"
import { runBoundedHostCommand } from "#visor/apple/host-command"
import {
  planReadOnlyDiskImage,
  writeReadOnlyDiskImage,
} from "#visor/disk/read-only-disk"
import { visorError, type VisorError } from "#visor/shared/errors"
import type { StreamingHash } from "#visor/shared/streaming-hash"
import * as Hex from "effect/encoding/Hex"

const APPLE_ATTACHED_DISK_FOLDER = "attached-disks"
const APPLE_LINUX_ATTACHED_DISK_SCHEMA_VERSION =
  "visor-apple-attached-disk.linux.v1" as const
const APPLE_MACOS_ATTACHED_DISK_SCHEMA_VERSION =
  "visor-apple-attached-disk.macos.v1" as const
const APPLE_MACOS_ATTACHED_DISK_VOLUME_NAME = "VisorAttached"
const HDIUTIL_EXECUTABLE = "/usr/bin/hdiutil"

export type AppleAttachedDiskGuest = "linux" | "macos"

const ATTACHED_DISK_SCHEMA_VERSIONS = {
  linux: APPLE_LINUX_ATTACHED_DISK_SCHEMA_VERSION,
  macos: APPLE_MACOS_ATTACHED_DISK_SCHEMA_VERSION,
} as const

const GUEST_NAMES = { linux: "Linux", macos: "macOS" } as const

const STAGED_SUFFIXES = { linux: "img.staged", macos: "staged.dmg" } as const

export type AppleAttachedDiskEntry =
  | {
      readonly kind: "file"
      readonly path: string
      readonly mode: number
      readonly source: string
      readonly digest: string
      readonly byteLength: number
    }
  | {
      readonly kind: "text"
      readonly path: string
      readonly mode: number
      readonly text: string
    }

export type AppleAttachedDiskTree = {
  readonly key: string
  readonly entries: ReadonlyArray<AppleAttachedDiskEntry>
  readonly annotations: Readonly<Record<string, string>>
  readonly macosVolumeName?: string
  readonly linuxLabel?: string
}

const AttachedDiskRecordSchema = Schema.Struct({
  schemaVersion: Schema.Literals([
    APPLE_LINUX_ATTACHED_DISK_SCHEMA_VERSION,
    APPLE_MACOS_ATTACHED_DISK_SCHEMA_VERSION,
  ]),
  treeKey: Schema.String,
  sha256: Schema.String,
  bytes: Schema.Number,
  annotations: Schema.Record(Schema.String, Schema.String),
  label: Schema.optional(Schema.String),
})

export type AppleAttachedDisk = typeof AttachedDiskRecordSchema.Type & {
  readonly path: string
}

const decodeRecord = Schema.decodeUnknownEffect(
  Schema.fromJsonString(AttachedDiskRecordSchema),
)

const parentFolders = (entries: ReadonlyArray<AppleAttachedDiskEntry>) => {
  const folders = new Set<string>()
  for (const entry of entries) {
    const parts = entry.path.split("/").slice(0, -1)
    for (let index = 1; index <= parts.length; index += 1)
      folders.add(parts.slice(0, index).join("/"))
  }
  return [...folders].sort()
}

const textBytes = (text: string) => new TextEncoder().encode(text)

const fileReader =
  (fs: FileSystem, paths: ReadonlyMap<string, string | Uint8Array>) =>
  (input: {
    readonly contentDigest: string
    readonly offset: number
    readonly maxBytes: number
  }) =>
    Effect.scoped(
      Effect.gen(function* () {
        const source = paths.get(input.contentDigest)
        if (source === undefined)
          return yield* Effect.fail(
            new Error(`No file holds ${input.contentDigest}.`),
          )
        if (typeof source !== "string")
          return source.subarray(input.offset, input.offset + input.maxBytes)
        const file = yield* fs.open(source, { flag: "r" })
        yield* file.seek(BigInt(input.offset), "start")
        const buffer = new Uint8Array(input.maxBytes)
        const read = yield* file.read(buffer)
        return buffer.subarray(0, read)
      }),
    ).pipe(
      Effect.mapError((cause) =>
        cause instanceof Error ? cause : new Error(String(cause)),
      ),
    )

type AttachedDiskImageInput = {
  readonly root: string
  readonly tree: AppleAttachedDiskTree
  readonly staged: string
}

const writeLinuxAttachedDisk = (input: AttachedDiskImageInput) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem
    const label = input.tree.linuxLabel
    if (label === undefined)
      return yield* Effect.fail(
        new Error(`${input.tree.key} names no label for a Linux disk.`),
      )
    const uuid = Hex.decode(input.tree.key.slice(0, 32))
    if (Result.isFailure(uuid))
      return yield* Effect.fail(
        new Error(`${input.tree.key} is not a hex tree key.`),
      )
    const contents = new Map<string, string | Uint8Array>()
    const files = yield* Effect.forEach(input.tree.entries, (entry) =>
      Effect.gen(function* () {
        if (entry.kind === "file") {
          contents.set(entry.digest, entry.source)
          return {
            kind: "file" as const,
            path: entry.path,
            mode: entry.mode,
            byteLength: entry.byteLength,
            contentDigest: entry.digest,
          }
        }
        const bytes = textBytes(entry.text)
        const digest = `sha256:${new Bun.CryptoHasher("sha256").update(bytes).digest("hex")}`
        contents.set(digest, bytes)
        return {
          kind: "file" as const,
          path: entry.path,
          mode: entry.mode,
          byteLength: bytes.byteLength,
          contentDigest: digest,
        }
      }),
    )
    const plan = yield* planReadOnlyDiskImage({
      uuid: uuid.success,
      label,
      trees: [
        {
          name: input.tree.key,
          entries: [
            ...parentFolders(input.tree.entries).map((path) => ({
              kind: "directory" as const,
              path,
              mode: 0o755,
            })),
            ...files,
          ],
        },
      ],
    })
    return yield* writeReadOnlyDiskImage({
      plan,
      target: input.staged,
      content: fileReader(fs, contents),
    })
  })

const stageCheckedFile = (input: {
  readonly source: string
  readonly target: string
  readonly digest: string
}) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem
    yield* fs.copyFile(input.source, input.target)
    yield* fs.chmod(input.target, 0o755)
    const staged = yield* digestFile({ path: input.target })
    return staged.digest === input.digest
      ? staged
      : yield* Effect.fail(
          new Error(
            `${input.source} reads ${staged.digest}, not ${input.digest}, so it was not put on the read-only disk.`,
          ),
        )
  })

const writeMacosAttachedDisk = (input: AttachedDiskImageInput) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem
    const path = yield* Path
    const tree = path.join(input.root, `.${input.tree.key}.tree`)
    yield* fs.remove(tree, { recursive: true, force: true })
    yield* fs.makeDirectory(tree, { recursive: true, mode: 0o755 })
    for (const folder of parentFolders(input.tree.entries))
      yield* fs.makeDirectory(path.join(tree, folder), {
        recursive: true,
        mode: 0o755,
      })
    for (const entry of input.tree.entries) {
      const target = path.join(tree, entry.path)
      if (entry.kind === "text") {
        yield* fs.writeFileString(target, entry.text)
        yield* fs.chmod(target, entry.mode)
        continue
      }
      yield* stageCheckedFile({
        source: entry.source,
        target,
        digest: entry.digest,
      })
      yield* fs.chmod(target, entry.mode)
    }
    yield* runBoundedHostCommand({
      executable: HDIUTIL_EXECUTABLE,
      arguments_: [
        "makehybrid",
        "-quiet",
        "-hfs",
        "-hfs-volume-name",
        input.tree.macosVolumeName ?? APPLE_MACOS_ATTACHED_DISK_VOLUME_NAME,
        "-o",
        input.staged,
        tree,
      ],
    }).pipe(
      Effect.mapError(
        (cause) =>
          new Error(`hdiutil could not make the disk: ${cause.message}`),
      ),
      Effect.ensuring(
        fs.remove(tree, { recursive: true, force: true }).pipe(Effect.ignore),
      ),
    )
    const written = yield* digestFile({ path: input.staged })
    return { sha256: written.digest, bytes: written.bytes }
  })

const makeAttachedDisk = (input: {
  readonly root: string
  readonly tree: AppleAttachedDiskTree
  readonly guest: AppleAttachedDiskGuest
}) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem
    const path = yield* Path
    const startedAt = yield* Clock.currentTimeMillis
    yield* fs.makeDirectory(input.root, { recursive: true, mode: 0o700 })
    const staged = path.join(
      input.root,
      `.${input.tree.key}.${STAGED_SUFFIXES[input.guest]}`,
    )
    yield* fs.remove(staged, { force: true })
    const written = yield* (
      input.guest === "linux" ? writeLinuxAttachedDisk : writeMacosAttachedDisk
    )({ ...input, staged })
    const target = path.join(input.root, `${input.tree.key}.img`)
    yield* fs.chmod(staged, 0o444)
    yield* fs.rename(staged, target)
    const record = {
      schemaVersion: ATTACHED_DISK_SCHEMA_VERSIONS[input.guest],
      treeKey: input.tree.key,
      sha256: written.sha256,
      bytes: written.bytes,
      annotations: { ...input.tree.annotations },
      ...(input.guest === "linux" && input.tree.linuxLabel !== undefined
        ? { label: input.tree.linuxLabel }
        : {}),
    }
    yield* fs.writeFileString(
      path.join(input.root, `${input.tree.key}.json`),
      `${JSON.stringify(record)}\n`,
    )
    yield* Effect.logInfo(
      `Made the read-only disk for ${GUEST_NAMES[input.guest]} VMs in ${String((yield* Clock.currentTimeMillis) - startedAt)} ms (${String(written.bytes)} bytes, ${written.sha256}).`,
    )
    return { ...record, path: target }
  })

const heldAttachedDisk = (input: {
  readonly root: string
  readonly treeKey: string
  readonly guest: AppleAttachedDiskGuest
  readonly label: string | undefined
}) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem
    const path = yield* Path
    const target = path.join(input.root, `${input.treeKey}.img`)
    const recordFile = path.join(input.root, `${input.treeKey}.json`)
    if (!(yield* fs.exists(target)) || !(yield* fs.exists(recordFile)))
      return Option.none<AppleAttachedDisk>()
    const record = yield* decodeRecord(yield* fs.readFileString(recordFile))
    const held = yield* digestFile({ path: target })
    if (
      record.schemaVersion !== ATTACHED_DISK_SCHEMA_VERSIONS[input.guest] ||
      record.label !== input.label ||
      held.digest !== record.sha256 ||
      held.bytes !== record.bytes
    ) {
      yield* Effect.logWarning(
        `The read-only disk ${target} no longer matches its digest, so it is made again.`,
      )
      yield* fs.chmod(target, 0o600).pipe(Effect.ignore)
      yield* fs.remove(target, { force: true })
      return Option.none<AppleAttachedDisk>()
    }
    return Option.some({ ...record, path: target })
  }).pipe(Effect.orElseSucceed(() => Option.none<AppleAttachedDisk>()))

export const makeAppleAttachedDisks = Effect.gen(function* () {
  const services = yield* Effect.context<
    FileSystem | Path | StreamingHash | ChildProcessSpawner.ChildProcessSpawner
  >()
  const held = yield* Ref.make(
    new Map<string, Deferred.Deferred<AppleAttachedDisk, VisorError>>(),
  )
  const forHost = (input: {
    readonly privateStateRoot: string
    readonly tree: AppleAttachedDiskTree
    readonly guest: AppleAttachedDiskGuest
  }): Effect.Effect<AppleAttachedDisk, VisorError> =>
    Effect.gen(function* () {
      const fs = yield* FileSystem
      const path = yield* Path
      const treeKey = input.tree.key
      const root = path.join(input.privateStateRoot, APPLE_ATTACHED_DISK_FOLDER)
      const key = `${root}\0${treeKey}`
      const fresh = yield* Deferred.make<AppleAttachedDisk, VisorError>()
      const current = yield* Ref.modify(held, (map) => {
        const known = map.get(key)
        return known === undefined
          ? [{ deferred: fresh, owner: true }, new Map(map).set(key, fresh)]
          : [{ deferred: known, owner: false }, map]
      })
      if (current.owner)
        yield* Effect.gen(function* () {
          const found = yield* heldAttachedDisk({
            root,
            treeKey,
            guest: input.guest,
            label: input.guest === "linux" ? input.tree.linuxLabel : undefined,
          })
          return Option.isSome(found)
            ? found.value
            : yield* makeAttachedDisk({
                root,
                tree: input.tree,
                guest: input.guest,
              })
        }).pipe(
          Effect.mapError((cause) =>
            visorError({
              code: "provider_unavailable",
              message: `The read-only disk for ${GUEST_NAMES[input.guest]} VMs could not be made: ${cause instanceof Error ? cause.message : String(cause)}`,
              retryable: true,
            }),
          ),
          Effect.tapError(() =>
            Ref.update(held, (map) => {
              const next = new Map(map)
              next.delete(key)
              return next
            }),
          ),
          Effect.exit,
          Effect.flatMap((exit) => Deferred.done(current.deferred, exit)),
        )
      const disk = yield* Deferred.await(current.deferred)
      const present = yield* fs.stat(disk.path).pipe(
        Effect.map((info) => Number(info.size) === disk.bytes),
        Effect.orElseSucceed(() => false),
      )
      if (present) return disk
      yield* Effect.logWarning(
        `The read-only disk ${disk.path} is gone, so it is made again.`,
      )
      yield* Ref.update(held, (map) => {
        if (map.get(key) !== current.deferred) return map
        const next = new Map(map)
        next.delete(key)
        return next
      })
      return yield* forHost(input)
    }).pipe(Effect.provide(services))
  return { forHost }
})

export type AppleAttachedDisksApi = Effect.Success<
  typeof makeAppleAttachedDisks
>
