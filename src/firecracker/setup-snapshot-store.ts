import { FIRECRACKER_FOLDER_SLOTS } from "#visor/firecracker/folder-disk-layout"
import {
  availableVolumeBytes,
  type VolumeUnavailable,
} from "#visor/shared/volume"
import {
  Clock,
  Data,
  Effect,
  FileSystem,
  Option,
  Path,
  Ref,
  Schema,
} from "effect"
import {
  hashManagedGuestFile,
  hashWrittenRanges,
} from "#visor/firecracker/guest-image"
import { copyFileSparse } from "#visor/firecracker/sparse-copy"
import {
  fileIdentityOf,
  readVerifiedDigests,
  writeVerifiedDigests,
} from "#visor/firecracker/verified-digests"
import { randomBytes, sha256 } from "#visor/shared/crypto"
import * as Hex from "effect/encoding/Hex"

const FIRECRACKER_SETUP_SNAPSHOT_SCHEMA_VERSION =
  "visor.firecracker-setup-snapshot.v3" as const
const FIRECRACKER_MACHINE_SAVE_SCHEMA_VERSION =
  "visor.firecracker-machine-save.v2" as const

const FIRECRACKER_SETUP_SNAPSHOT_DIRECTORY = "setup-snapshots"
const FIRECRACKER_SETUP_SNAPSHOT_FREE_SPACE_FLOOR_BYTES = 2_147_483_648
export const FIRECRACKER_MACHINE_SAVE_FREE_SPACE_FLOOR_BYTES = 20_000_000_000
export const FIRECRACKER_SETUP_SNAPSHOT_MAX_ENTRIES = 2
export const FIRECRACKER_MACHINE_SAVE_MAX_ENTRIES = 2
const FIRECRACKER_MACHINE_SAVE_MAX_BYTES = 17_179_869_184
export const FIRECRACKER_SNAPSHOT_STORE_LIFETIME_MS = 86_400_000
const FIRECRACKER_MACHINE_SNAPSHOT_FILE = "machine.snap"
const FIRECRACKER_MACHINE_MEMORY_FILE = "machine.mem"
const FIRECRACKER_VERIFIED_DIGESTS_FILE = "verified.json"

export class FirecrackerSnapshotRoomError extends Data.TaggedError(
  "FirecrackerSnapshotRoomError",
)<{
  readonly message: string
  readonly requiredBytes: number
  readonly availableBytes: number
}> {}

const Sha256Schema = Schema.String.check(
  Schema.isPattern(/^sha256:[a-f0-9]{64}$/u),
)

const FileDigestSchema = Schema.Struct({
  sha256: Sha256Schema,
  bytes: Schema.Int.check(Schema.isGreaterThan(0)),
})

const FirecrackerSetupSnapshotEntrySchema = Schema.Struct({
  schemaVersion: Schema.Literal(FIRECRACKER_SETUP_SNAPSHOT_SCHEMA_VERSION),
  key: Sha256Schema,
  namespace: Schema.String.check(
    Schema.isMinLength(1),
    Schema.isMaxLength(4096),
  ),
  planDigest: Sha256Schema,
  imageRootfsSha256: Sha256Schema,
  disk: Schema.Struct({
    sha256: Sha256Schema,
    bytes: Schema.Int.check(Schema.isGreaterThan(0)),
  }),
  createdAtEpochMs: Schema.Int,
  metadata: Schema.Array(Schema.Json),
}).pipe(
  Schema.encodeKeys({
    namespace: "ownerPrincipalRef",
    metadata: "harnessInstalls",
  }),
)

export const FirecrackerMachineSaveIdentitySchema = Schema.Struct({
  namespace: Schema.String.check(
    Schema.isMinLength(1),
    Schema.isMaxLength(4096),
  ),
  environmentDigest: Sha256Schema,
  runtimeSha256: Sha256Schema,
  vcpuCount: Schema.Int.check(Schema.isGreaterThan(0)),
  memoryBytes: Schema.Int.check(Schema.isGreaterThan(0)),
  diskBytes: Schema.Int.check(Schema.isGreaterThan(0)),
}).pipe(Schema.encodeKeys({ namespace: "ownerPrincipalRef" }))
export type FirecrackerMachineSaveIdentity = Schema.Schema.Type<
  typeof FirecrackerMachineSaveIdentitySchema
>

const FirecrackerMachineSaveEntrySchema = Schema.Struct({
  schemaVersion: Schema.Literal(FIRECRACKER_MACHINE_SAVE_SCHEMA_VERSION),
  key: Sha256Schema,
  identity: FirecrackerMachineSaveIdentitySchema,
  disk: FileDigestSchema,
  snapshot: FileDigestSchema,
  memory: FileDigestSchema,
  leaseId: Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(512)),
  epoch: Schema.Int.check(Schema.isGreaterThan(0)),
  tokenHash: Sha256Schema,
  createdAtEpochMs: Schema.Int,
})
type FirecrackerMachineSaveEntry = Schema.Schema.Type<
  typeof FirecrackerMachineSaveEntrySchema
>

type FirecrackerMachineSave =
  | { readonly _tag: "none" }
  | { readonly _tag: "unusable"; readonly message: string }
  | {
      readonly _tag: "saved"
      readonly entry: FirecrackerMachineSaveEntry
      readonly diskPath: string
      readonly snapshotPath: string
      readonly memoryPath: string
    }

type FirecrackerSetupSnapshotEntry = Schema.Schema.Type<
  typeof FirecrackerSetupSnapshotEntrySchema
>

const encodeSetupEntry = Schema.encodeEffect(
  Schema.fromJsonString(FirecrackerSetupSnapshotEntrySchema),
)

const encodeMachineEntry = Schema.encodeEffect(
  Schema.fromJsonString(FirecrackerMachineSaveEntrySchema),
)

const sameMachineIdentity = Schema.toEquivalence(
  FirecrackerMachineSaveIdentitySchema,
)

const decodeEntry = Schema.decodeUnknownEffect(
  Schema.fromJsonString(
    Schema.Union([
      FirecrackerSetupSnapshotEntrySchema,
      FirecrackerMachineSaveEntrySchema,
    ]),
  ),
  { onExcessProperty: "error" },
)

export const firecrackerMachineSaveKey = (
  identity: FirecrackerMachineSaveIdentity,
) =>
  sha256(
    new TextEncoder().encode(
      JSON.stringify([
        "visor.firecracker-machine-save-key.v4",
        FIRECRACKER_FOLDER_SLOTS,
        identity.namespace,
        identity.environmentDigest,
        identity.runtimeSha256,
        identity.vcpuCount,
        identity.memoryBytes,
        identity.diskBytes,
      ]),
    ),
  ).pipe(Effect.map((bytes) => `sha256:${Hex.encode(bytes)}`))

export const firecrackerSetupSnapshotRoot = (
  path: Path.Path,
  jailRootBase: string,
) => path.join(path.dirname(jailRootBase), FIRECRACKER_SETUP_SNAPSHOT_DIRECTORY)

export const makeFirecrackerSetupSnapshotStore = (input: {
  readonly root: string
  readonly imageRootfsSha256: string
  readonly diskBytes: number
  readonly freeSpaceFloorBytes?: number
  readonly freeBytes?: Effect.Effect<number, VolumeUnavailable>
}) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const floorBytes =
      input.freeSpaceFloorBytes ??
      FIRECRACKER_SETUP_SNAPSHOT_FREE_SPACE_FLOOR_BYTES
    yield* fs.makeDirectory(input.root, { recursive: true, mode: 0o700 })
    for (const name of yield* fs.readDirectory(input.root))
      if (name.startsWith(".staging-"))
        yield* fs.remove(path.join(input.root, name), {
          recursive: true,
          force: true,
        })
    const freeBytes =
      input.freeBytes ??
      availableVolumeBytes(input.root).pipe(
        Effect.provideService(FileSystem.FileSystem, fs),
        Effect.provideService(Path.Path, path),
      )
    const holds = yield* Ref.make(new Map<string, number>())
    const occupants = yield* Ref.make(new Map<string, number>())
    const adjust = (
      counts: Ref.Ref<Map<string, number>>,
      key: string,
      change: number,
    ) =>
      Ref.update(counts, (current) => {
        const next = new Map(current)
        const count = (next.get(key) ?? 0) + change
        if (count > 0) next.set(key, count)
        else next.delete(key)
        return next
      })
    const adjustHold = (key: string, change: number) =>
      adjust(holds, key, change)
    const held = (key: string) =>
      Ref.get(holds).pipe(Effect.map((current) => current.has(key)))
    const inUse = (key: string) =>
      Effect.gen(function* () {
        if (yield* held(key)) return true
        return (yield* Ref.get(occupants)).has(key)
      })
    const occupy = (keys: ReadonlyArray<string>) =>
      Effect.forEach(keys, (key) => adjust(occupants, key, 1), {
        discard: true,
      }).pipe(
        Effect.as(
          Effect.forEach(keys, (key) => adjust(occupants, key, -1), {
            discard: true,
          }),
        ),
      )
    const directoryOf = (key: string) =>
      path.join(input.root, key.slice("sha256:".length))
    const diskOf = (key: string) => path.join(directoryOf(key), "disk.ext4")
    const verifiedDigests = (directory: string) =>
      readVerifiedDigests(
        path.join(directory, FIRECRACKER_VERIFIED_DIGESTS_FILE),
      ).pipe(Effect.provideService(FileSystem.FileSystem, fs))
    const rememberDigests = (
      directory: string,
      files: ReadonlyArray<{ readonly name: string; readonly sha256: string }>,
    ) =>
      Effect.gen(function* () {
        let record = yield* verifiedDigests(directory)
        for (const file of files) {
          const identity = yield* fileIdentityOf(
            path.join(directory, file.name),
          )
          if (Option.isSome(identity))
            record = {
              ...record,
              [file.name]: { identity: identity.value, sha256: file.sha256 },
            }
        }
        yield* writeVerifiedDigests(
          path.join(directory, FIRECRACKER_VERIFIED_DIGESTS_FILE),
          record,
        ).pipe(Effect.provideService(FileSystem.FileSystem, fs))
      })
    const touch = (key: string) =>
      Clock.currentTimeMillis.pipe(
        Effect.flatMap((now) =>
          fs.utimes(directoryOf(key), new Date(now), new Date(now)),
        ),
        Effect.ignore,
      )
    const remove = (key: string) =>
      fs.remove(directoryOf(key), { recursive: true, force: true })
    const fileMatches = (
      filePath: string,
      expected: { readonly sha256: string; readonly bytes: number },
    ) =>
      Effect.gen(function* () {
        const directory = path.dirname(filePath)
        const name = path.basename(filePath)
        const identity = yield* fileIdentityOf(filePath)
        const remembered = (yield* verifiedDigests(directory))[name]
        if (
          Option.isSome(identity) &&
          remembered?.identity === identity.value &&
          remembered.sha256 === expected.sha256
        )
          return true
        const actual = yield* (
          name === "disk.ext4" ? hashWrittenRanges : hashManagedGuestFile
        )(filePath, expected.bytes).pipe(
          Effect.provideService(FileSystem.FileSystem, fs),
          Effect.option,
        )
        if (
          actual._tag === "None" ||
          actual.value.sha256 !== expected.sha256 ||
          actual.value.bytes !== expected.bytes
        )
          return false
        yield* rememberDigests(directory, [{ name, sha256: expected.sha256 }])
        return true
      })
    const expired = (
      key: string,
      entry: { readonly createdAtEpochMs: number },
    ) =>
      Effect.gen(function* () {
        if (yield* inUse(key)) return false
        const now = yield* Clock.currentTimeMillis
        return (
          now - entry.createdAtEpochMs >= FIRECRACKER_SNAPSHOT_STORE_LIFETIME_MS
        )
      })
    const readAny = (key: string) =>
      Effect.gen(function* () {
        const entryPath = path.join(directoryOf(key), "entry.json")
        if (!(yield* fs.exists(entryPath))) return null
        const entry = yield* fs
          .readFileString(entryPath)
          .pipe(Effect.flatMap(decodeEntry), Effect.option)
        if (
          entry._tag === "None" ||
          entry.value.key !== key ||
          (entry.value.schemaVersion ===
            FIRECRACKER_SETUP_SNAPSHOT_SCHEMA_VERSION &&
            entry.value.imageRootfsSha256 !== input.imageRootfsSha256)
        ) {
          if (!(yield* held(key))) yield* remove(key)
          return null
        }
        return entry.value
      })
    const read = (key: string) =>
      readAny(key).pipe(
        Effect.flatMap((entry) =>
          Effect.gen(function* () {
            if (
              entry === null ||
              entry.schemaVersion !== FIRECRACKER_SETUP_SNAPSHOT_SCHEMA_VERSION
            )
              return null
            if (yield* expired(key, entry)) {
              yield* remove(key)
              return null
            }
            return entry
          }),
        ),
      )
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
    const entries = Effect.gen(function* () {
      const found: Array<{
        readonly key: string
        readonly setup: boolean
        readonly createdAtEpochMs: number
        readonly usedAtEpochMs: number
        readonly allocatedBytes: number
      }> = []
      for (const name of yield* fs.readDirectory(input.root)) {
        if (!/^[a-f0-9]{64}$/u.test(name)) continue
        const entry = yield* readAny(`sha256:${name}`)
        if (entry === null) continue
        let bytes = 0
        for (const file of yield* fs.readDirectory(directoryOf(entry.key)))
          bytes += yield* allocatedBytes(
            path.join(directoryOf(entry.key), file),
          )
        const usedAt = yield* fs.stat(directoryOf(entry.key)).pipe(
          Effect.map((info) => Option.getOrUndefined(info.mtime)?.getTime()),
          Effect.orElseSucceed(() => undefined),
        )
        found.push({
          key: entry.key,
          setup:
            entry.schemaVersion === FIRECRACKER_SETUP_SNAPSHOT_SCHEMA_VERSION,
          createdAtEpochMs: entry.createdAtEpochMs,
          usedAtEpochMs: usedAt ?? entry.createdAtEpochMs,
          allocatedBytes: bytes,
        })
      }
      return found
    })
    const status = (key: string) => read(key)
    const take = (key: string) =>
      Effect.gen(function* () {
        const entry = yield* read(key)
        if (entry === null) return null
        const diskPath = diskOf(key)
        if (!(yield* fileMatches(diskPath, entry.disk))) {
          yield* remove(key)
          return null
        }
        yield* touch(key)
        return { entry, diskPath }
      })
    const using = <A, E, R>(key: string, effect: Effect.Effect<A, E, R>) =>
      Effect.acquireUseRelease(
        adjustHold(key, 1),
        () => effect,
        () => adjustHold(key, -1),
      )
    const makeRoom = (room: {
      readonly setup: boolean
      readonly requiredBytes: number
      readonly floor: number
      readonly storedBytes: number
    }) =>
      Effect.gen(function* () {
        const wanted = room.requiredBytes + room.floor
        const maximumEntries = room.setup
          ? FIRECRACKER_SETUP_SNAPSHOT_MAX_ENTRIES
          : FIRECRACKER_MACHINE_SAVE_MAX_ENTRIES
        const maximumBytes = room.setup
          ? Number.POSITIVE_INFINITY
          : FIRECRACKER_MACHINE_SAVE_MAX_BYTES
        let available = yield* freeBytes
        const candidates = (yield* entries)
          .filter((candidate) => candidate.setup === room.setup)
          .sort((left, right) => left.usedAtEpochMs - right.usedAtEpochMs)
        let kept = candidates.length
        let keptBytes = 0
        let heldCount = 0
        let heldBytes = 0
        for (const candidate of candidates) {
          keptBytes += candidate.allocatedBytes
          if (!(yield* held(candidate.key))) continue
          heldCount += 1
          heldBytes += candidate.allocatedBytes
        }
        const fits = () =>
          kept < maximumEntries &&
          keptBytes + room.storedBytes <= maximumBytes &&
          available >= wanted
        if (
          heldCount < maximumEntries &&
          heldBytes + room.storedBytes <= maximumBytes &&
          available + keptBytes - heldBytes >= wanted
        )
          for (const candidate of candidates) {
            if (!(yield* expired(candidate.key, candidate)) && fits()) break
            if (yield* held(candidate.key)) continue
            yield* remove(candidate.key)
            kept -= 1
            keptBytes -= candidate.allocatedBytes
            available = yield* freeBytes
          }
        if (!fits())
          yield* new FirecrackerSnapshotRoomError({
            message: `A VM ${room.setup ? "setup snapshot" : "memory save"} needs ${String(room.requiredBytes)} bytes beyond the ${String(room.floor)}-byte free-space floor and a place among at most ${String(maximumEntries)} of its kind${room.setup ? "" : ` within ${String(maximumBytes)} bytes, where it takes ${String(room.storedBytes)}`}; the volume has ${String(available)} bytes free.`,
            requiredBytes: Math.max(0, wanted - available),
            availableBytes: available,
          })
      })
    const publish = (published: {
      readonly key: string
      readonly namespace: string
      readonly planDigest: string
      readonly metadata: ReadonlyArray<Schema.Json>
      readonly sourceDisk: string
    }) =>
      Effect.gen(function* () {
        const sourceBytes = yield* allocatedBytes(published.sourceDisk)
        yield* makeRoom({
          setup: true,
          requiredBytes: sourceBytes,
          floor: floorBytes,
          storedBytes: sourceBytes,
        })
        const staging = path.join(
          input.root,
          `.staging-${Hex.encode(yield* randomBytes(12))}`,
        )
        yield* fs.makeDirectory(staging, { mode: 0o700 })
        return yield* Effect.gen(function* () {
          const stagedDisk = path.join(staging, "disk.ext4")
          yield* copyFileSparse(published.sourceDisk, stagedDisk).pipe(
            Effect.provideService(FileSystem.FileSystem, fs),
          )
          yield* fs.chmod(stagedDisk, 0o600)
          const disk = yield* hashWrittenRanges(stagedDisk, input.diskBytes)
          yield* rememberDigests(staging, [
            { name: "disk.ext4", sha256: disk.sha256 },
          ])
          const createdAtEpochMs = yield* Clock.currentTimeMillis
          const entry: FirecrackerSetupSnapshotEntry = {
            schemaVersion: FIRECRACKER_SETUP_SNAPSHOT_SCHEMA_VERSION,
            key: published.key,
            namespace: published.namespace,
            planDigest: published.planDigest,
            imageRootfsSha256: input.imageRootfsSha256,
            disk,
            createdAtEpochMs,
            metadata: [...published.metadata],
          }
          yield* fs.writeFileString(
            path.join(staging, "entry.json"),
            `${yield* encodeSetupEntry(entry)}\n`,
          )
          if (yield* held(published.key))
            return yield* new FirecrackerSnapshotRoomError({
              message:
                "A launch is using the VM setup snapshot this setup would replace.",
              requiredBytes: 0,
              availableBytes: yield* freeBytes,
            })
          yield* remove(published.key)
          yield* fs.rename(staging, directoryOf(published.key))
          yield* touch(published.key)
          return entry
        }).pipe(
          Effect.ensuring(
            fs
              .remove(staging, { recursive: true, force: true })
              .pipe(Effect.ignore),
          ),
        )
      })
    const machinePaths = (key: string) => ({
      diskPath: diskOf(key),
      snapshotPath: path.join(
        directoryOf(key),
        FIRECRACKER_MACHINE_SNAPSHOT_FILE,
      ),
      memoryPath: path.join(directoryOf(key), FIRECRACKER_MACHINE_MEMORY_FILE),
    })
    const takeMachine = (identity: FirecrackerMachineSaveIdentity) =>
      Effect.gen(function* () {
        const key = yield* firecrackerMachineSaveKey(identity)
        const entry = yield* readAny(key)
        if (entry === null)
          return { _tag: "none" } satisfies FirecrackerMachineSave
        const unusable = (message: string) =>
          Effect.gen(function* () {
            if (!(yield* held(key))) yield* remove(key)
            return {
              _tag: "unusable",
              message,
            } satisfies FirecrackerMachineSave
          })
        if (
          entry.schemaVersion !== FIRECRACKER_MACHINE_SAVE_SCHEMA_VERSION ||
          !sameMachineIdentity(entry.identity, identity)
        )
          return yield* unusable(
            "The memory saved for this VM has no readable record.",
          )
        if (yield* expired(key, entry)) {
          yield* remove(key)
          return { _tag: "none" } satisfies FirecrackerMachineSave
        }
        const paths = machinePaths(key)
        if (
          !(yield* fileMatches(paths.diskPath, entry.disk)) ||
          !(yield* fileMatches(paths.snapshotPath, entry.snapshot)) ||
          !(yield* fileMatches(paths.memoryPath, entry.memory))
        )
          return yield* unusable("The VM save does not match its digests.")
        yield* touch(key)
        return {
          _tag: "saved",
          entry,
          ...paths,
        } satisfies FirecrackerMachineSave
      })
    const stageMachine = Effect.gen(function* () {
      const staging = path.join(
        input.root,
        `.staging-${Hex.encode(yield* randomBytes(12))}`,
      )
      yield* fs.makeDirectory(staging, { mode: 0o700 })
      return staging
    })
    const makeMachineRoom = (input_: {
      readonly identity: FirecrackerMachineSaveIdentity
      readonly writtenBytes: number
    }) =>
      makeRoom({
        setup: false,
        requiredBytes: input_.writtenBytes,
        floor: FIRECRACKER_MACHINE_SAVE_FREE_SPACE_FLOOR_BYTES,
        storedBytes: input_.writtenBytes,
      })
    const publishMachine = (published: {
      readonly identity: FirecrackerMachineSaveIdentity
      readonly staging: string
      readonly leaseId: string
      readonly epoch: number
      readonly tokenHash: string
    }) =>
      Effect.gen(function* () {
        let stagedBytes = 0
        for (const file of yield* fs.readDirectory(published.staging))
          stagedBytes += yield* allocatedBytes(
            path.join(published.staging, file),
          )
        yield* makeRoom({
          setup: false,
          requiredBytes: 0,
          floor: FIRECRACKER_MACHINE_SAVE_FREE_SPACE_FLOOR_BYTES,
          storedBytes: stagedBytes,
        })
        const key = yield* firecrackerMachineSaveKey(published.identity)
        const digest = (name: string, maximumBytes: number) =>
          (name === "disk.ext4" ? hashWrittenRanges : hashManagedGuestFile)(
            path.join(published.staging, name),
            maximumBytes,
          ).pipe(Effect.provideService(FileSystem.FileSystem, fs))
        const entry: FirecrackerMachineSaveEntry = {
          schemaVersion: FIRECRACKER_MACHINE_SAVE_SCHEMA_VERSION,
          key,
          identity: { ...published.identity },
          disk: yield* digest("disk.ext4", published.identity.diskBytes),
          snapshot: yield* digest(
            FIRECRACKER_MACHINE_SNAPSHOT_FILE,
            published.identity.memoryBytes,
          ),
          memory: yield* digest(
            FIRECRACKER_MACHINE_MEMORY_FILE,
            published.identity.memoryBytes,
          ),
          leaseId: published.leaseId,
          epoch: published.epoch,
          tokenHash: published.tokenHash,
          createdAtEpochMs: yield* Clock.currentTimeMillis,
        }
        yield* rememberDigests(published.staging, [
          { name: "disk.ext4", sha256: entry.disk.sha256 },
          {
            name: FIRECRACKER_MACHINE_SNAPSHOT_FILE,
            sha256: entry.snapshot.sha256,
          },
          {
            name: FIRECRACKER_MACHINE_MEMORY_FILE,
            sha256: entry.memory.sha256,
          },
        ])
        yield* fs.writeFileString(
          path.join(published.staging, "entry.json"),
          `${yield* encodeMachineEntry(entry)}\n`,
        )
        if (yield* held(key)) return false
        yield* remove(key)
        yield* fs.rename(published.staging, directoryOf(key))
        yield* touch(key)
        return true
      }).pipe(
        Effect.ensuring(
          fs
            .remove(published.staging, { recursive: true, force: true })
            .pipe(Effect.ignore),
        ),
      )
    const discard = (key: string) =>
      Effect.gen(function* () {
        if (!(yield* held(key))) yield* remove(key)
      })
    const storedBytes = (key: string) =>
      Effect.gen(function* () {
        if ((yield* readAny(key)) === null) return null
        let bytes = 0
        for (const file of yield* fs.readDirectory(directoryOf(key)))
          bytes += yield* allocatedBytes(path.join(directoryOf(key), file))
        return bytes
      })
    const kept = (key: string) =>
      Effect.gen(function* () {
        const entry = yield* readAny(key)
        if (entry === null) return false
        if (!(yield* expired(key, entry))) return true
        yield* remove(key)
        return false
      })
    const removeUnheld = (key: string) =>
      Effect.gen(function* () {
        if (yield* held(key)) return "held" as const
        if (!(yield* fs.exists(directoryOf(key)))) return "absent" as const
        yield* remove(key)
        return "removed" as const
      })
    return {
      status,
      take,
      using,
      occupy,
      publish,
      discard,
      storedBytes,
      kept,
      removeUnheld,
      takeMachine,
      makeMachineRoom,
      stageMachine,
      publishMachine,
      root: input.root,
    }
  })

export type FirecrackerSetupSnapshotStore = Effect.Success<
  ReturnType<typeof makeFirecrackerSetupSnapshotStore>
>
