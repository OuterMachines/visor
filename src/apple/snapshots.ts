import {
  Clock,
  Deferred,
  Duration,
  Effect,
  Option,
  Ref,
  Schedule,
  Schema,
  Scope,
} from "effect"
import { FileSystem } from "effect/FileSystem"
import { Path } from "effect/Path"
import {
  AppleVirtualizationSha256DigestSchema,
  appleVirtualizationFileIdentity,
  canonicalJson,
  digestText,
  makeAppleVirtualizationRememberedDigests,
} from "#visor/apple/digest"
import { APPLE_VIRTUALIZATION_HOST_DISK_RESERVE_BYTES } from "#visor/apple/host-probe"
import {
  AppleVirtualizationNetworkModeSchema,
  AppleVirtualizationPackCacheRefSchema,
  AppleVirtualizationPackCacheStagingRefSchema,
  type AppleVirtualizationBrokerResult,
  type AppleVirtualizationMachineState,
  type AppleVirtualizationPackCacheDisk,
} from "#visor/apple/protocol"
import { randomUUIDv4 } from "#visor/shared/crypto"
import { availableVolumeBytes } from "#visor/shared/volume"

export type AppleSnapshotAnnotations = Schema.Schema.Type<typeof Schema.Json>

export type AppleSnapshotRoom = {
  readonly refused: (room: {
    readonly availableBytes: number
    readonly requiredBytes: number
  }) => Effect.Effect<void>
  readonly found: Effect.Effect<void>
}

const VIRTUALIZATION_MACHINE_SAVE_ENTRY_SCHEMA_VERSION =
  "visor-apple-machine-save-entry.v1" as const
const VIRTUALIZATION_PACK_CACHE_ENTRY_SCHEMA_VERSION =
  "visor-apple-snapshot-entry.v1" as const

export const APPLE_VIRTUALIZATION_PACK_CACHE_DIRECTORY = "pack-cache"
export const APPLE_VIRTUALIZATION_PACK_CACHE_DISK_FILE = "disk.img"
export const APPLE_VIRTUALIZATION_PACK_CACHE_ENTRY_FILE = "entry.json"
export const APPLE_VIRTUALIZATION_MACHINE_STATE_FILE = "machine.vzsave"
export const APPLE_VIRTUALIZATION_SETUP_SNAPSHOT_MAX_ENTRIES = 2
export const APPLE_VIRTUALIZATION_MACHINE_SAVE_MAX_ENTRIES = 2
export const APPLE_VIRTUALIZATION_MACHINE_SAVE_MAX_BYTES = 17_179_869_184
export const APPLE_VIRTUALIZATION_MACHINE_SAVE_LIFETIME_MS = 86_400_000
export const APPLE_VIRTUALIZATION_MACHINE_SAVE_FREE_FLOOR_BYTES = 20_000_000_000
const PositiveIntegerSchema = Schema.Int.check(Schema.isGreaterThanOrEqualTo(1))
const NonNegativeIntegerSchema = Schema.Int.check(
  Schema.isGreaterThanOrEqualTo(0),
)

export const AppleVirtualizationSetupSnapshotKeySchema = Schema.Struct({
  ownerPrincipalRef: Schema.NonEmptyString,
  assembledDigest: AppleVirtualizationSha256DigestSchema,
  bootDigest: AppleVirtualizationSha256DigestSchema,
  networkMode: AppleVirtualizationNetworkModeSchema,
})
export type AppleVirtualizationSetupSnapshotKey = Schema.Schema.Type<
  typeof AppleVirtualizationSetupSnapshotKeySchema
>

export const AppleVirtualizationPackCacheIdentitySchema = Schema.Struct({
  ownerFingerprint: Schema.NonEmptyString,
  templateBaseFingerprint: AppleVirtualizationSha256DigestSchema,
  writableDiskBytes: PositiveIntegerSchema,
  setup: AppleVirtualizationSetupSnapshotKeySchema,
})

export type AppleVirtualizationPackCacheIdentity = Schema.Schema.Type<
  typeof AppleVirtualizationPackCacheIdentitySchema
>

export const AppleVirtualizationPackCacheEntrySchema = Schema.Struct({
  schemaVersion: Schema.Literal(VIRTUALIZATION_PACK_CACHE_ENTRY_SCHEMA_VERSION),
  cacheRef: AppleVirtualizationPackCacheRefSchema,
  identity: AppleVirtualizationPackCacheIdentitySchema,
  diskStateDigest: AppleVirtualizationSha256DigestSchema,
  diskBytes: PositiveIntegerSchema,
  epoch: PositiveIntegerSchema,
  createdAtEpochMs: NonNegativeIntegerSchema,
  annotations: Schema.Json,
})

export type AppleVirtualizationPackCacheEntry = Schema.Schema.Type<
  typeof AppleVirtualizationPackCacheEntrySchema
>

export const AppleVirtualizationMachineSaveIdentitySchema = Schema.Struct({
  ownerPrincipalRef: Schema.NonEmptyString,
  environmentDigest: AppleVirtualizationSha256DigestSchema,
  runtimeArtifactDigest: AppleVirtualizationSha256DigestSchema,
  cpuCount: PositiveIntegerSchema,
  memoryBytes: PositiveIntegerSchema,
  writableDiskBytes: PositiveIntegerSchema,
})

export type AppleVirtualizationMachineSaveIdentity = Schema.Schema.Type<
  typeof AppleVirtualizationMachineSaveIdentitySchema
>

export const AppleVirtualizationMachineSaveEntrySchema = Schema.Struct({
  schemaVersion: Schema.Literal(
    VIRTUALIZATION_MACHINE_SAVE_ENTRY_SCHEMA_VERSION,
  ),
  cacheRef: AppleVirtualizationPackCacheRefSchema,
  identity: AppleVirtualizationMachineSaveIdentitySchema,
  diskStateDigest: AppleVirtualizationSha256DigestSchema,
  diskBytes: PositiveIntegerSchema,
  machineStateDigest: AppleVirtualizationSha256DigestSchema,
  machineStateBytes: PositiveIntegerSchema,
  leaseId: Schema.NonEmptyString,
  epoch: PositiveIntegerSchema,
  createdAtEpochMs: NonNegativeIntegerSchema,
  annotations: Schema.Json,
})

export type AppleVirtualizationMachineSaveEntry = Schema.Schema.Type<
  typeof AppleVirtualizationMachineSaveEntrySchema
>

export type AppleVirtualizationMachineSave =
  | { readonly _tag: "none" }
  | { readonly _tag: "unusable"; readonly message: string }
  | {
      readonly _tag: "saved"
      readonly entry: AppleVirtualizationMachineSaveEntry
    }

export type AppleVirtualizationPackCacheReserve = {
  readonly kind: "setup_snapshot" | "machine_save"
  readonly storedBytes?: number
  readonly freeSpaceFloorBytes?: number
  readonly maximumStoredBytes?: number
  readonly replacesRef?: string
}

export type AppleVirtualizationPackCacheHit = {
  readonly cacheRef: string
  readonly diskStateDigest: string
  readonly diskBytes: number
  readonly createdAtEpochMs: number
  readonly epoch: number
  readonly annotations: AppleSnapshotAnnotations
}

export class AppleVirtualizationPackCacheError extends Schema.TaggedError<AppleVirtualizationPackCacheError>()(
  "AppleVirtualizationPackCacheError",
  {
    message: Schema.String,
    requiredBytes: Schema.optional(Schema.Number),
    availableBytes: Schema.optional(Schema.Number),
  },
) {}

const cacheError = (message: string) => () =>
  new AppleVirtualizationPackCacheError({ message })

const decodeIdentity = Schema.decodeUnknownEffect(
  AppleVirtualizationPackCacheIdentitySchema,
  { onExcessProperty: "error" },
)
const decodeEntry = Schema.decodeUnknownEffect(
  Schema.fromJsonString(
    Schema.Union([
      AppleVirtualizationPackCacheEntrySchema,
      AppleVirtualizationMachineSaveEntrySchema,
    ]),
  ),
  { onExcessProperty: "error" },
)
const isCacheRef = Schema.is(AppleVirtualizationPackCacheRefSchema)
const isStagingRef = Schema.is(AppleVirtualizationPackCacheStagingRefSchema)

export const normalizeAppleVirtualizationPackCacheIdentity = (
  identity: AppleVirtualizationPackCacheIdentity,
) =>
  Effect.gen(function* () {
    const decoded = yield* decodeIdentity(identity).pipe(
      Effect.mapError(
        cacheError("Runtime pack cache identity is not well formed."),
      ),
    )
    const normalized: AppleVirtualizationPackCacheIdentity = {
      ownerFingerprint: decoded.ownerFingerprint,
      templateBaseFingerprint: decoded.templateBaseFingerprint,
      writableDiskBytes: decoded.writableDiskBytes,
      setup: { ...decoded.setup },
    }
    return normalized
  })

export const appleVirtualizationPackCacheRef = (
  identity: AppleVirtualizationPackCacheIdentity,
) =>
  normalizeAppleVirtualizationPackCacheIdentity(identity).pipe(
    Effect.flatMap((normalized) =>
      digestText(
        canonicalJson({
          schemaVersion: "visor-apple-snapshot-key.v1",
          ...normalized,
        }),
      ),
    ),
    Effect.map((digest) => digest.slice("sha256:".length)),
  )

export const appleVirtualizationMachineSaveRef = (
  identity: AppleVirtualizationMachineSaveIdentity,
) =>
  digestText(
    canonicalJson({
      schemaVersion: "visor-apple-machine-save-key.v1",
      ownerPrincipalRef: identity.ownerPrincipalRef,
      environmentDigest: identity.environmentDigest,
      runtimeArtifactDigest: identity.runtimeArtifactDigest,
      cpuCount: identity.cpuCount,
      memoryBytes: identity.memoryBytes,
      writableDiskBytes: identity.writableDiskBytes,
    }),
  ).pipe(Effect.map((digest) => digest.slice("sha256:".length)))

type AppleVirtualizationAcceptedResult = Extract<
  AppleVirtualizationBrokerResult,
  { readonly _tag: "accepted" }
>

export type AppleVirtualizationSealedResult = Extract<
  AppleVirtualizationAcceptedResult,
  { readonly packCacheDisk: AppleVirtualizationPackCacheDisk }
>

const isAppleVirtualizationSealed = (
  result: AppleVirtualizationAcceptedResult,
): result is AppleVirtualizationSealedResult => "packCacheDisk" in result

const sealNotVerified = () =>
  new AppleVirtualizationPackCacheError({
    message:
      "The helper did not verify the files it staged for the pack cache in time.",
  })

export const awaitAppleVirtualizationSeal = <E, R>(
  seal: Effect.Effect<AppleVirtualizationAcceptedResult, E, R>,
) =>
  seal.pipe(
    Effect.repeat({
      until: isAppleVirtualizationSealed,
      schedule: Schedule.spaced("200 millis"),
    }),
    Effect.timeoutOrElse({
      duration: "2 minutes",
      orElse: () => Effect.fail(sealNotVerified()),
    }),
    Effect.filterOrFail(isAppleVirtualizationSealed, sealNotVerified),
  )

export interface AppleVirtualizationPackCacheApi {
  readonly root: string
  readonly ref: (
    identity: AppleVirtualizationPackCacheIdentity,
  ) => Effect.Effect<string, AppleVirtualizationPackCacheError>
  readonly resolve: (
    identity: AppleVirtualizationPackCacheIdentity,
  ) => Effect.Effect<
    Option.Option<AppleVirtualizationPackCacheHit>,
    AppleVirtualizationPackCacheError,
    Scope.Scope
  >
  readonly stage: (
    requiredBytes: number,
    reserve: AppleVirtualizationPackCacheReserve,
  ) => Effect.Effect<string, AppleVirtualizationPackCacheError>
  readonly beginMachineSave: (
    identity: AppleVirtualizationMachineSaveIdentity,
  ) => Effect.Effect<Effect.Effect<void>, AppleVirtualizationPackCacheError>
  readonly resolveMachine: (
    identity: AppleVirtualizationMachineSaveIdentity,
    options?: { readonly awaitSavingMs?: number },
  ) => Effect.Effect<
    AppleVirtualizationMachineSave,
    AppleVirtualizationPackCacheError,
    Scope.Scope
  >
  readonly publishMachine: (input: {
    readonly identity: AppleVirtualizationMachineSaveIdentity
    readonly stagingRef: string
    readonly disk: AppleVirtualizationPackCacheDisk
    readonly machineState: AppleVirtualizationMachineState
    readonly leaseId: string
    readonly epoch: number
    readonly annotations: AppleSnapshotAnnotations
  }) => Effect.Effect<boolean, AppleVirtualizationPackCacheError>
  readonly publish: (input: {
    readonly identity: AppleVirtualizationPackCacheIdentity
    readonly stagingRef: string
    readonly disk: AppleVirtualizationPackCacheDisk
    readonly epoch: number
    readonly annotations: AppleSnapshotAnnotations
    readonly replacing?: { readonly createdAtEpochMs: number }
  }) => Effect.Effect<
    Option.Option<AppleVirtualizationPackCacheHit>,
    AppleVirtualizationPackCacheError
  >
  readonly peek: (ref: string) => Effect.Effect<
    Option.Option<{
      readonly createdAtEpochMs: number
      readonly annotations: AppleSnapshotAnnotations | undefined
    }>,
    AppleVirtualizationPackCacheError
  >
  readonly discard: (
    ref: string,
  ) => Effect.Effect<void, AppleVirtualizationPackCacheError>
}

export const makeAppleVirtualizationPackCache = (input: {
  readonly privateStateRoot: string
  readonly freeSpaceFloorBytes?: number | undefined
  readonly machineSaveRoom?: AppleSnapshotRoom | undefined
}) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem
    const path = yield* Path
    const floorBytes =
      input.freeSpaceFloorBytes ?? APPLE_VIRTUALIZATION_HOST_DISK_RESERVE_BYTES
    const root = path.join(
      input.privateStateRoot,
      APPLE_VIRTUALIZATION_PACK_CACHE_DIRECTORY,
    )
    const digests = yield* makeAppleVirtualizationRememberedDigests({
      memoFile: path.join(input.privateStateRoot, "pack-cache-digests.json"),
    })
    const holds = yield* Ref.make(new Map<string, number>())
    const holders = (ref: string) =>
      Ref.get(holds).pipe(Effect.map((current) => current.get(ref) ?? 0))
    const held = (ref: string) =>
      holders(ref).pipe(Effect.map((count) => count > 0))
    const adjustHold = (ref: string, change: number) =>
      Ref.update(holds, (current) => {
        const next = new Map(current)
        const count = (next.get(ref) ?? 0) + change
        if (count > 0) next.set(ref, count)
        else next.delete(ref)
        return next
      })
    const hold = (ref: string) =>
      Effect.acquireRelease(adjustHold(ref, 1), () => adjustHold(ref, -1))
    const savesInFlight = yield* Ref.make(
      new Map<string, ReadonlyArray<Deferred.Deferred<void>>>(),
    )
    const beginMachineSave = (
      identity: AppleVirtualizationMachineSaveIdentity,
    ) =>
      Effect.gen(function* () {
        const ref = yield* appleVirtualizationMachineSaveRef(identity)
        const done = yield* Deferred.make<void>()
        yield* Ref.update(savesInFlight, (current) =>
          new Map(current).set(ref, [...(current.get(ref) ?? []), done]),
        )
        return Ref.update(savesInFlight, (current) => {
          const next = new Map(current)
          const left = (current.get(ref) ?? []).filter(
            (pending) => pending !== done,
          )
          if (left.length > 0) next.set(ref, left)
          else next.delete(ref)
          return next
        }).pipe(
          Effect.andThen(Deferred.succeed(done, undefined)),
          Effect.asVoid,
        )
      }).pipe(
        Effect.mapError(
          () =>
            new AppleVirtualizationPackCacheError({
              message: "The VM memory save could not be recorded as started.",
            }),
        ),
      )
    const awaitSaves = (ref: string, limitMs: number) =>
      Effect.gen(function* () {
        const pending = (yield* Ref.get(savesInFlight)).get(ref) ?? []
        if (pending.length === 0) return
        const startedAt = yield* Clock.currentTimeMillis
        const settled = yield* Effect.forEach(pending, Deferred.await, {
          discard: true,
        }).pipe(Effect.timeoutOption(Duration.millis(limitMs)))
        const waitedMs = (yield* Clock.currentTimeMillis) - startedAt
        yield* Option.isSome(settled)
          ? Effect.logInfo(
              `A spare VM waited ${String(waitedMs)} ms for its VM's memory save to finish.`,
            )
          : Effect.logWarning(
              `A spare VM stopped waiting for its VM's memory save after ${String(waitedMs)} ms.`,
            )
      })

    const diskPath = (ref: string) =>
      path.join(root, ref, APPLE_VIRTUALIZATION_PACK_CACHE_DISK_FILE)
    const machineStatePath = (ref: string) =>
      path.join(root, ref, APPLE_VIRTUALIZATION_MACHINE_STATE_FILE)
    const expired = (entry: { readonly createdAtEpochMs: number }) =>
      Clock.currentTimeMillis.pipe(
        Effect.map(
          (now) =>
            now - entry.createdAtEpochMs >=
            APPLE_VIRTUALIZATION_MACHINE_SAVE_LIFETIME_MS,
        ),
      )

    const removeSlot = (ref: string) =>
      isCacheRef(ref) || isStagingRef(ref)
        ? fs
            .remove(path.join(root, ref), { recursive: true, force: true })
            .pipe(
              Effect.mapError(
                cacheError("Runtime pack cache slot could not be removed."),
              ),
            )
        : Effect.fail(
            new AppleVirtualizationPackCacheError({
              message: "Runtime pack cache slot reference is not well formed.",
            }),
          )

    const touch = (ref: string) =>
      Clock.currentTimeMillis.pipe(
        Effect.flatMap((now) =>
          fs.utimes(path.join(root, ref), new Date(now), new Date(now)),
        ),
        Effect.ignore,
      )

    const readEntry = (ref: string) =>
      fs
        .readFileString(
          path.join(root, ref, APPLE_VIRTUALIZATION_PACK_CACHE_ENTRY_FILE),
        )
        .pipe(Effect.flatMap(decodeEntry), Effect.option)

    const freeBytes = availableVolumeBytes(root).pipe(
      Effect.provideService(FileSystem, fs),
      Effect.provideService(Path, path),
      Effect.mapError(
        cacheError("Runtime pack cache volume could not be inspected."),
      ),
    )

    const collect = (
      requiredBytes: number,
      reserve: Required<
        Omit<
          AppleVirtualizationPackCacheReserve,
          "maximumStoredBytes" | "replacesRef"
        >
      > &
        Pick<
          AppleVirtualizationPackCacheReserve,
          "maximumStoredBytes" | "replacesRef"
        >,
    ) =>
      Effect.gen(function* () {
        const floor = reserve.freeSpaceFloorBytes
        const machineSave = reserve.kind === "machine_save"
        const maximumEntries = machineSave
          ? APPLE_VIRTUALIZATION_MACHINE_SAVE_MAX_ENTRIES
          : APPLE_VIRTUALIZATION_SETUP_SNAPSHOT_MAX_ENTRIES
        const maximumBytes = machineSave
          ? (reserve.maximumStoredBytes ??
            APPLE_VIRTUALIZATION_MACHINE_SAVE_MAX_BYTES)
          : Number.POSITIVE_INFINITY
        const survivors: Array<{
          readonly ref: string
          readonly usedAtMs: number
          readonly allocatedBytes: number
        }> = []
        for (const name of yield* fs.readDirectory(root)) {
          if (isStagingRef(name)) {
            if (!(yield* held(name))) yield* removeSlot(name)
            continue
          }
          if (!isCacheRef(name) || name === reserve.replacesRef) continue
          const entry = yield* readEntry(name)
          const disk = yield* appleVirtualizationFileIdentity(diskPath(name))
          const machineState =
            Option.isSome(entry) &&
            entry.value.schemaVersion ===
              VIRTUALIZATION_MACHINE_SAVE_ENTRY_SCHEMA_VERSION
              ? yield* appleVirtualizationFileIdentity(machineStatePath(name))
              : Option.none()
          if (
            (Option.isNone(entry) ||
              entry.value.cacheRef !== name ||
              Option.isNone(disk) ||
              disk.value.bytes !== entry.value.diskBytes ||
              (entry.value.schemaVersion ===
                VIRTUALIZATION_MACHINE_SAVE_ENTRY_SCHEMA_VERSION &&
                (yield* expired(entry.value)))) &&
            !(yield* held(name))
          ) {
            yield* removeSlot(name)
            continue
          }
          if (
            Option.isNone(entry) ||
            (entry.value.schemaVersion ===
              VIRTUALIZATION_MACHINE_SAVE_ENTRY_SCHEMA_VERSION) !==
              machineSave
          )
            continue
          survivors.push({
            ref: name,
            usedAtMs: yield* fs.stat(path.join(root, name)).pipe(
              Effect.map((info) =>
                Option.match(info.mtime, {
                  onNone: () => 0,
                  onSome: (at) => at.getTime(),
                }),
              ),
              Effect.orElseSucceed(() => 0),
            ),
            allocatedBytes:
              Option.match(disk, {
                onNone: () => 0,
                onSome: (value) => value.allocatedBytes,
              }) +
              Option.match(machineState, {
                onNone: () => 0,
                onSome: (state) => state.allocatedBytes,
              }),
          })
        }
        survivors.sort(
          (left, right) =>
            left.usedAtMs - right.usedAtMs || (left.ref < right.ref ? -1 : 1),
        )
        if (reserve.storedBytes > maximumBytes)
          return yield* Effect.fail(
            new AppleVirtualizationPackCacheError({
              message: `A memory save that can grow to ${String(reserve.storedBytes)} bytes never fits the ${String(maximumBytes)} bytes memory saves keep, so nothing is removed for it.`,
            }),
          )
        let available = yield* freeBytes
        let reclaimable = 0
        for (const survivor of survivors)
          if (!(yield* held(survivor.ref)))
            reclaimable += survivor.allocatedBytes
        if (available + reclaimable - requiredBytes < floor) return available
        let kept = survivors.length
        let keptBytes = survivors.reduce(
          (total, survivor) => total + survivor.allocatedBytes,
          0,
        )
        for (const survivor of survivors) {
          if (
            kept < maximumEntries &&
            keptBytes + reserve.storedBytes <= maximumBytes &&
            available - requiredBytes >= floor
          )
            break
          if (yield* held(survivor.ref)) continue
          yield* removeSlot(survivor.ref)
          kept -= 1
          keptBytes -= survivor.allocatedBytes
          available = yield* freeBytes
        }
        if (
          kept >= maximumEntries ||
          keptBytes + reserve.storedBytes > maximumBytes
        )
          return yield* Effect.fail(
            new AppleVirtualizationPackCacheError({
              message: machineSave
                ? `Memory saves keep at most ${String(maximumEntries)} entries and ${String(maximumBytes)} bytes, and the ones held are in use.`
                : `Setup snapshots keep at most ${String(maximumEntries)} entries, and the ones held are in use.`,
            }),
          )
        return available
      }).pipe(
        Effect.mapError((cause) =>
          cause instanceof AppleVirtualizationPackCacheError
            ? cause
            : new AppleVirtualizationPackCacheError({
                message: "Runtime pack cache could not be collected.",
              }),
        ),
      )

    const verifiedHit = (
      ref: string,
      identity: AppleVirtualizationPackCacheIdentity,
    ) =>
      Effect.gen(function* () {
        const entry = yield* readEntry(ref)
        if (
          Option.isNone(entry) ||
          entry.value.schemaVersion !==
            VIRTUALIZATION_PACK_CACHE_ENTRY_SCHEMA_VERSION ||
          entry.value.cacheRef !== ref ||
          canonicalJson(entry.value.identity) !== canonicalJson(identity) ||
          entry.value.diskBytes !== identity.writableDiskBytes
        )
          return Option.none<AppleVirtualizationPackCacheHit>()
        const disk = yield* digests.digest(diskPath(ref))
        if (
          Option.isNone(disk) ||
          disk.value.bytes !== entry.value.diskBytes ||
          disk.value.digest !== entry.value.diskStateDigest
        )
          return Option.none<AppleVirtualizationPackCacheHit>()
        return Option.some({
          cacheRef: ref,
          diskStateDigest: entry.value.diskStateDigest,
          diskBytes: entry.value.diskBytes,
          createdAtEpochMs: entry.value.createdAtEpochMs,
          epoch: entry.value.epoch,
          annotations: entry.value.annotations,
        })
      })

    const removeSetupDisksOfOtherImages = (
      identity: AppleVirtualizationPackCacheIdentity,
    ) =>
      Effect.gen(function* () {
        if (!(yield* fs.exists(root))) return
        for (const name of yield* fs.readDirectory(root)) {
          if (!isCacheRef(name) || (yield* held(name))) continue
          const entry = yield* readEntry(name)
          if (
            Option.isSome(entry) &&
            entry.value.schemaVersion ===
              VIRTUALIZATION_PACK_CACHE_ENTRY_SCHEMA_VERSION &&
            entry.value.identity.ownerFingerprint ===
              identity.ownerFingerprint &&
            entry.value.identity.templateBaseFingerprint !==
              identity.templateBaseFingerprint
          )
            yield* removeSlot(name)
        }
      })

    const resolve = (identity: AppleVirtualizationPackCacheIdentity) =>
      Effect.gen(function* () {
        const normalized =
          yield* normalizeAppleVirtualizationPackCacheIdentity(identity)
        const ref = yield* appleVirtualizationPackCacheRef(normalized)
        yield* removeSetupDisksOfOtherImages(normalized)
        yield* hold(ref)
        if (!(yield* fs.exists(path.join(root, ref)))) return Option.none()
        const hit = yield* verifiedHit(ref, normalized)
        if (Option.isSome(hit)) yield* touch(ref)
        else if ((yield* holders(ref)) === 1) yield* removeSlot(ref)
        return hit
      }).pipe(
        Effect.mapError((cause) =>
          cause instanceof AppleVirtualizationPackCacheError
            ? cause
            : new AppleVirtualizationPackCacheError({
                message: "Runtime pack cache could not be resolved.",
              }),
        ),
      )

    const stage = (
      requiredBytes: number,
      reserve: AppleVirtualizationPackCacheReserve,
    ) =>
      Effect.gen(function* () {
        const floor = reserve.freeSpaceFloorBytes ?? floorBytes
        yield* fs
          .makeDirectory(root, { recursive: true, mode: 0o700 })
          .pipe(
            Effect.mapError(
              cacheError(
                "Runtime pack cache staging slot could not be prepared.",
              ),
            ),
          )
        const token = yield* randomUUIDv4.pipe(
          Effect.mapError(
            cacheError("Runtime pack cache staging slot could not be named."),
          ),
        )
        const stagingRef = `staging-${token.replaceAll("-", "").toLowerCase()}`
        yield* adjustHold(stagingRef, 1)
        const available = yield* collect(requiredBytes, {
          ...reserve,
          storedBytes: reserve.storedBytes ?? requiredBytes,
          freeSpaceFloorBytes: floor,
        }).pipe(Effect.tapError(() => adjustHold(stagingRef, -1)))
        const machineSaveRoom =
          reserve.kind === "machine_save" ? input.machineSaveRoom : undefined
        if (available - requiredBytes < floor) {
          yield* adjustHold(stagingRef, -1)
          if (machineSaveRoom !== undefined)
            yield* machineSaveRoom.refused({
              availableBytes: available,
              requiredBytes: requiredBytes + floor,
            })
          return yield* Effect.fail(
            new AppleVirtualizationPackCacheError({
              message: `The snapshot needs ${String(requiredBytes + floor - available)} more free bytes: it can grow to ${String(requiredBytes)} bytes, the volume keeps ${String(floor)} bytes free, and it has ${String(available)} bytes free.`,
              requiredBytes: requiredBytes + floor,
              availableBytes: available,
            }),
          )
        }
        if (machineSaveRoom !== undefined) yield* machineSaveRoom.found
        return stagingRef
      })

    const moveIntoSlot = (staging: string, ref: string) =>
      Effect.gen(function* () {
        const slot = path.join(root, ref)
        const token = yield* randomUUIDv4
        const aside = `staging-${token.replaceAll("-", "").toLowerCase()}`
        const replaces = yield* fs.exists(slot)
        if (replaces) yield* fs.rename(slot, path.join(root, aside))
        yield* fs
          .rename(staging, slot)
          .pipe(
            Effect.tapError(() =>
              replaces
                ? fs.rename(path.join(root, aside), slot).pipe(Effect.ignore)
                : Effect.void,
            ),
          )
        if (replaces) yield* removeSlot(aside).pipe(Effect.ignore)
      }).pipe(Effect.uninterruptible)

    const publish = (
      input_: Parameters<AppleVirtualizationPackCacheApi["publish"]>[0],
    ) =>
      Effect.gen(function* () {
        if (!isStagingRef(input_.stagingRef))
          return yield* Effect.fail(
            new AppleVirtualizationPackCacheError({
              message:
                "Runtime pack cache staging reference is not well formed.",
            }),
          )
        const normalized = yield* normalizeAppleVirtualizationPackCacheIdentity(
          input_.identity,
        )
        const ref = yield* appleVirtualizationPackCacheRef(normalized)
        const staging = path.join(root, input_.stagingRef)
        const published = yield* Effect.gen(function* () {
          const disk = yield* appleVirtualizationFileIdentity(
            path.join(staging, APPLE_VIRTUALIZATION_PACK_CACHE_DISK_FILE),
          )
          if (
            Option.isNone(disk) ||
            disk.value.bytes !== input_.disk.bytes ||
            disk.value.bytes !== normalized.writableDiskBytes
          )
            return false
          const entry: AppleVirtualizationPackCacheEntry = {
            schemaVersion: VIRTUALIZATION_PACK_CACHE_ENTRY_SCHEMA_VERSION,
            cacheRef: ref,
            identity: normalized,
            diskStateDigest: input_.disk.diskStateDigest,
            diskBytes: input_.disk.bytes,
            epoch: input_.epoch,
            createdAtEpochMs:
              input_.replacing?.createdAtEpochMs ??
              (yield* Clock.currentTimeMillis),
            annotations: input_.annotations,
          }
          yield* fs.writeFileString(
            path.join(staging, APPLE_VIRTUALIZATION_PACK_CACHE_ENTRY_FILE),
            canonicalJson(entry),
            { mode: 0o600 },
          )
          if (yield* fs.exists(path.join(root, ref))) {
            if (
              input_.replacing === undefined &&
              Option.isSome(yield* verifiedHit(ref, normalized))
            )
              return false
            if (yield* held(ref)) return false
          }
          yield* moveIntoSlot(staging, ref)
          yield* touch(ref)
          yield* digests.remember(diskPath(ref), entry.diskStateDigest)
          return true
        }).pipe(
          Effect.mapError((cause) =>
            cause instanceof AppleVirtualizationPackCacheError
              ? cause
              : new AppleVirtualizationPackCacheError({
                  message: "Runtime pack cache entry could not be published.",
                }),
          ),
        )
        if (!published) {
          yield* removeSlot(input_.stagingRef)
          return Option.none()
        }
        return yield* verifiedHit(ref, normalized)
      }).pipe(
        Effect.tapError(() =>
          isStagingRef(input_.stagingRef)
            ? removeSlot(input_.stagingRef).pipe(Effect.ignore)
            : Effect.void,
        ),
        Effect.ensuring(adjustHold(input_.stagingRef, -1)),
      )

    const resolveMachine = (
      identity: AppleVirtualizationMachineSaveIdentity,
      options?: { readonly awaitSavingMs?: number },
    ) =>
      Effect.gen(function* () {
        const ref = yield* appleVirtualizationMachineSaveRef(identity)
        if (options?.awaitSavingMs !== undefined)
          yield* awaitSaves(ref, options.awaitSavingMs)
        yield* hold(ref)
        if (!(yield* fs.exists(path.join(root, ref))))
          return { _tag: "none" } satisfies AppleVirtualizationMachineSave
        const unusable = (message: string) =>
          Effect.gen(function* () {
            if ((yield* holders(ref)) === 1) yield* removeSlot(ref)
            return {
              _tag: "unusable",
              message,
            } satisfies AppleVirtualizationMachineSave
          })
        const entry = yield* readEntry(ref)
        if (
          Option.isNone(entry) ||
          entry.value.schemaVersion !==
            VIRTUALIZATION_MACHINE_SAVE_ENTRY_SCHEMA_VERSION ||
          entry.value.cacheRef !== ref ||
          canonicalJson(entry.value.identity) !== canonicalJson(identity)
        )
          return yield* unusable(
            "The memory saved for this VM has no readable record.",
          )
        if (yield* expired(entry.value)) {
          if ((yield* holders(ref)) === 1) yield* removeSlot(ref)
          return { _tag: "none" } satisfies AppleVirtualizationMachineSave
        }
        const disk = yield* digests.digest(diskPath(ref))
        if (
          Option.isNone(disk) ||
          disk.value.bytes !== entry.value.diskBytes ||
          disk.value.digest !== entry.value.diskStateDigest
        )
          return yield* unusable(
            "The disk saved for this VM does not match its digest.",
          )
        const state = yield* digests.digest(machineStatePath(ref))
        if (
          Option.isNone(state) ||
          state.value.bytes !== entry.value.machineStateBytes ||
          state.value.digest !== entry.value.machineStateDigest
        )
          return yield* unusable(
            "The memory saved for this VM does not match its digest.",
          )
        yield* touch(ref)
        return {
          _tag: "saved",
          entry: entry.value,
        } satisfies AppleVirtualizationMachineSave
      }).pipe(
        Effect.mapError((cause) =>
          cause instanceof AppleVirtualizationPackCacheError
            ? cause
            : new AppleVirtualizationPackCacheError({
                message: "The saved VM memory could not be resolved.",
              }),
        ),
      )

    const publishMachine = (
      input_: Parameters<AppleVirtualizationPackCacheApi["publishMachine"]>[0],
    ) =>
      Effect.gen(function* () {
        if (!isStagingRef(input_.stagingRef))
          return yield* Effect.fail(
            new AppleVirtualizationPackCacheError({
              message: "Machine save staging reference is not well formed.",
            }),
          )
        const ref = yield* appleVirtualizationMachineSaveRef(input_.identity)
        const staging = path.join(root, input_.stagingRef)
        const published = yield* Effect.gen(function* () {
          if (
            input_.disk.bytes !== input_.identity.writableDiskBytes ||
            !(yield* fs.exists(
              path.join(staging, APPLE_VIRTUALIZATION_MACHINE_STATE_FILE),
            ))
          )
            return false
          const entry: AppleVirtualizationMachineSaveEntry = {
            schemaVersion: VIRTUALIZATION_MACHINE_SAVE_ENTRY_SCHEMA_VERSION,
            cacheRef: ref,
            identity: { ...input_.identity },
            diskStateDigest: input_.disk.diskStateDigest,
            diskBytes: input_.disk.bytes,
            machineStateDigest: input_.machineState.machineStateDigest,
            machineStateBytes: input_.machineState.bytes,
            leaseId: input_.leaseId,
            epoch: input_.epoch,
            createdAtEpochMs: yield* Clock.currentTimeMillis,
            annotations: input_.annotations,
          }
          yield* fs.writeFileString(
            path.join(staging, APPLE_VIRTUALIZATION_PACK_CACHE_ENTRY_FILE),
            canonicalJson(entry),
            { mode: 0o600 },
          )
          if (yield* fs.exists(path.join(root, ref))) {
            if (yield* held(ref)) return false
            yield* removeSlot(ref)
          }
          yield* fs.rename(staging, path.join(root, ref))
          yield* touch(ref)
          yield* digests.remember(diskPath(ref), entry.diskStateDigest)
          yield* digests.remember(
            machineStatePath(ref),
            entry.machineStateDigest,
          )
          return true
        }).pipe(
          Effect.mapError((cause) =>
            cause instanceof AppleVirtualizationPackCacheError
              ? cause
              : new AppleVirtualizationPackCacheError({
                  message: "The VM memory save could not be published.",
                }),
          ),
        )
        if (!published && (yield* fs.exists(staging)))
          yield* removeSlot(input_.stagingRef)
        return published
      }).pipe(
        Effect.tapError(() =>
          isStagingRef(input_.stagingRef)
            ? removeSlot(input_.stagingRef).pipe(Effect.ignore)
            : Effect.void,
        ),
        Effect.ensuring(adjustHold(input_.stagingRef, -1)),
        Effect.mapError((cause) =>
          cause instanceof AppleVirtualizationPackCacheError
            ? cause
            : new AppleVirtualizationPackCacheError({
                message: "The VM memory save could not be published.",
              }),
        ),
      )

    const peek = (ref: string) =>
      Effect.gen(function* () {
        if (!isCacheRef(ref))
          return yield* Effect.fail(
            new AppleVirtualizationPackCacheError({
              message: "Runtime pack cache slot reference is not well formed.",
            }),
          )
        const entry = yield* readEntry(ref)
        if (Option.isNone(entry) || entry.value.cacheRef !== ref)
          return Option.none()
        const disk = yield* appleVirtualizationFileIdentity(diskPath(ref))
        if (Option.isNone(disk) || disk.value.bytes !== entry.value.diskBytes)
          return Option.none()
        return Option.some({
          createdAtEpochMs: entry.value.createdAtEpochMs,
          annotations:
            entry.value.schemaVersion ===
            VIRTUALIZATION_PACK_CACHE_ENTRY_SCHEMA_VERSION
              ? entry.value.annotations
              : undefined,
        })
      })

    const discard = (ref: string) =>
      removeSlot(ref).pipe(
        Effect.ensuring(isStagingRef(ref) ? adjustHold(ref, -1) : Effect.void),
      )

    const provided = <A, E>(effect: Effect.Effect<A, E, FileSystem>) =>
      effect.pipe(Effect.provideService(FileSystem, fs))
    const api: AppleVirtualizationPackCacheApi = {
      root,
      ref: (identity) => appleVirtualizationPackCacheRef(identity),
      resolve: (identity) =>
        resolve(identity).pipe(Effect.provideService(FileSystem, fs)),
      stage,
      publish: (input_) => provided(publish(input_)),
      beginMachineSave: (identity) => beginMachineSave(identity),
      resolveMachine: (identity, options) =>
        resolveMachine(identity, options).pipe(
          Effect.provideService(FileSystem, fs),
        ),
      publishMachine: (input_) => provided(publishMachine(input_)),
      peek,
      discard,
    }
    return api
  })
