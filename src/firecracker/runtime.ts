import {
  recordFirecrackerWorker,
  recoverFirecrackerOwnedCell,
  scanFirecrackerUnsettledCells,
  settleFirecrackerCell,
} from "#visor/firecracker/cell-recovery"
import {
  Cause,
  Clock,
  Deferred,
  Duration,
  Effect,
  Exit,
  Fiber,
  FileSystem,
  Path,
  Option,
  Ref,
  Schedule,
  Schema,
  Semaphore,
  Stream,
  Scope,
} from "effect"
import { ChildProcessSpawner } from "effect/process"
import { spawnFirecrackerHostCommand } from "#visor/firecracker/host-process"
import { availableVolumeBytes } from "#visor/shared/volume"
import type { ExecFenceMetadata } from "#visor/agent/protocol"
import {
  type CellCustodianEndedVm,
  CellCustodian,
  makeCellCustodian,
  FIRECRACKER_CELL_CUSTODIAN_SCHEMA_VERSION,
} from "#visor/firecracker/cell-custodian"
import {
  FirecrackerHostProbe,
  type FirecrackerHostProbeApi,
} from "#visor/firecracker/host-eligibility"
import {
  FirecrackerHostBroker,
  FirecrackerHostBrokerError,
  FirecrackerVmmResponseSchema,
  requireFirecrackerVmmSuccess,
  type FirecrackerCellTarget,
  type FirecrackerVmmCall,
} from "#visor/firecracker/host-broker"
import {
  FIRECRACKER_NETWORK_CARD,
  FIRECRACKER_SETUP_UPLINK,
  FIRECRACKER_EGRESS_POLICY_SNAPSHOT_SCHEMA_VERSION,
} from "#visor/firecracker/egress-route"
import {
  FIRECRACKER_MACHINE_MEMORY_JAIL_PATH,
  FIRECRACKER_MACHINE_SNAPSHOT_JAIL_PATH,
} from "#visor/firecracker/boot-plan"
import {
  encodeLinuxCellRef,
  firecrackerCellPrefixOf,
  FIRECRACKER_CGROUP_MODE,
  LINUX_JAIL_LAYOUT,
  LINUX_CGROUP_FILES,
  LINUX_CGROUP_SUBTREE_CONTROLLERS,
  LinuxHostKernel,
  makeLinuxCellCustodianHost,
} from "#visor/firecracker/linux-host-adapter"
import { makeLinuxHostKernel } from "#visor/firecracker/linux-host-kernel"
import {
  LINUX_HOST_FACTS_DEFAULT_ROOTS,
  makeLinuxHostProbe,
} from "#visor/firecracker/linux-host-facts"
import { makeFirecrackerHostBroker } from "#visor/firecracker/linux-host-broker"
import {
  FIRECRACKER_ACTIVE_CELL_LIMIT,
  FIRECRACKER_VM_DISK_MAXIMUM_BYTES,
  firecrackerCellResources,
  FirecrackerVmError,
  makeFirecrackerVms,
  FIRECRACKER_RETAINED_VM_LIMIT,
  firecrackerMachineIdentity,
  type FirecrackerVmsConfig,
  type VmStart,
} from "#visor/firecracker/vms"
import {
  raiseVmLease,
  vmLeaseRefusal,
  type VmLease,
} from "#visor/firecracker/lease"
import {
  FirecrackerBrokerConfigurationSchema,
  FIRECRACKER_DIAL_LEASE_MS,
  FIRECRACKER_SETTLED_CELL_HOLD_MS,
  FIRECRACKER_CONSOLE_TAIL_LINES,
  FirecrackerPrivilegedBrokerError,
  type FirecrackerBrokerConfiguration,
  type FirecrackerBrokerRequest,
  type FirecrackerImportedImageReference,
} from "#visor/firecracker/protocol"
import { firecrackerImportedImageRoot } from "#visor/firecracker/imported-image-layout"
import { makeFirecrackerImportedImageStore } from "#visor/firecracker/imported-image-store"
import type { FirecrackerBaseDisk } from "#visor/firecracker/cell-custodian"
import { loadInstalledFirecrackerManagedImage } from "#visor/firecracker/image-runtime"
import { hashManagedGuestFile } from "#visor/firecracker/guest-image"
import { makeFirecrackerDialHost } from "#visor/firecracker/dial-host"
import {
  firecrackerReadOnlyDiskRoot,
  makeFirecrackerReadOnlyDiskStore,
  namedFirecrackerAgentFiles,
} from "#visor/firecracker/read-only-disk-store"
import {
  FIRECRACKER_MACHINE_SAVE_FREE_SPACE_FLOOR_BYTES,
  FirecrackerSnapshotRoomError,
  firecrackerMachineSaveKey,
  firecrackerSetupSnapshotRoot,
  makeFirecrackerSetupSnapshotStore,
  type FirecrackerMachineSaveIdentity,
} from "#visor/firecracker/setup-snapshot-store"
import {
  isFirecrackerSetupOperation,
  makeFirecrackerSetupOperations,
} from "#visor/firecracker/snapshot-operations"
import { readConsoleTail } from "#visor/shared/console-text"
import { sha256 } from "#visor/shared/crypto"
import * as Hex from "effect/encoding/Hex"
import { makeFirecrackerFolderImageStore } from "#visor/firecracker/folder-image-store"
import {
  FIRECRACKER_FOLDER_DISK_BYTES,
  FIRECRACKER_FOLDER_PLACEHOLDER_BYTES,
  firecrackerFolderImageRoot,
  firecrackerFolderSlotDrive,
  firecrackerFolderSlotJailPath,
} from "#visor/firecracker/folder-disk-layout"

const refused = (
  code: string,
  message = "Privileged Firecracker operation was refused.",
) =>
  new FirecrackerPrivilegedBrokerError({
    code,
    message,
  })

export const MACHINE_SAVE_ROOM_REFUSAL_CODE = "machine_save_room"

export type FirecrackerRuntimeHooks = {
  readonly hostCheck: (input: {
    readonly vms: FirecrackerVmsConfig
    readonly caller: Schema.Json
    readonly probe: FirecrackerHostProbeApi
  }) => Effect.Effect<Schema.Json, FirecrackerVmError>
  readonly started: (
    hostCheck: Effect.Effect<Schema.Json, FirecrackerVmError>,
  ) => Effect.Effect<void>
}

const policyFingerprint = (policy: Schema.Json) =>
  sha256(new TextEncoder().encode(JSON.stringify(policy))).pipe(
    Effect.map((digest) => `sha256:${Hex.encode(digest)}`),
  )

const gigabytes = (bytes: number) => `${(bytes / 1_000_000_000).toFixed(1)} GB`

type FirecrackerFolderSlot = {
  readonly imageId: string | null
  serial: string | null
}

type VmCell = {
  readonly target: FirecrackerCellTarget
  readonly execFence: ExecFenceMetadata
  readonly lease: VmLease
  readonly release: Effect.Effect<void>
  readonly leaseExpiresAtEpochMs: number
  readonly namespace: string
  readonly machineIdentity: FirecrackerMachineSaveIdentity
  readonly environmentDigest: string
  readonly saved: boolean
  readonly spare: boolean
  readonly gone: Deferred.Deferred<void>
  readonly folderSlots: Map<number, FirecrackerFolderSlot>
  readonly vmProcessId: number | undefined
}

type EndedVm = {
  readonly generation: number
  readonly execFence: ExecFenceMetadata
  readonly target: FirecrackerCellTarget
}

const FIRECRACKER_REMEMBERED_ENDED_VMS = 64
const FIRECRACKER_CONSOLE_TAIL_BYTES = 65_536
const FIRECRACKER_CONSOLE_LINE_CHARACTERS = 4_096

const FIRECRACKER_LEASE_CHECK_INTERVAL = "10 seconds"
const FIRECRACKER_DISK_GUARD_INTERVAL = "5 seconds"
const FIRECRACKER_DISK_GUARD_FLOOR_BYTES = 2_147_483_648
const FIRECRACKER_DISK_GUARD_RESUME_MARGIN_BYTES = 1_073_741_824
const FIRECRACKER_PREDECESSOR_POLL = "250 millis"
const FIRECRACKER_PREDECESSOR_WAIT = "2 minutes"

const priorCells = (count: number) =>
  count === 1 ? "1 VM cell" : `${String(count)} VM cells`

const FIRECRACKER_SPARE_AWAIT_SAVING_MS = 30_000

export const makeFirecrackerPrivilegedRuntime = (
  configuration: FirecrackerBrokerConfiguration,
  hooks: FirecrackerRuntimeHooks,
) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const services = yield* Effect.context<
      | FileSystem.FileSystem
      | Path.Path
      | import("effect/process/ChildProcessSpawner").ChildProcessSpawner
      | Scope.Scope
    >()

    const config = yield* Schema.decodeUnknownEffect(
      FirecrackerBrokerConfigurationSchema,
      { onExcessProperty: "error" },
    )(configuration)
    if (process.platform !== "linux" || process.getuid?.() !== 0)
      return yield* Effect.fail(refused("privilege_required"))
    const cellPrefix = firecrackerCellPrefixOf(config.kernel.namespacePrefix)
    if (cellPrefix === undefined)
      return yield* Effect.fail(
        refused(
          "namespace_prefix",
          "The broker's namespace prefix must name its cells, as <name>_3a.",
        ),
      )
    const predecessor = yield* recordFirecrackerWorker(config)
    const unsettled = yield* scanFirecrackerUnsettledCells(config)
    yield* fs.makeDirectory(config.host.cgroupRoot, { recursive: true })
    yield* fs.chmod(config.host.cgroupRoot, FIRECRACKER_CGROUP_MODE)
    yield* fs.writeFileString(
      path.join(config.host.cgroupRoot, LINUX_CGROUP_FILES.subtreeControl),
      LINUX_CGROUP_SUBTREE_CONTROLLERS,
    )
    yield* fs.makeDirectory(config.host.jailRootBase, {
      recursive: true,
      mode: 0o700,
    })
    for (
      let current = config.locator.releaseRoot;
      current !== "/";
      current = path.dirname(current)
    ) {
      const info = yield* fs.stat(current)
      if (
        (yield* fs.realPath(current)) !== current ||
        Option.getOrUndefined(info.uid) !== 0 ||
        (info.mode & 0o022) !== 0
      )
        return yield* Effect.fail(refused("release_owner"))
    }
    const manifestHash = yield* hashManagedGuestFile(
      path.join(config.locator.releaseRoot, "image", "manifest.json"),
      1_048_576,
    )
    if (manifestHash.sha256 !== config.locator.imageManifestSha256)
      return yield* Effect.fail(refused("image_manifest_changed"))
    const checkStartedAt = yield* Clock.currentTimeMillis
    const { image, readBytes } = yield* loadInstalledFirecrackerManagedImage(
      path.join(config.locator.releaseRoot, "image"),
      path.dirname(config.host.jailRootBase),
    )
    yield* Effect.logInfo(
      `The privileged Firecracker worker checked its VM image in ${String((yield* Clock.currentTimeMillis) - checkStartedAt)} ms${readBytes === 0 ? ": its files are unchanged since it last read them in full" : `, reading ${String(readBytes)} bytes`}.`,
    )
    if (
      !Schema.toEquivalence(
        FirecrackerBrokerConfigurationSchema.fields.vms.fields.managedImage,
      )(image, config.vms.managedImage)
    )
      return yield* Effect.fail(refused("installed_image_changed"))
    const kernel = yield* makeLinuxHostKernel(config.kernel)
    yield* kernel
      .detachSetupUplinks(null)
      .pipe(
        Effect.catch((cause) =>
          Effect.logWarning(
            "The privileged Firecracker worker could not remove setup uplinks an earlier worker left; a setup VM whose uplink cannot be installed does not run.",
            cause.message,
          ),
        ),
      )
    const probe = yield* makeLinuxHostProbe({
      ...LINUX_HOST_FACTS_DEFAULT_ROOTS,
      platform: "linux",
      architecture: config.vms.artifactPack.architecture,
    })
    const host = yield* makeLinuxCellCustodianHost(config.host).pipe(
      Effect.provideService(LinuxHostKernel, kernel),
      Effect.provideService(FirecrackerHostProbe, probe),
    )
    const custodian = yield* makeCellCustodian(host, {
      maximumActiveVmIdentities: FIRECRACKER_ACTIVE_CELL_LIMIT,
      maximumRetainedVmIdentities: FIRECRACKER_RETAINED_VM_LIMIT,
      settledIdentityHoldMs: FIRECRACKER_SETTLED_CELL_HOLD_MS,
    })
    const settling = yield* Semaphore.make(1)
    const settlePriorCells = settling.withPermits(1)(
      Effect.gen(function* () {
        if (unsettled.size === 0 || !(yield* predecessor.stopped)) return
        const startedAt = yield* Clock.currentTimeMillis
        const found = unsettled.size
        for (const name of unsettled) {
          const settled = yield* settleFirecrackerCell(
            config,
            name,
            host,
            kernel,
          ).pipe(
            Effect.as(true),
            Effect.catch((error) =>
              Effect.logWarning(
                `The privileged Firecracker worker could not clear ${name}, a VM cell an earlier worker left, so no VM opens here until it is cleared.`,
                error.code,
              ).pipe(Effect.as(false)),
            ),
          )
          if (settled) unsettled.delete(name)
        }
        yield* Effect.logInfo(
          `The privileged Firecracker worker cleared ${String(found - unsettled.size)} of the ${priorCells(found)} an earlier worker left (their VM processes, cgroups, jails and network namespaces) in ${String((yield* Clock.currentTimeMillis) - startedAt)} ms.`,
        )
      }).pipe(Effect.provide(services)),
    )
    const requirePriorCellsSettled = Effect.gen(function* () {
      if (unsettled.size > 0) yield* settlePriorCells
      if (unsettled.size > 0)
        yield* Effect.fail(
          refused(
            "unsettled_prior_cells",
            (yield* predecessor.stopped)
              ? `Firecracker could not clear the ${priorCells(unsettled.size)} an earlier broker worker on this computer left, so no VM opens here; the next VM to open tries again.`
              : `An earlier Firecracker broker worker on this computer may still be running, so no VM opens here until it has stopped and the ${priorCells(unsettled.size)} it left are cleared.`,
          ),
        )
    })
    if (unsettled.size > 0) {
      if (!(yield* predecessor.stopped))
        yield* Effect.logWarning(
          predecessor.unreadable > 0
            ? `The privileged Firecracker worker could not read every record of the workers before it, so it leaves the ${priorCells(unsettled.size)} it found for the Gateway to release.`
            : `An earlier privileged Firecracker worker (pid ${predecessor.running.join(", ")}) is still running, so this worker leaves the ${priorCells(unsettled.size)} it found alone until it has stopped.`,
        )
      yield* Effect.forkScoped(
        predecessor.stopped.pipe(
          Effect.repeat({
            until: (stopped) => stopped,
            schedule: Schedule.spaced(FIRECRACKER_PREDECESSOR_POLL),
          }),
          Effect.timeoutOption(FIRECRACKER_PREDECESSOR_WAIT),
          Effect.andThen(settlePriorCells),
        ),
      )
    }
    const setupSnapshots = yield* makeFirecrackerSetupSnapshotStore({
      root: firecrackerSetupSnapshotRoot(path, config.host.jailRootBase),
      imageRootfsSha256: image.rootfs.sha256,
      diskBytes: FIRECRACKER_VM_DISK_MAXIMUM_BYTES,
    })
    const readOnlyDisks = yield* makeFirecrackerReadOnlyDiskStore({
      root: firecrackerReadOnlyDiskRoot(path, config.host),
      callerUid: config.locator.gatewayUid,
      layout: image.attachedAgentDisk,
    })
    const folderImages = yield* makeFirecrackerFolderImageStore({
      root: firecrackerFolderImageRoot(path, config.host.jailRootBase),
    })
    const importedImages = yield* makeFirecrackerImportedImageStore({
      root: firecrackerImportedImageRoot(path, config.host.jailRootBase),
      callerUid: config.locator.gatewayUid,
      spawner: yield* ChildProcessSpawner.ChildProcessSpawner,
    })
    const checkedImages = yield* importedImages.checkAll
    if (checkedImages.dropped > 0)
      yield* Effect.logWarning(
        `The broker dropped ${String(checkedImages.dropped)} imported image(s) whose disk no longer matched its digest; it keeps ${String(checkedImages.kept)}.`,
      )
    const launchFrom = <A, E, R>(
      image: FirecrackerImportedImageReference | undefined,
      use: (baseDisk: FirecrackerBaseDisk | null) => Effect.Effect<A, E, R>,
    ) => (image === undefined ? use(null) : importedImages.using(image, use))
    const jailChroot = (target: FirecrackerCellTarget) =>
      path.join(
        config.host.jailRootBase,
        encodeLinuxCellRef(target.sliceRef),
        "firecracker",
        target.jailerId,
        "root",
      )
    const cells = yield* Semaphore.make(FIRECRACKER_ACTIVE_CELL_LIMIT)
    const saving = yield* Semaphore.make(1)
    const saveScope = yield* Scope.fork(yield* Effect.scope)
    const savesInFlight = yield* Ref.make(
      new Map<string, Deferred.Deferred<void>>(),
    )
    const recordedSave = <A, E, R>(
      identity: FirecrackerMachineSaveIdentity,
      save: Effect.Effect<A, E, R>,
    ) =>
      Effect.flatMap(firecrackerMachineSaveKey(identity), (key) =>
        Effect.acquireUseRelease(
          Deferred.make<void>().pipe(
            Effect.tap((done) =>
              Ref.update(savesInFlight, (current) =>
                new Map(current).set(key, done),
              ),
            ),
          ),
          () => save,
          (done) =>
            Ref.update(savesInFlight, (current) => {
              if (current.get(key) !== done) return current
              const next = new Map(current)
              next.delete(key)
              return next
            }).pipe(Effect.andThen(Deferred.succeed(done, undefined))),
        ),
      )
    const awaitSaveInFlight = (identity: FirecrackerMachineSaveIdentity) =>
      Effect.gen(function* () {
        const key = yield* firecrackerMachineSaveKey(identity)
        const pending = (yield* Ref.get(savesInFlight)).get(key)
        if (pending === undefined) return
        const startedAt = yield* Clock.currentTimeMillis
        const settled = yield* Deferred.await(pending).pipe(
          Effect.timeoutOption(
            Duration.millis(FIRECRACKER_SPARE_AWAIT_SAVING_MS),
          ),
        )
        const waitedMs = (yield* Clock.currentTimeMillis) - startedAt
        yield* Option.isSome(settled)
          ? Effect.logInfo(
              `A spare VM waited ${String(waitedMs)} ms for its memory save to finish.`,
            )
          : Effect.logWarning(
              `A spare VM stopped waiting for its memory save after ${String(waitedMs)} ms.`,
            )
      })
    const places = yield* Ref.make(new Map<string, VmCell>())
    const callerPaused = yield* Ref.make(new Set<string>())
    const hostFreeBytes = availableVolumeBytes(config.host.jailRootBase).pipe(
      Effect.provideService(FileSystem.FileSystem, fs),
      Effect.provideService(Path.Path, path),
      Effect.option,
    )
    const takeCell = (
      opener: "task" | "prebuild" | "spare",
    ): Effect.Effect<boolean> =>
      Effect.gen(function* () {
        if (yield* cells.takeIfAvailable(1)) return true
        if (opener === "spare") return false
        const oldest = yield* Ref.modify(places, (current) => {
          const found = [...current].find(([, cell]) => cell.spare)
          if (found === undefined) return [undefined, current] as const
          const next = new Map(current)
          next.delete(found[0])
          return [found, next] as const
        })
        if (oldest !== undefined) {
          yield* Effect.logInfo(
            `The spare Firecracker VM ${oldest[0]} gave way so that another VM could open.`,
          )
          yield* Deferred.succeed(oldest[1].gone, undefined)
          yield* oldest[1].release
          return yield* cells.takeIfAvailable(1)
        }
        if (opener === "prebuild" || !(yield* setupOperations.giveWay))
          return false
        return yield* cells.takeIfAvailable(1)
      })
    const withCell = <
      A extends { readonly release: Effect.Effect<void> },
      B,
      E,
      R,
      E2,
      R2,
    >(
      open: Effect.Effect<A, E, R>,
      use: (cell: A) => Effect.Effect<B, E2, R2>,
      opener: "task" | "prebuild" | "spare",
    ) =>
      Effect.uninterruptibleMask((restore) =>
        Effect.gen(function* () {
          const available = yield* hostFreeBytes
          if (
            Option.isSome(available) &&
            available.value < FIRECRACKER_DISK_GUARD_FLOOR_BYTES
          )
            return yield* Effect.fail(
              refused(
                "cells_full",
                `This computer has ${String(available.value)} bytes free, under the ${String(FIRECRACKER_DISK_GUARD_FLOOR_BYTES)} bytes kept free, so no Firecracker VM opens until space is freed.`,
              ),
            )
          if (!(yield* takeCell(opener)))
            return yield* Effect.fail(
              refused(
                "cells_full",
                `Every one of this broker's ${String(FIRECRACKER_ACTIVE_CELL_LIMIT)} Firecracker VM cells is in use, so no VM opens until one is released.`,
              ),
            )
          const opened = yield* restore(open).pipe(
            Effect.onError(() => cells.release(1)),
          )
          const cell = {
            ...opened,
            release: opened.release.pipe(Effect.ensuring(cells.release(1))),
          }
          return yield* restore(use(cell)).pipe(
            Effect.onError(() => cell.release),
          )
        }),
      )
    const vmm = (target: FirecrackerCellTarget, call: FirecrackerVmmCall) =>
      custodian
        .executeHostOperation({ target, command: { operation: "vmm", call } })
        .pipe(
          Effect.flatMap(
            Schema.decodeUnknownEffect(FirecrackerVmmResponseSchema),
          ),
          Effect.flatMap((response) =>
            requireFirecrackerVmmSuccess(call.path, response),
          ),
        )
    const saveMachine = (input: {
      readonly target: FirecrackerCellTarget
      readonly execFence: ExecFenceMetadata
      readonly identity: FirecrackerMachineSaveIdentity
    }) =>
      Effect.gen(function* () {
        const resumed = yield* Deferred.make<void>()
        const roomRefusal = yield* Deferred.make<Option.Option<string>>()
        const exportMachine = (directory: string, part: "disk" | "state") =>
          custodian.executeHostOperation({
            target: input.target,
            command: { operation: "export_machine", directory, part },
          })
        const save = Effect.gen(function* () {
          if (
            (yield* setupSnapshots.takeMachine(input.identity))._tag === "saved"
          )
            return
          const writtenBytes =
            input.identity.memoryBytes +
            (yield* fs
              .stat(
                path.join(
                  jailChroot(input.target),
                  LINUX_JAIL_LAYOUT.privateDisk,
                ),
              )
              .pipe(
                Effect.map((info) =>
                  Option.match(info.blocks, {
                    onNone: () => input.identity.diskBytes,
                    onSome: (blocks) => Number(blocks) * 512,
                  }),
                ),
                Effect.orElseSucceed(() => input.identity.diskBytes),
              ))
          const requiredBytes =
            writtenBytes + FIRECRACKER_MACHINE_SAVE_FREE_SPACE_FLOOR_BYTES
          yield* setupSnapshots
            .makeMachineRoom({ identity: input.identity, writtenBytes })
            .pipe(
              Effect.tapError((cause) =>
                cause instanceof FirecrackerSnapshotRoomError &&
                cause.availableBytes < requiredBytes
                  ? Deferred.succeed(
                      roomRefusal,
                      Option.some(
                        `the disk had ${gigabytes(cause.availableBytes)} free and a save needs ${gigabytes(requiredBytes)}`,
                      ),
                    )
                  : Effect.void,
              ),
            )
          yield* Deferred.succeed(roomRefusal, Option.none())
          const staging = yield* setupSnapshots.stageMachine
          yield* Effect.gen(function* () {
            yield* vmm(input.target, {
              method: "PATCH",
              path: "/vm",
              body: { state: "Paused" },
            })
            yield* Effect.gen(function* () {
              yield* vmm(input.target, {
                method: "PUT",
                path: "/snapshot/create",
                body: {
                  snapshot_type: "Full",
                  snapshot_path: FIRECRACKER_MACHINE_SNAPSHOT_JAIL_PATH,
                  mem_file_path: FIRECRACKER_MACHINE_MEMORY_JAIL_PATH,
                },
              })
              yield* exportMachine(staging, "disk")
            }).pipe(
              Effect.ensuring(
                vmm(input.target, {
                  method: "PATCH",
                  path: "/vm",
                  body: { state: "Resumed" },
                }).pipe(Effect.ignore),
              ),
            )
            yield* Deferred.succeed(resumed, undefined)
            yield* exportMachine(staging, "state")
          }).pipe(
            Effect.onError(() =>
              fs
                .remove(staging, { recursive: true, force: true })
                .pipe(Effect.ignore),
            ),
          )
          yield* setupSnapshots.publishMachine({
            identity: input.identity,
            staging,
            leaseId: input.execFence.leaseId,
            epoch: input.execFence.epoch,
            tokenHash: input.execFence.tokenHash,
          })
        })
        const publishing = yield* recordedSave(input.identity, save).pipe(
          saving.withPermitsIfAvailable(1),
          Effect.provide(services),
          Effect.flatMap(
            Option.match({
              onNone: () =>
                Effect.logWarning(
                  "Firecracker did not save this VM's memory while another save was being written; the next launch boots.",
                ),
              onSome: () => Effect.void,
            }),
          ),
          Effect.catch((cause) =>
            Effect.logWarning(
              "Firecracker did not save this VM's memory; the next launch boots.",
              cause,
            ),
          ),
          Effect.ensuring(Deferred.succeed(resumed, undefined)),
          Effect.ensuring(Deferred.succeed(roomRefusal, Option.none())),
          Effect.forkIn(saveScope),
        )
        yield* Deferred.await(resumed)
        const refusedForRoom = yield* Deferred.await(roomRefusal)
        if (Option.isSome(refusedForRoom))
          return yield* Effect.fail(
            refused(MACHINE_SAVE_ROOM_REFUSAL_CODE, refusedForRoom.value),
          )
        return Fiber.await(publishing).pipe(Effect.asVoid)
      })
    let nextSlot = 1
    const opening = new Set<string>()
    const dialHost = makeFirecrackerDialHost(
      path.join(path.dirname(config.locator.socketPath), "dial.sock"),
    )
    const dialTarget = (target: FirecrackerCellTarget) =>
      custodian
        .executeHostOperation({
          target,
          command: { operation: "dial_target" },
        })
        .pipe(
          Effect.flatMap(
            Schema.decodeUnknownEffect(
              Schema.Struct({
                socketPath: Schema.String.check(
                  Schema.isPattern(/^\/[^\0]*$/u),
                  Schema.isMaxLength(4_096),
                ),
                vmProcessId: Schema.Int.check(Schema.isGreaterThan(0)),
              }),
            ),
          ),
          Effect.mapError(
            (cause) =>
              new FirecrackerVmError({
                code: "launch_failed",
                message: `The VM's dial-in socket could not be named: ${cause.message}`,
                retryable: false,
                cause,
              }),
          ),
        )
    const reference = (target: FirecrackerCellTarget) => ({
      schemaVersion: FIRECRACKER_CELL_CUSTODIAN_SCHEMA_VERSION,
      placeId: target.placeId,
      generation: target.generation,
      fence: target.fence,
    })
    const verifyNetwork = (target: FirecrackerCellTarget, uplink: boolean) =>
      Effect.scoped(
        Effect.gen(function* () {
          yield* custodian.observe(reference(target))
          const name = encodeLinuxCellRef(target.sliceRef)
          const namespace = path.join(config.host.networkNamespaceRoot, name)
          if ((yield* fs.realPath(namespace)) !== namespace)
            return yield* Effect.fail(refused("network_namespace_changed"))
          const child = yield* spawnFirecrackerHostCommand(
            "/usr/sbin/ip",
            ["-n", name, "-j", "link", "show"],
            { stdin: "ignore", stdout: "pipe", stderr: "ignore" },
          )
          const [text, exit] = yield* Effect.all(
            [
              Stream.runFold(
                Stream.decodeText(child.stdout),
                () => "",
                (output, chunk) => (output + chunk).slice(0, 65537),
              ),
              child.exitCode,
            ],
            { concurrency: "unbounded" },
          )
          if (exit !== 0 || text.length > 65536)
            return yield* Effect.fail(refused("network_observation"))
          const links = yield* Schema.decodeUnknownEffect(
            Schema.fromJsonString(
              Schema.Array(Schema.Struct({ ifname: Schema.String })),
            ),
          )(text)
          const allowed = uplink
            ? ["lo", "tap0", FIRECRACKER_SETUP_UPLINK.namespaceInterface]
            : [
                "lo",
                FIRECRACKER_NETWORK_CARD.guestDevice,
                FIRECRACKER_NETWORK_CARD.bridge,
                FIRECRACKER_NETWORK_CARD.device,
              ]
          if (
            links.length < 1 ||
            links.some((link) => !allowed.includes(link.ifname)) ||
            uplink !==
              links.some(
                (link) =>
                  link.ifname === FIRECRACKER_SETUP_UPLINK.namespaceInterface,
              )
          )
            return yield* Effect.fail(refused("direct_network_present"))
          return undefined
        }),
      ).pipe(
        Effect.provide(services),
        Effect.timeoutOrElse({
          duration: "5 seconds",
          orElse: () => Effect.fail(refused("network_deadline")),
        }),
      )
    const brokerError = () =>
      new FirecrackerHostBrokerError({
        code: "network_operation_failed",
        operation: "deny_all_guest_network",
        message: "Owned guest network does not satisfy deny-all admission.",
      })
    const broker = makeFirecrackerHostBroker(custodian, {
      network: {
        applyRoute: (target, route) =>
          Effect.gen(function* () {
            if (
              route.policy.mode !== "deny_all" ||
              route.policy.allowedDomains.length !== 0 ||
              route.policy.allowedUdpCidrs.length !== 0
            )
              return yield* Effect.fail(brokerError())
            return yield* verifyNetwork(target, false)
          }).pipe(Effect.mapError(brokerError)),
        releaseRoute: (target) =>
          verifyNetwork(target, false).pipe(Effect.mapError(brokerError)),
        attachSetupUplink: (target, slotIndex) =>
          kernel
            .attachSetupUplink(
              path.join(
                config.host.networkNamespaceRoot,
                encodeLinuxCellRef(target.sliceRef),
              ),
              slotIndex,
            )
            .pipe(
              Effect.andThen(verifyNetwork(target, true)),
              Effect.mapError(
                (cause) =>
                  new FirecrackerHostBrokerError({
                    code: "network_operation_failed",
                    operation: "attach_setup_uplink",
                    message: cause.message,
                  }),
              ),
            ),
        detachSetupUplink: (slotIndex) =>
          kernel.detachSetupUplinks(slotIndex).pipe(
            Effect.mapError(
              (cause) =>
                new FirecrackerHostBrokerError({
                  code: "network_operation_failed",
                  operation: "detach_setup_uplink",
                  message: cause.message,
                }),
            ),
          ),
      },
    })
    const vms = yield* makeFirecrackerVms(config.vms, cellPrefix).pipe(
      Effect.provideService(CellCustodian, custodian),
      Effect.provideService(FirecrackerHostProbe, probe),
      Effect.provideService(FirecrackerHostBroker, broker),
    )
    const hostCheck = hooks.hostCheck({
      vms: config.vms,
      caller: config.caller,
      probe,
    })
    yield* hooks.started(hostCheck)
    const setupOperations = yield* makeFirecrackerSetupOperations({
      store: setupSnapshots,
      boot: (buildId, prebuild, agentFiles, uplink, image) =>
        Effect.gen(function* () {
          yield* requirePriorCellsSettled
          let vmProcessId: number | undefined
          const readOnlyDisk = yield* readOnlyDisks.ensure(agentFiles)
          return yield* withCell(
            Effect.gen(function* () {
              if (nextSlot > 32767)
                return yield* Effect.fail(refused("slot_exhaustion"))
              const slotIndex = nextSlot
              nextSlot = slotIndex + 1
              const policy = {
                mode: "deny_all" as const,
                allowedDomains: [],
                allowedUdpCidrs: [],
              }
              const egressPolicy = {
                schemaVersion:
                  FIRECRACKER_EGRESS_POLICY_SNAPSHOT_SCHEMA_VERSION,
                policyRef: `firecracker-deny-all:setup-${buildId}`,
                policyFingerprint: yield* policyFingerprint(policy),
                foldedAt: new Date(
                  yield* Clock.currentTimeMillis,
                ).toISOString(),
                foldedAtAdmission: true as const,
                ...policy,
              }
              const booted = yield* launchFrom(image, (baseDisk) =>
                vms.setupCells.boot({
                  baseDisk,
                  egressPolicy,
                  dial: {
                    listen: ({ target, uid, gid }) =>
                      dialTarget(target).pipe(
                        Effect.tap((named) =>
                          Effect.sync(() => {
                            vmProcessId = named.vmProcessId
                          }),
                        ),
                        Effect.flatMap((named) =>
                          dialHost.listen({
                            target,
                            socketPath: named.socketPath,
                            uid,
                            gid,
                          }),
                        ),
                      ),
                  },
                  buildId,
                  slotIndex,
                  readOnlyDisk,
                  uplink,
                }),
              )
              return {
                ...booted,
                vmProcessId,
                release: booted.release.pipe(
                  Effect.ensuring(dialHost.unlisten(booted.target)),
                ),
              }
            }),
            Effect.succeed,
            prebuild ? "prebuild" : "task",
          )
        }).pipe(Effect.provide(services)),
      attachNetwork: (target) =>
        Effect.gen(function* () {
          const networkNamespace = path.join(
            config.host.networkNamespaceRoot,
            encodeLinuxCellRef(target.sliceRef),
          )
          yield* kernel
            .attachNetworkCard(networkNamespace)
            .pipe(Effect.andThen(verifyNetwork(target, false)))
          return { networkNamespace }
        }),
      pause: (target) =>
        broker.vmm
          .call(target, {
            method: "PATCH",
            path: "/vm",
            body: { state: "Paused" },
          })
          .pipe(
            Effect.flatMap((response) =>
              requireFirecrackerVmmSuccess("pause_setup_vm", response),
            ),
            Effect.asVoid,
          ),
      privateDisk: (target) =>
        path.join(
          config.host.jailRootBase,
          encodeLinuxCellRef(target.sliceRef),
          "firecracker",
          target.jailerId,
          "root",
          LINUX_JAIL_LAYOUT.privateDisk,
        ),
    })
    const releaseVm = (placeId: string) =>
      Ref.modify(places, (current) => {
        const next = new Map(current)
        next.delete(placeId)
        return [current.get(placeId), next] as const
      }).pipe(
        Effect.tap(() =>
          Ref.update(callerPaused, (current) => {
            const next = new Set(current)
            next.delete(placeId)
            return next
          }),
        ),
        Effect.flatMap((cell) =>
          cell === undefined
            ? Effect.void
            : Deferred.succeed(cell.gone, undefined).pipe(
                Effect.andThen(cell.release),
              ),
        ),
      )
    const requireLease = (cell: VmCell, lease: VmLease) =>
      vmLeaseRefusal({ held: cell.execFence, presented: lease }).pipe(
        Effect.flatMap((refusal) =>
          refusal === null
            ? Effect.void
            : Effect.fail(
                refused(
                  refusal,
                  refusal === "stale_lease"
                    ? "The lease names an earlier holder of this VM."
                    : "The lease does not carry this VM's token.",
                ),
              ),
        ),
      )
    const currentVm = (operation: {
      readonly placeId: string
      readonly generation: number
      readonly lease: VmLease
    }) =>
      Ref.get(places).pipe(
        Effect.flatMap((current) => {
          const cell = current.get(operation.placeId)
          return cell === undefined ||
            cell.target.generation !== operation.generation
            ? Effect.fail(refused("stale_vm"))
            : requireLease(cell, operation.lease).pipe(Effect.as(cell))
        }),
      )
    const releaseUnrenewed = Effect.gen(function* () {
      const now = yield* Clock.currentTimeMillis
      for (const [placeId, cell] of yield* Ref.get(places)) {
        if (cell.leaseExpiresAtEpochMs > now) continue
        yield* Effect.logWarning(
          `The caller stopped renewing the lease on Firecracker VM ${placeId}, so it is released.`,
        )
        yield* releaseVm(placeId)
      }
    })
    yield* Effect.forkScoped(
      releaseUnrenewed.pipe(
        Effect.repeat(Schedule.spaced(FIRECRACKER_LEASE_CHECK_INTERVAL)),
      ),
    )
    const endedVms = yield* Ref.make(new Map<string, EndedVm>())
    const consoleTail = (target: FirecrackerCellTarget) =>
      Effect.gen(function* () {
        const consolePath = yield* kernel.consoleOf(
          path.join(
            config.host.cgroupRoot,
            encodeLinuxCellRef(target.sliceRef),
          ),
        )
        if (Option.isNone(consolePath)) return []
        return yield* readConsoleTail({
          fs,
          path: consolePath.value,
          tailBytes: FIRECRACKER_CONSOLE_TAIL_BYTES,
          lineCharacters: FIRECRACKER_CONSOLE_LINE_CHARACTERS,
          lines: FIRECRACKER_CONSOLE_TAIL_LINES,
        })
      })
    const processRunning = (processId: number | undefined) =>
      processId === undefined
        ? Effect.succeed(true)
        : fs
            .exists(`/proc/${String(processId)}`)
            .pipe(Effect.orElseSucceed(() => false))
    const releaseEnded = (ended: CellCustodianEndedVm) =>
      Effect.gen(function* () {
        const cell = yield* Ref.modify(places, (current) => {
          const found = current.get(ended.placeId)
          if (
            found === undefined ||
            found.target.generation !== ended.generation ||
            found.target.fence !== ended.fence
          )
            return [undefined, current] as const
          const next = new Map(current)
          next.delete(ended.placeId)
          return [found, next] as const
        })
        if (cell === undefined) return
        yield* Ref.update(endedVms, (current) => {
          const next = new Map(current)
          next.delete(ended.placeId)
          next.set(ended.placeId, {
            generation: cell.target.generation,
            execFence: cell.execFence,
            target: cell.target,
          })
          for (const placeId of next.keys()) {
            if (next.size <= FIRECRACKER_REMEMBERED_ENDED_VMS) break
            next.delete(placeId)
          }
          return next
        })
        yield* Deferred.succeed(cell.gone, undefined)
        yield* Effect.logWarning(
          `The Firecracker VM ${ended.placeId} stopped on its own, as when it resets or powers off from inside, so its cell is released and the caller's next request for it is told the VM is gone.`,
        )
        yield* cell.release.pipe(
          Effect.catchCause((cause) =>
            Effect.logWarning(
              `The Firecracker VM ${ended.placeId} stopped on its own, and its cell was not released cleanly.`,
              Cause.pretty(cause),
            ),
          ),
          Effect.forkScoped,
        )
      })
    yield* Effect.forkScoped(
      Stream.runForEach(custodian.vmsEnded, releaseEnded),
    )
    const diskPaused = yield* Ref.make(new Set<string>())
    const guardDisk = Effect.gen(function* () {
      const available = yield* hostFreeBytes
      if (Option.isNone(available)) return
      const open = yield* Ref.get(places)
      if (available.value < FIRECRACKER_DISK_GUARD_FLOOR_BYTES) {
        const paused = yield* Ref.get(diskPaused)
        const next = new Set<string>()
        for (const [placeId, cell] of open) {
          const result = yield* vmm(cell.target, {
            method: "PATCH",
            path: "/vm",
            body: { state: "Paused" },
          }).pipe(Effect.exit)
          if (Exit.isSuccess(result) || paused.has(placeId)) next.add(placeId)
        }
        const newly = [...next].filter((placeId) => !paused.has(placeId))
        yield* Ref.set(diskPaused, next)
        if (newly.length > 0)
          yield* Effect.logWarning(
            `This computer has ${String(available.value)} bytes free, under the ${String(FIRECRACKER_DISK_GUARD_FLOOR_BYTES)} bytes kept free, so it paused ${String(newly.length)} Firecracker VM(s) until space is freed.`,
          )
        return
      }
      const paused = yield* Ref.get(diskPaused)
      if (
        paused.size === 0 ||
        available.value <
          FIRECRACKER_DISK_GUARD_FLOOR_BYTES +
            FIRECRACKER_DISK_GUARD_RESUME_MARGIN_BYTES
      )
        return
      yield* Ref.set(diskPaused, new Set())
      const keptPaused = yield* Ref.get(callerPaused)
      let resumed = 0
      for (const placeId of paused) {
        const cell = open.get(placeId)
        if (cell === undefined || keptPaused.has(placeId)) continue
        const result = yield* vmm(cell.target, {
          method: "PATCH",
          path: "/vm",
          body: { state: "Resumed" },
        }).pipe(Effect.exit)
        if (Exit.isSuccess(result)) resumed += 1
        else
          yield* Effect.logWarning(
            `The Firecracker VM ${placeId}, paused for disk space, could not be resumed.`,
          )
      }
      if (resumed > 0)
        yield* Effect.logWarning(
          `This computer has ${String(available.value)} bytes free again, so the broker resumed ${String(resumed)} Firecracker VM(s) it paused for disk space.`,
        )
    })
    yield* Effect.forkScoped(
      guardDisk.pipe(
        Effect.repeat(Schedule.spaced(FIRECRACKER_DISK_GUARD_INTERVAL)),
      ),
    )
    yield* Effect.addFinalizer(() =>
      Effect.gen(function* () {
        for (const placeId of (yield* Ref.get(places)).keys())
          yield* releaseVm(placeId).pipe(
            Effect.catchCause((cause) =>
              Effect.logWarning(
                `The Firecracker VM ${placeId} was not released cleanly as the privileged worker stopped; the next worker settles its cell before any VM opens.`,
                Cause.pretty(cause),
              ),
            ),
          )
      }).pipe(
        Effect.interruptible,
        Effect.timeoutOrElse({
          duration: "30 seconds",
          orElse: () =>
            Ref.get(places).pipe(
              Effect.flatMap((left) =>
                Effect.logWarning(
                  `The privileged Firecracker worker stopped before it released every VM within 30 seconds; the next worker settles the cells of ${[...left.keys()].join(", ") || "the VM it was releasing"} before any VM opens.`,
                ),
              ),
            ),
        }),
      ),
    )
    return {
      execute: (
        operation: FirecrackerBrokerRequest["operation"],
        _peerProcessId?: number,
      ) =>
        Effect.gen(function* () {
          if (isFirecrackerSetupOperation(operation))
            return yield* operation.operation === "snapshot_commit"
              ? saving.withPermits(1)(setupOperations.execute(operation))
              : setupOperations.execute(operation)
          if (operation.operation === "host_check") return yield* hostCheck
          if (operation.operation === "save_remove") {
            const removed = yield* setupSnapshots.removeUnheld(operation.key)
            if (removed === "held")
              return yield* Effect.fail(
                refused(
                  "save_in_use",
                  "A VM is starting from this save or snapshot right now; remove it once that VM has started.",
                ),
              )
            return { removed: removed === "removed" }
          }
          if (operation.operation === "save_get")
            return { kept: yield* setupSnapshots.kept(operation.key) }
          if (operation.operation === "image_add")
            return yield* importedImages.add({
              namespace: operation.namespace,
              imageId: operation.imageId,
              disk: operation.disk,
            })
          if (operation.operation === "image_remove") {
            const removed = yield* importedImages.remove({
              namespace: operation.namespace,
              imageId: operation.imageId,
            })
            if (removed === "held")
              return yield* Effect.fail(
                refused(
                  "image_in_use",
                  "A VM is starting from this image right now; remove it once that VM has started.",
                ),
              )
            return { removed: removed === "removed" }
          }
          if (operation.operation === "vm_console") {
            const live = (yield* Ref.get(places)).get(operation.placeId)
            const ended = (yield* Ref.get(endedVms)).get(operation.placeId)
            const found =
              live !== undefined &&
              live.target.generation === operation.generation
                ? {
                    target: live.target,
                    execFence: live.execFence,
                    running: yield* processRunning(live.vmProcessId),
                  }
                : ended !== undefined &&
                    ended.generation === operation.generation
                  ? {
                      target: ended.target,
                      execFence: ended.execFence,
                      running: false,
                    }
                  : undefined
            if (found === undefined)
              return yield* Effect.fail(refused("stale_vm"))
            const refusal = yield* vmLeaseRefusal({
              held: found.execFence,
              presented: operation.lease,
            })
            if (refusal !== null) return yield* Effect.fail(refused(refusal))
            return {
              running: found.running,
              lines: yield* consoleTail(found.target),
            }
          }
          if (operation.operation === "readonly_disk_ensure") {
            yield* readOnlyDisks.ensure(namedFirecrackerAgentFiles(operation))
            return { ready: true }
          }
          if (operation.operation === "vm_create") {
            yield* requirePriorCellsSettled
            if (
              (yield* Ref.get(places)).has(operation.placeId) ||
              opening.has(operation.placeId)
            )
              return yield* Effect.fail(refused("vm_replay"))
            if (nextSlot > 32767)
              return yield* Effect.fail(refused("slot_exhaustion"))
            opening.add(operation.placeId)
            let vmProcessId: number | undefined
            const slotIndex = nextSlot
            nextSlot = slotIndex + 1
            const cellKey = `vm:${operation.placeId}`
            return yield* Effect.gen(function* () {
              const policy = {
                mode: "deny_all" as const,
                allowedDomains: [],
                allowedUdpCidrs: [],
              }
              const setupDigest = operation.setup?.setupDigest ?? null
              const readOnlyDisk = yield* readOnlyDisks.ensure(
                namedFirecrackerAgentFiles(operation),
              )
              const resources = yield* firecrackerCellResources(
                operation.size,
                operation.diskBytes,
              )
              const imageSha256 = operation.image?.sha256 ?? null
              const machineIdentity = yield* firecrackerMachineIdentity({
                config: config.vms,
                namespace: operation.namespace,
                setupDigest,
                imageSha256,
                runtimeSha256: operation.runtimeSha256,
                execServerSha256: operation.execServerSha256,
                resources,
              })
              if (operation.spare === true)
                yield* awaitSaveInFlight(machineIdentity)
              const saved = yield* setupSnapshots
                .takeMachine(machineIdentity)
                .pipe(
                  Effect.catch((cause) =>
                    Effect.succeed({
                      _tag: "unusable" as const,
                      message: cause.message,
                    }),
                  ),
                )
              if (operation.spare === true && saved._tag !== "saved")
                return yield* Effect.fail(
                  refused(
                    "spare_unsaved",
                    "No memory save of this VM exists for a spare VM to restore.",
                  ),
                )
              const open = (
                restore: Parameters<typeof vms.vmCells.open>[0]["restore"],
              ) =>
                Effect.gen(function* () {
                  const egressPolicy = {
                    schemaVersion:
                      FIRECRACKER_EGRESS_POLICY_SNAPSHOT_SCHEMA_VERSION,
                    policyRef: `firecracker-deny-all:${cellKey}`,
                    policyFingerprint: yield* policyFingerprint(policy),
                    foldedAt: new Date(
                      yield* Clock.currentTimeMillis,
                    ).toISOString(),
                    foldedAtAdmission: true as const,
                    ...policy,
                  }
                  const launchDisk = <A, E, R>(
                    use: (
                      baseDisk: FirecrackerBaseDisk | null,
                    ) => Effect.Effect<A, E, R>,
                  ) =>
                    operation.setup === undefined
                      ? launchFrom(operation.image, use)
                      : setupOperations.withLaunchDisk(operation.setup, use)
                  return yield* launchDisk((baseDisk) =>
                    vms.vmCells.open({
                      identity: {
                        placeId: operation.placeId,
                        generation: operation.generation,
                        fence: operation.fence,
                      },
                      resources,
                      slotIndex,
                      egressPolicy,
                      launchId: `vm:${operation.placeId}:g${String(operation.generation)}`,
                      baseDisk,
                      restore,
                      setupDigest,
                      imageSha256,
                      execServerSha256: operation.execServerSha256,
                      readOnlyDisk,
                      dial: {
                        listen: ({ target, uid, gid }) =>
                          dialTarget(target).pipe(
                            Effect.tap((named) =>
                              Effect.sync(() => {
                                vmProcessId = named.vmProcessId
                              }),
                            ),
                            Effect.flatMap((named) =>
                              dialHost.listen({
                                target,
                                socketPath: named.socketPath,
                                uid,
                                gid,
                              }),
                            ),
                          ),
                      },
                    }),
                  )
                })
              return yield* withCell(
                saved._tag === "saved"
                  ? setupSnapshots.using(
                      saved.entry.key,
                      open({
                        disk: {
                          path: saved.diskPath,
                          sha256: saved.entry.disk.sha256,
                        },
                        snapshotPath: saved.snapshotPath,
                        memoryPath: saved.memoryPath,
                        leaseId: saved.entry.leaseId,
                        epoch: saved.entry.epoch,
                        tokenHash: saved.entry.tokenHash,
                      }),
                    )
                  : open(undefined),
                (cell) =>
                  Effect.gen(function* () {
                    const restored = cell.start.restored
                    if (saved._tag === "saved" && !restored)
                      yield* setupSnapshots.discard(saved.entry.key)
                    if (operation.spare === true && !restored)
                      return yield* Effect.fail(
                        refused(
                          "spare_unrestored",
                          "The spare VM did not restore from its memory save.",
                        ),
                      )
                    const leaseExpiresAtEpochMs =
                      (yield* Clock.currentTimeMillis) +
                      FIRECRACKER_DIAL_LEASE_MS
                    const gone = yield* Deferred.make<void>()
                    const occupied: Array<string> = []
                    if (typeof operation.setup?.snapshotKey === "string")
                      occupied.push(operation.setup.snapshotKey)
                    if (saved._tag === "saved" && restored)
                      occupied.push(saved.entry.key)
                    const vacate = yield* setupSnapshots.occupy(occupied)
                    yield* Ref.update(places, (current) =>
                      new Map(current).set(operation.placeId, {
                        target: cell.target,
                        execFence: cell.execFence,
                        lease: cell.lease,
                        release: cell.release.pipe(
                          Effect.ensuring(dialHost.unlisten(cell.target)),
                          Effect.ensuring(vacate),
                        ),
                        gone,
                        leaseExpiresAtEpochMs,
                        namespace: operation.namespace,
                        machineIdentity,
                        environmentDigest: cell.environmentDigest,
                        saved: restored,
                        spare: operation.spare === true,
                        folderSlots: new Map(),
                        vmProcessId,
                      }),
                    )
                    const start: VmStart =
                      saved._tag === "unusable"
                        ? {
                            restored: false,
                            restoreFailure: `The memory saved for this VM could not be used, so it booted instead: ${saved.message}`,
                          }
                        : cell.start
                    return {
                      generation: cell.target.generation,
                      fence: cell.target.fence,
                      environmentDigest: cell.environmentDigest,
                      start,
                      execFence: cell.execFence,
                      lease: cell.lease,
                      ...(vmProcessId === undefined ? {} : { vmProcessId }),
                    }
                  }),
                operation.spare === true ? "spare" : "task",
              )
            }).pipe(
              Effect.ensuring(
                Effect.sync(() => opening.delete(operation.placeId)),
              ),
            )
          }
          if (operation.operation === "disk_attach") {
            const cell = yield* currentVm(operation)
            const holding = cell.folderSlots.get(operation.slot)
            if (holding !== undefined)
              return { attached: "taken" as const, serial: holding.serial }
            const image =
              operation.want === "fresh" || !folderImages.clones
                ? Option.none()
                : yield* folderImages.newest(
                    cell.namespace,
                    operation.folderKey,
                  )
            if (
              !folderImages.clones ||
              (Option.isNone(image) && operation.want === "image")
            )
              return { attached: false }
            const slot: FirecrackerFolderSlot = {
              imageId: Option.isSome(image) ? image.value.record.imageId : null,
              serial: null,
            }
            cell.folderSlots.set(operation.slot, slot)
            const placed = yield* custodian
              .executeHostOperation({
                target: cell.target,
                command: {
                  operation: "folder_disk_place",
                  slot: operation.slot,
                  source: Option.isSome(image) ? image.value.path : null,
                  bytes: FIRECRACKER_FOLDER_DISK_BYTES,
                },
              })
              .pipe(
                Effect.flatMap(
                  Schema.decodeUnknownEffect(
                    Schema.Struct({ serial: Schema.String }),
                  ),
                ),
                Effect.tap((placed) =>
                  Effect.sync(() => {
                    slot.serial = placed.serial
                  }),
                ),
                Effect.tap(() =>
                  vmm(cell.target, {
                    method: "PATCH",
                    path: `/drives/${firecrackerFolderSlotDrive(operation.slot)}`,
                    body: {
                      drive_id: firecrackerFolderSlotDrive(operation.slot),
                      path_on_host: firecrackerFolderSlotJailPath(
                        operation.slot,
                      ),
                    },
                  }),
                ),
                Effect.onError(() =>
                  Effect.sync(() => cell.folderSlots.delete(operation.slot)),
                ),
              )
            return {
              attached: true,
              serial: placed.serial,
              image: Option.isSome(image)
                ? {
                    imageId: image.value.record.imageId,
                    label: image.value.record.label,
                  }
                : null,
            }
          }
          if (operation.operation === "disk_detach") {
            const cell = yield* currentVm(operation)
            if (!cell.folderSlots.has(operation.slot)) return { released: true }
            yield* custodian.executeHostOperation({
              target: cell.target,
              command: {
                operation: "folder_disk_place",
                slot: operation.slot,
                source: null,
                bytes: FIRECRACKER_FOLDER_PLACEHOLDER_BYTES,
              },
            })
            yield* vmm(cell.target, {
              method: "PATCH",
              path: `/drives/${firecrackerFolderSlotDrive(operation.slot)}`,
              body: {
                drive_id: firecrackerFolderSlotDrive(operation.slot),
                path_on_host: firecrackerFolderSlotJailPath(operation.slot),
              },
            })
            cell.folderSlots.delete(operation.slot)
            return { released: true }
          }
          if (operation.operation === "disk_save") {
            const cell = yield* currentVm(operation)
            if (!folderImages.clones)
              return {
                saved: false,
                reason: "this computer's disk cannot clone files",
              }
            if (!cell.folderSlots.has(operation.slot))
              return {
                saved: false,
                reason: "the VM's folder disk slot holds no disk",
              }
            const available = yield* hostFreeBytes
            if (
              Option.isSome(available) &&
              available.value < 2 * FIRECRACKER_DISK_GUARD_FLOOR_BYTES
            )
              return {
                saved: false,
                reason: `this computer has only ${String(available.value)} bytes free`,
              }
            const staging = yield* folderImages.stage
            yield* custodian
              .executeHostOperation({
                target: cell.target,
                command: {
                  operation: "folder_disk_export",
                  slot: operation.slot,
                  directory: staging,
                },
              })
              .pipe(
                Effect.onError(() =>
                  fs
                    .remove(staging, { recursive: true, force: true })
                    .pipe(Effect.ignore),
                ),
              )
            const kept = yield* folderImages.publish({
              namespace: cell.namespace,
              folderKey: operation.folderKey,
              staging,
              label: operation.label,
            })
            return {
              saved: true,
              imageId: kept.imageId,
              allocatedBytes: kept.allocatedBytes,
            }
          }
          if (operation.operation === "vm_save") {
            const cell = yield* currentVm(operation)
            if ((yield* Ref.get(callerPaused)).has(operation.placeId))
              return yield* Effect.fail(
                refused(
                  "vm_paused",
                  "This VM is paused; resume it before saving it.",
                ),
              )
            const saving = yield* Ref.modify(places, (current) =>
              current.get(operation.placeId) !== cell ||
              cell.saved ||
              cell.spare ||
              cell.folderSlots.size > 0
                ? ([false, current] as const)
                : ([
                    true,
                    new Map(current).set(operation.placeId, {
                      ...cell,
                      saved: true,
                    }),
                  ] as const),
            )
            if (!saving)
              return yield* Effect.fail(
                refused(
                  "vm_saved",
                  "This VM's memory is saved already, or it was restored from a save.",
                ),
              )
            const published = yield* saveMachine({
              target: cell.target,
              execFence: cell.execFence,
              identity: cell.machineIdentity,
            })
            yield* Ref.update(places, (current) => {
              const live = current.get(operation.placeId)
              return live?.target !== cell.target
                ? current
                : new Map(current).set(operation.placeId, {
                    ...live,
                    release: published.pipe(Effect.ensuring(live.release)),
                  })
            })
            const key = yield* firecrackerMachineSaveKey(cell.machineIdentity)
            if (operation.wait !== true) return { saved: true, key }
            yield* published
            const allocatedBytes = yield* setupSnapshots.storedBytes(key)
            if (allocatedBytes === null)
              return yield* Effect.fail(
                refused(
                  "save_failed",
                  "Firecracker paused and resumed this VM, but its memory save was not kept.",
                ),
              )
            return { saved: true, key, allocatedBytes }
          }
          if (operation.operation === "vm_claim") {
            const cell = yield* currentVm(operation)
            const raised = yield* raiseVmLease(cell.execFence)
            const claimed = yield* Ref.modify(places, (current) =>
              current.get(operation.placeId) !== cell ||
              !cell.spare ||
              cell.namespace !== operation.namespace
                ? ([false, current] as const)
                : ([
                    true,
                    new Map(current).set(operation.placeId, {
                      ...cell,
                      spare: false,
                      execFence: raised.fence,
                      lease: raised.lease,
                    }),
                  ] as const),
            )
            if (!claimed)
              return yield* Effect.fail(
                refused(
                  "spare_refused",
                  "This VM is not a spare VM its owner can claim.",
                ),
              )
            return {
              generation: cell.target.generation,
              fence: cell.target.fence,
              environmentDigest: cell.environmentDigest,
              start: { restored: true },
              execFence: raised.fence,
              lease: raised.lease,
            }
          }
          if (operation.operation === "lease_transfer") {
            const cell = yield* currentVm(operation)
            const raised = yield* raiseVmLease(cell.execFence)
            const transferred = yield* Ref.modify(places, (current) =>
              current.get(operation.placeId) !== cell
                ? ([false, current] as const)
                : ([
                    true,
                    new Map(current).set(operation.placeId, {
                      ...cell,
                      execFence: raised.fence,
                      lease: raised.lease,
                    }),
                  ] as const),
            )
            if (!transferred) return yield* Effect.fail(refused("stale_lease"))
            return { lease: raised.lease }
          }
          if (operation.operation === "vm_list")
            return {
              places: [...(yield* Ref.get(places))].map(([placeId, cell]) => ({
                placeId,
                generation: cell.target.generation,
                fence: cell.target.fence,
                spare: cell.spare,
              })),
            }
          if (operation.operation === "vm_delete") {
            const live = (yield* Ref.get(places)).get(
              operation.reference.placeId,
            )
            if (
              live !== undefined &&
              live.target.generation === operation.reference.generation &&
              live.target.fence === operation.reference.fence
            ) {
              if (operation.lease !== undefined)
                yield* requireLease(live, operation.lease)
              yield* releaseVm(operation.reference.placeId)
              return { released: true }
            }
            yield* vms.vmCells.fence(operation.reference)
            const name = yield* settling.withPermits(1)(
              recoverFirecrackerOwnedCell(
                config,
                operation.reference,
                host,
                kernel,
              ),
            )
            unsettled.delete(name)
            return { released: true }
          }
          const cell = yield* currentVm(operation)
          const whileHeld = <A, E, R>(held: Effect.Effect<A, E, R>) =>
            held.pipe(
              Effect.raceFirst(
                Deferred.await(cell.gone).pipe(
                  Effect.andThen(Effect.fail(refused("stale_vm"))),
                ),
              ),
            )
          switch (operation.operation) {
            case "vm_sample":
              return yield* whileHeld(broker.slice.sample(cell.target))
            case "vm_pause": {
              yield* whileHeld(
                vmm(cell.target, {
                  method: "PATCH",
                  path: "/vm",
                  body: { state: "Paused" },
                }),
              )
              yield* Ref.update(callerPaused, (current) =>
                new Set(current).add(operation.placeId),
              )
              return { paused: true }
            }
            case "vm_resume": {
              if ((yield* Ref.get(diskPaused)).has(operation.placeId))
                return yield* Effect.fail(
                  refused(
                    "disk_full",
                    "The broker paused this VM because the disk is nearly full; it resumes once space is freed.",
                  ),
                )
              yield* whileHeld(
                vmm(cell.target, {
                  method: "PATCH",
                  path: "/vm",
                  body: { state: "Resumed" },
                }),
              )
              yield* Ref.update(callerPaused, (current) => {
                const next = new Set(current)
                next.delete(operation.placeId)
                return next
              })
              return { paused: false }
            }
            case "vm_network": {
              const networkNamespace = path.join(
                config.host.networkNamespaceRoot,
                encodeLinuxCellRef(cell.target.sliceRef),
              )
              yield* whileHeld(
                kernel
                  .attachNetworkCard(networkNamespace)
                  .pipe(Effect.andThen(verifyNetwork(cell.target, false))),
              )
              return { networkNamespace }
            }
            case "lease_renew": {
              const leaseExpiresAtEpochMs =
                (yield* Clock.currentTimeMillis) + FIRECRACKER_DIAL_LEASE_MS
              yield* Ref.update(places, (current) =>
                current.get(operation.placeId) === cell
                  ? new Map(current).set(operation.placeId, {
                      ...cell,
                      leaseExpiresAtEpochMs,
                    })
                  : current,
              )
              return { leaseExpiresAtEpochMs }
            }
          }
          return yield* Effect.fail(refused("operation_unknown"))
        }).pipe(
          Effect.provide(services),
          Effect.flatMap(Schema.decodeUnknownEffect(Schema.Json)),
          Effect.mapError((error) =>
            error instanceof FirecrackerPrivilegedBrokerError
              ? error
              : refused(
                  error instanceof FirecrackerVmError
                    ? error.code
                    : "operation_failed",
                  error instanceof FirecrackerVmError
                    ? error.message
                    : undefined,
                ),
          ),
        ),
    }
  })
