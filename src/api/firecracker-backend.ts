import { createHash, randomBytes } from "node:crypto"
import * as Os from "node:os"
import {
  Clock,
  Context,
  Duration,
  Effect,
  Exit,
  FileSystem,
  Option,
  Path,
  Predicate,
  Ref,
  Schedule,
  Schema,
  Scope,
  type Types,
} from "effect"
import type { ChildProcessSpawner } from "effect/process"
import * as Base64Url from "effect/encoding/Base64Url"
import type { AgentLinkHost } from "#visor/agent/link-host"
import {
  EXEC_COMMAND_PROTOCOL_VERSION,
  EXEC_FENCE_PROTOCOL_VERSION,
  type ExecFenceMetadata,
} from "#visor/agent/protocol"
import {
  type ExecServerSocketTarget,
  exchangeExecServer,
} from "#visor/agent/socket-client"
import {
  type ExecRunRequest,
  requireExecRunResponse,
  reseedGuestEntropy,
  visorInitEntropyReseed,
} from "#visor/agent/exec"
import type {
  BackendFrom,
  BackendImage,
  BackendNetwork,
  BackendSave,
  BackendStart,
  BackendVm,
  VmBackend,
} from "#visor/api/backend"
import { buildAgent, readUbuntuPins } from "#visor/api/assets"
import { installVisorFirecrackerHost } from "#visor/api/firecracker-host"
import type { Architecture, Lease } from "#visor/api/schema"
import { FIRECRACKER_CELL_CUSTODIAN_SCHEMA_VERSION } from "#visor/firecracker/cell-custodian"
import { makeFirecrackerBrokerClient } from "#visor/firecracker/client"
import { FIRECRACKER_FOLDER_SLOTS } from "#visor/firecracker/folder-disk-layout"
import { makeFirecrackerNetworkCards } from "#visor/firecracker/network-card"
import {
  FIRECRACKER_MACHINE_SAVE_MAX_ENTRIES,
  FIRECRACKER_SETUP_SNAPSHOT_MAX_ENTRIES,
  FIRECRACKER_SNAPSHOT_STORE_LIFETIME_MS,
} from "#visor/firecracker/setup-snapshot-store"
import { SWAP_REFUSAL_HEADER } from "#visor/swap/proxy"
import {
  firecrackerInstallPaths,
  VISOR_FIRECRACKER_INSTALL_LAYOUT,
} from "#visor/firecracker/install-layout"
import { loadFirecrackerManagedImage } from "#visor/firecracker/image-runtime"
import type { VmLease } from "#visor/firecracker/lease"
import {
  FirecrackerBrokerLocatorSchema,
  type FirecrackerBrokerRequest,
  FirecrackerFolderDiskAttachedSchema,
  FirecrackerLeaseTransferredSchema,
  FirecrackerPrivilegedBrokerError,
  FirecrackerSaveKeptSchema,
  FirecrackerSaveRemovedSchema,
  FirecrackerSetupSnapshotSummarySchema,
  FirecrackerSnapshotBegunSchema,
  FirecrackerImageAddedSchema,
  FirecrackerImageRemovedSchema,
  FirecrackerVmConsoleSchema,
  FirecrackerVmOpenedSchema,
  FirecrackerVmSavedSchema,
} from "#visor/firecracker/protocol"
import {
  MANAGED_GUEST_VISOR_INIT_PATH,
  ManagedGuestImageManifestSchema,
  readManagedGuestInputText,
} from "#visor/firecracker/guest-image"
import { importedImageFingerprint } from "#visor/image/import"
import { awaitAgentBoot } from "#visor/agent/boot-wait"
import { VisorError, visorError } from "#visor/shared/errors"

const FIRECRACKER_BOOT_WAIT_MS = 120_000
const FIRECRACKER_FENCE_WAIT_MS = 30_000
const FIRECRACKER_RENEW_EVERY = "30 seconds"
const FIRECRACKER_ENTROPY_BYTES = 64
const FIRECRACKER_BUILD_LIFETIME_MS = 6 * 60 * 60_000
const FIRECRACKER_DISK_STEP_BYTES = 1_073_741_824
const FIRECRACKER_DISK_LEAST_BYTES = 64 * FIRECRACKER_DISK_STEP_BYTES
const FIRECRACKER_DISK_MOST_BYTES = 256 * FIRECRACKER_DISK_STEP_BYTES
const FIRECRACKER_DISK_ROOT = "/run/visor/disks"
const FIRECRACKER_SNAPSHOT_NAMESPACE = "visor"
const VM_MEMORY_BUDGET_BYTES = 2_147_483_648

const ImageRecordSchema = Schema.Struct({
  releaseRoot: Schema.String,
  manifestSha256: Schema.String,
  imported: Schema.optional(
    Schema.Struct({
      imageId: Schema.String,
      sha256: Schema.String,
    }),
  ),
})

const SetupSchema = Schema.Struct({
  snapshotKey: Schema.String,
  setupDigest: Schema.String,
})

const SnapshotRecordSchema = Schema.Struct({
  kind: Schema.Literal("firecracker-disk"),
  setup: SetupSchema,
})

const SaveRecordSchema = Schema.Struct({
  kind: Schema.Literal("firecracker-machine"),
  key: Schema.String,
  namespace: Schema.String,
  memoryBytes: Schema.Int,
  cpus: Schema.Int,
  diskBytes: Schema.optional(Schema.Int),
  agentSha256: Schema.String,
  setup: Schema.optional(SetupSchema),
})
type SaveRecord = typeof SaveRecordSchema.Type

const decodeImageRecord = Schema.decodeUnknownEffect(ImageRecordSchema)
const decodeSnapshotRecord = Schema.decodeUnknownEffect(SnapshotRecordSchema)
const decodeSaveRecord = Schema.decodeUnknownEffect(SaveRecordSchema)
const decodeKeptRecord = Schema.decodeUnknownEffect(
  Schema.Union([SaveRecordSchema, SnapshotRecordSchema]),
)

const unavailable = (message: string, cause?: unknown) =>
  visorError({ code: "provider_unavailable", message, cause })

const invalid = (message: string) =>
  visorError({ code: "validation_failed", message })

const LEASE_CODES = new Set(["stale_lease", "lease_refused", "stale_vm"])
const CONFLICT_CODES = new Set([
  "save_in_use",
  "vm_paused",
  "disk_full",
  "vm_saved",
  "image_in_use",
  "image_exists",
])
const MISSING_CODES = new Set([
  "spare_unsaved",
  "setup_snapshot_missing",
  "image_missing",
  "image_changed",
])
const CAPACITY_CODES = new Set([
  "slot_exhaustion",
  "capacity_exhausted",
  "machine_save_room",
  "setup_snapshot_space",
  "image_space",
])

const fromBroker =
  (message: string) =>
  (cause: unknown): VisorError =>
    cause instanceof VisorError
      ? cause
      : cause instanceof FirecrackerPrivilegedBrokerError
        ? visorError({
            code: LEASE_CODES.has(cause.code)
              ? "lease_refused"
              : CAPACITY_CODES.has(cause.code)
                ? "resource_exhausted"
                : CONFLICT_CODES.has(cause.code)
                  ? "conflict"
                  : MISSING_CODES.has(cause.code)
                    ? "not_found"
                    : "provider_unavailable",
            message: `${message}: ${cause.message}`,
            cause,
          })
        : unavailable(
            `${message}: ${Predicate.hasProperty(cause, "message") && Predicate.isString(cause.message) ? cause.message : String(cause)}`,
            cause,
          )

const brokerRefusal = (cause: unknown, code: string) =>
  cause instanceof VisorError &&
  cause.cause instanceof FirecrackerPrivilegedBrokerError &&
  cause.cause.code === code

const KEPT_HOURS = FIRECRACKER_SNAPSHOT_STORE_LIFETIME_MS / 3_600_000

const brokerRemoved = (what: string, most: number, kind: string) =>
  `the Firecracker broker removed ${what}: it keeps at most ${String(most)} ${kind} on this computer, removes the least recently used one to make room for a new one, and keeps none longer than ${String(KEPT_HOURS)} hours`

const hex = (bytes: number) => randomBytes(bytes).toString("hex")

const hostArchitecture = (): Architecture =>
  process.arch === "arm64" ? "arm64" : "x64"

const fenceOf = (lease: VmLease): ExecFenceMetadata => ({
  protocol: EXEC_FENCE_PROTOCOL_VERSION,
  leaseId: lease.leaseId,
  epoch: lease.epoch,
  tokenHash: `sha256:${createHash("sha256").update(lease.token).digest("hex")}`,
})

const publicLease = (lease: VmLease, expiresAtEpochMs?: number): Lease => {
  const shown: Types.Mutable<Lease> = {
    leaseId: lease.leaseId,
    epoch: lease.epoch,
    token: Base64Url.encode(new Uint8Array(Buffer.from(lease.token, "hex"))),
  }
  if (expiresAtEpochMs !== undefined) shown.expiresAtEpochMs = expiresAtEpochMs
  return shown
}

const brokerDiskBytes = (diskBytes: number) =>
  diskBytes >= FIRECRACKER_DISK_LEAST_BYTES &&
  diskBytes <= FIRECRACKER_DISK_MOST_BYTES &&
  diskBytes % FIRECRACKER_DISK_STEP_BYTES === 0
    ? diskBytes
    : undefined

const diskMountCommands = (serial: string, mount: string) => [
  `dev=""; for s in /sys/block/vd*/serial; do if [ "$(tr -d '\\000\\n ' < "$s")" = '${serial}' ]; then dev="/dev/$(basename "$(dirname "$s")")"; fi; done; [ -n "$dev" ]`,
  'blkid "$dev" >/dev/null 2>&1 || mkfs.ext4 -q -F "$dev"',
  `mkdir -p ${mount}`,
  `mountpoint -q ${mount} || mount "$dev" ${mount}`,
  `mkdir -p ${mount}/folder`,
]

type CreateOperation = Types.Mutable<
  Extract<
    FirecrackerBrokerRequest["operation"],
    { readonly operation: "vm_create" }
  >
>

type BeginOperation = Types.Mutable<
  Extract<
    FirecrackerBrokerRequest["operation"],
    { readonly operation: "snapshot_begin" }
  >
>

const beginOperation = (input: {
  readonly buildId: string
  readonly deadlineEpochMs: number
  readonly uplink: boolean
  readonly image: BeginOperation["image"]
  readonly agent: Pick<
    BeginOperation,
    "runtimeSha256" | "execServerSha256" | "agentFiles"
  >
  readonly dial: BeginOperation["dial"]
}) => {
  const operation: BeginOperation = {
    operation: "snapshot_begin",
    buildId: input.buildId,
    deadlineEpochMs: input.deadlineEpochMs,
    prebuild: false,
    runtimeSha256: input.agent.runtimeSha256,
    execServerSha256: input.agent.execServerSha256,
    agentFiles: input.agent.agentFiles,
    dial: input.dial,
  }
  if (!input.uplink) operation.uplink = false
  if (input.image !== undefined) operation.image = input.image
  return operation
}

const createOperation = (input: {
  readonly placeId: string
  readonly namespace: string
  readonly size: CreateOperation["size"]
  readonly diskBytes: number | undefined
  readonly setup:
    | { readonly snapshotKey: string; readonly setupDigest: string }
    | undefined
  readonly spare: boolean
  readonly image: CreateOperation["image"]
  readonly agent: Pick<
    CreateOperation,
    "runtimeSha256" | "execServerSha256" | "agentFiles"
  >
  readonly dial: CreateOperation["dial"]
}) => {
  const operation: CreateOperation = {
    operation: "vm_create",
    placeId: input.placeId,
    generation: 1,
    fence: 1,
    namespace: input.namespace,
    size: input.size,
    runtimeSha256: input.agent.runtimeSha256,
    execServerSha256: input.agent.execServerSha256,
    agentFiles: input.agent.agentFiles,
    dial: input.dial,
  }
  if (input.diskBytes !== undefined) operation.diskBytes = input.diskBytes
  if (input.setup !== undefined)
    operation.setup = {
      snapshotKey: input.setup.snapshotKey,
      setupDigest: input.setup.setupDigest,
      bootSections: [],
    }
  if (input.spare) operation.spare = true
  if (input.image !== undefined) operation.image = input.image
  return operation
}

type Services =
  | FileSystem.FileSystem
  | Path.Path
  | ChildProcessSpawner.ChildProcessSpawner

export const makeFirecrackerBackend = (input: {
  readonly home: string
  readonly linkHost: AgentLinkHost
  readonly dialIn: {
    readonly handoverSocketPath: string
    readonly notifySocketPath: string
  }
}): Effect.Effect<VmBackend, VisorError, Services | Scope.Scope> =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const services = Context.omit(Scope.Scope)(
      yield* Effect.context<Services>(),
    )
    const layout = VISOR_FIRECRACKER_INSTALL_LAYOUT
    const locatorPath = firecrackerInstallPaths(layout).locatorPath
    const architecture = hostArchitecture()

    const readLocator = fs.readFileString(locatorPath).pipe(
      Effect.flatMap(
        Schema.decodeUnknownEffect(
          Schema.fromJsonString(FirecrackerBrokerLocatorSchema),
        ),
      ),
      Effect.mapError((cause) =>
        unavailable(
          `visor's Firecracker broker is not installed here (${locatorPath} is missing or unreadable): run sudo visor host install --user ${String(process.getuid?.() ?? "<uid>")}.`,
          cause,
        ),
      ),
    )

    const request = (operation: FirecrackerBrokerRequest["operation"]) =>
      Effect.gen(function* () {
        const client = yield* makeFirecrackerBrokerClient(yield* readLocator)
        return yield* client.request(operation)
      }).pipe(
        Effect.provideContext(services),
        Effect.mapError(
          fromBroker(`The Firecracker broker refused ${operation.operation}`),
        ),
      )

    const decoded =
      <S extends Schema.Top>(schema: S, what: string) =>
      (value: unknown) =>
        Schema.decodeUnknownEffect(schema)(value).pipe(
          Effect.mapError(
            fromBroker(`The broker's answer to ${what} is not as expected`),
          ),
        )

    const agentFiles = yield* Effect.cached(
      Effect.gen(function* () {
        const agentPath = yield* fs.realPath(
          yield* buildAgent({ home: input.home, architecture }),
        )
        const bytes = yield* fs.readFile(agentPath)
        const sha256 = `sha256:${createHash("sha256").update(bytes).digest("hex")}`
        const file = { path: agentPath, bytes: bytes.byteLength }
        return {
          sha256,
          runtimeSha256: sha256,
          execServerSha256: sha256,
          agentFiles: { runtime: file, execServer: file },
        }
      }).pipe(
        Effect.provideContext(services),
        Effect.mapError(fromBroker("visor could not prepare its agent")),
      ),
    )

    const check = Effect.gen(function* () {
      const problems: Array<string> = []
      if (process.platform !== "linux")
        problems.push("Firecracker runs only on Linux.")
      if (
        !(yield* fs.exists("/dev/kvm").pipe(Effect.orElseSucceed(() => false)))
      )
        problems.push("This host has no /dev/kvm, so it cannot run KVM VMs.")
      const installed = yield* readLocator.pipe(
        Effect.as(true),
        Effect.orElseSucceed(() => false),
      )
      if (!installed)
        problems.push(
          `visor's Firecracker broker is not installed: run sudo visor host install --user ${String(process.getuid?.() ?? "<uid>")}.`,
        )
      else {
        const answered = yield* request({ operation: "host_check" }).pipe(
          Effect.result,
        )
        if (answered._tag === "Failure")
          problems.push(
            `The Firecracker broker does not answer: ${answered.failure.message}`,
          )
      }
      const memoryBytes = Os.totalmem()
      return {
        hypervisor: "firecracker" as const,
        ready: problems.length === 0,
        problems,
        architecture,
        cpus: Math.max(1, Os.cpus().length),
        memoryBytes,
        maxVms: Math.max(
          1,
          Math.floor(
            (memoryBytes - VM_MEMORY_BUDGET_BYTES) / VM_MEMORY_BUDGET_BYTES,
          ),
        ),
        helper: installed,
      }
    })

    const buildImage: VmBackend["buildImage"] = (build) =>
      Effect.gen(function* () {
        if (build.recipe === "macos")
          return yield* Effect.fail(
            invalid("macOS images build and run only on an Apple-silicon Mac."),
          )
        if (build.ipsw !== undefined)
          return yield* Effect.fail(
            invalid("--ipsw applies to the macos recipe only."),
          )
        if ((build.architecture ?? architecture) !== architecture)
          return yield* Effect.fail(
            invalid(
              `This host's Firecracker broker runs ${architecture} images only.`,
            ),
          )
        const pins = yield* readUbuntuPins
        const locator = yield* readLocator
        const imageFolder = path.join(locator.releaseRoot, "image")
        const loaded = yield* loadFirecrackerManagedImage(imageFolder).pipe(
          Effect.mapError(
            fromBroker("The broker's installed image could not be read"),
          ),
        )
        const image: BackendImage = {
          name: pins.recipe,
          platform: "linux",
          architecture,
          digest: locator.imageManifestSha256,
          bytes: loaded.rootfs.bytes + loaded.kernel.bytes,
          record: {
            releaseRoot: locator.releaseRoot,
            manifestSha256: locator.imageManifestSha256,
          },
        }
        return image
      }).pipe(
        Effect.provideContext(services),
        Effect.mapError(fromBroker("visor could not register the image")),
      )

    const importImage: NonNullable<VmBackend["importImage"]> = (imported) =>
      Effect.gen(function* () {
        const locator = yield* readLocator
        const manifest = yield* readManagedGuestInputText(
          path.join(locator.releaseRoot, "image", "manifest.json"),
        ).pipe(
          Effect.flatMap(
            Schema.decodeUnknownEffect(
              Schema.fromJsonString(ManagedGuestImageManifestSchema),
            ),
          ),
        )
        if (manifest.initPath !== MANAGED_GUEST_VISOR_INIT_PATH)
          return yield* Effect.fail(
            invalid(
              "visor's Firecracker broker boots its image with another init than visor-init, so it cannot boot an imported image: run sudo visor host install again.",
            ),
          )
        const rootDisk = yield* fs.realPath(imported.rootDisk)
        const bytes = Number((yield* fs.stat(rootDisk)).size)
        return yield* Effect.gen(function* () {
          yield* request({
            operation: "image_add",
            namespace: FIRECRACKER_SNAPSHOT_NAMESPACE,
            imageId: imported.imageId,
            disk: { path: rootDisk, sha256: imported.rootDiskDigest, bytes },
          }).pipe(
            Effect.flatMap(decoded(FirecrackerImageAddedSchema, "image_add")),
          )
          yield* fs.remove(rootDisk, { force: true })
          const fingerprint = yield* importedImageFingerprint({
            rootDiskDigest: imported.rootDiskDigest,
            sourceDigest: imported.sourceDigest,
            kernelDigest: manifest.kernel.sha256,
            initDigest: imported.initDigest,
          })
          const image: BackendImage = {
            name: imported.name,
            platform: "linux",
            architecture,
            digest: fingerprint,
            bytes: bytes + manifest.kernel.bytes,
            record: {
              releaseRoot: locator.releaseRoot,
              manifestSha256: locator.imageManifestSha256,
              imported: {
                imageId: imported.imageId,
                sha256: imported.rootDiskDigest,
              },
            },
          }
          return image
        }).pipe(
          Effect.onExit((exit) =>
            Exit.isSuccess(exit)
              ? Effect.void
              : request({
                  operation: "image_remove",
                  namespace: FIRECRACKER_SNAPSHOT_NAMESPACE,
                  imageId: imported.imageId,
                }).pipe(Effect.ignore),
          ),
        )
      }).pipe(
        Effect.provideContext(services),
        Effect.mapError(fromBroker("visor could not keep the imported image")),
      )

    const removeImage: VmBackend["removeImage"] = (image) =>
      Effect.gen(function* () {
        const record = yield* decodeImageRecord(image.record)
        if (record.imported === undefined) return
        yield* request({
          operation: "image_remove",
          namespace: FIRECRACKER_SNAPSHOT_NAMESPACE,
          imageId: record.imported.imageId,
        }).pipe(
          Effect.flatMap(
            decoded(FirecrackerImageRemovedSchema, "image_remove"),
          ),
        )
      }).pipe(Effect.mapError(fromBroker("visor could not remove the image")))

    const removeSave: VmBackend["removeSave"] = (record) =>
      Effect.gen(function* () {
        const kept = yield* decodeKeptRecord(record).pipe(
          Effect.mapError(
            fromBroker("The kept record is not in visor's shape"),
          ),
        )
        yield* request({
          operation: "save_remove",
          key:
            kept.kind === "firecracker-machine"
              ? kept.key
              : kept.setup.snapshotKey,
        }).pipe(
          Effect.flatMap(decoded(FirecrackerSaveRemovedSchema, "save_remove")),
        )
      })

    const lost: VmBackend["lost"] = (record) =>
      Effect.gen(function* () {
        const kept = yield* decodeKeptRecord(record).pipe(
          Effect.mapError(
            fromBroker("The kept record is not in visor's shape"),
          ),
        )
        const held = (key: string) =>
          request({ operation: "save_get", key }).pipe(
            Effect.flatMap(decoded(FirecrackerSaveKeptSchema, "save_get")),
            Effect.map((answer) => answer.kept),
          )
        if (kept.kind === "firecracker-machine" && !(yield* held(kept.key)))
          return Option.some(
            brokerRemoved(
              "its memory",
              FIRECRACKER_MACHINE_SAVE_MAX_ENTRIES,
              "memory saves",
            ),
          )
        if (kept.setup !== undefined && !(yield* held(kept.setup.snapshotKey)))
          return Option.some(
            brokerRemoved(
              kept.kind === "firecracker-machine"
                ? "the snapshot disk its VM started from"
                : "its disk",
              FIRECRACKER_SETUP_SNAPSHOT_MAX_ENTRIES,
              "snapshots",
            ),
          )
        return Option.none()
      })

    const handOvers = new Map<
      string,
      (socketPath: string) => Effect.Effect<void, VisorError>
    >()
    const cards = yield* makeFirecrackerNetworkCards({
      privateStateRoot: path.join(input.home, "firecracker"),
      refusalHeader: SWAP_REFUSAL_HEADER,
      refusalSubject: "the proxy",
      releaseRoot: readLocator.pipe(Effect.map((found) => found.releaseRoot)),
      handOver: (reference, socketPath) =>
        Effect.suspend(() => {
          const handOver = handOvers.get(reference.placeId)
          return handOver === undefined
            ? Effect.fail(
                unavailable(`visor holds no lease on ${reference.placeId}.`),
              )
            : handOver(socketPath)
        }),
    }).pipe(Effect.provideContext(services))

    const aimCard = (egressFile: string, network: BackendNetwork) =>
      (network.mode === "proxy"
        ? fs.writeFileString(egressFile, `${network.egress}\n`, {
            mode: 0o600,
          })
        : fs.remove(egressFile, { force: true })
      ).pipe(
        Effect.mapError(fromBroker("visor could not aim the VM's network")),
      )

    const start = (
      started: BackendStart & { readonly from: BackendFrom },
    ): Effect.Effect<BackendVm, VisorError, Scope.Scope> =>
      Effect.gen(function* () {
        if (started.readOnlyDisks.length > 0)
          return yield* Effect.fail(
            invalid(
              "Firecracker VMs take no extra read-only disks in visor 0.1.0; their one read-only disk holds visor's agent.",
            ),
          )
        const building = started.build === true
        if (!building && started.network.mode === "nat")
          return yield* Effect.fail(
            invalid(
              "network nat is only for a snapshot build; give a VM network none, proxy or swap.",
            ),
          )
        const imageRecord = yield* decodeImageRecord(started.image.record).pipe(
          Effect.mapError(
            fromBroker("The image record is not in visor's shape"),
          ),
        )
        const locator = yield* readLocator
        if (imageRecord.manifestSha256 !== locator.imageManifestSha256)
          return yield* Effect.fail(
            invalid(
              imageRecord.imported === undefined
                ? "The broker now holds another image than the one this VM names: build the image again with visor image build."
                : "The broker now boots another kernel than the one this image was imported for: import the image again with visor image import.",
            ),
          )
        const importedImage =
          imageRecord.imported === undefined
            ? undefined
            : {
                namespace: FIRECRACKER_SNAPSHOT_NAMESPACE,
                imageId: imageRecord.imported.imageId,
                sha256: imageRecord.imported.sha256,
              }
        const saved: SaveRecord | undefined =
          started.from.kind === "save"
            ? yield* decodeSaveRecord(started.from.save).pipe(
                Effect.mapError(
                  fromBroker("The saved VM's record is not in visor's shape"),
                ),
              )
            : undefined
        const fromSnapshot =
          started.from.kind === "snapshot"
            ? yield* decodeSnapshotRecord(started.from.snapshot).pipe(
                Effect.mapError(
                  fromBroker("The snapshot's record is not in visor's shape"),
                ),
              )
            : undefined
        const setup = saved?.setup ?? fromSnapshot?.setup
        if (building && (saved !== undefined || fromSnapshot !== undefined))
          return yield* Effect.fail(
            invalid("A Firecracker snapshot build starts from the image."),
          )
        const agent = yield* agentFiles
        if (saved !== undefined && saved.agentSha256 !== agent.sha256)
          return yield* Effect.fail(
            invalid(
              "visor's agent changed since this VM was saved, so its memory no longer fits: start a new VM instead.",
            ),
          )
        const instanceId = `vm-${hex(12)}`
        const credential = Base64Url.encode(randomBytes(32))
        const link = yield* input.linkHost.expect({ instanceId, credential })
        const dial = {
          instanceId,
          credential,
          handoverSocketPath: input.dialIn.handoverSocketPath,
          notifySocketPath: input.dialIn.notifySocketPath,
        }
        const size = {
          memoryBytes: saved?.memoryBytes ?? started.size.memoryBytes,
          cpuCount: saved?.cpus ?? started.size.cpus,
        }
        const diskBytes =
          saved === undefined
            ? brokerDiskBytes(started.size.diskBytes)
            : saved.diskBytes
        const namespace = saved?.namespace ?? `visor:${started.vmId}`
        const placeId = `visor-${started.vmId}`
        const buildId = hex(16)
        const opened = building
          ? yield* request(
              beginOperation({
                buildId,
                deadlineEpochMs:
                  (yield* Clock.currentTimeMillis) +
                  FIRECRACKER_BUILD_LIFETIME_MS,
                uplink: started.network.mode === "nat",
                image: importedImage,
                agent,
                dial,
              }),
            ).pipe(
              Effect.flatMap(
                decoded(FirecrackerSnapshotBegunSchema, "snapshot_begin"),
              ),
              Effect.map((begun) => ({
                generation: 1,
                fence: 1,
                lease: begun.lease,
                execFence: begun.execFence,
              })),
            )
          : yield* request(
              createOperation({
                placeId,
                namespace,
                size,
                diskBytes,
                setup,
                spare: saved !== undefined,
                image: importedImage,
                agent,
                dial,
              }),
            ).pipe(
              Effect.flatMap(decoded(FirecrackerVmOpenedSchema, "vm_create")),
            )
        const reference = {
          schemaVersion: FIRECRACKER_CELL_CUSTODIAN_SCHEMA_VERSION,
          placeId,
          generation: opened.generation,
          fence: opened.fence,
        }
        const lease = yield* Ref.make(opened.lease)
        const expiry = yield* Ref.make(started.expiresAtEpochMs)
        const cardReference = { placeId, generation: opened.generation }
        let cardFile: string | undefined
        let committed = false
        handOvers.set(placeId, (socketPath) =>
          Effect.gen(function* () {
            const held = yield* Ref.get(lease)
            yield* request(
              building
                ? {
                    operation: "build_network",
                    buildId,
                    lease: held,
                    socketPath,
                  }
                : {
                    operation: "vm_network",
                    placeId,
                    generation: opened.generation,
                    lease: held,
                    socketPath,
                  },
            )
          }),
        )
        const released = yield* Effect.cached(
          Effect.gen(function* () {
            if (cardFile !== undefined) yield* cards.end(cardReference)
            handOvers.delete(placeId)
            if (building) {
              if (!committed)
                yield* request({ operation: "snapshot_abort", buildId }).pipe(
                  Effect.ignore,
                )
            } else
              yield* request({
                operation: "vm_delete",
                reference,
                lease: yield* Ref.get(lease),
              }).pipe(
                Effect.catch(() =>
                  request({ operation: "vm_delete", reference }),
                ),
                Effect.ignore,
              )
            yield* link.release("The VM was deleted.")
          }),
        )
        yield* Effect.addFinalizer(() => released)
        if (saved !== undefined) {
          const claimed = yield* request({
            operation: "vm_claim",
            placeId,
            generation: opened.generation,
            lease: opened.lease,
            namespace,
          }).pipe(
            Effect.flatMap(decoded(FirecrackerVmOpenedSchema, "vm_claim")),
          )
          yield* Ref.set(lease, claimed.lease)
        }
        const leased = <S extends Schema.Top>(
          make: (held: VmLease) => FirecrackerBrokerRequest["operation"],
          schema: S,
          what: string,
        ) =>
          Effect.gen(function* () {
            const held = yield* Ref.get(lease)
            return yield* request(make(held)).pipe(
              Effect.flatMap(decoded(schema, what)),
            )
          })
        const vmConsole = building
          ? Effect.succeed({ running: true, lines: [] })
          : leased(
              (held) => ({
                operation: "vm_console",
                placeId,
                generation: opened.generation,
                lease: held,
              }),
              FirecrackerVmConsoleSchema,
              "vm_console",
            )
        const guestStopped = vmConsole.pipe(
          Effect.map((answer) => !answer.running),
          Effect.orElseSucceed(() => false),
        )
        yield* awaitAgentBoot({
          vmId: started.vmId,
          connected: link.connected(
            started.bootWaitMs ?? FIRECRACKER_BOOT_WAIT_MS,
          ),
          stopped: guestStopped,
          consoleLines: vmConsole.pipe(
            Effect.map((answer): ReadonlyArray<string> => answer.lines),
            Effect.orElseSucceed((): ReadonlyArray<string> => []),
          ),
        })
        const target: ExecServerSocketTarget<VisorError> = {
          path: `visor:${started.vmId}`,
          dial: link.openStream,
        }
        const fence = yield* Ref.make(fenceOf(yield* Ref.get(lease)))
        const admit = (next: VmLease) =>
          Effect.gen(function* () {
            const metadata = fenceOf(next)
            const answer = yield* exchangeExecServer(
              target,
              {
                protocol: EXEC_COMMAND_PROTOCOL_VERSION,
                commandId: `admit:${started.vmId}:${String(next.epoch)}`,
                action: "admit",
                leaseId: metadata.leaseId,
                epoch: metadata.epoch,
                hostTimeUnixMs: yield* Clock.currentTimeMillis,
              },
              [metadata],
            ).pipe(
              Effect.timeoutOrElse({
                duration: Duration.millis(FIRECRACKER_FENCE_WAIT_MS),
                orElse: () =>
                  Effect.fail(
                    visorError({
                      code: "transport_failed",
                      message: `The agent of ${started.vmId} did not take its fence within ${String(FIRECRACKER_FENCE_WAIT_MS / 1_000)} s.`,
                    }),
                  ),
              }),
            )
            const taken =
              typeof answer === "object" &&
              answer !== null &&
              "disposition" in answer &&
              answer.disposition === "accepted" &&
              "epoch" in answer &&
              answer.epoch === metadata.epoch
            if (!taken)
              yield* Effect.fail(
                unavailable(`The agent of ${started.vmId} refused its fence.`),
              )
            yield* Ref.set(fence, metadata)
          })
        yield* admit(yield* Ref.get(lease))
        const aimNetwork = (network: BackendNetwork) =>
          Effect.gen(function* () {
            if (network.mode === "nat") {
              if (!building)
                yield* Effect.fail(
                  invalid("network nat is only for a snapshot build."),
                )
              return
            }
            if (network.mode === "none" && cardFile === undefined) return
            const egressFile =
              cardFile ??
              (yield* cards
                .open(cardReference)
                .pipe(
                  Effect.mapError(
                    fromBroker("visor could not give the VM its network card"),
                  ),
                ))
            cardFile = egressFile
            yield* aimCard(egressFile, network)
          })
        if (saved !== undefined)
          yield* reseedGuestEntropy({
            fence: yield* Ref.get(fence),
            argv: visorInitEntropyReseed,
            commandId: `entropy:${started.vmId}`,
            entropy: Effect.sync(
              () => new Uint8Array(randomBytes(FIRECRACKER_ENTROPY_BYTES)),
            ),
            run: (run: ExecRunRequest) =>
              exchangeExecServer(target, run).pipe(
                Effect.flatMap((response) =>
                  requireExecRunResponse({ request: run, response }),
                ),
              ),
          }).pipe(
            Effect.mapError(
              fromBroker("The restored VM did not take fresh entropy"),
            ),
          )
        const leaseLapsed = Effect.gen(function* () {
          const until = yield* Ref.get(expiry)
          return until !== undefined && until < (yield* Clock.currentTimeMillis)
        })
        if (!building)
          yield* Effect.forkScoped(
            leased(
              (held) => ({
                operation: "lease_renew",
                placeId,
                generation: opened.generation,
                lease: held,
              }),
              Schema.Struct({ leaseExpiresAtEpochMs: Schema.Int }),
              "lease_renew",
            ).pipe(
              Effect.when(Effect.map(leaseLapsed, (lapsed) => !lapsed)),
              Effect.catch((error) =>
                Effect.logWarning(
                  `visor could not renew ${started.vmId} with the broker: ${error.message}`,
                ),
              ),
              Effect.repeat(Schedule.spaced(FIRECRACKER_RENEW_EVERY)),
            ),
          )
        yield* aimNetwork(started.network)
        const quiesceGuest = Effect.gen(function* () {
          const current = yield* Ref.get(fence)
          yield* exchangeExecServer(target, {
            protocol: EXEC_COMMAND_PROTOCOL_VERSION,
            commandId: `quiesce:${started.vmId}:${hex(6)}`,
            action: "quiesce",
            leaseId: current.leaseId,
            epoch: current.epoch,
          })
        })
        const notForBuilds = (what: string) =>
          Effect.fail(
            invalid(
              `A Firecracker snapshot build cannot ${what}; commit or abort it.`,
            ),
          )
        const usedSlots = new Set<number>()
        const backendVm: BackendVm = {
          vmId: started.vmId,
          lease: Effect.gen(function* () {
            return publicLease(yield* Ref.get(lease), yield* Ref.get(expiry))
          }),
          agent: {
            fence: Ref.get(fence),
            openStream: link.openStream,
            alive: link.alive,
            end: link.end,
          },
          stopped: guestStopped,
          transferLease: (expiresAtEpochMs) =>
            building
              ? notForBuilds("move its lease")
              : Effect.gen(function* () {
                  const moved = yield* leased(
                    (held) => ({
                      operation: "lease_transfer",
                      placeId,
                      generation: opened.generation,
                      lease: held,
                    }),
                    FirecrackerLeaseTransferredSchema,
                    "lease_transfer",
                  )
                  yield* admit(moved.lease)
                  yield* Ref.set(lease, moved.lease)
                  yield* Ref.set(expiry, expiresAtEpochMs)
                  return publicLease(moved.lease, expiresAtEpochMs)
                }),
          renewLease: (expiresAtEpochMs) =>
            building
              ? notForBuilds("renew its lease")
              : Effect.gen(function* () {
                  yield* leased(
                    (held) => ({
                      operation: "lease_renew",
                      placeId,
                      generation: opened.generation,
                      lease: held,
                    }),
                    Schema.Struct({ leaseExpiresAtEpochMs: Schema.Int }),
                    "lease_renew",
                  )
                  yield* Ref.set(expiry, expiresAtEpochMs)
                  return publicLease(yield* Ref.get(lease), expiresAtEpochMs)
                }),
          pause: building
            ? notForBuilds("pause")
            : leased(
                (held) => ({
                  operation: "vm_pause",
                  placeId,
                  generation: opened.generation,
                  lease: held,
                }),
                Schema.Struct({ paused: Schema.Literal(true) }),
                "vm_pause",
              ).pipe(Effect.asVoid),
          resume: building
            ? notForBuilds("resume")
            : leased(
                (held) => ({
                  operation: "vm_resume",
                  placeId,
                  generation: opened.generation,
                  lease: held,
                }),
                Schema.Struct({ paused: Schema.Literal(false) }),
                "vm_resume",
              ).pipe(Effect.asVoid),
          stats: Effect.gen(function* () {
            if (!building)
              yield* leased(
                (held) => ({
                  operation: "vm_sample",
                  placeId,
                  generation: opened.generation,
                  lease: held,
                }),
                Schema.Struct({ rssBytes: Schema.Number }),
                "vm_sample",
              )
            return {
              cpus: size.cpuCount,
              memoryBytes: size.memoryBytes,
              diskBytes: diskBytes ?? FIRECRACKER_DISK_LEAST_BYTES,
              diskAllocatedBytes: 0,
              agentConnected: yield* link.alive,
            }
          }),
          setNetwork: (network) =>
            building ? notForBuilds("change its network") : aimNetwork(network),
          attachShare: (share) =>
            building
              ? notForBuilds("take folders")
              : Effect.gen(function* () {
                  let slot = 1
                  while (usedSlots.has(slot)) slot += 1
                  if (slot > FIRECRACKER_FOLDER_SLOTS)
                    return yield* Effect.fail(
                      visorError({
                        code: "resource_exhausted",
                        message: `A Firecracker VM holds at most ${String(FIRECRACKER_FOLDER_SLOTS)} folders.`,
                      }),
                    )
                  const attached = yield* leased(
                    (held) => ({
                      operation: "disk_attach",
                      placeId,
                      generation: opened.generation,
                      lease: held,
                      slot,
                      folderKey: createHash("sha256")
                        .update(`${share.host}\n${hex(8)}`)
                        .digest("hex"),
                      want: "fresh",
                    }),
                    FirecrackerFolderDiskAttachedSchema,
                    "disk_attach",
                  )
                  if (attached.attached !== true)
                    return yield* Effect.fail(
                      unavailable(
                        attached.attached === false
                          ? "The broker could not give this VM a folder disk: the disk holding /var/lib/visor must be able to clone files (btrfs or XFS)."
                          : "The broker says this folder disk slot is taken.",
                      ),
                    )
                  usedSlots.add(slot)
                  const mount = `${FIRECRACKER_DISK_ROOT}/${String(slot)}`
                  return {
                    device: slot,
                    mode: "disk" as const,
                    guestCommands: diskMountCommands(attached.serial, mount),
                    guestSource: `${mount}/folder`,
                  }
                }),
          detachShare: (slot) =>
            leased(
              (held) => ({
                operation: "disk_detach",
                placeId,
                generation: opened.generation,
                lease: held,
                slot,
              }),
              Schema.Json,
              "disk_detach",
            ).pipe(
              Effect.andThen(Effect.sync(() => usedSlots.delete(slot))),
              Effect.asVoid,
            ),
          save: building
            ? notForBuilds("save its memory")
            : Effect.gen(function* () {
                if (usedSlots.size > 0)
                  return yield* Effect.fail(
                    invalid(
                      "A Firecracker VM saves only without folder disks: remove its folders, then save.",
                    ),
                  )
                yield* quiesceGuest
                const kept = yield* leased(
                  (held) => ({
                    operation: "vm_save",
                    placeId,
                    generation: opened.generation,
                    lease: held,
                    wait: true,
                  }),
                  FirecrackerVmSavedSchema,
                  "vm_save",
                )
                if (kept.key === undefined || kept.allocatedBytes === undefined)
                  return yield* Effect.fail(
                    unavailable(
                      "The broker kept the save without naming it; install visor's broker again.",
                    ),
                  )
                const record: Types.Mutable<SaveRecord> = {
                  kind: "firecracker-machine",
                  key: kept.key,
                  namespace,
                  memoryBytes: size.memoryBytes,
                  cpus: size.cpuCount,
                  agentSha256: agent.sha256,
                }
                if (diskBytes !== undefined) record.diskBytes = diskBytes
                if (setup !== undefined) record.setup = setup
                const savedVm: BackendSave = {
                  bytes: kept.allocatedBytes,
                  record,
                }
                return savedVm
              }).pipe(
                Effect.catchIf(
                  (cause) => brokerRefusal(cause, "vm_saved"),
                  () =>
                    Effect.fail(
                      visorError({
                        code: "conflict",
                        message:
                          started.from.kind === "save"
                            ? `${started.vmId} was restored from a save, and Firecracker saves a VM's memory once: fork or restore that save again, or create a new VM to save.`
                            : `${started.vmId} was already saved; restore or fork its save, or create a new VM.`,
                      }),
                    ),
                ),
                Effect.mapError(fromBroker("visor could not save the VM")),
              ),
          snapshot: building
            ? Effect.gen(function* () {
                yield* quiesceGuest
                const key = `sha256:${hex(32)}`
                const summary = yield* request({
                  operation: "snapshot_commit",
                  buildId,
                  key,
                  namespace: FIRECRACKER_SNAPSHOT_NAMESPACE,
                  planDigest: key,
                  metadata: [],
                }).pipe(
                  Effect.flatMap(
                    decoded(
                      FirecrackerSetupSnapshotSummarySchema,
                      "snapshot_commit",
                    ),
                  ),
                )
                committed = true
                const snapshotSave: BackendSave = {
                  bytes:
                    summary.allocatedBytes ??
                    diskBytes ??
                    FIRECRACKER_DISK_LEAST_BYTES,
                  record: {
                    kind: "firecracker-disk",
                    setup: {
                      snapshotKey: summary.snapshotRef,
                      setupDigest: summary.planDigest,
                    },
                  },
                }
                return snapshotSave
              }).pipe(
                Effect.mapError(
                  fromBroker("visor could not keep the snapshot"),
                ),
              )
            : Effect.fail(
                invalid(
                  "A Firecracker VM's disk is kept as a snapshot only from a snapshot build (visor snapshot begin), or with its memory by vm save.",
                ),
              ),
          close: released,
        }
        return backendVm
      }).pipe(
        Effect.mapError(fromBroker("visor could not start the VM")),
        Effect.provideContext(services),
      )

    const install: NonNullable<VmBackend["install"]> = (installInput) =>
      installVisorFirecrackerHost(installInput).pipe(
        Effect.asVoid,
        Effect.provideContext(services),
      )

    const backend: VmBackend = {
      hypervisor: "firecracker",
      check,
      buildImage,
      importImage,
      removeImage,
      start,
      removeSave,
      lost,
      install,
    }
    return backend
  })
