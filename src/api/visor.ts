import { randomBytes, timingSafeEqual } from "node:crypto"
import * as Net from "node:net"
import {
  Cause,
  Clock,
  Deferred,
  Effect,
  Exit,
  Fiber,
  FileSystem,
  Option,
  Path,
  Queue,
  Redacted,
  Schema,
  Scope,
  Semaphore,
  Stream,
  type Types,
} from "effect"
import { ChildProcess, ChildProcessSpawner } from "effect/process"
import type { PlatformError } from "effect/PlatformError"
import { makeAgentLinkHost } from "#visor/agent/link-host"
import {
  EXEC_PROCESS_PROTOCOL_VERSION,
  type ExecFenceMetadata,
} from "#visor/agent/protocol"
import {
  type ExecProcessRequest,
  type ExecOutput,
  requireExecProcessResponse,
} from "#visor/agent/process"
import { makeExecProcess } from "#visor/agent/read-only"
import {
  attachExecServerProcess,
  dialExecServerSocket,
  exchangeExecServer,
  type ExecServerSocketTarget,
} from "#visor/agent/socket-client"
import { makeExecPortRelay } from "#visor/agent/ports"
import { makeAppleBackend } from "#visor/api/apple-backend"
import { buildInit } from "#visor/api/assets"
import { insideRealFolders, landStagedFolder } from "#visor/api/folder-landing"
import {
  networkHasCredentials,
  redactNetwork,
} from "#visor/api/network-credentials"
import { makeFirecrackerBackend } from "#visor/api/firecracker-backend"
import type {
  BackendFrom,
  BackendImage,
  BackendNetwork,
  BackendVm,
  VmBackend,
} from "#visor/api/backend"
import {
  type Architecture,
  type CopyInput,
  CopyInputSchema,
  DEFAULT_NAMESPACE,
  type ExecInput,
  ExecInputSchema,
  type ExecResult,
  type Exit as ProcessExit,
  type Folder,
  type FolderInfo,
  FolderSchema,
  type GuestPlatform,
  type HostCheck,
  type Hypervisor,
  type ImageBuildInput,
  ImageBuildInputSchema,
  type ImageImportInput,
  ImageImportInputSchema,
  type ImageInfo,
  ImageInfoSchema,
  type Lease,
  LeaseSchema,
  type Network,
  NetworkSchema,
  type PortForwardInput,
  PortForwardInputSchema,
  type SaveInfo,
  SaveInfoSchema,
  type SecretAddInput,
  SecretAddInputSchema,
  type SecretInfo,
  type Signal,
  type SnapshotBeginInput,
  SnapshotBeginInputSchema,
  type SnapshotBegun,
  type SnapshotInfo,
  SnapshotInfoSchema,
  type SpareClaimInput,
  SpareClaimInputSchema,
  type SpareKeepInput,
  SpareKeepInputSchema,
  type SpawnInput,
  SpawnInputSchema,
  type SurveyEntry,
  type VmCreateInput,
  VmCreateInputSchema,
  type VmForkInput,
  VmForkInputSchema,
  type VmInfo,
  VmInfoSchema,
  type VmLeased,
  type VmNetwork,
  type VmRestoreInput,
  VmRestoreInputSchema,
  type VmStats,
} from "#visor/api/schema"
import { openAppleDialIn } from "#visor/apple/dial-in"
import { importImage, parseImageSource } from "#visor/image/import"
import { VisorError, visorError } from "#visor/shared/errors"
import { resolveVisorHome } from "#visor/shared/home"
import { hostProcessEnvironment } from "#visor/shared/host-process"
import {
  type CarriedSecret,
  DEFAULT_PLACEHOLDER_PREFIX,
  type SecretEntry,
} from "#visor/swap/secret-table"
import type { KeptTrustAuthority } from "#visor/swap/trust-authority"
import {
  makeSwapProxy,
  type SwapProxy,
  type SwapProxyOptions,
  swapGuestEnvironment,
  swapGuestTrustFiles,
} from "#visor/swap/proxy"

const ID_ALPHABET = "abcdefghijklmnopqrstuvwxyz234567"
const GIB = 1_073_741_824
const MIB = 1_048_576
const DEFAULT_CPUS = 2
const DEFAULT_MEMORY_MIB = 2_048
const DEFAULT_MACOS_CPUS = 4
const DEFAULT_MACOS_MEMORY_MIB = 4_096
const IMPORT_CHECK_MEMORY_MIB = 512
const IMPORT_CHECK_BOOT_WAIT_MS = 30_000
const PROCESS_DEADLINE_MS = 7 * 24 * 60 * 60 * 1_000
const INTERNAL_DEADLINE_MS = 120_000
const GUEST_CHUNK_BYTES = 16_384
const SURVEY_MOST_ENTRIES = 10_000
const LOST_REMEMBERED = 256
const REAP_EVERY = "1 second"
const GUEST_STOP_POLL = "500 millis"
const SPARE_NAMESPACE = "visor-spares"
const GUEST_HOME = "/root"
const MACOS_GUEST_HOME = "/var/root"

const imagePlatform = (stored: StoredImage): GuestPlatform =>
  stored.info.platform ?? (stored.info.recipe === "macos" ? "macos" : "linux")

const vmIsMacos = (vm: LiveVm) => imagePlatform(vm.image) === "macos"

const guestHome = (vm: LiveVm) =>
  vmIsMacos(vm) ? MACOS_GUEST_HOME : GUEST_HOME

export type VisorOptions = {
  readonly home?: string
  readonly hypervisor?: Hypervisor
}

export type VisorProcess = {
  readonly id: string
  readonly stdout: Stream.Stream<Uint8Array>
  readonly stderr: Stream.Stream<Uint8Array>
  readonly write: (bytes: Uint8Array) => Effect.Effect<void, VisorError>
  readonly closeStdin: Effect.Effect<void, VisorError>
  readonly resize: (
    columns: number,
    rows: number,
  ) => Effect.Effect<void, VisorError>
  readonly signal: (name: Signal) => Effect.Effect<void, VisorError>
  readonly exit: Effect.Effect<ProcessExit, VisorError>
}

type LiveFolder = {
  readonly info: FolderInfo
  readonly device: number
  readonly guestCommands: ReadonlyArray<string>
  readonly guestSource: string
}

type PendingSecret = {
  readonly placeholder: string
  readonly site: string
  readonly paths: ReadonlyArray<string>
  readonly methods: ReadonlyArray<string>
}

type SwapMemory = {
  readonly carried: ReadonlyArray<CarriedSecret>
  readonly kept: KeptTrustAuthority | undefined
}

type SaveMemory = SwapMemory & {
  readonly network: Network
}

type LiveVm = {
  info: VmInfo
  network: VmNetwork
  readonly backend: BackendVm
  readonly scope: Scope.Closeable
  readonly image: StoredImage
  swap: SwapProxy | undefined
  folders: Array<LiveFolder>
  pending: Array<PendingSecret>
  spare: boolean
  gone: boolean
  readonly lock: Semaphore.Semaphore
  readonly pids: Map<string, number>
}

const StoredImageSchema = Schema.Struct({
  info: ImageInfoSchema,
  record: Schema.JsonObject,
})
type StoredImage = typeof StoredImageSchema.Type

const StoredSaveSchema = Schema.Struct({
  info: SaveInfoSchema,
  secrets: Schema.Array(
    Schema.Struct({
      placeholder: Schema.String,
      site: Schema.String,
      paths: Schema.Array(Schema.String),
      methods: Schema.Array(Schema.String),
    }),
  ),
  credentialed: Schema.optional(Schema.Boolean),
  record: Schema.JsonObject,
})
type StoredSave = typeof StoredSaveSchema.Type

const StoredSnapshotSchema = Schema.Struct({
  info: SnapshotInfoSchema,
  record: Schema.JsonObject,
})
type StoredSnapshot = typeof StoredSnapshotSchema.Type

const StoredVmSchema = Schema.Struct({ info: VmInfoSchema })

type StateValue =
  | StoredImage
  | StoredSave
  | StoredSnapshot
  | typeof StoredVmSchema.Type
  | Lease

const encodeBase32 = (bytes: Uint8Array, characters: number) => {
  let bits = 0
  let value = 0
  let text = ""
  for (const byte of bytes) {
    value = (value << 8) | byte
    bits += 8
    while (bits >= 5 && text.length < characters) {
      text += ID_ALPHABET[(value >>> (bits - 5)) & 31]
      bits -= 5
    }
  }
  return text
}

const newId = (prefix: string) =>
  `${prefix}_${encodeBase32(new Uint8Array(randomBytes(17)), 26)}`

const notFound = (message: string) => visorError({ code: "not_found", message })
const invalid = (message: string) =>
  visorError({ code: "validation_failed", message })
const conflict = (message: string) => visorError({ code: "conflict", message })
const leaseRefused = (message: string) =>
  visorError({ code: "lease_refused", message })

const failure =
  (message: string) =>
  (cause: { readonly message: string }): VisorError =>
    "_tag" in cause && cause._tag === "VisorError" && "code" in cause
      ? visorError({
          code:
            cause.code === "not_found" ? "not_found" : "provider_unavailable",
          message: `${message}: ${cause.message}`,
          cause,
        })
      : visorError({
          code: "provider_unavailable",
          message: `${message}: ${cause.message}`,
          cause,
        })

const decodeWith =
  <S extends Schema.Top & { readonly DecodingServices: never }>(schema: S) =>
  (value: unknown, what: string) =>
    Schema.decodeUnknownEffect(Schema.toType(schema))(value).pipe(
      Effect.mapError((cause) => invalid(`${what}: ${cause.message}`)),
    )

const sameToken = (left: string, right: string) => {
  const a = Buffer.from(left, "utf8")
  const b = Buffer.from(right, "utf8")
  return a.byteLength === b.byteLength && timingSafeEqual(a, b)
}

const isoOf = (epochMs: number) => new Date(epochMs).toISOString()

const guestArgv = (argv: ReadonlyArray<string>, cwd: string) => {
  const [program = "", ...rest] = argv
  if (program.startsWith("/")) return argv
  if (program.includes("/"))
    return [`${cwd.replace(/\/+$/u, "")}/${program}`, ...rest]
  return ["/usr/bin/env", "--", program, ...rest]
}

const egressOf = (address: string) =>
  address.startsWith("http://") ? address : `http://${address}`

export const makeVisor = (options: VisorOptions = {}) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const visorScope = yield* Effect.scope
    const services = yield* Effect.context<
      | FileSystem.FileSystem
      | Path.Path
      | ChildProcessSpawner.ChildProcessSpawner
    >()
    const home = yield* resolveVisorHome(options.home)
    const hypervisor: Hypervisor =
      options.hypervisor ??
      (process.platform === "darwin" ? "apple" : "firecracker")
    const folder = (...parts: ReadonlyArray<string>) =>
      path.join(home, ...parts)
    for (const kind of [
      [],
      ["state"],
      ["state", "images"],
      ["state", "vms"],
      ["state", "leases"],
      ["state", "saves"],
      ["state", "snapshots"],
      ["run"],
    ])
      yield* fs
        .makeDirectory(folder(...kind), { recursive: true, mode: 0o700 })
        .pipe(Effect.andThen(fs.chmod(folder(...kind), 0o700)))
        .pipe(Effect.mapError(failure(`visor could not prepare ${home}`)))
    const linkHost = makeAgentLinkHost()
    const dialIn = yield* openAppleDialIn({
      folder: folder("run"),
      onSocket: linkHost.accept,
    })
    const backend: VmBackend =
      hypervisor === "apple"
        ? yield* makeAppleBackend({ home, linkHost, dialIn })
        : yield* makeFirecrackerBackend({ home, linkHost, dialIn })

    const stateFile = (kind: string, id: string) =>
      folder("state", kind, `${id}.json`)
    const writeState = (kind: string, id: string, value: StateValue) =>
      fs
        .writeFileString(stateFile(kind, id), JSON.stringify(value), {
          mode: 0o600,
        })
        .pipe(
          Effect.andThen(fs.chmod(stateFile(kind, id), 0o600)),
          Effect.mapError(failure(`visor could not record ${id}`)),
        )
    const removeState = (kind: string, id: string) =>
      fs.remove(stateFile(kind, id), { force: true }).pipe(Effect.ignore)
    const readStates = <
      S extends Schema.Top & { readonly DecodingServices: never },
    >(
      kind: string,
      schema: S,
    ) =>
      Effect.gen(function* () {
        const names = yield* fs
          .readDirectory(folder("state", kind))
          .pipe(Effect.orElseSucceed((): ReadonlyArray<string> => []))
        const found: Array<S["Type"]> = []
        for (const name of names.toSorted((left, right) =>
          left.localeCompare(right),
        )) {
          if (!name.endsWith(".json")) continue
          const text = yield* fs
            .readFileString(folder("state", kind, name))
            .pipe(Effect.option)
          if (text._tag === "None") continue
          const value = yield* Schema.decodeEffect(
            Schema.fromJsonString(schema),
          )(text.value).pipe(Effect.option)
          if (value._tag === "Some") found.push(value.value)
        }
        return found
      })

    const images = new Map<string, StoredImage>()
    const importingNames = new Set<string>()
    for (const image of yield* readStates("images", StoredImageSchema))
      images.set(image.info.id, image)
    const saves = new Map<string, StoredSave>()
    for (const save of yield* readStates("saves", StoredSaveSchema))
      saves.set(save.info.id, save)
    const snapshots = new Map<string, StoredSnapshot>()
    for (const snapshot of yield* readStates("snapshots", StoredSnapshotSchema))
      snapshots.set(snapshot.info.id, snapshot)
    for (const stale of yield* readStates("vms", StoredVmSchema)) {
      yield* removeState("vms", stale.info.id)
      yield* removeState("leases", stale.info.id)
    }

    const live = new Map<string, LiveVm>()
    const saveMemory = new Map<string, SaveMemory>()
    const builds = new Map<string, string>()
    const spares = new Map<string, Array<string>>()
    const spareTargets = new Map<string, number>()

    type Named = {
      readonly id: string
      readonly name?: string | undefined
      readonly namespace: string
    }
    const naming = (reference: string) => {
      const [namespace, name] = reference.includes("/")
        ? reference.split("/", 2)
        : [DEFAULT_NAMESPACE, reference]
      return (info: Named) =>
        info.id === reference ||
        (info.name === name && info.namespace === namespace)
    }

    const byName = <A extends { readonly info: Named }>(
      entries: Iterable<A>,
      reference: string,
      what: string,
    ) => {
      const matches = naming(reference)
      for (const entry of entries)
        if (matches(entry.info)) return Effect.succeed(entry)
      return Effect.fail(notFound(`visor knows no ${what} ${reference}.`))
    }

    const findImage = (reference: string) =>
      Effect.suspend(() => {
        for (const image of images.values())
          if (image.info.id === reference || image.info.name === reference)
            return Effect.succeed(image)
        return Effect.fail(notFound(`visor knows no image ${reference}.`))
      })
    const newestImage = Effect.suspend(() => {
      const newest = [...images.values()].toSorted((a, b) =>
        b.info.createdAt.localeCompare(a.info.createdAt),
      )[0]
      return newest === undefined
        ? Effect.fail(
            notFound(
              'visor has no image yet: build one with image.build({ recipe: "ubuntu-24.04" }).',
            ),
          )
        : Effect.succeed(newest)
    })
    const importedBaseName = (source: string) =>
      Effect.gen(function* () {
        const parsed = yield* parseImageSource(source)
        const from =
          parsed.kind === "oci"
            ? (parsed.reference.split("@")[0] ?? "").split("/").pop()
            : parsed.kind === "dockerfile"
              ? path.basename(path.resolve(parsed.context))
              : path.basename(parsed.path).replace(/\.[^.]*$/u, "")
        return (
          (from ?? "")
            .split(":")[0]
            ?.replaceAll(/[^A-Za-z0-9._-]/gu, "-")
            .replace(/^[^A-Za-z0-9]+/u, "")
            .slice(0, 56) || "image"
        )
      })
    const reserveImportName = (
      wanted: string | undefined,
      base: string,
    ): Effect.Effect<string, VisorError> =>
      Effect.suspend(() => {
        const taken = new Set([
          ...[...images.values()].map((stored) => stored.info.name),
          ...importingNames,
        ])
        if (wanted !== undefined && taken.has(wanted))
          return Effect.fail(
            conflict(
              `visor already has an image named ${wanted}, or is importing one.`,
            ),
          )
        let name = wanted ?? base
        for (let next = 2; taken.has(name); next += 1)
          name = `${base}-${String(next)}`
        importingNames.add(name)
        return Effect.succeed(name)
      })
    const findVm = (reference: string) =>
      byName(
        [...live.values()]
          .filter((vm) => !vm.spare)
          .map((vm) => Object.assign(vm, { info: vm.info })),
        reference,
        "running VM",
      )
    const lostSaves = new Map<
      string,
      { readonly info: SaveInfo; readonly reason: string }
    >()
    const lostSnapshots = new Map<
      string,
      { readonly info: SnapshotInfo; readonly reason: string }
    >()
    const goneError = (
      what: string,
      lost: { readonly info: { readonly id: string }; readonly reason: string },
    ) => notFound(`${what} ${lost.info.id} is gone: ${lost.reason}.`)
    const findKept = <A extends { readonly info: Named }>(
      kept: Iterable<A>,
      lost: Iterable<{ readonly info: Named; readonly reason: string }>,
      reference: string,
      what: string,
    ): Effect.Effect<A, VisorError> =>
      Effect.suspend(() => {
        const matches = naming(reference)
        for (const entry of kept)
          if (matches(entry.info)) return Effect.succeed(entry)
        for (const gone of lost)
          if (matches(gone.info)) return Effect.fail(goneError(what, gone))
        return Effect.fail(
          notFound(`visor knows no ${what.toLowerCase()} ${reference}.`),
        )
      })
    const findSave = (reference: string) =>
      findKept(saves.values(), lostSaves.values(), reference, "Save")
    const findSnapshot = (reference: string) =>
      findKept(
        snapshots.values(),
        lostSnapshots.values(),
        reference,
        "Snapshot",
      )
    const stillHeld = (record: Schema.JsonObject) =>
      backend.lost(record).pipe(Effect.orElseSucceed(() => Option.none()))
    const reconcileOne = <
      A extends { readonly info: Named; readonly record: Schema.JsonObject },
    >(
      kind: "saves" | "snapshots",
      kept: Map<string, A>,
      lost: Map<string, { readonly info: A["info"]; readonly reason: string }>,
      entry: A,
    ) =>
      Effect.gen(function* () {
        const reason = yield* stillHeld(entry.record)
        if (Option.isNone(reason)) return reason
        yield* backend.removeSave(entry.record).pipe(Effect.ignore)
        kept.delete(entry.info.id)
        saveMemory.delete(entry.info.id)
        lost.delete(entry.info.id)
        lost.set(entry.info.id, { info: entry.info, reason: reason.value })
        for (const oldest of lost.keys()) {
          if (lost.size <= LOST_REMEMBERED) break
          lost.delete(oldest)
        }
        yield* removeState(kind, entry.info.id)
        return reason
      })
    const reconcile = Effect.gen(function* () {
      for (const save of saves.values())
        yield* reconcileOne("saves", saves, lostSaves, save)
      for (const snapshot of snapshots.values())
        yield* reconcileOne("snapshots", snapshots, lostSnapshots, snapshot)
    })
    const keptOf =
      <A extends { readonly info: Named; readonly record: Schema.JsonObject }>(
        what: string,
        kind: "saves" | "snapshots",
        kept: Map<string, A>,
        lost: Map<
          string,
          { readonly info: A["info"]; readonly reason: string }
        >,
      ) =>
      (reference: string) =>
        Effect.gen(function* () {
          const entry = yield* findKept(
            kept.values(),
            lost.values(),
            reference,
            what,
          )
          const reason = yield* reconcileOne(kind, kept, lost, entry)
          if (Option.isNone(reason)) return entry
          return yield* Effect.fail(
            goneError(what, { info: entry.info, reason: reason.value }),
          )
        })
    const keptSave = keptOf("Save", "saves", saves, lostSaves)
    const keptSnapshot = keptOf(
      "Snapshot",
      "snapshots",
      snapshots,
      lostSnapshots,
    )

    const leaseExpired = (vm: LiveVm) =>
      Effect.gen(function* () {
        const current = yield* vm.backend.lease
        const now = yield* Clock.currentTimeMillis
        return (
          current.expiresAtEpochMs !== undefined &&
          current.expiresAtEpochMs < now
        )
      })

    const requireLease = (
      vm: LiveVm,
      lease: Lease,
      expired: "refused" | "allowed" = "refused",
    ) =>
      Effect.gen(function* () {
        const current = yield* vm.backend.lease
        if (
          lease.leaseId !== current.leaseId ||
          lease.epoch !== current.epoch ||
          !sameToken(lease.token, current.token)
        )
          yield* Effect.fail(
            leaseRefused(
              `That lease does not hold ${vm.info.id}: its current lease is epoch ${String(current.epoch)}.`,
            ),
          )
        if (expired === "refused" && (yield* leaseExpired(vm)))
          yield* Effect.fail(
            leaseRefused(`The lease of ${vm.info.id} expired; renew it first.`),
          )
      })

    const stoppedMessage = (vm: LiveVm) =>
      `${vm.info.id} stopped: its guest powered itself off.`
    const stoppedError = (vm: LiveVm) =>
      conflict(`${stoppedMessage(vm)} Remove it with visor vm rm.`)

    const held = (
      reference: string,
      lease: Lease,
      use: "operate" | "remove" = "operate",
    ) =>
      Effect.gen(function* () {
        const vm = yield* findVm(reference)
        yield* requireLease(
          vm,
          yield* decodeWith(LeaseSchema)(lease, "lease"),
          use === "remove" ? "allowed" : "refused",
        )
        if (use === "operate" && vm.info.state === "stopped")
          return yield* Effect.fail(stoppedError(vm))
        return vm
      })

    const reservedNames = new Set<string>()
    const nameFree = (
      namespace: string,
      name: string | undefined,
      reserve: () => void = () => undefined,
    ) =>
      name === undefined
        ? Effect.sync(reserve)
        : Effect.suspend(() => {
            const taken =
              reservedNames.has(`${namespace}/${name}`) ||
              [...live.values()].some(
                (vm) =>
                  vm.info.namespace === namespace && vm.info.name === name,
              )
            if (taken)
              return Effect.fail(
                conflict(
                  `A VM named ${name} already runs in namespace ${namespace}.`,
                ),
              )
            reserve()
            return Effect.void
          })
    const holdingName = <A, E, R>(
      namespace: string,
      name: string | undefined,
      effect: Effect.Effect<A, E, R>,
    ) =>
      name === undefined
        ? effect
        : Effect.acquireUseRelease(
            nameFree(namespace, name, () =>
              reservedNames.add(`${namespace}/${name}`),
            ),
            () => effect,
            () =>
              Effect.sync(() => reservedNames.delete(`${namespace}/${name}`)),
          )

    const recordVm = (vm: LiveVm) =>
      Effect.gen(function* () {
        const lease = yield* vm.backend.lease
        vm.info = {
          ...vm.info,
          leaseId: lease.leaseId,
          leaseEpoch: lease.epoch,
          folders: vm.folders.map((entry) => entry.info),
        }
        if (vm.spare) return
        yield* writeState("vms", vm.info.id, { info: vm.info })
        yield* writeState("leases", vm.info.id, lease)
      })

    const guestTarget = (vm: LiveVm): ExecServerSocketTarget<VisorError> => ({
      path: `visor:${vm.info.id}`,
      dial: vm.backend.agent.openStream,
    })

    const processExchange = (vm: LiveVm) => (request: ExecProcessRequest) =>
      exchangeExecServer(guestTarget(vm), request).pipe(
        Effect.flatMap((response) =>
          requireExecProcessResponse(request, response),
        ),
        Effect.tap((response) =>
          Effect.sync(() => {
            if (request.action === "spawn" && response.pid !== null)
              vm.pids.set(request.processId, response.pid)
          }),
        ),
        Effect.mapError((cause) =>
          "_tag" in cause && cause._tag === "VisorError"
            ? cause
            : visorError({
                code: "transport_failed",
                message: `The agent of ${vm.info.id} answered in a shape visor cannot read: ${cause.message}`,
                cause,
              }),
        ),
      )

    const guestEnvironment = (
      vm: LiveVm,
      env: Readonly<Record<string, string>> | undefined,
    ) => ({
      HOME: guestHome(vm),
      ...(vm.swap === undefined ? {} : swapGuestEnvironment()),
      ...env,
    })

    const startProcess = (
      vm: LiveVm,
      input: {
        readonly argv: ReadonlyArray<string>
        readonly env?: Readonly<Record<string, string>> | undefined
        readonly cwd?: string | undefined
        readonly tty?:
          | {
              readonly columns: number
              readonly rows: number
              readonly term?: string | undefined
            }
          | undefined
        readonly timeoutMs: number
        readonly imageDefaults?: true | undefined
      },
    ) =>
      Effect.gen(function* () {
        const fence: ExecFenceMetadata = yield* vm.backend.agent.fence
        const target = guestTarget(vm)
        const start = makeExecProcess({
          processPrefix: vm.info.id,
          kind: "process",
          timeoutMs: input.timeoutMs,
          fence,
          exchange: processExchange(vm),
          attach: (request, attachOptions) =>
            attachExecServerProcess(
              dialExecServerSocket(target),
              request,
              attachOptions,
            ),
        })
        const tty =
          input.tty === undefined
            ? undefined
            : {
                columns: input.tty.columns,
                rows: input.tty.rows,
                ...(input.tty.term === undefined
                  ? {}
                  : { term: input.tty.term }),
              }
        return yield* start(
          input.imageDefaults === true
            ? {
                argv: input.argv,
                cwd: input.cwd,
                environment: {
                  ...(vm.swap === undefined ? {} : swapGuestEnvironment()),
                  ...input.env,
                },
                imageDefaults: true,
                tty,
              }
            : {
                argv: guestArgv(input.argv, input.cwd ?? guestHome(vm)),
                cwd: input.cwd ?? guestHome(vm),
                environment: guestEnvironment(vm, input.env),
                ...(tty === undefined ? {} : { tty }),
              },
        )
      })

    const exposeProcess = (
      vm: LiveVm,
      process: {
        readonly processId: string
        readonly output: Effect.Effect<ExecOutput, VisorError>
        readonly write: (payload: Uint8Array) => Effect.Effect<void, VisorError>
        readonly closeInput: Effect.Effect<void, VisorError>
        readonly resize: (
          columns: number,
          rows: number,
        ) => Effect.Effect<void, VisorError>
      },
    ) =>
      Effect.gen(function* () {
        const stdout = yield* Queue.unbounded<Uint8Array, Cause.Done>()
        const stderr = yield* Queue.unbounded<Uint8Array, Cause.Done>()
        const exited = yield* Deferred.make<ProcessExit, VisorError>()
        yield* Effect.gen(function* () {
          for (;;) {
            const next = yield* process.output
            if (next.kind === "exit") {
              yield* Deferred.succeed(exited, {
                exitCode: next.exitCode,
                ...(next.exitSignal === undefined
                  ? {}
                  : { signal: next.exitSignal }),
              })
              return
            }
            yield* Queue.offer(
              next.kind === "stdout" ? stdout : stderr,
              next.payload,
            )
          }
        }).pipe(
          Effect.catch((error) =>
            Deferred.fail(
              exited,
              vm.info.state === "stopped"
                ? conflict(`${stoppedMessage(vm)} The command ended with it.`)
                : error,
            ),
          ),
          Effect.ensuring(Effect.all([Queue.end(stdout), Queue.end(stderr)])),
          Effect.forkScoped,
        )
        const exposed: VisorProcess = {
          id: process.processId,
          stdout: Stream.fromQueue(stdout),
          stderr: Stream.fromQueue(stderr),
          write: (bytes) =>
            Effect.forEach(
              Array.from(
                { length: Math.ceil(bytes.byteLength / GUEST_CHUNK_BYTES) },
                (_, index) =>
                  bytes.subarray(
                    index * GUEST_CHUNK_BYTES,
                    (index + 1) * GUEST_CHUNK_BYTES,
                  ),
              ),
              process.write,
              { discard: true },
            ),
          closeStdin: process.closeInput,
          resize: process.resize,
          signal: (name) =>
            Effect.gen(function* () {
              const pid = vm.pids.get(process.processId)
              if (pid === undefined)
                yield* Effect.fail(
                  notFound(
                    `visor does not know the guest pid of ${process.processId}.`,
                  ),
                )
              const result = yield* runInGuest(vm, [
                "kill",
                "-s",
                name,
                String(pid),
              ])
              if (result.exitCode !== 0)
                yield* Effect.fail(
                  invalid(
                    `kill -s ${name} ${String(pid)} failed: ${new TextDecoder().decode(result.stderr).trim()}`,
                  ),
                )
            }),
          exit: Deferred.await(exited),
        }
        return exposed
      })

    const collect = (stream: Stream.Stream<Uint8Array>) =>
      Stream.runCollect(stream).pipe(
        Effect.map((chunks) => {
          const total = chunks.reduce((sum, chunk) => sum + chunk.byteLength, 0)
          const joined = new Uint8Array(total)
          let offset = 0
          for (const chunk of chunks) {
            joined.set(chunk, offset)
            offset += chunk.byteLength
          }
          return joined
        }),
      )

    const execIn = (
      vm: LiveVm,
      input: {
        readonly argv: ReadonlyArray<string>
        readonly env?: Readonly<Record<string, string>> | undefined
        readonly cwd?: string | undefined
        readonly stdin?:
          | Uint8Array
          | Stream.Stream<Uint8Array, VisorError>
          | undefined
        readonly timeoutMs: number
        readonly imageDefaults?: true | undefined
      },
    ): Effect.Effect<ExecResult, VisorError> =>
      Effect.scoped(
        Effect.gen(function* () {
          const process = yield* startProcess(vm, input)
          const exposed = yield* exposeProcess(vm, process)
          const feeding = yield* Effect.gen(function* () {
            if (input.stdin instanceof Uint8Array)
              yield* exposed.write(input.stdin)
            else if (input.stdin !== undefined)
              yield* Stream.runForEach(input.stdin, exposed.write)
            yield* exposed.closeStdin
          }).pipe(Effect.forkScoped)
          const [stdout, stderr, exit] = yield* Effect.all(
            [collect(exposed.stdout), collect(exposed.stderr), exposed.exit],
            { concurrency: "unbounded" },
          )
          yield* Fiber.await(feeding)
          const result: ExecResult = {
            exitCode: exit.exitCode,
            ...(exit.signal === undefined ? {} : { signal: exit.signal }),
            stdout,
            stderr,
          }
          return result
        }),
      )

    const runInGuest = (
      vm: LiveVm,
      argv: ReadonlyArray<string>,
      stdin?: Uint8Array,
    ) => execIn(vm, { argv, stdin, timeoutMs: INTERNAL_DEADLINE_MS })

    const requireGuest = (
      vm: LiveVm,
      what: string,
      argv: ReadonlyArray<string>,
      stdin?: Uint8Array,
    ) =>
      runInGuest(vm, argv, stdin).pipe(
        Effect.flatMap((result) =>
          result.exitCode === 0
            ? Effect.succeed(result)
            : Effect.fail(
                visorError({
                  code: "provider_unavailable",
                  message: `${vm.info.id} could not ${what}: ${new TextDecoder().decode(result.stderr).trim() || `exit ${String(result.exitCode)}`}`,
                }),
              ),
        ),
      )

    const shell = (script: string, ...arguments_: ReadonlyArray<string>) => [
      "/bin/sh",
      "-c",
      script,
      "visor",
      ...arguments_,
    ]

    const writeGuestFile = (
      vm: LiveVm,
      file: string,
      contents: string,
      mode: number,
    ) =>
      requireGuest(
        vm,
        `write ${file}`,
        shell(
          'mkdir -p "$(dirname "$1")" && cat > "$1.visor-new" && chmod "$2" "$1.visor-new" && mv -f "$1.visor-new" "$1"',
          file,
          mode.toString(8),
        ),
        new TextEncoder().encode(contents),
      ).pipe(Effect.asVoid)

    const installSwapTrust = (vm: LiveVm, pem: string) =>
      Effect.forEach(
        swapGuestTrustFiles(pem),
        (file) => writeGuestFile(vm, file.path, file.contents, file.mode),
        { discard: true },
      )

    const runDetached = Effect.runForkWith(services)

    const openSwap = (
      name: string,
      network: Extract<Network, { readonly mode: "swap" }>,
      renewed: (pem: string) => void,
      scope: Scope.Scope,
      carried?: SwapMemory,
    ) => {
      const options: Types.Mutable<SwapProxyOptions> = {
        name,
        upstream: network.upstream,
        renewed,
      }
      if (network.prefix !== undefined) options.prefix = network.prefix
      if (carried !== undefined) {
        options.carried = carried.carried
        options.kept = carried.kept
      }
      return makeSwapProxy(options).pipe(Scope.provide(scope))
    }

    const renewTrust = (vm: LiveVm) => (pem: string) => {
      runDetached(installSwapTrust(vm, pem).pipe(Effect.ignore))
    }

    const hostCommand = (
      executable: string,
      arguments_: ReadonlyArray<string>,
      stdin?: Stream.Stream<Uint8Array>,
    ) =>
      Effect.gen(function* () {
        const spawner = yield* ChildProcessSpawner.ChildProcessSpawner
        const env = {
          ...(yield* hostProcessEnvironment),
          COPYFILE_DISABLE: "1",
        }
        return yield* spawner
          .spawn(
            ChildProcess.make(executable, arguments_, {
              env,
              extendEnv: false,
              stdin: stdin === undefined ? "ignore" : stdin,
              stdout: "pipe",
              stderr: "pipe",
            }),
          )
          .pipe(Effect.mapError(failure(`visor could not start ${executable}`)))
      })

    const hostTarFlags =
      process.platform === "darwin" ? ["--no-xattrs", "--no-mac-metadata"] : []

    const copyFolderIn = (vm: LiveVm, host: string, guest: string) =>
      Effect.scoped(
        Effect.gen(function* () {
          const tar = yield* hostCommand("tar", [
            ...hostTarFlags,
            "-C",
            host,
            "-cf",
            "-",
            ".",
          ])
          const result = yield* execIn(vm, {
            argv: shell(
              'set -e; mkdir -p "$1"; tar --no-same-owner -C "$1" -xf -',
              guest,
            ),
            stdin: tar.stdout.pipe(
              Stream.mapError(failure("visor could not read the host folder")),
            ),
            timeoutMs: PROCESS_DEADLINE_MS,
          })
          const hostExit = yield* tar.exitCode.pipe(
            Effect.mapError(failure("tar failed")),
          )
          if (Number(hostExit) !== 0 || result.exitCode !== 0)
            return yield* Effect.fail(
              visorError({
                code: "provider_unavailable",
                message: `Copying ${host} onto ${vm.info.id}'s folder disk at ${guest} failed: ${new TextDecoder().decode(result.stderr).trim()}`,
              }),
            )
          return undefined
        }),
      )

    const hostEntryType = (file: string) =>
      fs
        .lstat(file)
        .pipe(
          Effect.map((info) =>
            info.type === "SymbolicLink"
              ? "l"
              : info.type === "Directory"
                ? "d"
                : info.type === "File"
                  ? "f"
                  : "o",
          ),
        )

    const hostEntries = (root: string) =>
      Effect.gen(function* () {
        const found: Array<{
          readonly relative: string
          readonly type: string
        }> = []
        const walk = (relative: string): Effect.Effect<void, PlatformError> =>
          Effect.gen(function* () {
            const names = yield* fs.readDirectory(path.join(root, relative))
            for (const name of names.toSorted()) {
              const child = relative === "" ? name : `${relative}/${name}`
              const type = yield* hostEntryType(path.join(root, child))
              found.push({ relative: child, type })
              if (type === "d") yield* walk(child)
            }
          })
        yield* walk("")
        return found
      })

    const removeDeletedOnHost = (vm: LiveVm, guest: string, host: string) =>
      Effect.gen(function* () {
        const listed = yield* requireGuest(
          vm,
          `list ${guest}`,
          shell("cd \"$1\" && find . -mindepth 1 -printf '%y %P\\0'", guest),
        )
        const kept = new Map<string, string>()
        for (const line of new TextDecoder()
          .decode(listed.stdout)
          .split("\0")) {
          if (line.length < 3) continue
          kept.set(line.slice(2), line.slice(0, 1))
        }
        const removed: Array<string> = []
        for (const entry of yield* hostEntries(host)) {
          if (removed.some((folder) => entry.relative.startsWith(`${folder}/`)))
            continue
          if (kept.get(entry.relative) === entry.type) continue
          if (!(yield* insideRealFolders(host, entry.relative))) continue
          yield* fs.remove(path.join(host, entry.relative), {
            recursive: true,
            force: true,
          })
          removed.push(entry.relative)
        }
      }).pipe(
        Effect.provideContext(services),
        Effect.mapError((cause) =>
          cause instanceof VisorError
            ? cause
            : visorError({
                code: "provider_unavailable",
                message: `visor could not remove from ${host} what ${vm.info.id} deleted at ${guest}: ${cause.message}`,
                cause,
              }),
        ),
      )

    const copyFolderOut = (vm: LiveVm, guest: string, host: string) =>
      Effect.scoped(
        Effect.gen(function* () {
          yield* removeDeletedOnHost(vm, guest, host)
          const staging = yield* fs
            .makeTempDirectoryScoped({
              directory: host,
              prefix: ".visor-sync.",
            })
            .pipe(Effect.mapError(failure(`visor could not stage in ${host}`)))
          const process = yield* startProcess(vm, {
            argv: shell('tar -C "$1" -cf - .', guest),
            timeoutMs: PROCESS_DEADLINE_MS,
          })
          const exposed = yield* exposeProcess(vm, process)
          yield* exposed.closeStdin.pipe(Effect.ignore)
          const tar = yield* hostCommand(
            "tar",
            ["-C", staging, "-xf", "-"],
            exposed.stdout,
          )
          const [exit, hostExit, stderr] = yield* Effect.all(
            [
              exposed.exit,
              tar.exitCode.pipe(Effect.mapError(failure("tar failed"))),
              collect(exposed.stderr),
              tar.stdout.pipe(Stream.runDrain, Effect.ignore),
            ],
            { concurrency: "unbounded" },
          )
          if (exit.exitCode !== 0 || Number(hostExit) !== 0)
            return yield* Effect.fail(
              visorError({
                code: "provider_unavailable",
                message: `Copying ${vm.info.id}'s folder disk at ${guest} back to ${host} failed: ${new TextDecoder().decode(stderr).trim()}`,
              }),
            )
          const refused = yield* landStagedFolder({ staging, host }).pipe(
            Effect.provideContext(services),
            Effect.mapError(
              failure(
                `visor could not move ${vm.info.id}'s files into ${host}`,
              ),
            ),
          )
          if (refused.length > 0)
            return yield* Effect.fail(
              conflict(
                `visor did not copy ${refused.length === 1 ? "an entry" : `${String(refused.length)} entries`} of ${vm.info.id}'s folder into ${host}, because ${refused.length === 1 ? "it" : "each"} would land through a link or a file there: ${refused.slice(0, 8).join(", ")}${refused.length > 8 ? ", ..." : ""}. Everything else was copied.`,
              ),
            )
          return undefined
        }),
      )

    const normalizedGuestFolder = (guest: string) =>
      guest.length > 1 ? guest.replace(/\/+$/u, "") : guest

    const mountFolder = (vm: LiveVm, folderInfo: LiveFolder) => {
      const macos = vmIsMacos(vm)
      const guest = macos
        ? normalizedGuestFolder(folderInfo.info.guest)
        : folderInfo.info.guest
      if (macos && guest === "/")
        return Effect.fail(invalid("A macOS folder cannot be mounted at /."))
      return requireGuest(
        vm,
        `mount ${folderInfo.info.guest}`,
        shell(
          macos
            ? [
                ...folderInfo.guestCommands,
                'mkdir -p -- "$(dirname -- "$2")"',
                'if [ -e "$2" ] && [ ! -d "$2" ] && [ ! -L "$2" ]; then echo "mount target exists and is not a folder" >&2; exit 1; fi',
                'if [ -d "$2" ] && [ ! -L "$2" ]; then rmdir -- "$2"; fi',
                'ln -sfn -- "$1" "$2"',
              ].join(" && ")
            : [
                ...folderInfo.guestCommands,
                'mkdir -p "$2"',
                folderInfo.info.readOnly
                  ? 'mountpoint -q "$2" || { mount --bind "$1" "$2" && mount -o remount,bind,ro "$2"; }'
                  : 'mountpoint -q "$2" || mount --bind "$1" "$2"',
              ].join(" && "),
          folderInfo.guestSource,
          guest,
        ),
      )
    }

    const unmountFolder = (vm: LiveVm, folderInfo: LiveFolder) => {
      const macos = vmIsMacos(vm)
      const guest = macos
        ? normalizedGuestFolder(folderInfo.info.guest)
        : folderInfo.info.guest
      return runInGuest(
        vm,
        shell(
          macos
            ? 'if [ -L "$1" ]; then rm -f -- "$1"; fi; if [ "$(stat -f %d "$2" 2>/dev/null)" != "$(stat -f %d "$2/.." 2>/dev/null)" ]; then /sbin/umount "$2" 2>/dev/null || /sbin/umount -f "$2" 2>/dev/null; fi; true'
            : 'umount "$1" 2>/dev/null; umount "$2" 2>/dev/null; true',
          guest,
          folderInfo.guestSource.slice(
            0,
            folderInfo.guestSource.lastIndexOf("/"),
          ),
        ),
      ).pipe(Effect.asVoid)
    }

    const addFolder = (vm: LiveVm, input: Folder) =>
      Effect.gen(function* () {
        if (vm.folders.some((entry) => entry.info.guest === input.guest))
          return yield* Effect.fail(
            conflict(`${vm.info.id} already has a folder at ${input.guest}.`),
          )
        const host = path.resolve(input.host)
        const info = yield* fs
          .stat(host)
          .pipe(
            Effect.mapError(() =>
              notFound(`The host folder ${host} does not exist.`),
            ),
          )
        if (info.type !== "Directory")
          return yield* Effect.fail(invalid(`${host} is not a folder.`))
        const readOnly = input.readOnly ?? false
        const mount = yield* vm.backend.attachShare({ host, readOnly })
        const mode = mount.mode ?? "share"
        const entry: LiveFolder = {
          info: { host, guest: input.guest, readOnly, mode },
          device: mount.device,
          guestCommands: mount.guestCommands,
          guestSource: mount.guestSource,
        }
        yield* mountFolder(vm, entry).pipe(
          Effect.andThen(
            mode === "disk"
              ? copyFolderIn(vm, host, mount.guestSource)
              : Effect.void,
          ),
          Effect.tapError(() =>
            unmountFolder(vm, entry).pipe(
              Effect.andThen(vm.backend.detachShare(mount.device)),
              Effect.ignore,
            ),
          ),
        )
        vm.folders = [...vm.folders, entry]
        yield* recordVm(vm)
        return entry.info
      })

    const removeFolder = (vm: LiveVm, guest: string) =>
      Effect.gen(function* () {
        const entry = yield* Effect.fromNullishOr(
          vm.folders.find((candidate) => candidate.info.guest === guest),
        ).pipe(
          Effect.mapError(() =>
            notFound(`${vm.info.id} has no folder at ${guest}.`),
          ),
        )
        yield* unmountFolder(vm, entry)
        yield* vm.backend.detachShare(entry.device)
        vm.folders = vm.folders.filter((candidate) => candidate !== entry)
        yield* recordVm(vm)
      })

    const backendNetwork = (
      swap: SwapProxy | undefined,
      network: Network | { readonly mode: "nat" },
    ): BackendNetwork =>
      network.mode === "none"
        ? { mode: "none" }
        : network.mode === "nat"
          ? { mode: "nat" }
          : network.mode === "proxy"
            ? { mode: "proxy", egress: egressOf(network.address) }
            : { mode: "proxy", egress: swap?.url ?? "" }

    const launch = (input: {
      readonly image: StoredImage
      readonly from: BackendFrom
      readonly name?: string | undefined
      readonly namespace: string
      readonly cpus: number
      readonly memoryMiB: number
      readonly diskGiB: number
      readonly network: Network | { readonly mode: "nat" }
      readonly folders: ReadonlyArray<Folder>
      readonly readOnlyDisks: ReadonlyArray<{
        readonly path: string
        readonly name: string
      }>
      readonly ttlMs?: number | undefined
      readonly snapshot?: string | undefined
      readonly save?: string | undefined
      readonly secrets: ReadonlyArray<PendingSecret>
      readonly forkSwap?: SwapMemory | undefined
      readonly spare?: boolean
      readonly build?: boolean
      readonly bootWaitMs?: number
    }) =>
      holdingName(
        input.namespace,
        input.name,
        Effect.gen(function* () {
          const id = newId("vm")
          const now = yield* Clock.currentTimeMillis
          const expiresAt =
            input.ttlMs === undefined ? undefined : now + input.ttlMs
          const scope = yield* Scope.fork(visorScope)
          const started = yield* Effect.gen(function* () {
            const info: VmInfo = {
              id,
              name: input.name,
              namespace: input.namespace,
              hypervisor: backend.hypervisor,
              platform: imagePlatform(input.image),
              image: input.image.info.id,
              snapshot: input.snapshot,
              save: input.save,
              state: "running",
              cpus: input.cpus,
              memoryMiB: input.memoryMiB,
              diskGiB: input.diskGiB,
              network: redactNetwork(input.network),
              folders: [],
              leaseId: "pending",
              leaseEpoch: 1,
              createdAt: isoOf(now),
              expiresAt: expiresAt === undefined ? undefined : isoOf(expiresAt),
            }
            let trusted: LiveVm | undefined
            const renewed = (pem: string) => {
              if (trusted !== undefined) renewTrust(trusted)(pem)
            }
            const swap =
              input.network.mode !== "swap"
                ? undefined
                : yield* openSwap(
                    id,
                    input.network,
                    renewed,
                    scope,
                    input.forkSwap,
                  )
            const backendVm = yield* backend
              .start({
                vmId: id,
                image: {
                  ...input.image.info,
                  record: input.image.record,
                } satisfies BackendImage,
                size: {
                  cpus: input.cpus,
                  memoryBytes: input.memoryMiB * MIB,
                  diskBytes: input.diskGiB * GIB,
                },
                network: backendNetwork(swap, input.network),
                readOnlyDisks: input.readOnlyDisks,
                expiresAtEpochMs: undefined,
                from: input.from,
                ...(input.build === true ? { build: true } : {}),
                bootWaitMs: input.bootWaitMs,
              })
              .pipe(Scope.provide(scope))
            const ready: LiveVm = {
              info,
              network: input.network,
              backend: backendVm,
              scope,
              image: input.image,
              swap,
              folders: [],
              pending: [],
              spare: input.spare === true,
              gone: false,
              lock: yield* Semaphore.make(1),
              pids: new Map(),
            }
            trusted = ready
            if (ready.swap !== undefined)
              yield* installSwapTrust(ready, ready.swap.caCertificatePem)
            const carried = new Set(
              ready.swap?.table.entries().map((entry) => entry.placeholder) ??
                [],
            )
            ready.pending = input.secrets.filter(
              (secret) => !carried.has(secret.placeholder),
            )
            for (const folderInput of input.folders)
              yield* addFolder(ready, folderInput)
            return ready
          }).pipe(Effect.onError(() => Scope.close(scope, Exit.void)))
          live.set(id, started)
          yield* watchGuest(started).pipe(Effect.forkIn(visorScope))
          yield* recordVm(started)
          const leased: VmLeased = {
            vm: started.info,
            lease: yield* started.backend.lease,
          }
          return leased
        }),
      )

    const deleteHeld = (vm: LiveVm) =>
      Effect.gen(function* () {
        if (vm.gone) return
        vm.gone = true
        live.delete(vm.info.id)
        for (const [buildId, vmId] of builds)
          if (vmId === vm.info.id) builds.delete(buildId)
        yield* Scope.close(vm.scope, Exit.void)
        yield* removeState("vms", vm.info.id)
        yield* removeState("leases", vm.info.id)
      })
    const deleteLive = (vm: LiveVm) => vm.lock.withPermits(1)(deleteHeld(vm))

    const markStopped = (vm: LiveVm) =>
      vm.lock.withPermits(1)(
        Effect.gen(function* () {
          if (vm.gone || vm.info.state === "stopped") return
          vm.info = { ...vm.info, state: "stopped" }
          yield* vm.backend.agent.end(stoppedMessage(vm))
          yield* vm.spare ? deleteHeld(vm) : recordVm(vm)
        }),
      )
    const watchGuest = (vm: LiveVm) =>
      Effect.gen(function* () {
        while (!vm.gone && vm.info.state !== "stopped") {
          yield* Effect.sleep(GUEST_STOP_POLL)
          if (
            !vm.gone &&
            vm.info.state === "running" &&
            !(yield* vm.backend.agent.alive) &&
            (yield* vm.backend.stopped)
          )
            yield* markStopped(vm)
        }
      })

    const outlived = (vm: LiveVm) =>
      Effect.gen(function* () {
        const now = yield* Clock.currentTimeMillis
        return (
          (vm.info.expiresAt !== undefined &&
            Date.parse(vm.info.expiresAt) <= now) ||
          (!vm.spare && (yield* leaseExpired(vm)))
        )
      })
    const reap = Effect.gen(function* () {
      for (const vm of live.values())
        if (yield* outlived(vm))
          yield* vm.lock.withPermits(1)(
            Effect.gen(function* () {
              if (yield* outlived(vm)) yield* deleteHeld(vm)
            }),
          )
    })
    const whileLive = <A, E, R>(
      vm: LiveVm,
      effect: Effect.Effect<A, E, R>,
    ): Effect.Effect<A, E | VisorError, R> =>
      vm.lock.withPermits(1)(
        Effect.suspend(
          (): Effect.Effect<A, E | VisorError, R> =>
            vm.gone
              ? Effect.fail(notFound(`${vm.info.id} is no longer running.`))
              : effect,
        ),
      )
    yield* reap.pipe(
      Effect.andThen(Effect.sleep(REAP_EVERY)),
      Effect.forever,
      Effect.forkIn(visorScope),
    )

    const secretsOf = (vm: LiveVm): ReadonlyArray<SecretInfo> => [
      ...(vm.swap?.table.entries() ?? []).map((entry) => ({
        placeholder: entry.placeholder,
        site: entry.entry.site,
        paths: [...(entry.entry.paths ?? [])],
        methods: [...(entry.entry.methods ?? [])],
        bound: true,
      })),
      ...vm.pending.map((secret) => ({ ...secret, bound: false })),
    ]

    const host = {
      check: Effect.gen(function* () {
        const checked = yield* backend.check
        const result: HostCheck = {
          hypervisor: checked.hypervisor,
          ready: checked.ready,
          problems: checked.problems,
          architecture: checked.architecture,
          cpus: checked.cpus,
          memoryBytes: checked.memoryBytes,
          maxVms: checked.maxVms,
          installed: {
            helper: checked.helper,
            images: [...images.values()].map((image) => image.info),
          },
        }
        return result
      }),
      install: (input: { readonly user?: number | undefined } = {}) =>
        backend.install === undefined
          ? Effect.fail(
              invalid(
                "Apple Virtualization needs no install: build and sign the helper with bun run --cwd packages/visor build:apple and sign:apple.",
              ),
            )
          : backend.install({ user: input.user }),
    }

    const image = {
      build: (input: ImageBuildInput) =>
        Effect.gen(function* () {
          const decoded = yield* decodeWith(ImageBuildInputSchema)(
            input,
            "image.build",
          )
          const id = newId("img")
          const built = yield* backend.buildImage({ ...decoded, imageId: id })
          const info: ImageInfo = {
            id,
            name: built.name,
            source: `recipe:${decoded.recipe}`,
            recipe: decoded.recipe,
            platform:
              built.platform ??
              (decoded.recipe === "macos" ? "macos" : "linux"),
            architecture: built.architecture,
            hypervisor: backend.hypervisor,
            digest: built.digest,
            bytes: built.bytes,
            createdAt: isoOf(yield* Clock.currentTimeMillis),
          }
          const stored: StoredImage = { info, record: built.record }
          yield* writeState("images", id, stored)
          images.set(id, stored)
          return info
        }),
      import: (input: ImageImportInput) =>
        Effect.gen(function* () {
          const decoded = yield* decodeWith(ImageImportInputSchema)(
            input,
            "image.import",
          )
          const importInto = backend.importImage
          if (importInto === undefined)
            return yield* Effect.fail(
              invalid(`visor cannot import images on ${backend.hypervisor}.`),
            )
          const base =
            decoded.name === undefined
              ? yield* importedBaseName(decoded.source)
              : decoded.name
          const id = newId("img")
          const workRoot = folder("run", `import-${id}`)
          const importNamed = (name: string) =>
            Effect.gen(function* () {
              const architecture: Architecture =
                process.arch === "arm64" ? "arm64" : "x64"
              const init = yield* buildInit({ home, architecture }).pipe(
                Effect.provideContext(services),
              )
              const spawner = yield* ChildProcessSpawner.ChildProcessSpawner
              const imported = yield* importImage({
                source: decoded.source,
                architecture,
                cacheRoot: folder("cache", "oci"),
                workRoot,
                init,
                spawner,
              })
              const keep = (stored: StoredImage) =>
                Effect.gen(function* () {
                  const booted = yield* Effect.uninterruptibleMask((restore) =>
                    restore(
                      launch({
                        image: stored,
                        from: { kind: "image" },
                        namespace: DEFAULT_NAMESPACE,
                        cpus: 1,
                        memoryMiB: IMPORT_CHECK_MEMORY_MIB,
                        diskGiB: Math.max(
                          1,
                          Math.ceil(stored.info.bytes / GIB),
                        ),
                        network: { mode: "none" },
                        folders: [],
                        readOnlyDisks: [],
                        secrets: [],
                        bootWaitMs: IMPORT_CHECK_BOOT_WAIT_MS,
                      }),
                    ).pipe(
                      Effect.flatMap((leased) => {
                        const vm = live.get(leased.vm.id)
                        return vm === undefined ? Effect.void : deleteLive(vm)
                      }),
                    ),
                  ).pipe(Effect.result)
                  if (booted._tag === "Failure")
                    return yield* Effect.fail(
                      visorError({
                        code: booted.failure.code,
                        message: `visor refused the image from ${imported.source}: it did not boot to visor's agent. ${booted.failure.message}`,
                        cause: booted.failure,
                      }),
                    )
                  yield* writeState("images", id, stored)
                  images.set(id, stored)
                  return stored.info
                })
              const forget = (stored: StoredImage) =>
                Effect.all(
                  [
                    backend
                      .removeImage({ ...stored.info, record: stored.record })
                      .pipe(Effect.ignore),
                    removeState("images", id).pipe(Effect.ignore),
                    Effect.sync(() => images.delete(id)),
                  ],
                  { discard: true },
                )
              return yield* Effect.uninterruptibleMask((restore) =>
                Effect.gen(function* () {
                  const built = yield* restore(
                    importInto({
                      imageId: id,
                      name,
                      rootDisk: imported.rootDisk,
                      rootDiskDigest: imported.rootDiskDigest,
                      sourceDigest: imported.sourceDigest,
                      initDigest: imported.initDigest,
                    }),
                  )
                  const info: ImageInfo = {
                    id,
                    name,
                    source: imported.source,
                    sourceDigest: imported.sourceDigest,
                    platform: built.platform ?? "linux",
                    architecture: built.architecture,
                    hypervisor: backend.hypervisor,
                    digest: built.digest,
                    bytes: built.bytes,
                    createdAt: isoOf(yield* Clock.currentTimeMillis),
                  }
                  const stored: StoredImage = { info, record: built.record }
                  return yield* restore(keep(stored)).pipe(
                    Effect.onExit((exit) =>
                      Exit.isSuccess(exit) ? Effect.void : forget(stored),
                    ),
                  )
                }),
              )
            }).pipe(
              Effect.provideContext(services),
              Effect.ensuring(
                fs
                  .remove(workRoot, { recursive: true, force: true })
                  .pipe(Effect.ignore),
              ),
            )
          return yield* Effect.acquireUseRelease(
            reserveImportName(decoded.name, base),
            importNamed,
            (name) => Effect.sync(() => importingNames.delete(name)),
          )
        }),
      list: Effect.sync(() =>
        [...images.values()].map((stored) => stored.info),
      ),
      remove: (reference: string) =>
        Effect.gen(function* () {
          const stored = yield* findImage(reference)
          if (
            [...live.values()].some((vm) => vm.image.info.id === stored.info.id)
          )
            yield* Effect.fail(
              conflict(`A running VM uses image ${stored.info.id}.`),
            )
          yield* reconcile
          const madeFrom = [
            ...[...snapshots.values()].map((kept) => kept.info),
            ...[...saves.values()].map((kept) => kept.info),
          ].filter((kept) => kept.image === stored.info.id)
          if (madeFrom.length > 0)
            yield* Effect.fail(
              conflict(
                `${madeFrom.map((kept) => kept.id).join(", ")} ${madeFrom.length === 1 ? "was" : "were"} made from image ${stored.info.id}; remove ${madeFrom.length === 1 ? "it" : "them"} first.`,
              ),
            )
          yield* backend.removeImage({ ...stored.info, record: stored.record })
          images.delete(stored.info.id)
          yield* removeState("images", stored.info.id)
        }),
    }

    const create = (input: VmCreateInput) =>
      Effect.gen(function* () {
        const decoded = yield* decodeWith(VmCreateInputSchema)(
          input,
          "vm.create",
        )
        if (decoded.image !== undefined && decoded.snapshot !== undefined)
          return yield* Effect.fail(
            invalid("Give an image or a snapshot, not both."),
          )
        const snapshot =
          decoded.snapshot === undefined
            ? undefined
            : yield* keptSnapshot(decoded.snapshot)
        const stored =
          snapshot !== undefined
            ? yield* findImage(snapshot.info.image)
            : decoded.image !== undefined
              ? yield* findImage(decoded.image)
              : yield* newestImage
        const macos = imagePlatform(stored) === "macos"
        return yield* launch({
          image: stored,
          from:
            snapshot === undefined
              ? { kind: "image" }
              : { kind: "snapshot", snapshot: snapshot.record },
          name: decoded.name,
          namespace: decoded.namespace ?? DEFAULT_NAMESPACE,
          cpus: decoded.cpus ?? (macos ? DEFAULT_MACOS_CPUS : DEFAULT_CPUS),
          memoryMiB:
            decoded.memoryMiB ??
            (macos ? DEFAULT_MACOS_MEMORY_MIB : DEFAULT_MEMORY_MIB),
          diskGiB:
            decoded.diskGiB ??
            Math.max(
              1,
              macos
                ? Math.floor(stored.info.bytes / GIB)
                : Math.ceil(stored.info.bytes / GIB),
            ),
          network: decoded.network ?? { mode: "none" },
          folders: decoded.folders ?? [],
          readOnlyDisks: decoded.readOnlyDisks ?? [],
          ttlMs: decoded.ttlMs,
          snapshot: snapshot?.info.id,
          secrets: snapshot?.info.secrets ?? [],
        })
      })

    const fromSave = (
      save: StoredSave,
      input: {
        readonly name?: string | undefined
        readonly namespace?: string | undefined
        readonly folders?: ReadonlyArray<Folder> | undefined
        readonly ttlMs?: number | undefined
        readonly network?: Network | undefined
      },
      fork: "fork" | "restore",
    ) =>
      Effect.gen(function* () {
        const stored = yield* findImage(save.info.image)
        const memory = saveMemory.get(save.info.id)
        const network = input.network ?? memory?.network
        if (network === undefined && save.credentialed === true)
          return yield* Effect.fail(
            invalid(
              `${save.info.id} was saved with a proxy that takes a password, which visor keeps only in the memory of the process that saved it; give the network again (visor vm ${fork} ${save.info.id} --network-from-env <VARIABLE>).`,
            ),
          )
        const chosen = network ?? save.info.network
        return yield* launch({
          image: stored,
          from: { kind: "save", save: save.record },
          name: input.name,
          namespace: input.namespace ?? save.info.namespace,
          cpus: save.info.cpus,
          memoryMiB: save.info.memoryMiB,
          diskGiB: save.info.diskGiB,
          network: chosen,
          folders: input.folders ?? [],
          readOnlyDisks: [],
          ttlMs: input.ttlMs,
          snapshot: save.info.snapshot,
          save: save.info.id,
          secrets: save.secrets,
          forkSwap:
            fork === "fork" && chosen.mode === "swap" ? memory : undefined,
        })
      })

    const vm = {
      create,
      list: (input: { readonly namespace?: string } = {}) =>
        Effect.sync(() =>
          [...live.values()]
            .filter(
              (entry) =>
                !entry.spare &&
                (input.namespace === undefined ||
                  entry.info.namespace === input.namespace),
            )
            .map((entry) => entry.info),
        ),
      get: (reference: string) =>
        Effect.map(findVm(reference), (entry) => entry.info),
      stats: (reference: string) =>
        Effect.gen(function* () {
          const entry = yield* findVm(reference)
          const sampled = yield* entry.backend.stats
          const stats: VmStats = {
            vm: entry.info.id,
            state: entry.info.state,
            cpus: sampled.cpus,
            memoryBytes: sampled.memoryBytes,
            diskBytes: sampled.diskBytes,
            diskAllocatedBytes: sampled.diskAllocatedBytes,
            network: entry.info.network.mode,
            agentConnected: sampled.agentConnected,
          }
          return stats
        }),
      pause: (reference: string, lease: Lease) =>
        Effect.gen(function* () {
          const entry = yield* held(reference, lease)
          if (entry.info.state === "paused") return entry.info
          yield* entry.backend.pause
          entry.info = { ...entry.info, state: "paused" }
          yield* recordVm(entry)
          return entry.info
        }),
      resume: (reference: string, lease: Lease) =>
        Effect.gen(function* () {
          const entry = yield* held(reference, lease)
          if (entry.info.state === "running") return entry.info
          yield* entry.backend.resume
          entry.info = { ...entry.info, state: "running" }
          yield* recordVm(entry)
          return entry.info
        }),
      network: (reference: string, lease: Lease, network: Network) =>
        Effect.gen(function* () {
          const entry = yield* held(reference, lease)
          const decoded = yield* decodeWith(NetworkSchema)(network, "network")
          if (entry.network.mode === "nat")
            return yield* Effect.fail(
              invalid(
                `${entry.info.id} is a snapshot build on nat and keeps it; begin the build with swap to use another network.`,
              ),
            )
          if (decoded.mode === "swap" && entry.swap === undefined)
            entry.swap = yield* openSwap(
              entry.info.id,
              decoded,
              renewTrust(entry),
              entry.scope,
            )
          yield* entry.backend.setNetwork(backendNetwork(entry.swap, decoded))
          if (decoded.mode === "swap" && entry.swap !== undefined)
            yield* installSwapTrust(entry, entry.swap.caCertificatePem)
          entry.network = decoded
          entry.info = { ...entry.info, network: redactNetwork(decoded) }
          yield* recordVm(entry)
          return entry.info
        }),
      save: (
        reference: string,
        lease: Lease,
        input: { readonly name?: string } = {},
      ) =>
        Effect.gen(function* () {
          const entry = yield* held(reference, lease)
          if (vmIsMacos(entry))
            return yield* Effect.fail(
              invalid("macOS VMs cannot be saved, restored or forked."),
            )
          if (entry.info.state !== "running")
            return yield* Effect.fail(
              invalid(`${entry.info.id} is paused; resume it before saving.`),
            )
          const network = entry.network
          if (network.mode === "nat")
            return yield* Effect.fail(
              invalid(
                `${entry.info.id} is a snapshot build on nat; commit it as a snapshot instead of saving it.`,
              ),
            )
          for (const folderEntry of entry.folders)
            yield* unmountFolder(entry, folderEntry)
          const saved = yield* entry.backend.save.pipe(
            Effect.ensuring(
              Effect.forEach(
                entry.folders,
                (folderEntry) =>
                  mountFolder(entry, folderEntry).pipe(Effect.ignore),
                {
                  discard: true,
                },
              ),
            ),
          )
          const id = newId("save")
          const info: SaveInfo = {
            id,
            name: input.name,
            namespace: entry.info.namespace,
            vm: entry.info.id,
            image: entry.info.image,
            snapshot: entry.info.snapshot,
            hypervisor: backend.hypervisor,
            cpus: entry.info.cpus,
            memoryMiB: entry.info.memoryMiB,
            diskGiB: entry.info.diskGiB,
            network: redactNetwork(network),
            bytes: saved.bytes,
            createdAt: isoOf(yield* Clock.currentTimeMillis),
          }
          const stored: StoredSave = {
            info,
            secrets: secretsOf(entry).map(
              ({ placeholder, site, paths, methods }) => ({
                placeholder,
                site,
                paths,
                methods,
              }),
            ),
            ...(networkHasCredentials(network) ? { credentialed: true } : {}),
            record: saved.record,
          }
          yield* writeState("saves", id, stored)
          saves.set(id, stored)
          saveMemory.set(id, {
            network,
            carried: entry.swap?.table.entries() ?? [],
            kept: entry.swap?.authority.kept(),
          })
          return info
        }),
      restore: (input: VmRestoreInput) =>
        Effect.gen(function* () {
          const decoded = yield* decodeWith(VmRestoreInputSchema)(
            input,
            "vm.restore",
          )
          const save = yield* keptSave(decoded.save)
          return yield* fromSave(save, decoded, "restore")
        }),
      fork: (input: VmForkInput) =>
        Effect.gen(function* () {
          const decoded = yield* decodeWith(VmForkInputSchema)(input, "vm.fork")
          const save = yield* keptSave(decoded.save)
          const forked: Array<VmLeased> = []
          for (let index = 0; index < decoded.count; index += 1)
            forked.push(
              yield* fromSave(
                save,
                {
                  namespace: decoded.namespace,
                  folders: decoded.folders,
                  ttlMs: decoded.ttlMs,
                  network: decoded.network,
                },
                "fork",
              ).pipe(
                Effect.onError(() =>
                  Effect.forEach(forked, (made) => {
                    const madeVm = live.get(made.vm.id)
                    return madeVm === undefined
                      ? Effect.void
                      : deleteLive(madeVm)
                  }),
                ),
              ),
            )
          return forked
        }),
      delete: (reference: string, lease: Lease) =>
        Effect.gen(function* () {
          const entry = yield* held(reference, lease, "remove")
          yield* deleteLive(entry)
        }),
    }

    const lease = {
      renew: (
        reference: string,
        current: Lease,
        input: { readonly expiresAtEpochMs: number },
      ) =>
        Effect.gen(function* () {
          const entry = yield* findVm(reference)
          return yield* whileLive(
            entry,
            Effect.gen(function* () {
              yield* requireLease(
                entry,
                yield* decodeWith(LeaseSchema)(current, "lease"),
              )
              const renewed = yield* entry.backend.renewLease(
                input.expiresAtEpochMs,
              )
              yield* recordVm(entry)
              return renewed
            }),
          )
        }),
      transfer: (reference: string, current: Lease) =>
        Effect.gen(function* () {
          const entry = yield* findVm(reference)
          return yield* whileLive(
            entry,
            Effect.gen(function* () {
              yield* requireLease(
                entry,
                yield* decodeWith(LeaseSchema)(current, "lease"),
              )
              const next = yield* entry.backend.transferLease(
                current.expiresAtEpochMs,
              )
              yield* recordVm(entry)
              return next
            }),
          )
        }),
    }

    const folderApi = {
      add: (reference: string, current: Lease, input: Folder) =>
        Effect.gen(function* () {
          const entry = yield* held(reference, current)
          return yield* addFolder(
            entry,
            yield* decodeWith(FolderSchema)(input, "folder"),
          )
        }),
      remove: (reference: string, current: Lease, guest: string) =>
        Effect.gen(function* () {
          const entry = yield* held(reference, current)
          yield* removeFolder(entry, guest)
        }),
      sync: (reference: string, current: Lease, guest: string) =>
        Effect.gen(function* () {
          const entry = yield* held(reference, current)
          const folderEntry = entry.folders.find(
            (candidate) => candidate.info.guest === guest,
          )
          if (folderEntry === undefined)
            return yield* Effect.fail(
              notFound(`${entry.info.id} has no folder at ${guest}.`),
            )
          if (folderEntry.info.mode === "disk" && !folderEntry.info.readOnly)
            yield* copyFolderOut(
              entry,
              folderEntry.guestSource,
              folderEntry.info.host,
            )
          return undefined
        }),
      list: (reference: string) =>
        Effect.map(findVm(reference), (entry) =>
          entry.folders.map((candidate) => candidate.info),
        ),
    }

    const snapshot = {
      begin: (input: SnapshotBeginInput) =>
        Effect.gen(function* () {
          const decoded = yield* decodeWith(SnapshotBeginInputSchema)(
            input,
            "snapshot.begin",
          )
          const stored = yield* findImage(decoded.image)
          if (imagePlatform(stored) === "macos")
            return yield* Effect.fail(
              invalid(
                "Setup snapshots are for Linux images; macOS VMs boot straight from their image.",
              ),
            )
          const made = yield* launch({
            image: stored,
            from: { kind: "image" },
            name: decoded.name,
            namespace: decoded.namespace ?? DEFAULT_NAMESPACE,
            cpus: decoded.cpus ?? DEFAULT_CPUS,
            memoryMiB: decoded.memoryMiB ?? DEFAULT_MEMORY_MIB,
            diskGiB:
              decoded.diskGiB ??
              Math.max(1, Math.ceil(stored.info.bytes / GIB)),
            network:
              decoded.network.mode === "nat"
                ? { mode: "nat" }
                : { mode: "swap", upstream: decoded.network.upstream },
            folders: [],
            readOnlyDisks: [],
            secrets: [],
            build: true,
          })
          const buildId = newId("build")
          builds.set(buildId, made.vm.id)
          const begun: SnapshotBegun = { ...made, buildId }
          return begun
        }),
      commit: (
        buildId: string,
        current: Lease,
        input: { readonly name?: string } = {},
      ) =>
        Effect.gen(function* () {
          const vmId = builds.get(buildId)
          if (vmId === undefined)
            return yield* Effect.fail(
              notFound(`visor knows no snapshot build ${buildId}.`),
            )
          const entry = yield* held(vmId, current)
          const exported = yield* entry.backend.snapshot
          const id = newId("snap")
          const info: SnapshotInfo = {
            id,
            ...(input.name === undefined
              ? entry.info.name === undefined
                ? {}
                : { name: entry.info.name }
              : { name: input.name }),
            namespace: entry.info.namespace,
            image: entry.info.image,
            hypervisor: backend.hypervisor,
            secrets: secretsOf(entry).map(
              ({ placeholder, site, paths, methods }) => ({
                placeholder,
                site,
                paths,
                methods,
              }),
            ),
            bytes: exported.bytes,
            createdAt: isoOf(yield* Clock.currentTimeMillis),
          }
          const stored: StoredSnapshot = { info, record: exported.record }
          yield* writeState("snapshots", id, stored)
          snapshots.set(id, stored)
          builds.delete(buildId)
          yield* deleteLive(entry)
          return info
        }),
      abort: (buildId: string, current: Lease) =>
        Effect.gen(function* () {
          const vmId = yield* Effect.fromNullishOr(builds.get(buildId)).pipe(
            Effect.mapError(() =>
              notFound(`visor knows no snapshot build ${buildId}.`),
            ),
          )
          const entry = yield* held(vmId, current)
          builds.delete(buildId)
          yield* deleteLive(entry)
        }),
      list: reconcile.pipe(
        Effect.map(() => [...snapshots.values()].map((stored) => stored.info)),
      ),
      remove: (reference: string) =>
        Effect.gen(function* () {
          const stored = yield* findSnapshot(reference)
          yield* reconcile
          const madeFrom = [...saves.values()].filter(
            (kept) => kept.info.snapshot === stored.info.id,
          )
          if (madeFrom.length > 0)
            yield* Effect.fail(
              conflict(
                `${madeFrom.map((kept) => kept.info.id).join(", ")} ${madeFrom.length === 1 ? "was" : "were"} saved from a VM of snapshot ${stored.info.id}; remove ${madeFrom.length === 1 ? "it" : "them"} first.`,
              ),
            )
          yield* backend.removeSave(stored.record)
          snapshots.delete(stored.info.id)
          lostSnapshots.delete(stored.info.id)
          yield* removeState("snapshots", stored.info.id)
        }),
    }

    const saveApi = {
      list: reconcile.pipe(
        Effect.map(() => [...saves.values()].map((stored) => stored.info)),
      ),
      remove: (reference: string) =>
        Effect.gen(function* () {
          const stored = yield* findSave(reference)
          yield* backend.removeSave(stored.record)
          saves.delete(stored.info.id)
          saveMemory.delete(stored.info.id)
          yield* removeState("saves", stored.info.id)
        }),
    }

    const spareKey = (input: {
      readonly image?: string | undefined
      readonly snapshot?: string | undefined
    }) =>
      input.snapshot !== undefined
        ? `snapshot:${input.snapshot}`
        : `image:${input.image ?? ""}`

    const makeSpare = (
      key: string,
      input: {
        readonly image?: string | undefined
        readonly snapshot?: string | undefined
      },
    ) =>
      Effect.gen(function* () {
        const made = yield* create({
          image: input.image,
          snapshot: input.snapshot,
          namespace: SPARE_NAMESPACE,
        })
        const entry = live.get(made.vm.id)
        if (entry !== undefined) entry.spare = true
        yield* removeState("vms", made.vm.id)
        yield* removeState("leases", made.vm.id)
        const waiting = spares.get(key) ?? []
        if (waiting.length >= (spareTargets.get(key) ?? 0)) {
          if (entry !== undefined) yield* deleteLive(entry)
          return
        }
        spares.set(key, [...waiting, made.vm.id])
      })

    const refill = (
      key: string,
      input: {
        readonly image?: string | undefined
        readonly snapshot?: string | undefined
      },
    ) =>
      Effect.gen(function* () {
        const target = spareTargets.get(key) ?? 0
        while ((spares.get(key)?.length ?? 0) < target)
          yield* makeSpare(key, input)
      })

    const spare = {
      keep: (input: SpareKeepInput) =>
        Effect.gen(function* () {
          const decoded = yield* decodeWith(SpareKeepInputSchema)(
            input,
            "spare.keep",
          )
          if (
            (decoded.image === undefined) ===
            (decoded.snapshot === undefined)
          )
            return yield* Effect.fail(
              invalid("Keep spares of one image or one snapshot."),
            )
          if (
            decoded.image !== undefined &&
            imagePlatform(yield* findImage(decoded.image)) === "macos"
          )
            return yield* Effect.fail(
              invalid(
                "Warm spares are for Linux images; macOS allows at most two running macOS VMs per Mac.",
              ),
            )
          const key = spareKey(decoded)
          spareTargets.set(key, decoded.count)
          yield* refill(key, decoded)
          const kept = spares.get(key) ?? []
          while (kept.length > decoded.count) {
            const extra = live.get(kept.pop() ?? "")
            if (extra !== undefined) yield* deleteLive(extra)
          }
          spares.set(key, kept)
          return { kept: kept.length }
        }),
      claim: (input: SpareClaimInput) =>
        Effect.gen(function* () {
          const decoded = yield* decodeWith(SpareClaimInputSchema)(
            input,
            "spare.claim",
          )
          const targetImage =
            decoded.image !== undefined
              ? yield* findImage(decoded.image)
              : decoded.snapshot === undefined
                ? yield* newestImage
                : undefined
          if (
            targetImage !== undefined &&
            imagePlatform(targetImage) === "macos"
          )
            return yield* Effect.fail(
              invalid(
                "Warm spares are for Linux images; macOS allows at most two running macOS VMs per Mac.",
              ),
            )
          const key = spareKey(decoded)
          const namespace = decoded.namespace ?? DEFAULT_NAMESPACE
          const waiting = spares.get(key) ?? []
          const claimedId = waiting.shift()
          spares.set(key, waiting)
          const found =
            claimedId === undefined ? undefined : live.get(claimedId)
          const entry = found?.info.state === "stopped" ? undefined : found
          if (entry === undefined)
            return yield* create({
              image: decoded.image,
              snapshot: decoded.snapshot,
              name: decoded.name,
              namespace,
            })
          yield* nameFree(namespace, decoded.name, () => {
            entry.spare = false
            entry.info = {
              ...entry.info,
              namespace,
              name: decoded.name ?? entry.info.name,
            }
          }).pipe(
            Effect.tapError(() =>
              Effect.sync(() => waiting.unshift(entry.info.id)),
            ),
          )
          yield* recordVm(entry)
          yield* refill(key, decoded).pipe(
            Effect.ignore,
            Effect.forkIn(visorScope),
          )
          const claimed: VmLeased = {
            vm: entry.info,
            lease: yield* entry.backend.lease,
          }
          return claimed
        }),
    }

    const secret = {
      add: (reference: string, current: Lease, input: SecretAddInput) =>
        Effect.gen(function* () {
          const entry = yield* held(reference, current)
          const decoded = yield* decodeWith(SecretAddInputSchema)(
            input,
            "secret.add",
          )
          if (entry.swap === undefined || entry.network.mode !== "swap")
            return yield* Effect.fail(
              invalid(
                `${entry.info.id} does not swap secrets: give it network swap first.`,
              ),
            )
          const prefix = entry.network.prefix ?? DEFAULT_PLACEHOLDER_PREFIX
          if (
            decoded.placeholder !== undefined &&
            !entry.pending.some(
              (pending) => pending.placeholder === decoded.placeholder,
            ) &&
            !new RegExp(`^${prefix}[0-9a-f]{32}$`, "u").test(
              decoded.placeholder,
            )
          )
            return yield* Effect.fail(
              invalid(
                `A placeholder of ${entry.info.id} is ${prefix} and 32 lowercase hex digits, as visor makes them, not ${decoded.placeholder}.`,
              ),
            )
          const scoped: Types.Mutable<SecretEntry> = {
            site: decoded.site,
            secret: Redacted.make(decoded.value),
          }
          if (decoded.paths !== undefined) scoped.paths = decoded.paths
          if (decoded.methods !== undefined) scoped.methods = decoded.methods
          const added = yield* entry.swap.table.add(scoped, decoded.placeholder)
          entry.pending = entry.pending.filter(
            (pending) => pending.placeholder !== added.placeholder,
          )
          return added
        }),
      remove: (reference: string, current: Lease, placeholder: string) =>
        Effect.gen(function* () {
          const entry = yield* held(reference, current)
          const removed = entry.swap?.table.remove(placeholder) ?? false
          const pendingBefore = entry.pending.length
          entry.pending = entry.pending.filter(
            (pending) => pending.placeholder !== placeholder,
          )
          if (!removed && pendingBefore === entry.pending.length)
            yield* Effect.fail(
              notFound(`${entry.info.id} holds no secret ${placeholder}.`),
            )
        }),
      list: (reference: string) => Effect.map(findVm(reference), secretsOf),
    }

    const exec = (reference: string, current: Lease, input: ExecInput) =>
      Effect.gen(function* () {
        const entry = yield* held(reference, current)
        const decoded = yield* decodeWith(ExecInputSchema)(input, "exec")
        return yield* execIn(entry, {
          argv: decoded.argv,
          env: decoded.env,
          cwd: decoded.cwd,
          stdin: decoded.stdin,
          timeoutMs: decoded.timeoutMs ?? PROCESS_DEADLINE_MS,
          imageDefaults: true,
        })
      })

    const spawn = (reference: string, current: Lease, input: SpawnInput) =>
      Effect.gen(function* () {
        const entry = yield* held(reference, current)
        const decoded = yield* decodeWith(SpawnInputSchema)(input, "spawn")
        const process = yield* startProcess(entry, {
          argv: decoded.argv,
          env: decoded.env,
          cwd: decoded.cwd,
          tty: decoded.tty,
          timeoutMs: PROCESS_DEADLINE_MS,
          imageDefaults: true,
        })
        return yield* exposeProcess(entry, process)
      })

    const attach = (reference: string, current: Lease, processId: string) =>
      Effect.gen(function* () {
        const entry = yield* held(reference, current)
        const fence = yield* entry.backend.agent.fence
        let frame = 0
        const identity = () => ({
          protocol: EXEC_PROCESS_PROTOCOL_VERSION,
          commandId: `${processId}:attach:${String(Date.now())}:${String(++frame)}`,
          leaseId: fence.leaseId,
          epoch: fence.epoch,
          processId,
        })
        const attached = yield* attachExecServerProcess(
          dialExecServerSocket(guestTarget(entry)),
          { ...identity(), action: "attach", stdoutOffset: 0, stderrOffset: 0 },
        )
        return yield* exposeProcess(entry, {
          processId,
          output: attached.output,
          write: attached.write,
          closeInput: attached.closeInput,
          resize: (columns, rows) =>
            processExchange(entry)({
              ...identity(),
              action: "resize",
              columns,
              rows,
            }).pipe(Effect.asVoid),
        })
      })

    const guestKind = (entry: LiveVm, guestPath: string) =>
      runInGuest(
        entry,
        shell(
          'if [ -d "$1" ]; then echo directory; elif [ -e "$1" ]; then echo file; else echo none; fi',
          guestPath,
        ),
      ).pipe(
        Effect.map((result) => new TextDecoder().decode(result.stdout).trim()),
      )

    const cp = {
      in: (reference: string, current: Lease, input: CopyInput) =>
        Effect.scoped(
          Effect.gen(function* () {
            const entry = yield* held(reference, current)
            const decoded = yield* decodeWith(CopyInputSchema)(input, "cp.in")
            const from = path.resolve(decoded.from)
            yield* fs
              .stat(from)
              .pipe(Effect.mapError(() => notFound(`${from} does not exist.`)))
            const tar = yield* hostCommand("tar", [
              ...hostTarFlags,
              "-C",
              path.dirname(from),
              "-cf",
              "-",
              path.basename(from),
            ])
            let bytes = 0
            const counted = tar.stdout.pipe(
              Stream.tap((chunk) =>
                Effect.sync(() => (bytes += chunk.byteLength)),
              ),
              Stream.mapError(failure("visor could not read the host files")),
            )
            const result = yield* execIn(entry, {
              argv: shell(
                'set -e; mkdir -p "$(dirname "$2")"; t=$(mktemp -d "$(dirname "$2")/.visor-cp.XXXXXX"); tar --no-same-owner -C "$t" -xf -; mv "$t/$1" "$2"; rmdir "$t"',
                path.basename(from),
                decoded.to,
              ),
              stdin: counted,
              timeoutMs: PROCESS_DEADLINE_MS,
            })
            const hostExit = yield* tar.exitCode.pipe(
              Effect.mapError(failure("tar failed")),
            )
            if (Number(hostExit) !== 0 || result.exitCode !== 0)
              return yield* Effect.fail(
                visorError({
                  code: "provider_unavailable",
                  message: `Copying ${from} into ${entry.info.id}:${decoded.to} failed: ${new TextDecoder().decode(result.stderr).trim()}`,
                }),
              )
            return { bytes }
          }),
        ),
      out: (reference: string, current: Lease, input: CopyInput) =>
        Effect.scoped(
          Effect.gen(function* () {
            const entry = yield* held(reference, current)
            const decoded = yield* decodeWith(CopyInputSchema)(input, "cp.out")
            const name = decoded.from.slice(decoded.from.lastIndexOf("/") + 1)
            if (name === "" || name === "." || name === "..")
              return yield* Effect.fail(
                invalid(
                  `cp.out copies a named file or folder, not ${decoded.from}; name what to copy.`,
                ),
              )
            if ((yield* guestKind(entry, decoded.from)) === "none")
              return yield* Effect.fail(
                notFound(`${entry.info.id}:${decoded.from} does not exist.`),
              )
            const to = path.resolve(decoded.to)
            const parent = path.dirname(to)
            yield* fs
              .makeDirectory(parent, { recursive: true })
              .pipe(Effect.mapError(failure(`visor could not make ${parent}`)))
            const staging = yield* fs
              .makeTempDirectoryScoped({
                directory: parent,
                prefix: ".visor-cp.",
              })
              .pipe(
                Effect.mapError(failure(`visor could not stage in ${parent}`)),
              )
            const process = yield* startProcess(entry, {
              argv: shell(
                'tar -C "$(dirname "$1")" -cf - "$(basename "$1")"',
                decoded.from,
              ),
              timeoutMs: PROCESS_DEADLINE_MS,
            })
            const exposed = yield* exposeProcess(entry, process)
            yield* exposed.closeStdin.pipe(Effect.ignore)
            let bytes = 0
            const tar = yield* hostCommand(
              "tar",
              ["-C", staging, "-xf", "-"],
              exposed.stdout.pipe(
                Stream.tap((chunk) =>
                  Effect.sync(() => (bytes += chunk.byteLength)),
                ),
              ),
            )
            const [exit, hostExit, stderr] = yield* Effect.all(
              [
                exposed.exit,
                tar.exitCode.pipe(Effect.mapError(failure("tar failed"))),
                collect(exposed.stderr),
                tar.stdout.pipe(Stream.runDrain, Effect.ignore),
              ],
              { concurrency: "unbounded" },
            )
            if (exit.exitCode !== 0 || Number(hostExit) !== 0)
              return yield* Effect.fail(
                visorError({
                  code: "provider_unavailable",
                  message: `Copying ${entry.info.id}:${decoded.from} out failed: ${new TextDecoder().decode(stderr).trim()}`,
                }),
              )
            const existing = yield* fs.stat(to).pipe(Effect.option)
            const target =
              existing._tag === "Some" && existing.value.type === "Directory"
                ? path.join(to, name)
                : to
            yield* fs
              .rename(path.join(staging, name), target)
              .pipe(Effect.mapError(failure(`visor could not place ${target}`)))
            return { bytes }
          }),
        ),
    }

    const survey = (reference: string, current: Lease, guestPath: string) =>
      Effect.gen(function* () {
        const entry = yield* held(reference, current)
        const macos = vmIsMacos(entry)
        const result = yield* requireGuest(
          entry,
          `survey ${guestPath}`,
          shell(
            macos
              ? `find -H "$1" -xdev -exec stat -f '%HT\t%z\t%Mp%Lp\t%m\t%N' {} + | head -n ${String(SURVEY_MOST_ENTRIES)}`
              : `find "$1" -xdev -printf '%y\\t%s\\t%m\\t%T@\\t%p\\n' | head -n ${String(SURVEY_MOST_ENTRIES)}`,
            guestPath,
          ),
        )
        const kinds = new Map<string, SurveyEntry["type"]>([
          ["f", "file"],
          ["d", "directory"],
          ["l", "symlink"],
          ["Regular File", "file"],
          ["Directory", "directory"],
          ["Symbolic Link", "symlink"],
        ])
        return new TextDecoder()
          .decode(result.stdout)
          .split("\n")
          .filter((line) => line.length > 0)
          .flatMap((line): ReadonlyArray<SurveyEntry> => {
            const [kind, size, mode, modified, ...rest] = line.split("\t")
            if (
              kind === undefined ||
              size === undefined ||
              mode === undefined ||
              modified === undefined
            )
              return []
            return [
              {
                path: rest.join("\t"),
                type: kinds.get(kind) ?? "other",
                bytes: Number(size),
                mode: Number.parseInt(mode, 8),
                modifiedAt: isoOf(Math.round(Number(modified) * 1_000)),
              },
            ]
          })
      })

    const port = {
      forward: (reference: string, current: Lease, input: PortForwardInput) =>
        Effect.gen(function* () {
          const entry = yield* held(reference, current)
          const decoded = yield* decodeWith(PortForwardInputSchema)(
            input,
            "port.forward",
          )
          const fence = yield* entry.backend.agent.fence
          let command = 0
          const relay = yield* makeExecPortRelay({
            fence,
            commandId: () =>
              Effect.sync(
                () =>
                  `port:${entry.info.id}:${String(Date.now())}:${String(++command)}`,
              ),
            exchange: (request) =>
              exchangeExecServer(guestTarget(entry), request).pipe(
                Effect.flatMap((value) =>
                  Schema.decodeUnknownEffect(Schema.Json)(value),
                ),
                Effect.mapError(
                  failure("The guest did not answer a port call"),
                ),
              ),
          })
          const runConnection = Effect.runForkWith(
            yield* Effect.context<Scope.Scope>(),
          )
          const server = yield* Effect.acquireRelease(
            Effect.callback<Net.Server, VisorError>((resume) => {
              const listening = Net.createServer((socket) => {
                socket.pause()
                runConnection(
                  Effect.scoped(
                    Effect.gen(function* () {
                      const dialed = yield* relay.connect(decoded.guestPort)
                      if (dialed.kind !== "open") {
                        socket.destroy()
                        return
                      }
                      const connection = dialed.connection
                      const closed = yield* Deferred.make<void>()
                      socket.on("close", () =>
                        Deferred.doneUnsafe(closed, Effect.void),
                      )
                      socket.on("error", () => socket.destroy())
                      socket.on("data", (chunk: Buffer) => {
                        socket.pause()
                        runConnection(
                          connection.write(new Uint8Array(chunk)).pipe(
                            Effect.ensuring(Effect.sync(() => socket.resume())),
                            Effect.catch(() =>
                              Effect.sync(() => socket.destroy()),
                            ),
                          ),
                        )
                      })
                      socket.on("end", () => {
                        runConnection(connection.end.pipe(Effect.ignore))
                      })
                      socket.resume()
                      yield* Effect.gen(function* () {
                        for (;;) {
                          const chunk = yield* connection.read
                          if (chunk === null) {
                            socket.end()
                            return
                          }
                          socket.write(chunk)
                        }
                      }).pipe(
                        Effect.catch(() => Effect.sync(() => socket.destroy())),
                        Effect.raceFirst(Deferred.await(closed)),
                      )
                    }),
                  ).pipe(
                    Effect.catch(() => Effect.sync(() => socket.destroy())),
                  ),
                )
              })
              listening.once("error", (cause) =>
                resume(
                  Effect.fail(
                    failure("visor could not listen for the forwarded port")(
                      cause,
                    ),
                  ),
                ),
              )
              listening.listen(decoded.hostPort ?? 0, "127.0.0.1", () =>
                resume(Effect.succeed(listening)),
              )
            }),
            (listening) => Effect.sync(() => listening.close()),
          )
          const address = server.address()
          return {
            address:
              typeof address === "object" && address !== null
                ? `127.0.0.1:${String(address.port)}`
                : String(address),
          }
        }),
    }

    yield* Effect.addFinalizer(() =>
      Effect.forEach([...live.values()], deleteLive, { discard: true }),
    )

    return {
      home,
      hypervisor: backend.hypervisor,
      host,
      image,
      vm,
      lease,
      folder: folderApi,
      snapshot,
      save: saveApi,
      spare,
      secret,
      exec,
      spawn,
      attach,
      cp,
      survey,
      port,
    }
  })

export type Visor = Effect.Success<ReturnType<typeof makeVisor>>
