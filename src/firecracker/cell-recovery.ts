import { Effect, FileSystem, Option, Path, Schema } from "effect"
import {
  type CellCustodianHostApi,
  type CellCustodianReference,
} from "#visor/firecracker/cell-custodian"
import {
  encodeLinuxCellRef,
  type LinuxHostKernelApi,
} from "#visor/firecracker/linux-host-adapter"
import {
  FirecrackerPrivilegedBrokerError,
  type FirecrackerBrokerConfiguration,
} from "#visor/firecracker/protocol"

const FIRECRACKER_WORKER_RECORD_SCHEMA_VERSION =
  "visor.firecracker-worker-record.v1"
const FIRECRACKER_WORKER_RECORD_DIRECTORY = "workers"
const FIRECRACKER_WORKER_RECORD_NAME = /^[1-9][0-9]{0,9}\.json$/u
const FIRECRACKER_WORKER_RECORD_MAX_BYTES = 4096
const LINUX_BOOT_ID_PATH = "/proc/sys/kernel/random/boot_id"
const cellNamePattern = (namespacePrefix: string) =>
  new RegExp(`^${namespacePrefix}[A-Za-z0-9_-]{1,248}$`, "u")

const FirecrackerWorkerRecordSchema = Schema.Struct({
  bootId: Schema.NonEmptyString,
  pid: Schema.Int.check(Schema.isGreaterThan(0)),
  startTime: Schema.NonEmptyString,
})

type FirecrackerWorkerRecord = typeof FirecrackerWorkerRecordSchema.Type

const refused = (code: string) =>
  new FirecrackerPrivilegedBrokerError({
    code,
    message: "Owned Firecracker restart recovery was refused.",
  })

const processOf = (pid: number) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const stat = yield* fs.readFileString(`/proc/${String(pid)}/stat`)
    const fields = stat.slice(stat.lastIndexOf(")") + 2).split(" ")
    return {
      record: {
        schemaVersion: FIRECRACKER_WORKER_RECORD_SCHEMA_VERSION,
        bootId: (yield* fs.readFileString(LINUX_BOOT_ID_PATH)).trim(),
        pid,
        startTime: fields[19] ?? "",
      },
      exited: fields[0] === "Z" || fields[0] === "X",
    }
  })

const workerRunning = (record: FirecrackerWorkerRecord) =>
  processOf(record.pid).pipe(
    Effect.map(
      (current) =>
        !current.exited &&
        current.record.bootId === record.bootId &&
        current.record.startTime === record.startTime,
    ),
    Effect.orElseSucceed(() => false),
  )

const readWorkerRecord = (file: string) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const info = yield* fs.stat(file)
    if (
      info.type !== "File" ||
      Option.getOrUndefined(info.uid) !== 0 ||
      Number(info.size) > FIRECRACKER_WORKER_RECORD_MAX_BYTES
    )
      return Option.none<FirecrackerWorkerRecord>()
    return yield* fs
      .readFileString(file)
      .pipe(
        Effect.flatMap(
          Schema.decodeUnknownEffect(
            Schema.fromJsonString(FirecrackerWorkerRecordSchema),
          ),
        ),
        Effect.option,
      )
  }).pipe(Effect.orElseSucceed(() => Option.none<FirecrackerWorkerRecord>()))

export const recordFirecrackerWorker = (
  config: FirecrackerBrokerConfiguration,
) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const directory = path.join(
      path.dirname(config.locator.socketPath),
      FIRECRACKER_WORKER_RECORD_DIRECTORY,
    )
    yield* fs.makeDirectory(directory, { recursive: true, mode: 0o700 })
    yield* fs.chmod(directory, 0o700)
    const info = yield* fs.stat(directory)
    if (
      (yield* fs.realPath(directory)) !== directory ||
      info.type !== "Directory" ||
      Option.getOrUndefined(info.uid) !== 0
    )
      return yield* Effect.fail(refused("worker_record_authority"))
    const own = (yield* processOf(process.pid)).record
    const running: Array<FirecrackerWorkerRecord> = []
    let unreadable = 0
    for (const name of yield* fs.readDirectory(directory)) {
      if (
        !FIRECRACKER_WORKER_RECORD_NAME.test(name) ||
        name === `${String(own.pid)}.json`
      )
        continue
      const file = path.join(directory, name)
      const record = yield* readWorkerRecord(file)
      if (Option.isNone(record)) unreadable += 1
      else if (yield* workerRunning(record.value)) running.push(record.value)
      else yield* fs.remove(file, { force: true })
    }
    const file = path.join(directory, `${String(own.pid)}.json`)
    const staged = path.join(directory, `.${String(own.pid)}.staged`)
    yield* fs.writeFileString(staged, `${JSON.stringify(own)}\n`, {
      mode: 0o600,
    })
    yield* fs.chmod(staged, 0o600)
    yield* fs.rename(staged, file)
    yield* Effect.addFinalizer(() =>
      fs.remove(file, { force: true }).pipe(Effect.ignore),
    )
    return {
      running: running.map((record) => record.pid),
      unreadable,
      stopped:
        unreadable > 0
          ? Effect.succeed(false)
          : Effect.forEach(running, workerRunning).pipe(
              Effect.map((states) => !states.includes(true)),
            ),
    }
  })

export const scanFirecrackerUnsettledCells = (
  config: FirecrackerBrokerConfiguration,
) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const names = new Set<string>()
    for (const root of [config.host.cgroupRoot, config.host.jailRootBase]) {
      if (!(yield* fs.exists(root))) continue
      for (const name of yield* fs.readDirectory(root)) {
        if ((yield* fs.stat(path.join(root, name))).type === "Directory")
          names.add(name)
      }
    }
    if (yield* fs.exists(config.host.networkNamespaceRoot)) {
      for (const name of yield* fs.readDirectory(
        config.host.networkNamespaceRoot,
      ))
        if (name.startsWith(config.kernel.namespacePrefix)) names.add(name)
    }
    if (names.size > 128)
      return yield* Effect.fail(refused("unsettled_cell_inventory_limit"))
    return names
  })

export const settleFirecrackerCell = (
  config: FirecrackerBrokerConfiguration,
  name: string,
  host: CellCustodianHostApi,
  kernel: LinuxHostKernelApi,
) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    if (!cellNamePattern(config.kernel.namespacePrefix).test(name))
      return yield* Effect.fail(refused("recovery_cell_name"))
    const cgroup = path.join(config.host.cgroupRoot, name)
    const jail = path.join(config.host.jailRootBase, name)
    const namespace = path.join(config.host.networkNamespaceRoot, name)
    for (const root of [
      config.host.cgroupRoot,
      config.host.jailRootBase,
      config.host.networkNamespaceRoot,
    ]) {
      if (!(yield* fs.exists(root))) continue
      const info = yield* fs.stat(root)
      if (
        (yield* fs.realPath(root)) !== root ||
        info.type !== "Directory" ||
        Option.getOrUndefined(info.uid) !== 0 ||
        (info.mode & 0o022) !== 0
      )
        return yield* Effect.fail(refused("recovery_root_authority"))
    }
    for (const target of [cgroup, jail, namespace]) {
      if ((yield* fs.exists(target)) && (yield* fs.realPath(target)) !== target)
        return yield* Effect.fail(refused("recovery_path_changed"))
    }
    if (yield* fs.exists(cgroup)) {
      yield* host.killCgroup({ handle: cgroup })
      yield* host.awaitCgroupEmpty({
        cgroup: { handle: cgroup },
        timeoutMs: config.vms.cleanupTimeoutMs,
      })
      yield* kernel.removeCgroup(cgroup)
    }
    if (yield* fs.exists(namespace)) yield* kernel.removeNetworkNamespace(name)
    if (yield* fs.exists(jail)) yield* fs.remove(jail, { recursive: true })
    for (const target of [cgroup, jail, namespace]) {
      if (yield* fs.exists(target))
        return yield* Effect.fail(refused("recovery_cleanup_incomplete"))
    }
    return name
  }).pipe(
    Effect.mapError((error) =>
      error instanceof FirecrackerPrivilegedBrokerError
        ? error
        : refused("recovery_cleanup_failed"),
    ),
  )

export const recoverFirecrackerOwnedCell = (
  config: FirecrackerBrokerConfiguration,
  reference: CellCustodianReference,
  host: CellCustodianHostApi,
  kernel: LinuxHostKernelApi,
) =>
  settleFirecrackerCell(
    config,
    `${config.kernel.namespacePrefix}${encodeLinuxCellRef(
      `${reference.placeId}:g${reference.generation}:f${reference.fence}`,
    )}`,
    host,
    kernel,
  )
