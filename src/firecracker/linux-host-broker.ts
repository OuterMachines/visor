import type { LinuxHostKernelApi } from "#visor/firecracker/linux-host-adapter"
import { Duration, Effect, Option, Schema } from "effect"
import { FileSystem } from "effect/FileSystem"
import { Path } from "effect/Path"
import {
  CellCustodianHostError,
  type CellCustodianApi,
} from "#visor/firecracker/cell-custodian"
import {
  FirecrackerHostBrokerError,
  FirecrackerSliceSampleSchema,
  FirecrackerVmmResponseSchema,
  type FirecrackerHostBrokerApi,
  type FirecrackerJsonValue,
  type FirecrackerOwnedCellContext,
  type FirecrackerOwnedOperation,
} from "#visor/firecracker/host-broker"
import { strictBoundaryDecodeOptions } from "#visor/firecracker/schema-boundary"
import { copyFileSparse } from "#visor/firecracker/sparse-copy"
import {
  FIRECRACKER_FOLDER_SLOTS,
  firecrackerFolderSlotJailPath,
} from "#visor/firecracker/folder-disk-layout"
import { constants } from "node:fs"
import { copyFile } from "node:fs/promises"

const FIRECRACKER_GUEST_SOCKET_PATH = "/run/guest.vsock"

interface LinuxOwnedJail {
  readonly chroot: string
  readonly apiSocket: string
  readonly uid: number
  readonly gid: number
}

const refused = (operation: string) =>
  new CellCustodianHostError({
    code: "host_operation_failed",
    operation,
    message: "Owned Linux cell operation failed validation or execution.",
  })
const readBoundedResponse = (response: Response) =>
  Effect.gen(function* () {
    if (response.body === null) return ""
    if (Number(response.headers.get("content-length")) > 65_536)
      return yield* Effect.fail(refused("vmm_response"))
    return yield* Effect.acquireUseRelease(
      Effect.sync(() => response.body!.getReader()),
      (reader) =>
        Effect.gen(function* () {
          const chunks: Array<Uint8Array> = []
          let size = 0
          for (;;) {
            const chunk = yield* Effect.tryPromise({
              try: () => reader.read(),
              catch: () => refused("vmm_response"),
            })
            if (chunk.done) break
            size += chunk.value.byteLength
            if (size > 65_536)
              return yield* Effect.fail(refused("vmm_response"))
            chunks.push(chunk.value)
          }
          const bytes = new Uint8Array(size)
          let offset = 0
          for (const chunk of chunks) {
            bytes.set(chunk, offset)
            offset += chunk.byteLength
          }
          return new TextDecoder().decode(bytes)
        }),
      (reader) =>
        Effect.tryPromise({
          try: () => reader.cancel(),
          catch: () => refused("vmm_response"),
        }).pipe(Effect.ignore),
    )
  })

const jsonDecode = Schema.decodeUnknownEffect(
  Schema.fromJsonString(Schema.Json),
)

export const makeLinuxOwnedCellOperations = (
  prepareGuestInterface: LinuxHostKernelApi["prepareGuestInterface"],
  snapshotRoot: string,
  folderImageRoot: string,
) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem
    const path = yield* Path
    const fail = (operation = "owned_operation") =>
      Effect.fail(refused(operation))
    const cloneOnly = (source: string, target: string) =>
      Effect.tryPromise({
        try: () => copyFile(source, target, constants.COPYFILE_FICLONE_FORCE),
        catch: () => refused("folder_disk_clone"),
      })
    const jailPath = (
      jail: LinuxOwnedJail,
      claim: string,
      createParent: boolean,
    ) =>
      Effect.gen(function* () {
        if (
          !claim.startsWith("/") ||
          claim.includes("\0") ||
          claim.split("/").some((part) => part === ".." || part === ".") ||
          claim === "/"
        )
          return yield* fail()
        const target = path.join(jail.chroot, claim.slice(1))
        if (!target.startsWith(`${jail.chroot}/`)) return yield* fail()
        const components = path
          .relative(jail.chroot, path.dirname(target))
          .split("/")
          .filter(Boolean)
        let parent = jail.chroot
        let parentExists = true
        if ((yield* fs.realPath(parent)) !== parent) return yield* fail()
        for (const component of components) {
          const present: boolean =
            parentExists &&
            (yield* fs.readDirectory(parent)).includes(component)
          parent = path.join(parent, component)
          if (!present && createParent) {
            yield* fs.makeDirectory(parent)
            yield* fs.chown(parent, jail.uid, jail.gid)
          }
          parentExists = present || createParent
          if (parentExists && (yield* fs.realPath(parent)) !== parent)
            return yield* fail()
        }
        if (
          parentExists &&
          (yield* fs.readDirectory(parent)).includes(path.basename(target)) &&
          (yield* fs.realPath(target)) !== target
        )
          return yield* fail()
        return target
      })
    const perform = (
      jail: LinuxOwnedJail,
      context: FirecrackerOwnedCellContext,
      command: FirecrackerOwnedOperation,
    ): Effect.Effect<FirecrackerJsonValue, CellCustodianHostError> =>
      Effect.gen(function* () {
        switch (command.operation) {
          case "dial_target": {
            const listed = yield* fs.readFileString(
              path.join(context.cgroup, "cgroup.procs"),
            )
            const named = yield* Effect.forEach(
              listed.split(/\s+/u).filter(Boolean),
              (pid) =>
                fs.readFileString(`/proc/${pid}/comm`).pipe(
                  Effect.map((comm) =>
                    comm.trim() === "firecracker" ? Number(pid) : undefined,
                  ),
                  Effect.orElseSucceed(() => undefined),
                ),
            )
            const vmProcessId = named.find((pid) => pid !== undefined)
            if (vmProcessId === undefined) return yield* fail()
            return {
              socketPath: yield* jailPath(
                jail,
                FIRECRACKER_GUEST_SOCKET_PATH,
                true,
              ),
              vmProcessId,
            }
          }
          case "vmm": {
            if (context.apiSocket !== jail.apiSocket) return yield* fail()
            if (
              !new RegExp(
                "^/(?:machine-config|boot-source|vsock|actions|vm|snapshot/(?:create|load)|drives/[A-Za-z0-9_-]+|network-interfaces/[A-Za-z0-9_-]+)$",
                "u",
              ).test(command.call.path)
            )
              return yield* fail()
            const body = command.call.body
            if (
              command.call.path === "/vsock" &&
              (!Schema.is(Schema.JsonObject)(body) ||
                body.uds_path !== FIRECRACKER_GUEST_SOCKET_PATH)
            )
              return yield* fail()
            if (command.call.path.startsWith("/network-interfaces/")) {
              if (
                !Schema.is(Schema.JsonObject)(body) ||
                body.host_dev_name !== "tap0"
              )
                return yield* fail()
              yield* prepareGuestInterface(context.networkNamespace, jail.uid)
            }
            if (command.call.path === "/snapshot/load")
              yield* prepareGuestInterface(context.networkNamespace, jail.uid)
            if (Schema.is(Schema.JsonObject)(body)) {
              for (const key of [
                "initrd_path",
                "kernel_image_path",
                "path_on_host",
                "uds_path",
                "snapshot_path",
                "mem_file_path",
              ]) {
                const claim = body[key]
                if (typeof claim === "string")
                  yield* jailPath(jail, claim, key === "uds_path")
              }
              const backend = body.mem_backend
              if (
                Schema.is(Schema.JsonObject)(backend) &&
                typeof backend.backend_path === "string"
              )
                yield* jailPath(jail, backend.backend_path, false)
              else if (backend !== undefined) return yield* fail()
            }
            const response = yield* Effect.tryPromise({
              try: (signal) =>
                fetch(`http://localhost${command.call.path}`, {
                  unix: jail.apiSocket,
                  method: command.call.method,
                  body: body === null ? undefined : JSON.stringify(body),
                  headers: { "Content-Type": "application/json" },
                  signal,
                }),
              catch: () => refused("vmm"),
            })
            const text = yield* readBoundedResponse(response)
            return yield* Schema.decodeUnknownEffect(Schema.Json)({
              status: response.status,
              body: text.length === 0 ? null : yield* jsonDecode(text),
            })
          }
          case "export_machine": {
            const directory = path.resolve(command.directory)
            if (
              path.dirname(directory) !== snapshotRoot ||
              !path.basename(directory).startsWith(".staging-")
            )
              return yield* fail()
            const files =
              command.part === "disk"
                ? (["disk.ext4"] as const)
                : (["machine.snap", "machine.mem"] as const)
            for (const name of files) {
              const source = yield* jailPath(jail, `/${name}`, false)
              yield* copyFileSparse(source, path.join(directory, name)).pipe(
                Effect.provideService(FileSystem, fs),
              )
              if (command.part === "state")
                yield* fs.remove(source, { force: true })
            }
            return { exported: true }
          }
          case "folder_disk_place": {
            if (command.slot > FIRECRACKER_FOLDER_SLOTS) return yield* fail()
            const target = yield* jailPath(
              jail,
              firecrackerFolderSlotJailPath(command.slot),
              false,
            )
            const next = `${target}.next`
            yield* fs.remove(next, { force: true })
            if (command.source === null)
              yield* fs.writeFile(next, new Uint8Array(0), { mode: 0o600 })
            else {
              const source = path.resolve(command.source)
              if (
                path.dirname(path.dirname(path.dirname(source))) !==
                  folderImageRoot ||
                !source.endsWith(".ext4") ||
                (yield* fs.realPath(source)) !== source ||
                (yield* fs.stat(source)).type !== "File"
              )
                return yield* fail()
              yield* cloneOnly(source, next)
            }
            const size = Number((yield* fs.stat(next)).size)
            if (size < command.bytes) yield* fs.truncate(next, command.bytes)
            yield* fs.chmod(next, 0o600)
            yield* fs.chown(next, jail.uid, jail.gid)
            yield* fs.rename(next, target)
            const placed = yield* fs.stat(target)
            return {
              serial: [
                String(placed.dev),
                String(Option.getOrElse(placed.rdev, () => 0)),
                String(Option.getOrElse(placed.ino, () => 0)),
              ]
                .join("")
                .slice(0, 20),
            }
          }
          case "folder_disk_export": {
            const directory = path.resolve(command.directory)
            if (
              command.slot > FIRECRACKER_FOLDER_SLOTS ||
              path.dirname(directory) !== folderImageRoot ||
              !path.basename(directory).startsWith(".staging-")
            )
              return yield* fail()
            const source = yield* jailPath(
              jail,
              firecrackerFolderSlotJailPath(command.slot),
              false,
            )
            yield* Effect.scoped(
              fs
                .open(source, { flag: "r" })
                .pipe(Effect.flatMap((file) => file.sync)),
            )
            yield* cloneOnly(source, path.join(directory, "disk.ext4"))
            return { exported: true }
          }
          case "sample": {
            const memory = yield* fs.readFileString(
              path.join(context.cgroup, "memory.current"),
            )
            const cpu = yield* fs.readFileString(
              path.join(context.cgroup, "cpu.stat"),
            )
            const pids = yield* fs.readFileString(
              path.join(context.cgroup, "pids.current"),
            )
            const usage = cpu
              .split("\n")
              .find((line) => line.startsWith("usage_usec "))
              ?.split(" ")[1]
            return yield* Schema.decodeUnknownEffect(
              FirecrackerSliceSampleSchema,
            )({
              rssBytes: Number(memory.trim()),
              cpuTimeMs: Math.floor(Number(usage) / 1000),
              processCount: Number(pids.trim()),
            })
          }
        }
        return yield* fail()
      }).pipe(
        Effect.scoped,
        Effect.timeout(
          Duration.millis(
            command.operation === "export_machine" ||
              (command.operation === "vmm" &&
                command.call.path.startsWith("/snapshot/"))
              ? 600_000
              : 30_000,
          ),
        ),
        Effect.mapError((cause) =>
          cause instanceof CellCustodianHostError
            ? cause
            : new CellCustodianHostError({
                code: "host_operation_failed",
                operation: command.operation,
                message:
                  "Owned Linux cell operation failed validation or execution.",
                cause,
              }),
        ),
      )
    return perform
  })

export const makeFirecrackerHostBroker = (
  custodian: CellCustodianApi,
  dependencies: Pick<FirecrackerHostBrokerApi, "network">,
): FirecrackerHostBrokerApi => {
  const execute = (
    target: Parameters<FirecrackerHostBrokerApi["slice"]["sample"]>[0],
    command: FirecrackerOwnedOperation,
  ) =>
    custodian.executeHostOperation({ target, command }).pipe(
      Effect.mapError(
        (error) =>
          new FirecrackerHostBrokerError({
            code: "api_refused",
            operation: command.operation,
            message: error.message,
          }),
      ),
    )
  const decode =
    <A>(schema: Schema.Codec<A, A>) =>
    (value: FirecrackerJsonValue) =>
      Schema.decodeUnknownEffect(
        schema,
        strictBoundaryDecodeOptions,
      )(value).pipe(
        Effect.mapError(
          () =>
            new FirecrackerHostBrokerError({
              code: "schema_refused",
              operation: "decode_result",
              message: "Owned host operation returned an invalid result.",
            }),
        ),
      )
  return {
    ...dependencies,
    vmm: {
      call: (target, call) =>
        execute(target, { operation: "vmm", call }).pipe(
          Effect.flatMap(decode(FirecrackerVmmResponseSchema)),
        ),
    },
    slice: {
      sample: (target) =>
        execute(target, { operation: "sample" }).pipe(
          Effect.flatMap(decode(FirecrackerSliceSampleSchema)),
        ),
    },
  }
}
