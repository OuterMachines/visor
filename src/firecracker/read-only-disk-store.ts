import {
  planReadOnlyDiskImage,
  writeReadOnlyDiskImage,
} from "#visor/disk/read-only-disk"
import { streamingHashLayer } from "#visor/shared/streaming-hash"
import { CryptoHasher } from "bun"
import {
  Clock,
  Effect,
  FileSystem,
  Option,
  Path,
  Result,
  Semaphore,
} from "effect"
import { ChildProcessSpawner } from "effect/process"
import { copyCallerFile } from "#visor/firecracker/caller-file"
import { FirecrackerPrivilegedBrokerError } from "#visor/firecracker/protocol"
import * as Hex from "effect/encoding/Hex"
export { firecrackerReadOnlyDiskRoot } from "#visor/firecracker/read-only-disk-layout"
import {
  fileIdentityAcrossLinksOf,
  readVerifiedDigests,
  writeVerifiedDigests,
} from "#visor/firecracker/verified-digests"
import {
  hashManagedGuestFile,
  type ManagedGuestAgentDisk,
} from "#visor/firecracker/guest-image"

const FIRECRACKER_READ_ONLY_DISK_KEEP = 4

const VERIFIED_FILE = "verified.json"
const MAXIMUM_FILE_BYTES = 1_073_741_824
const READ_DEADLINE_MINUTES = 2

export type FirecrackerAgentFile = {
  readonly path: string
  readonly sha256: string
  readonly bytes: number
}

export type FirecrackerAgentFiles = {
  readonly runtime: FirecrackerAgentFile
  readonly execServer: FirecrackerAgentFile
}

export const namedFirecrackerAgentFiles = (named: {
  readonly runtimeSha256: string
  readonly execServerSha256: string
  readonly agentFiles: {
    readonly runtime: { readonly path: string; readonly bytes: number }
    readonly execServer: { readonly path: string; readonly bytes: number }
  }
}): FirecrackerAgentFiles => ({
  runtime: {
    path: named.agentFiles.runtime.path,
    sha256: named.runtimeSha256,
    bytes: named.agentFiles.runtime.bytes,
  },
  execServer: {
    path: named.agentFiles.execServer.path,
    sha256: named.execServerSha256,
    bytes: named.agentFiles.execServer.bytes,
  },
})

const refused = (code: string, message: string) =>
  new FirecrackerPrivilegedBrokerError({ code, message })

const keyOf = (layout: ManagedGuestAgentDisk, files: FirecrackerAgentFiles) =>
  new CryptoHasher("sha256")
    .update(
      JSON.stringify({
        schemaVersion: "visor.firecracker-agent-disk.v1",
        layout,
        runtime:
          layout.runtimeFolder === undefined ? null : files.runtime.sha256,
        execServer: files.execServer.sha256,
      }),
    )
    .digest("hex")

const foldersOf = (filePath: string) =>
  filePath
    .split("/")
    .slice(0, -1)
    .map((_, index, parts) => parts.slice(0, index + 1).join("/"))

const diskEntries = (
  layout: ManagedGuestAgentDisk,
  files: FirecrackerAgentFiles,
) => {
  const runtimePath =
    layout.runtimeFolder === undefined
      ? undefined
      : `${layout.runtimeFolder}/${files.runtime.sha256.replace(/^sha256:/u, "")}`
  const folders = [
    ...new Set([
      ...foldersOf(layout.agentPath),
      ...(runtimePath === undefined ? [] : foldersOf(runtimePath)),
    ]),
  ]
  return [
    ...folders.map((folder) => ({
      kind: "directory" as const,
      path: folder,
      mode: 0o755,
    })),
    {
      kind: "file" as const,
      path: layout.agentPath,
      mode: 0o755,
      byteLength: files.execServer.bytes,
      contentDigest: files.execServer.sha256,
    },
    ...(runtimePath === undefined
      ? []
      : [
          {
            kind: "file" as const,
            path: runtimePath,
            mode: 0o755,
            byteLength: files.runtime.bytes,
            contentDigest: files.runtime.sha256,
          },
        ]),
  ]
}

export const makeFirecrackerReadOnlyDiskStore = (input: {
  readonly root: string
  readonly callerUid: number
  readonly layout: ManagedGuestAgentDisk
}) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const spawner = yield* ChildProcessSpawner.ChildProcessSpawner
    const gate = yield* Semaphore.make(1)
    yield* fs.makeDirectory(input.root, { recursive: true, mode: 0o700 })
    yield* fs.chmod(input.root, 0o700)
    for (const name of yield* fs.readDirectory(input.root))
      if (name.startsWith(".staging-"))
        yield* fs.remove(path.join(input.root, name), {
          recursive: true,
          force: true,
        })
    const recordPath = path.join(input.root, VERIFIED_FILE)
    const storedPath = (key: string) => path.join(input.root, `${key}.ext4`)

    const discard = (target: string) =>
      fs.remove(target, { force: true }).pipe(Effect.as(Option.none<string>()))

    const held = (key: string) =>
      Effect.gen(function* () {
        const target = storedPath(key)
        const info = yield* fs.stat(target).pipe(Effect.option)
        const record = (yield* readVerifiedDigests(recordPath))[`${key}.ext4`]
        if (
          Option.isNone(info) ||
          info.value.type !== "File" ||
          Option.getOrUndefined(info.value.uid) !== process.getuid?.() ||
          record === undefined
        )
          return yield* discard(target)
        const identity = yield* fileIdentityAcrossLinksOf(target)
        if (Option.isSome(identity) && identity.value === record.identity)
          return Option.some(target)
        const content = yield* hashManagedGuestFile(
          target,
          Number(info.value.size),
        ).pipe(Effect.provideService(FileSystem.FileSystem, fs), Effect.option)
        const now = yield* fileIdentityAcrossLinksOf(target)
        if (
          Option.isNone(content) ||
          content.value.sha256 !== record.sha256 ||
          Option.isNone(now)
        )
          return yield* discard(target)
        yield* writeVerifiedDigests(recordPath, {
          ...(yield* readVerifiedDigests(recordPath)),
          [`${key}.ext4`]: { identity: now.value, sha256: record.sha256 },
        })
        return Option.some(target)
      })

    const copyIn = (file: FirecrackerAgentFile, target: string) =>
      copyCallerFile({
        file,
        target,
        callerUid: input.callerUid,
        maximumBytes: MAXIMUM_FILE_BYTES,
        sparse: false,
        deadlineMinutes: READ_DEADLINE_MINUTES,
        code: "agent_file",
        spawner,
      })

    const contentOf =
      (staged: ReadonlyMap<string, string>) =>
      (request: {
        readonly contentDigest: string
        readonly offset: number
        readonly maxBytes: number
      }) =>
        Effect.scoped(
          Effect.gen(function* () {
            const source = staged.get(request.contentDigest)
            if (source === undefined)
              return yield* Effect.fail(
                new Error(`No staged file holds ${request.contentDigest}.`),
              )
            const file = yield* fs.open(source, { flag: "r" })
            yield* file.seek(BigInt(request.offset), "start")
            const buffer = new Uint8Array(request.maxBytes)
            const read = yield* file.read(buffer)
            return buffer.subarray(0, read)
          }),
        ).pipe(
          Effect.mapError((cause) =>
            cause instanceof Error ? cause : new Error(String(cause)),
          ),
        )

    const make = (key: string, files: FirecrackerAgentFiles) =>
      Effect.scoped(
        Effect.gen(function* () {
          const startedAt = yield* Clock.currentTimeMillis
          const staging = yield* fs.makeTempDirectoryScoped({
            directory: input.root,
            prefix: ".staging-",
          })
          const runtimeCopy = path.join(staging, "runtime")
          const execServerCopy = path.join(staging, "exec-server")
          if (input.layout.runtimeFolder !== undefined)
            yield* copyIn(files.runtime, runtimeCopy)
          yield* copyIn(files.execServer, execServerCopy)
          const uuid = Hex.decode(key.slice(0, 32))
          if (Result.isFailure(uuid))
            return yield* Effect.fail(
              refused("agent_disk_key", "The drive key is not hex."),
            )
          const plan = yield* planReadOnlyDiskImage({
            uuid: uuid.success,
            label: input.layout.label,
            trees: [{ name: key, entries: diskEntries(input.layout, files) }],
          })
          const drive = path.join(staging, "drive.ext4")
          const written = yield* writeReadOnlyDiskImage({
            plan,
            target: drive,
            content: contentOf(
              new Map(
                input.layout.runtimeFolder !== undefined
                  ? [
                      [files.execServer.sha256, execServerCopy],
                      [files.runtime.sha256, runtimeCopy],
                    ]
                  : [[files.execServer.sha256, execServerCopy]],
              ),
            ),
          }).pipe(Effect.provide(streamingHashLayer))
          yield* fs.chmod(drive, 0o444)
          const target = storedPath(key)
          yield* fs.rename(drive, target)
          const identity = yield* fileIdentityAcrossLinksOf(target)
          if (Option.isSome(identity))
            yield* writeVerifiedDigests(recordPath, {
              ...(yield* readVerifiedDigests(recordPath)),
              [`${key}.ext4`]: {
                identity: identity.value,
                sha256: written.sha256,
              },
            })
          yield* Effect.logInfo(
            `The Firecracker broker made the read-only agent disk in ${String((yield* Clock.currentTimeMillis) - startedAt)} ms (runtime ${files.runtime.sha256}, exec server ${files.execServer.sha256}).`,
          )
          return target
        }),
      )

    const prune = (keep: string) =>
      Effect.gen(function* () {
        const drives = (yield* fs.readDirectory(input.root)).filter(
          (name) => name.endsWith(".ext4") && name !== `${keep}.ext4`,
        )
        const dated = yield* Effect.forEach(drives, (name) =>
          fs.stat(path.join(input.root, name)).pipe(
            Effect.map((info) => ({
              name,
              at: Option.getOrElse(info.mtime, () => new Date(0)).getTime(),
            })),
            Effect.orElseSucceed(() => ({ name, at: 0 })),
          ),
        )
        const stale = dated
          .sort((left, right) => right.at - left.at)
          .slice(FIRECRACKER_READ_ONLY_DISK_KEEP - 1)
        for (const entry of stale)
          yield* fs.remove(path.join(input.root, entry.name), { force: true })
        if (stale.length > 0) {
          const record = { ...(yield* readVerifiedDigests(recordPath)) }
          for (const entry of stale) delete record[entry.name]
          yield* writeVerifiedDigests(recordPath, record)
        }
      })

    const ensure = (files: FirecrackerAgentFiles) =>
      gate.withPermits(1)(
        Effect.gen(function* () {
          const key = keyOf(input.layout, files)
          const found = yield* held(key)
          const target = Option.isSome(found)
            ? found.value
            : yield* make(key, files)
          yield* prune(key).pipe(Effect.ignore)
          return target
        }),
      )

    return {
      ensure: (files: FirecrackerAgentFiles) =>
        ensure(files).pipe(
          Effect.mapError((cause) =>
            cause instanceof FirecrackerPrivilegedBrokerError
              ? cause
              : refused(
                  "agent_disk_failed",
                  `The read-only agent disk could not be made: ${cause instanceof Error ? cause.message : String(cause)}`,
                ),
          ),
        ),
    }
  })
