import { CryptoHasher } from "bun"
import { Duration, Effect, FileSystem, Option, Path, Stream } from "effect"
import { ChildProcessSpawner } from "effect/process"
import { spawnFirecrackerHostCommand } from "#visor/firecracker/host-process"
import { FirecrackerPrivilegedBrokerError } from "#visor/firecracker/protocol"

const READ_AS_CALLER = "/usr/bin/setpriv"
const READ_FILE = "/usr/bin/cat"
const READER_GROUP = 65_534

export type FirecrackerCallerFile = {
  readonly path: string
  readonly sha256: string
  readonly bytes: number
}

const zeroChunk = (chunk: Uint8Array) => {
  const words = Math.floor(chunk.byteLength / 4)
  const wide =
    chunk.byteOffset % 4 === 0
      ? new Uint32Array(chunk.buffer, chunk.byteOffset, words)
      : undefined
  if (wide !== undefined) {
    for (let index = 0; index < words; index += 1)
      if (wide[index] !== 0) return false
    for (let index = words * 4; index < chunk.byteLength; index += 1)
      if (chunk[index] !== 0) return false
    return true
  }
  return chunk.every((byte) => byte === 0)
}

export const copyCallerFile = (input: {
  readonly file: FirecrackerCallerFile
  readonly target: string
  readonly callerUid: number
  readonly maximumBytes: number
  readonly sparse: boolean
  readonly deadlineMinutes: number
  readonly code: string
  readonly spawner: ChildProcessSpawner.ChildProcessSpawner["Service"]
}) =>
  Effect.scoped(
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem
      const path = yield* Path.Path
      const refused = (suffix: string, message: string) =>
        new FirecrackerPrivilegedBrokerError({
          code: `${input.code}_${suffix}`,
          message,
        })
      const file = input.file
      if (
        !path.isAbsolute(file.path) ||
        (yield* fs.realPath(file.path)) !== file.path
      )
        return yield* Effect.fail(
          refused(
            "path",
            `${file.path} is not a canonical path, so the broker did not read it.`,
          ),
        )
      if (file.bytes > input.maximumBytes)
        return yield* Effect.fail(
          refused(
            "size",
            `${file.path} is ${String(file.bytes)} bytes, beyond the ${String(input.maximumBytes)} bytes the broker takes.`,
          ),
        )
      const info = yield* fs.stat(file.path)
      if (
        info.type !== "File" ||
        Option.getOrUndefined(info.uid) !== input.callerUid ||
        Number(info.size) !== file.bytes
      )
        return yield* Effect.fail(
          refused(
            "owner",
            `${file.path} is not a regular file of the caller's user with the size the caller named, so the broker did not read it.`,
          ),
        )
      const output = yield* fs.open(input.target, { flag: "wx", mode: 0o600 })
      const reader = yield* spawnFirecrackerHostCommand(
        READ_AS_CALLER,
        [
          `--reuid=${String(input.callerUid)}`,
          `--regid=${String(READER_GROUP)}`,
          "--clear-groups",
          "--no-new-privs",
          "--",
          READ_FILE,
          "--",
          file.path,
        ],
        { stdin: "ignore", stdout: "pipe", stderr: "ignore" },
      ).pipe(
        Effect.provideService(
          ChildProcessSpawner.ChildProcessSpawner,
          input.spawner,
        ),
        Effect.mapError(() =>
          refused(
            "read",
            `The broker could not start ${READ_AS_CALLER} to read ${file.path} as the caller's user.`,
          ),
        ),
      )
      const hasher = new CryptoHasher("sha256")
      let copied = 0
      let written = 0
      yield* Stream.runForEach(reader.stdout, (chunk) =>
        Effect.gen(function* () {
          const offset = copied
          copied += chunk.byteLength
          if (copied > file.bytes)
            return yield* Effect.fail(
              refused("size", `${file.path} grew while read.`),
            )
          hasher.update(chunk)
          if (input.sparse && zeroChunk(chunk)) return undefined
          if (written !== offset) yield* output.seek(BigInt(offset), "start")
          yield* output.writeAll(chunk)
          written = copied
          return undefined
        }),
      )
      const exitCode = Number(yield* reader.exitCode)
      if (exitCode !== 0)
        return yield* Effect.fail(
          refused(
            "read",
            `${file.path} could not be read as the caller's user: ${READ_AS_CALLER} and ${READ_FILE} exited ${String(exitCode)}.`,
          ),
        )
      if (written !== copied) yield* output.truncate(copied)
      yield* output.sync
      if (
        copied !== file.bytes ||
        `sha256:${hasher.digest("hex")}` !== file.sha256
      )
        return yield* Effect.fail(
          refused(
            "digest",
            `${file.path}, read as the caller's user, does not match the digest the caller named.`,
          ),
        )
      return input.target
    }),
  ).pipe(
    Effect.timeoutOrElse({
      duration: Duration.minutes(input.deadlineMinutes),
      orElse: () =>
        Effect.fail(
          new FirecrackerPrivilegedBrokerError({
            code: `${input.code}_read`,
            message: `${input.file.path} was not read within ${String(input.deadlineMinutes)} minutes.`,
          }),
        ),
    }),
  )
