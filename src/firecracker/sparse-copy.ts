import { constants } from "node:fs"
import { copyFile } from "node:fs/promises"
import { Data, Effect, FileSystem } from "effect"
import * as PlatformError from "effect/PlatformError"

const SPARSE_COPY_CHUNK_BYTES = 1024 * 1024
const CLONE_UNSUPPORTED_CODES = new Set([
  "EINVAL",
  "ENOTSUP",
  "EOPNOTSUPP",
  "EXDEV",
])

class CloneUnsupported extends Data.TaggedError("CloneUnsupported") {}

const zeroChunk = (chunk: Uint8Array) => {
  const words = Math.floor(chunk.byteLength / 4)
  const wide = new Uint32Array(chunk.buffer, chunk.byteOffset, words)
  for (let index = 0; index < words; index += 1)
    if (wide[index] !== 0) return false
  for (let index = words * 4; index < chunk.byteLength; index += 1)
    if (chunk[index] !== 0) return false
  return true
}

const copyWrittenRanges = (source: string, target: string) =>
  Effect.scoped(
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem
      const input = yield* fs.open(source, { flag: "r" })
      yield* fs.writeFile(target, new Uint8Array(0), { mode: 0o600 })
      const output = yield* fs.open(target, { flag: "a" })
      const size = Number((yield* input.stat).size)
      const buffer = new Uint8Array(SPARSE_COPY_CHUNK_BYTES)
      let offset = 0
      let written = 0
      while (offset < size) {
        const read = yield* input.read(buffer)
        if (read === 0) break
        const chunk = buffer.subarray(0, read)
        if (!zeroChunk(chunk)) {
          if (written !== offset) yield* output.truncate(offset)
          yield* output.writeAll(chunk)
          written = offset + read
        }
        offset += read
      }
      if (written !== size) yield* output.truncate(size)
      yield* output.sync
    }),
  )

const cloneFile = (source: string, target: string) =>
  Effect.scoped(
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem
      yield* Effect.tryPromise({
        try: () => copyFile(source, target, constants.COPYFILE_FICLONE_FORCE),
        catch: (cause) =>
          cause instanceof Error &&
          "code" in cause &&
          typeof cause.code === "string" &&
          CLONE_UNSUPPORTED_CODES.has(cause.code)
            ? new CloneUnsupported()
            : PlatformError.systemError({
                _tag: "Unknown",
                module: "FileSystem",
                method: "copyFile",
                pathOrDescriptor: source,
                cause,
              }),
      })
      yield* fs.chmod(target, 0o600)
      yield* (yield* fs.open(target, { flag: "r" })).sync
    }),
  )

export const copyFileSparse = (source: string, target: string) =>
  cloneFile(source, target).pipe(
    Effect.catchTag("CloneUnsupported", () =>
      copyWrittenRanges(source, target),
    ),
  )
