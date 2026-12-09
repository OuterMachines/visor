import { Effect, FileSystem, Path } from "effect"
import type { PlatformError } from "effect/PlatformError"

const typeOf = (fs: FileSystem.FileSystem, file: string) =>
  fs.lstat(file).pipe(
    Effect.map((info) => info.type),
    Effect.orElseSucceed(() => "Missing" as const),
  )

export const insideRealFolders = (root: string, relative: string) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const parts = relative.split("/").filter((part) => part.length > 0)
    if (parts.some((part) => part === "." || part === "..")) return false
    let folder = root
    for (const part of parts.slice(0, -1)) {
      folder = path.join(folder, part)
      if ((yield* typeOf(fs, folder)) !== "Directory") return false
    }
    return parts.length > 0
  })

export const landStagedFolder = (input: {
  readonly staging: string
  readonly host: string
}): Effect.Effect<
  ReadonlyArray<string>,
  PlatformError,
  FileSystem.FileSystem | Path.Path
> =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const refused: Array<string> = []
    const land = (relative: string): Effect.Effect<void, PlatformError> =>
      Effect.gen(function* () {
        const names = yield* fs.readDirectory(
          path.join(input.staging, relative),
        )
        for (const name of names.toSorted()) {
          const child = relative === "" ? name : `${relative}/${name}`
          const from = path.join(input.staging, child)
          const to = path.join(input.host, child)
          const arriving = yield* typeOf(fs, from)
          const present = yield* typeOf(fs, to)
          if (arriving === "Directory" && present === "Directory") {
            yield* land(child)
            continue
          }
          if (arriving === "Directory" && present !== "Missing") {
            refused.push(child)
            continue
          }
          if (present === "Directory") yield* fs.remove(to, { recursive: true })
          yield* fs.rename(from, to)
        }
      })
    yield* land("")
    return refused
  })
