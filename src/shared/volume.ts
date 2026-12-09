import { statfs } from "node:fs/promises"
import { Data, Effect } from "effect"
import { FileSystem } from "effect/FileSystem"
import { Path } from "effect/Path"

export class VolumeUnavailable extends Data.TaggedError("VolumeUnavailable")<{
  readonly message: string
  readonly path: string
}> {}

const volumeUnavailable = (path: string) =>
  new VolumeUnavailable({
    message: `The volume holding ${path} could not be inspected.`,
    path,
  })

const volumeFreeBytes = (existingPath: string) =>
  Effect.tryPromise({
    try: () => statfs(existingPath),
    catch: () => volumeUnavailable(existingPath),
  }).pipe(Effect.map((volume) => volume.bavail * volume.bsize))

export const availableVolumeBytes = (path: string) =>
  Effect.gen(function* () {
    const fileSystem = yield* FileSystem
    const paths = yield* Path
    let candidate = paths.resolve(path)
    while (
      !(yield* fileSystem
        .exists(candidate)
        .pipe(Effect.mapError(() => volumeUnavailable(path)))) &&
      paths.dirname(candidate) !== candidate
    )
      candidate = paths.dirname(candidate)
    return yield* volumeFreeBytes(candidate)
  })
