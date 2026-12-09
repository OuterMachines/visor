import manifest from "#visor/manifest" with { type: "json" }
import { Data, Effect, Path } from "effect"

const PLATFORM_PACKAGE = `${manifest.name}-${process.platform}-${process.arch}`

class VisorBinaryMissing extends Data.TaggedError("VisorBinaryMissing")<{
  readonly message: string
}> {}

const missing = () =>
  new VisorBinaryMissing({
    message: `visor has no binary for ${process.platform}-${process.arch}: install ${PLATFORM_PACKAGE}, or name one in VISOR_BIN`,
  })

export const platformBinary = Effect.gen(function* () {
  const named = process.env["VISOR_BIN"]
  if (named !== undefined && named !== "") return named
  const path = yield* Path.Path
  const found = yield* Effect.try({
    try: () => import.meta.resolve(`${PLATFORM_PACKAGE}/package.json`),
    catch: missing,
  })
  const file = yield* path
    .fromFileUrl(new URL(found))
    .pipe(Effect.mapError(missing))
  return path.join(path.dirname(file), "bin", "visor")
}).pipe(Effect.provide(Path.layer))
