import { BunRuntime, BunServices } from "@effect/platform-bun"
import { Effect, Path } from "effect"
import { compileInit, initBuildPath } from "#visor/api/assets"
import type { Architecture } from "#visor/api/schema"

const ARCHITECTURES: ReadonlyArray<Architecture> = ["arm64", "x64"]

const build = Effect.gen(function* () {
  const path = yield* Path.Path
  const root = path.resolve(import.meta.dir, "..")
  for (const architecture of ARCHITECTURES)
    yield* compileInit({
      source: path.join(root, "init"),
      executable: yield* initBuildPath(root, architecture),
      architecture,
    })
})

build.pipe(Effect.provide(BunServices.layer), BunRuntime.runMain)
