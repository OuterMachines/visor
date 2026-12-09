import { BunRuntime, BunServices } from "@effect/platform-bun"
import { Effect, Path } from "effect"
import { agentBuildPath, compileAgent, type GoOs } from "#visor/api/assets"
import type { Architecture } from "#visor/api/schema"

const TARGETS: ReadonlyArray<{
  readonly os: GoOs
  readonly architecture: Architecture
}> = [
  { os: "linux", architecture: "arm64" },
  { os: "linux", architecture: "x64" },
  { os: "darwin", architecture: "arm64" },
]

const build = Effect.gen(function* () {
  const path = yield* Path.Path
  const root = path.resolve(import.meta.dir, "..")
  for (const target of TARGETS)
    yield* compileAgent({
      source: path.join(root, "guest"),
      executable: yield* agentBuildPath(root, target.architecture, target.os),
      architecture: target.architecture,
      os: target.os,
    })
})

build.pipe(Effect.provide(BunServices.layer), BunRuntime.runMain)
