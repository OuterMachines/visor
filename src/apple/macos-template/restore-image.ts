import { Effect, Schema } from "effect"
import { FileSystem } from "effect/FileSystem"
import { Path } from "effect/Path"

const BuildStateSchema = Schema.Struct({ build: Schema.NonEmptyString })

export const appleMacosGuestRestoreImageBuild = (buildRoot: string) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem
    const path = yield* Path
    const state = yield* fs
      .readFileString(path.join(buildRoot, "build-state.json"))
      .pipe(
        Effect.flatMap(
          Schema.decodeUnknownEffect(Schema.fromJsonString(BuildStateSchema)),
        ),
      )
    return state.build
  })
