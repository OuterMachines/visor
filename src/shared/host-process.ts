import { Effect } from "effect"
import { ChildProcess, ChildProcessSpawner } from "effect/process"
import type { CommandOptions } from "effect/process/ChildProcess"

const HOST_ENVIRONMENT_NAMES = [
  "HOME",
  "LANG",
  "LC_ALL",
  "LOGNAME",
  "PATH",
  "SHELL",
  "TMPDIR",
  "TZ",
  "USER",
] as const

export const hostProcessEnvironment = Effect.sync(() => {
  const environment: Record<string, string> = {}
  for (const name of HOST_ENVIRONMENT_NAMES) {
    const value = process.env[name]
    if (value !== undefined) environment[name] = value
  }
  return environment
})

export type HostCommandOptions = Omit<CommandOptions, "env" | "extendEnv">

export const spawnHostCommand = (
  executable: string,
  arguments_: ReadonlyArray<string>,
  options: HostCommandOptions,
) =>
  Effect.gen(function* () {
    const spawner = yield* ChildProcessSpawner.ChildProcessSpawner
    const env = yield* hostProcessEnvironment
    return yield* spawner.spawn(
      ChildProcess.make(executable, arguments_, {
        ...options,
        env,
        extendEnv: false,
      }),
    )
  })

export const captureProcessSpawner = Effect.gen(function* () {
  const spawner = yield* ChildProcessSpawner.ChildProcessSpawner
  return <A, E, R>(effect: Effect.Effect<A, E, R>) =>
    Effect.provideService(
      effect,
      ChildProcessSpawner.ChildProcessSpawner,
      spawner,
    )
})
