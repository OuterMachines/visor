import { Effect } from "effect"
import { ChildProcess, ChildProcessSpawner } from "effect/process"
import type { CommandOptions } from "effect/process/ChildProcess"

export const FIRECRACKER_HOST_ENVIRONMENT: Readonly<Record<string, string>> =
  Object.freeze({ PATH: "/usr/sbin:/usr/bin:/sbin:/bin", LANG: "C" })

export const spawnFirecrackerHostCommand = (
  command: string,
  args: ReadonlyArray<string>,
  options: Omit<CommandOptions, "env" | "extendEnv">,
) =>
  Effect.flatMap(ChildProcessSpawner.ChildProcessSpawner, (spawner) =>
    spawner.spawn(
      ChildProcess.make(command, [...args], {
        ...options,
        env: { ...FIRECRACKER_HOST_ENVIRONMENT },
        extendEnv: false,
      }),
    ),
  )
