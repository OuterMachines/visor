import { BunRuntime, BunServices } from "@effect/platform-bun"
import { Effect, Logger } from "effect"
import { runFirecrackerPrivilegedWorker } from "#visor/firecracker/worker"
import { requireFirecrackerEligibleHost } from "#visor/firecracker/vms"

export const runVisorFirecrackerWorker = () =>
  BunRuntime.runMain(
    runFirecrackerPrivilegedWorker({
      hostCheck: ({ vms, probe }) =>
        requireFirecrackerEligibleHost(vms, probe).pipe(
          Effect.as({ ready: true, platform: vms.managedImage.platform }),
        ),
      started: () => Effect.void,
    }).pipe(
      Effect.tapCause((cause) => Effect.logError(cause)),
      Effect.provideService(Logger.LogToStderr, true),
      Effect.provide(BunServices.layer),
    ),
    { disableErrorReporting: true },
  )
