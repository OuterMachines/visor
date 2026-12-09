import { Effect, Schedule } from "effect"
import { printableText } from "#visor/shared/console-text"
import { type VisorError, visorError } from "#visor/shared/errors"

const STOPPED_POLL = "500 millis"

const withConsole = (error: VisorError, lines: ReadonlyArray<string>) =>
  lines.length === 0
    ? error
    : visorError({
        code: error.code,
        message: `${error.message} Its console's last lines:\n${lines.map(printableText).join("\n")}`,
        retryable: error.retryable,
        cause: error,
      })

export const awaitAgentBoot = (input: {
  readonly vmId: string
  readonly connected: Effect.Effect<void, VisorError>
  readonly stopped: Effect.Effect<boolean>
  readonly consoleLines: Effect.Effect<ReadonlyArray<string>>
}) =>
  Effect.raceFirst(
    input.connected,
    input.stopped.pipe(
      Effect.repeat({
        until: (stopped) => stopped,
        schedule: Schedule.spaced(STOPPED_POLL),
      }),
      Effect.andThen(
        Effect.fail(
          visorError({
            code: "transport_failed",
            message: `${input.vmId} stopped before visor's agent dialed in.`,
          }),
        ),
      ),
    ),
  ).pipe(
    Effect.catch((error) =>
      input.consoleLines.pipe(
        Effect.flatMap((lines) => Effect.fail(withConsole(error, lines))),
      ),
    ),
  )
