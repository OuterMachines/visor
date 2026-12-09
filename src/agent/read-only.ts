import type { VisorError } from "#visor/shared/errors"
import { Effect, Exit, Fiber, type Scope, type Types } from "effect"
import {
  EXEC_GUEST_ENVIRONMENT,
  type ExecOutput,
  type ExecProcessTerminal,
  type ExecProcessRequest,
  type ExecProcessResponse,
} from "#visor/agent/process"
import {
  EXEC_PROCESS_PROTOCOL_VERSION,
  type ExecFenceMetadata,
} from "#visor/agent/protocol"
import type {
  ExecServerAttach,
  ExecServerAttachOptions,
} from "#visor/agent/socket-client"
import * as Base64 from "effect/encoding/Base64"

const READ_ONLY_PROCESS_DEADLINE_MS = 600_000

export type ExecProcessStart = {
  readonly argv: ReadonlyArray<string>
  readonly cwd: string
  readonly environment: Readonly<Record<string, string>>
  readonly backgroundJobs?: "kept"
  readonly tty?: ExecProcessTerminal
}

export type ExecImageProcessStart = {
  readonly argv: ReadonlyArray<string>
  readonly cwd?: string | undefined
  readonly environment: Readonly<Record<string, string>>
  readonly imageDefaults: true
  readonly backgroundJobs?: "kept" | undefined
  readonly tty?: ExecProcessTerminal | undefined
}

export type ExecReadOnlyProcessStart = {
  readonly command: string
  readonly cwd: string
  readonly environment: Readonly<Record<string, string>>
}

export type ExecProcess<E = never> = {
  readonly processId: string
  readonly output: Effect.Effect<ExecOutput, VisorError | E>
  readonly write: (payload: Uint8Array) => Effect.Effect<void, VisorError | E>
  readonly closeInput: Effect.Effect<void, VisorError | E>
  readonly stop: Effect.Effect<void, VisorError | E>
  readonly jobsRunning: Effect.Effect<boolean, VisorError | E>
  readonly resize: (
    columns: number,
    rows: number,
  ) => Effect.Effect<void, VisorError | E>
}

export type ExecProcessSpool<E> = {
  readonly append: (
    channel: "stdout" | "stderr",
    payload: Uint8Array,
  ) => Effect.Effect<void, E>
  readonly skipped: (
    channel: "stdout" | "stderr",
    bytes: number,
  ) => Effect.Effect<void, E>
}

export type ExecProcessSettled = {
  readonly processRef: string
  readonly state: "jobs" | "exited" | "ended"
  readonly exit?: unknown
  readonly stoppedByHost?: true
}

export type ExecProcessKeeper<S, E> = {
  readonly record: (input: {
    readonly processRef: string
    readonly start: S
  }) => Effect.Effect<void>
  readonly spool: (input: {
    readonly processRef: string
    readonly start: S
  }) => Effect.Effect<ExecProcessSpool<E> | undefined, E, Scope.Scope>
  readonly settled: (input: ExecProcessSettled) => Effect.Effect<void>
  readonly stopsSilently: Effect.Effect<boolean>
}

export type ExecReadOnlyAttach<E = never> = (
  request: ExecServerAttach,
  options?: ExecServerAttachOptions<E>,
) => Effect.Effect<
  {
    readonly output: Effect.Effect<ExecOutput, VisorError | E>
    readonly write: (payload: Uint8Array) => Effect.Effect<void, VisorError | E>
    readonly closeInput: Effect.Effect<void, VisorError | E>
  },
  VisorError | E,
  Scope.Scope
>

export const execProcessSettled = (
  processRef: string,
  output: ExecOutput,
): ExecProcessSettled | undefined =>
  output.kind === "exit"
    ? {
        processRef,
        state: output.jobs === true ? "jobs" : "exited",
        exit: {
          exitCode: output.exitCode,
          ...(output.exitSignal === undefined
            ? {}
            : { exitSignal: output.exitSignal }),
        },
      }
    : undefined

export const makeExecReadOnlyProcess = <E = never>(input: {
  readonly processPrefix: string
  readonly agentExecutable: string
  readonly environment?: ReadonlyArray<string> | undefined
  readonly fence: ExecFenceMetadata
  readonly exchange: (
    request: ExecProcessRequest,
  ) => Effect.Effect<ExecProcessResponse, VisorError | E>
  readonly attach: ExecReadOnlyAttach<E>
}) => {
  const start = makeExecProcess<ExecProcessStart, E>({
    ...input,
    kind: "read-only",
    timeoutMs: READ_ONLY_PROCESS_DEADLINE_MS,
  })
  return (readOnly: ExecReadOnlyProcessStart) =>
    start({
      argv: [
        input.agentExecutable,
        "read-only",
        "--",
        "/bin/sh",
        "-c",
        readOnly.command,
      ],
      cwd: readOnly.cwd,
      environment: readOnly.environment,
    })
}

let spawnedProcesses = 0

type ExecSpawnRequest = Extract<
  ExecProcessRequest,
  {
    readonly action: "spawn"
    readonly executable: string
    readonly cwd: string
  }
>

type ExecImageSpawnRequest = Extract<
  ExecProcessRequest,
  { readonly imageDefaults: true }
>

export const makeExecProcess = <
  S extends ExecProcessStart | ExecImageProcessStart,
  E = never,
>(input: {
  readonly processPrefix: string
  readonly kind: string
  readonly timeoutMs: number
  readonly environment?: ReadonlyArray<string> | undefined
  readonly fence: ExecFenceMetadata
  readonly exchange: (
    request: ExecProcessRequest,
  ) => Effect.Effect<ExecProcessResponse, VisorError | E>
  readonly attach: ExecReadOnlyAttach<E>
  readonly keep?: ExecProcessKeeper<S, E> | undefined
  readonly jobEnvironment?: true | undefined
}) => {
  return (
    start: S,
  ): Effect.Effect<ExecProcess<E>, VisorError | E, Scope.Scope> =>
    Effect.gen(function* () {
      spawnedProcesses += 1
      const processId = `${input.processPrefix}:${input.kind}:${String(spawnedProcesses)}`
      let frame = 0
      const identity = () => ({
        protocol: EXEC_PROCESS_PROTOCOL_VERSION,
        commandId: `${processId}:${++frame}`,
        leaseId: input.fence.leaseId,
        epoch: input.fence.epoch,
        processId,
      })
      const begun: ExecProcessStart | ExecImageProcessStart = start
      let spawn:
        | Types.Mutable<ExecSpawnRequest>
        | Types.Mutable<ExecImageSpawnRequest>
      if ("imageDefaults" in begun) {
        const imaged: Types.Mutable<ExecImageSpawnRequest> = {
          ...identity(),
          action: "spawn",
          imageDefaults: true,
          executable: begun.argv[0]!,
          arguments: begun.argv.slice(1),
          environment: Object.entries(begun.environment).map(
            ([name, value]) => `${name}=${value}`,
          ),
          admission: Base64.encode("{}"),
          timeoutMs: input.timeoutMs,
        }
        if (begun.cwd !== undefined) imaged.cwd = begun.cwd
        spawn = imaged
      } else {
        const guest: Types.Mutable<ExecSpawnRequest> = {
          ...identity(),
          action: "spawn",
          executable: begun.argv[0]!,
          arguments: begun.argv.slice(1),
          environment: [
            ...(input.environment ?? EXEC_GUEST_ENVIRONMENT).filter(
              (entry) => !(entry.split("=", 1)[0]! in begun.environment),
            ),
            ...Object.entries(begun.environment).map(
              ([name, value]) => `${name}=${value}`,
            ),
          ],
          cwd: begun.cwd,
          admission: Base64.encode("{}"),
          timeoutMs: input.timeoutMs,
        }
        if (input.jobEnvironment === true) guest.jobEnvironment = true
        spawn = guest
      }
      if (begun.backgroundJobs !== undefined)
        spawn.backgroundJobs = begun.backgroundJobs
      if (begun.tty !== undefined) spawn.tty = begun.tty
      const keep = input.keep
      const stop = input
        .exchange({
          ...identity(),
          action: "stop",
          stdoutOffset: 0,
          stderrOffset: 0,
        })
        .pipe(
          Effect.asVoid,
          Effect.andThen(
            keep === undefined
              ? Effect.void
              : keep.settled({
                  processRef: processId,
                  state: "ended",
                  stoppedByHost: true,
                }),
          ),
        )
      const stopped = stop.pipe(
        Effect.catchCause((cause) =>
          Effect.logWarning(
            "A read-only command was not stopped cleanly when its call ended.",
            { cause },
          ),
        ),
      )
      const spawning = yield* Effect.forkDetach(input.exchange(spawn))
      yield* Effect.uninterruptibleMask((restore) =>
        restore(Fiber.join(spawning)).pipe(
          Effect.onInterrupt(() =>
            Fiber.await(spawning).pipe(
              Effect.flatMap((spawned) =>
                Exit.isSuccess(spawned)
                  ? Effect.logInfo(
                      "A process started after its call was given up, so it was stopped.",
                      { processId },
                    ).pipe(Effect.andThen(stopped))
                  : Effect.void,
              ),
              Effect.forkDetach,
            ),
          ),
          Effect.andThen(
            Effect.addFinalizer(() =>
              keep === undefined
                ? stopped
                : keep.stopsSilently.pipe(
                    Effect.flatMap((silently) =>
                      silently ? Effect.void : stopped,
                    ),
                  ),
            ),
          ),
        ),
      )
      if (keep !== undefined)
        yield* keep.record({ processRef: processId, start })
      const jobsRunning = input
        .exchange({ ...identity(), action: "inspect" })
        .pipe(Effect.map((inspected) => inspected.jobs === true))
      const spool =
        keep === undefined
          ? undefined
          : yield* keep.spool({ processRef: processId, start })
      const attached = yield* input.attach(
        {
          ...identity(),
          action: "attach",
          stdoutOffset: 0,
          stderrOffset: 0,
        },
        spool === undefined
          ? undefined
          : {
              keep: (next) =>
                next.kind === "exit"
                  ? Effect.void
                  : spool.append(next.kind, next.payload),
              skipped: spool.skipped,
            },
      )
      const output =
        keep === undefined
          ? attached.output
          : attached.output.pipe(
              Effect.tap((next) => {
                const settled = execProcessSettled(processId, next)
                return settled === undefined
                  ? Effect.void
                  : keep.settled(settled)
              }),
            )
      const process: ExecProcess<E> = {
        processId,
        output,
        write: attached.write,
        closeInput: attached.closeInput,
        stop,
        jobsRunning,
        resize: (columns, rows) =>
          input
            .exchange({ ...identity(), action: "resize", columns, rows })
            .pipe(Effect.asVoid),
      }
      return process
    })
}
