import type { VisorFailure } from "#visor/shared/errors"
import { EXEC_PROCESS_PROTOCOL_VERSION } from "#visor/agent/protocol"
import { Clock, Effect } from "effect"
import {
  requireExecProcessResponse,
  type ExecOutput,
} from "#visor/agent/process"
import {
  asExecServerError,
  attachExecServerProcess,
  dialExecServerSocket,
  exchangeExecServer,
  type ExecServerSocketTarget,
} from "#visor/agent/socket-client"

export type HeldExecProcess<E = never> = {
  readonly target: ExecServerSocketTarget<E>
  readonly fence: { readonly leaseId: string; readonly epoch: number }
  readonly processRef: string
}

export type HeldExecExit = Extract<ExecOutput, { readonly kind: "exit" }>

const identityOf = <E>(held: HeldExecProcess<E>, commandId: string) => ({
  protocol: EXEC_PROCESS_PROTOCOL_VERSION,
  commandId,
  leaseId: held.fence.leaseId,
  epoch: held.fence.epoch,
  processId: held.processRef,
})

export const stopHeldExecProcess = <E>(held: HeldExecProcess<E>) =>
  Effect.gen(function* () {
    const frame = {
      ...identityOf(
        held,
        `${held.processRef}:kept-stop:${String(yield* Clock.currentTimeMillis)}`,
      ),
      action: "stop" as const,
      stdoutOffset: 0,
      stderrOffset: 0,
    }
    const answer = yield* exchangeExecServer(held.target, frame)
    yield* requireExecProcessResponse(frame, answer)
  }).pipe(
    Effect.mapError(
      asExecServerError(
        `The exec server did not stop the kept process ${held.processRef}.`,
      ),
    ),
  )

export const heldExecJobsRunning = <E>(held: HeldExecProcess<E>) =>
  Effect.gen(function* () {
    const frame = {
      ...identityOf(
        held,
        `${held.processRef}:kept-jobs:${String(yield* Clock.currentTimeMillis)}`,
      ),
      action: "inspect" as const,
    }
    const answer = yield* exchangeExecServer(held.target, frame)
    const inspected = yield* requireExecProcessResponse(frame, answer)
    return inspected.jobs === true
  }).pipe(
    Effect.mapError(
      asExecServerError(
        `The exec server could not say whether the jobs of ${held.processRef} still run.`,
      ),
    ),
  )

export const parkHeldExecProcess = <E extends VisorFailure>(
  held: HeldExecProcess<E>,
) =>
  Effect.scoped(
    Effect.gen(function* () {
      const now = yield* Clock.currentTimeMillis
      const attached = yield* attachExecServerProcess(
        dialExecServerSocket(held.target),
        {
          ...identityOf(held, `${held.processRef}:parked:${String(now)}`),
          action: "attach",
          stdoutOffset: 0,
          stderrOffset: 0,
          resume: true,
        },
        {
          skipped: () => Effect.void,
          openingFrom: now,
          adoptInput: true,
          parked: true,
        },
      )
      while (true) {
        const next = yield* attached.output
        if (next.kind === "exit") return next
      }
    }),
  )

export const followHeldExecProcess = <E extends VisorFailure>(
  held: HeldExecProcess<E> & {
    readonly offsets: { readonly stdout: number; readonly stderr: number }
    readonly keep: (
      channel: "stdout" | "stderr",
      payload: Uint8Array,
    ) => Effect.Effect<void, E>
    readonly skipped: (
      channel: "stdout" | "stderr",
      bytes: number,
    ) => Effect.Effect<void, E>
    readonly stopsSilently?: Effect.Effect<boolean>
  },
) =>
  Effect.scoped(
    Effect.gen(function* () {
      const now = yield* Clock.currentTimeMillis
      const attached = yield* attachExecServerProcess(
        dialExecServerSocket(held.target),
        {
          ...identityOf(held, `${held.processRef}:kept:${String(now)}`),
          action: "attach",
          stdoutOffset: held.offsets.stdout,
          stderrOffset: held.offsets.stderr,
          resume: true,
        },
        {
          keep: (next) =>
            next.kind === "exit"
              ? Effect.void
              : held.keep(next.kind, next.payload),
          skipped: held.skipped,
          openingFrom: now,
          ...(held.stopsSilently === undefined
            ? {}
            : { stopsSilently: held.stopsSilently }),
        },
      )
      while (true) {
        const next = yield* attached.output
        if (next.kind === "exit") return next
      }
    }),
  )
