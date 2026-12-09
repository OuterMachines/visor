import { Effect } from "effect"
import {
  EXEC_PROCESS_PROTOCOL_VERSION,
  type ExecFenceMetadata,
} from "#visor/agent/protocol"
import type {
  ExecProcessRequest,
  ExecProcessResponse,
} from "#visor/agent/process"

export type ExecHandedOverRuntime = {
  readonly processId: string
  readonly artifactDigest: string
}

type FenceIdentity = Pick<ExecFenceMetadata, "leaseId" | "epoch">

export type ExecProcessExchange<E> = (
  request: ExecProcessRequest,
) => Effect.Effect<ExecProcessResponse, E>

export const handOverExecRuntime = <E>(input: {
  readonly fence: FenceIdentity
  readonly runtime: ExecHandedOverRuntime
  readonly exchange: ExecProcessExchange<E>
}) =>
  input
    .exchange({
      protocol: EXEC_PROCESS_PROTOCOL_VERSION,
      commandId: `hand-over:${input.runtime.processId}:${String(input.fence.epoch)}`,
      leaseId: input.fence.leaseId,
      epoch: input.fence.epoch,
      processId: input.runtime.processId,
      action: "hand_over",
    })
    .pipe(
      Effect.map(
        (response) =>
          response.state === "running" &&
          response.artifactDigest === input.runtime.artifactDigest,
      ),
    )

export const adoptExecRuntime = <E>(input: {
  readonly fence: FenceIdentity
  readonly runtime: ExecHandedOverRuntime
  readonly exchange: ExecProcessExchange<E>
}) =>
  input
    .exchange({
      protocol: EXEC_PROCESS_PROTOCOL_VERSION,
      commandId: `adopt:${input.runtime.processId}:${String(input.fence.epoch)}`,
      leaseId: input.fence.leaseId,
      epoch: input.fence.epoch,
      processId: input.runtime.processId,
      action: "inspect",
    })
    .pipe(
      Effect.map(
        (response) =>
          response.state === "running" &&
          response.artifactDigest === input.runtime.artifactDigest,
      ),
      Effect.orElseSucceed(() => false),
    )
