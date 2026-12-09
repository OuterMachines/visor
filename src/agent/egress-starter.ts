import { type VisorError, visorError } from "#visor/shared/errors"
import { Effect, Ref, Scope } from "effect"
import {
  closeExecEgress,
  EXEC_EGRESS_FAILED,
  openExecEgress,
  superviseExecEgressBridge,
  type ExecEgressEnvironmentNames,
  type ExecEgressHostConnection,
  type ExecEgressRequest,
  type ExecEgressWireValue,
} from "#visor/agent/egress"
import { ExecProcessProtocolError } from "#visor/agent/process"
import type { ExecFenceMetadata } from "#visor/agent/protocol"

export type ExecEgressSource<E> = {
  readonly port: number
  readonly certificateAuthorityPem: string
  readonly environment: ReadonlyArray<{
    readonly name: string
    readonly value: string
  }>
  readonly services?: ReadonlyArray<{
    readonly host: string
    readonly address: string
    readonly port: number
  }>
  readonly connect: Effect.Effect<ExecEgressHostConnection, E>
}

export const execEgressFault = (cause: unknown) =>
  visorError({
    code: "transport_failed",
    message: `${EXEC_EGRESS_FAILED}: the VM lost its internet connection because the exec server egress bridge stopped (${
      cause instanceof Error ? cause.message : String(cause)
    }).`,
    retryable: !(cause instanceof ExecProcessProtocolError),
    cause,
  })

export const makeExecEgressStarter = <E>(input: {
  readonly egress: ExecEgressSource<E>
  readonly environmentNames: ExecEgressEnvironmentNames
  readonly fault?: ((error: VisorError) => Effect.Effect<void>) | undefined
  readonly launchId: string
  readonly fence: Pick<ExecFenceMetadata, "leaseId" | "epoch">
  readonly exchange: (
    request: ExecEgressRequest,
  ) => Effect.Effect<ExecEgressWireValue, Error>
  readonly scope: Scope.Scope
  readonly concurrent?: boolean
  readonly keepsListener?: true
}) =>
  Effect.gen(function* () {
    const started = yield* Ref.make(false)
    const sequence = yield* Ref.make(0)
    const commandId = () =>
      Ref.updateAndGet(sequence, (value) => value + 1).pipe(
        Effect.map((value) => `egress:${input.launchId}:${value}`),
      )
    const open = Effect.gen(function* () {
      return yield* openExecEgress({
        fence: input.fence,
        commandId: yield* commandId(),
        port: input.egress.port,
        certificateAuthorityPem: input.egress.certificateAuthorityPem,
        environment: input.egress.environment,
        environmentNames: input.environmentNames,
        ...(input.egress.services === undefined
          ? {}
          : { services: input.egress.services }),
        exchange: input.exchange,
      })
    })
    const bridge = superviseExecEgressBridge({
      fence: input.fence,
      commandId,
      exchange: input.exchange,
      connect: input.egress.connect,
      reopen: open,
      concurrent: input.concurrent,
    }).pipe(
      Effect.catch((cause) =>
        Effect.logWarning(
          "The exec server egress bridge stopped; the guest has no internet for the rest of this session.",
          cause instanceof Error ? cause.message : String(cause),
        ).pipe(
          Effect.andThen(input.fault?.(execEgressFault(cause)) ?? Effect.void),
        ),
      ),
    )
    return Effect.gen(function* () {
      if (yield* Ref.get(started)) return
      yield* open
      if (input.keepsListener !== true)
        yield* Scope.addFinalizer(
          input.scope,
          Effect.gen(function* () {
            yield* closeExecEgress({
              fence: input.fence,
              commandId: yield* commandId(),
              exchange: input.exchange,
            })
          }).pipe(Effect.orDie),
        )
      yield* Effect.forkIn(bridge, input.scope)
      yield* Ref.set(started, true)
    })
  })
