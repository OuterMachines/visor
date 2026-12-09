import {
  type VisorError,
  visorError,
  type VisorFailure,
} from "#visor/shared/errors"
import type * as Net from "node:net"
import { Effect, Ref, Result, Schema, type Types } from "effect"
import * as Base64 from "effect/encoding/Base64"
import {
  dialExecServerSocket,
  exchangeExecServer,
  execServerUnreached,
  type ExecServerAnswerWithin,
  type ExecServerDial,
  type ExecServerFrame,
  type ExecServerSocketTarget,
} from "#visor/agent/socket-client"

const REMOTE_OPEN_TIMEOUT_MS = 30_000

const decodeJson = Schema.decodeUnknownEffect(Schema.Json)

export type ExecEndpointAddress = {
  readonly path: string
  readonly openingBase64?: string | undefined
  readonly link: "local" | "remote"
}

export type ExecEndpointAnswer =
  | { readonly kind: "endpoint"; readonly endpoint: ExecEndpointAddress }
  | { readonly kind: "gone" }

export type ExecEndpoint<E = never> = {
  readonly exchange: (
    frame: ExecServerFrame,
  ) => Effect.Effect<Schema.Json, VisorError | E>
  readonly dial: ExecServerDial<E>
  readonly current: Effect.Effect<ExecServerSocketTarget<E>>
}

export type ExecEndpointDialer<E = never> = (
  endpoint: ExecEndpointAddress,
) => Effect.Effect<Net.Socket, E> | undefined

export const execEndpointTarget = <E = never>(
  endpoint: ExecEndpointAddress,
  dialer?: ExecEndpointDialer<E>,
  answerWithin?: ExecServerAnswerWithin,
): Effect.Effect<ExecServerSocketTarget<E>, VisorError> => {
  const target: Types.Mutable<ExecServerSocketTarget<E>> = {
    path: endpoint.path,
  }
  if (endpoint.link === "remote") target.openTimeoutMs = REMOTE_OPEN_TIMEOUT_MS
  if (answerWithin !== undefined) target.answerWithin = answerWithin
  const dial = dialer?.(endpoint)
  if (dial !== undefined) target.dial = dial
  if (endpoint.openingBase64 === undefined) return Effect.succeed(target)
  const opening = Base64.decode(endpoint.openingBase64)
  if (Result.isFailure(opening))
    return Effect.fail(
      visorError({
        code: "validation_failed",
        message:
          "The exec server's endpoint carried an opening that is not base64.",
        cause: opening.failure,
      }),
    )
  target.opening = opening.success
  return Effect.succeed(target)
}

export const makeExecEndpoint = <E extends VisorFailure = never>(input: {
  readonly endpoint: ExecEndpointAddress
  readonly reask: Effect.Effect<ExecEndpointAnswer, E>
  readonly gone: string
  readonly dialer?: ExecEndpointDialer<E> | undefined
  readonly answerWithin?: ExecServerAnswerWithin | undefined
}) =>
  Effect.gen(function* () {
    const target = yield* Ref.make(
      yield* execEndpointTarget(
        input.endpoint,
        input.dialer,
        input.answerWithin,
      ),
    )
    const reasking = yield* Effect.cachedInvalidateWithTTL(
      input.reask.pipe(
        Effect.flatMap((answer) =>
          answer.kind === "gone"
            ? Effect.fail(visorError({ code: "shutdown", message: input.gone }))
            : execEndpointTarget(
                answer.endpoint,
                input.dialer,
                input.answerWithin,
              ).pipe(Effect.tap((fresh) => Ref.set(target, fresh))),
        ),
      ),
      "1 second",
    )
    const [askAgain] = reasking
    const once = <A>(
      use: (
        fresh: ExecServerSocketTarget<E>,
      ) => Effect.Effect<A, VisorError | E>,
    ) =>
      Ref.get(target).pipe(
        Effect.flatMap(use),
        Effect.catch((cause: VisorError | E) =>
          execServerUnreached(cause)
            ? askAgain.pipe(Effect.flatMap(use))
            : Effect.fail(cause),
        ),
      )
    const endpoint: ExecEndpoint<E> = {
      exchange: (frame) =>
        once((fresh) =>
          exchangeExecServer(fresh, frame).pipe(
            Effect.flatMap((answer) =>
              decodeJson(answer).pipe(
                Effect.mapError((cause) =>
                  visorError({
                    code: "transport_failed",
                    message:
                      "The exec server answered with JSON the host cannot read.",
                    cause,
                  }),
                ),
              ),
            ),
          ),
        ),
      dial: (opening) => once((fresh) => dialExecServerSocket(fresh)(opening)),
      current: Ref.get(target),
    }
    return endpoint
  })
