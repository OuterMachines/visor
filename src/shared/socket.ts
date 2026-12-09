import { Effect, FiberSet, type Scope } from "effect"
import type { NonEmptyReadonlyArray } from "effect/Array"
import * as Socket from "effect/socket/Socket"

export type SocketRunOptions = {
  readonly onOpen?: Effect.Effect<void> | undefined
  readonly endSucceeds?: boolean | undefined
}

type SocketFrameHandler<F, A, E, R> = (
  frame: F,
) => Effect.Effect<A, E, R> | void

const runFrames = <F, A, E, R>(
  acquire: Effect.Effect<
    Effect.Effect<NonEmptyReadonlyArray<F>, Socket.SocketError>,
    Socket.SocketError,
    Scope.Scope
  >,
  handler: SocketFrameHandler<F, A, E, R>,
  options: SocketRunOptions | undefined,
): Effect.Effect<void, Socket.SocketError | E, R> => {
  const run = Effect.scoped(
    Effect.gen(function* () {
      const fibers = yield* FiberSet.make<A, E>()
      const fork = yield* FiberSet.runtime(fibers)<R>()
      const pull = yield* acquire
      if (options?.onOpen !== undefined) yield* options.onOpen
      const read = Effect.gen(function* () {
        while (true) {
          const frames = yield* pull
          for (const frame of frames) {
            const result = handler(frame)
            if (Effect.isEffect(result)) fork(result)
          }
        }
      })
      return yield* Effect.raceFirst(read, FiberSet.join(fibers))
    }),
  )
  return options?.endSucceeds === true
    ? run.pipe(
        Effect.catchIf(
          (error) =>
            Socket.isSocketError(error) &&
            error.reason._tag === "SocketCloseError" &&
            error.reason.code === 1000,
          () => Effect.void,
        ),
      )
    : run
}

export const runSocketRaw = <A, E = never, R = never>(
  socket: Socket.Socket,
  handler: SocketFrameHandler<Uint8Array | string, A, E, R>,
  options?: SocketRunOptions,
) =>
  runFrames(
    Effect.map(socket.reader, (reader) => reader.pull),
    handler,
    options,
  )

export const runSocket = <A, E = never, R = never>(
  socket: Socket.Socket,
  handler: SocketFrameHandler<Uint8Array, A, E, R>,
  options?: SocketRunOptions,
) => runFrames(Socket.readerBytes(socket), handler, options)

export const runSocketString = <A, E = never, R = never>(
  socket: Socket.Socket,
  handler: SocketFrameHandler<string, A, E, R>,
  options?: SocketRunOptions,
) => runFrames(Socket.readerString(socket), handler, options)
