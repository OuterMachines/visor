import * as Net from "node:net"
import { Effect, FileSystem, Option, Path } from "effect"
import { openDescriptorHandover } from "#visor/apple/descriptor-handover"
import { type VisorError, visorError } from "#visor/shared/errors"

const HANDOVER_SOCKET_NAME = "v"
const NOTIFY_SOCKET_NAME = "n"
const MOST_HELD = 64
const NOTIFY_LINE_BYTES = 512
const TAKE_TRIES = 20
const TAKE_PAUSE_MS = 10

export type AppleDialIn = {
  readonly handoverSocketPath: string
  readonly notifySocketPath: string
}

const listenAt = (
  socketPath: string,
  onConnection: (socket: Net.Socket) => void,
) =>
  Effect.acquireRelease(
    Effect.callback<Net.Server, VisorError>((resume) => {
      const server = Net.createServer(onConnection)
      server.once("error", (cause) =>
        resume(
          Effect.fail(
            visorError({
              code: "provider_unavailable",
              message: `visor could not listen at ${socketPath} for its VMs: ${cause.message}`,
              cause,
            }),
          ),
        ),
      )
      server.listen(socketPath, () => resume(Effect.succeed(server)))
    }),
    (server) => Effect.sync(() => server.close()),
  )

export const openAppleDialIn = (input: {
  readonly folder: string
  readonly onSocket: (socket: Net.Socket) => void
}) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    yield* fs
      .makeDirectory(input.folder, { recursive: true, mode: 0o700 })
      .pipe(
        Effect.mapError((cause) =>
          visorError({
            code: "provider_unavailable",
            message: `visor could not make ${input.folder}: ${cause.message}`,
            cause,
          }),
        ),
      )
    const handoverSocketPath = path.join(input.folder, HANDOVER_SOCKET_NAME)
    const notifySocketPath = path.join(input.folder, NOTIFY_SOCKET_NAME)
    const handover = yield* openDescriptorHandover(handoverSocketPath, {
      keepsUnexpected: MOST_HELD,
    })
    const adopt = (nonce: string, tried: number) => {
      const taken = handover.take(nonce)
      if (Option.isSome(taken)) {
        input.onSocket(Net.connect({ fd: taken.value, port: 0 }))
        return
      }
      if (tried < TAKE_TRIES)
        setTimeout(() => adopt(nonce, tried + 1), TAKE_PAUSE_MS)
    }
    yield* fs.remove(notifySocketPath, { force: true }).pipe(Effect.ignore)
    yield* listenAt(notifySocketPath, (socket) => {
      let pending = ""
      socket.setEncoding("utf8")
      socket.on("error", () => socket.destroy())
      socket.on("data", (chunk: string) => {
        pending += chunk
        for (
          let end = pending.indexOf("\n");
          end >= 0;
          end = pending.indexOf("\n")
        ) {
          const nonce = pending.slice(0, end)
          pending = pending.slice(end + 1)
          if (nonce.length > 0) adopt(nonce, 0)
        }
        if (pending.length > NOTIFY_LINE_BYTES) socket.destroy()
      })
    })
    yield* fs.chmod(notifySocketPath, 0o600).pipe(
      Effect.mapError((cause) =>
        visorError({
          code: "provider_unavailable",
          message: `visor could not keep ${notifySocketPath} to itself: ${cause.message}`,
          cause,
        }),
      ),
    )
    yield* Effect.addFinalizer(() =>
      fs.remove(notifySocketPath, { force: true }).pipe(Effect.ignore),
    )
    const opened: AppleDialIn = { handoverSocketPath, notifySocketPath }
    return opened
  })
