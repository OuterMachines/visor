import * as Net from "node:net"
import { Effect, Option, Schema } from "effect"
import type { FirecrackerCellTarget } from "#visor/firecracker/host-broker"
import { FirecrackerVmError } from "#visor/firecracker/vms"

const DIAL_ANSWER_WAIT_MS = 10_000
const DIAL_ANSWER_LINE_BYTES = 8_192

const DialAnswerSchema = Schema.Struct({
  id: Schema.String,
  ok: Schema.Boolean,
  error: Schema.optional(Schema.String),
})
type DialAnswer = Schema.Schema.Type<typeof DialAnswerSchema>
const decodeAnswer = Schema.decodeUnknownOption(
  Schema.fromJsonString(DialAnswerSchema),
)

type DialMessage =
  | {
      readonly op: "listen"
      readonly placeId: string
      readonly generation: number
      readonly socketPath: string
      readonly uid: number
      readonly gid: number
    }
  | {
      readonly op: "unlisten"
      readonly placeId: string
      readonly generation: number
    }

const refusedListen = (reason: string) =>
  new FirecrackerVmError({
    code: "launch_failed",
    message: `The root broker did not listen for this Firecracker VM's exec server: ${reason}.`,
    retryable: false,
  })

type FirecrackerDialHost = {
  readonly listen: (input: {
    readonly target: FirecrackerCellTarget
    readonly socketPath: string
    readonly uid: number
    readonly gid: number
  }) => Effect.Effect<void, FirecrackerVmError>
  readonly unlisten: (target: FirecrackerCellTarget) => Effect.Effect<void>
}

export const makeFirecrackerDialHost = (
  workerSocketPath: string,
): FirecrackerDialHost => {
  let connection: Net.Socket | undefined
  let received = ""
  let sent = 0
  const waiting = new Map<string, (answer: DialAnswer) => void>()
  const endAll = (reason: string) => {
    for (const [id, finish] of waiting) {
      waiting.delete(id)
      finish({ id, ok: false, error: reason })
    }
  }
  const open = () => {
    const socket = Net.connect(workerSocketPath)
    socket.setEncoding("utf8")
    socket.on("data", (chunk: string) => {
      received += chunk
      for (
        let end = received.indexOf("\n");
        end >= 0;
        end = received.indexOf("\n")
      ) {
        const answer = decodeAnswer(received.slice(0, end))
        received = received.slice(end + 1)
        if (Option.isNone(answer)) continue
        const finish = waiting.get(answer.value.id)
        waiting.delete(answer.value.id)
        finish?.(answer.value)
      }
      if (received.length > DIAL_ANSWER_LINE_BYTES) socket.destroy()
    })
    const gone = () => {
      if (connection === socket) connection = undefined
      received = ""
      endAll("its connection to the root broker closed")
    }
    socket.on("error", gone)
    socket.on("close", gone)
    connection = socket
    return socket
  }
  const send = (message: DialMessage) =>
    Effect.callback<void, FirecrackerVmError>((resume) => {
      sent += 1
      const id = String(sent)
      const timer = setTimeout(() => {
        waiting.delete(id)
        resume(Effect.fail(refusedListen("it did not answer in 10 seconds")))
      }, DIAL_ANSWER_WAIT_MS)
      waiting.set(id, (answer) => {
        clearTimeout(timer)
        resume(
          answer.ok
            ? Effect.void
            : Effect.fail(refusedListen(answer.error ?? "it refused")),
        )
      })
      ;(connection ?? open()).write(`${JSON.stringify({ id, ...message })}\n`)
      return Effect.sync(() => {
        clearTimeout(timer)
        waiting.delete(id)
      })
    })
  return {
    listen: (input) =>
      send({
        op: "listen",
        placeId: input.target.placeId,
        generation: input.target.generation,
        socketPath: input.socketPath,
        uid: input.uid,
        gid: input.gid,
      }),
    unlisten: (target) =>
      send({
        op: "unlisten",
        placeId: target.placeId,
        generation: target.generation,
      }).pipe(Effect.ignore),
  }
}
