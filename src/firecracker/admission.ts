import { Clock, Effect, Schema } from "effect"
import {
  FIRECRACKER_BROKER_REQUEST_LIFETIME_MS,
  FirecrackerBrokerPeerRequestSchema,
  FirecrackerPrivilegedBrokerError,
} from "#visor/firecracker/protocol"

type FirecrackerBrokerPeerRequest = Schema.Schema.Type<
  typeof FirecrackerBrokerPeerRequestSchema
>

export const makeFirecrackerBrokerRequestAdmission = (
  callerUid: number,
  credential: string,
) =>
  Effect.sync(() => {
    const held = new Map<string, number>()
    const refusal = (peer: FirecrackerBrokerPeerRequest, now: number) => {
      const request = peer.request
      if (peer.peerUid !== callerUid)
        return "its caller is not the admitted account"
      if (request.credential !== credential)
        return "it does not carry the admitted credential"
      if (request.issuedAtEpochMs > now + 1000)
        return `it was issued ${String(request.issuedAtEpochMs - now)} ms ahead of the broker's clock`
      if (
        request.deadlineEpochMs >
        request.issuedAtEpochMs + FIRECRACKER_BROKER_REQUEST_LIFETIME_MS
      )
        return `its deadline is more than ${String(FIRECRACKER_BROKER_REQUEST_LIFETIME_MS)} ms after it was issued`
      if (request.deadlineEpochMs <= now)
        return `its deadline passed ${String(now - request.deadlineEpochMs)} ms before the worker read it, ${String(now - request.issuedAtEpochMs)} ms after it was issued`
      if (held.has(request.requestId)) return "its request id was already used"
      return undefined
    }
    return (peer: FirecrackerBrokerPeerRequest) =>
      Effect.gen(function* () {
        const now = yield* Clock.currentTimeMillis
        for (const [requestId, deadlineEpochMs] of held) {
          if (deadlineEpochMs >= now) break
          held.delete(requestId)
        }
        const refused = refusal(peer, now)
        if (refused !== undefined)
          return yield* Effect.fail(
            new FirecrackerPrivilegedBrokerError({
              code: "request_authority",
              message: `The privileged broker refused the request because ${refused}.`,
            }),
          )
        held.set(peer.request.requestId, peer.request.deadlineEpochMs)
        return peer.request
      })
  })
