import { timingSafeEqual } from "node:crypto"
import { Effect, Schema } from "effect"
import * as Hex from "effect/encoding/Hex"
import {
  EXEC_FENCE_PROTOCOL_VERSION,
  type ExecFenceMetadata,
} from "#visor/agent/protocol"
import { randomBytes, sha256 } from "#visor/shared/crypto"
import { PositiveIntegerSchema, RefSchema } from "#visor/shared/primitives"

export const VmLeaseTokenSchema = Schema.String.check(
  Schema.isPattern(/^[a-f0-9]{64}$/u),
)

export const VmLeaseSchema = Schema.Struct({
  leaseId: RefSchema,
  epoch: PositiveIntegerSchema,
  token: VmLeaseTokenSchema,
})
export type VmLease = Schema.Schema.Type<typeof VmLeaseSchema>

export type VmLeaseRefusal = "stale_lease" | "lease_refused"

const tokenHashOf = (token: string) =>
  sha256(new TextEncoder().encode(token)).pipe(
    Effect.map((digest) => `sha256:${Hex.encode(digest)}`),
  )

const newToken = randomBytes(32).pipe(Effect.map((bytes) => Hex.encode(bytes)))

export const issueVmLease = (input: {
  readonly leaseId?: string | undefined
  readonly epoch: number
}) =>
  Effect.gen(function* () {
    const leaseId =
      input.leaseId ?? `lease_${Hex.encode(yield* randomBytes(16))}`
    const token = yield* newToken
    const lease: VmLease = { leaseId, epoch: input.epoch, token }
    const fence: ExecFenceMetadata = {
      protocol: EXEC_FENCE_PROTOCOL_VERSION,
      leaseId,
      epoch: input.epoch,
      tokenHash: yield* tokenHashOf(token),
    }
    return { lease, fence }
  })

export const raiseVmLease = (held: ExecFenceMetadata) =>
  issueVmLease({ leaseId: held.leaseId, epoch: held.epoch + 1 })

export const vmLeaseRefusal = (input: {
  readonly held: ExecFenceMetadata
  readonly presented: VmLease
}): Effect.Effect<VmLeaseRefusal | null> =>
  tokenHashOf(input.presented.token).pipe(
    Effect.map((presentedHash) => {
      if (
        input.presented.leaseId !== input.held.leaseId ||
        input.presented.epoch !== input.held.epoch
      )
        return "stale_lease" as const
      const left = new TextEncoder().encode(presentedHash)
      const right = new TextEncoder().encode(input.held.tokenHash)
      return left.byteLength === right.byteLength &&
        timingSafeEqual(left, right)
        ? null
        : ("lease_refused" as const)
    }),
    Effect.orElseSucceed(() => "lease_refused" as const),
  )
