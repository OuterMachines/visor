import { Effect, Option, Result, Schema } from "effect"
import * as Base64Url from "effect/encoding/Base64Url"
import { FileSystem } from "effect/FileSystem"
import { Path } from "effect/Path"
import { canonicalJson } from "#visor/apple/digest"
import {
  type AppleVirtualizationBrokerReattach,
  type AppleVirtualizationBrokerRequest,
  type AppleVirtualizationBrokerUnsignedRequest,
  APPLE_VIRTUALIZATION_BROKER_PROTOCOL_VERSION,
  AppleVirtualizationBrokerUnsignedReattachSchema,
  AppleVirtualizationBrokerUnsignedRequestSchema,
  AppleVirtualizationStartupLeaseSchema,
  VIRTUALIZATION_BROKER_REATTACH_SCHEMA_VERSION,
} from "#visor/apple/protocol"
import { hmacSha256, randomBytes, randomUUIDv4 } from "#visor/shared/crypto"
import { visorError } from "#visor/shared/errors"

const LEASE_KEY_BYTES = 32

export const AppleLeaseSchema = AppleVirtualizationStartupLeaseSchema

export type AppleLease = Schema.Schema.Type<typeof AppleLeaseSchema>

const newKey = randomBytes(LEASE_KEY_BYTES).pipe(
  Effect.map((bytes) => Base64Url.encode(bytes)),
  Effect.orDie,
)

export const APPLE_LEASE_WITHOUT_EXPIRY_EPOCH_MS = Number.MAX_SAFE_INTEGER

export const mintLease = (input: {
  readonly leaseId?: string | undefined
  readonly epoch?: number | undefined
  readonly expiresAtEpochMs: number
}) =>
  Effect.gen(function* () {
    const leaseId =
      input.leaseId ?? `lease_${yield* randomUUIDv4.pipe(Effect.orDie)}`
    const lease: AppleLease = {
      leaseId,
      epoch: input.epoch ?? 1,
      key: yield* newKey,
      expiresAtEpochMs: input.expiresAtEpochMs,
    }
    return lease
  })

export const nextLease = (
  lease: AppleLease,
  expiresAtEpochMs = lease.expiresAtEpochMs,
) =>
  Effect.map(
    newKey,
    (key): AppleLease => ({
      leaseId: lease.leaseId,
      epoch: lease.epoch + 1,
      key,
      expiresAtEpochMs,
    }),
  )

export const newestLease = (
  lease: AppleLease,
  pendingLease: AppleLease | undefined,
) =>
  pendingLease !== undefined &&
  pendingLease.leaseId === lease.leaseId &&
  pendingLease.epoch > lease.epoch
    ? pendingLease
    : lease

const keyBytes = (lease: AppleLease) => {
  const decoded = Base64Url.decode(lease.key)
  return Result.isSuccess(decoded) &&
    decoded.success.byteLength === LEASE_KEY_BYTES
    ? Effect.succeed(decoded.success)
    : Effect.fail(
        visorError({
          code: "validation_failed",
          message: "The lease key is not 32 base64url bytes.",
        }),
      )
}

const macOf = (
  lease: AppleLease,
  encoded: Schema.Schema.Type<typeof Schema.Json>,
) =>
  Effect.gen(function* () {
    const key = yield* keyBytes(lease)
    const digest = yield* hmacSha256(
      key,
      new TextEncoder().encode(canonicalJson(encoded)),
    ).pipe(
      Effect.mapError((cause) =>
        visorError({
          code: "validation_failed",
          message: "The lease could not sign the request.",
          cause,
        }),
      ),
    )
    return Base64Url.encode(digest)
  })

const encodeUnsignedRequest = Schema.encodeEffect(
  AppleVirtualizationBrokerUnsignedRequestSchema,
)
const encodeUnsignedReattach = Schema.encodeEffect(
  AppleVirtualizationBrokerUnsignedReattachSchema,
)

const unencodable = () =>
  visorError({
    code: "validation_failed",
    message: "The request could not be encoded for signing.",
  })

export const signRequest = (
  lease: AppleLease,
  request: AppleVirtualizationBrokerUnsignedRequest,
): Effect.Effect<
  AppleVirtualizationBrokerRequest,
  ReturnType<typeof visorError>
> =>
  Effect.gen(function* () {
    if (
      request.lease.leaseId !== lease.leaseId ||
      request.lease.epoch !== lease.epoch
    )
      return yield* Effect.fail(
        visorError({
          code: "validation_failed",
          message: "The request names a lease other than the one signing it.",
        }),
      )
    const encoded = yield* encodeUnsignedRequest(request).pipe(
      Effect.mapError(unencodable),
    )
    return { ...request, mac: yield* macOf(lease, encoded) }
  })

export const leaseProof = (input: {
  readonly vmId: string
  readonly lease: AppleLease
}): Effect.Effect<
  AppleVirtualizationBrokerReattach,
  ReturnType<typeof visorError>
> =>
  Effect.gen(function* () {
    const unsigned = {
      schemaVersion: VIRTUALIZATION_BROKER_REATTACH_SCHEMA_VERSION,
      protocolVersion: APPLE_VIRTUALIZATION_BROKER_PROTOCOL_VERSION,
      vmId: input.vmId,
      lease: { leaseId: input.lease.leaseId, epoch: input.lease.epoch },
      nonce: `reattach_${yield* randomUUIDv4.pipe(Effect.orDie)}`,
    } as const
    const encoded = yield* encodeUnsignedReattach(unsigned).pipe(
      Effect.mapError(unencodable),
    )
    return { ...unsigned, mac: yield* macOf(input.lease, encoded) }
  })

const LeaseFileSchema = Schema.Struct({
  vmId: Schema.String,
  lease: AppleLeaseSchema,
})

export type AppleLeaseFile = Schema.Schema.Type<typeof LeaseFileSchema>

export const writeLeaseFile = (file: string, value: AppleLeaseFile) =>
  Effect.gen(function* () {
    const fileSystem = yield* FileSystem
    const path = yield* Path
    yield* fileSystem.makeDirectory(path.dirname(file), {
      recursive: true,
      mode: 0o700,
    })
    const pending = `${file}.pending`
    yield* fileSystem.writeFileString(
      pending,
      canonicalJson(
        yield* Schema.encodeEffect(LeaseFileSchema)(value).pipe(Effect.orDie),
      ),
      { mode: 0o600 },
    )
    yield* fileSystem.chmod(pending, 0o600)
    yield* fileSystem.rename(pending, file)
  })

export const readLeaseFile = (file: string) =>
  Effect.gen(function* () {
    const fileSystem = yield* FileSystem
    const text = yield* fileSystem.readFileString(file).pipe(Effect.option)
    if (Option.isNone(text)) return Option.none<AppleLeaseFile>()
    return yield* Schema.decodeUnknownEffect(
      Schema.fromJsonString(LeaseFileSchema),
    )(text.value).pipe(Effect.option)
  })
