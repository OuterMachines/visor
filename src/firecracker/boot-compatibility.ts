import {
  PositiveIntegerSchema,
  RefSchema,
  Sha256Schema,
} from "#visor/shared/primitives"
import { Schema } from "effect"
import { FirecrackerArchitectureSchema } from "#visor/firecracker/cell-contract"

export const FIRECRACKER_COMPATIBILITY_IDENTITY_SCHEMA_VERSION =
  "visor.firecracker-compatibility-identity.v1" as const

export const FIRECRACKER_STATE_FLIP_DEADLINE_MAX_MS = 40_000

export const FirecrackerCompatibilityIdentitySchema = Schema.Struct({
  schemaVersion: Schema.Literal(
    FIRECRACKER_COMPATIBILITY_IDENTITY_SCHEMA_VERSION,
  ),
  providerId: Schema.Literal("visor-firecracker"),
  architecture: FirecrackerArchitectureSchema,
  firecracker: Schema.Struct({
    version: RefSchema,
    digest: Sha256Schema,
  }),
  guestKernelDigest: Sha256Schema,
  rootfsDigest: Sha256Schema,
  execServer: Schema.Struct({
    protocolVersion: RefSchema,
  }),
  cpuTemplate: Schema.NullOr(RefSchema),
  cpuModelFingerprint: Sha256Schema,
  smt: Schema.Boolean,
  storageFormat: Schema.Literal("ext4_private_generation"),
}).check(
  Schema.makeFilter((identity) =>
    identity.architecture === "aarch64" && identity.smt
      ? "Firecracker refuses SMT machine configuration on aarch64."
      : undefined,
  ),
)

export type FirecrackerCompatibilityIdentity = Schema.Schema.Type<
  typeof FirecrackerCompatibilityIdentitySchema
>

const TokenBucketSchema = Schema.Struct({
  size: PositiveIntegerSchema,
  refillTimeMs: PositiveIntegerSchema,
  oneTimeBurst: Schema.NullOr(PositiveIntegerSchema),
})

export const FirecrackerRateLimiterPatchSchema = Schema.Struct({
  device: Schema.Literals(["drive", "network_interface"]),
  deviceId: RefSchema,
  bandwidth: Schema.NullOr(TokenBucketSchema),
  ops: Schema.NullOr(TokenBucketSchema),
})
