import {
  createHash,
  createHmac,
  randomBytes as nodeRandomBytes,
  randomUUID,
} from "node:crypto"
import { Effect } from "effect"
import * as Hex from "effect/encoding/Hex"
import { systemError } from "effect/PlatformError"

const cryptoFailure = (method: string) => (cause: unknown) =>
  systemError({
    _tag: "Unknown",
    module: "Crypto",
    method,
    cause,
  })

export const randomBytes = (size: number) =>
  Effect.try({
    try: () => new Uint8Array(nodeRandomBytes(size)),
    catch: cryptoFailure("randomBytes"),
  })

export const randomUUIDv4 = Effect.try({
  try: () => randomUUID(),
  catch: cryptoFailure("randomUUIDv4"),
})

export const sha256 = (bytes: Uint8Array) =>
  Effect.try({
    try: () => new Uint8Array(createHash("sha256").update(bytes).digest()),
    catch: cryptoFailure("sha256"),
  })

export const sha256Digest = (bytes: Uint8Array) =>
  sha256(bytes).pipe(
    Effect.map((hash) => `sha256:${Hex.encode(hash)}` as const),
  )

export const hmacSha256 = (key: Uint8Array, bytes: Uint8Array) =>
  Effect.try({
    try: () => new Uint8Array(createHmac("sha256", key).update(bytes).digest()),
    catch: cryptoFailure("hmacSha256"),
  })
