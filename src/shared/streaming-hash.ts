import { createHash } from "node:crypto"
import { Context, Effect, Layer, type Scope } from "effect"
import { systemError, type PlatformError } from "effect/PlatformError"

export type Sha256Hasher = {
  readonly update: (bytes: Uint8Array) => Effect.Effect<void, PlatformError>
  readonly finalize: Effect.Effect<Uint8Array, PlatformError>
}

export class StreamingHash extends Context.Service<
  StreamingHash,
  {
    readonly makeSha256: Effect.Effect<Sha256Hasher, PlatformError, Scope.Scope>
    readonly sha256: (
      bytes: Uint8Array,
    ) => Effect.Effect<Uint8Array, PlatformError>
  }
>()("@outermachines/visor/StreamingHash") {}

const BYTES_BETWEEN_YIELDS = 4 * 1024 * 1024

const hashFailure = (method: string) => (cause: unknown) =>
  systemError({
    _tag: "Unknown",
    module: "StreamingHash",
    method,
    cause,
  })

export const streamingHashLayer = Layer.sync(StreamingHash, () => {
  let hashedSinceYield = 0
  return {
    makeSha256: Effect.gen(function* () {
      const hash = yield* Effect.acquireRelease(
        Effect.try({
          try: () => createHash("sha256"),
          catch: hashFailure("makeSha256"),
        }),
        (hash) =>
          Effect.sync(() => {
            hash.destroy()
          }),
      )
      return {
        update: (bytes: Uint8Array) =>
          Effect.try({
            try: () => {
              hash.update(bytes)
              hashedSinceYield += bytes.byteLength
              const yields = hashedSinceYield >= BYTES_BETWEEN_YIELDS
              if (yields) hashedSinceYield = 0
              return yields
            },
            catch: hashFailure("update"),
          }).pipe(
            Effect.flatMap((yields) =>
              yields ? Effect.yieldNow : Effect.void,
            ),
          ),
        finalize: Effect.try({
          try: () => new Uint8Array(hash.digest()),
          catch: hashFailure("finalize"),
        }),
      }
    }),
    sha256: (bytes: Uint8Array) =>
      Effect.try({
        try: () => new Uint8Array(createHash("sha256").update(bytes).digest()),
        catch: hashFailure("sha256"),
      }),
  }
})
