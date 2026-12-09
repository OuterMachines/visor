import { stat } from "node:fs/promises"
import {
  Cache,
  Clock,
  Data,
  Effect,
  Option,
  Predicate,
  Ref,
  Schema,
} from "effect"
import { FileSystem } from "effect/FileSystem"
import { Path } from "effect/Path"
import { APPLE_VIRTUALIZATION_VISOR_NAMES } from "#visor/apple/protocol"
import { sha256Digest } from "#visor/shared/crypto"

const APPLE_DIGEST_MEMO_SCHEMA_VERSION = "visor-apple-digest-memo.v1" as const

export const AppleVirtualizationSha256DigestSchema = Schema.String.check(
  Schema.isPattern(/^sha256:[a-f0-9]{64}$/u),
)

export type AppleVirtualizationSha256Digest = Schema.Schema.Type<
  typeof AppleVirtualizationSha256DigestSchema
>

export type AppleVirtualizationJsonValue = Schema.Schema.Type<
  typeof Schema.Json
>

function sortedKeysReplacer(
  _key: string,
  value: AppleVirtualizationJsonValue,
): AppleVirtualizationJsonValue {
  if (Array.isArray(value) || !Predicate.isObject(value)) return value
  const sorted: Record<string, AppleVirtualizationJsonValue> = {}
  for (const key of Object.keys(value).sort()) {
    const entry = value[key]
    if (Schema.is(Schema.Json)(entry)) sorted[key] = entry
  }
  return sorted
}

export function canonicalJson(value: AppleVirtualizationJsonValue) {
  return JSON.stringify(value, sortedKeysReplacer)
}

export function digestBytes(
  bytes: Uint8Array,
): Effect.Effect<AppleVirtualizationSha256Digest> {
  return sha256Digest(bytes).pipe(Effect.orDie)
}

export function digestText(text: string) {
  return digestBytes(new TextEncoder().encode(text))
}

export function appleGrownDiskDigest(input: {
  readonly baseDigest: string
  readonly bytes: number
  readonly label?: string | undefined
}) {
  return digestText(
    `${input.label ?? APPLE_VIRTUALIZATION_VISOR_NAMES.grownDiskLabel}:${input.baseDigest}:${String(input.bytes)}`,
  )
}

export function digestJson(value: AppleVirtualizationJsonValue) {
  return digestText(canonicalJson(value))
}

export class AppleVirtualizationFileDigestError extends Schema.TaggedError<AppleVirtualizationFileDigestError>()(
  "AppleVirtualizationFileDigestError",
  {
    path: Schema.String,
    message: Schema.String,
  },
) {}

const digestWorkerSource = `
self.onmessage = async (event) => {
  const { path, zeroPaddedToBytes } = event.data
  try {
    const hasher = new Bun.CryptoHasher("sha256")
    let bytes = 0
    for await (const chunk of Bun.file(path).stream()) {
      bytes += chunk.byteLength
      hasher.update(chunk)
    }
    const target = zeroPaddedToBytes ?? bytes
    if (target < bytes) {
      postMessage({ kind: "too_large" })
      return
    }
    const zeroChunk = new Uint8Array(1048576)
    let remaining = target - bytes
    while (remaining > 0) {
      const size = Math.min(remaining, zeroChunk.byteLength)
      hasher.update(zeroChunk.subarray(0, size))
      remaining -= size
    }
    postMessage({ kind: "digested", bytes, sha256: hasher.digest("hex") })
  } catch {
    postMessage({ kind: "unreadable" })
  }
}
`

const DigestWorkerAnswerSchema = Schema.Union([
  Schema.Struct({
    kind: Schema.Literal("digested"),
    bytes: Schema.Number,
    sha256: Schema.String,
  }),
  Schema.Struct({ kind: Schema.Literal("too_large") }),
  Schema.Struct({ kind: Schema.Literal("unreadable") }),
])

const digestOffThread = (input: {
  readonly path: string
  readonly zeroPaddedToBytes?: number
}) =>
  Effect.acquireUseRelease(
    Effect.sync(() => {
      const source = URL.createObjectURL(
        new Blob([digestWorkerSource], { type: "application/javascript" }),
      )
      return { source, worker: new Worker(source) }
    }),
    ({ worker }) =>
      Effect.callback<typeof DigestWorkerAnswerSchema.Type, Schema.SchemaError>(
        (resume) => {
          const decodeAnswer = Schema.decodeUnknownEffect(
            DigestWorkerAnswerSchema,
          )
          worker.onmessage = (event: MessageEvent) =>
            resume(decodeAnswer(event.data))
          worker.onerror = () => resume(Effect.succeed({ kind: "unreadable" }))
          worker.postMessage({
            path: input.path,
            zeroPaddedToBytes: input.zeroPaddedToBytes ?? null,
          })
        },
      ),
    ({ source, worker }) =>
      Effect.sync(() => {
        worker.terminate()
        URL.revokeObjectURL(source)
      }),
  )

export function digestFile(input: {
  readonly path: string
  readonly zeroPaddedToBytes?: number
}): Effect.Effect<
  { readonly digest: AppleVirtualizationSha256Digest; readonly bytes: number },
  AppleVirtualizationFileDigestError,
  FileSystem
> {
  return digestOffThread(input).pipe(
    Effect.orElseSucceed(() => ({ kind: "unreadable" }) as const),
    Effect.flatMap((answer) =>
      answer.kind === "digested"
        ? Effect.succeed({
            digest: `sha256:${answer.sha256}`,
            bytes: answer.bytes,
          })
        : Effect.fail(
            new AppleVirtualizationFileDigestError({
              path: input.path,
              message:
                answer.kind === "too_large"
                  ? "Apple Virtualization artifact exceeds its committed padded size."
                  : "Apple Virtualization artifact bytes could not be read.",
            }),
          ),
    ),
  )
}

export type AppleVirtualizationFileIdentity = {
  readonly stamp: string
  readonly bytes: number
  readonly allocatedBytes: number
}

export function appleVirtualizationFileIdentity(path: string) {
  return Effect.tryPromise(() => stat(path, { bigint: true })).pipe(
    Effect.map((info) =>
      info.isFile()
        ? Option.some({
            stamp: [
              info.dev,
              info.ino,
              info.size,
              info.mtimeNs,
              info.ctimeNs,
              info.birthtimeNs,
            ].join(":"),
            bytes: Number(info.size),
            allocatedBytes: Number(info.blocks * 512n),
          })
        : Option.none<AppleVirtualizationFileIdentity>(),
    ),
    Effect.catch(() => Effect.succeedNone),
  )
}

const AppleVirtualizationDigestMemoSchema = Schema.Struct({
  schemaVersion: Schema.Literal(APPLE_DIGEST_MEMO_SCHEMA_VERSION),
  entries: Schema.Array(
    Schema.Struct({
      path: Schema.String,
      zeroPaddedToBytes: Schema.NullOr(Schema.Int),
      stamp: Schema.String,
      digest: AppleVirtualizationSha256DigestSchema,
    }),
  ),
})

type AppleVirtualizationDigestMemoEntry =
  (typeof AppleVirtualizationDigestMemoSchema.Type)["entries"][number]

const memoKey = (path: string, zeroPaddedToBytes: number | null) =>
  `${path}\u0000${String(zeroPaddedToBytes)}`

class AppleVirtualizationDigestRequest extends Data.Class<{
  readonly file: string
  readonly zeroPaddedToBytes: number | null
  readonly stamp: string
}> {}

export const makeAppleVirtualizationRememberedDigests = (input?: {
  readonly memoFile?: string | undefined
}) =>
  Effect.gen(function* () {
    const fileSystem = yield* FileSystem
    const path = yield* Path
    const memoFile = input?.memoFile
    const writes = yield* Ref.make(0)
    const remembered = yield* Ref.make(
      new Map<string, AppleVirtualizationDigestMemoEntry>(),
    )
    const readMemo = (memoPath: string) =>
      Effect.gen(function* () {
        const memo = yield* fileSystem
          .readFileString(memoPath)
          .pipe(
            Effect.flatMap(
              Schema.decodeUnknownEffect(
                Schema.fromJsonString(AppleVirtualizationDigestMemoSchema),
              ),
            ),
            Effect.option,
          )
        if (Option.isNone(memo)) return
        const present = yield* Effect.filter(memo.value.entries, (entry) =>
          appleVirtualizationFileIdentity(entry.path).pipe(
            Effect.map(
              (identity) =>
                Option.isSome(identity) && identity.value.stamp === entry.stamp,
            ),
          ),
        )
        yield* Ref.update(remembered, (current) => {
          const next = new Map(current)
          for (const entry of present)
            next.set(memoKey(entry.path, entry.zeroPaddedToBytes), entry)
          return next
        })
      })
    const memoReads = yield* Cache.makeWith(readMemo, { capacity: 1 })
    const load =
      memoFile === undefined ? Effect.void : Cache.get(memoReads, memoFile)
    const persist = (memoPath: string) =>
      Effect.gen(function* () {
        const entries = [...(yield* Ref.get(remembered)).values()]
        yield* fileSystem.makeDirectory(path.dirname(memoPath), {
          recursive: true,
          mode: 0o700,
        })
        const write = yield* Ref.updateAndGet(writes, (count) => count + 1)
        const temporary = `${memoPath}.${String(yield* Clock.currentTimeMillis)}.${String(write)}.pending`
        yield* fileSystem.writeFileString(
          temporary,
          canonicalJson({
            schemaVersion: APPLE_DIGEST_MEMO_SCHEMA_VERSION,
            entries,
          }),
          { mode: 0o600 },
        )
        yield* fileSystem.rename(temporary, memoPath)
      }).pipe(
        Effect.catch((cause) =>
          Effect.logWarning(
            "Apple Virtualization could not remember a file digest across restarts.",
            cause,
          ),
        ),
      )
    const hashOnce = (request: AppleVirtualizationDigestRequest) =>
      Effect.gen(function* () {
        const digested = yield* digestFile({
          path: request.file,
          ...(request.zeroPaddedToBytes === null
            ? {}
            : { zeroPaddedToBytes: request.zeroPaddedToBytes }),
        }).pipe(Effect.option)
        if (Option.isNone(digested))
          return Option.none<AppleVirtualizationSha256Digest>()
        const after = yield* appleVirtualizationFileIdentity(request.file)
        if (Option.isSome(after) && after.value.stamp === request.stamp) {
          yield* Ref.update(remembered, (current) =>
            new Map(current).set(
              memoKey(request.file, request.zeroPaddedToBytes),
              {
                path: request.file,
                zeroPaddedToBytes: request.zeroPaddedToBytes,
                stamp: request.stamp,
                digest: digested.value.digest,
              },
            ),
          )
          if (memoFile !== undefined) yield* persist(memoFile)
        }
        return Option.some(digested.value.digest)
      }).pipe(Effect.provideService(FileSystem, fileSystem))
    const hashes = yield* Cache.makeWith(hashOnce, {
      capacity: Number.POSITIVE_INFINITY,
      timeToLive: () => 0,
    })
    const digest = (file: string, zeroPaddedToBytes?: number) =>
      Effect.gen(function* () {
        yield* load
        const padded = zeroPaddedToBytes ?? null
        const identity = yield* appleVirtualizationFileIdentity(file)
        if (Option.isNone(identity))
          return Option.none<{
            readonly digest: AppleVirtualizationSha256Digest
            readonly bytes: number
          }>()
        const known = (yield* Ref.get(remembered)).get(memoKey(file, padded))
        if (known !== undefined && known.stamp === identity.value.stamp)
          return Option.some({
            digest: known.digest,
            bytes: identity.value.bytes,
          })
        const digested = yield* Cache.get(
          hashes,
          new AppleVirtualizationDigestRequest({
            file,
            zeroPaddedToBytes: padded,
            stamp: identity.value.stamp,
          }),
        )
        return Option.map(digested, (value) => ({
          digest: value,
          bytes: identity.value.bytes,
        }))
      })
    const remember = (file: string, digest: AppleVirtualizationSha256Digest) =>
      Effect.gen(function* () {
        yield* load
        const identity = yield* appleVirtualizationFileIdentity(file)
        if (Option.isNone(identity)) return
        yield* Ref.update(remembered, (current) =>
          new Map(current).set(memoKey(file, null), {
            path: file,
            zeroPaddedToBytes: null,
            stamp: identity.value.stamp,
            digest,
          }),
        )
        if (memoFile !== undefined) yield* persist(memoFile)
      })
    return { digest, remember }
  })
