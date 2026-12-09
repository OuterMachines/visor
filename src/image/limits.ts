import { Effect, Stream } from "effect"
import { type VisorError, visorError } from "#visor/shared/errors"

const KIB = 1_024
const MIB = 1_048_576
const GIB = 1_073_741_824

export const IMAGE_LIMITS = {
  blobBytes: { value: 8 * GIB, unit: "bytes", what: "one blob" },
  downloadBytes: {
    value: 32 * GIB,
    unit: "bytes",
    what: "an image's layers downloaded",
  },
  unpackedBytes: {
    value: 32 * GIB,
    unit: "bytes",
    what: "an image's layers unpacked",
  },
  entries: { value: 2_000_000, unit: "entries", what: "an image's layers" },
  layers: { value: 256, unit: "layers", what: "one image" },
  entryXattrBytes: {
    value: 64 * KIB,
    unit: "bytes",
    what: "one file's extended attributes",
  },
  extendedHeaderBytes: {
    value: MIB,
    unit: "bytes",
    what: "one tar extended header",
  },
  documentBytes: {
    value: 4 * MIB,
    unit: "bytes",
    what: "a manifest or index",
  },
  configBytes: { value: 16 * MIB, unit: "bytes", what: "an image config" },
  tokenBytes: {
    value: 64 * KIB,
    unit: "bytes",
    what: "a registry's token answer",
  },
  diskBytes: { value: 64 * GIB, unit: "bytes", what: "a root disk" },
} as const satisfies Readonly<
  Record<
    string,
    {
      readonly value: number
      readonly unit: "bytes" | "entries" | "layers"
      readonly what: string
    }
  >
>

export type ImageLimitName = keyof typeof IMAGE_LIMITS

const shown = (value: number, unit: "bytes" | "entries" | "layers") => {
  if (unit !== "bytes") return `${value.toLocaleString("en-US")} ${unit}`
  if (value >= GIB && value % GIB === 0) return `${String(value / GIB)} GiB`
  if (value >= MIB && value % MIB === 0) return `${String(value / MIB)} MiB`
  if (value >= KIB && value % KIB === 0) return `${String(value / KIB)} KiB`
  return `${String(value)} bytes`
}

export const imageLimitText = (name: ImageLimitName) => {
  const limit = IMAGE_LIMITS[name]
  return `visor's ${name} limit of ${shown(limit.value, limit.unit)} for ${limit.what}`
}

export const beyondImageLimit = (name: ImageLimitName, subject: string) =>
  visorError({
    code: "resource_exhausted",
    message: `${subject}, past ${imageLimitText(name)}; visor refuses it.`,
  })

export const withinImageLimit = (
  name: ImageLimitName,
  amount: number,
  subject: string,
) =>
  amount > IMAGE_LIMITS[name].value
    ? Effect.fail(beyondImageLimit(name, subject))
    : Effect.void

export const readBoundedBody = <E, R>(input: {
  readonly body: Stream.Stream<Uint8Array, E, R>
  readonly limit: ImageLimitName
  readonly subject: string
  readonly failed: (cause: E) => VisorError
}) =>
  Effect.gen(function* () {
    const parts: Array<Uint8Array> = []
    let bytes = 0
    yield* input.body.pipe(
      Stream.mapError(input.failed),
      Stream.runForEach((chunk) => {
        bytes += chunk.byteLength
        if (bytes > IMAGE_LIMITS[input.limit].value)
          return Effect.fail(
            beyondImageLimit(
              input.limit,
              `${input.subject} sent more than ${shown(IMAGE_LIMITS[input.limit].value, "bytes")}`,
            ),
          )
        parts.push(chunk.slice())
        return Effect.void
      }),
    )
    const joined = new Uint8Array(bytes)
    let offset = 0
    for (const part of parts) {
      joined.set(part, offset)
      offset += part.length
    }
    return joined
  })
