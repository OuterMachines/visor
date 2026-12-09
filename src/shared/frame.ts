import * as Data from "effect/Data"
import * as Result from "effect/Result"
import * as Schema from "effect/Schema"

export const FRAME_LENGTH_BYTES = 4

export class FrameError extends Data.TaggedError("FrameError")<{
  readonly code: "frame_too_large" | "frame_unreadable"
  readonly message: string
}> {}

export type Frame = {
  readonly tag: number | undefined
  readonly payload: Uint8Array
}

function writeFrameLength(frame: Uint8Array, offset: number, length: number) {
  frame[offset] = length >>> 24
  frame[offset + 1] = length >>> 16
  frame[offset + 2] = length >>> 8
  frame[offset + 3] = length
}

function readFrameLength(bytes: Uint8Array, offset: number) {
  return (
    ((bytes[offset]! << 24) |
      (bytes[offset + 1]! << 16) |
      (bytes[offset + 2]! << 8) |
      bytes[offset + 3]!) >>>
    0
  )
}

export function encodeFrame(payload: Uint8Array, tag?: number) {
  const header = tag === undefined ? FRAME_LENGTH_BYTES : FRAME_LENGTH_BYTES + 1
  const frame = new Uint8Array(header + payload.byteLength)
  if (tag !== undefined) frame[0] = tag
  writeFrameLength(frame, header - FRAME_LENGTH_BYTES, payload.byteLength)
  frame.set(payload, header)
  return frame
}

const textEncoder = new TextEncoder()

export function encodeTextFrame(text: string) {
  const length = Buffer.byteLength(text)
  const frame = new Uint8Array(FRAME_LENGTH_BYTES + length)
  writeFrameLength(frame, 0, length)
  textEncoder.encodeInto(text, frame.subarray(FRAME_LENGTH_BYTES))
  return frame
}

const RELEASED_HOLD_BYTES = 1 << 16

export function makeFrameReader(options: {
  readonly maxFrameBytes: number
  readonly tagged?: (frameIndex: number) => boolean
  readonly framesViewPushedChunks?: boolean
}) {
  let held: Uint8Array = new Uint8Array(0)
  let heldBytes = 0
  let frameIndex = 0
  let awaitedBytes = 0
  const tagged = options.tagged ?? (() => false)
  const viewsChunks = options.framesViewPushedChunks === true
  const hold = (bytes: Uint8Array) => {
    const needed = heldBytes + bytes.byteLength
    if (needed > held.byteLength) {
      const grown = new Uint8Array(
        Math.max(needed, viewsChunks ? awaitedBytes : held.byteLength * 2),
      )
      grown.set(held.subarray(0, heldBytes))
      held = grown
    }
    held.set(bytes, heldBytes)
    heldBytes = needed
  }
  const push = (
    chunk: Uint8Array,
  ): Result.Result<ReadonlyArray<Frame>, FrameError> => {
    const continuing = heldBytes > 0
    if (continuing) hold(chunk)
    const bytes = continuing ? held.subarray(0, heldBytes) : chunk
    const frames: Array<Frame> = []
    let offset = 0
    let lent = false
    awaitedBytes = 0
    while (true) {
      const tag = tagged(frameIndex)
      const header = tag ? FRAME_LENGTH_BYTES + 1 : FRAME_LENGTH_BYTES
      if (bytes.byteLength - offset < header) break
      const length = readFrameLength(
        bytes,
        offset + header - FRAME_LENGTH_BYTES,
      )
      if (length > options.maxFrameBytes)
        return Result.fail(
          new FrameError({
            code: "frame_too_large",
            message: `A frame of ${length} bytes is over the ${options.maxFrameBytes} bytes its channel admits.`,
          }),
        )
      const end = offset + header + length
      if (bytes.byteLength < end) {
        awaitedBytes = header + length
        break
      }
      frames.push({
        tag: tag ? bytes[offset] : undefined,
        payload: viewsChunks
          ? bytes.subarray(offset + header, end)
          : bytes.slice(offset + header, end),
      })
      lent = lent || (viewsChunks && continuing)
      offset = end
      frameIndex += 1
    }
    if (lent) {
      const tail = held.subarray(offset, heldBytes)
      held = new Uint8Array(0)
      heldBytes = 0
      if (tail.byteLength > 0) hold(tail)
    } else if (continuing) {
      held.copyWithin(0, offset, heldBytes)
      heldBytes -= offset
    } else if (offset < chunk.byteLength) hold(chunk.subarray(offset))
    if (heldBytes === 0 && held.byteLength > RELEASED_HOLD_BYTES)
      held = new Uint8Array(0)
    return Result.succeed(frames)
  }
  return {
    push,
    pendingBytes: () => heldBytes,
    reset: () => {
      held = new Uint8Array(0)
      heldBytes = 0
    },
  }
}

export type FrameReader = ReturnType<typeof makeFrameReader>

export function jsonFrameCodec<S extends Schema.ConstraintDecoder<object>>(
  schema: S,
) {
  const decodeText = new TextDecoder("utf-8", { fatal: true })
  const decode = Schema.decodeUnknownResult(Schema.fromJsonString(schema))
  return {
    encode: (value: S["Type"]) => encodeTextFrame(JSON.stringify(value)),
    decode: (payload: Uint8Array): Result.Result<S["Type"], FrameError> =>
      Result.try({
        try: () => decodeText.decode(payload),
        catch: () =>
          new FrameError({
            code: "frame_unreadable",
            message: "A frame was not UTF-8 text.",
          }),
      }).pipe(
        Result.flatMap((text) =>
          decode(text).pipe(
            Result.mapError(
              (issue) =>
                new FrameError({
                  code: "frame_unreadable",
                  message: `A frame did not match its channel's schema: ${issue.message}`,
                }),
            ),
          ),
        ),
      ),
  }
}
