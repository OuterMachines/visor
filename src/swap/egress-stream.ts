import type {
  IncomingMessage,
  OutgoingHttpHeaders,
  ServerResponse,
} from "node:http"
import type { Duplex } from "node:stream"
import {
  reflectionScanner,
  responseContainsCredential,
} from "#visor/swap/response-scan"

type EgressDirection = {
  bytes: number
  frames: number
  readonly ceiling: number
}

export type EgressCallMeter = {
  readonly sent: (bytes: Uint8Array) => boolean
  readonly received: (bytes: Uint8Array) => boolean
  readonly requestBytes: () => number
  readonly responseBytes: () => number
  readonly requestFrames: () => number
  readonly responseFrames: () => number
  readonly firstByteAt: () => number | undefined
}

export type EgressCallMeterInput = {
  readonly ceilings?: {
    readonly request?: number
    readonly response?: number
  }
  readonly account?: (bytes: number) => boolean
  readonly now?: () => number
}

export function egressCallMeter(input: EgressCallMeterInput): EgressCallMeter {
  const now = input.now ?? Date.now
  const direction = (ceiling: number | undefined): EgressDirection => ({
    bytes: 0,
    frames: 0,
    ceiling: ceiling ?? Number.POSITIVE_INFINITY,
  })
  const request = direction(input.ceilings?.request)
  const response = direction(input.ceilings?.response)
  let firstByteAt: number | undefined
  const count = (into: EgressDirection, bytes: Uint8Array) => {
    if (into.bytes + bytes.byteLength > into.ceiling) return false
    into.bytes += bytes.byteLength
    into.frames += 1
    return input.account?.(bytes.byteLength) ?? true
  }
  return {
    sent: (bytes) => count(request, bytes),
    received: (bytes) => {
      firstByteAt ??= now()
      return count(response, bytes)
    },
    requestBytes: () => request.bytes,
    responseBytes: () => response.bytes,
    requestFrames: () => request.frames,
    responseFrames: () => response.frames,
    firstByteAt: () => firstByteAt,
  }
}

export type EgressTunnelEnding =
  | "closed"
  | "limit"
  | "reflection"
  | "client_failed"
  | "upstream_failed"

export function egressTunnel(input: {
  readonly client: Duplex
  readonly upstream: Duplex
  readonly opening: Uint8Array
  readonly meter: EgressCallMeter
  readonly secrets?: ReadonlyArray<string>
  readonly finish: (ending: EgressTunnelEnding) => void
}) {
  const { client, upstream, meter } = input
  const reflected = reflectionScanner(input.secrets ?? [])
  let finished = false
  const end = (ending: EgressTunnelEnding) => {
    if (finished) return
    finished = true
    client.destroy()
    upstream.destroy()
    input.finish(ending)
  }
  client.on("error", () => end("client_failed"))
  upstream.on("error", () => end("upstream_failed"))
  client.once("close", () => end("closed"))
  upstream.once("close", () => end("closed"))
  if (input.opening.byteLength > 0) {
    if (!meter.sent(input.opening)) return end("limit")
    upstream.write(input.opening)
  }
  client.on("data", (chunk: Buffer) => {
    if (finished) return
    if (!meter.sent(chunk)) return end("limit")
    if (!upstream.write(chunk)) client.pause()
  })
  upstream.on("drain", () => client.resume())
  upstream.on("data", (chunk: Buffer) => {
    if (finished) return
    if (!meter.received(chunk)) return end("limit")
    if (reflected(chunk)) return end("reflection")
    if (!client.write(chunk)) upstream.pause()
  })
  client.on("drain", () => upstream.resume())
  client.once("end", () => upstream.end())
  upstream.once("end", () => client.end())
}

export type EgressResponseEnding =
  | "complete"
  | "limit"
  | "reflection"
  | "upstream_failed"

function textHeaders(headers: OutgoingHttpHeaders) {
  return Object.fromEntries(
    Object.entries(headers).flatMap(([name, value]) =>
      value === undefined ? [] : [[name, String(value)] as const],
    ),
  )
}

export function egressResponse(input: {
  readonly upstream: IncomingMessage
  readonly response: ServerResponse
  readonly status: number
  readonly headers: OutgoingHttpHeaders
  readonly meter: EgressCallMeter
  readonly credential?: {
    readonly secrets: ReadonlyArray<string>
    readonly answered?: (
      status: number,
      headers: Readonly<Record<string, string>>,
    ) => Promise<void>
  }
  readonly finish: (ending: EgressResponseEnding) => void
}) {
  const { upstream, response, status, meter } = input
  let stopped = false
  const stop = (ending: EgressResponseEnding) => {
    if (stopped) return
    stopped = true
    if (ending !== "complete") upstream.destroy()
    input.finish(ending)
  }
  upstream.once("error", () => stop("upstream_failed"))
  const credential = input.credential
  if (credential === undefined) {
    response.writeHead(status, input.headers)
    upstream.on("data", (chunk: Buffer) => {
      if (stopped) return
      if (!meter.received(chunk)) return stop("limit")
      if (!response.write(chunk)) upstream.pause()
    })
    response.on("drain", () => upstream.resume())
    upstream.once("end", () => {
      if (stopped) return
      response.end()
      stop("complete")
    })
    return
  }
  const relayedText = textHeaders(input.headers)
  const reflected = (body: Buffer, headers: Readonly<Record<string, string>>) =>
    responseContainsCredential({
      body,
      headers,
      credentials: credential.secrets,
    })
  if (reflected(Buffer.alloc(0), relayedText)) return stop("reflection")
  let held = Buffer.alloc(0)
  let opened: Promise<void> | undefined
  let written = Promise.resolve()
  const open = () =>
    (opened ??= (
      credential.answered?.(status, relayedText) ?? Promise.resolve()
    )
      .catch(() => undefined)
      .then(() => {
        if (!response.destroyed && !response.headersSent)
          response.writeHead(status, input.headers)
      }))
  const write = (bytes: Buffer, last: boolean) => {
    written = written.then(open).then(
      () =>
        new Promise<void>((resolve) => {
          if (stopped || response.destroyed) return resolve()
          if (last) {
            response.end(bytes)
            stop("complete")
            return resolve()
          }
          if (response.write(bytes)) return resolve()
          response.once("drain", () => resolve())
        }),
    )
  }
  upstream.on("data", (chunk: Buffer) => {
    if (stopped) return
    if (!meter.received(chunk)) return stop("limit")
    const joined = Buffer.concat([held, chunk])
    if (reflected(joined, {})) return stop("reflection")
    const released = joined.lastIndexOf(0x0a) + 1
    held = joined.subarray(released)
    if (released === 0) return
    upstream.pause()
    write(joined.subarray(0, released), false)
    void written.then(() => upstream.resume())
  })
  upstream.once("end", () => {
    if (!stopped) write(held, true)
  })
}
