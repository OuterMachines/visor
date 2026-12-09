import type { IncomingMessage, ServerResponse } from "node:http"
import type { Duplex } from "node:stream"
import { Data } from "effect"

export const HOP_BY_HOP_HEADERS: ReadonlySet<string> = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "proxy-connection",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
])

export class RequestBodyClosed extends Data.TaggedError("RequestBodyClosed") {}

export type HeldBody = {
  readonly body: Buffer
  readonly overflow: boolean
}

export function readBody(request: IncomingMessage, limit: number) {
  return new Promise<HeldBody>((resolve, reject) => {
    const chunks: Buffer[] = []
    let received = 0
    let overflow = false
    request.on("data", (chunk: Buffer | string) => {
      if (overflow) return
      const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)
      received += buffer.byteLength
      if (received > limit) {
        overflow = true
        chunks.length = 0
        request.resume()
        return
      }
      chunks.push(buffer)
    })
    request.on("end", () => resolve({ body: Buffer.concat(chunks), overflow }))
    request.on("error", reject)
    const closedEarly = () => {
      if (!request.complete) reject(new RequestBodyClosed())
    }
    if (request.destroyed) closedEarly()
    else request.on("close", closedEarly)
  })
}

export function writeRaw(
  socket: Duplex,
  status: number,
  reason: string,
  headers: ReadonlyArray<string>,
) {
  socket.write(
    `HTTP/1.1 ${status} ${reason}\r\n${headers.map((header) => `${header}\r\n`).join("")}Content-Length: 0\r\nConnection: close\r\n\r\n`,
  )
}

export type RequestRefusal = {
  readonly refusalHeader: string
  readonly status: number
  readonly reason: string
  readonly headers?: Readonly<Record<string, string>>
  readonly code?: string | undefined
  readonly message?: string | undefined
}

export function refuseRequest(
  response: ServerResponse,
  refusal: RequestRefusal,
) {
  const body = Buffer.from(
    JSON.stringify({
      refusal: refusal.reason,
      code: refusal.code,
      ...(refusal.message === undefined
        ? {}
        : { data: { message: refusal.message } }),
    }),
    "utf8",
  )
  response.writeHead(refusal.status, {
    "content-type": "application/json",
    "content-length": String(body.byteLength),
    [refusal.refusalHeader.toLowerCase()]: refusal.reason,
    connection: "close",
    ...refusal.headers,
  })
  response.end(body)
}
