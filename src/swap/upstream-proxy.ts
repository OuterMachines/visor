import net from "node:net"
import { Duplex } from "node:stream"
import { Data, Result } from "effect"

const MAXIMUM_RESPONSE_HEAD_BYTES = 16 * 1024
const RESPONSE_HEAD_END = "\r\n\r\n"
const ESTABLISHED_STATUS = /^HTTP\/1\.[01] 200(?: |$)/u
const DEFAULT_PROXY_PORT = 80

export type UpstreamProxy = {
  readonly host: string
  readonly port: number
  readonly authorization: string | undefined
}

export type DialedConnection = Duplex & {
  readonly remoteAddress?: string | undefined
}

export class UpstreamProxyRefused extends Data.TaggedError(
  "UpstreamProxyRefused",
)<{
  readonly reason: string
  readonly message: string
}> {}

const decodedUserPart = (part: string) =>
  Result.getOrElse(
    Result.try(() => decodeURIComponent(part)),
    () => part,
  )

export function parseUpstreamProxy(address: string): UpstreamProxy | null {
  const raw = address.includes("://") ? address : `http://${address}`
  if (!URL.canParse(raw)) return null
  const url = new URL(raw)
  if (
    url.protocol !== "http:" ||
    url.hostname === "" ||
    url.pathname !== "/" ||
    url.search !== "" ||
    url.hash !== ""
  )
    return null
  const host =
    url.hostname.startsWith("[") && url.hostname.endsWith("]")
      ? url.hostname.slice(1, -1)
      : url.hostname
  return {
    host,
    port: url.port === "" ? DEFAULT_PROXY_PORT : Number(url.port),
    authorization:
      url.username === "" && url.password === ""
        ? undefined
        : `Basic ${Buffer.from(
            `${decodedUserPart(url.username)}:${decodedUserPart(url.password)}`,
            "utf8",
          ).toString("base64")}`,
  }
}

export function hostAuthority(host: string, port: number) {
  return `${host.includes(":") ? `[${host}]` : host}:${port}`
}

export function upstreamProxyHeaders(
  proxy: UpstreamProxy,
): Readonly<Record<string, string>> {
  return proxy.authorization === undefined
    ? {}
    : { "proxy-authorization": proxy.authorization }
}

type QueuedWrite = {
  readonly chunk: Buffer
  readonly callback: (error?: Error | null) => void
}

export function connectThroughUpstream(
  proxy: UpstreamProxy,
  host: string,
  port: number,
): DialedConnection {
  const authority = hostAuthority(host, port)
  const socket = net.connect({ host: proxy.host, port: proxy.port })
  const queued: QueuedWrite[] = []
  let established = false
  let endAfterFlush = false
  let head = Buffer.alloc(0)
  const tunnel = new Duplex({
    read: () => {
      if (established) socket.resume()
    },
    write: (chunk: Buffer, _encoding, callback) => {
      if (established) socket.write(chunk, callback)
      else queued.push({ chunk, callback })
    },
    final: (callback) => {
      if (established) socket.end()
      else endAfterFlush = true
      callback()
    },
    destroy: (error, callback) => {
      socket.destroy()
      for (const write of queued.splice(0))
        write.callback(error ?? new Error("upstream_proxy_closed"))
      callback(error)
    },
  })
  const refuse = (reason: string, message: string) =>
    tunnel.destroy(new UpstreamProxyRefused({ reason, message }))
  const relay = (chunk: Buffer) => {
    if (!tunnel.push(chunk)) socket.pause()
  }
  const opened = (chunk: Buffer) => {
    head = Buffer.concat([head, chunk])
    const end = head.indexOf(RESPONSE_HEAD_END)
    if (end === -1) {
      if (head.byteLength > MAXIMUM_RESPONSE_HEAD_BYTES)
        refuse(
          "upstream_proxy_response_too_large",
          `The upstream proxy's answer to CONNECT ${authority} has no end.`,
        )
      return
    }
    socket.off("data", opened)
    const statusLine = head.subarray(0, end).toString("latin1").split("\r\n")[0]
    if (statusLine === undefined || !ESTABLISHED_STATUS.test(statusLine)) {
      refuse(
        "upstream_proxy_refused",
        `The upstream proxy answered CONNECT ${authority} with ${statusLine ?? "nothing"}.`,
      )
      return
    }
    established = true
    const rest = head.subarray(end + RESPONSE_HEAD_END.length)
    head = Buffer.alloc(0)
    socket.on("data", relay)
    if (rest.byteLength > 0) relay(rest)
    for (const write of queued.splice(0))
      socket.write(write.chunk, write.callback)
    if (endAfterFlush) socket.end()
    tunnel.emit("connect")
  }
  socket.once("connect", () => {
    const lines = [
      `CONNECT ${authority} HTTP/1.1`,
      `Host: ${authority}`,
      ...Object.entries(upstreamProxyHeaders(proxy)).map(
        ([name, value]) => `${name}: ${value}`,
      ),
    ]
    socket.write(`${lines.join("\r\n")}${RESPONSE_HEAD_END}`)
  })
  socket.on("data", opened)
  socket.on("end", () => {
    if (established) tunnel.push(null)
  })
  socket.on("error", (error) => tunnel.destroy(error))
  socket.on("close", () => {
    if (!established)
      refuse(
        "upstream_proxy_closed",
        `The upstream proxy closed before answering CONNECT ${authority}.`,
      )
  })
  return tunnel
}
