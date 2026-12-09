import * as Https from "node:https"
import type * as Net from "node:net"
import { createServer, connect } from "node:net"
import { Effect, FileSystem } from "effect"
import { failed, type Scenario } from "#visor/scenarios/support"

export type ConnectProxy = {
  readonly address: string
  readonly url: string
  readonly connects: () => ReadonlyArray<string>
}

export type SiteRequest = {
  readonly host: string
  readonly method: string
  readonly path: string
  readonly authorization: string
}

type StandInSite = {
  readonly port: number
  readonly requests: () => ReadonlyArray<SiteRequest>
}

const HEAD_LIMIT = 16_384

const listen = (server: Net.Server, sockets: Set<Net.Socket>) =>
  Effect.acquireRelease(
    Effect.callback<number, ReturnType<typeof failed>>((resume) => {
      server.once("error", (cause) =>
        resume(
          Effect.fail(failed(`a stand-in could not listen: ${cause.message}`)),
        ),
      )
      server.listen(0, "127.0.0.1", () => {
        const address = server.address()
        resume(
          typeof address === "object" && address !== null
            ? Effect.succeed(address.port)
            : Effect.fail(failed("a stand-in has no port")),
        )
      })
    }),
    () =>
      Effect.promise(
        () =>
          new Promise<void>((resolve) => {
            for (const socket of sockets) socket.destroy()
            server.close(() => resolve())
          }),
      ),
  )

const track = (sockets: Set<Net.Socket>, socket: Net.Socket) => {
  sockets.add(socket)
  socket.on("close", () => sockets.delete(socket))
  socket.on("error", () => socket.destroy())
}

const readHead = (
  socket: Net.Socket,
  initial: Buffer,
  done: (head: string, rest: Buffer) => void,
) => {
  let buffered = initial
  const take = () => {
    const end = buffered.indexOf("\r\n\r\n")
    if (end < 0) {
      if (buffered.byteLength > HEAD_LIMIT) socket.destroy()
      return false
    }
    socket.off("data", onData)
    done(
      buffered.subarray(0, end).toString("latin1"),
      buffered.subarray(end + 4),
    )
    return true
  }
  const onData = (chunk: Buffer) => {
    buffered = Buffer.concat([buffered, chunk])
    take()
  }
  if (!take()) socket.on("data", onData)
}

const answerTunnel = (
  socket: Net.Socket,
  rest: Buffer,
  label: string,
  target: string,
) =>
  readHead(socket, rest, (head) => {
    const path = /^[A-Z]+ (\S+) HTTP\/1\.[01]/u.exec(head)?.[1] ?? "?"
    const body = `proxied by ${label} to ${target}${path}\n`
    socket.end(
      `HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: ${String(Buffer.byteLength(body))}\r\nConnection: close\r\n\r\n${body}`,
    )
  })

export const connectProxy = (input: {
  readonly label: string
  readonly tunnels?: ReadonlyMap<string, number>
}) =>
  Effect.gen(function* () {
    const connects: Array<string> = []
    const sockets = new Set<Net.Socket>()
    const server = createServer((client) => {
      track(sockets, client)
      readHead(client, Buffer.alloc(0), (head, rest) => {
        const line = head.split("\r\n")[0] ?? ""
        const match = /^CONNECT ([^\s:]+):(\d+) HTTP\/1\.[01]$/u.exec(line)
        if (match === null) {
          client.end(
            "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
          )
          return
        }
        const host = match[1] ?? ""
        const target = `${host}:${match[2] ?? ""}`
        connects.push(target)
        const tunnel = input.tunnels?.get(host)
        if (tunnel === undefined) {
          client.write("HTTP/1.1 200 Connection Established\r\n\r\n")
          answerTunnel(client, rest, input.label, target)
          return
        }
        const upstream = connect({ host: "127.0.0.1", port: tunnel }, () => {
          client.write("HTTP/1.1 200 Connection Established\r\n\r\n")
          if (rest.byteLength > 0) upstream.write(rest)
          client.pipe(upstream)
          upstream.pipe(client)
        })
        track(sockets, upstream)
        upstream.on("close", () => client.destroy())
        client.on("close", () => upstream.destroy())
      })
    })
    const port = yield* listen(server, sockets)
    const proxy: ConnectProxy = {
      address: `127.0.0.1:${String(port)}`,
      url: `http://127.0.0.1:${String(port)}`,
      connects: () => [...connects],
    }
    return proxy
  })

export const standInSite = (scenario: Scenario) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const folder = scenario.run.certificates
    const [key, cert] = yield* Effect.all([
      fs.readFileString(`${folder}/site.key`),
      fs.readFileString(`${folder}/site.pem`),
    ]).pipe(
      Effect.mapError((cause) =>
        failed(`the stand-in site's certificate: ${cause.message}`),
      ),
    )
    const requests: Array<SiteRequest> = []
    const sockets = new Set<Net.Socket>()
    const server = Https.createServer({ key, cert }, (request, response) => {
      const host = (request.headers.host ?? "").replace(/:\d+$/u, "")
      const authorization = request.headers.authorization ?? ""
      const seen: SiteRequest = {
        host,
        method: request.method ?? "",
        path: request.url ?? "",
        authorization,
      }
      requests.push(seen)
      request.resume()
      request.on("end", () => {
        response.writeHead(200, { "content-type": "application/json" })
        response.end(
          `${JSON.stringify({ host, method: seen.method, path: seen.path })}\n`,
        )
      })
    })
    server.on("connection", (socket: Net.Socket) => track(sockets, socket))
    const port = yield* listen(server, sockets)
    const site: StandInSite = { port, requests: () => [...requests] }
    return site
  })

export type RegistryAnswer = {
  readonly body: Uint8Array
  readonly contentType: string
  readonly chunked: boolean
}

const REGISTRY_CHUNK_BYTES = 65_536

export const standInRegistry = (
  scenario: Scenario,
  answers: ReadonlyMap<string, RegistryAnswer>,
) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const folder = scenario.run.certificates
    const [key, cert] = yield* Effect.all([
      fs.readFileString(`${folder}/site.key`),
      fs.readFileString(`${folder}/site.pem`),
    ]).pipe(
      Effect.mapError((cause) =>
        failed(`the stand-in registry's certificate: ${cause.message}`),
      ),
    )
    const asked: Array<string> = []
    const sockets = new Set<Net.Socket>()
    const server = Https.createServer({ key, cert }, (request, response) => {
      const path = request.url ?? ""
      asked.push(path)
      request.resume()
      const found = answers.get(path)
      if (found === undefined || request.method !== "GET") {
        response.writeHead(404, { "content-type": "application/json" })
        response.end('{"errors":[{"code":"NAME_UNKNOWN"}]}\n')
        return
      }
      if (!found.chunked) {
        response.writeHead(200, {
          "content-type": found.contentType,
          "content-length": String(found.body.byteLength),
        })
        response.end(found.body)
        return
      }
      response.writeHead(200, { "content-type": found.contentType })
      let offset = 0
      const more = () => {
        while (offset < found.body.byteLength) {
          const chunk = found.body.subarray(
            offset,
            offset + REGISTRY_CHUNK_BYTES,
          )
          offset += chunk.byteLength
          if (!response.write(chunk)) {
            response.once("drain", more)
            return
          }
        }
        response.end()
      }
      response.on("error", () => response.destroy())
      more()
    })
    server.on("connection", (socket: Net.Socket) => track(sockets, socket))
    const port = yield* listen(server, sockets)
    return { port, asked: () => [...asked] }
  })
