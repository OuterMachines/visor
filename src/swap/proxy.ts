import { randomBytes, timingSafeEqual } from "node:crypto"
import { lookup } from "node:dns/promises"
import http, { type IncomingMessage, type ServerResponse } from "node:http"
import net from "node:net"
import type { Duplex } from "node:stream"
import tls from "node:tls"
import { Duration, Effect, type Scope } from "effect"
import { type VisorError, visorError } from "#visor/shared/errors"
import { refuseRequest, writeRaw } from "#visor/swap/http"
import {
  type InspectionRecord,
  makeSwapInspector,
  type UpstreamAuthorization,
  type UpstreamRoute,
} from "#visor/swap/inspector"
import {
  type CarriedSecret,
  DEFAULT_PLACEHOLDER_PREFIX,
  makeSecretTable,
  type SecretTable,
} from "#visor/swap/secret-table"
import {
  destinationRefusal,
  literalDestinationRefusal,
  UNKNOWN_PEER_REFUSAL,
  UNRESOLVED_DESTINATION_REFUSAL,
} from "#visor/swap/destination"
import { parseConnectTarget, type SwapTarget } from "#visor/swap/target"
import {
  type AuthorityNames,
  createTrustAuthority,
  type KeptTrustAuthority,
  restoreTrustAuthority,
  type TrustAuthority,
  trustEnvironment,
} from "#visor/swap/trust-authority"
import { parseUpstreamProxy } from "#visor/swap/upstream-proxy"

export const SWAP_REFUSAL_HEADER = "X-Visor-Refusal"
export const SWAP_PROXY_USER = "visor"
export const SWAP_GUEST_TRUST_FOLDER = "/etc/visor/swap"

const SWAP_AUTHORITY_NAMES: AuthorityNames = {
  organization: "visor",
  commonNamePrefix: "visor-vm",
}
const SWAP_AUTHORITY_LIFETIME_MILLISECONDS = 30 * 24 * 60 * 60 * 1000
const MAXIMUM_HEADER_BYTES = 32 * 1024
const PROXY_TOKEN_BYTES = 32
const PROXY_REALM = "visor"
const LOOPBACK = "127.0.0.1"
const GUEST_CERTIFICATE_AUTHORITY_FILE = "ca.pem"
const GUEST_TRUST_BUNDLE_FILE = "trust.pem"
const GUEST_TRUST_FILE_MODE = 0o644

export type SwapProxyOptions = {
  readonly name: string
  readonly prefix?: string
  readonly upstream?: string | undefined
  readonly upstreamCertificateAuthorities?: ReadonlyArray<string> | undefined
  readonly kept?: KeptTrustAuthority | undefined
  readonly carried?: ReadonlyArray<CarriedSecret> | undefined
  readonly record?: ((record: InspectionRecord) => void) | undefined
  readonly renewed?: ((certificateAuthorityPem: string) => void) | undefined
}

export type SwapProxy = {
  readonly address: string
  readonly url: string
  readonly table: SecretTable
  readonly authority: TrustAuthority
  readonly caCertificatePem: string
  readonly close: Effect.Effect<void>
}

export type SwapGuestFile = {
  readonly path: string
  readonly contents: string
  readonly mode: number
}

const swapGuestTrustPaths = (folder: string) => ({
  certificateAuthorityPath: `${folder}/${GUEST_CERTIFICATE_AUTHORITY_FILE}`,
  trustBundlePath: `${folder}/${GUEST_TRUST_BUNDLE_FILE}`,
})

export const swapGuestEnvironment = (
  folder: string = SWAP_GUEST_TRUST_FOLDER,
): Readonly<Record<string, string>> =>
  trustEnvironment(swapGuestTrustPaths(folder))

export const swapGuestTrustFiles = (
  certificateAuthorityPem: string,
  folder: string = SWAP_GUEST_TRUST_FOLDER,
): ReadonlyArray<SwapGuestFile> => {
  const paths = swapGuestTrustPaths(folder)
  return [
    {
      path: paths.certificateAuthorityPath,
      contents: certificateAuthorityPem,
      mode: GUEST_TRUST_FILE_MODE,
    },
    {
      path: paths.trustBundlePath,
      contents: [...tls.rootCertificates, certificateAuthorityPem].join("\n"),
      mode: GUEST_TRUST_FILE_MODE,
    },
  ]
}

type ProxyStart = SwapProxyOptions & {
  readonly entries: ReadonlyArray<CarriedSecret>
}

const credentialMatches = (offered: string | undefined, expected: Buffer) => {
  if (offered === undefined) return false
  const given = Buffer.from(offered, "utf8")
  return (
    given.byteLength === expected.byteLength && timingSafeEqual(given, expected)
  )
}

const unbracketed = (hostname: string) =>
  hostname.startsWith("[") && hostname.endsWith("]")
    ? hostname.slice(1, -1)
    : hostname

const routeTo = (host: string, port: number): UpstreamRoute => ({
  host,
  port,
  observedPeer: (remoteAddress) => remoteAddress,
})

const checkedPeer = (connected: string | null) =>
  Promise.resolve(
    connected === null ? UNKNOWN_PEER_REFUSAL : destinationRefusal(connected),
  )

const refusedAuthorization = (reason: string): UpstreamAuthorization => ({
  ok: false,
  reason,
})

const checkedRoutes = (target: SwapTarget): Promise<UpstreamAuthorization> => {
  const literal = literalDestinationRefusal(target.hostname)
  if (literal !== null) return Promise.resolve(refusedAuthorization(literal))
  if (net.isIP(unbracketed(target.hostname)) !== 0)
    return Promise.resolve({
      ok: true,
      routes: [routeTo(target.hostname, target.port)],
      acceptPeer: checkedPeer,
    })
  return lookup(target.hostname, { all: true }).then(
    (found): UpstreamAuthorization => {
      if (found.length === 0)
        return refusedAuthorization(UNRESOLVED_DESTINATION_REFUSAL)
      for (const { address } of found) {
        const refusal = destinationRefusal(address)
        if (refusal !== null) return refusedAuthorization(refusal)
      }
      return {
        ok: true,
        routes: found.map(({ address }) => routeTo(address, target.port)),
        acceptPeer: checkedPeer,
      }
    },
    () => refusedAuthorization(UNRESOLVED_DESTINATION_REFUSAL),
  )
}

const listen = (server: http.Server) =>
  Effect.callback<net.AddressInfo, VisorError>((resume) => {
    const failed = (cause: Error) =>
      resume(
        Effect.fail(
          visorError({
            code: "transport_failed",
            message: "The swapping proxy could not listen on loopback.",
            retryable: true,
            cause,
          }),
        ),
      )
    server.once("error", failed)
    server.listen({ host: LOOPBACK, port: 0 }, () => {
      server.off("error", failed)
      const address = server.address()
      if (address === null || typeof address === "string")
        failed(new Error("listener_address_unavailable"))
      else resume(Effect.succeed(address))
    })
  })

const startSwapProxy = (
  start: ProxyStart,
): Effect.Effect<SwapProxy, VisorError, Scope.Scope> =>
  Effect.gen(function* () {
    const upstreamProxy =
      start.upstream === undefined
        ? undefined
        : parseUpstreamProxy(start.upstream)
    if (upstreamProxy === null)
      return yield* visorError({
        code: "validation_failed",
        message:
          "The upstream proxy is not an http://[user:password@]host:port address.",
      })
    const prefix = start.prefix ?? DEFAULT_PLACEHOLDER_PREFIX
    const table = makeSecretTable({ prefix })
    for (const { placeholder, entry } of start.entries)
      yield* table.add(entry, placeholder)
    const authority =
      start.kept === undefined
        ? createTrustAuthority({
            launchId: start.name,
            names: SWAP_AUTHORITY_NAMES,
            lifetimeMilliseconds: SWAP_AUTHORITY_LIFETIME_MILLISECONDS,
          })
        : restoreTrustAuthority(start.kept, SWAP_AUTHORITY_NAMES)
    const token = randomBytes(PROXY_TOKEN_BYTES).toString("base64url")
    const expected = Buffer.from(
      `Basic ${Buffer.from(`${SWAP_PROXY_USER}:${token}`, "utf8").toString("base64")}`,
      "utf8",
    )
    const record = start.record ?? (() => undefined)
    const sockets = new Set<Duplex>()
    let closed = false

    const inspector = makeSwapInspector({
      table,
      authority,
      authorize: (_url, target) =>
        upstreamProxy === undefined
          ? checkedRoutes(target)
          : Promise.resolve({
              ok: true,
              routes: [routeTo(target.hostname, target.port)],
              acceptPeer: () => Promise.resolve(null),
            }),
      closed: () => closed,
      record,
      refusalHeader: SWAP_REFUSAL_HEADER,
      upstreamProxy,
      upstreamCertificateAuthorities: start.upstreamCertificateAuthorities,
    })

    const authorized = (request: IncomingMessage) =>
      credentialMatches(request.headers["proxy-authorization"], expected)

    const refuseConnect = (
      socket: Duplex,
      status: number,
      label: string,
      reason: string,
      target: SwapTarget | null,
      headers: ReadonlyArray<string> = [],
    ) => {
      writeRaw(socket, status, label, [
        `${SWAP_REFUSAL_HEADER}: ${reason}`,
        ...headers,
      ])
      socket.end()
      record({
        startedAt: Date.now(),
        destination: target,
        method: "CONNECT",
        outcome: "destination_refused",
        refusalReason: reason,
      })
    }

    const handleConnect = (
      request: IncomingMessage,
      socket: Duplex,
      head: Buffer,
    ) => {
      const startedAt = Date.now()
      socket.on("error", () => socket.destroy())
      if (closed)
        return refuseConnect(socket, 503, "Proxy Closed", "proxy_closed", null)
      if (!authorized(request))
        return refuseConnect(
          socket,
          407,
          "Proxy Authentication Required",
          "proxy_authentication_required",
          null,
          [`Proxy-Authenticate: Basic realm="${PROXY_REALM}"`],
        )
      const target = parseConnectTarget(request.url)
      if (target === null)
        return refuseConnect(
          socket,
          400,
          "Invalid Connect Target",
          "invalid_connect_target",
          null,
        )
      if (table.size() === 0) {
        void inspector
          .pass(socket, head, target, startedAt)
          .catch(() => socket.destroy())
        return
      }
      if (!inspector.terminate(socket, head, target))
        refuseConnect(
          socket,
          502,
          "Trust Unavailable",
          "trust_unavailable",
          target,
        )
    }

    const handleRequest = (
      request: IncomingMessage,
      response: ServerResponse,
    ) => {
      const startedAt = Date.now()
      const refuse = (
        status: number,
        reason: string,
        headers?: Readonly<Record<string, string>>,
      ) => {
        request.resume()
        refuseRequest(response, {
          refusalHeader: SWAP_REFUSAL_HEADER,
          status,
          reason,
          ...(headers === undefined ? {} : { headers }),
        })
        record({
          startedAt,
          method: request.method ?? null,
          outcome: "destination_refused",
          refusalReason: reason,
        })
      }
      if (closed) return refuse(503, "proxy_closed")
      if (!authorized(request))
        return refuse(407, "proxy_authentication_required", {
          "proxy-authenticate": `Basic realm="${PROXY_REALM}"`,
        })
      const parsed =
        request.url?.startsWith("http://") === true && URL.canParse(request.url)
          ? new URL(request.url)
          : null
      if (parsed === null) return refuse(400, "absolute_http_target_required")
      inspector.guard(
        () =>
          inspector.forward({
            request,
            response,
            target: {
              scheme: "http",
              hostname: unbracketed(parsed.hostname.toLowerCase()),
              port: parsed.port === "" ? 80 : Number(parsed.port),
            },
            path: `${parsed.pathname}${parsed.search}`,
            startedAt,
          }),
        response,
        startedAt,
      )
    }

    const server = http.createServer(
      { maxHeaderSize: MAXIMUM_HEADER_BYTES },
      handleRequest,
    )
    server.on("connection", (socket: net.Socket) => {
      sockets.add(socket)
      socket.once("close", () => sockets.delete(socket))
    })
    server.on("connect", handleConnect)
    server.on("upgrade", (_request: IncomingMessage, socket: Duplex) => {
      writeRaw(socket, 501, "Not Implemented", [
        `${SWAP_REFUSAL_HEADER}: upgrade_requires_connect`,
      ])
      socket.end()
    })
    server.on("clientError", (_cause, socket) => socket.destroy())

    const close = Effect.sync(() => {
      if (closed) return
      closed = true
      server.close()
      inspector.close()
      for (const socket of sockets) socket.destroy()
      sockets.clear()
      table.clear()
      authority.dispose()
    })
    yield* Effect.addFinalizer(() => close)
    const address = yield* listen(server)

    yield* Effect.forkScoped(
      Effect.suspend(() =>
        Effect.sleep(
          Duration.millis(Math.max(0, authority.renewsAt() - Date.now())),
        ),
      ).pipe(
        Effect.andThen(
          Effect.sync(() => {
            if (authority.renew(new Date()))
              start.renewed?.(authority.certificateAuthorityPem)
          }),
        ),
        Effect.forever,
      ),
    )

    const hostPort = `${address.address}:${address.port}`
    const proxy: SwapProxy = {
      address: hostPort,
      url: `http://${SWAP_PROXY_USER}:${token}@${hostPort}`,
      table,
      authority,
      get caCertificatePem() {
        return authority.certificateAuthorityPem
      },
      close,
    }
    return proxy
  })

export const makeSwapProxy = (
  options: SwapProxyOptions,
): Effect.Effect<SwapProxy, VisorError, Scope.Scope> =>
  startSwapProxy({ ...options, entries: options.carried ?? [] })
