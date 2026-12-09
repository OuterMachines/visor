import http, { type IncomingMessage, type ServerResponse } from "node:http"
import https from "node:https"
import net from "node:net"
import type { Duplex } from "node:stream"
import tls from "node:tls"
import { Redacted } from "effect"
import {
  egressCallMeter,
  egressResponse,
  egressTunnel,
} from "#visor/swap/egress-stream"
import {
  type HeldBody,
  HOP_BY_HOP_HEADERS,
  readBody,
  refuseRequest,
  writeRaw,
} from "#visor/swap/http"
import {
  type CarriedSecret,
  type SecretTable,
  swappedHeaders,
} from "#visor/swap/secret-table"
import { type SwapTarget, targetAuthority } from "#visor/swap/target"
import type { TrustAuthority } from "#visor/swap/trust-authority"
import {
  connectThroughUpstream,
  type DialedConnection,
  hostAuthority,
  type UpstreamProxy,
  upstreamProxyHeaders,
} from "#visor/swap/upstream-proxy"

const MAXIMUM_HEADER_BYTES = 32 * 1024
const DEFAULT_INSPECTED_BODY_BYTES = 67_108_864
const DEFAULT_CONNECT_TIMEOUT_MILLISECONDS = 30_000
const DEFAULT_REFUSAL_HEADER = "X-Visor-Refusal"
const DEFAULT_BYTES_EXCEEDED = "bytes_exceeded"

export type UpstreamRoute = {
  readonly host: string
  readonly port: number
  readonly observedPeer: (remoteAddress: string | null) => string | null
}

export type UpstreamAuthorization =
  | {
      readonly ok: true
      readonly routes: ReadonlyArray<UpstreamRoute>
      readonly acceptPeer: (
        connectedAddress: string | null,
      ) => Promise<string | null>
    }
  | { readonly ok: false; readonly reason: string }

export type InspectionOutcome =
  | "destination_refused"
  | "credential_refused"
  | "http_observed"
  | "tunnel_observed"
  | "transport_failed"
  | "limit_exceeded"
  | "cancelled"
  | "outcome_unknown"

export type InspectionRecord = {
  readonly startedAt: number
  readonly destination?: {
    readonly scheme: "http" | "https" | "tcp"
    readonly hostname: string
    readonly port: number
  } | null
  readonly method?: string | null
  readonly redactedPath?: string | null
  readonly requestBytes?: number
  readonly responseBytes?: number
  readonly outcome: InspectionOutcome
  readonly httpStatus?: number | null
  readonly refusalReason?: string | null
}

export type InspectorBudget = {
  readonly refusal: () => string | null
  readonly open: () => void
  readonly close: () => void
  readonly account: (bytes: number) => boolean
  readonly exceeded: string
}

export type UpstreamCredential = {
  readonly headers: Readonly<Record<string, string>>
  readonly secrets: ReadonlyArray<string>
  readonly answered?: (
    status: number,
    headers: Readonly<Record<string, string>>,
  ) => Promise<void>
}

export type UpstreamForward = {
  readonly request: IncomingMessage
  readonly response: ServerResponse
  readonly target: SwapTarget
  readonly url: URL
  readonly method: string
  readonly startedAt: number
  readonly redactedPath: string
  readonly body?: Buffer | undefined
  readonly credential?: UpstreamCredential
}

export type InspectedRequest = {
  readonly request: IncomingMessage
  readonly response: ServerResponse
  readonly target: SwapTarget
  readonly url: URL
  readonly method: string
  readonly startedAt: number
  readonly redactedPath: string
  readonly held: Buffer | undefined
  readonly bodyWithin: (limit: number) => Promise<HeldBody>
}

export type PlainRelay = {
  readonly accepts: (carried: ReadonlyArray<CarriedSecret>) => boolean
  readonly forward: (
    inspected: InspectedRequest,
    credential: UpstreamCredential,
  ) => Promise<boolean>
}

export type UpgradeCredential =
  | { readonly refusal: string }
  | UpstreamCredential
  | undefined

export type InspectedArrival = {
  readonly request: IncomingMessage
  readonly response: ServerResponse
  readonly target: SwapTarget
  readonly path: string
  readonly startedAt: number
}

export type SwapInspectorOptions = {
  readonly table: SecretTable
  readonly authority: Pick<TrustAuthority, "secureContextFor">
  readonly authorize: (
    url: string,
    target: SwapTarget,
    method: string,
    swapping: boolean,
  ) => Promise<UpstreamAuthorization>
  readonly closed: () => boolean
  readonly budget?: InspectorBudget
  readonly record?: (record: InspectionRecord) => void
  readonly redactPath?: (url: URL) => string
  readonly refusalHeader?: string
  readonly droppedRequestHeaders?: ReadonlyArray<string>
  readonly upstreamCertificateAuthorities?: ReadonlyArray<string> | undefined
  readonly maximumInspectedBodyBytes?: number
  readonly connectTimeoutMilliseconds?: number
  readonly plainRelay?: PlainRelay | undefined
  readonly route?: (inspected: InspectedRequest) => Promise<void>
  readonly upgradeCredential?: (
    request: IncomingMessage,
    url: URL,
    target: SwapTarget,
  ) => Promise<UpgradeCredential>
  readonly uncredentialedUpgradeRefusal?: (target: SwapTarget) => string | null
  readonly upstreamProxy?: UpstreamProxy | undefined
}

export type SwapInspector = {
  readonly forward: (arrival: InspectedArrival) => Promise<void>
  readonly forwardUpstream: (forward: UpstreamForward) => Promise<void>
  readonly pass: (
    socket: Duplex,
    head: Buffer,
    target: SwapTarget,
    startedAt: number,
  ) => Promise<void>
  readonly terminate: (
    socket: Duplex,
    head: Buffer,
    target: SwapTarget,
  ) => boolean
  readonly guard: (
    task: () => Promise<void>,
    response: ServerResponse,
    startedAt: number,
  ) => void
  readonly close: () => void
}

type RoutedRequest = {
  readonly options: https.RequestOptions
  readonly headers: Readonly<Record<string, string>>
}

const unlimitedBudget = (): InspectorBudget => ({
  refusal: () => null,
  open: () => undefined,
  close: () => undefined,
  account: () => true,
  exceeded: DEFAULT_BYTES_EXCEEDED,
})

const credentialOf = (
  carried: ReadonlyArray<CarriedSecret>,
  headers: Readonly<Record<string, string>>,
): UpstreamCredential => ({
  headers,
  secrets: [
    ...carried.map(({ entry }) => Redacted.value(entry.secret)),
    ...Object.values(headers),
  ],
})

export function makeSwapInspector(
  options: SwapInspectorOptions,
): SwapInspector {
  const { table } = options
  const budget = options.budget ?? unlimitedBudget()
  const record = options.record ?? (() => undefined)
  const redactPath = options.redactPath ?? ((url: URL) => url.pathname)
  const refusalHeader = options.refusalHeader ?? DEFAULT_REFUSAL_HEADER
  const inspectedBodyBytes =
    options.maximumInspectedBodyBytes ?? DEFAULT_INSPECTED_BODY_BYTES
  const connectTimeout =
    options.connectTimeoutMilliseconds ?? DEFAULT_CONNECT_TIMEOUT_MILLISECONDS
  const droppedRequestHeaders = new Set([
    ...HOP_BY_HOP_HEADERS,
    "host",
    ...(options.droppedRequestHeaders ?? []).map((name) => name.toLowerCase()),
  ])
  const upstreamTrust =
    options.upstreamCertificateAuthorities === undefined
      ? {}
      : {
          ca: [
            ...tls.rootCertificates,
            ...options.upstreamCertificateAuthorities,
          ],
        }
  const tunnels = new WeakMap<Duplex, SwapTarget>()
  const upstreamSockets = new Set<Duplex>()

  const refuse = (
    response: ServerResponse,
    status: number,
    reason: string,
    message?: string,
  ) =>
    refuseRequest(response, {
      refusalHeader,
      status,
      reason,
      message,
    })

  const upstreamHeaders = (headers: IncomingMessage["headers"]) => {
    const result: Record<string, string | ReadonlyArray<string>> = {}
    for (const [name, value] of Object.entries(headers)) {
      const normalized = name.toLowerCase()
      if (value === undefined || droppedRequestHeaders.has(normalized)) continue
      result[normalized] = value
    }
    result.connection = "close"
    return result
  }

  const connectRoute = (route: UpstreamRoute): DialedConnection =>
    options.upstreamProxy === undefined
      ? net.connect({ host: route.host, port: route.port })
      : connectThroughUpstream(options.upstreamProxy, route.host, route.port)

  const requestRoute = (
    route: UpstreamRoute,
    url: URL,
    target: SwapTarget,
  ): RoutedRequest => {
    const path = `${url.pathname}${url.search}`
    const servername = net.isIP(url.hostname) ? "" : url.hostname
    const through = options.upstreamProxy
    if (through === undefined)
      return {
        options: {
          hostname: route.host,
          port: route.port,
          path,
          agent: false,
          ...(target.scheme === "https"
            ? { servername, ...upstreamTrust }
            : {}),
        },
        headers: {},
      }
    if (target.scheme === "http")
      return {
        options: {
          hostname: through.host,
          port: through.port,
          path: `http://${hostAuthority(route.host, route.port)}${path}`,
          agent: false,
        },
        headers: upstreamProxyHeaders(through),
      }
    return {
      options: {
        hostname: route.host,
        port: route.port,
        path,
        createConnection: () =>
          tls.connect({
            socket: connectThroughUpstream(through, route.host, route.port),
            host: url.hostname,
            servername,
            ...upstreamTrust,
          }),
      },
      headers: {},
    }
  }

  const pass = async (
    socket: Duplex,
    head: Buffer,
    target: SwapTarget,
    startedAt: number,
  ) => {
    table.track(socket)
    const destination = {
      scheme: "tcp" as const,
      hostname: target.hostname,
      port: target.port,
    }
    const refuseTunnel = (
      status: number,
      reason: string,
      outcome: InspectionOutcome,
    ) => {
      writeRaw(socket, status, "Destination Refused", [
        `${refusalHeader}: ${reason}`,
      ])
      socket.end()
      record({
        startedAt,
        destination,
        method: "CONNECT",
        outcome,
        refusalReason: reason,
      })
    }
    const limited = budget.refusal()
    if (limited !== null) {
      refuseTunnel(429, limited, "limit_exceeded")
      return
    }
    budget.open()
    let released = false
    const release = () => {
      if (released) return
      released = true
      budget.close()
    }
    const authorized = await options.authorize(
      `https://${targetAuthority(target)}/`,
      target,
      "CONNECT",
      false,
    )
    if (!authorized.ok) {
      release()
      refuseTunnel(403, authorized.reason, "destination_refused")
      return
    }
    const dial = (route: UpstreamRoute) => {
      const candidate = connectRoute(route)
      upstreamSockets.add(candidate)
      return new Promise<{
        readonly socket: DialedConnection
        readonly outcome: string | null
      }>((resolve) => {
        const timer = setTimeout(
          () => resolve({ socket: candidate, outcome: "connect_timeout" }),
          connectTimeout,
        )
        candidate.once("connect", () => {
          clearTimeout(timer)
          void authorized
            .acceptPeer(route.observedPeer(candidate.remoteAddress ?? null))
            .then(
              (outcome) => resolve({ socket: candidate, outcome }),
              () =>
                resolve({
                  socket: candidate,
                  outcome: "peer_validation_failed",
                }),
            )
        })
        candidate.once("error", () => {
          clearTimeout(timer)
          resolve({ socket: candidate, outcome: "connect_failed" })
        })
      })
    }
    let dialed = await dial(authorized.routes[0]!)
    for (const route of authorized.routes.slice(1)) {
      if (
        (dialed.outcome !== "connect_failed" &&
          dialed.outcome !== "connect_timeout") ||
        options.closed() ||
        socket.destroyed
      )
        break
      dialed.socket.destroy()
      upstreamSockets.delete(dialed.socket)
      dialed = await dial(route)
    }
    const upstream = dialed.socket
    const connected = dialed.outcome
    if (connected !== null || options.closed() || socket.destroyed) {
      upstream.destroy()
      upstreamSockets.delete(upstream)
      release()
      if (!socket.destroyed)
        refuseTunnel(
          connected === "connect_failed" || connected === "connect_timeout"
            ? 502
            : 403,
          connected ?? "launch_closed",
          connected === "connect_failed" || connected === "connect_timeout"
            ? "transport_failed"
            : "destination_refused",
        )
      return
    }
    const meter = egressCallMeter({ account: budget.account })
    socket.write("HTTP/1.1 200 Connection Established\r\n\r\n")
    egressTunnel({
      client: socket,
      upstream,
      opening: head,
      meter,
      finish: (ending) => {
        release()
        upstreamSockets.delete(upstream)
        record({
          startedAt,
          destination,
          method: "CONNECT",
          requestBytes: meter.requestBytes(),
          responseBytes: meter.responseBytes(),
          outcome: ending === "limit" ? "limit_exceeded" : "tunnel_observed",
          refusalReason: ending === "limit" ? budget.exceeded : null,
        })
      },
    })
  }

  const forwardUpstream = (forward: UpstreamForward) =>
    new Promise<void>((resolve) => {
      const { request, response, target, url, method } = forward
      const base = {
        startedAt: forward.startedAt,
        destination: target,
        method,
        redactedPath: forward.redactedPath,
      }
      const limited = budget.refusal()
      if (limited !== null) {
        request.resume()
        refuse(response, 429, limited)
        record({
          ...base,
          outcome: "limit_exceeded",
          refusalReason: limited,
        })
        resolve()
        return
      }
      budget.open()
      const meter = egressCallMeter({ account: budget.account })
      let settled = false
      const settle = (
        draft: Pick<
          InspectionRecord,
          "outcome" | "httpStatus" | "refusalReason"
        >,
      ) => {
        if (settled) return
        settled = true
        budget.close()
        record({
          ...base,
          requestBytes: meter.requestBytes(),
          responseBytes: meter.responseBytes(),
          ...draft,
        })
        resolve()
      }
      void options
        .authorize(
          url.toString(),
          target,
          method,
          forward.credential !== undefined,
        )
        .then((authorized) => {
          if (!authorized.ok) {
            request.resume()
            refuse(response, 403, authorized.reason)
            settle({
              outcome: "destination_refused",
              refusalReason: authorized.reason,
            })
            return
          }
          const transport = target.scheme === "https" ? https : http
          let upstream: http.ClientRequest
          const fail = (
            status: number,
            reason: string,
            outcome: InspectionOutcome,
          ) => {
            upstream.destroy()
            if (!response.headersSent && !response.destroyed)
              refuse(response, status, reason)
            else if (!response.destroyed) response.destroy()
            settle({ outcome, refusalReason: reason })
          }
          const dial = (index: number) => {
            const route = authorized.routes[index]!
            let connected = false
            let abandoned = false
            const fallback = (
              status: number,
              reason: string,
              outcome: InspectionOutcome,
            ) => {
              if (abandoned) return
              if (
                !connected &&
                !settled &&
                index + 1 < authorized.routes.length
              ) {
                abandoned = true
                candidate.destroy()
                dial(index + 1)
                return
              }
              if (upstream === candidate) fail(status, reason, outcome)
            }
            const routed = requestRoute(route, url, target)
            const candidate = transport.request({
              protocol: `${target.scheme}:`,
              method,
              headers: {
                ...upstreamHeaders(request.headers),
                host: url.host,
                ...forward.credential?.headers,
                ...routed.headers,
              },
              ...routed.options,
            })
            upstream = candidate
            candidate.on("error", () =>
              fallback(502, "upstream_transport_failed", "transport_failed"),
            )
            candidate.setTimeout(connectTimeout, () =>
              fallback(504, "upstream_timeout", "transport_failed"),
            )
            candidate.once("socket", (socket) => {
              socket.once("connect", () => {
                connected = true
              })
              const validate = () =>
                void authorized
                  .acceptPeer(route.observedPeer(socket.remoteAddress ?? null))
                  .then(
                    (refusal) => {
                      if (refusal !== null)
                        return fail(403, refusal, "destination_refused")
                      const body = forward.body
                      if (body !== undefined) {
                        if (!meter.sent(body))
                          return fail(413, budget.exceeded, "limit_exceeded")
                        candidate.end(body)
                        return
                      }
                      request.on("data", (chunk: Buffer) => {
                        if (!meter.sent(chunk))
                          fail(413, budget.exceeded, "limit_exceeded")
                      })
                      request.pipe(candidate)
                    },
                    () =>
                      fail(
                        403,
                        "peer_validation_failed",
                        "destination_refused",
                      ),
                  )
              if (target.scheme === "https")
                socket.once("secureConnect", validate)
              else socket.once("connect", validate)
            })
            candidate.once("response", (upstreamResponse) =>
              relay(upstreamResponse),
            )
          }
          const relay = (upstreamResponse: IncomingMessage) => {
            const status = upstreamResponse.statusCode ?? 502
            egressResponse({
              upstream: upstreamResponse,
              response,
              status,
              headers: Object.fromEntries(
                Object.entries(upstreamResponse.headers).flatMap(
                  ([name, value]) =>
                    value === undefined ||
                    HOP_BY_HOP_HEADERS.has(name.toLowerCase())
                      ? []
                      : [[name, value]],
                ),
              ),
              meter,
              ...(forward.credential === undefined
                ? {}
                : { credential: forward.credential }),
              finish: (ending) => {
                if (ending === "complete")
                  return settle({
                    outcome: "http_observed",
                    httpStatus: status,
                  })
                if (ending === "limit")
                  return fail(502, budget.exceeded, "limit_exceeded")
                if (ending === "upstream_failed")
                  return fail(
                    502,
                    "upstream_transport_failed",
                    "transport_failed",
                  )
                if (!response.headersSent && !response.destroyed)
                  refuse(
                    response,
                    502,
                    "upstream_credential_reflection_refused",
                  )
                else if (!response.destroyed) response.destroy()
                settle({
                  outcome: "credential_refused",
                  refusalReason: "upstream_credential_reflection_refused",
                })
              },
            })
          }
          dial(0)
          response.once("close", () => {
            if (!settled) fail(499, "cell_disconnected", "cancelled")
          })
        })
    })

  const forward = async (arrival: InspectedArrival) => {
    const { request, response, target, startedAt } = arrival
    const method = (request.method ?? "GET").toUpperCase()
    let url: URL
    try {
      url = new URL(
        `${target.scheme}://${target.hostname}:${target.port}${arrival.path}`,
      )
    } catch {
      request.resume()
      refuse(response, 400, "invalid_request_target")
      record({
        startedAt,
        destination: target,
        method,
        outcome: "destination_refused",
        refusalReason: "invalid_request_target",
      })
      return
    }
    const redactedPath = redactPath(url)
    const base = {
      startedAt,
      destination: target,
      method,
      redactedPath,
    }
    const inspecting = table.size() > 0
    if (!inspecting) table.track(request)
    const held = inspecting
      ? await readBody(request, inspectedBodyBytes)
      : undefined
    if (held?.overflow === true) {
      refuse(response, 413, "request_bytes_exceeded")
      record({
        ...base,
        outcome: "limit_exceeded",
        refusalReason: "request_bytes_exceeded",
      })
      return
    }
    const inspected: InspectedRequest = {
      request,
      response,
      target,
      url,
      method,
      startedAt,
      redactedPath,
      held: held?.body,
      bodyWithin: (limit) =>
        held === undefined
          ? readBody(request, limit)
          : Promise.resolve({
              body: held.body,
              overflow: held.body.byteLength > limit,
            }),
    }
    const carried = table.carried({
      url,
      headers: request.headers,
      body: held?.body,
    })
    if (carried.length > 0) {
      const plain = options.plainRelay?.accepts(carried) ?? false
      const refused = table.refusal({ target, url, method, carried, plain })
      if (refused !== null) {
        request.resume()
        refuse(response, 403, refused.refusal, refused.message)
        record({
          ...base,
          outcome: "credential_refused",
          refusalReason: refused.refusal,
        })
        return
      }
      const credential = credentialOf(
        carried,
        swappedHeaders(request.headers, carried),
      )
      if (
        plain &&
        options.plainRelay !== undefined &&
        (await options.plainRelay.forward(inspected, credential))
      )
        return
      if (target.scheme !== "https") {
        request.resume()
        refuse(response, 403, "secret_placeholder_requires_https")
        record({
          ...base,
          outcome: "credential_refused",
          refusalReason: "secret_placeholder_requires_https",
        })
        return
      }
      await forwardUpstream({
        request,
        response,
        target,
        url,
        method,
        startedAt,
        redactedPath,
        credential,
        body: held?.body,
      })
      return
    }
    if (options.route !== undefined) {
      await options.route(inspected)
      return
    }
    await forwardUpstream({
      request,
      response,
      target,
      url,
      method,
      startedAt,
      redactedPath,
      body: held?.body,
    })
  }

  const guard = (
    task: () => Promise<void>,
    response: ServerResponse,
    startedAt: number,
  ) => {
    void task().catch((cause: unknown) => {
      if (!response.headersSent && !response.destroyed) {
        refuse(response, 502, "broker_failure")
      } else if (!response.destroyed) {
        response.destroy()
      }
      record({
        startedAt,
        outcome: "outcome_unknown",
        refusalReason: `broker_failure:${cause instanceof Error ? cause.name : "unknown"}`,
      })
    })
  }

  const inner = http.createServer(
    { maxHeaderSize: MAXIMUM_HEADER_BYTES },
    (request, response) => {
      const startedAt = Date.now()
      const target = tunnels.get(request.socket)
      if (!target) {
        request.resume()
        refuse(response, 400, "tunnel_unbound")
        return
      }
      if (!request.url?.startsWith("/")) {
        request.resume()
        refuse(response, 400, "invalid_request_target")
        record({
          startedAt,
          destination: target,
          method: request.method ?? null,
          outcome: "destination_refused",
          refusalReason: "invalid_request_target",
        })
        return
      }
      guard(
        () =>
          forward({
            request,
            response,
            target,
            path: request.url!,
            startedAt,
          }),
        response,
        startedAt,
      )
    },
  )
  inner.on("clientError", (_cause, socket) => socket.destroy())

  const upgrade = async (
    request: IncomingMessage,
    socket: Duplex,
    head: Buffer,
  ) => {
    const startedAt = Date.now()
    const target = tunnels.get(request.socket)
    if (!target) {
      socket.destroy()
      return
    }
    const method = (request.method ?? "GET").toUpperCase()
    const raw = `${target.scheme}://${targetAuthority(target)}${request.url ?? ""}`
    const url =
      request.url?.startsWith("/") && URL.canParse(raw) ? new URL(raw) : null
    const base = {
      startedAt,
      destination: target,
      method,
      redactedPath: url === null ? null : redactPath(url),
    }
    const refuseUpgrade = (
      status: number,
      reason: string,
      outcome: InspectionOutcome,
    ) => {
      writeRaw(socket, status, "Upgrade Refused", [
        `${refusalHeader}: ${reason}`,
      ])
      socket.end()
      record({ ...base, outcome, refusalReason: reason })
    }
    if (url === null)
      return refuseUpgrade(400, "invalid_request_target", "destination_refused")
    const offered =
      options.upgradeCredential === undefined
        ? undefined
        : await options.upgradeCredential(request, url, target)
    if (offered !== undefined && "refusal" in offered)
      return refuseUpgrade(403, offered.refusal, "credential_refused")
    const carried = table.carried({
      url,
      headers: request.headers,
      body: undefined,
    })
    const swapRefused =
      carried.length === 0
        ? null
        : table.refusal({ target, url, method, carried, plain: false })
    if (swapRefused !== null)
      return refuseUpgrade(403, swapRefused.refusal, "credential_refused")
    if (table.size() > 0 && !table.holdsHost(target.hostname))
      return refuseUpgrade(
        403,
        "secret_placeholder_upgrade_elsewhere",
        "credential_refused",
      )
    const credential =
      offered ??
      (carried.length === 0
        ? undefined
        : credentialOf(carried, swappedHeaders(request.headers, carried)))
    if (credential === undefined) {
      const uncredentialed =
        options.uncredentialedUpgradeRefusal?.(target) ?? null
      if (uncredentialed !== null)
        return refuseUpgrade(
          403,
          table.holdsHost(target.hostname)
            ? "secret_placeholder_required"
            : uncredentialed,
          "destination_refused",
        )
    }
    const limited = budget.refusal()
    if (limited !== null) return refuseUpgrade(429, limited, "limit_exceeded")
    table.track(socket)
    budget.open()
    let released = false
    const release = () => {
      if (released) return
      released = true
      budget.close()
    }
    const authorized = await options.authorize(
      url.toString(),
      target,
      method,
      credential !== undefined,
    )
    if (!authorized.ok) {
      release()
      return refuseUpgrade(403, authorized.reason, "destination_refused")
    }
    const hostname = target.hostname
    const dial = (route: UpstreamRoute) =>
      new Promise<{
        readonly upstream: Duplex
        readonly outcome: string | null
      }>((resolve) => {
        const connection = connectRoute(route)
        const upstream =
          target.scheme === "https"
            ? tls.connect({
                socket: connection,
                servername: net.isIP(hostname) ? "" : hostname,
                ...upstreamTrust,
              })
            : connection
        upstreamSockets.add(upstream)
        const timer = setTimeout(
          () => resolve({ upstream, outcome: "connect_timeout" }),
          connectTimeout,
        )
        upstream.once(
          target.scheme === "https" ? "secureConnect" : "connect",
          () => {
            clearTimeout(timer)
            void authorized
              .acceptPeer(route.observedPeer(connection.remoteAddress ?? null))
              .then(
                (outcome) => resolve({ upstream, outcome }),
                () => resolve({ upstream, outcome: "peer_validation_failed" }),
              )
          },
        )
        upstream.once("error", () => {
          clearTimeout(timer)
          resolve({ upstream, outcome: "connect_failed" })
        })
      })
    let dialed = await dial(authorized.routes[0]!)
    for (const route of authorized.routes.slice(1)) {
      if (
        (dialed.outcome !== "connect_failed" &&
          dialed.outcome !== "connect_timeout") ||
        options.closed() ||
        socket.destroyed
      )
        break
      dialed.upstream.destroy()
      upstreamSockets.delete(dialed.upstream)
      dialed = await dial(route)
    }
    const upstream = dialed.upstream
    if (dialed.outcome !== null || options.closed() || socket.destroyed) {
      upstream.destroy()
      upstreamSockets.delete(upstream)
      release()
      const failed =
        dialed.outcome === "connect_failed" ||
        dialed.outcome === "connect_timeout"
      if (!socket.destroyed)
        refuseUpgrade(
          failed ? 502 : 403,
          dialed.outcome ?? "launch_closed",
          failed ? "transport_failed" : "destination_refused",
        )
      return
    }
    const forwarded = Object.entries(request.headers).flatMap(
      ([name, value]) => {
        const lower = name.toLowerCase()
        if (
          value === undefined ||
          lower === "host" ||
          (credential !== undefined && lower === "sec-websocket-extensions") ||
          (HOP_BY_HOP_HEADERS.has(lower) &&
            lower !== "connection" &&
            lower !== "upgrade")
        )
          return []
        const own = credential?.headers[lower]
        return (
          own === undefined ? (Array.isArray(value) ? value : [value]) : [own]
        ).map((entry) => `${name}: ${entry}\r\n`)
      },
    )
    const requestHead = Buffer.from(
      `${method} ${url.pathname}${url.search} HTTP/1.1\r\nhost: ${url.host}\r\n${forwarded.join("")}\r\n`,
      "utf8",
    )
    const meter = egressCallMeter({ account: budget.account })
    egressTunnel({
      client: socket,
      upstream,
      opening: Buffer.concat([requestHead, head]),
      meter,
      secrets: credential?.secrets ?? [],
      finish: (ending) => {
        release()
        upstreamSockets.delete(upstream)
        record({
          ...base,
          requestBytes: meter.requestBytes(),
          responseBytes: meter.responseBytes(),
          outcome:
            ending === "limit"
              ? "limit_exceeded"
              : ending === "reflection"
                ? "credential_refused"
                : "tunnel_observed",
          refusalReason:
            ending === "limit"
              ? budget.exceeded
              : ending === "reflection"
                ? "upstream_credential_reflection_refused"
                : null,
        })
      },
    })
  }
  inner.on("upgrade", (request, socket, head) => {
    void upgrade(request, socket, head).catch(() => socket.destroy())
  })

  const terminate = (socket: Duplex, head: Buffer, target: SwapTarget) => {
    let context: tls.SecureContext
    try {
      context = options.authority.secureContextFor(target.hostname)
    } catch {
      return false
    }
    socket.write("HTTP/1.1 200 Connection Established\r\n\r\n")
    const secure = new tls.TLSSocket(socket, {
      isServer: true,
      secureContext: context,
    })
    budget.open()
    secure.once("close", () => {
      budget.close()
    })
    secure.on("error", () => secure.destroy())
    if (head.length > 0) secure.unshift(head)
    tunnels.set(secure, target)
    inner.emit("connection", secure)
    return true
  }

  return {
    forward,
    forwardUpstream,
    pass,
    terminate,
    guard,
    close: () => {
      inner.close()
      for (const socket of upstreamSockets) socket.destroy()
      upstreamSockets.clear()
    },
  }
}
