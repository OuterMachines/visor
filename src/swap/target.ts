import net from "node:net"

export type SwapTarget = {
  readonly scheme: "http" | "https"
  readonly hostname: string
  readonly port: number
}

export function parseConnectTarget(raw: string | undefined): SwapTarget | null {
  const match =
    raw?.match(/^([A-Za-z0-9.-]+):(\d{1,5})$/u) ??
    raw?.match(/^\[([0-9A-Fa-f:.]+)\]:(\d{1,5})$/u)
  if (!match) return null
  const port = Number(match[2])
  if (port <= 0 || port > 65_535) return null
  const hostname = match[1]!.toLowerCase()
  if (hostname.includes(":") && !net.isIPv6(hostname)) return null
  return { scheme: "https", hostname, port }
}

export function targetAuthority(target: SwapTarget) {
  return `${target.hostname.includes(":") ? `[${target.hostname}]` : target.hostname}:${target.port}`
}
