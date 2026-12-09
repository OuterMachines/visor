const IPV4_PATTERN = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/u
const IPV6_PATTERN = /^[0-9a-f:.]+$/u
const ENCODED_SEGMENT_CHARACTER = /%(?:2f|5c|2e)/iu

const ipv4Octets = (host: string) => {
  const match = IPV4_PATTERN.exec(host)
  if (match === null) return undefined
  const parts = match.slice(1)
  return parts.every(
    (part) => String(Number(part)) === part && Number(part) <= 255,
  )
    ? parts.map(Number)
    : undefined
}

const canonicalIpv6 = (host: string) =>
  host.includes(":") &&
  IPV6_PATTERN.test(host) &&
  URL.canParse(`http://[${host}]/`)
    ? new URL(`http://[${host}]/`).hostname.slice(1, -1)
    : undefined

const unbracketed = (host: string) =>
  host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host

export const siteMatches = (host: string, site: string) => {
  const bare = unbracketed(host)
  if (bare === site) return true
  const address = canonicalIpv6(site)
  if (address !== undefined) return canonicalIpv6(bare) === address
  if (ipv4Octets(site) !== undefined) return false
  return bare.endsWith(`.${site}`)
}

export const pathMatches = (
  path: string,
  paths: ReadonlyArray<string> | undefined,
) =>
  paths === undefined ||
  (!ENCODED_SEGMENT_CHARACTER.test(path) &&
    paths.some((prefix) => {
      const base = prefix.replace(/\/+$/u, "")
      return path === base || path.startsWith(`${base}/`)
    }))

export const methodMatches = (
  method: string,
  methods: ReadonlyArray<string> | undefined,
) => methods === undefined || methods.includes(method)
