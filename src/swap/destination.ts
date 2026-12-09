import net from "node:net"
import os from "node:os"
import {
  FIRECRACKER_EGRESS_HARD_DENY,
  FIRECRACKER_SETUP_UPLINK,
} from "#visor/firecracker/egress-route"

export const PRIVATE_DESTINATION_REFUSAL = "private_destination"
export const HOST_DESTINATION_REFUSAL = "host_destination"
export const UNKNOWN_PEER_REFUSAL = "peer_unknown"
export const UNRESOLVED_DESTINATION_REFUSAL = "destination_unresolved"

const IPV6_GROUPS = 8
const DOTTED_TAIL = /^(.*:)(\d{1,3}(?:\.\d{1,3}){3})$/u

const NOT_PUBLIC: ReadonlyArray<string> = [
  ...FIRECRACKER_EGRESS_HARD_DENY,
  ...FIRECRACKER_SETUP_UPLINK.deniedIpv4,
  "::/128",
  "ff00::/8",
  "64:ff9b:1::/48",
]

const notPublic = (() => {
  const list = new net.BlockList()
  for (const range of NOT_PUBLIC) {
    const [address = "", bits = ""] = range.split("/")
    list.addSubnet(address, Number(bits), net.isIPv6(address) ? "ipv6" : "ipv4")
  }
  return list
})()

const ipv6Groups = (address: string): ReadonlyArray<number> | null => {
  const dotted = DOTTED_TAIL.exec(address)
  const tail = dotted?.[2]?.split(".").map(Number) ?? []
  const head = dotted === null ? address : `${dotted[1] ?? ""}0:0`
  const halves = head.split("::")
  if (halves.length > 2) return null
  const parse = (part: string | undefined) =>
    part === undefined || part === ""
      ? []
      : part.split(":").map((group) => Number.parseInt(group, 16))
  const left = parse(halves[0])
  const right = parse(halves[1])
  const missing = IPV6_GROUPS - left.length - right.length
  if (missing < 0 || (halves.length === 1 && missing !== 0)) return null
  const groups = [...left, ...Array<number>(missing).fill(0), ...right]
  if (tail.length === 4) {
    groups[6] = ((tail[0] ?? 0) << 8) | (tail[1] ?? 0)
    groups[7] = ((tail[2] ?? 0) << 8) | (tail[3] ?? 0)
  }
  return groups.some((group) => !Number.isInteger(group)) ? null : groups
}

const ipv4Of = (high: number, low: number) =>
  [high >> 8, high & 0xff, low >> 8, low & 0xff].join(".")

const embeddedIpv4 = (address: string): string | null => {
  const groups = ipv6Groups(address)
  if (groups === null) return null
  const [a = 0, b = 0, c = 0, d = 0, e = 0, f = 0, g = 0, h = 0] = groups
  if (a === 0x2002) return ipv4Of(b, c)
  const zeroAt = (from: number, to: number) =>
    groups.slice(from, to).every((group) => group === 0)
  if (zeroAt(0, 6)) return ipv4Of(g, h)
  if (zeroAt(0, 5) && f === 0xffff) return ipv4Of(g, h)
  if (zeroAt(0, 4) && e === 0xffff && f === 0) return ipv4Of(g, h)
  if (a === 0x64 && b === 0xff9b && c === 0 && d === 0 && zeroAt(4, 6))
    return ipv4Of(g, h)
  return null
}

const plainAddress = (address: string) => {
  const unbracketed =
    address.startsWith("[") && address.endsWith("]")
      ? address.slice(1, -1)
      : address
  const withoutZone = (unbracketed.split("%")[0] ?? unbracketed).toLowerCase()
  if (!net.isIPv6(withoutZone)) return withoutZone
  return embeddedIpv4(withoutZone) ?? withoutZone
}

const hostAddresses = () =>
  new Set(
    Object.values(os.networkInterfaces()).flatMap((entries) =>
      (entries ?? []).map((entry) => plainAddress(entry.address)),
    ),
  )

export const destinationRefusal = (address: string): string | null => {
  const plain = plainAddress(address)
  const family = net.isIP(plain)
  if (family === 0) return UNKNOWN_PEER_REFUSAL
  if (notPublic.check(plain, family === 6 ? "ipv6" : "ipv4"))
    return PRIVATE_DESTINATION_REFUSAL
  if (hostAddresses().has(plain)) return HOST_DESTINATION_REFUSAL
  return null
}

export const literalDestinationRefusal = (hostname: string): string | null =>
  net.isIP(plainAddress(hostname)) === 0 ? null : destinationRefusal(hostname)
