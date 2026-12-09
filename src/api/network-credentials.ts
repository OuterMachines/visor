import type { Network, VmNetwork } from "#visor/api/schema"

const SCHEME = /^[A-Za-z][A-Za-z0-9+.-]*:\/\//u

const splitAddress = (address: string) => {
  const scheme = SCHEME.exec(address)?.[0] ?? ""
  const rest = address.slice(scheme.length)
  const at = rest.lastIndexOf("@")
  return at === -1
    ? null
    : { scheme, userInfo: rest.slice(0, at), host: rest.slice(at + 1) }
}

const addressHasCredentials = (address: string | undefined) =>
  address !== undefined && splitAddress(address) !== null

export const redactAddress = (address: string) => {
  const parts = splitAddress(address)
  if (parts === null) return address
  const colon = parts.userInfo.indexOf(":")
  const user = colon === -1 ? parts.userInfo : parts.userInfo.slice(0, colon)
  return `${parts.scheme}${user}:***@${parts.host}`
}

export const networkHasCredentials = (network: VmNetwork) =>
  network.mode === "proxy"
    ? addressHasCredentials(network.address)
    : network.mode === "swap"
      ? addressHasCredentials(network.upstream)
      : false

export function redactNetwork(network: Network): Network
export function redactNetwork(network: VmNetwork): VmNetwork
export function redactNetwork(network: VmNetwork): VmNetwork {
  if (network.mode === "proxy")
    return { ...network, address: redactAddress(network.address) }
  if (network.mode === "swap" && network.upstream !== undefined)
    return { ...network, upstream: redactAddress(network.upstream) }
  return network
}
