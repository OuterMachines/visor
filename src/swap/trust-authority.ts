import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  type KeyObject,
} from "node:crypto"
import { isIPv4 } from "node:net"
import tls from "node:tls"
import { Data } from "effect"
import { encodeCertificate, pem } from "#visor/swap/x509"

const DEFAULT_LIFETIME_MILLISECONDS = 24 * 60 * 60 * 1000
const MAXIMUM_ISSUED_LEAVES = 64
const HOSTNAME_LABEL = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/u

export class TrustAuthorityError extends Data.TaggedError(
  "TrustAuthorityError",
)<{
  readonly code: "disposed" | "invalid_hostname" | "leaf_limit"
  readonly message: string
}> {}

function isIssuableHostname(hostname: string) {
  if (isIPv4(hostname)) return true
  if (hostname.length === 0 || hostname.length > 253) return false
  return hostname.split(".").every((label) => HOSTNAME_LABEL.test(label))
}

export type TrustAuthority = {
  readonly launchId: string
  readonly certificateAuthorityPem: string
  readonly certificateAuthorityFingerprint: string
  readonly notBefore: string
  readonly notAfter: string
  readonly secureContextFor: (hostname: string) => tls.SecureContext
  readonly issuedHostnames: () => ReadonlyArray<string>
  readonly kept: () => KeptTrustAuthority | undefined
  readonly renewsAt: () => number
  readonly renew: (now: Date) => boolean
  readonly disposed: () => boolean
  readonly dispose: () => void
}

export type KeptTrustAuthority = {
  readonly launchId: string
  readonly certificateAuthorityPem: string
  readonly certificateAuthorityFingerprint: string
  readonly privateKeyPem: string
  readonly notBefore: string
  readonly notAfter: string
}

export type AuthorityNames = {
  readonly organization: string
  readonly commonNamePrefix: string
}

const DEFAULT_AUTHORITY_NAMES: AuthorityNames = {
  organization: "visor",
  commonNamePrefix: "visor-swap",
}
const VALID_BEFORE_ISSUE_MILLISECONDS = 60_000

function authorityNameOf(launchId: string, names: AuthorityNames) {
  return {
    commonName: `${names.commonNamePrefix} ${launchId}`,
    organizationName: names.organization,
  }
}

type AuthorityKeys = {
  readonly privateKey: KeyObject
  readonly publicKey: KeyObject
}

type IssuedAuthority = {
  readonly certificateAuthorityPem: string
  readonly certificateAuthorityFingerprint: string
  readonly notBefore: Date
  readonly notAfter: Date
}

function issueAuthority(input: {
  readonly launchId: string
  readonly names: AuthorityNames
  readonly keys: AuthorityKeys
  readonly now: Date
  readonly lifetimeMilliseconds: number
}): IssuedAuthority {
  const notBefore = new Date(
    input.now.getTime() - VALID_BEFORE_ISSUE_MILLISECONDS,
  )
  const notAfter = new Date(input.now.getTime() + input.lifetimeMilliseconds)
  const authorityName = authorityNameOf(input.launchId, input.names)
  const authorityDer = encodeCertificate({
    subject: authorityName,
    issuer: authorityName,
    subjectPublicKey: input.keys.publicKey,
    issuerPrivateKey: input.keys.privateKey,
    issuerPublicKey: input.keys.publicKey,
    notBefore,
    notAfter,
    profile: { kind: "authority" },
  })
  return {
    certificateAuthorityPem: pem("CERTIFICATE", authorityDer),
    certificateAuthorityFingerprint: `sha256:${createHash("sha256").update(authorityDer).digest("hex")}`,
    notBefore,
    notAfter,
  }
}

function lifetimeOf(issued: IssuedAuthority) {
  return (
    issued.notAfter.getTime() -
    issued.notBefore.getTime() -
    VALID_BEFORE_ISSUE_MILLISECONDS
  )
}

function trustAuthorityFrom(input: {
  readonly launchId: string
  readonly names: AuthorityNames
  readonly keys: AuthorityKeys
  readonly issued: IssuedAuthority
}): TrustAuthority {
  const authorityName = authorityNameOf(input.launchId, input.names)
  let authorityKeys: AuthorityKeys | null = input.keys
  let issued = input.issued
  const leaves = new Map<string, tls.SecureContext>()
  let disposed = false

  return {
    launchId: input.launchId,
    get certificateAuthorityPem() {
      return issued.certificateAuthorityPem
    },
    get certificateAuthorityFingerprint() {
      return issued.certificateAuthorityFingerprint
    },
    get notBefore() {
      return issued.notBefore.toISOString()
    },
    get notAfter() {
      return issued.notAfter.toISOString()
    },
    secureContextFor: (rawHostname) => {
      if (disposed || !authorityKeys) {
        throw new TrustAuthorityError({
          code: "disposed",
          message: "The trust authority was disposed.",
        })
      }
      const hostname = rawHostname.toLowerCase()
      if (!isIssuableHostname(hostname)) {
        throw new TrustAuthorityError({
          code: "invalid_hostname",
          message:
            "The trust authority issues leaves only for DNS hostnames and IPv4 literals.",
        })
      }
      const cached = leaves.get(hostname)
      if (cached) return cached
      if (leaves.size >= MAXIMUM_ISSUED_LEAVES) {
        throw new TrustAuthorityError({
          code: "leaf_limit",
          message: "The trust authority reached its issued-leaf ceiling.",
        })
      }
      const leafKeys = generateKeyPairSync("ec", { namedCurve: "P-256" })
      const leafDer = encodeCertificate({
        subject: {
          commonName: hostname,
          organizationName: input.names.organization,
        },
        issuer: authorityName,
        subjectPublicKey: leafKeys.publicKey,
        issuerPrivateKey: authorityKeys.privateKey,
        issuerPublicKey: authorityKeys.publicKey,
        notBefore: issued.notBefore,
        notAfter: issued.notAfter,
        profile: { kind: "server", hostname },
      })
      const context = tls.createSecureContext({
        key: leafKeys.privateKey.export({ type: "pkcs8", format: "pem" }),
        cert: `${pem("CERTIFICATE", leafDer)}${issued.certificateAuthorityPem}`,
      })
      leaves.set(hostname, context)
      return context
    },
    issuedHostnames: () => [...leaves.keys()],
    kept: () =>
      authorityKeys === null
        ? undefined
        : {
            launchId: input.launchId,
            certificateAuthorityPem: issued.certificateAuthorityPem,
            certificateAuthorityFingerprint:
              issued.certificateAuthorityFingerprint,
            privateKeyPem: authorityKeys.privateKey
              .export({ type: "pkcs8", format: "pem" })
              .toString(),
            notBefore: issued.notBefore.toISOString(),
            notAfter: issued.notAfter.toISOString(),
          },
    renewsAt: () =>
      issued.notBefore.getTime() +
      VALID_BEFORE_ISSUE_MILLISECONDS +
      lifetimeOf(issued) / 2,
    renew: (now) => {
      if (disposed || authorityKeys === null) return false
      issued = issueAuthority({
        launchId: input.launchId,
        names: input.names,
        keys: authorityKeys,
        now,
        lifetimeMilliseconds: lifetimeOf(issued),
      })
      leaves.clear()
      return true
    },
    disposed: () => disposed,
    dispose: () => {
      disposed = true
      authorityKeys = null
      leaves.clear()
    },
  }
}

export function restoreTrustAuthority(
  kept: KeptTrustAuthority,
  names: AuthorityNames = DEFAULT_AUTHORITY_NAMES,
): TrustAuthority {
  const privateKey = createPrivateKey(kept.privateKeyPem)
  return trustAuthorityFrom({
    launchId: kept.launchId,
    names,
    keys: { privateKey, publicKey: createPublicKey(privateKey) },
    issued: {
      certificateAuthorityPem: kept.certificateAuthorityPem,
      certificateAuthorityFingerprint: kept.certificateAuthorityFingerprint,
      notBefore: new Date(kept.notBefore),
      notAfter: new Date(kept.notAfter),
    },
  })
}

export function createTrustAuthority(input: {
  readonly launchId: string
  readonly names?: AuthorityNames
  readonly now?: Date
  readonly lifetimeMilliseconds?: number
}): TrustAuthority {
  const keys = generateKeyPairSync("ec", { namedCurve: "P-256" })
  const names = input.names ?? DEFAULT_AUTHORITY_NAMES
  return trustAuthorityFrom({
    launchId: input.launchId,
    names,
    keys,
    issued: issueAuthority({
      launchId: input.launchId,
      names,
      keys,
      now: input.now ?? new Date(),
      lifetimeMilliseconds:
        input.lifetimeMilliseconds ?? DEFAULT_LIFETIME_MILLISECONDS,
    }),
  })
}

export type HeldTrustAuthority = {
  readonly trust: TrustAuthority
  readonly release: () => void
}

type InstanceTrustAuthorities = {
  readonly hold: () => HeldTrustAuthority
  readonly dispose: () => void
}

type InstanceAuthority = {
  readonly trust: TrustAuthority
  readonly rotatesAt: number
  holders: number
}

export function createInstanceTrustAuthorities(input: {
  readonly instanceId: string
  readonly names?: AuthorityNames
  readonly lifetimeMilliseconds?: number
  readonly now?: () => Date
}): InstanceTrustAuthorities {
  const now = input.now ?? (() => new Date())
  const lifetime = input.lifetimeMilliseconds ?? DEFAULT_LIFETIME_MILLISECONDS
  const names = input.names ?? DEFAULT_AUTHORITY_NAMES
  const retired = new Set<InstanceAuthority>()
  let current: InstanceAuthority | undefined
  let generation = 0
  let disposed = false
  const issue = () => {
    const issuedAt = now()
    generation += 1
    const authority: InstanceAuthority = {
      trust: createTrustAuthority({
        launchId: `${input.instanceId}#${generation}`,
        names,
        now: issuedAt,
        lifetimeMilliseconds: lifetime,
      }),
      rotatesAt: issuedAt.getTime() + lifetime / 2,
      holders: 0,
    }
    return authority
  }
  const retire = (authority: InstanceAuthority) => {
    if (authority.holders === 0) authority.trust.dispose()
    else retired.add(authority)
  }
  return {
    hold: () => {
      if (disposed)
        throw new TrustAuthorityError({
          code: "disposed",
          message: "The instance's trust authority was disposed with it.",
        })
      if (current === undefined || now().getTime() >= current.rotatesAt) {
        if (current !== undefined) retire(current)
        current = issue()
      }
      const held = current
      held.holders += 1
      let released = false
      return {
        trust: held.trust,
        release: () => {
          if (released) return
          released = true
          held.holders -= 1
          if (held.holders === 0 && retired.delete(held)) held.trust.dispose()
        },
      }
    },
    dispose: () => {
      disposed = true
      current?.trust.dispose()
      current = undefined
      for (const authority of retired) authority.trust.dispose()
      retired.clear()
    },
  }
}

export function trustEnvironment(paths: {
  readonly certificateAuthorityPath: string
  readonly trustBundlePath: string
}) {
  return {
    GIT_SSL_CAINFO: paths.trustBundlePath,
    SSL_CERT_FILE: paths.trustBundlePath,
    CURL_CA_BUNDLE: paths.trustBundlePath,
    REQUESTS_CA_BUNDLE: paths.trustBundlePath,
    NODE_EXTRA_CA_CERTS: paths.certificateAuthorityPath,
  }
}
