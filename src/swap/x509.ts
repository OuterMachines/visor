import { createHash, type KeyObject, randomBytes, sign } from "node:crypto"
import { isIPv4 } from "node:net"

const OID = {
  ecdsaWithSha256: "1.2.840.10045.4.3.2",
  commonName: "2.5.4.3",
  organizationName: "2.5.4.10",
  basicConstraints: "2.5.29.19",
  keyUsage: "2.5.29.15",
  subjectAltName: "2.5.29.17",
  subjectKeyIdentifier: "2.5.29.14",
  authorityKeyIdentifier: "2.5.29.35",
  extendedKeyUsage: "2.5.29.37",
  serverAuth: "1.3.6.1.5.5.7.3.1",
} as const

function derLength(length: number) {
  if (length < 0x80) return Buffer.from([length])
  const bytes: number[] = []
  let remaining = length
  while (remaining > 0) {
    bytes.unshift(remaining & 0xff)
    remaining >>= 8
  }
  return Buffer.from([0x80 | bytes.length, ...bytes])
}

function der(tag: number, content: Buffer) {
  return Buffer.concat([
    Buffer.from([tag]),
    derLength(content.byteLength),
    content,
  ])
}

function sequence(...items: ReadonlyArray<Buffer>) {
  return der(0x30, Buffer.concat(items))
}

function set(...items: ReadonlyArray<Buffer>) {
  return der(0x31, Buffer.concat(items))
}

function encodeCertificateInteger(value: Buffer) {
  let start = 0
  while (start < value.byteLength - 1 && value[start] === 0) start += 1
  const significant = value.subarray(start)
  const positive =
    significant.byteLength === 0 || (significant[0]! & 0x80) !== 0
      ? Buffer.concat([Buffer.from([0]), significant])
      : significant
  return der(0x02, positive)
}

function smallInteger(value: number) {
  return encodeCertificateInteger(Buffer.from([value]))
}

function boolean(value: boolean) {
  return der(0x01, Buffer.from([value ? 0xff : 0x00]))
}

function octetString(content: Buffer) {
  return der(0x04, content)
}

function bitString(content: Buffer, unusedBits = 0) {
  return der(0x03, Buffer.concat([Buffer.from([unusedBits]), content]))
}

function utf8String(value: string) {
  return der(0x0c, Buffer.from(value, "utf8"))
}

function objectIdentifier(dotted: string) {
  const arcs = dotted.split(".").map((arc) => Number(arc))
  const first = arcs[0]! * 40 + arcs[1]!
  const bytes: number[] = [first]
  for (const arc of arcs.slice(2)) {
    const encoded: number[] = [arc & 0x7f]
    let remaining = arc >> 7
    while (remaining > 0) {
      encoded.unshift((remaining & 0x7f) | 0x80)
      remaining >>= 7
    }
    bytes.push(...encoded)
  }
  return der(0x06, Buffer.from(bytes))
}

function explicit(tagNumber: number, content: Buffer) {
  return der(0xa0 | tagNumber, content)
}

function implicit(tagNumber: number, content: Buffer) {
  return der(0x80 | tagNumber, content)
}

function time(date: Date) {
  const pad = (value: number) => String(value).padStart(2, "0")
  const year = date.getUTCFullYear()
  const body = `${pad(date.getUTCMonth() + 1)}${pad(date.getUTCDate())}${pad(date.getUTCHours())}${pad(date.getUTCMinutes())}${pad(date.getUTCSeconds())}Z`
  return year < 2050
    ? der(0x17, Buffer.from(`${String(year).slice(2)}${body}`, "ascii"))
    : der(0x18, Buffer.from(`${year}${body}`, "ascii"))
}

type CertificateName = {
  readonly commonName: string
  readonly organizationName: string
}

function name(input: CertificateName) {
  return sequence(
    set(
      sequence(
        objectIdentifier(OID.organizationName),
        utf8String(input.organizationName),
      ),
    ),
    set(
      sequence(objectIdentifier(OID.commonName), utf8String(input.commonName)),
    ),
  )
}

function extension(oid: string, critical: boolean, value: Buffer) {
  return sequence(
    objectIdentifier(oid),
    ...(critical ? [boolean(true)] : []),
    octetString(value),
  )
}

function keyIdentifier(publicKey: KeyObject) {
  return createHash("sha256")
    .update(publicKey.export({ type: "spki", format: "der" }))
    .digest()
    .subarray(0, 20)
}

export function pem(label: string, content: Buffer) {
  const lines = content.toString("base64").match(/.{1,64}/gu) ?? []
  return `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----\n`
}

function serialNumber() {
  const bytes = randomBytes(16)
  bytes[0] = bytes[0]! & 0x7f
  return bytes
}

function subjectAltName(hostname: string) {
  return sequence(
    isIPv4(hostname)
      ? implicit(
          7,
          Buffer.from(hostname.split(".").map((octet) => Number(octet))),
        )
      : implicit(2, Buffer.from(hostname, "ascii")),
  )
}

type CertificateProfile =
  | { readonly kind: "authority" }
  | { readonly kind: "server"; readonly hostname: string }

type CertificateInput = {
  readonly subject: CertificateName
  readonly issuer: CertificateName
  readonly subjectPublicKey: KeyObject
  readonly issuerPrivateKey: KeyObject
  readonly issuerPublicKey: KeyObject
  readonly notBefore: Date
  readonly notAfter: Date
  readonly profile: CertificateProfile
}

function serverExtensions(input: {
  readonly hostname: string
  readonly issuerPublicKey: KeyObject
}) {
  return [
    extension(OID.basicConstraints, true, sequence()),
    extension(OID.keyUsage, true, bitString(Buffer.from([0x80]), 7)),
    extension(
      OID.extendedKeyUsage,
      false,
      sequence(objectIdentifier(OID.serverAuth)),
    ),
    extension(OID.subjectAltName, false, subjectAltName(input.hostname)),
    extension(
      OID.authorityKeyIdentifier,
      false,
      sequence(implicit(0, keyIdentifier(input.issuerPublicKey))),
    ),
  ]
}

function profileExtensions(input: CertificateInput) {
  if (input.profile.kind === "authority")
    return [
      extension(
        OID.basicConstraints,
        true,
        sequence(boolean(true), smallInteger(0)),
      ),
      extension(OID.keyUsage, true, bitString(Buffer.from([0x06]), 1)),
      extension(
        OID.subjectKeyIdentifier,
        false,
        octetString(keyIdentifier(input.subjectPublicKey)),
      ),
    ]
  return serverExtensions({
    hostname: input.profile.hostname,
    issuerPublicKey: input.issuerPublicKey,
  })
}

export function encodeCertificate(input: CertificateInput) {
  const tbs = sequence(
    explicit(0, smallInteger(2)),
    encodeCertificateInteger(serialNumber()),
    sequence(objectIdentifier(OID.ecdsaWithSha256)),
    name(input.issuer),
    sequence(time(input.notBefore), time(input.notAfter)),
    name(input.subject),
    input.subjectPublicKey.export({ type: "spki", format: "der" }),
    explicit(3, sequence(...profileExtensions(input))),
  )
  const signature = sign("sha256", tbs, input.issuerPrivateKey)
  return sequence(
    tbs,
    sequence(objectIdentifier(OID.ecdsaWithSha256)),
    bitString(signature),
  )
}
