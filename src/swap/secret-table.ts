import { randomBytes } from "node:crypto"
import type { IncomingHttpHeaders } from "node:http"
import type { Readable } from "node:stream"
import { Effect, Redacted } from "effect"
import { methodMatches, pathMatches, siteMatches } from "#visor/swap/scope"
import type { SwapTarget } from "#visor/swap/target"

export const DEFAULT_PLACEHOLDER_PREFIX = "visorsecret"

const PLACEHOLDER_RANDOM_BYTES = 16

export type SecretScope = {
  readonly site: string
  readonly paths?: ReadonlyArray<string>
  readonly methods?: ReadonlyArray<string>
}

export type SecretEntry = SecretScope & {
  readonly secret: Redacted.Redacted
}

export type CarriedSecret = {
  readonly placeholder: string
  readonly entry: SecretEntry
}

export type SecretRefusalReason =
  | "secret_placeholder_site_mismatch"
  | "secret_placeholder_requires_https"
  | "secret_placeholder_path_mismatch"
  | "secret_placeholder_method_mismatch"

export type SecretRefusal = {
  readonly refusal: SecretRefusalReason
  readonly message: string | undefined
}

export type CarriedInput = {
  readonly url: URL
  readonly headers: IncomingHttpHeaders
  readonly body: Buffer | undefined
}

export type RefusalInput = {
  readonly target: SwapTarget
  readonly url: URL
  readonly method: string
  readonly carried: ReadonlyArray<CarriedSecret>
  readonly plain: boolean
}

export type SecretTable = {
  readonly add: (
    entry: SecretEntry,
    placeholder?: string,
  ) => Effect.Effect<{ readonly placeholder: string }>
  readonly remove: (placeholder: string) => boolean
  readonly entries: () => ReadonlyArray<CarriedSecret>
  readonly clear: () => void
  readonly size: () => number
  readonly holdsHost: (hostname: string) => boolean
  readonly track: (stream: Readable) => void
  readonly untrack: (stream: Readable) => void
  readonly carried: (input: CarriedInput) => ReadonlyArray<CarriedSecret>
  readonly refusal: (input: RefusalInput) => SecretRefusal | null
}

export type SecretTableOptions = {
  readonly prefix?: string
}

const BASIC_CREDENTIAL = /^(basic)\s+([A-Za-z0-9+/]+={0,2})\s*$/iu

const UNSWAPPED_HEADERS = new Set(["host", "proxy-authorization"])

const headerValues = (headers: IncomingHttpHeaders) =>
  Object.entries(headers).flatMap(([name, value]) =>
    value === undefined || UNSWAPPED_HEADERS.has(name)
      ? []
      : [[name, Array.isArray(value) ? value.join(", ") : value] as const],
  )

const basicCredential = (value: string) => {
  const match = BASIC_CREDENTIAL.exec(value)
  return match?.[1] === undefined || match[2] === undefined
    ? undefined
    : {
        scheme: match[1],
        decoded: Buffer.from(match[2], "base64").toString("utf8"),
      }
}

export const placeholderOf = (prefix: string, bytes: Uint8Array) =>
  `${prefix}${Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("")}`

const carriedSecrets = (
  entries: ReadonlyMap<string, SecretEntry>,
  input: CarriedInput,
): ReadonlyArray<CarriedSecret> => {
  const texts = [
    input.url.hostname,
    input.url.pathname,
    input.url.search,
    ...headerValues(input.headers).flatMap(([, value]) => [
      value,
      basicCredential(value)?.decoded ?? "",
    ]),
    input.body?.toString("utf8") ?? "",
  ]
  return [...entries]
    .filter(([placeholder]) => texts.some((text) => text.includes(placeholder)))
    .map(([placeholder, entry]) => ({ placeholder, entry }))
}

export const swappedHeaders = (
  headers: IncomingHttpHeaders,
  carried: ReadonlyArray<CarriedSecret>,
): Readonly<Record<string, string>> => {
  const swapped = (text: string) =>
    carried.reduce(
      (value, { placeholder, entry }) =>
        value.split(placeholder).join(Redacted.value(entry.secret)),
      text,
    )
  return Object.fromEntries(
    headerValues(headers).flatMap(([name, value]) => {
      const basic = basicCredential(value)
      if (basic !== undefined && swapped(basic.decoded) !== basic.decoded)
        return [
          [
            name,
            `${basic.scheme} ${Buffer.from(swapped(basic.decoded), "utf8").toString("base64")}`,
          ],
        ]
      const next = swapped(value)
      return next === value ? [] : [[name, next]]
    }),
  )
}

const secretRefusal = (input: RefusalInput): SecretRefusal | null => {
  const elsewhere = input.carried.find(
    ({ entry }) => !siteMatches(input.target.hostname, entry.site),
  )
  const refusal: SecretRefusalReason | null =
    elsewhere !== undefined
      ? "secret_placeholder_site_mismatch"
      : input.target.scheme !== "https" && !input.plain
        ? "secret_placeholder_requires_https"
        : input.carried.some(
              ({ entry }) => !pathMatches(input.url.pathname, entry.paths),
            )
          ? "secret_placeholder_path_mismatch"
          : input.carried.some(
                ({ entry }) => !methodMatches(input.method, entry.methods),
              )
            ? "secret_placeholder_method_mismatch"
            : null
  return refusal === null
    ? null
    : {
        refusal,
        message:
          elsewhere === undefined
            ? undefined
            : `This request carries the placeholder of a saved password for ${elsewhere.entry.site}, which is sent only to ${elsewhere.entry.site} and its subdomains, so nothing was sent to ${input.target.hostname}.`,
      }
}

export const makeSecretTable = (
  options: SecretTableOptions = {},
): SecretTable => {
  const prefix = options.prefix ?? DEFAULT_PLACEHOLDER_PREFIX
  const entries = new Map<string, SecretEntry>()
  const uninspected = new Set<Readable>()
  return {
    add: (entry, placeholder) =>
      Effect.sync(() => {
        const minted =
          placeholder ??
          placeholderOf(prefix, randomBytes(PLACEHOLDER_RANDOM_BYTES))
        for (const stream of uninspected) stream.destroy()
        uninspected.clear()
        entries.set(minted, entry)
        return { placeholder: minted }
      }),
    remove: (placeholder) => entries.delete(placeholder),
    entries: () =>
      [...entries].map(([placeholder, entry]) => ({ placeholder, entry })),
    clear: () => entries.clear(),
    size: () => entries.size,
    holdsHost: (hostname) =>
      [...entries.values()].some((entry) => siteMatches(hostname, entry.site)),
    track: (stream) => {
      uninspected.add(stream)
      const searched = () => uninspected.delete(stream)
      stream.once("end", searched)
      stream.once("close", searched)
    },
    untrack: (stream) => {
      uninspected.delete(stream)
    },
    carried: (input) => carriedSecrets(entries, input),
    refusal: secretRefusal,
  }
}
