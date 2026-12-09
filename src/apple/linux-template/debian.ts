import { Data, Effect } from "effect"

export class AppleLinuxDebianIndexError extends Data.TaggedError(
  "AppleLinuxDebianIndexError",
)<{ readonly message: string }> {}

export type AppleLinuxDebianRelation = "<<" | "<=" | "=" | ">=" | ">>"

export interface AppleLinuxDebianDependency {
  readonly name: string
  readonly relation?: AppleLinuxDebianRelation
  readonly version?: string
}

export interface AppleLinuxDebianPackage {
  readonly name: string
  readonly version: string
  readonly architecture: string
  readonly priority: string
  readonly essential: boolean
  readonly filename: string
  readonly size: number
  readonly installedSizeKiB: number
  readonly sha256: string
  readonly depends: ReadonlyArray<ReadonlyArray<AppleLinuxDebianDependency>>
  readonly provides: ReadonlyArray<AppleLinuxDebianDependency>
  readonly suite: string
  readonly component: string
}

export interface AppleLinuxDebianIndexedFile {
  readonly path: string
  readonly sha256: string
  readonly bytes: number
}

const relationOf = (token: string): AppleLinuxDebianRelation | undefined => {
  switch (token) {
    case "<<":
    case "<=":
    case "=":
    case ">=":
    case ">>":
      return token
    case "<":
      return "<="
    case ">":
      return ">="
    default:
      return undefined
  }
}

export function parseDebianControlStanzas(
  text: string,
): ReadonlyArray<ReadonlyMap<string, string>> {
  const stanzas: Array<Map<string, string>> = []
  let current = new Map<string, string>()
  let lastField: string | null = null
  for (const line of text.split("\n")) {
    if (line.trim() === "") {
      if (current.size > 0) stanzas.push(current)
      current = new Map()
      lastField = null
      continue
    }
    if (line.startsWith(" ") || line.startsWith("\t")) {
      if (lastField !== null)
        current.set(lastField, `${current.get(lastField) ?? ""}\n${line}`)
      continue
    }
    const separator = line.indexOf(":")
    if (separator <= 0) continue
    lastField = line.slice(0, separator)
    current.set(lastField, line.slice(separator + 1).trim())
  }
  if (current.size > 0) stanzas.push(current)
  return stanzas
}

const isDigit = (character: string | undefined) =>
  character !== undefined && character >= "0" && character <= "9"

const characterOrder = (character: string | undefined) => {
  if (character === undefined) return 0
  if (character === "~") return -1
  if (isDigit(character)) return 0
  if (/[A-Za-z]/u.test(character)) return character.charCodeAt(0)
  return character.charCodeAt(0) + 256
}

function compareVersionPart(left: string, right: string) {
  let leftIndex = 0
  let rightIndex = 0
  while (leftIndex < left.length || rightIndex < right.length) {
    let difference = 0
    while (
      (leftIndex < left.length && !isDigit(left[leftIndex])) ||
      (rightIndex < right.length && !isDigit(right[rightIndex]))
    ) {
      const leftOrder = characterOrder(left[leftIndex])
      const rightOrder = characterOrder(right[rightIndex])
      if (leftOrder !== rightOrder) return leftOrder - rightOrder
      leftIndex += 1
      rightIndex += 1
    }
    while (left[leftIndex] === "0") leftIndex += 1
    while (right[rightIndex] === "0") rightIndex += 1
    while (isDigit(left[leftIndex]) && isDigit(right[rightIndex])) {
      if (difference === 0)
        difference = left.charCodeAt(leftIndex) - right.charCodeAt(rightIndex)
      leftIndex += 1
      rightIndex += 1
    }
    if (isDigit(left[leftIndex])) return 1
    if (isDigit(right[rightIndex])) return -1
    if (difference !== 0) return difference
  }
  return 0
}

function splitVersion(version: string) {
  const epochSeparator = version.indexOf(":")
  const epoch =
    epochSeparator === -1 ? 0 : Number(version.slice(0, epochSeparator))
  const rest =
    epochSeparator === -1 ? version : version.slice(epochSeparator + 1)
  const revisionSeparator = rest.lastIndexOf("-")
  return {
    epoch,
    upstream:
      revisionSeparator === -1 ? rest : rest.slice(0, revisionSeparator),
    revision: revisionSeparator === -1 ? "" : rest.slice(revisionSeparator + 1),
  }
}

export function compareDebianVersions(left: string, right: string) {
  const a = splitVersion(left)
  const b = splitVersion(right)
  if (a.epoch !== b.epoch) return a.epoch - b.epoch
  const upstream = compareVersionPart(a.upstream, b.upstream)
  if (upstream !== 0) return upstream
  return compareVersionPart(a.revision, b.revision)
}

export function debianVersionSatisfies(
  version: string,
  relation: AppleLinuxDebianRelation,
  wanted: string,
) {
  const comparison = compareDebianVersions(version, wanted)
  if (relation === "<<") return comparison < 0
  if (relation === "<=") return comparison <= 0
  if (relation === "=") return comparison === 0
  if (relation === ">=") return comparison >= 0
  return comparison > 0
}

function parseDependency(text: string): AppleLinuxDebianDependency {
  const match =
    /^([a-z0-9][a-z0-9.+-]*)(?::[a-z0-9-]+)?\s*(?:\(\s*(<<|<=|=|>=|>>|<|>)\s*([^\s)]+)\s*\))?\s*(?:\[[^\]]*\])?\s*(?:<[^>]*>)?$/u.exec(
      text.trim(),
    )
  if (match === null)
    return { name: text.trim().split(/[\s:(]/u)[0] ?? text.trim() }
  const [, name = "", rawRelation, version] = match
  if (rawRelation === undefined || version === undefined) return { name }
  const relation = relationOf(rawRelation)
  return relation === undefined ? { name } : { name, relation, version }
}

export function parseDebianDependencyField(
  field: string | undefined,
): ReadonlyArray<ReadonlyArray<AppleLinuxDebianDependency>> {
  if (field === undefined || field.trim() === "") return []
  return field
    .split(",")
    .map((group) => group.trim())
    .filter((group) => group.length > 0)
    .map((group) => group.split("|").map(parseDependency))
}

export function parseDebianPackagesIndex(input: {
  readonly text: string
  readonly suite: string
  readonly component: string
}): ReadonlyArray<AppleLinuxDebianPackage> {
  return parseDebianControlStanzas(input.text).flatMap((stanza) => {
    const name = stanza.get("Package")
    const version = stanza.get("Version")
    const filename = stanza.get("Filename")
    const sha256 = stanza.get("SHA256")
    const size = Number(stanza.get("Size"))
    if (
      name === undefined ||
      version === undefined ||
      filename === undefined ||
      sha256 === undefined ||
      !/^[a-f0-9]{64}$/u.test(sha256) ||
      !Number.isSafeInteger(size) ||
      size <= 0
    )
      return []
    return [
      {
        name,
        version,
        architecture: stanza.get("Architecture") ?? "",
        priority: stanza.get("Priority") ?? "optional",
        essential: stanza.get("Essential") === "yes",
        filename,
        size,
        installedSizeKiB: Number(stanza.get("Installed-Size") ?? "0") || 0,
        sha256,
        depends: [
          ...parseDebianDependencyField(stanza.get("Pre-Depends")),
          ...parseDebianDependencyField(stanza.get("Depends")),
        ],
        provides: parseDebianDependencyField(stanza.get("Provides")).flatMap(
          (group) => group,
        ),
        suite: input.suite,
        component: input.component,
      },
    ]
  })
}

export function parseDebianReleaseSha256(
  text: string,
): ReadonlyArray<AppleLinuxDebianIndexedFile> {
  const stanza = parseDebianControlStanzas(
    text
      .replace(/^-----BEGIN PGP SIGNED MESSAGE-----\n(?:Hash:[^\n]*\n)*\n/u, "")
      .replace(/\n-----BEGIN PGP SIGNATURE-----[\s\S]*$/u, "\n"),
  )[0]
  const field = stanza?.get("SHA256")
  if (field === undefined) return []
  return field
    .split("\n")
    .map((line) => line.trim().split(/\s+/u))
    .flatMap(([sha256, bytes, path]) =>
      sha256 !== undefined &&
      /^[a-f0-9]{64}$/u.test(sha256) &&
      path !== undefined &&
      Number.isSafeInteger(Number(bytes))
        ? [{ path, sha256, bytes: Number(bytes) }]
        : [],
    )
}

export function mergeDebianCandidates(
  packages: ReadonlyArray<AppleLinuxDebianPackage>,
  architecture: string,
): ReadonlyMap<string, AppleLinuxDebianPackage> {
  const candidates = new Map<string, AppleLinuxDebianPackage>()
  for (const entry of packages) {
    if (entry.architecture !== architecture && entry.architecture !== "all")
      continue
    const current = candidates.get(entry.name)
    if (
      current === undefined ||
      compareDebianVersions(entry.version, current.version) > 0
    )
      candidates.set(entry.name, entry)
  }
  return candidates
}

function providersOf(candidates: ReadonlyMap<string, AppleLinuxDebianPackage>) {
  const providers = new Map<
    string,
    Array<{
      readonly entry: AppleLinuxDebianPackage
      readonly version?: string
    }>
  >()
  for (const entry of candidates.values())
    for (const provided of entry.provides) {
      const list = providers.get(provided.name) ?? []
      list.push(
        provided.version === undefined
          ? { entry }
          : { entry, version: provided.version },
      )
      providers.set(provided.name, list)
    }
  return providers
}

export function resolveDebianClosure(input: {
  readonly candidates: ReadonlyMap<string, AppleLinuxDebianPackage>
  readonly roots: ReadonlyArray<string>
}) {
  const providers = providersOf(input.candidates)
  const selected = new Map<string, AppleLinuxDebianPackage>()
  const unresolved: Array<string> = []
  const satisfiers = (dependency: AppleLinuxDebianDependency) => {
    const found: Array<AppleLinuxDebianPackage> = []
    const real = input.candidates.get(dependency.name)
    if (
      real !== undefined &&
      (dependency.relation === undefined ||
        dependency.version === undefined ||
        debianVersionSatisfies(
          real.version,
          dependency.relation,
          dependency.version,
        ))
    )
      found.push(real)
    for (const provider of providers.get(dependency.name) ?? [])
      if (
        dependency.relation === undefined ||
        dependency.version === undefined ||
        (provider.version !== undefined &&
          debianVersionSatisfies(
            provider.version,
            dependency.relation,
            dependency.version,
          ))
      )
        found.push(provider.entry)
    return found
  }
  const queue: Array<AppleLinuxDebianPackage> = []
  const select = (entry: AppleLinuxDebianPackage) => {
    if (selected.has(entry.name)) return
    selected.set(entry.name, entry)
    queue.push(entry)
  }
  for (const root of input.roots) {
    const found = satisfiers({ name: root })
    const first = found[0]
    if (first === undefined) unresolved.push(root)
    else select(first)
  }
  while (queue.length > 0) {
    const entry = queue.shift()
    if (entry === undefined) break
    for (const group of entry.depends) {
      const options = group.flatMap(satisfiers)
      if (options.some((option) => selected.get(option.name) === option))
        continue
      const first = options[0]
      if (first === undefined)
        unresolved.push(
          `${entry.name}: ${group.map((dependency) => dependency.name).join(" | ")}`,
        )
      else select(first)
    }
  }
  return {
    packages: [...selected.values()].sort((left, right) =>
      left.name < right.name ? -1 : left.name > right.name ? 1 : 0,
    ),
    unresolved,
  }
}

export function requireResolvedDebianClosure(
  closure: ReturnType<typeof resolveDebianClosure>,
) {
  return closure.unresolved.length === 0
    ? Effect.succeed(closure.packages)
    : Effect.fail(
        new AppleLinuxDebianIndexError({
          message: `The Ubuntu snapshot cannot satisfy: ${closure.unresolved.join("; ")}.`,
        }),
      )
}
