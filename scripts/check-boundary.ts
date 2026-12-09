import { BunRuntime, BunServices } from "@effect/platform-bun"
import { Data, Effect, Schema } from "effect"
import { FileSystem } from "effect/FileSystem"
import { Path } from "effect/Path"
import type { PlatformError } from "effect/PlatformError"

const SKIPPED_FOLDERS = new Set(["node_modules", "dist", ".build", ".cache"])
const SOURCE_FILE = /\.(?:ts|tsx|mts|cts|js|mjs|cjs)$/u
const SPECIFIERS = [
  /\bfrom\s+"([^"]+)"/gu,
  /\bimport\s+"([^"]+)"/gu,
  /\bimport\(\s*"([^"]+)"\s*\)/gu,
  /\brequire\(\s*"([^"]+)"\s*\)/gu,
]
const BUILTIN_PREFIXES = ["node:", "bun:"]
const BUILTIN_NAMES = new Set(["bun"])
const OWN_ALIAS = "#visor/"
const GO_MODULE_PREFIX = "github.com/outermachines/visor"

const PackageManifestSchema = Schema.Struct({
  name: Schema.String,
  dependencies: Schema.optional(Schema.Record(Schema.String, Schema.String)),
  devDependencies: Schema.optional(Schema.Record(Schema.String, Schema.String)),
  peerDependencies: Schema.optional(
    Schema.Record(Schema.String, Schema.String),
  ),
  optionalDependencies: Schema.optional(
    Schema.Record(Schema.String, Schema.String),
  ),
})

const TsconfigSchema = Schema.Struct({
  extends: Schema.optional(Schema.String),
})

class BoundaryCrossed extends Data.TaggedError("BoundaryCrossed")<{
  readonly findings: ReadonlyArray<string>
}> {}

const packageName = (specifier: string): string => {
  const parts = specifier.split("/")
  return specifier.startsWith("@")
    ? parts.slice(0, 2).join("/")
    : (parts.at(0) ?? specifier)
}

const program = Effect.gen(function* () {
  const fs = yield* FileSystem
  const path = yield* Path
  const root = path.resolve(import.meta.dirname, "..")
  const findings: Array<string> = []
  const manifest = yield* Schema.decodeUnknownEffect(
    Schema.fromJsonString(PackageManifestSchema),
  )(yield* fs.readFileString(path.join(root, "package.json")))
  const declared = new Map<string, string>([
    ...Object.entries(manifest.dependencies ?? {}),
    ...Object.entries(manifest.devDependencies ?? {}),
    ...Object.entries(manifest.peerDependencies ?? {}),
    ...Object.entries(manifest.optionalDependencies ?? {}),
  ])
  for (const [name, version] of declared) {
    if (/^(?:workspace|file|link|portal):/u.test(version))
      findings.push(
        `package.json: ${name} is declared as ${version}; visor takes its dependencies only from npm.`,
      )
    if (name.startsWith("@outer/"))
      findings.push(`package.json: ${name} is one of Outer's packages.`)
  }
  const inside = (candidate: string): boolean => {
    const relative = path.relative(root, candidate)
    return (
      relative === "" ||
      !(relative.startsWith("..") || path.isAbsolute(relative))
    )
  }
  const checkSource = (relative: string, text: string) => {
    for (const pattern of SPECIFIERS) {
      for (const match of text.matchAll(pattern)) {
        const specifier = match.at(1)
        if (specifier === undefined) continue
        if (specifier.startsWith(".") || specifier.startsWith("/")) {
          findings.push(
            `${relative}: imports "${specifier}" by path; use "${OWN_ALIAS}..." inside visor.`,
          )
          continue
        }
        if (specifier.startsWith("#")) {
          if (!specifier.startsWith(OWN_ALIAS))
            findings.push(
              `${relative}: imports "${specifier}", an alias visor does not own.`,
            )
          continue
        }
        if (
          BUILTIN_PREFIXES.some((prefix) => specifier.startsWith(prefix)) ||
          BUILTIN_NAMES.has(specifier)
        )
          continue
        const name = packageName(specifier)
        if (name.startsWith("@outer/"))
          findings.push(
            `${relative}: imports "${specifier}", one of Outer's packages.`,
          )
        else if (name !== manifest.name && !declared.has(name))
          findings.push(
            `${relative}: imports "${specifier}", which package.json does not declare.`,
          )
      }
    }
  }
  const checkGoModule = (relative: string, text: string) => {
    const modulePath = /^module\s+(\S+)/mu.exec(text)?.[1]
    if (modulePath === undefined || !modulePath.startsWith(GO_MODULE_PREFIX))
      findings.push(
        `${relative}: the module path must begin ${GO_MODULE_PREFIX}.`,
      )
    for (const match of text.matchAll(/=>\s*(\S+)/gu)) {
      const target = match.at(1)
      if (target === undefined) continue
      if (!target.startsWith(".") && !target.startsWith("/")) continue
      if (!inside(path.resolve(root, path.dirname(relative), target)))
        findings.push(
          `${relative}: replaces a module with ${target}, outside visor.`,
        )
    }
  }
  const checkSwiftPackage = (relative: string, text: string) => {
    for (const match of text.matchAll(/path:\s*"([^"]+)"/gu)) {
      const named = match.at(1)
      if (named === undefined) continue
      if (!inside(path.resolve(root, path.dirname(relative), named)))
        findings.push(`${relative}: names the path ${named}, outside visor.`)
    }
  }
  const mergedOnMirror = path.resolve(root, "..", "..", "tsconfig.base.json")
  const checkTsconfig = (relative: string, text: string) =>
    Effect.gen(function* () {
      const config = yield* Schema.decodeUnknownEffect(
        Schema.fromJsonString(TsconfigSchema),
      )(text)
      if (config.extends === undefined) return
      const extended = path.resolve(
        root,
        path.dirname(relative),
        config.extends,
      )
      if (!inside(extended) && extended !== mergedOnMirror)
        findings.push(
          `${relative}: extends ${config.extends}, outside visor; only the repository's tsconfig.base.json, which the public snapshot merges in, may be extended.`,
        )
    })
  const visit = (
    folder: string,
  ): Effect.Effect<void, PlatformError | Schema.SchemaError> =>
    Effect.gen(function* () {
      for (const entry of yield* fs.readDirectory(path.join(root, folder))) {
        const relative = path.join(folder, entry)
        const absolute = path.join(root, relative)
        const info = yield* fs.stat(absolute)
        if (info.type === "SymbolicLink") {
          findings.push(`${relative}: a symbolic link; visor holds files only.`)
          continue
        }
        if (info.type === "Directory") {
          if (!SKIPPED_FOLDERS.has(entry)) yield* visit(relative)
          continue
        }
        if (SOURCE_FILE.test(entry))
          checkSource(relative, yield* fs.readFileString(absolute))
        else if (entry === "go.mod")
          checkGoModule(relative, yield* fs.readFileString(absolute))
        else if (entry === "Package.swift")
          checkSwiftPackage(relative, yield* fs.readFileString(absolute))
        else if (/^tsconfig.*\.json$/u.test(entry))
          yield* checkTsconfig(relative, yield* fs.readFileString(absolute))
      }
    })
  yield* visit("")
  if (findings.length > 0)
    return yield* new BoundaryCrossed({ findings: findings.toSorted() })
  return yield* Effect.logInfo("visor reaches nothing outside packages/visor.")
})

program.pipe(
  Effect.tapError((error) =>
    error._tag === "BoundaryCrossed"
      ? Effect.forEach(error.findings, (finding) => Effect.logError(finding))
      : Effect.logError(error),
  ),
  Effect.provide(BunServices.layer),
  BunRuntime.runMain,
)
