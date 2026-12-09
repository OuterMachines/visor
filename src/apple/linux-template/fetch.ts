import { gunzipSync } from "node:zlib"
import { Effect, FileSystem, Path, Schedule, Stream } from "effect"
import { HttpClient } from "effect/http"
import { digestFile } from "#visor/apple/digest"
import {
  APPLE_LINUX_BUILDER_PACKAGES,
  APPLE_LINUX_TEMPLATE_EXCLUDED_PACKAGES,
} from "#visor/apple/linux-template/build"
import {
  type AppleLinuxDebianIndexError,
  type AppleLinuxDebianPackage,
  mergeDebianCandidates,
  parseDebianPackagesIndex,
  parseDebianReleaseSha256,
  requireResolvedDebianClosure,
  resolveDebianClosure,
} from "#visor/apple/linux-template/debian"
import {
  APPLE_LINUX_BUILD_INPUTS_FILE,
  APPLE_LINUX_UBUNTU_ARCHITECTURE,
  APPLE_LINUX_UBUNTU_COMPONENTS,
  APPLE_LINUX_UBUNTU_ROOT,
  APPLE_LINUX_UBUNTU_ARCHIVE_URL,
  APPLE_LINUX_UBUNTU_SNAPSHOT_URL,
  APPLE_LINUX_UBUNTU_SUITES,
  appleLinuxUbuntuIndexPath,
  appleLinuxUbuntuReleasePath,
  lockAppleLinuxBuildInputs,
} from "#visor/apple/linux-template/inputs"
import { visorError } from "#visor/shared/errors"

const DOWNLOADS_AT_ONCE = 8

const fetchError = (message: string, cause?: unknown) =>
  visorError({ code: "transport_failed", message, retryable: true, cause })

const client = Effect.map(HttpClient.HttpClient, (http) =>
  http.pipe(HttpClient.followRedirects(10), HttpClient.filterStatusOk),
)

const retrying = <A, E, R>(effect: Effect.Effect<A, E, R>) =>
  effect.pipe(
    Effect.retry(
      Schedule.min([
        Schedule.exponential("2 seconds"),
        Schedule.spaced("30 seconds"),
      ]).pipe(Schedule.upTo({ duration: "10 minutes" })),
    ),
  )

const getBytes = (url: string) =>
  Effect.gen(function* () {
    const http = yield* client
    const response = yield* http.get(url)
    return new Uint8Array(yield* response.arrayBuffer)
  }).pipe(
    retrying,
    Effect.mapError((cause) =>
      fetchError(`visor could not fetch ${url}.`, cause),
    ),
  )

const matchesFile = (target: string, sha256Hex: string, bytes: number) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    if (!(yield* fs.exists(target))) return false
    const actual = yield* digestFile({ path: target })
    return actual.digest === `sha256:${sha256Hex}` && actual.bytes === bytes
  }).pipe(Effect.orElseSucceed(() => false))

const download = (input: {
  readonly url: string
  readonly mirrorUrl?: string
  readonly target: string
  readonly sha256Hex: string
  readonly bytes: number
}) =>
  Effect.gen(function* () {
    if (yield* matchesFile(input.target, input.sha256Hex, input.bytes)) return
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const http = yield* client
    const partial = `${input.target}.partial`
    yield* fs.makeDirectory(path.dirname(input.target), { recursive: true })
    const response = yield* Effect.firstSuccessOf(
      [
        input.url,
        ...(input.mirrorUrl === undefined ? [] : [input.mirrorUrl]),
      ].map((url) => http.get(url)),
    )
    yield* Stream.run(response.stream, fs.sink(partial))
    if (!(yield* matchesFile(partial, input.sha256Hex, input.bytes))) {
      yield* fs.remove(partial, { force: true })
      yield* Effect.fail(
        fetchError(
          `${input.url} does not match its published sha256 ${input.sha256Hex} and size ${String(input.bytes)}.`,
        ),
      )
    }
    yield* fs.rename(partial, input.target)
  }).pipe(
    retrying,
    Effect.mapError((cause) =>
      cause._tag === "VisorError"
        ? cause
        : fetchError(`visor could not download ${input.url}.`, cause),
    ),
  )

const decompress = (target: string, compressed: Uint8Array) =>
  Effect.try({
    try: () => new TextDecoder().decode(gunzipSync(compressed)),
    catch: (cause) => fetchError(`${target} is not valid gzip data.`, cause),
  })

const pruneUnlisted = (inputsRoot: string, kept: ReadonlyArray<string>) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const keep = new Set([...kept, APPLE_LINUX_BUILD_INPUTS_FILE])
    for (const entry of yield* fs.readDirectory(inputsRoot, {
      recursive: true,
    })) {
      const relative = entry.split(path.sep).join("/")
      const info = yield* fs.stat(path.join(inputsRoot, entry))
      if (info.type === "File" && !keep.has(relative))
        yield* fs.remove(path.join(inputsRoot, entry))
    }
  })

export const fetchAppleLinuxBuildInputs = (input: {
  readonly inputsRoot: string
  readonly packages: ReadonlyArray<string>
}) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    yield* fs.makeDirectory(input.inputsRoot, { recursive: true, mode: 0o700 })
    const kept: Array<string> = []
    const indexed = yield* Effect.forEach(APPLE_LINUX_UBUNTU_SUITES, (suite) =>
      Effect.gen(function* () {
        const release = yield* getBytes(
          `${APPLE_LINUX_UBUNTU_SNAPSHOT_URL}/dists/${suite}/InRelease`,
        )
        const releasePath = path.join(
          input.inputsRoot,
          appleLinuxUbuntuReleasePath(suite),
        )
        yield* fs.makeDirectory(path.dirname(releasePath), { recursive: true })
        yield* fs.writeFile(releasePath, release)
        kept.push(appleLinuxUbuntuReleasePath(suite))
        const hashes = parseDebianReleaseSha256(
          new TextDecoder().decode(release),
        )
        return yield* Effect.forEach(
          APPLE_LINUX_UBUNTU_COMPONENTS,
          (component) =>
            Effect.gen(function* () {
              const relative = `${component}/binary-${APPLE_LINUX_UBUNTU_ARCHITECTURE}/Packages.gz`
              const entry = hashes.find((file) => file.path === relative)
              if (entry === undefined)
                return yield* Effect.fail(
                  fetchError(`${suite} InRelease does not list ${relative}.`),
                )
              const target = path.join(
                input.inputsRoot,
                appleLinuxUbuntuIndexPath(suite, component),
              )
              yield* download({
                url: `${APPLE_LINUX_UBUNTU_SNAPSHOT_URL}/dists/${suite}/${relative}`,
                target,
                sha256Hex: entry.sha256,
                bytes: entry.bytes,
              })
              kept.push(appleLinuxUbuntuIndexPath(suite, component))
              const text = yield* decompress(target, yield* fs.readFile(target))
              return parseDebianPackagesIndex({ text, suite, component })
            }),
        )
      }),
    )
    const candidates = mergeDebianCandidates(
      indexed.flat(2),
      APPLE_LINUX_UBUNTU_ARCHITECTURE,
    )
    const base = [...candidates.values()]
      .filter((entry) => entry.essential || entry.priority === "required")
      .map((entry) => entry.name)
    const resolved: Effect.Effect<
      ReadonlyArray<AppleLinuxDebianPackage>,
      AppleLinuxDebianIndexError
    > = requireResolvedDebianClosure(
      resolveDebianClosure({
        candidates,
        roots: [
          ...base,
          "apt",
          ...input.packages,
          ...APPLE_LINUX_BUILDER_PACKAGES,
        ],
      }),
    )
    const packages = yield* resolved.pipe(
      Effect.mapError((cause) =>
        visorError({
          code: "validation_failed",
          message: `The image's packages do not resolve in the pinned Ubuntu snapshot: ${cause.message}`,
          cause,
        }),
      ),
    )
    const excluded = packages.filter((entry) =>
      APPLE_LINUX_TEMPLATE_EXCLUDED_PACKAGES.some(
        (name) => name === entry.name,
      ),
    )
    if (excluded.length > 0)
      return yield* Effect.fail(
        visorError({
          code: "validation_failed",
          message: `Excluded packages entered the image's dependency closure: ${excluded.map((entry) => entry.name).join(", ")}.`,
        }),
      )
    yield* Effect.forEach(
      packages,
      (entry) =>
        download({
          url: `${APPLE_LINUX_UBUNTU_SNAPSHOT_URL}/${entry.filename}`,
          mirrorUrl: `${APPLE_LINUX_UBUNTU_ARCHIVE_URL}/${entry.filename}`,
          target: path.join(
            input.inputsRoot,
            APPLE_LINUX_UBUNTU_ROOT,
            entry.filename,
          ),
          sha256Hex: entry.sha256,
          bytes: entry.size,
        }),
      { concurrency: DOWNLOADS_AT_ONCE },
    )
    for (const entry of packages)
      kept.push(`${APPLE_LINUX_UBUNTU_ROOT}/${entry.filename}`)
    yield* pruneUnlisted(input.inputsRoot, kept)
    return yield* lockAppleLinuxBuildInputs(input.inputsRoot, [])
  }).pipe(
    Effect.mapError((cause) =>
      cause._tag === "VisorError"
        ? cause
        : fetchError(
            `visor could not gather the image's Ubuntu packages: ${cause.message}`,
            cause,
          ),
    ),
  )
