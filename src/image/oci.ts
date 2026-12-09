import { createHash, randomUUID } from "node:crypto"
import {
  Duration,
  Effect,
  FileSystem,
  Option,
  Path,
  Ref,
  Schedule,
  Schema,
  Stream,
} from "effect"
import {
  FetchHttpClient,
  HttpClient,
  HttpClientRequest,
  type HttpClientResponse,
} from "effect/http"
import type { Architecture } from "#visor/api/schema"
import { digestFile } from "#visor/apple/digest"
import {
  beyondImageLimit,
  IMAGE_LIMITS,
  type ImageLimitName,
  readBoundedBody,
  withinImageLimit,
} from "#visor/image/limits"
import { type VisorError, visorError } from "#visor/shared/errors"

const REDIRECT_LIMIT = 5
const NESTED_INDEX_LIMIT = 3
const REQUEST_TIMEOUT = Duration.seconds(30)
const BLOB_TIMEOUT_FLOOR_SECONDS = 60
const BLOB_SLOWEST_BYTES_PER_SECOND = 256 * 1024
const RETRY_TIMES = 4

const INDEX_MEDIA_TYPES = new Set([
  "application/vnd.oci.image.index.v1+json",
  "application/vnd.docker.distribution.manifest.list.v2+json",
])
const MANIFEST_MEDIA_TYPES = new Set([
  "application/vnd.oci.image.manifest.v1+json",
  "application/vnd.docker.distribution.manifest.v2+json",
])
const ACCEPT = [...MANIFEST_MEDIA_TYPES, ...INDEX_MEDIA_TYPES].join(", ")

export const OCI_ARCHITECTURES = {
  arm64: "arm64",
  x64: "amd64",
} as const satisfies Readonly<Record<Architecture, string>>

export type LayerCompression = "gzip" | "zstd" | "none"

const LAYER_COMPRESSION = new Map<string, LayerCompression>([
  ["application/vnd.oci.image.layer.v1.tar", "none"],
  ["application/vnd.oci.image.layer.v1.tar+gzip", "gzip"],
  ["application/vnd.oci.image.layer.v1.tar+zstd", "zstd"],
  ["application/vnd.docker.image.rootfs.diff.tar", "none"],
  ["application/vnd.docker.image.rootfs.diff.tar.gzip", "gzip"],
])

export const DigestSchema = Schema.String.check(
  Schema.isPattern(/^sha256:[a-f0-9]{64}$/u),
)

const PlatformSchema = Schema.Struct({
  os: Schema.String,
  architecture: Schema.String,
  variant: Schema.optional(Schema.String),
})

const DescriptorSchema = Schema.Struct({
  mediaType: Schema.optional(Schema.String),
  digest: DigestSchema,
  size: Schema.Int.check(Schema.isGreaterThanOrEqualTo(0)),
  platform: Schema.optional(PlatformSchema),
})
type Descriptor = typeof DescriptorSchema.Type

const DocumentSchema = Schema.Struct({
  schemaVersion: Schema.Literal(2),
  mediaType: Schema.optional(Schema.String),
  manifests: Schema.optional(Schema.Array(DescriptorSchema)),
  config: Schema.optional(DescriptorSchema),
  layers: Schema.optional(Schema.Array(DescriptorSchema)),
})

const StringListSchema = Schema.optional(
  Schema.NullOr(Schema.Array(Schema.String)),
)
const TextSchema = Schema.optional(Schema.NullOr(Schema.String))

const ConfigSchema = Schema.Struct({
  architecture: Schema.optional(Schema.String),
  os: Schema.optional(Schema.String),
  config: Schema.optional(
    Schema.NullOr(
      Schema.Struct({
        Env: StringListSchema,
        WorkingDir: TextSchema,
        User: TextSchema,
        Entrypoint: StringListSchema,
        Cmd: StringListSchema,
      }),
    ),
  ),
  rootfs: Schema.Struct({
    type: Schema.Literal("layers"),
    diff_ids: Schema.Array(DigestSchema),
  }),
})

const TokenSchema = Schema.Struct({
  token: Schema.optional(Schema.String),
  access_token: Schema.optional(Schema.String),
})

export type OciImageConfig = {
  readonly env: ReadonlyArray<string>
  readonly workingDir: string | undefined
  readonly user: string | undefined
  readonly entrypoint: ReadonlyArray<string>
  readonly cmd: ReadonlyArray<string>
}

export type OciLayer = {
  readonly digest: string
  readonly diffId: string
  readonly size: number
  readonly compression: LayerCompression
  readonly path: string
}

export type OciImage = {
  readonly reference: string
  readonly manifestDigest: string
  readonly configDigest: string
  readonly config: OciImageConfig
  readonly layers: ReadonlyArray<OciLayer>
}

export type OciBlobStore = {
  readonly document: (
    descriptor: Descriptor,
    limit: ImageLimitName,
  ) => Effect.Effect<Uint8Array, VisorError, FileSystem.FileSystem | Path.Path>
  readonly blob: (
    descriptor: Descriptor,
  ) => Effect.Effect<string, VisorError, FileSystem.FileSystem | Path.Path>
}

const invalid = (message: string, cause?: unknown) =>
  visorError({ code: "validation_failed", message, cause })

const unreachable = (message: string, cause?: unknown) =>
  visorError({ code: "transport_failed", message, retryable: true, cause })

const sha256Hex = (bytes: Uint8Array) =>
  createHash("sha256").update(bytes).digest("hex")

const hexOf = (digest: string) => digest.slice("sha256:".length)

export const ociBlobPath = (cacheRoot: string, digest: string) =>
  Effect.map(Path.Path, (path) =>
    path.join(cacheRoot, "blobs", "sha256", hexOf(digest)),
  )

const cachedBlob = (
  cacheRoot: string,
  descriptor: { readonly digest: string; readonly size: number | undefined },
) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const file = yield* ociBlobPath(cacheRoot, descriptor.digest)
    if (!(yield* fs.exists(file).pipe(Effect.orElseSucceed(() => false))))
      return Option.none<string>()
    const observed = yield* digestFile({ path: file }).pipe(Effect.option)
    if (
      Option.isSome(observed) &&
      observed.value.digest === descriptor.digest &&
      (descriptor.size === undefined ||
        observed.value.bytes === descriptor.size)
    )
      return Option.some(file)
    yield* fs.remove(file, { force: true }).pipe(Effect.ignore)
    return Option.none<string>()
  })

export const storeOciBlob = <E, R>(input: {
  readonly cacheRoot: string
  readonly digest: string
  readonly size: number
  readonly what: string
  readonly content: Stream.Stream<Uint8Array, E, R>
}) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    yield* withinImageLimit(
      "blobBytes",
      input.size,
      `${input.what} names ${String(input.size)} bytes`,
    )
    const target = yield* ociBlobPath(input.cacheRoot, input.digest)
    yield* fs.makeDirectory(path.dirname(target), {
      recursive: true,
      mode: 0o700,
    })
    const partial = `${target}.${randomUUID()}.partial`
    const hash = createHash("sha256")
    let received = 0
    const written = yield* input.content.pipe(
      Stream.mapEffect((chunk) => {
        received += chunk.byteLength
        if (received > input.size)
          return Effect.fail(
            invalid(
              `${input.what} is larger than the ${String(input.size)} bytes its descriptor names.`,
            ),
          )
        return Effect.sync(() => {
          hash.update(chunk)
          return chunk
        })
      }),
      Stream.run(fs.sink(partial, { mode: 0o600 })),
      Effect.result,
    )
    if (written._tag === "Failure") {
      yield* fs.remove(partial, { force: true }).pipe(Effect.ignore)
      return yield* Effect.fail(written.failure)
    }
    const observed = `sha256:${hash.digest("hex")}`
    if (observed !== input.digest || received !== input.size) {
      yield* fs.remove(partial, { force: true }).pipe(Effect.ignore)
      return yield* Effect.fail(
        visorError({
          code: "validation_failed",
          message: `${input.what} came as ${observed} (${String(received)} bytes), not the ${input.digest} (${String(input.size)} bytes) it was asked for; it was not kept.`,
          retryable: true,
        }),
      )
    }
    yield* fs.rename(partial, target)
    return target
  })

const readDocument = (file: string, limit: ImageLimitName, what: string) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const info = yield* fs.stat(file)
    yield* withinImageLimit(
      limit,
      Number(info.size),
      `${what} holds ${String(info.size)} bytes`,
    )
    return yield* fs.readFile(file)
  })

export const cacheOnlyBlobStore = (cacheRoot: string): OciBlobStore => {
  const blob = (descriptor: Descriptor) =>
    cachedBlob(cacheRoot, descriptor).pipe(
      Effect.flatMap((found) =>
        Option.isSome(found)
          ? Effect.succeed(found.value)
          : Effect.fail(
              invalid(
                `The image's blob ${descriptor.digest} is not in visor's cache.`,
              ),
            ),
      ),
    )
  return {
    blob,
    document: (descriptor, limit) =>
      blob(descriptor).pipe(
        Effect.flatMap((file) =>
          readDocument(file, limit, `The document ${descriptor.digest}`),
        ),
        Effect.mapError((cause) =>
          cause._tag === "VisorError"
            ? cause
            : invalid(`visor could not read ${descriptor.digest}.`, cause),
        ),
      ),
  }
}

type ParsedReference = {
  readonly registry: string
  readonly apiHost: string
  readonly repository: string
  readonly tag: string | undefined
  readonly digest: string | undefined
}

const REPOSITORY_PATTERN =
  /^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:\/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*$/u
const TAG_PATTERN = /^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$/u
const HOST_PATTERN = /^[A-Za-z0-9.-]+(?::[0-9]{1,5})?$/u

export const parseOciReference = (text: string) =>
  Effect.gen(function* () {
    const [named = "", digest, extra] = text.trim().split("@")
    if (extra !== undefined)
      return yield* Effect.fail(invalid(`${text} names more than one digest.`))
    if (digest !== undefined && !Schema.is(DigestSchema)(digest))
      return yield* Effect.fail(
        invalid(`${text} does not name a sha256 digest visor can check.`),
      )
    const slash = named.lastIndexOf("/")
    const colon = named.lastIndexOf(":")
    const tag = colon > slash ? named.slice(colon + 1) : undefined
    const name = colon > slash ? named.slice(0, colon) : named
    const parts = name.split("/")
    const first = parts[0] ?? ""
    const explicitRegistry =
      parts.length > 1 &&
      (first.includes(".") || first.includes(":") || first === "localhost")
    const registry = explicitRegistry ? first : "docker.io"
    const path = explicitRegistry ? parts.slice(1).join("/") : name
    const dockerHub = registry === "docker.io" || registry === "index.docker.io"
    const repository =
      dockerHub && !path.includes("/") ? `library/${path}` : path
    if (!HOST_PATTERN.test(registry) || !REPOSITORY_PATTERN.test(repository))
      return yield* Effect.fail(
        invalid(`${text} is not an image reference visor reads.`),
      )
    if (tag !== undefined && !TAG_PATTERN.test(tag))
      return yield* Effect.fail(invalid(`${text} names a tag visor reads not.`))
    const parsed: ParsedReference = {
      registry: dockerHub ? "docker.io" : registry,
      apiHost: dockerHub ? "registry-1.docker.io" : registry,
      repository,
      tag: digest === undefined ? (tag ?? "latest") : tag,
      digest,
    }
    return parsed
  })

const pinnedReference = (reference: ParsedReference, digest: string) =>
  `${reference.registry}/${reference.repository}@${digest}`

const challengeParameters = (header: string) => {
  const parameters = new Map<string, string>()
  for (const match of header.matchAll(/([A-Za-z]+)="([^"]*)"/gu))
    parameters.set((match[1] ?? "").toLowerCase(), match[2] ?? "")
  return parameters
}

const retryable = <A, R>(effect: Effect.Effect<A, VisorError, R>) =>
  effect.pipe(
    Effect.retry({
      times: RETRY_TIMES,
      schedule: Schedule.exponential("1 second"),
      while: (cause) => cause.retryable,
    }),
  )

const makeRegistryClient = (reference: ParsedReference) =>
  Effect.gen(function* () {
    const http = yield* HttpClient.HttpClient
    const token = yield* Ref.make<string | undefined>(undefined)
    const origin = `https://${reference.apiHost}`

    const execute = (url: string, headers: Record<string, string>) =>
      http.execute(HttpClientRequest.get(url, { headers })).pipe(
        Effect.provideService(FetchHttpClient.RequestInit, {
          redirect: "manual",
        }),
        Effect.mapError((cause) =>
          unreachable(`visor could not reach ${new URL(url).host}.`, cause),
        ),
      )

    const fetchToken = (challenge: string) =>
      Effect.gen(function* () {
        const parameters = challengeParameters(challenge)
        const realm = parameters.get("realm")
        if (realm === undefined || !realm.startsWith("https://"))
          return yield* Effect.fail(
            invalid(
              `${reference.registry} asks for a token from ${realm ?? "nowhere"}, which is not an https address.`,
            ),
          )
        const url = new URL(realm)
        const service = parameters.get("service")
        if (service !== undefined) url.searchParams.set("service", service)
        url.searchParams.set(
          "scope",
          parameters.get("scope") ?? `repository:${reference.repository}:pull`,
        )
        const response = yield* execute(url.toString(), {
          accept: "application/json",
        })
        if (response.status !== 200)
          return yield* Effect.fail(
            visorError({
              code:
                response.status >= 500
                  ? "transport_failed"
                  : "validation_failed",
              message: `${url.host} refused an anonymous pull token for ${reference.repository} (HTTP ${String(response.status)}); visor pulls public images only.`,
              retryable: response.status >= 500 || response.status === 429,
            }),
          )
        const answer = yield* readBoundedBody({
          body: response.stream,
          limit: "tokenBytes",
          subject: `${url.host}'s token answer`,
          failed: (cause) =>
            unreachable(`visor could not read ${url.host}'s token.`, cause),
        })
        const body = yield* Schema.decodeUnknownEffect(
          Schema.fromJsonString(TokenSchema),
        )(new TextDecoder().decode(answer)).pipe(
          Effect.mapError((cause) =>
            unreachable(`${url.host} answered with no token.`, cause),
          ),
        )
        const value = body.token ?? body.access_token
        if (value === undefined)
          return yield* Effect.fail(
            unreachable(`${url.host} answered with no token.`),
          )
        yield* Ref.set(token, value)
        return value
      })

    const get = (
      path: string,
      accept: string | undefined,
    ): Effect.Effect<HttpClientResponse.HttpClientResponse, VisorError> =>
      Effect.gen(function* () {
        let url = `${origin}${path}`
        let authorized = false
        for (let hop = 0; hop <= REDIRECT_LIMIT; hop += 1) {
          const sameOrigin = new URL(url).origin === origin
          const bearer = sameOrigin ? yield* Ref.get(token) : undefined
          const headers: Record<string, string> = {}
          if (accept !== undefined) headers.accept = accept
          if (bearer !== undefined) headers.authorization = `Bearer ${bearer}`
          const response = yield* execute(url, headers)
          const status = response.status
          if (status >= 300 && status < 400) {
            const location = response.headers.location
            if (location === undefined)
              return yield* Effect.fail(
                unreachable(
                  `${new URL(url).host} redirected without a location.`,
                ),
              )
            const next = new URL(location, url)
            if (next.protocol !== "https:")
              return yield* Effect.fail(
                invalid(
                  `${new URL(url).host} redirected to ${next.origin}, which is not https.`,
                ),
              )
            url = next.toString()
            continue
          }
          if (status === 401 && sameOrigin && !authorized) {
            const challenge = response.headers["www-authenticate"] ?? ""
            if (!challenge.toLowerCase().startsWith("bearer "))
              return yield* Effect.fail(
                invalid(
                  `${reference.registry} asks for credentials to read ${reference.repository}; visor pulls public images only.`,
                ),
              )
            yield* fetchToken(challenge)
            authorized = true
            hop -= 1
            continue
          }
          if (status === 404)
            return yield* Effect.fail(
              visorError({
                code: "not_found",
                message: `${reference.registry} has no ${reference.repository} ${path.split("/").at(-1) ?? ""}.`,
              }),
            )
          if (status === 429 || status >= 500)
            return yield* Effect.fail(
              unreachable(
                `${new URL(url).host} answered HTTP ${String(status)}.`,
              ),
            )
          if (status !== 200)
            return yield* Effect.fail(
              invalid(
                `${new URL(url).host} answered HTTP ${String(status)} for ${reference.repository}.`,
              ),
            )
          return response
        }
        return yield* Effect.fail(
          unreachable(
            `${reference.registry} redirected more than ${String(REDIRECT_LIMIT)} times.`,
          ),
        )
      })

    const manifest = (ref: string) =>
      retryable(
        Effect.gen(function* () {
          const response = yield* get(
            `/v2/${reference.repository}/manifests/${ref}`,
            ACCEPT,
          )
          const length = Number(response.headers["content-length"] ?? "0")
          yield* withinImageLimit(
            "documentBytes",
            length,
            `The manifest ${ref} announces ${String(length)} bytes`,
          )
          const bytes = yield* readBoundedBody({
            body: response.stream,
            limit: "documentBytes",
            subject: `The manifest ${ref}`,
            failed: (cause) =>
              unreachable(`visor could not read the manifest ${ref}.`, cause),
          })
          const digest = `sha256:${sha256Hex(bytes)}`
          const announced = response.headers["docker-content-digest"]
          if (
            (ref.startsWith("sha256:") && digest !== ref) ||
            (announced !== undefined &&
              announced.startsWith("sha256:") &&
              announced !== digest)
          )
            return yield* Effect.fail(
              invalid(
                `${reference.registry} sent a manifest for ${ref} whose bytes are ${digest}; it was not used.`,
              ),
            )
          return { digest, bytes }
        }).pipe(
          Effect.timeoutOrElse({
            duration: REQUEST_TIMEOUT,
            orElse: () =>
              Effect.fail(
                unreachable(
                  `${reference.registry} did not send the manifest ${ref} within 30 s.`,
                ),
              ),
          }),
        ),
      )

    const blob = (descriptor: Descriptor, cacheRoot: string) =>
      retryable(
        Effect.scoped(
          Effect.gen(function* () {
            const response = yield* get(
              `/v2/${reference.repository}/blobs/${descriptor.digest}`,
              undefined,
            )
            return yield* storeOciBlob({
              cacheRoot,
              digest: descriptor.digest,
              size: descriptor.size,
              what: `The blob ${descriptor.digest} of ${reference.repository}`,
              content: response.stream.pipe(
                Stream.mapError((cause) =>
                  unreachable(
                    `The download of ${descriptor.digest} stopped.`,
                    cause,
                  ),
                ),
              ),
            }).pipe(
              Effect.mapError((cause) =>
                cause._tag === "VisorError"
                  ? cause
                  : unreachable(
                      `visor could not keep ${descriptor.digest}.`,
                      cause,
                    ),
              ),
            )
          }),
        ).pipe(
          Effect.timeoutOrElse({
            duration: Duration.seconds(
              BLOB_TIMEOUT_FLOOR_SECONDS +
                Math.ceil(descriptor.size / BLOB_SLOWEST_BYTES_PER_SECOND),
            ),
            orElse: () =>
              Effect.fail(
                unreachable(
                  `The download of ${descriptor.digest} took too long.`,
                ),
              ),
          }),
        ),
      )

    return { manifest, blob }
  })

const describeDocument = (bytes: Uint8Array, what: string) =>
  Effect.gen(function* () {
    const text = new TextDecoder().decode(bytes)
    const document = yield* Schema.decodeUnknownEffect(
      Schema.fromJsonString(DocumentSchema),
    )(text).pipe(
      Effect.mapError((cause) =>
        invalid(`${what} is not an OCI or Docker v2 manifest or index.`, cause),
      ),
    )
    const declared = document.mediaType
    const kind =
      declared !== undefined && INDEX_MEDIA_TYPES.has(declared)
        ? "index"
        : declared !== undefined && MANIFEST_MEDIA_TYPES.has(declared)
          ? "manifest"
          : document.manifests !== undefined
            ? "index"
            : document.config !== undefined
              ? "manifest"
              : undefined
    if (kind === undefined)
      return yield* Effect.fail(
        invalid(
          `${what} has the media type ${declared ?? "none"}, which visor does not read.`,
        ),
      )
    return { kind, document } as const
  })

const choosePlatform = (
  manifests: ReadonlyArray<Descriptor>,
  architecture: Architecture,
  what: string,
) => {
  const wanted = OCI_ARCHITECTURES[architecture]
  const matching = manifests.filter(
    (entry) =>
      entry.platform?.os === "linux" &&
      entry.platform.architecture === wanted &&
      (wanted !== "arm64" ||
        entry.platform.variant === undefined ||
        entry.platform.variant === "v8"),
  )
  const chosen =
    matching[0] ??
    (manifests.length === 1 && manifests[0]?.platform === undefined
      ? manifests[0]
      : undefined)
  if (chosen === undefined)
    return Effect.fail(
      visorError({
        code: "not_found",
        message: `${what} holds no linux/${wanted} image; it holds ${
          manifests
            .map((entry) =>
              entry.platform === undefined
                ? "an entry with no platform"
                : `${entry.platform.os}/${entry.platform.architecture}${entry.platform.variant === undefined ? "" : `/${entry.platform.variant}`}`,
            )
            .join(", ") || "nothing"
        }.`,
      }),
    )
  return Effect.succeed(chosen)
}

const imageConfig = (
  config: typeof ConfigSchema.Type,
  what: string,
): Effect.Effect<OciImageConfig, VisorError> => {
  const settings = config.config ?? undefined
  const env = settings?.Env ?? []
  const bad = env.find((entry) => {
    const equals = entry.indexOf("=")
    return equals <= 0 || entry.includes("\0")
  })
  if (bad !== undefined)
    return Effect.fail(
      invalid(
        `${what} sets an environment entry that is not NAME=value: ${JSON.stringify(bad)}.`,
      ),
    )
  const workingDir = settings?.WorkingDir ?? ""
  if (
    workingDir.length > 0 &&
    (!workingDir.startsWith("/") || workingDir.includes("\0"))
  )
    return Effect.fail(
      invalid(
        `${what} sets a WorkingDir that is not an absolute path: ${JSON.stringify(workingDir)}.`,
      ),
    )
  const user = settings?.User ?? ""
  if (/[\0\n]/u.test(user))
    return Effect.fail(invalid(`${what} sets a User visor cannot pass on.`))
  return Effect.succeed({
    env,
    workingDir: workingDir.length > 0 ? workingDir : undefined,
    user: user.length > 0 ? user : undefined,
    entrypoint: settings?.Entrypoint ?? [],
    cmd: settings?.Cmd ?? [],
  })
}

export const resolveOciImage = (input: {
  readonly store: OciBlobStore
  readonly top: { readonly digest: string; readonly bytes: Uint8Array }
  readonly architecture: Architecture
  readonly name: string
}) =>
  Effect.gen(function* () {
    let current = input.top
    let described = yield* describeDocument(current.bytes, input.name)
    for (
      let depth = 0;
      described.kind === "index" && depth < NESTED_INDEX_LIMIT;
      depth += 1
    ) {
      const chosen = yield* choosePlatform(
        described.document.manifests ?? [],
        input.architecture,
        input.name,
      )
      const bytes = yield* input.store.document(chosen, "documentBytes")
      current = { digest: chosen.digest, bytes }
      described = yield* describeDocument(
        bytes,
        `${input.name} (${chosen.digest})`,
      )
    }
    if (described.kind !== "manifest")
      return yield* Effect.fail(
        invalid(`${input.name} nests indexes deeper than visor reads.`),
      )
    const manifest = described.document
    const configDescriptor = manifest.config
    if (configDescriptor === undefined)
      return yield* Effect.fail(invalid(`${input.name} names no config.`))
    const configBytes = yield* input.store.document(
      configDescriptor,
      "configBytes",
    )
    const config = yield* Schema.decodeUnknownEffect(
      Schema.fromJsonString(ConfigSchema),
    )(new TextDecoder().decode(configBytes)).pipe(
      Effect.mapError((cause) =>
        invalid(
          `The config of ${input.name} is not an OCI image config.`,
          cause,
        ),
      ),
    )
    const wanted = OCI_ARCHITECTURES[input.architecture]
    if (
      (config.os ?? "linux") !== "linux" ||
      (config.architecture ?? wanted) !== wanted
    )
      return yield* Effect.fail(
        invalid(
          `${input.name} is a ${config.os ?? "?"}/${config.architecture ?? "?"} image; this host runs linux/${wanted}.`,
        ),
      )
    const layers = manifest.layers ?? []
    yield* withinImageLimit(
      "layers",
      layers.length,
      `${input.name} lists ${String(layers.length)} layers`,
    )
    const oversized = layers.find(
      (layer) => layer.size > IMAGE_LIMITS.blobBytes.value,
    )
    if (oversized !== undefined)
      return yield* Effect.fail(
        beyondImageLimit(
          "blobBytes",
          `Layer ${oversized.digest} of ${input.name} names ${String(oversized.size)} bytes`,
        ),
      )
    const declaredBytes = layers.reduce((total, layer) => total + layer.size, 0)
    yield* withinImageLimit(
      "downloadBytes",
      declaredBytes,
      `The layers of ${input.name} name ${String(declaredBytes)} bytes in all`,
    )
    if (layers.length !== config.rootfs.diff_ids.length)
      return yield* Effect.fail(
        invalid(
          `${input.name} lists ${String(layers.length)} layers but its config names ${String(config.rootfs.diff_ids.length)}.`,
        ),
      )
    const settings = yield* imageConfig(config, input.name)
    const pulled = yield* Effect.forEach(
      layers,
      (layer, index) =>
        Effect.gen(function* () {
          const compression = LAYER_COMPRESSION.get(layer.mediaType ?? "")
          if (compression === undefined)
            return yield* Effect.fail(
              invalid(
                `Layer ${layer.digest} of ${input.name} has the media type ${layer.mediaType ?? "none"}, which visor does not read (foreign layers are not pulled).`,
              ),
            )
          const file = yield* input.store.blob(layer)
          const result: OciLayer = {
            digest: layer.digest,
            diffId: config.rootfs.diff_ids[index] ?? "",
            size: layer.size,
            compression,
            path: file,
          }
          return result
        }),
      { concurrency: 3 },
    )
    const image: OciImage = {
      reference: input.name,
      manifestDigest: current.digest,
      configDigest: configDescriptor.digest,
      config: settings,
      layers: pulled,
    }
    return image
  })

export const pullOciImage = (input: {
  readonly reference: string
  readonly architecture: Architecture
  readonly cacheRoot: string
}) =>
  Effect.gen(function* () {
    const reference = yield* parseOciReference(input.reference)
    const client = yield* makeRegistryClient(reference)
    const fromCache = cacheOnlyBlobStore(input.cacheRoot)
    const keepManifest = (fetched: {
      readonly digest: string
      readonly bytes: Uint8Array
    }) =>
      storeOciBlob({
        cacheRoot: input.cacheRoot,
        digest: fetched.digest,
        size: fetched.bytes.byteLength,
        what: `The manifest ${fetched.digest}`,
        content: Stream.make(fetched.bytes),
      })
    const document = (descriptor: Descriptor, limit: ImageLimitName) =>
      Effect.gen(function* () {
        const cached = yield* cachedBlob(input.cacheRoot, descriptor)
        if (Option.isSome(cached))
          return yield* fromCache.document(descriptor, limit)
        yield* withinImageLimit(
          limit,
          descriptor.size,
          `${descriptor.digest} names ${String(descriptor.size)} bytes`,
        )
        if (
          descriptor.mediaType !== undefined &&
          (INDEX_MEDIA_TYPES.has(descriptor.mediaType) ||
            MANIFEST_MEDIA_TYPES.has(descriptor.mediaType))
        ) {
          const fetched = yield* client.manifest(descriptor.digest)
          yield* keepManifest(fetched)
          return fetched.bytes
        }
        const file = yield* client.blob(descriptor, input.cacheRoot)
        return yield* readDocument(file, limit, descriptor.digest)
      }).pipe(
        Effect.mapError((cause) =>
          cause._tag === "VisorError"
            ? cause
            : unreachable(`visor could not keep ${descriptor.digest}.`, cause),
        ),
      )
    const store: OciBlobStore = {
      document,
      blob: (descriptor) =>
        Effect.gen(function* () {
          const cached = yield* cachedBlob(input.cacheRoot, descriptor)
          if (Option.isSome(cached)) return cached.value
          return yield* client.blob(descriptor, input.cacheRoot)
        }).pipe(
          Effect.mapError((cause) =>
            cause._tag === "VisorError"
              ? cause
              : unreachable(
                  `visor could not keep ${descriptor.digest}.`,
                  cause,
                ),
          ),
        ),
    }
    const pinned = reference.digest
    const top =
      pinned === undefined
        ? yield* client
            .manifest(reference.tag ?? "latest")
            .pipe(Effect.tap(keepManifest))
        : yield* Effect.gen(function* () {
            const cached = yield* cachedBlob(input.cacheRoot, {
              digest: pinned,
              size: undefined,
            })
            if (Option.isSome(cached))
              return {
                digest: pinned,
                bytes: yield* readDocument(
                  cached.value,
                  "documentBytes",
                  pinned,
                ),
              }
            const fetched = yield* client.manifest(pinned)
            yield* keepManifest(fetched)
            return fetched
          })
    const image = yield* resolveOciImage({
      store,
      top,
      architecture: input.architecture,
      name: pinnedReference(reference, top.digest),
    })
    return {
      ...image,
      requested: input.reference,
      pinned: pinnedReference(reference, top.digest),
    }
  }).pipe(Effect.provide(FetchHttpClient.layer))
