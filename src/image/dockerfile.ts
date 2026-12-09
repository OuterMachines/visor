import { createHash, randomUUID } from "node:crypto"
import { Effect, FileSystem, Path, Stream } from "effect"
import type { Architecture } from "#visor/api/schema"
import { runHostCommand } from "#visor/api/assets"
import { dockerEnvironment } from "#visor/image/ext4"
import { beyondImageLimit, withinImageLimit } from "#visor/image/limits"
import {
  cacheOnlyBlobStore,
  OCI_ARCHITECTURES,
  ociBlobPath,
  resolveOciImage,
} from "#visor/image/oci"
import { makeTarParser } from "#visor/image/tar"
import { visorError } from "#visor/shared/errors"

const FLUSH_BYTES = 8 * 1_048_576
const BLOB_NAME = /^(?:\.\/)?blobs\/sha256\/([a-f0-9]{64})$/u
const INDEX_NAME = /^(?:\.\/)?index\.json$/u

const invalid = (message: string, cause?: unknown) =>
  visorError({ code: "validation_failed", message, cause })

type Blob = {
  readonly digest: string
  readonly target: string
  readonly partial: string
  readonly hash: ReturnType<typeof createHash>
  readonly size: number
  received: number
  pending: Array<Uint8Array>
  pendingBytes: number
}

const readSavedImage = (input: {
  readonly saved: string
  readonly cacheRoot: string
}) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const parser = makeTarParser()
    let index: Array<Uint8Array> | undefined
    let indexBytes = 0
    let collectingIndex = false
    let blob: Blob | undefined
    let ended = false
    const flush = (current: Blob) =>
      Effect.suspend(() => {
        if (current.pendingBytes === 0) return Effect.void
        const joined = new Uint8Array(current.pendingBytes)
        let offset = 0
        for (const part of current.pending) {
          joined.set(part, offset)
          offset += part.length
        }
        current.pending = []
        current.pendingBytes = 0
        return fs.writeFile(current.partial, joined, { flag: "a", mode: 0o600 })
      })
    const finishBlob = (current: Blob) =>
      Effect.gen(function* () {
        yield* flush(current)
        const observed = `sha256:${current.hash.digest("hex")}`
        if (observed !== current.digest || current.received !== current.size) {
          yield* fs.remove(current.partial, { force: true })
          return yield* Effect.fail(
            invalid(
              `docker save wrote ${current.digest} with bytes that are ${observed}; it was not kept.`,
            ),
          )
        }
        return yield* fs.rename(current.partial, current.target)
      })
    yield* fs.stream(input.saved, { chunkSize: 1_048_576 }).pipe(
      Stream.runForEach((chunk) =>
        Effect.gen(function* () {
          const events = ended ? [] : parser.push(chunk)
          for (const event of events) {
            if (event.kind === "invalid")
              yield* Effect.fail(
                event.limit === undefined
                  ? invalid(
                      `docker save wrote a tar visor cannot read: ${event.message}.`,
                    )
                  : beyondImageLimit(
                      event.limit,
                      `docker save wrote a tar where ${event.message}`,
                    ),
              )
            if (event.kind === "end") {
              ended = true
              break
            }
            if (event.kind === "header") {
              const blobMatch = BLOB_NAME.exec(event.header.path)
              collectingIndex =
                event.header.kind === "file" &&
                INDEX_NAME.test(event.header.path)
              if (collectingIndex) {
                yield* withinImageLimit(
                  "documentBytes",
                  event.header.size,
                  `docker save wrote an index.json of ${String(event.header.size)} bytes`,
                )
                index = []
                indexBytes = 0
              }
              if (blobMatch !== null && event.header.kind === "file") {
                const digest = `sha256:${blobMatch[1] ?? ""}`
                yield* withinImageLimit(
                  "blobBytes",
                  event.header.size,
                  `docker save wrote ${digest} of ${String(event.header.size)} bytes`,
                )
                const target = yield* ociBlobPath(input.cacheRoot, digest)
                if (yield* fs.exists(target)) {
                  blob = undefined
                  continue
                }
                yield* fs.makeDirectory(path.dirname(target), {
                  recursive: true,
                  mode: 0o700,
                })
                blob = {
                  digest,
                  target,
                  partial: `${target}.${randomUUID()}.partial`,
                  hash: createHash("sha256"),
                  size: event.header.size,
                  received: 0,
                  pending: [],
                  pendingBytes: 0,
                }
                yield* fs.writeFile(blob.partial, new Uint8Array(0), {
                  mode: 0o600,
                })
              } else blob = undefined
              continue
            }
            if (event.kind === "data") {
              if (collectingIndex) {
                index?.push(event.bytes.slice())
                indexBytes += event.bytes.byteLength
              }
              if (blob !== undefined) {
                blob.hash.update(event.bytes)
                blob.received += event.bytes.byteLength
                blob.pending.push(event.bytes.slice())
                blob.pendingBytes += event.bytes.byteLength
                if (blob.pendingBytes >= FLUSH_BYTES) yield* flush(blob)
              }
              continue
            }
            if (event.kind === "entry_end") {
              collectingIndex = false
              if (blob !== undefined) yield* finishBlob(blob)
              blob = undefined
            }
          }
        }),
      ),
    )
    if (index === undefined)
      return yield* Effect.fail(
        invalid(
          "docker save wrote no index.json; visor reads the OCI layout Docker 25 and later write.",
        ),
      )
    const bytes = new Uint8Array(indexBytes)
    let offset = 0
    for (const part of index) {
      bytes.set(part, offset)
      offset += part.length
    }
    return bytes
  })

export const parseDockerfileSource = (text: string) => {
  const hash = text.lastIndexOf("#")
  return hash === -1
    ? { context: text, dockerfile: undefined }
    : { context: text.slice(0, hash), dockerfile: text.slice(hash + 1) }
}

export const buildDockerfileImage = (input: {
  readonly context: string
  readonly dockerfile: string | undefined
  readonly architecture: Architecture
  readonly cacheRoot: string
  readonly workRoot: string
}) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const context = path.resolve(input.context)
    const dockerfile = path.resolve(context, input.dockerfile ?? "Dockerfile")
    const contextInfo = yield* fs.stat(context).pipe(Effect.option)
    if (contextInfo._tag === "None" || contextInfo.value.type !== "Directory")
      return yield* Effect.fail(
        visorError({
          code: "not_found",
          message: `${context} is not a folder visor can build from.`,
        }),
      )
    if (!(yield* fs.exists(dockerfile)))
      return yield* Effect.fail(
        visorError({
          code: "not_found",
          message: `There is no ${dockerfile} to build.`,
        }),
      )
    const tag = `visor-import-${randomUUID()}:build`
    const environment = dockerEnvironment()
    const saved = path.join(input.workRoot, "docker-save.tar")
    yield* fs.makeDirectory(input.workRoot, { recursive: true, mode: 0o700 })
    const index = yield* Effect.gen(function* () {
      yield* runHostCommand({
        executable: "docker",
        arguments: [
          "build",
          "--platform",
          `linux/${OCI_ARCHITECTURES[input.architecture]}`,
          "--file",
          dockerfile,
          "--tag",
          tag,
          context,
        ],
        environment,
        what: `build ${dockerfile}`,
      })
      yield* runHostCommand({
        executable: "docker",
        arguments: ["save", "--output", saved, tag],
        environment,
        what: `save the image built from ${dockerfile}`,
      })
      return yield* readSavedImage({ saved, cacheRoot: input.cacheRoot })
    }).pipe(
      Effect.ensuring(
        Effect.all(
          [
            runHostCommand({
              executable: "docker",
              arguments: ["image", "rm", "--force", tag],
              environment,
              what: `remove ${tag}`,
            }).pipe(Effect.ignore),
            fs.remove(saved, { force: true }).pipe(Effect.ignore),
          ],
          { discard: true },
        ),
      ),
    )
    const indexDigest = `sha256:${createHash("sha256").update(index).digest("hex")}`
    const image = yield* resolveOciImage({
      store: cacheOnlyBlobStore(input.cacheRoot),
      top: { digest: indexDigest, bytes: index },
      architecture: input.architecture,
      name: `the image built from ${dockerfile}`,
    })
    return { ...image, dockerfile, context }
  }).pipe(
    Effect.mapError((cause) =>
      cause._tag === "VisorError"
        ? cause
        : visorError({
            code: "provider_unavailable",
            message: `visor could not import the Dockerfile build: ${cause.message}`,
            cause,
          }),
    ),
  )
