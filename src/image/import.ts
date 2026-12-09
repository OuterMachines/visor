import { Effect, FileSystem, Path } from "effect"
import { ChildProcessSpawner } from "effect/process"
import type { Architecture } from "#visor/api/schema"
import { digestBytes, digestFile, digestJson } from "#visor/apple/digest"
import {
  buildDockerfileImage,
  parseDockerfileSource,
} from "#visor/image/dockerfile"
import { makeExt4Disk } from "#visor/image/ext4"
import { takeExt4Disk } from "#visor/image/ext4-source"
import {
  type OciImage,
  type OciImageConfig,
  pullOciImage,
} from "#visor/image/oci"
import { buildRootFilesystem } from "#visor/image/rootfs"
import { visorError } from "#visor/shared/errors"

const ROOT_DISK_FILE = "root.ext4"
const IMAGE_FINGERPRINT_VERSION = "visor-imported-image.v1"

export type ImageSource =
  | { readonly kind: "oci"; readonly reference: string }
  | {
      readonly kind: "dockerfile"
      readonly context: string
      readonly dockerfile: string | undefined
    }
  | { readonly kind: "ext4"; readonly path: string }

export type ImportedImage = {
  readonly rootDisk: string
  readonly rootDiskDigest: string
  readonly size: number
  readonly source: string
  readonly sourceDigest: string
  readonly imageConfig: OciImageConfig | undefined
  readonly initDigest: string
  readonly devicesSkipped: number
}

export const parseImageSource = (text: string) => {
  const colon = text.indexOf(":")
  const kind = colon === -1 ? "" : text.slice(0, colon)
  const rest = colon === -1 ? "" : text.slice(colon + 1)
  if (rest.length === 0 || !["oci", "dockerfile", "ext4"].includes(kind))
    return Effect.fail(
      visorError({
        code: "validation_failed",
        message: `${text} is not an image source: give oci:<registry>/<repository>@sha256:<digest> (or :<tag>), dockerfile:<context folder>[#<Dockerfile>] or ext4:<disk file>.`,
      }),
    )
  const source: ImageSource =
    kind === "oci"
      ? { kind: "oci", reference: rest }
      : kind === "ext4"
        ? { kind: "ext4", path: rest }
        : { kind: "dockerfile", ...parseDockerfileSource(rest) }
  return Effect.succeed(source)
}

export const importedImageFingerprint = (input: {
  readonly rootDiskDigest: string
  readonly sourceDigest: string
  readonly kernelDigest: string
  readonly initDigest: string
}) =>
  digestJson({
    schemaVersion: IMAGE_FINGERPRINT_VERSION,
    rootDiskDigest: input.rootDiskDigest,
    sourceDigest: input.sourceDigest,
    kernelDigest: input.kernelDigest,
    initDigest: input.initDigest,
  })

const fromLayers = (input: {
  readonly image: OciImage
  readonly init: Uint8Array
  readonly workRoot: string
  readonly output: string
}) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const rootfs = yield* buildRootFilesystem({
      layers: input.image.layers,
      config: input.image.config,
      init: input.init,
      workRoot: input.workRoot,
      name: input.image.reference,
    })
    const disk = yield* makeExt4Disk({
      tar: rootfs.tar,
      inodes: rootfs.inodes,
      contentBytes: rootfs.contentBytes,
      output: input.output,
    }).pipe(
      Effect.ensuring(
        fs.remove(rootfs.tar, { force: true }).pipe(Effect.ignore),
      ),
    )
    return { bytes: disk.bytes, devicesSkipped: rootfs.devicesSkipped }
  })

export const importImage = (input: {
  readonly source: string
  readonly architecture: Architecture
  readonly cacheRoot: string
  readonly workRoot: string
  readonly init: string
  readonly spawner: ChildProcessSpawner.ChildProcessSpawner["Service"]
}): Effect.Effect<
  ImportedImage,
  ReturnType<typeof visorError>,
  FileSystem.FileSystem | Path.Path
> =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const source = yield* parseImageSource(input.source)
    const init = yield* fs.readFile(input.init).pipe(
      Effect.mapError((cause) =>
        visorError({
          code: "provider_unavailable",
          message: `visor could not read visor-init at ${input.init}.`,
          cause,
        }),
      ),
    )
    const initDigest = yield* digestBytes(init)
    yield* fs.makeDirectory(input.workRoot, { recursive: true, mode: 0o700 })
    yield* fs.makeDirectory(input.cacheRoot, { recursive: true, mode: 0o700 })
    const output = path.join(input.workRoot, ROOT_DISK_FILE)
    yield* fs.remove(output, { force: true })
    const made =
      source.kind === "ext4"
        ? yield* takeExt4Disk({
            source: source.path,
            init,
            workRoot: input.workRoot,
            output,
          }).pipe(
            Effect.map((disk) => ({
              source: `ext4:${path.resolve(source.path)}`,
              sourceDigest: disk.sourceDigest,
              imageConfig: undefined,
              devicesSkipped: 0,
            })),
          )
        : yield* Effect.gen(function* () {
            const image =
              source.kind === "oci"
                ? yield* pullOciImage({
                    reference: source.reference,
                    architecture: input.architecture,
                    cacheRoot: input.cacheRoot,
                  }).pipe(
                    Effect.map((pulled) => ({
                      image: pulled,
                      described: `oci:${pulled.pinned}`,
                    })),
                  )
                : yield* buildDockerfileImage({
                    context: source.context,
                    dockerfile: source.dockerfile,
                    architecture: input.architecture,
                    cacheRoot: input.cacheRoot,
                    workRoot: input.workRoot,
                  }).pipe(
                    Effect.map((built) => ({
                      image: built,
                      described: `dockerfile:${built.context}#${path.relative(built.context, built.dockerfile)}`,
                    })),
                  )
            const disk = yield* fromLayers({
              image: image.image,
              init,
              workRoot: input.workRoot,
              output,
            })
            return {
              source: image.described,
              sourceDigest: image.image.manifestDigest,
              imageConfig: image.image.config,
              devicesSkipped: disk.devicesSkipped,
            }
          })
    const digested = yield* digestFile({ path: output })
    const imported: ImportedImage = {
      rootDisk: output,
      rootDiskDigest: digested.digest,
      size: digested.bytes,
      source: made.source,
      sourceDigest: made.sourceDigest,
      imageConfig: made.imageConfig,
      initDigest,
      devicesSkipped: made.devicesSkipped,
    }
    return imported
  }).pipe(
    Effect.provideService(
      ChildProcessSpawner.ChildProcessSpawner,
      input.spawner,
    ),
    Effect.mapError((cause) =>
      cause._tag === "VisorError"
        ? cause
        : visorError({
            code: "provider_unavailable",
            message: `visor could not import ${input.source}: ${cause.message}`,
            cause,
          }),
    ),
  )
