import { randomUUID } from "node:crypto"
import { Effect, FileSystem, Path } from "effect"
import { runHostCommand } from "#visor/api/assets"
import { APPLE_LINUX_BUILD_IMAGE } from "#visor/apple/linux-template/inputs"
import { withinImageLimit } from "#visor/image/limits"
import { visorError } from "#visor/shared/errors"

const MIB = 1_048_576
const HEADROOM_BYTES = 256 * MIB
const INODE_FLOOR = 16_384
const ROOT_LABEL = "visor-root"
const MKE2FS_TAR_VERSION = [1, 47, 1] as const
const DOCKER_ENVIRONMENT_NAMES = [
  "DOCKER_HOST",
  "DOCKER_CONTEXT",
  "DOCKER_CONFIG",
] as const

export const IMAGE_BUILDER = APPLE_LINUX_BUILD_IMAGE

export const dockerEnvironment = () => {
  const environment: Record<string, string> = {}
  for (const name of DOCKER_ENVIRONMENT_NAMES) {
    const value = process.env[name]
    if (value !== undefined) environment[name] = value
  }
  return environment
}

const dockerPlatform = () =>
  process.arch === "arm64" ? "linux/arm64" : "linux/amd64"

const shellQuote = (value: string) => `'${value.replaceAll("'", "'\\''")}'`

export const runInBuilder = (input: {
  readonly mounts: ReadonlyArray<{
    readonly host: string
    readonly guest: string
    readonly readOnly: boolean
  }>
  readonly script: ReadonlyArray<string>
  readonly what: string
}) =>
  Effect.gen(function* () {
    const name = `visor-image-${randomUUID()}`
    const environment = dockerEnvironment()
    return yield* runHostCommand({
      executable: "docker",
      arguments: [
        "run",
        "--rm",
        "--name",
        name,
        "--network",
        "none",
        "--platform",
        dockerPlatform(),
        ...input.mounts.flatMap((mount) => [
          "-v",
          `${mount.host}:${mount.guest}${mount.readOnly ? ":ro" : ""}`,
        ]),
        IMAGE_BUILDER,
        "sh",
        "-c",
        ["set -eu", ...input.script].join("\n"),
      ],
      environment,
      what: input.what,
    }).pipe(
      Effect.ensuring(
        runHostCommand({
          executable: "docker",
          arguments: ["rm", "-f", name],
          environment,
          what: `remove the container ${name}`,
        }).pipe(Effect.ignore),
      ),
    )
  })

export const ext4DiskBytes = (contentBytes: number) =>
  Math.ceil((contentBytes * 1.25 + HEADROOM_BYTES) / MIB) * MIB

const inodeCount = (inodes: number) =>
  Math.max(INODE_FLOOR, Math.ceil(inodes * 1.5) + 1_024)

const mkfsArguments = (input: {
  readonly inodes: number
  readonly source: string
  readonly output: string
}) => [
  "-q",
  "-F",
  "-t",
  "ext4",
  "-L",
  ROOT_LABEL,
  "-N",
  String(inodeCount(input.inodes)),
  "-E",
  "root_owner=0:0",
  "-d",
  input.source,
  input.output,
]

const versionAtLeast = (text: string, wanted: ReadonlyArray<number>) => {
  const match = /mke2fs (\d+)\.(\d+)(?:\.(\d+))?/u.exec(text)
  if (match === null) return false
  const found = [match[1], match[2], match[3]].map((part) =>
    Number(part ?? "0"),
  )
  for (const [index, part] of wanted.entries()) {
    const have = found[index] ?? 0
    if (have !== part) return have > part
  }
  return true
}

const hostMkfsTakesTar = Effect.gen(function* () {
  if (process.platform !== "linux") return false
  const probe = yield* runHostCommand({
    executable: "mkfs.ext4",
    arguments: ["-V"],
    what: "report its version",
  }).pipe(Effect.option)
  if (probe._tag === "None") return false
  return versionAtLeast(
    `${probe.value.stdout}\n${probe.value.stderr}`,
    MKE2FS_TAR_VERSION,
  )
})

export const makeExt4Disk = (input: {
  readonly tar: string
  readonly inodes: number
  readonly contentBytes: number
  readonly output: string
}) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const bytes = ext4DiskBytes(input.contentBytes)
    yield* withinImageLimit(
      "diskBytes",
      bytes,
      `The image's files need a root disk of ${String(bytes)} bytes`,
    )
    const partial = `${input.output}.partial`
    yield* fs.remove(partial, { force: true })
    const onHost = yield* hostMkfsTakesTar
    const madeOnHost = onHost
      ? yield* Effect.gen(function* () {
          yield* fs.writeFile(partial, new Uint8Array(0), { mode: 0o600 })
          yield* fs.truncate(partial, bytes)
          yield* runHostCommand({
            executable: "mkfs.ext4",
            arguments: mkfsArguments({
              inodes: input.inodes,
              source: input.tar,
              output: partial,
            }),
            what: "make the root disk from the image's files",
          })
          yield* runHostCommand({
            executable: "e2fsck",
            arguments: ["-fn", partial],
            what: "check the root disk",
          })
          return true
        }).pipe(
          Effect.catch((cause) =>
            Effect.logWarning(
              `mkfs.ext4 on this host could not take the image's files as a tar (${cause.message}); visor makes the disk in its builder container instead.`,
            ).pipe(Effect.as(false)),
          ),
        )
      : false
    if (!madeOnHost) {
      yield* fs.remove(partial, { force: true })
      const outName = path.basename(partial)
      yield* runInBuilder({
        mounts: [
          { host: path.dirname(input.tar), guest: "/in", readOnly: true },
          { host: path.dirname(input.output), guest: "/out", readOnly: false },
        ],
        script: [
          "mkdir /stage",
          `tar --extract --file ${shellQuote(`/in/${path.basename(input.tar)}`)} --directory /stage --numeric-owner --same-owner --same-permissions --xattrs --xattrs-include='*'`,
          `truncate -s ${String(bytes)} ${shellQuote(`/out/${outName}`)}`,
          `mkfs.ext4 ${mkfsArguments({
            inodes: input.inodes,
            source: "/stage",
            output: `/out/${outName}`,
          })
            .map(shellQuote)
            .join(" ")}`,
          `e2fsck -fn ${shellQuote(`/out/${outName}`)} >/dev/null`,
        ],
        what: "make the root disk from the image's files",
      })
    }
    yield* fs.rename(partial, input.output)
    return { path: input.output, bytes, madeOnHost }
  }).pipe(
    Effect.mapError((cause) =>
      cause._tag === "VisorError"
        ? cause
        : visorError({
            code: "provider_unavailable",
            message: `visor could not make the root disk: ${cause.message}`,
            cause,
          }),
    ),
  )
