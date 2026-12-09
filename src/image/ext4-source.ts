import { Effect, FileSystem, Path } from "effect"
import { runHostCommand } from "#visor/api/assets"
import { digestFile } from "#visor/apple/digest"
import { runInBuilder } from "#visor/image/ext4"
import { withinImageLimit } from "#visor/image/limits"
import { visorError } from "#visor/shared/errors"

const INIT_FILE = "visor-init"

const cloneArguments = (source: string, target: string) =>
  process.platform === "darwin"
    ? ["-c", source, target]
    : ["--reflink=auto", "--sparse=always", source, target]

const shellQuote = (value: string) => `'${value.replaceAll("'", "'\\''")}'`

const initScript = (input: {
  readonly disk: string
  readonly init: string
  readonly commands: string
}) => [
  `disk=${shellQuote(input.disk)}`,
  `commands=${shellQuote(input.commands)}`,
  'e2fsck -fn "$disk" >/dev/null || { echo "visor: the disk is not a clean ext4 file system" >&2; exit 1; }',
  'dumpe2fs -h "$disk" 2>/dev/null | grep -q "^Filesystem features:.* extent" || { echo "visor: the disk is ext2 or ext3, not ext4" >&2; exit 1; }',
  "folder=/sbin",
  `link="$(debugfs -R 'stat /sbin' "$disk" 2>/dev/null | sed -n 's/^Fast link dest: "\\(.*\\)"$/\\1/p')"`,
  'case "$link" in "") ;; /*) folder="$link" ;; *) folder="/$link" ;; esac',
  'if ! debugfs -R "stat $folder" "$disk" 2>/dev/null | grep -q "Type: directory"; then debugfs -w -R "mkdir $folder" "$disk" >/dev/null 2>&1; fi',
  `printf '%s\\n' "cd $folder" "rm ${INIT_FILE}" "write ${input.init} ${INIT_FILE}" "sif ${INIT_FILE} mode 0100755" "sif ${INIT_FILE} uid 0" "sif ${INIT_FILE} gid 0" > "$commands"`,
  'debugfs -w -f "$commands" "$disk" >/dev/null 2>&1',
  'rm -f "$commands"',
  `debugfs -R "stat $folder/${INIT_FILE}" "$disk" 2>/dev/null | grep -q "Type: regular" || { echo "visor: there is no room on the disk for /sbin/${INIT_FILE}" >&2; exit 1; }`,
  'e2fsck -fn "$disk" >/dev/null',
]

const hostDebugfs = Effect.gen(function* () {
  if (process.platform !== "linux") return false
  const probe = yield* runHostCommand({
    executable: "debugfs",
    arguments: ["-V"],
    what: "report its version",
  }).pipe(Effect.option)
  return probe._tag === "Some"
})

export const takeExt4Disk = (input: {
  readonly source: string
  readonly init: Uint8Array
  readonly workRoot: string
  readonly output: string
}) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const source = path.resolve(input.source)
    const info = yield* fs.stat(source).pipe(
      Effect.mapError((cause) =>
        visorError({
          code: "not_found",
          message: `visor cannot read the ext4 disk ${source}.`,
          cause,
        }),
      ),
    )
    if (info.type !== "File")
      return yield* Effect.fail(
        visorError({
          code: "validation_failed",
          message: `${source} is not a disk image file.`,
        }),
      )
    yield* withinImageLimit(
      "diskBytes",
      Number(info.size),
      `The ext4 disk ${source} holds ${String(info.size)} bytes`,
    )
    const sourceDigest = yield* digestFile({ path: source })
    const partial = `${input.output}.partial`
    yield* fs.remove(partial, { force: true })
    yield* runHostCommand({
      executable: "cp",
      arguments: cloneArguments(source, partial),
      what: `copy ${source}`,
    })
    yield* fs.chmod(partial, 0o600)
    const inputs = path.join(input.workRoot, "ext4-inputs")
    yield* fs.makeDirectory(inputs, { recursive: true, mode: 0o700 })
    yield* fs.writeFile(path.join(inputs, INIT_FILE), input.init, {
      mode: 0o755,
    })
    const onHost = yield* hostDebugfs
    const script = initScript({
      disk: onHost ? partial : `/out/${path.basename(partial)}`,
      init: onHost ? path.join(inputs, INIT_FILE) : `/in/${INIT_FILE}`,
      commands: onHost
        ? path.join(input.workRoot, "visor-init.debugfs")
        : "/tmp/visor-init.debugfs",
    })
    const what = "add visor-init to the ext4 disk"
    yield* (
      onHost
        ? runHostCommand({
            executable: "sh",
            arguments: ["-c", ["set -eu", ...script].join("\n")],
            what,
          })
        : runInBuilder({
            mounts: [
              { host: inputs, guest: "/in", readOnly: true },
              { host: path.dirname(partial), guest: "/out", readOnly: false },
            ],
            script,
            what,
          })
    ).pipe(
      Effect.tapError(() =>
        fs.remove(partial, { force: true }).pipe(Effect.ignore),
      ),
      Effect.ensuring(
        fs.remove(inputs, { recursive: true, force: true }).pipe(Effect.ignore),
      ),
    )
    yield* fs.rename(partial, input.output)
    return {
      path: input.output,
      bytes: Number((yield* fs.stat(input.output)).size),
      sourceDigest: sourceDigest.digest,
    }
  }).pipe(
    Effect.mapError((cause) =>
      cause._tag === "VisorError"
        ? cause
        : visorError({
            code: "provider_unavailable",
            message: `visor could not take the ext4 disk: ${cause.message}`,
            cause,
          }),
    ),
  )
