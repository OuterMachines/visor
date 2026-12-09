import { CryptoHasher } from "bun"
import { dlopen, FFIType } from "bun:ffi"
import { open } from "node:fs/promises"
import {
  Context,
  Config,
  Effect,
  FileSystem,
  Path,
  Schema,
  Stream,
} from "effect"
import { ChildProcess, ChildProcessSpawner } from "effect/process"
import {
  MANAGED_GUEST_BUILDER_PACKAGES,
  MANAGED_GUEST_EXCLUDED_PACKAGES,
  managedGuestImagePackages,
  MANAGED_GUEST_UBUNTU_CODENAME,
  MANAGED_GUEST_UBUNTU_COMPONENTS,
  MANAGED_GUEST_UBUNTU_KEYRING,
  MANAGED_GUEST_UBUNTU_ROOT,
  MANAGED_GUEST_UBUNTU_SNAPSHOT,
  MANAGED_GUEST_UBUNTU_SUITES,
  managedGuestDebianArchitecture,
  verifyManagedGuestBuildInputs,
  type ManagedGuestArchitecture,
} from "#visor/firecracker/guest-inputs"
import { randomBytes } from "#visor/shared/crypto"
import { pinnedVisorKernel } from "#visor/shared/kernel-pins"
import * as Hex from "effect/encoding/Hex"

export const FIRECRACKER_MANAGED_GUEST_IMAGE_SCHEMA_VERSION =
  "visor.firecracker-managed-guest-image.v7" as const

export const MANAGED_GUEST_BUILDER_IMAGE =
  "ubuntu@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391"
export const MANAGED_GUEST_IMAGE_BYTES = 4_294_967_296
const MANAGED_GUEST_KERNEL_MAXIMUM_BYTES = 134_217_728
const MANAGED_GUEST_INIT_MAXIMUM_BYTES = 67_108_864

const MANAGED_GUEST_PLATFORMS = {
  arm64: "linux/arm64",
  x64: "linux/amd64",
} as const

export const MANAGED_GUEST_VISOR_INIT_PATH = "/sbin/visor-init"
const MANAGED_GUEST_KERNEL_COMMAND_LINE_BASE =
  "console=ttyS0 reboot=k panic=1 pci=off root=/dev/vda rw"
const managedGuestKernelCommandLine = <const Path extends string>(
  initPath: Path,
) => `${MANAGED_GUEST_KERNEL_COMMAND_LINE_BASE} init=${initPath}` as const

export type ManagedGuestKernel = {
  readonly sha256: string
  readonly bytes: number
  readonly artifactRef: string
  readonly version: string
}

export type ManagedGuestInit = {
  readonly kind: "visor-init"
  readonly path: string
  readonly sha256: string
  readonly bytes: number
}

const absolutePath = Schema.String.check(Schema.isPattern(/^\/[^\0\r\n,:]+$/u))
const digest = Schema.String.check(Schema.isPattern(/^sha256:[a-f0-9]{64}$/u))
const KernelArtifactRefSchema = Schema.String.check(
  Schema.isPattern(/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/u),
)
const KernelVersionSchema = Schema.String.check(
  Schema.isPattern(/^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$/u),
)
export const ManagedGuestImageRequestSchema = Schema.Struct({
  inputsRoot: absolutePath,
  kernelPath: absolutePath,
  outputRoot: absolutePath,
  builderExecutable: absolutePath,
})
type ManagedGuestImageRequest = Schema.Schema.Type<
  typeof ManagedGuestImageRequestSchema
>
export class ManagedGuestImageError extends Schema.TaggedError<ManagedGuestImageError>()(
  "ManagedGuestImageError",
  {
    code: Schema.Literals([
      "invalid_input",
      "input_changed",
      "runtime_mismatch",
      "output_exists",
      "builder_failed",
      "deadline",
      "invalid_output",
      "io",
    ]),
    message: Schema.String,
    diagnostics: Schema.optional(
      Schema.String.check(Schema.isMaxLength(65536)),
    ),
  },
) {}
const refused = (code: ManagedGuestImageError["code"], message: string) =>
  new ManagedGuestImageError({ code, message })
const io = <A, E, R>(effect: Effect.Effect<A, E, R>) =>
  effect.pipe(
    Effect.mapError(() =>
      refused(
        "io",
        "Managed image filesystem or cryptographic operation failed.",
      ),
    ),
  )

const GENERATION_ARGUMENT_SUFFIX = ".generation=<positive-safe-integer>"

const RequiredGenerationArgumentSchema = Schema.String.check(
  Schema.isPattern(
    /^[a-z][a-z0-9_-]{0,31}\.generation=<positive-safe-integer>$/u,
  ),
)
const AgentDiskPathSchema = Schema.String.check(
  Schema.isPattern(
    /^[a-z0-9][a-z0-9._-]{0,63}(?:\/[a-z0-9][a-z0-9._-]{0,63}){0,3}$/u,
  ),
)

export const ManagedGuestAgentDiskSchema = Schema.Struct({
  format: Schema.String.check(
    Schema.isPattern(/^[a-z][a-z0-9-]{0,31}(?:\.[a-z0-9-]{1,63}){1,4}$/u),
  ),
  agentPath: AgentDiskPathSchema,
  runtimeFolder: Schema.optional(AgentDiskPathSchema),
  label: Schema.String.check(Schema.isPattern(/^[a-z0-9][a-z0-9._-]{0,15}$/u)),
})
export type ManagedGuestAgentDisk = Schema.Schema.Type<
  typeof ManagedGuestAgentDiskSchema
>

const generationArgumentOf = (prefix: string) =>
  `${prefix}${GENERATION_ARGUMENT_SUFFIX}`

export const managedGuestBootPrefix = (image: {
  readonly requiredGenerationArgument: string
}) =>
  image.requiredGenerationArgument.slice(0, -GENERATION_ARGUMENT_SUFFIX.length)

export const managedGuestSetupBootArgument = (prefix: string) =>
  `${prefix}.setup=1`

const MANAGED_GUEST_SOURCE_DATE_EPOCH =
  Date.parse(
    MANAGED_GUEST_UBUNTU_SNAPSHOT.replace(
      /^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$/u,
      "$1-$2-$3T$4:$5:$6Z",
    ),
  ) / 1000

export type ManagedGuestNames = {
  readonly bootPrefix: string
  readonly agentDisk: ManagedGuestAgentDisk
  readonly hostname: string
  readonly diskLabel: string
  readonly stateFolder: string
  readonly fenceFile: string
  readonly agentProgram: string
  readonly buildSourcesName: string
}

export type ManagedGuestRecipe = {
  readonly names: ManagedGuestNames
  readonly packages: ReadonlyArray<string>
  readonly kernel: ManagedGuestKernel
  readonly init: ManagedGuestInit
  readonly imageCommands: (input: {
    readonly inputsRoot: string
    readonly architecture: "amd64" | "arm64"
    readonly rootfs: string
  }) => ReadonlyArray<string>
}

const managedGuestDiskId = (
  architecture: ManagedGuestArchitecture,
  recipe: ManagedGuestRecipe,
) => {
  const hex = new CryptoHasher("sha256")
    .update(
      JSON.stringify({
        builderImage: MANAGED_GUEST_BUILDER_IMAGE,
        snapshot: MANAGED_GUEST_UBUNTU_SNAPSHOT,
        codename: MANAGED_GUEST_UBUNTU_CODENAME,
        packages: managedGuestImagePackages(recipe.packages),
        architecture,
        bytes: MANAGED_GUEST_IMAGE_BYTES,
      }),
    )
    .digest("hex")
  return [
    hex.slice(0, 8),
    hex.slice(8, 12),
    hex.slice(12, 16),
    hex.slice(16, 20),
    hex.slice(20, 32),
  ].join("-")
}

const MANAGED_GUEST_INODE_TIMES_SCRIPT = [
  'dumpe2fs /out/rootfs.ext4 2>/dev/null | awk -v epoch="$SOURCE_DATE_EPOCH" \'',
  "/^Inode count:/ { count = $3 }",
  '/Free inodes: / { sub(/.*Free inodes: /, ""); n = split($0, ranges, ", "); for (i = 1; i <= n; i++) { if (ranges[i] == "") continue; split(ranges[i], bounds, "-"); low = bounds[1]; high = bounds[2] == "" ? bounds[1] : bounds[2]; for (j = low; j <= high; j++) free[j] = 1 } }',
  'END { for (k = 1; k <= count; k++) if (!(k in free)) printf "sif <%d> ctime @%d\\n", k, epoch }\' > /tmp/inode-times',
  "test -s /tmp/inode-times",
  'E2FSPROGS_FAKE_TIME="$SOURCE_DATE_EPOCH" debugfs -w -f /tmp/inode-times /out/rootfs.ext4 >/dev/null 2>&1',
].join("\n")

const shellQuote = (value: string) => `'${value.replaceAll("'", "'\\''")}'`

const APT_OPTIONS = [
  'Acquire::Languages "none";',
  'Acquire::By-Hash "no";',
  'Acquire::CompressionTypes::Order { "gz"; };',
  'APT::Install-Recommends "false";',
  'APT::Sandbox::User "root";',
] as const

const DPKG_EXCLUDES = [
  "path-exclude=/usr/share/man/*",
  "path-exclude=/usr/share/info/*",
  "path-exclude=/usr/share/lintian/*",
  "path-exclude=/usr/share/doc/*",
  "path-include=/usr/share/doc/*/copyright",
  "path-exclude=/usr/share/locale/*",
  "path-include=/usr/share/locale/locale.alias",
] as const

const snapshotSource = (
  architecture: ManagedGuestArchitecture,
  suite: string,
  scheme: "file" | "copy",
) =>
  `deb [arch=${managedGuestDebianArchitecture(architecture)} signed-by=${MANAGED_GUEST_UBUNTU_KEYRING}] ${scheme}:///ubuntu-inputs/${MANAGED_GUEST_UBUNTU_ROOT} ${suite} ${MANAGED_GUEST_UBUNTU_COMPONENTS.join(" ")}`

const managedGuestInitCommands = (recipe: ManagedGuestRecipe) => {
  const guarded = [
    `test ! -e /rootfs${recipe.names.fenceFile}`,
    `test ! -e /rootfs${recipe.names.agentProgram}`,
  ]
  return [
    `rm -f /rootfs${MANAGED_GUEST_VISOR_INIT_PATH}`,
    `install -m 0755 /inputs/visor-init /rootfs${MANAGED_GUEST_VISOR_INIT_PATH}`,
    ...guarded,
    `cmp /inputs/visor-init /rootfs${MANAGED_GUEST_VISOR_INIT_PATH}`,
    `test "$(stat -L -c %a /rootfs${MANAGED_GUEST_VISOR_INIT_PATH})" = 755`,
  ]
}

const managedGuestBuildScript = (
  architecture: ManagedGuestArchitecture,
  recipe: ManagedGuestRecipe,
) => {
  const packages = managedGuestImagePackages(recipe.packages)
  const diskId = managedGuestDiskId(architecture, recipe)
  return [
    "set -eu",
    "umask 022",
    "export DEBIAN_FRONTEND=noninteractive LC_ALL=C.UTF-8",
    `export SOURCE_DATE_EPOCH=${String(MANAGED_GUEST_SOURCE_DATE_EPOCH)}`,
    "ln -sfn bash /usr/bin/sh",
    `test -f ${MANAGED_GUEST_UBUNTU_KEYRING}`,
    "rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*",
    `printf '%s\\n' ${MANAGED_GUEST_UBUNTU_SUITES.map((suite) => shellQuote(snapshotSource(architecture, suite, "file"))).join(" ")} > /etc/apt/sources.list.d/${recipe.names.buildSourcesName}-inputs.list`,
    `printf '%s\\n' ${APT_OPTIONS.map(shellQuote).join(" ")} > /etc/apt/apt.conf.d/99${recipe.names.buildSourcesName}-offline`,
    "apt-get -qq update",
    `apt-get -qq install -y ${MANAGED_GUEST_BUILDER_PACKAGES.join(" ")} >/dev/null`,
    [
      "mmdebstrap --quiet --mode=root --variant=minbase --format=directory",
      ...APT_OPTIONS.map((option) => `--aptopt=${shellQuote(option)}`),
      ...DPKG_EXCLUDES.map((option) => `--dpkgopt=${shellQuote(option)}`),
      `--include=${packages.join(",")}`,
      `${MANAGED_GUEST_UBUNTU_CODENAME} /rootfs`,
      ...MANAGED_GUEST_UBUNTU_SUITES.map((suite) =>
        shellQuote(snapshotSource(architecture, suite, "copy")),
      ),
    ].join(" "),
    `chroot /rootfs dpkg-query -W ${packages.join(" ")} >/dev/null`,
    `for excluded in ${MANAGED_GUEST_EXCLUDED_PACKAGES.join(" ")}; do if chroot /rootfs dpkg-query -W -f='\${db:Status-Abbrev}' "$excluded" 2>/dev/null | grep -q '^ii'; then echo "excluded package $excluded is installed" >&2; exit 1; fi; done`,
    "chroot /rootfs dpkg-query -W -f='${Package} ${Version}\\n' > /out/packages.txt",
    "printf 'LANG=C.UTF-8\\n' > /rootfs/etc/default/locale",
    "rm -f /rootfs/etc/apt/sources.list /rootfs/etc/apt/sources.list.d/* /rootfs/etc/apt/apt.conf.d/99mmdebstrap",
    `printf 'Types: deb\\nURIs: ${architecture === "arm64" ? "http://ports.ubuntu.com/ubuntu-ports/" : "http://archive.ubuntu.com/ubuntu/"}\\nSuites: ${MANAGED_GUEST_UBUNTU_SUITES.join(" ")}\\nComponents: main restricted universe multiverse\\nSigned-By: ${MANAGED_GUEST_UBUNTU_KEYRING}\\n' > /rootfs/etc/apt/sources.list.d/ubuntu.sources`,
    ...recipe.imageCommands({
      inputsRoot: "/ubuntu-inputs",
      architecture: managedGuestDebianArchitecture(architecture),
      rootfs: "/rootfs",
    }),
    `printf '${recipe.names.hostname}\\n' > /rootfs/etc/hostname`,
    "printf '127.0.0.1 localhost\\n::1 localhost ip6-localhost ip6-loopback\\n' > /rootfs/etc/hosts",
    "ln -sfn /proc/net/pnp /rootfs/etc/resolv.conf",
    "if [ -e /rootfs/etc/machine-id ]; then : > /rootfs/etc/machine-id; fi",
    "test -x /rootfs/usr/bin/bash",
    "test -s /rootfs/etc/ssl/certs/ca-certificates.crt",
    "test -x /rootfs/usr/lib/apt/apt-helper",
    "chroot /rootfs /usr/bin/bash -c 'command -v apt-get && command -v ip && command -v awk && command -v sha256sum && command -v openssl' >/dev/null",
    `mkdir -p /rootfs/usr/sbin /rootfs${recipe.names.stateFolder} /rootfs/proc /rootfs/sys /rootfs/dev /rootfs/tmp`,
    `chmod 0700 /rootfs${recipe.names.stateFolder}`,
    "chmod 1777 /rootfs/tmp",
    ...managedGuestInitCommands(recipe),
    "find /rootfs/var/log -xdev -type f -exec truncate -s 0 {} +",
    'find /rootfs -xdev -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +',
    `E2FSPROGS_FAKE_TIME="$SOURCE_DATE_EPOCH" mkfs.ext4 -q -F -b 4096 -d /rootfs -L ${recipe.names.diskLabel} -U ${diskId} -E hash_seed=${diskId} /out/rootfs.ext4 ${String(MANAGED_GUEST_IMAGE_BYTES / 4096)}`,
    MANAGED_GUEST_INODE_TIMES_SCRIPT,
    "e2fsck -fn /out/rootfs.ext4 >/dev/null 2>&1",
    'touch -d "@$SOURCE_DATE_EPOCH" /out/rootfs.ext4',
    "chmod 0644 /out/rootfs.ext4 /out/packages.txt",
    "",
  ].join("\n")
}

export const ManagedGuestImageManifestSchema = Schema.Struct({
  schemaVersion: Schema.Literal(FIRECRACKER_MANAGED_GUEST_IMAGE_SCHEMA_VERSION),
  platform: Schema.Literals(["linux/arm64", "linux/amd64"]),
  builderImage: Schema.Literal(MANAGED_GUEST_BUILDER_IMAGE),
  ubuntu: Schema.Struct({
    snapshot: Schema.Literal(MANAGED_GUEST_UBUNTU_SNAPSHOT),
    buildInputsSha256: digest,
  }),
  kernel: Schema.Struct({
    fileName: Schema.Literal("vmlinux"),
    sha256: digest,
    bytes: Schema.Int.check(
      Schema.isGreaterThan(0),
      Schema.isLessThanOrEqualTo(MANAGED_GUEST_KERNEL_MAXIMUM_BYTES),
    ),
    artifactRef: KernelArtifactRefSchema,
    version: KernelVersionSchema,
  }),
  rootfs: Schema.Struct({
    fileName: Schema.Literal("rootfs.ext4"),
    sha256: digest,
    bytes: Schema.Literal(MANAGED_GUEST_IMAGE_BYTES),
  }),
  initSha256: digest,
  attachedAgentDisk: ManagedGuestAgentDiskSchema,
  initPath: Schema.Literal(MANAGED_GUEST_VISOR_INIT_PATH),
  kernelCommandLine: Schema.Literal(
    managedGuestKernelCommandLine(MANAGED_GUEST_VISOR_INIT_PATH),
  ),
  requiredGenerationArgument: RequiredGenerationArgumentSchema,
  execServerPort: Schema.Literal(5002),
  maximumFrameBytes: Schema.Literal(1_048_576),
  reproducibleImageBytes: Schema.Literal(false),
}).check(
  Schema.makeFilter((image) => {
    const pinned = pinnedVisorKernel({
      hypervisor: "firecracker",
      architecture: image.platform === "linux/arm64" ? "arm64" : "x64",
    })
    return pinned !== undefined &&
      image.kernel.sha256 === pinned.sha256 &&
      image.kernel.bytes === pinned.bytes
      ? undefined
      : `The image's kernel ${image.kernel.sha256} is not visor's ${pinned?.target ?? "Firecracker"} kernel ${pinned?.sha256 ?? "(none pinned)"} that kernel/pins.json pins for ${image.platform}.`
  }),
)

export const hashManagedGuestFile = (filePath: string, maximumBytes: number) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const info = yield* io(fs.stat(filePath))
    if (
      info.type !== "File" ||
      info.size < 1n ||
      info.size > BigInt(maximumBytes)
    )
      return yield* Effect.fail(
        refused("invalid_input", "Input is not a bounded regular file."),
      )
    const hasher = yield* Effect.try({
      try: () => new CryptoHasher("sha256"),
      catch: () => refused("io", "Incremental hash initialization failed."),
    })
    let bytes = 0
    yield* fs.stream(filePath, { chunkSize: 1_048_576 }).pipe(
      Stream.runForEach((chunk) =>
        Effect.gen(function* () {
          bytes += chunk.byteLength
          if (bytes > maximumBytes)
            return yield* Effect.fail(
              refused("input_changed", "File grew beyond its byte limit."),
            )
          return yield* Effect.try({
            try: () => hasher.update(chunk),
            catch: () => refused("io", "Incremental hash update failed."),
          })
        }),
      ),
      Effect.mapError(() =>
        refused("input_changed", "Bounded file hash failed."),
      ),
    )
    if (BigInt(bytes) !== info.size)
      return yield* Effect.fail(
        refused("input_changed", "File changed while hashing."),
      )
    const hex = yield* Effect.try({
      try: () => hasher.digest("hex"),
      catch: () => refused("io", "Incremental hash finalization failed."),
    })
    return { sha256: `sha256:${hex}`, bytes }
  })

const WRITTEN_RANGES_DIGEST_LABEL = "visor.firecracker-written-ranges-digest.v1"
const SEEK_DATA = 3
const SEEK_HOLE = 4

const linuxSeek = () => {
  const libc = dlopen("libc.so.6", {
    lseek: {
      args: [FFIType.i32, FFIType.i64, FFIType.i32],
      returns: FFIType.i64,
    },
  })
  return (descriptor: number, offset: number, whence: number) =>
    Number(libc.symbols.lseek(descriptor, offset, whence))
}

const uint64 = (value: number) => {
  const bytes = new Uint8Array(8)
  new DataView(bytes.buffer).setBigUint64(0, BigInt(value), true)
  return bytes
}

const writtenRangesDigest = async (filePath: string, maximumBytes: number) => {
  const seek = linuxSeek()
  const handle = await open(filePath, "r")
  try {
    const before = await handle.stat()
    if (!before.isFile() || before.size < 1 || before.size > maximumBytes)
      return null
    const size = before.size
    const hasher = new CryptoHasher("sha256")
    hasher.update(WRITTEN_RANGES_DIGEST_LABEL)
    hasher.update(uint64(size))
    const buffer = new Uint8Array(4_194_304)
    let offset = 0
    while (offset < size) {
      const dataStart = seek(handle.fd, offset, SEEK_DATA)
      if (dataStart < 0 || dataStart >= size) break
      const holeStart = seek(handle.fd, dataStart, SEEK_HOLE)
      const dataEnd =
        holeStart <= dataStart || holeStart > size ? size : holeStart
      hasher.update(uint64(dataStart))
      hasher.update(uint64(dataEnd - dataStart))
      let position = dataStart
      while (position < dataEnd) {
        const { bytesRead } = await handle.read(
          buffer,
          0,
          Math.min(buffer.byteLength, dataEnd - position),
          position,
        )
        if (bytesRead <= 0) return null
        hasher.update(buffer.subarray(0, bytesRead))
        position += bytesRead
      }
      offset = dataEnd
    }
    const after = await handle.stat()
    if (after.size !== size || after.mtimeMs !== before.mtimeMs) return null
    return { sha256: `sha256:${hasher.digest("hex")}`, bytes: size }
  } finally {
    await handle.close()
  }
}

export const hashWrittenRanges = (filePath: string, maximumBytes: number) =>
  Effect.tryPromise({
    try: () => writtenRangesDigest(filePath, maximumBytes),
    catch: () => refused("io", "Written-range disk hash failed."),
  }).pipe(
    Effect.flatMap((digest) =>
      digest === null
        ? Effect.fail(
            refused(
              "input_changed",
              "Disk is not a bounded regular file or changed while hashing.",
            ),
          )
        : Effect.succeed(digest),
    ),
  )

export class ManagedGuestImageHasher extends Context.Service<
  ManagedGuestImageHasher,
  {
    readonly hash: (
      filePath: string,
      maximumBytes: number,
    ) => Effect.Effect<
      { readonly sha256: string; readonly bytes: number },
      ManagedGuestImageError
    >
  }
>()("@outermachines/visor/firecracker/ManagedGuestImageHasher") {}

export const readManagedGuestInputText = (filePath: string) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const info = yield* io(fs.stat(filePath))
    if (info.type !== "File" || info.size < 1n || info.size > 65536n)
      return yield* Effect.fail(
        refused("invalid_input", "JSON input must be a bounded regular file."),
      )
    const text = yield* io(
      Stream.mkString(
        Stream.decodeText(fs.stream(filePath, { bytesToRead: 65537 })),
      ),
    )
    if (new TextEncoder().encode(text).byteLength > 65536)
      return yield* Effect.fail(
        refused("input_changed", "JSON input grew beyond its byte limit."),
      )
    return text
  })

export class ManagedGuestImageBuilder extends Context.Service<
  ManagedGuestImageBuilder,
  {
    readonly run: (
      executable: string,
      arguments_: ReadonlyArray<string>,
    ) => Effect.Effect<void, ManagedGuestImageError>
  }
>()("@outermachines/visor/firecracker/ManagedGuestImageBuilder") {}

export const makeManagedGuestImageBuilder = Effect.gen(function* () {
  const spawner = yield* ChildProcessSpawner.ChildProcessSpawner
  return {
    run: (executable: string, arguments_: ReadonlyArray<string>) =>
      Effect.scoped(
        Effect.gen(function* () {
          const child = yield* spawner.spawn(
            ChildProcess.make(executable, [...arguments_], {
              env: {
                HOME: yield* Config.String("HOME").pipe(
                  Config.withDefault("/"),
                ),
                PATH: yield* Config.String("PATH").pipe(
                  Config.withDefault("/usr/bin:/bin"),
                ),
                LANG: "C",
              },
              extendEnv: false,
              stdin: "ignore",
              stdout: "pipe",
              stderr: "pipe",
            }),
          )
          const boundedText = (stream: typeof child.stdout) =>
            Stream.runFold(
              Stream.decodeText(stream),
              () => "",
              (output, chunk) => (output + chunk).slice(0, 32768),
            )
          const [stdout, stderr, code] = yield* Effect.all(
            [
              boundedText(child.stdout),
              boundedText(child.stderr),
              child.exitCode,
            ],
            { concurrency: "unbounded" },
          )
          const container = arguments_[2]
          const alreadyRemoved =
            arguments_[0] === "rm" &&
            arguments_[1] === "--force" &&
            container !== undefined &&
            stderr.includes(`No such container: ${container}`)
          if (code !== 0 && !alreadyRemoved)
            return yield* Effect.fail(
              new ManagedGuestImageError({
                code: "builder_failed",
                message: "Offline image builder exited unsuccessfully.",
                diagnostics: `${stdout}${stderr}`,
              }),
            )
          return undefined
        }),
      ).pipe(
        Effect.mapError((error) =>
          error instanceof ManagedGuestImageError
            ? error
            : refused(
                "builder_failed",
                "Offline image builder process failed.",
              ),
        ),
        Effect.timeoutOrElse({
          duration: "25 minutes",
          orElse: () =>
            Effect.fail(
              refused(
                "deadline",
                "Offline image builder exceeded its deadline.",
              ),
            ),
        }),
      ),
  }
})

export const managedGuestBuilderPullArguments = (
  architecture: ManagedGuestArchitecture,
) => [
  "pull",
  "--platform",
  MANAGED_GUEST_PLATFORMS[architecture],
  MANAGED_GUEST_BUILDER_IMAGE,
]

const managedGuestBuilderArguments = (
  container: string,
  stagingRoot: string,
  inputsRoot: string,
  outputRoot: string,
  architecture: ManagedGuestArchitecture = "arm64",
) => [
  "create",
  "--pull=never",
  "--name",
  container,
  "--platform",
  MANAGED_GUEST_PLATFORMS[architecture],
  "--network=none",
  "--security-opt=no-new-privileges",
  "--pids-limit=512",
  "--memory=2g",
  "--cpus=2",
  "--mount",
  `type=bind,source=${stagingRoot},target=/inputs,readonly`,
  "--mount",
  `type=bind,source=${inputsRoot},target=/ubuntu-inputs,readonly`,
  "--mount",
  `type=bind,source=${outputRoot},target=/out`,
  MANAGED_GUEST_BUILDER_IMAGE,
  "/bin/sh",
  "/inputs/build.sh",
]

export const managedGuestContainerInputsDigest = (
  architecture: ManagedGuestArchitecture,
  recipe: ManagedGuestRecipe,
) =>
  `sha256:${new CryptoHasher("sha256")
    .update(
      JSON.stringify({
        schemaVersion: FIRECRACKER_MANAGED_GUEST_IMAGE_SCHEMA_VERSION,
        builder: managedGuestBuilderArguments(
          "container",
          "/staged-inputs",
          "/ubuntu-inputs",
          "/output",
          architecture,
        ),
        init: {
          kind: recipe.init.kind,
          sha256: recipe.init.sha256,
          bytes: recipe.init.bytes,
        },
        build: managedGuestBuildScript(architecture, recipe),
        kernel: {
          sha256: recipe.kernel.sha256,
          bytes: recipe.kernel.bytes,
          artifactRef: recipe.kernel.artifactRef,
          version: recipe.kernel.version,
        },
        imageBytes: MANAGED_GUEST_IMAGE_BYTES,
      }),
    )
    .digest("hex")}`

export const buildManagedGuestImage = (
  requestInput: ManagedGuestImageRequest,
  target: {
    readonly architecture: ManagedGuestArchitecture
    readonly recipe: ManagedGuestRecipe
  },
) =>
  Effect.scoped(
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem
      const path = yield* Path.Path
      const builder = yield* ManagedGuestImageBuilder
      const hasher = yield* ManagedGuestImageHasher
      const request = yield* Schema.decodeUnknownEffect(
        ManagedGuestImageRequestSchema,
        { onExcessProperty: "error" },
      )(requestInput).pipe(
        Effect.mapError(() =>
          refused(
            "invalid_input",
            "Image producer requires canonical absolute input and output paths.",
          ),
        ),
      )
      for (const value of Object.values(request)) {
        if (path.normalize(value) !== value)
          return yield* Effect.fail(
            refused("invalid_input", "Image paths must be normalized."),
          )
      }
      if (yield* io(fs.exists(request.outputRoot)))
        return yield* Effect.fail(
          refused("output_exists", "Image output directory already exists."),
        )
      for (const value of [
        request.inputsRoot,
        request.kernelPath,
        request.builderExecutable,
        path.dirname(request.outputRoot),
      ]) {
        if ((yield* io(fs.realPath(value))) !== value)
          return yield* Effect.fail(
            refused(
              "invalid_input",
              "Image inputs and output parent must not traverse symbolic links.",
            ),
          )
      }
      const { architecture, recipe } = target
      const buildInputs = yield* verifyManagedGuestBuildInputs({
        inputsRoot: request.inputsRoot,
        architecture,
        recipePackages: recipe.packages,
      }).pipe(
        Effect.mapError((error) => refused("invalid_input", error.message)),
      )
      const staging = yield* io(
        fs.makeTempDirectoryScoped({
          directory: path.dirname(request.outputRoot),
          prefix: ".visor-image-",
        }),
      )
      const output = path.join(staging, "output")
      const stagedInputs = path.join(staging, "inputs")
      yield* io(fs.makeDirectory(output))
      yield* io(fs.makeDirectory(stagedInputs))
      const copyPinned = (
        source: string,
        target: string,
        sha256: string,
        maximum: number,
        expectedBytes?: number,
      ) =>
        Effect.gen(function* () {
          if ((yield* io(fs.realPath(source))) !== source)
            return yield* Effect.fail(
              refused(
                "invalid_input",
                "Pinned source traverses a symbolic link.",
              ),
            )
          const before = yield* hasher.hash(source, maximum)
          if (
            before.sha256 !== sha256 ||
            (expectedBytes !== undefined && before.bytes !== expectedBytes)
          )
            return yield* Effect.fail(
              refused(
                "input_changed",
                "Pinned input digest or byte count does not match.",
              ),
            )
          yield* io(fs.copyFile(source, target))
          const copied = yield* hasher.hash(target, maximum)
          const after = yield* hasher.hash(source, maximum)
          if (
            copied.sha256 !== before.sha256 ||
            after.sha256 !== before.sha256 ||
            copied.bytes !== before.bytes ||
            after.bytes !== before.bytes
          )
            return yield* Effect.fail(
              refused("input_changed", "Pinned input changed during staging."),
            )
          yield* io(fs.chmod(target, 0o644))
          return copied
        })
      const kernel = yield* copyPinned(
        request.kernelPath,
        path.join(output, "vmlinux"),
        recipe.kernel.sha256,
        MANAGED_GUEST_KERNEL_MAXIMUM_BYTES,
        recipe.kernel.bytes,
      )
      const init = recipe.init
      const initSha256 = (yield* copyPinned(
        init.path,
        path.join(stagedInputs, "visor-init"),
        init.sha256,
        MANAGED_GUEST_INIT_MAXIMUM_BYTES,
        init.bytes,
      )).sha256
      yield* io(
        fs.writeFileString(
          path.join(stagedInputs, "build.sh"),
          managedGuestBuildScript(architecture, recipe),
        ),
      )
      const container = `visor-image-${Hex.encode(yield* io(randomBytes(12)))}`
      yield* Effect.addFinalizer(() =>
        builder
          .run(request.builderExecutable, ["rm", "--force", container])
          .pipe(
            Effect.timeoutOrElse({
              duration: "20 seconds",
              orElse: () =>
                Effect.fail(
                  refused("deadline", "Builder cleanup exceeded its deadline."),
                ),
            }),
            Effect.interruptible,
            Effect.orDie,
          ),
      )
      yield* builder.run(
        request.builderExecutable,
        managedGuestBuilderArguments(
          container,
          stagedInputs,
          request.inputsRoot,
          output,
          architecture,
        ),
      )
      yield* builder.run(request.builderExecutable, [
        "start",
        "--attach",
        container,
      ])
      for (const name of ["rootfs.ext4", "vmlinux", "packages.txt"]) {
        const destination = path.join(output, name)
        if ((yield* io(fs.realPath(destination))) !== destination)
          return yield* Effect.fail(
            refused(
              "invalid_output",
              "Builder output traverses a symbolic link.",
            ),
          )
        const info = yield* io(fs.stat(destination))
        if (info.type !== "File" || (info.mode & 0o777) !== 0o644)
          return yield* Effect.fail(
            refused(
              "invalid_output",
              "Builder output has an unexpected type or mode.",
            ),
          )
      }
      const produced = yield* hasher.hash(
        path.join(output, "rootfs.ext4"),
        MANAGED_GUEST_IMAGE_BYTES,
      )
      if (produced.bytes !== MANAGED_GUEST_IMAGE_BYTES)
        return yield* Effect.fail(
          refused(
            "invalid_output",
            "Root filesystem image has an unexpected size.",
          ),
        )
      const image = yield* io(
        fs.open(path.join(output, "rootfs.ext4"), { flag: "r" }),
      )
      yield* io(image.seek(BigInt(1080), "start"))
      const magic = new Uint8Array(2)
      yield* io(image.read(magic))
      if (magic[0] !== 0x53 || magic[1] !== 0xef)
        return yield* Effect.fail(
          refused(
            "invalid_output",
            "Root filesystem output is not an ext4 image.",
          ),
        )
      const observedKernel = yield* hasher.hash(
        path.join(output, "vmlinux"),
        MANAGED_GUEST_KERNEL_MAXIMUM_BYTES,
      )
      if (
        observedKernel.sha256 !== kernel.sha256 ||
        observedKernel.bytes !== kernel.bytes
      )
        return yield* Effect.fail(
          refused("invalid_output", "Builder changed the pinned kernel."),
        )
      const result = yield* Schema.decodeUnknownEffect(
        ManagedGuestImageManifestSchema,
      )({
        schemaVersion: FIRECRACKER_MANAGED_GUEST_IMAGE_SCHEMA_VERSION,
        platform: MANAGED_GUEST_PLATFORMS[architecture],
        builderImage: MANAGED_GUEST_BUILDER_IMAGE,
        ubuntu: {
          snapshot: buildInputs.inputs.snapshot,
          buildInputsSha256: buildInputs.lockSha256,
        },
        kernel: {
          fileName: "vmlinux",
          ...kernel,
          artifactRef: recipe.kernel.artifactRef,
          version: recipe.kernel.version,
        },
        rootfs: { fileName: "rootfs.ext4", ...produced },
        initSha256,
        attachedAgentDisk: recipe.names.agentDisk,
        initPath: MANAGED_GUEST_VISOR_INIT_PATH,
        kernelCommandLine: managedGuestKernelCommandLine(
          MANAGED_GUEST_VISOR_INIT_PATH,
        ),
        requiredGenerationArgument: generationArgumentOf(
          recipe.names.bootPrefix,
        ),
        execServerPort: 5002,
        maximumFrameBytes: 1_048_576,
        reproducibleImageBytes: false,
      }).pipe(
        Effect.mapError(() =>
          refused("invalid_output", "Image output manifest is invalid."),
        ),
      )
      yield* io(
        fs.writeFileString(
          path.join(output, "manifest.json"),
          `${JSON.stringify(result, null, 2)}\n`,
        ),
      )
      if (yield* io(fs.exists(request.outputRoot)))
        return yield* Effect.fail(
          refused("output_exists", "Image output appeared during the build."),
        )
      yield* io(fs.rename(output, request.outputRoot))
      return result
    }),
  ).pipe(
    Effect.timeoutOrElse({
      duration: "30 minutes",
      orElse: () =>
        Effect.fail(
          refused(
            "deadline",
            "Managed image production exceeded its overall deadline.",
          ),
        ),
    }),
  )
