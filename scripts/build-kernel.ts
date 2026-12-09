import { createHash, randomUUID } from "node:crypto"
import { BunRuntime, BunServices } from "@effect/platform-bun"
import {
  Clock,
  Data,
  Duration,
  Effect,
  FileSystem,
  Path,
  Schema,
  Stream,
} from "effect"
import { FetchHttpClient, HttpClient } from "effect/http"
import type { PlatformError } from "effect/PlatformError"
import { ChildProcess, ChildProcessSpawner } from "effect/process"
import { digestFile } from "#visor/apple/digest"
import { fetchAppleLinuxBuildInputs } from "#visor/apple/linux-template/fetch"
import {
  APPLE_LINUX_BUILD_IMAGE,
  APPLE_LINUX_UBUNTU_CODENAME,
  APPLE_LINUX_UBUNTU_COMPONENTS,
  APPLE_LINUX_UBUNTU_ROOT,
  APPLE_LINUX_UBUNTU_SNAPSHOT_URL,
  APPLE_LINUX_UBUNTU_SUITES,
  verifyAppleLinuxBuildInputs,
} from "#visor/apple/linux-template/inputs"
import { hostProcessEnvironment } from "#visor/shared/host-process"

const MANIFEST_SCHEMA_VERSION = "visor-kernel-build.v1"
const KEYRING = "/usr/share/keyrings/ubuntu-archive-keyring.gpg"
const DOCKER_ENVIRONMENT_NAMES = [
  "DOCKER_HOST",
  "DOCKER_CONTEXT",
  "DOCKER_CONFIG",
] as const
const APT_OPTIONS = [
  'Acquire::Languages "none";',
  'Acquire::By-Hash "no";',
  'Acquire::CompressionTypes::Order { "gz"; };',
  'APT::Install-Recommends "false";',
  'APT::Sandbox::User "root";',
] as const
const MIB = 1_048_576
const LOCK_FILE = "shared-inputs.lock"
const LOCK_POLL = Duration.seconds(2)
const LOCK_WAIT = Duration.minutes(60)
const TOOLCHAIN_STAMP = "visor-kernel-toolchain.json"

const TARGET_NAMES = [
  "apple-arm64",
  "firecracker-arm64",
  "firecracker-x86_64",
] as const
type TargetName = (typeof TARGET_NAMES)[number]

type Target = {
  readonly name: TargetName
  readonly kernelArchitecture: "arm64" | "x86_64"
  readonly crossCompile: string | undefined
  readonly makeTarget: "Image" | "vmlinux"
  readonly built: string
  readonly format: "arm64-image" | "elf-vmlinux"
  readonly fragments: ReadonlyArray<string>
}

const TARGETS = {
  "apple-arm64": {
    name: "apple-arm64",
    kernelArchitecture: "arm64",
    crossCompile: undefined,
    makeTarget: "Image",
    built: "arch/arm64/boot/Image",
    format: "arm64-image",
    fragments: ["guest.config", "docker.config", "apple-arm64.config"],
  },
  "firecracker-arm64": {
    name: "firecracker-arm64",
    kernelArchitecture: "arm64",
    crossCompile: undefined,
    makeTarget: "Image",
    built: "arch/arm64/boot/Image",
    format: "arm64-image",
    fragments: [
      "guest.config",
      "docker.config",
      "firecracker.config",
      "firecracker-arm64.config",
    ],
  },
  "firecracker-x86_64": {
    name: "firecracker-x86_64",
    kernelArchitecture: "x86_64",
    crossCompile: "x86_64-linux-gnu-",
    makeTarget: "vmlinux",
    built: "vmlinux",
    format: "elf-vmlinux",
    fragments: [
      "guest.config",
      "docker.config",
      "firecracker.config",
      "firecracker-x86_64.config",
    ],
  },
} as const satisfies Readonly<Record<TargetName, Target>>

const Sha256Hex = Schema.String.check(Schema.isPattern(/^[a-f0-9]{64}$/u))

const PinnedOutputSchema = Schema.Struct({
  sha256: Sha256Hex,
  bytes: Schema.Int.check(Schema.isGreaterThan(0)),
})
type PinnedOutput = typeof PinnedOutputSchema.Type

const PinsSchema = Schema.Struct({
  kernel: Schema.Struct({
    series: Schema.String,
    version: Schema.String.check(Schema.isPattern(/^\d+\.\d+\.\d+$/u)),
    url: Schema.String.check(
      Schema.isPattern(
        /^https:\/\/cdn\.kernel\.org\/pub\/linux\/kernel\/v\d+\.x\/linux-\d+\.\d+\.\d+\.tar\.xz$/u,
      ),
    ),
    sha256: Sha256Hex,
    bytes: Schema.Int.check(Schema.isGreaterThan(0)),
    checkedAgainst: Schema.Struct({
      sums: Schema.String,
      signer: Schema.String,
      fingerprint: Schema.String,
      key: Schema.String,
      verifiedWith: Schema.String,
      checkedAt: Schema.String,
    }),
  }),
  builder: Schema.Struct({
    image: Schema.Literal(APPLE_LINUX_BUILD_IMAGE),
    platform: Schema.Literal("linux/arm64"),
    ubuntuSnapshot: Schema.Literal(APPLE_LINUX_UBUNTU_SNAPSHOT_URL),
    packages: Schema.Array(
      Schema.String.check(Schema.isPattern(/^[a-z0-9][a-z0-9.+-]*$/u)),
    ).check(Schema.isMinLength(1)),
  }),
  outputs: Schema.Struct({
    "apple-arm64": Schema.optional(PinnedOutputSchema),
    "firecracker-arm64": Schema.optional(PinnedOutputSchema),
    "firecracker-x86_64": Schema.optional(PinnedOutputSchema),
  }),
})
type Pins = typeof PinsSchema.Type

const BuiltManifestSchema = Schema.Struct({
  target: Schema.String,
  tarball: Schema.Struct({ sha256: Sha256Hex }),
  config: Schema.Struct({ sha256: Sha256Hex }),
  builder: Schema.Struct({ image: Schema.String }),
  output: Schema.Struct({
    file: Schema.String.check(
      Schema.isPattern(/^[a-f0-9]{64}\.(?:Image|vmlinux)$/u),
    ),
    sha256: Sha256Hex,
    bytes: Schema.Int.check(Schema.isGreaterThan(0)),
  }),
})

const TargetArgumentSchema = Schema.Literals([...TARGET_NAMES, "all"])

class KernelBuildFailed extends Data.TaggedError("KernelBuildFailed")<{
  readonly message: string
}> {}

const failed = (message: string) => new KernelBuildFailed({ message })

const USAGE =
  "usage: build-kernel.ts [--target apple-arm64|firecracker-arm64|firecracker-x86_64|all] [--output <folder>] [--refresh-config | --refresh-digests | --source]"

const parseArguments = (argv: ReadonlyArray<string>) =>
  Effect.gen(function* () {
    let target = "all"
    let output: string | undefined
    let refresh = false
    let refreshDigests = false
    let sourceOnly = false
    for (let index = 0; index < argv.length; index += 1) {
      const flag = argv[index]
      const value = argv[index + 1]
      if (flag === "--refresh-config") refresh = true
      else if (flag === "--refresh-digests") refreshDigests = true
      else if (flag === "--source") sourceOnly = true
      else if (flag === "--target" && value !== undefined) {
        target = value
        index += 1
      } else if (flag === "--output" && value !== undefined) {
        output = value
        index += 1
      } else return yield* Effect.fail(failed(USAGE))
    }
    if ([refresh, refreshDigests, sourceOnly].filter(Boolean).length > 1)
      return yield* Effect.fail(failed(USAGE))
    const chosen = yield* Schema.decodeUnknownEffect(TargetArgumentSchema)(
      target,
    ).pipe(Effect.mapError(() => failed(USAGE)))
    const targets: ReadonlyArray<Target> =
      chosen === "all"
        ? TARGET_NAMES.map((name) => TARGETS[name])
        : [TARGETS[chosen]]
    return { targets, output, refresh, refreshDigests, sourceOnly }
  })

const shellQuote = (value: string) => `'${value.replaceAll("'", "'\\''")}'`

const passedEnvironment = Effect.map(hostProcessEnvironment, (host) => ({
  ...host,
  ...Object.fromEntries(
    DOCKER_ENVIRONMENT_NAMES.flatMap((name) => {
      const value = process.env[name]
      return value === undefined ? [] : [[name, value]]
    }),
  ),
}))

const configFile = (target: Target) => `config-${target.name}`

const tarballName = (pins: Pins) => `linux-${pins.kernel.version}.tar.xz`

const fetchTarball = (input: { readonly pins: Pins; readonly cache: string }) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const folder = path.join(input.cache, `sha256-${input.pins.kernel.sha256}`)
    const target = path.join(folder, tarballName(input.pins))
    const matches = (file: string) =>
      digestFile({ path: file }).pipe(
        Effect.map(
          (observed) =>
            observed.digest === `sha256:${input.pins.kernel.sha256}` &&
            observed.bytes === input.pins.kernel.bytes,
        ),
        Effect.orElseSucceed(() => false),
      )
    if ((yield* fs.exists(target)) && (yield* matches(target))) return folder
    yield* fs.makeDirectory(folder, { recursive: true })
    const partial = `${target}.${String(process.pid)}-${randomUUID()}.partial`
    yield* Effect.log(`Fetching ${input.pins.kernel.url}`)
    const http = (yield* HttpClient.HttpClient).pipe(
      HttpClient.followRedirects(5),
      HttpClient.filterStatusOk,
    )
    yield* Effect.gen(function* () {
      const response = yield* http.get(input.pins.kernel.url)
      let received = 0
      yield* response.stream.pipe(
        Stream.mapEffect((chunk) => {
          received += chunk.byteLength
          return received > input.pins.kernel.bytes
            ? Effect.fail(
                failed(
                  `${input.pins.kernel.url} sent more than its pinned ${String(input.pins.kernel.bytes)} bytes; the download was stopped and not kept.`,
                ),
              )
            : Effect.succeed(chunk)
        }),
        Stream.run(fs.sink(partial)),
      )
      if (!(yield* matches(partial)))
        return yield* Effect.fail(
          failed(
            `${input.pins.kernel.url} does not match its pinned sha256 ${input.pins.kernel.sha256} and size ${String(input.pins.kernel.bytes)}; it was not kept.`,
          ),
        )
      return yield* fs.rename(partial, target)
    }).pipe(
      Effect.onExit(() =>
        fs.remove(partial, { force: true }).pipe(Effect.ignore),
      ),
    )
    return folder
  })

const processAlive = (pid: number) =>
  Effect.try({
    try: () => process.kill(pid, 0),
    catch: (cause) => cause,
  }).pipe(
    Effect.as(true),
    Effect.catch((cause) =>
      Effect.succeed(
        typeof cause === "object" &&
          cause !== null &&
          "code" in cause &&
          cause.code === "EPERM",
      ),
    ),
  )

const isAlreadyExists = (error: PlatformError) =>
  error.reason._tag === "AlreadyExists"

const isNotFound = (error: PlatformError) => error.reason._tag === "NotFound"

const readIfPresent = (file: string) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    return yield* fs.readFileString(file).pipe(
      Effect.map((text): string | undefined => text),
      Effect.catchIf(isNotFound, () => Effect.succeed(undefined)),
    )
  })

const placeExclusively = (file: string, text: string) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const staged = `${file}.${String(process.pid)}-${randomUUID()}.claim`
    yield* fs.writeFileString(staged, text, { flag: "wx" })
    return yield* fs.link(staged, file).pipe(
      Effect.as(true),
      Effect.catchIf(isAlreadyExists, () => Effect.succeed(false)),
      Effect.ensuring(fs.remove(staged, { force: true }).pipe(Effect.ignore)),
    )
  })

const holderPid = (text: string) =>
  Number.parseInt(text.trim().split(/\s+/u)[0] ?? "", 10)

const holderAlive = (text: string) => {
  const pid = holderPid(text)
  return Number.isInteger(pid) && pid > 0
    ? processAlive(pid)
    : Effect.succeed(false)
}

const takeOverStale = (
  file: string,
  stale: string,
  claim: string,
): Effect.Effect<boolean, PlatformError, FileSystem.FileSystem> =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const marker = `${file}.takeover-${sha256Of(Buffer.from(stale)).slice(0, 32)}`
    if (yield* placeExclusively(marker, claim))
      return yield* Effect.gen(function* () {
        if ((yield* readIfPresent(file)) === stale)
          yield* fs.remove(file, { force: true })
        return true
      }).pipe(
        Effect.ensuring(fs.remove(marker, { force: true }).pipe(Effect.ignore)),
      )
    const taking = yield* readIfPresent(marker)
    if (taking === undefined) return true
    if (yield* holderAlive(taking)) return false
    return yield* takeOverStale(marker, taking, claim)
  })

const holdingSharedInputs = <A, E, R>(
  output: string,
  effect: Effect.Effect<A, E, R>,
) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const file = path.join(output, LOCK_FILE)
    const own = `${String(process.pid)} ${randomUUID()}\n`
    yield* fs.makeDirectory(output, { recursive: true })
    const started = yield* Clock.currentTimeMillis
    let told = false
    const claim = Effect.gen(function* () {
      for (;;) {
        if (yield* placeExclusively(file, own)) return file
        const holder = yield* readIfPresent(file)
        if (holder === undefined) continue
        if (!(yield* holderAlive(holder))) {
          if (yield* takeOverStale(file, holder, own)) continue
          yield* Effect.sleep(LOCK_POLL)
          continue
        }
        if (
          (yield* Clock.currentTimeMillis) - started >
          Duration.toMillis(LOCK_WAIT)
        )
          return yield* Effect.fail(
            failed(
              `build-kernel.ts process ${String(holderPid(holder))} has held ${file} for over an hour; nothing was built.`,
            ),
          )
        if (!told) {
          told = true
          yield* Effect.log(
            `Waiting for build-kernel.ts process ${String(holderPid(holder))} to finish fetching the kernel source and toolchain into ${output}`,
          )
        }
        yield* Effect.sleep(LOCK_POLL)
      }
    })
    return yield* Effect.acquireUseRelease(
      claim,
      () => effect,
      () =>
        readIfPresent(file).pipe(
          Effect.flatMap((text) =>
            text === own ? fs.remove(file, { force: true }) : Effect.void,
          ),
          Effect.ignore,
        ),
    )
  })

const prepareToolchain = (input: {
  readonly pins: Pins
  readonly toolchain: string
}) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const stampFile = path.join(
      path.dirname(input.toolchain),
      `${path.basename(input.toolchain)}.${TOOLCHAIN_STAMP}`,
    )
    const stamp = `${JSON.stringify({
      ubuntuSnapshot: input.pins.builder.ubuntuSnapshot,
      packages: input.pins.builder.packages,
    })}\n`
    const recorded = yield* fs
      .readFileString(stampFile)
      .pipe(Effect.orElseSucceed(() => ""))
    if (recorded === stamp) {
      const verified = yield* verifyAppleLinuxBuildInputs(
        input.toolchain,
        [],
      ).pipe(Effect.result)
      if (verified._tag === "Success") return
    }
    yield* fs.remove(stampFile, { force: true })
    yield* fetchAppleLinuxBuildInputs({
      inputsRoot: input.toolchain,
      packages: input.pins.builder.packages,
    })
    yield* verifyAppleLinuxBuildInputs(input.toolchain, [])
    const staged = `${stampFile}.${String(process.pid)}.partial`
    yield* fs.writeFileString(staged, stamp)
    yield* fs.rename(staged, stampFile)
  })

const aptSetup = (pins: Pins) => [
  "export DEBIAN_FRONTEND=noninteractive LC_ALL=C.UTF-8",
  `test -f ${KEYRING}`,
  "rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*",
  `printf '%s\\n' ${APPLE_LINUX_UBUNTU_SUITES.map((suite) =>
    shellQuote(
      `deb [signed-by=${KEYRING}] file:///inputs/${APPLE_LINUX_UBUNTU_ROOT} ${suite} ${APPLE_LINUX_UBUNTU_COMPONENTS.join(" ")}`,
    ),
  ).join(" ")} > /etc/apt/sources.list.d/visor-kernel.list`,
  `printf '%s\\n' ${APT_OPTIONS.map(shellQuote).join(" ")} > /etc/apt/apt.conf.d/99visor-offline`,
  "apt-get -qq update",
  `apt-get -qq install -y ${pins.builder.packages.join(" ")} >/dev/null`,
]

const makeCommand = (target: Target, source: string) =>
  [
    "make",
    `ARCH=${target.kernelArchitecture}`,
    ...(target.crossCompile === undefined
      ? []
      : [`CROSS_COMPILE=${target.crossCompile}`]),
    "LOCALVERSION=",
    `KCFLAGS=-ffile-prefix-map=${source}/=`,
  ].join(" ")

const reproducibleBuild = [
  'export SOURCE_DATE_EPOCH="$(stat -c %Y Makefile)"',
  'export KBUILD_BUILD_TIMESTAMP="$(LC_ALL=C date -u -d "@$SOURCE_DATE_EPOCH" "+%a %b %e %H:%M:%S UTC %Y")"',
  "export KBUILD_BUILD_USER=visor KBUILD_BUILD_HOST=visor KBUILD_BUILD_VERSION=1",
  "printf '%s\\n' \"$SOURCE_DATE_EPOCH\" > /out/source-date-epoch",
]

const dropModules =
  "sed -i -E 's/^(CONFIG_[A-Za-z0-9_]+)=m$/# \\1 is not set/' .config"

const checkFragments = (target: Target) => [
  ": > /tmp/missed",
  `for fragment in ${target.fragments.map((name) => `/kernel/fragments/${name}`).join(" ")}; do`,
  `  grep -E '^(CONFIG_[A-Za-z0-9_]+=.*|# CONFIG_[A-Za-z0-9_]+ is not set)$' "$fragment" | while IFS= read -r line; do`,
  '    case "$line" in',
  '      "# "*) name="$(printf \'%s\' "$line" | cut -d " " -f 2)"; if grep -q "^$name=" .config; then echo "$fragment: $name is set" >> /tmp/missed; fi ;;',
  '      *) grep -qxF "$line" .config || echo "$fragment: $line" >> /tmp/missed ;;',
  "    esac",
  "  done",
  "done",
  'if [ -s /tmp/missed ]; then echo "visor: these fragment options did not hold after olddefconfig:" >&2; cat /tmp/missed >&2; exit 1; fi',
]

const buildScript = (input: {
  readonly pins: Pins
  readonly target: Target
  readonly refresh: boolean
}) => {
  const source = `/build/linux-${input.pins.kernel.version}`
  const make = makeCommand(input.target, source)
  const committed = `/kernel/${configFile(input.target)}`
  const configure = input.refresh
    ? [
        `${make} -s defconfig`,
        dropModules,
        `./scripts/kconfig/merge_config.sh -m -O . .config kernel/configs/kvm_guest.config ${input.target.fragments.map((name) => `/kernel/fragments/${name}`).join(" ")} >/dev/null`,
        dropModules,
        `${make} -s olddefconfig`,
        ...checkFragments(input.target),
        "cp .config /out/config",
      ]
    : [
        `cp ${committed} .config`,
        `${make} -s olddefconfig`,
        `if ! cmp -s .config ${committed}; then diff ${committed} .config >&2 || true; echo "visor: ${configFile(input.target)} is not complete for this kernel and toolchain; refresh it with --refresh-config." >&2; exit 1; fi`,
        ...checkFragments(input.target),
        `${make} -s -j"$(nproc)" ${input.target.makeTarget}`,
        `cp ${input.target.built} /out/kernel`,
        `${make} -s kernelrelease > /out/release`,
      ]
  return [
    "set -eu",
    "umask 022",
    ...aptSetup(input.pins),
    "mkdir -p /build",
    `tar -xJf /source/${tarballName(input.pins)} -C /build`,
    `cd ${source}`,
    ...reproducibleBuild,
    ...configure,
    "",
  ].join("\n")
}

const checkFormat = (target: Target, file: string) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const bytes = yield* fs.readFile(file)
    const head = new TextDecoder().decode(bytes.subarray(56, 60))
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)
    const elf =
      bytes[0] === 0x7f &&
      bytes[1] === 0x45 &&
      bytes[2] === 0x4c &&
      bytes[3] === 0x46 &&
      bytes[4] === 2 &&
      view.getUint16(18, true) === 62
    const right = target.format === "arm64-image" ? head === "ARMd" : elf
    if (!right)
      return yield* Effect.fail(
        failed(
          target.format === "arm64-image"
            ? `${target.name} did not build an uncompressed arm64 Image.`
            : `${target.name} did not build an x86_64 ELF vmlinux.`,
        ),
      )
    return yield* Effect.void
  })

const runBuilder = (input: {
  readonly pins: Pins
  readonly target: Target
  readonly sourceFolder: string
  readonly toolchain: string
  readonly kernelFolder: string
  readonly work: string
}) =>
  Effect.gen(function* () {
    const spawner = yield* ChildProcessSpawner.ChildProcessSpawner
    const environment = yield* passedEnvironment
    const container = `visor-kernel-${input.target.name}-${String(process.pid)}`
    const code = yield* spawner
      .exitCode(
        ChildProcess.make(
          "docker",
          [
            "run",
            "--rm",
            "--name",
            container,
            "--platform",
            input.pins.builder.platform,
            "--network",
            "none",
            "-v",
            `${input.sourceFolder}:/source:ro`,
            "-v",
            `${input.toolchain}:/inputs:ro`,
            "-v",
            `${input.kernelFolder}:/kernel:ro`,
            "-v",
            `${input.work}:/out`,
            input.pins.builder.image,
            "sh",
            "/out/build.sh",
          ],
          {
            env: environment,
            extendEnv: false,
            stdin: "ignore",
            stdout: "inherit",
            stderr: "inherit",
          },
        ),
      )
      .pipe(
        Effect.ensuring(
          spawner
            .exitCode(
              ChildProcess.make("docker", ["rm", "-f", container], {
                env: environment,
                extendEnv: false,
                stdin: "ignore",
                stdout: "ignore",
                stderr: "ignore",
              }),
            )
            .pipe(Effect.ignore),
        ),
      )
    if (code !== 0)
      return yield* Effect.fail(
        failed(
          `The ${input.target.name} kernel build stopped with exit code ${String(code)}.`,
        ),
      )
    return yield* Effect.void
  })

const builderGuidance = (input: {
  readonly pins: Pins
  readonly targets: ReadonlyArray<Target>
  readonly output: string
  readonly problem: string
}) => {
  const copies = input.targets
    .map((target) => {
      const pinned = pinnedOutput(input.pins, target)
      return `${target.name} (${pinned === undefined ? "no pinned digest yet" : `${pinned.sha256}.${target.makeTarget}, pinned sha256:${pinned.sha256}`})`
    })
    .join(", ")
  return `visor builds its kernels in the pinned builder ${input.pins.builder.image} as ${input.pins.builder.platform}, and ${input.problem}. An Apple-silicon Mac or an arm64 Linux host runs that container natively; an x86_64 Linux host needs arm64 emulation registered with binfmt_misc (qemu-user-static). Or build the kernel on a host that can (build:kernel -- --target <target>) and copy its folder .build/kernel/<target>, manifest.json with the kernel it names, into ${input.output}/<target> here: build:kernel takes a kernel already built at its pinned sha256 as it is. Wanted here: ${copies}.`
}

const checkBuilderRuns = (input: {
  readonly pins: Pins
  readonly targets: ReadonlyArray<Target>
  readonly output: string
}) =>
  Effect.gen(function* () {
    const spawner = yield* ChildProcessSpawner.ChildProcessSpawner
    const environment = yield* passedEnvironment
    const options = {
      env: environment,
      extendEnv: false,
      stdin: "ignore",
      stderr: "ignore",
    } as const
    const engine = (yield* spawner
      .string(
        ChildProcess.make(
          "docker",
          ["version", "--format", "{{.Server.Arch}}"],
          options,
        ),
      )
      .pipe(Effect.orElseSucceed(() => ""))).trim()
    if (engine.length === 0 || /\s/u.test(engine))
      return yield* Effect.fail(
        failed(
          builderGuidance({
            ...input,
            problem:
              "Docker is not reachable here (docker version names no engine)",
          }),
        ),
      )
    if (engine === "arm64" || engine === "aarch64") return engine
    const code = yield* spawner
      .exitCode(
        ChildProcess.make(
          "docker",
          [
            "run",
            "--rm",
            "--platform",
            input.pins.builder.platform,
            "--network",
            "none",
            input.pins.builder.image,
            "true",
          ],
          { ...options, stdout: "ignore" },
        ),
      )
      .pipe(Effect.orElseSucceed(() => -1))
    if (code !== 0)
      return yield* Effect.fail(
        failed(
          builderGuidance({
            ...input,
            problem: `Docker's ${engine} engine here could not run it (exit code ${String(code)})`,
          }),
        ),
      )
    return engine
  })

const sha256Of = (bytes: Uint8Array) =>
  createHash("sha256").update(bytes).digest("hex")

const pinnedOutput = (pins: Pins, target: Target): PinnedOutput | undefined =>
  pins.outputs[target.name]

const alreadyBuilt = (input: {
  readonly pins: Pins
  readonly target: Target
  readonly output: string
  readonly configSha256: string
}) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const pinned = pinnedOutput(input.pins, input.target)
    if (pinned === undefined) return false
    const folder = path.join(input.output, input.target.name)
    const manifest = yield* fs
      .readFileString(path.join(folder, "manifest.json"))
      .pipe(
        Effect.flatMap(
          Schema.decodeUnknownEffect(
            Schema.fromJsonString(BuiltManifestSchema),
          ),
        ),
        Effect.option,
      )
    if (
      manifest._tag === "None" ||
      manifest.value.target !== input.target.name ||
      manifest.value.tarball.sha256 !== input.pins.kernel.sha256 ||
      manifest.value.config.sha256 !== input.configSha256 ||
      manifest.value.builder.image !== input.pins.builder.image ||
      manifest.value.output.sha256 !== pinned.sha256 ||
      manifest.value.output.bytes !== pinned.bytes
    )
      return false
    const observed = yield* digestFile({
      path: path.join(folder, manifest.value.output.file),
    }).pipe(Effect.option)
    return (
      observed._tag === "Some" &&
      observed.value.digest === `sha256:${pinned.sha256}` &&
      observed.value.bytes === pinned.bytes
    )
  })

const writePinnedOutputs = (input: {
  readonly pinsFile: string
  readonly outputs: ReadonlyMap<TargetName, PinnedOutput>
}) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const text = yield* fs.readFileString(input.pinsFile)
    const parsed = yield* Schema.decodeUnknownEffect(
      Schema.fromJsonString(PinsSchema),
    )(text)
    const outputs = { ...parsed.outputs }
    for (const [name, pinned] of input.outputs) outputs[name] = pinned
    const ordered = Object.fromEntries(
      TARGET_NAMES.flatMap((name) => {
        const pinned = outputs[name]
        return pinned === undefined ? [] : [[name, pinned]]
      }),
    )
    yield* fs.writeFileString(
      input.pinsFile,
      `${JSON.stringify({ ...parsed, outputs: ordered }, null, 2)}\n`,
    )
  })

const program = Effect.gen(function* () {
  const fs = yield* FileSystem.FileSystem
  const path = yield* Path.Path
  const options = yield* parseArguments(process.argv.slice(2))
  const root = path.resolve(import.meta.dir, "..")
  const kernelFolder = path.join(root, "kernel")
  const pinsFile = path.join(kernelFolder, "pins.json")
  const output = path.resolve(
    options.output ?? path.join(root, ".build", "kernel"),
  )
  const pins = yield* fs.readFileString(pinsFile).pipe(
    Effect.flatMap(
      Schema.decodeUnknownEffect(Schema.fromJsonString(PinsSchema)),
    ),
    Effect.mapError((cause) =>
      failed(`kernel/pins.json is not in visor's shape: ${cause.message}`),
    ),
  )
  if (options.sourceOnly) {
    const folder = yield* holdingSharedInputs(
      output,
      fetchTarball({ pins, cache: path.join(output, "cache") }),
    )
    yield* Effect.log(
      `linux ${pins.kernel.version}: ${path.join(folder, tarballName(pins))} at its pinned sha256:${pins.kernel.sha256}`,
    )
    return undefined
  }
  const report: Array<string> = []
  const configDigests = new Map<TargetName, string>()
  for (const target of options.targets)
    configDigests.set(
      target.name,
      sha256Of(yield* fs.readFile(path.join(kernelFolder, configFile(target)))),
    )
  const wanted: Array<Target> = []
  for (const target of options.targets) {
    if (
      !options.refresh &&
      !options.refreshDigests &&
      (yield* alreadyBuilt({
        pins,
        target,
        output,
        configSha256: configDigests.get(target.name) ?? "",
      }))
    ) {
      report.push(
        `${target.name}: already built at its pinned sha256:${pinnedOutput(pins, target)?.sha256 ?? ""} in ${path.join(output, target.name)}`,
      )
      continue
    }
    if (
      !options.refresh &&
      !options.refreshDigests &&
      pinnedOutput(pins, target) === undefined
    )
      return yield* Effect.fail(
        failed(
          `kernel/pins.json pins no output digest for ${target.name}; build it with --refresh-digests to pin one.`,
        ),
      )
    wanted.push(target)
  }
  if (wanted.length === 0) {
    for (const line of report) yield* Effect.log(line)
    return undefined
  }
  yield* checkBuilderRuns({ pins, targets: wanted, output })
  const toolchain = path.join(output, "toolchain", APPLE_LINUX_UBUNTU_CODENAME)
  const sourceFolder = yield* holdingSharedInputs(
    output,
    Effect.gen(function* () {
      const fetched = yield* fetchTarball({
        pins,
        cache: path.join(output, "cache"),
      })
      yield* prepareToolchain({ pins, toolchain })
      return fetched
    }),
  )
  const toolchainLock = yield* digestFile({
    path: path.join(toolchain, "build-inputs.json"),
  })
  const refreshed = new Map<TargetName, PinnedOutput>()
  const runWork = path.join(
    output,
    `work-${String(process.pid)}-${randomUUID()}`,
  )
  yield* Effect.addFinalizer(() =>
    fs.remove(runWork, { recursive: true, force: true }).pipe(Effect.ignore),
  )
  for (const target of wanted) {
    const work = path.join(runWork, target.name)
    yield* fs.remove(work, { recursive: true, force: true })
    yield* fs.makeDirectory(work, { recursive: true })
    yield* fs.writeFileString(
      path.join(work, "build.sh"),
      buildScript({ pins, target, refresh: options.refresh }),
    )
    const started = yield* Clock.currentTimeMillis
    yield* Effect.log(
      `${options.refresh ? "Refreshing the config of" : "Building"} ${target.name} from linux ${pins.kernel.version}`,
    )
    yield* runBuilder({
      pins,
      target,
      sourceFolder,
      toolchain,
      kernelFolder,
      work,
    })
    const seconds = Math.round(
      ((yield* Clock.currentTimeMillis) - started) / 1_000,
    )
    if (options.refresh) {
      const written = path.join(kernelFolder, configFile(target))
      yield* fs.copyFile(path.join(work, "config"), written)
      yield* fs.remove(work, { recursive: true, force: true })
      report.push(`${target.name}: wrote ${written} in ${String(seconds)} s`)
      continue
    }
    const kernel = path.join(work, "kernel")
    yield* checkFormat(target, kernel)
    const kernelBytes = yield* fs.readFile(kernel)
    const digest = sha256Of(kernelBytes)
    const pinned = pinnedOutput(pins, target)
    if (
      !options.refreshDigests &&
      (pinned?.sha256 !== digest || pinned.bytes !== kernelBytes.byteLength)
    )
      return yield* Effect.fail(
        failed(
          `${target.name} built sha256:${digest} (${String(kernelBytes.byteLength)} bytes), not the sha256:${pinned?.sha256 ?? "none"} (${String(pinned?.bytes ?? 0)} bytes) kernel/pins.json pins; nothing was kept. If an input changed on purpose, build again with --refresh-digests.`,
        ),
      )
    refreshed.set(target.name, {
      sha256: digest,
      bytes: kernelBytes.byteLength,
    })
    const release = (yield* fs.readFileString(
      path.join(work, "release"),
    )).trim()
    const sourceDateEpoch = Number(
      (yield* fs.readFileString(path.join(work, "source-date-epoch"))).trim(),
    )
    const targetFolder = path.join(output, target.name)
    yield* fs.makeDirectory(targetFolder, { recursive: true })
    const fileName = `${digest}.${target.makeTarget}`
    yield* fs.rename(kernel, path.join(targetFolder, fileName))
    const manifest = {
      schemaVersion: MANIFEST_SCHEMA_VERSION,
      target: target.name,
      architecture: target.kernelArchitecture,
      format: target.format,
      version: pins.kernel.version,
      release,
      tarball: {
        url: pins.kernel.url,
        sha256: pins.kernel.sha256,
        bytes: pins.kernel.bytes,
      },
      config: {
        file: `kernel/${configFile(target)}`,
        sha256: configDigests.get(target.name) ?? "",
      },
      builder: {
        image: pins.builder.image,
        platform: pins.builder.platform,
        ubuntuSnapshot: pins.builder.ubuntuSnapshot,
        toolchainLock: toolchainLock.digest,
      },
      reproducible: {
        sourceDateEpoch,
        buildUser: "visor",
        buildHost: "visor",
        buildVersion: 1,
        localVersion: "",
        filePrefixMap: `/build/linux-${pins.kernel.version}/=`,
      },
      output: { file: fileName, sha256: digest, bytes: kernelBytes.byteLength },
      buildSeconds: seconds,
      builtAt: new Date(yield* Clock.currentTimeMillis).toISOString(),
    }
    const encoded = `${JSON.stringify(manifest, null, 2)}\n`
    for (const name of [`${digest}.json`, "manifest.json"]) {
      const staged = path.join(work, name)
      yield* fs.writeFileString(staged, encoded)
      yield* fs.rename(staged, path.join(targetFolder, name))
    }
    yield* fs.remove(work, { recursive: true, force: true })
    report.push(
      `${target.name}: ${release} ${target.format} ${(kernelBytes.byteLength / MIB).toFixed(1)} MiB sha256:${digest} in ${String(seconds)} s -> ${path.join(targetFolder, fileName)}`,
    )
  }
  if (options.refreshDigests && refreshed.size > 0) {
    yield* writePinnedOutputs({ pinsFile, outputs: refreshed })
    report.push(
      `kernel/pins.json now pins ${[...refreshed.keys()].join(", ")}.`,
    )
  }
  for (const line of report) yield* Effect.log(line)
  return undefined
})

program.pipe(
  Effect.scoped,
  Effect.provide(FetchHttpClient.layer),
  Effect.provide(BunServices.layer),
  BunRuntime.runMain,
)
