import { createHash } from "node:crypto"
import { Effect, FileSystem, Path, Schema, Stream } from "effect"
import { ChildProcess, ChildProcessSpawner } from "effect/process"
import type { Architecture, Hypervisor } from "#visor/api/schema"
import { digestFile } from "#visor/apple/digest"
import { visorError } from "#visor/shared/errors"
import { VISOR_GO_TOOLCHAIN } from "#visor/shared/go-toolchain"
import { hostProcessEnvironment } from "#visor/shared/host-process"
import {
  pinnedVisorKernel,
  VISOR_KERNEL_PINS,
  visorKernelTarget,
} from "#visor/shared/kernel-pins"

const UBUNTU_RECIPE = "ubuntu-24.04"
const AGENT_PROGRAM = "visor-agent"
const INIT_PROGRAM = "visor-init"
const AGENT_ENVIRONMENT_NAMES = ["GOCACHE", "GOMODCACHE", "GOPATH"] as const
const COMMAND_TAIL_BYTES = 4_096

const UbuntuPinsSchema = Schema.Struct({
  recipe: Schema.Literal(UBUNTU_RECIPE),
  ubuntu: Schema.Struct({
    snapshot: Schema.String,
    url: Schema.String,
    codename: Schema.String,
    suites: Schema.Array(Schema.String),
    components: Schema.Array(Schema.String),
  }),
  builderImage: Schema.String.check(
    Schema.isPattern(/^[a-z0-9./-]+@sha256:[a-f0-9]{64}$/u),
  ),
  packages: Schema.Array(
    Schema.String.check(Schema.isPattern(/^[a-z0-9][a-z0-9.+-]*$/u)),
  ),
})
export type UbuntuPins = typeof UbuntuPinsSchema.Type

const decodePins = Schema.decodeUnknownEffect(
  Schema.fromJsonString(UbuntuPinsSchema),
)

const assetError = (message: string, cause?: unknown) =>
  visorError({ code: "provider_unavailable", message, cause })

const compiled = import.meta.dir.startsWith("/$bunfs/")

const packageRoot = Effect.map(Path.Path, (path) =>
  compiled ? undefined : path.resolve(import.meta.dir, "..", ".."),
)

const assetRootCandidates = Effect.gen(function* () {
  const path = yield* Path.Path
  const configured = process.env.VISOR_ASSETS
  if (configured !== undefined && configured.length > 0)
    return [path.resolve(configured)]
  const executableFolder = path.dirname(process.execPath)
  const source = yield* packageRoot
  return [
    path.join(executableFolder, "..", "share", "visor"),
    path.join(executableFolder, "share", "visor"),
    ...(source === undefined ? [] : [source]),
  ]
})

export const visorAssetsRoot = Effect.gen(function* () {
  const fs = yield* FileSystem.FileSystem
  const path = yield* Path.Path
  const candidates = yield* assetRootCandidates
  for (const candidate of candidates)
    if (
      yield* fs
        .exists(path.join(candidate, "images", UBUNTU_RECIPE, "pins.json"))
        .pipe(Effect.orElseSucceed(() => false))
    )
      return path.normalize(candidate)
  return yield* Effect.fail(
    assetError(
      `visor could not find its images folder: set VISOR_ASSETS, or put share/visor beside the visor command (looked in ${candidates.join(", ")}).`,
    ),
  )
})

export const appleToolPath = (program: string, environmentName?: string) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const configured =
      environmentName === undefined ? undefined : process.env[environmentName]
    if (configured !== undefined && configured.length > 0)
      return path.resolve(configured)
    const candidates = (yield* assetRootCandidates).flatMap((root) => [
      path.join(root, "apple", program),
      path.join(root, ".build", "apple", "release", program),
    ])
    for (const candidate of candidates)
      if (yield* fs.exists(candidate).pipe(Effect.orElseSucceed(() => false)))
        return candidate
    return (compiled ? candidates.at(0) : candidates.at(-1)) ?? program
  })

export const appleHelperPath = (program: string) =>
  appleToolPath(program, "VISOR_APPLE_HELPER")

const recipeFolder = Effect.gen(function* () {
  const path = yield* Path.Path
  return path.join(yield* visorAssetsRoot, "images", UBUNTU_RECIPE)
})

export const readUbuntuPins = Effect.gen(function* () {
  const fs = yield* FileSystem.FileSystem
  const path = yield* Path.Path
  const file = path.join(yield* recipeFolder, "pins.json")
  const text = yield* fs
    .readFileString(file)
    .pipe(
      Effect.mapError((cause) =>
        assetError(`visor could not read the image pins ${file}.`, cause),
      ),
    )
  return yield* decodePins(text).pipe(
    Effect.mapError((cause) =>
      assetError(`The image pins ${file} are not in visor's shape.`, cause),
    ),
  )
})

const tail = <E>(stream: Stream.Stream<Uint8Array, E>) =>
  stream.pipe(
    Stream.decodeText(),
    Stream.runFold(
      () => "",
      (kept, chunk) => (kept + chunk).slice(-COMMAND_TAIL_BYTES),
    ),
    Effect.orElseSucceed(() => ""),
  )

export const runHostCommand = (input: {
  readonly executable: string
  readonly arguments: ReadonlyArray<string>
  readonly cwd?: string
  readonly environment?: Readonly<Record<string, string>>
  readonly what: string
}) =>
  Effect.scoped(
    Effect.gen(function* () {
      const spawner = yield* ChildProcessSpawner.ChildProcessSpawner
      const env = { ...(yield* hostProcessEnvironment), ...input.environment }
      const handle = yield* spawner
        .spawn(
          ChildProcess.make(input.executable, input.arguments, {
            ...(input.cwd === undefined ? {} : { cwd: input.cwd }),
            env,
            extendEnv: false,
            stdin: "ignore",
            stdout: "pipe",
            stderr: "pipe",
          }),
        )
        .pipe(
          Effect.mapError((cause) =>
            assetError(
              `visor could not start ${input.executable} to ${input.what}.`,
              cause,
            ),
          ),
        )
      const [stdout, stderr, exitCode] = yield* Effect.all(
        [tail(handle.stdout), tail(handle.stderr), handle.exitCode],
        { concurrency: "unbounded" },
      ).pipe(
        Effect.mapError((cause) =>
          assetError(`${input.executable} failed to ${input.what}.`, cause),
        ),
      )
      if (Number(exitCode) !== 0)
        return yield* Effect.fail(
          assetError(
            `${input.executable} could not ${input.what} (exit ${String(exitCode)}): ${(stderr || stdout).trim()}`,
          ),
        )
      return { stdout, stderr }
    }),
  )

const GO_ARCHITECTURES = {
  arm64: "arm64",
  x64: "amd64",
} as const satisfies Record<Architecture, string>

const goSourceStamp = (source: string) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const files = (yield* fs.readDirectory(source, { recursive: true }))
      .filter(
        (name) =>
          (name.endsWith(".go") && !name.endsWith("_test.go")) ||
          path.basename(name) === "go.mod" ||
          path.basename(name) === "go.sum",
      )
      .toSorted()
    const hash = createHash("sha256")
    for (const name of files) {
      hash.update(`${name}\0`)
      hash.update(yield* fs.readFile(path.join(source, name)))
      hash.update("\0")
    }
    return `sha256:${hash.digest("hex")}`
  })

type GoProgram = {
  readonly name: string
  readonly sourceFolder: string
  readonly shippedFolder: string
  readonly buildFolder: string
  readonly target: string
}

const AGENT: GoProgram = {
  name: AGENT_PROGRAM,
  sourceFolder: "guest",
  shippedFolder: "agent",
  buildFolder: "agent",
  target: "./cmd/visor-agent",
}

const INIT: GoProgram = {
  name: INIT_PROGRAM,
  sourceFolder: "init",
  shippedFolder: "init",
  buildFolder: "init",
  target: ".",
}

export type GoOs = "linux" | "darwin"

const goBuildPath = (
  program: GoProgram,
  root: string,
  architecture: Architecture,
  os: GoOs = "linux",
) =>
  Effect.map(Path.Path, (path) =>
    path.join(
      root,
      ".build",
      program.buildFolder,
      `${program.name}-${os}-${architecture}`,
    ),
  )

const compileGo = (
  program: GoProgram,
  input: {
    readonly source: string
    readonly executable: string
    readonly architecture: Architecture
    readonly os?: GoOs
  },
) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const os = input.os ?? "linux"
    const fail = (cause: { readonly message: string }) =>
      assetError(
        `visor could not build ${program.name}: ${cause.message}`,
        cause,
      )
    yield* fs
      .makeDirectory(path.dirname(input.executable), {
        recursive: true,
        mode: 0o700,
      })
      .pipe(Effect.mapError(fail))
    const inherited: Record<string, string> = {}
    for (const name of AGENT_ENVIRONMENT_NAMES) {
      const value = process.env[name]
      if (value !== undefined) inherited[name] = value
    }
    const stamp = yield* goSourceStamp(input.source).pipe(Effect.mapError(fail))
    yield* runHostCommand({
      executable: "go",
      arguments: [
        "build",
        "-trimpath",
        "-buildvcs=false",
        "-ldflags=-s -w",
        "-o",
        `${input.executable}.partial`,
        program.target,
      ],
      cwd: input.source,
      environment: {
        ...inherited,
        GOOS: os,
        GOARCH: GO_ARCHITECTURES[input.architecture],
        CGO_ENABLED: "0",
        GOTOOLCHAIN: VISOR_GO_TOOLCHAIN,
        GOFLAGS: "-mod=mod",
      },
      what: `build ${program.name} for ${os}-${input.architecture}`,
    })
    yield* fs
      .rename(`${input.executable}.partial`, input.executable)
      .pipe(Effect.mapError(fail))
    yield* fs.chmod(input.executable, 0o755).pipe(Effect.mapError(fail))
    yield* fs
      .writeFileString(`${input.executable}.stamp`, stamp)
      .pipe(Effect.mapError(fail))
    return input.executable
  })

const buildGo = (
  program: GoProgram,
  input: {
    readonly home: string
    readonly architecture: Architecture
    readonly os?: GoOs
  },
) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const os = input.os ?? "linux"
    const root = yield* visorAssetsRoot
    const present = (file: string) =>
      fs.exists(file).pipe(Effect.orElseSucceed(() => false))
    const shipped = path.join(
      root,
      program.shippedFolder,
      `${program.name}-${os}-${input.architecture}`,
    )
    if (yield* present(shipped)) return shipped
    const source = path.join(root, program.sourceFolder)
    const built = yield* goBuildPath(program, root, input.architecture, os)
    if ((yield* present(built)) && (yield* present(`${built}.stamp`))) {
      const recorded = yield* fs
        .readFileString(`${built}.stamp`)
        .pipe(Effect.orElseSucceed(() => ""))
      const current = yield* goSourceStamp(source).pipe(
        Effect.orElseSucceed(() => ""),
      )
      if (recorded.length > 0 && recorded === current) return built
    }
    return yield* compileGo(program, {
      source,
      executable: path.join(
        input.home,
        program.buildFolder,
        `${os}-${input.architecture}`,
        program.name,
      ),
      architecture: input.architecture,
      os,
    })
  })

export const agentBuildPath = (
  root: string,
  architecture: Architecture,
  os: GoOs = "linux",
) => goBuildPath(AGENT, root, architecture, os)

export const initBuildPath = (root: string, architecture: Architecture) =>
  goBuildPath(INIT, root, architecture)

export const compileAgent = (input: {
  readonly source: string
  readonly executable: string
  readonly architecture: Architecture
  readonly os?: GoOs
}) => compileGo(AGENT, input)

export const compileInit = (input: {
  readonly source: string
  readonly executable: string
  readonly architecture: Architecture
}) => compileGo(INIT, input)

export const buildAgent = (input: {
  readonly home: string
  readonly architecture: Architecture
  readonly os?: GoOs
}) => buildGo(AGENT, input)

export const buildInit = (input: {
  readonly home: string
  readonly architecture: Architecture
}) => buildGo(INIT, input)

const KernelManifestSchema = Schema.Struct({
  target: Schema.String,
  release: Schema.String,
  output: Schema.Struct({
    file: Schema.String.check(
      Schema.isPattern(/^[a-f0-9]{64}\.(?:Image|vmlinux)$/u),
    ),
    sha256: Schema.String.check(Schema.isPattern(/^[a-f0-9]{64}$/u)),
    bytes: Schema.Int.check(Schema.isGreaterThan(0)),
  }),
})

const decodeKernelManifest = Schema.decodeUnknownEffect(
  Schema.fromJsonString(KernelManifestSchema),
)

export type VisorKernel = {
  readonly target: string
  readonly path: string
  readonly sha256: string
  readonly bytes: number
  readonly release: string
}

type KernelInput = {
  readonly hypervisor: Hypervisor
  readonly architecture: Architecture
}

const kernelTarget = (input: KernelInput) => {
  const target = visorKernelTarget(input)
  return target === undefined
    ? Effect.fail(
        visorError({
          code: "validation_failed",
          message: `visor has no ${input.architecture} kernel for ${input.hypervisor === "apple" ? "Apple Virtualization" : "Firecracker"}.`,
        }),
      )
    : Effect.succeed(target)
}

export const visorKernelPin = (input: KernelInput) =>
  Effect.gen(function* () {
    const target = yield* kernelTarget(input)
    const pin = pinnedVisorKernel(input)
    if (pin === undefined)
      return yield* Effect.fail(
        assetError(`visor's kernel/pins.json pins no ${target} kernel.`),
      )
    return pin
  })

export const visorKernel = (input: KernelInput) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const target = yield* kernelTarget(input)
    const root = yield* visorAssetsRoot
    const pinned = VISOR_KERNEL_PINS.outputs[target]
    const candidates = [
      path.join(root, "kernel", target),
      path.join(root, ".build", "kernel", target),
    ]
    for (const folder of candidates) {
      const manifestFile = path.join(folder, "manifest.json")
      if (
        !(yield* fs
          .exists(manifestFile)
          .pipe(Effect.orElseSucceed(() => false)))
      )
        continue
      const manifest = yield* fs.readFileString(manifestFile).pipe(
        Effect.flatMap(decodeKernelManifest),
        Effect.mapError((cause) =>
          assetError(
            `visor's kernel manifest ${manifestFile} is not in visor's shape.`,
            cause,
          ),
        ),
      )
      const file = path.join(folder, manifest.output.file)
      const observed = yield* digestFile({ path: file }).pipe(
        Effect.mapError((cause) =>
          assetError(`visor could not read its kernel ${file}.`, cause),
        ),
      )
      if (
        manifest.target !== target ||
        observed.digest !== `sha256:${manifest.output.sha256}` ||
        observed.bytes !== manifest.output.bytes
      )
        return yield* Effect.fail(
          assetError(
            `visor's kernel ${file} does not match its manifest; build it again with bun run --cwd packages/visor build:kernel -- --target ${target}.`,
          ),
        )
      if (
        pinned !== undefined &&
        (observed.digest !== `sha256:${pinned.sha256}` ||
          observed.bytes !== pinned.bytes)
      )
        return yield* Effect.fail(
          assetError(
            `visor's kernel ${file} is not the sha256:${pinned.sha256} kernel/pins.json pins; build it again with bun run --cwd packages/visor build:kernel -- --target ${target}.`,
          ),
        )
      const kernel: VisorKernel = {
        target,
        path: file,
        sha256: observed.digest,
        bytes: observed.bytes,
        release: manifest.release,
      }
      return kernel
    }
    return yield* Effect.fail(
      assetError(
        `visor's ${target} kernel is not built: run bun run --cwd packages/visor build:kernel -- --target ${target} (looked in ${candidates.join(", ")}).`,
      ),
    )
  })
