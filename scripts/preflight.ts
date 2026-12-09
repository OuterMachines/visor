import { BunRuntime, BunServices } from "@effect/platform-bun"
import { Clock, Data, Effect, Path } from "effect"
import { ChildProcess, ChildProcessSpawner } from "effect/process"
import { parseArgs } from "node:util"

const USAGE = "Usage: bun run preflight [-- --scenarios]"

const PASSED_ENVIRONMENT_NAMES = [
  "PATH",
  "HOME",
  "TMPDIR",
  "TMP",
  "TEMP",
  "LANG",
  "LC_ALL",
  "USER",
  "LOGNAME",
  "SHELL",
  "TERM",
  "TZ",
  "XDG_CACHE_HOME",
  "XDG_DATA_HOME",
  "GOPATH",
  "GOMODCACHE",
  "GOCACHE",
  "GOFLAGS",
  "GOPROXY",
  "DEVELOPER_DIR",
  "SDKROOT",
  "VISOR_HOME",
  "VISOR_SCENARIO_ROOT",
  "VISOR_SCENARIO_BIN",
  "VISOR_SCENARIO_IMAGE_INPUTS",
  "VISOR_SCENARIO_OCI_CACHE",
  "DOCKER_HOST",
  "DOCKER_CONTEXT",
  "DOCKER_CONFIG",
] as const

const GUEST_TARGETS = [
  { os: "linux", arch: "arm64" },
  { os: "linux", arch: "amd64" },
  { os: "darwin", arch: "arm64" },
] as const

const INIT_TARGETS = [
  { os: "linux", arch: "arm64" },
  { os: "linux", arch: "amd64" },
] as const

const KERNEL_TARGET =
  process.platform === "darwin"
    ? "apple-arm64"
    : process.arch === "arm64"
      ? "firecracker-arm64"
      : "firecracker-x86_64"

const BROKER_ARCHITECTURES = ["arm64", "x64"] as const

class PreflightStepFailed extends Data.TaggedError("PreflightStepFailed")<{
  readonly message: string
}> {}

const passedEnvironment = (): Record<string, string> =>
  Object.fromEntries(
    PASSED_ENVIRONMENT_NAMES.flatMap((name) => {
      const value = process.env[name]
      return value === undefined ? [] : [[name, value]]
    }),
  )

const program = Effect.gen(function* () {
  const path = yield* Path.Path
  const spawner = yield* ChildProcessSpawner.ChildProcessSpawner
  const root = path.resolve(import.meta.dir, "..")
  const parsed = yield* Effect.try({
    try: () =>
      parseArgs({
        args: process.argv.slice(2).filter((argument) => argument !== "--"),
        options: { scenarios: { type: "boolean" } },
      }),
    catch: (cause) =>
      new PreflightStepFailed({
        message: `${cause instanceof Error ? cause.message : String(cause)}\n${USAGE}`,
      }),
  })
  const environment = passedEnvironment()
  const step = (
    title: string,
    command: string,
    args: ReadonlyArray<string>,
    options: {
      readonly cwd?: string
      readonly env?: Readonly<Record<string, string>>
      readonly hint?: string
    } = {},
  ) =>
    Effect.gen(function* () {
      const startedAt = yield* Clock.currentTimeMillis
      yield* Effect.log(`${title}…`)
      const code = yield* spawner.exitCode(
        ChildProcess.make(command, args, {
          cwd: options.cwd ?? root,
          env: { ...environment, ...options.env },
          extendEnv: false,
          stdin: "ignore",
          stdout: "inherit",
          stderr: "inherit",
        }),
      )
      if (code !== 0)
        return yield* new PreflightStepFailed({
          message: `${title} failed with exit code ${String(code)}.${options.hint === undefined ? "" : ` ${options.hint}`}`,
        })
      return yield* Effect.log(
        `${title}: done in ${String(((yield* Clock.currentTimeMillis) - startedAt) / 1000)} s.`,
      )
    })
  yield* step("Checking visor's boundary", "bun", ["run", "check:boundary"])
  yield* step("Typechecking visor", "bun", ["run", "typecheck"])
  yield* step("Building visor's library", "bun", ["run", "build"])
  for (const target of GUEST_TARGETS)
    yield* step(
      `Building the guest agent for ${target.os}-${target.arch}`,
      "go",
      ["build", "-trimpath", "-buildvcs=false", "./..."],
      {
        cwd: path.join(root, "guest"),
        env: { GOOS: target.os, GOARCH: target.arch, CGO_ENABLED: "0" },
      },
    )
  for (const target of INIT_TARGETS)
    yield* step(
      `Vetting visor-init for ${target.os}-${target.arch}`,
      "go",
      ["vet", "./..."],
      {
        cwd: path.join(root, "init"),
        env: { GOOS: target.os, GOARCH: target.arch, CGO_ENABLED: "0" },
      },
    )
  yield* step("Building visor-init for linux arm64 and x64", "bun", [
    "run",
    "build:init",
  ])
  yield* step(
    `Building visor's ${KERNEL_TARGET} kernel`,
    "bun",
    ["run", "build:kernel", "--target", KERNEL_TARGET],
    {
      hint: `The kernel builds in Docker as linux/arm64. Where Docker is unreachable or cannot run linux/arm64 (an x86_64 host without arm64 emulation), build it on a host that can (bun run build:kernel -- --target ${KERNEL_TARGET}), copy that host's .build/kernel/${KERNEL_TARGET} folder to .build/kernel/${KERNEL_TARGET} here and run the preflight again: a kernel at its pinned sha256 is taken as it is.`,
    },
  )
  yield* step("Building the network card", "bun", ["run", "build:network"])
  for (const architecture of BROKER_ARCHITECTURES)
    yield* step(
      `Building the Firecracker broker for linux-${architecture}`,
      "bun",
      [
        "run",
        "build:firecracker-broker",
        "--architecture",
        architecture,
        "--output",
        path.join(
          root,
          ".build",
          "preflight",
          `visor-firecracker-broker-linux-${architecture}`,
        ),
      ],
    )
  if (process.platform === "darwin") {
    yield* step("Building the Apple helper and macOS template builder", "bun", [
      "run",
      "build:apple",
    ])
    yield* step("Signing the Apple helper ad hoc", "bun", ["run", "sign:apple"])
  } else {
    yield* Effect.log(
      "The Apple helper builds only on macOS; run the preflight on a Mac too.",
    )
    yield* step(
      "Building visor's Firecracker release (agent, network card, broker, worker)",
      "bun",
      ["run", "build:firecracker"],
    )
  }
  if (parsed.values.scenarios === true)
    yield* step("Running visor's scenarios", "bun", ["run", "scenarios"])
  return yield* Effect.log(
    parsed.values.scenarios === true
      ? "visor builds and its scenarios pass."
      : "visor builds; pass --scenarios to run its scenarios too.",
  )
})

program.pipe(Effect.provide(BunServices.layer), BunRuntime.runMain)
