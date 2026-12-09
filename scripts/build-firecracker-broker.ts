import { BunRuntime, BunServices } from "@effect/platform-bun"
import { Data, Effect, FileSystem, Path, Schema } from "effect"
import { ChildProcess, ChildProcessSpawner } from "effect/process"
import { VISOR_GO_TOOLCHAIN } from "#visor/shared/go-toolchain"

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
  "TZ",
  "XDG_CACHE_HOME",
] as const

const ArgumentsSchema = Schema.Tuple([
  Schema.Literal("--architecture"),
  Schema.Literals(["arm64", "x64"]),
  Schema.Literal("--output"),
  Schema.String,
])

class BrokerBuildFailed extends Data.TaggedError("BrokerBuildFailed")<{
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
  const fs = yield* FileSystem.FileSystem
  const path = yield* Path.Path
  const spawner = yield* ChildProcessSpawner.ChildProcessSpawner
  const [, architecture, , output] = yield* Schema.decodeUnknownEffect(
    ArgumentsSchema,
  )(process.argv.slice(2)).pipe(
    Effect.mapError(
      () =>
        new BrokerBuildFailed({
          message:
            "usage: build:firecracker-broker --architecture <arm64|x64> --output <file>",
        }),
    ),
  )
  const target = path.resolve(output)
  yield* fs.makeDirectory(path.dirname(target), { recursive: true })
  const code = yield* spawner.exitCode(
    ChildProcess.make(
      "go",
      ["build", "-trimpath", "-buildvcs=false", "-o", target, "."],
      {
        cwd: path.resolve(import.meta.dir, "..", "firecracker", "broker"),
        env: {
          ...passedEnvironment(),
          GOENV: "off",
          GO111MODULE: "on",
          GOTOOLCHAIN: VISOR_GO_TOOLCHAIN,
          GOOS: "linux",
          GOARCH: architecture === "x64" ? "amd64" : "arm64",
          CGO_ENABLED: "0",
        },
        extendEnv: false,
        stdin: "ignore",
        stdout: "inherit",
        stderr: "inherit",
      },
    ),
  )
  if (code !== 0)
    return yield* new BrokerBuildFailed({
      message: `Building the Firecracker broker for ${architecture} failed with exit code ${String(code)}.`,
    })
  return yield* Effect.void
})

program.pipe(Effect.provide(BunServices.layer), BunRuntime.runMain)
