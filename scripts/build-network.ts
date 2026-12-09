import { BunRuntime, BunServices } from "@effect/platform-bun"
import { Data, Effect, FileSystem, Path } from "effect"
import { ChildProcess, ChildProcessSpawner } from "effect/process"
import {
  VM_NETWORK_PROGRAM,
  VM_NETWORK_TARGETS,
  vmNetworkBuildFolder,
} from "#visor/network/program"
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
  "DEVELOPER_DIR",
  "SDKROOT",
] as const

class NetworkBuildFailed extends Data.TaggedError("NetworkBuildFailed")<{
  readonly message: string
}> {}

const passedEnvironment = (): Record<string, string> =>
  Object.fromEntries(
    PASSED_ENVIRONMENT_NAMES.flatMap((name) => {
      const value = process.env[name]
      return value === undefined ? [] : [[name, value]]
    }),
  )

const build = Effect.gen(function* () {
  const fs = yield* FileSystem.FileSystem
  const path = yield* Path.Path
  const spawner = yield* ChildProcessSpawner.ChildProcessSpawner
  const root = path.resolve(import.meta.dir, "..")
  const source = path.join(root, "network")
  const files = (yield* fs.readDirectory(source))
    .filter(
      (name) =>
        (name.endsWith(".go") && !name.endsWith("_test.go")) ||
        name === "go.mod" ||
        name === "go.sum",
    )
    .toSorted()
  const inputs = yield* Effect.forEach(files, (name) =>
    fs.readFileString(path.join(source, name)),
  )
  const environment = passedEnvironment()
  const stamp = JSON.stringify({
    toolchain: VISOR_GO_TOOLCHAIN,
    files,
    inputs,
  })
  for (const target of VM_NETWORK_TARGETS) {
    const folder = yield* vmNetworkBuildFolder(root, target)
    yield* fs.makeDirectory(folder, { recursive: true })
    const executable = path.join(folder, VM_NETWORK_PROGRAM)
    const receipt = path.join(folder, "build.json")
    const cached =
      (yield* fs.exists(executable)) &&
      (yield* fs.exists(receipt)) &&
      (yield* fs.readFileString(receipt)) === stamp
    if (cached) continue
    const code = yield* spawner.exitCode(
      ChildProcess.make(
        "go",
        [
          "build",
          "-trimpath",
          "-buildvcs=false",
          "-ldflags=-s -w",
          "-o",
          `${executable}.partial`,
          ".",
        ],
        {
          cwd: source,
          env: {
            ...environment,
            GOOS: target.platform,
            GOARCH: target.goArchitecture,
            CGO_ENABLED: "0",
            GOTOOLCHAIN: VISOR_GO_TOOLCHAIN,
          },
          extendEnv: false,
          stdin: "ignore",
          stdout: "ignore",
          stderr: "inherit",
        },
      ),
    )
    if (code !== 0)
      return yield* new NetworkBuildFailed({
        message: `Building ${VM_NETWORK_PROGRAM} failed for ${target.platform}-${target.architecture}.`,
      })
    yield* fs.rename(`${executable}.partial`, executable)
    yield* fs.chmod(executable, 0o755)
    yield* fs.writeFileString(receipt, stamp)
  }
  const helperFolder = path.join(root, ".build", "apple", "release")
  if (process.platform === "darwin" && (yield* fs.exists(helperFolder))) {
    const darwin = path.join(
      yield* vmNetworkBuildFolder(root, {
        platform: "darwin",
        architecture: "arm64",
      }),
      VM_NETWORK_PROGRAM,
    )
    const beside = path.join(helperFolder, VM_NETWORK_PROGRAM)
    yield* fs.copyFile(darwin, `${beside}.partial`)
    yield* fs.chmod(`${beside}.partial`, 0o755)
    yield* fs.rename(`${beside}.partial`, beside)
  }
  return yield* Effect.void
})

build.pipe(Effect.provide(BunServices.layer), BunRuntime.runMain)
