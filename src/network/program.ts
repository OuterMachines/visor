import { Effect, Path } from "effect"

export const VM_NETWORK_PROGRAM = "visor-network"

export type VmNetworkTarget = {
  readonly platform: "darwin" | "linux"
  readonly architecture: "arm64" | "x64"
  readonly goArchitecture: "arm64" | "amd64"
}

export const VM_NETWORK_TARGETS: ReadonlyArray<VmNetworkTarget> = [
  { platform: "darwin", architecture: "arm64", goArchitecture: "arm64" },
  { platform: "linux", architecture: "arm64", goArchitecture: "arm64" },
  { platform: "linux", architecture: "x64", goArchitecture: "amd64" },
]

export const vmNetworkBuildFolder = (
  packageRoot: string,
  target: Pick<VmNetworkTarget, "platform" | "architecture">,
) =>
  Effect.map(Path.Path, (path) =>
    path.join(
      packageRoot,
      ".build",
      `${VM_NETWORK_PROGRAM}-${target.platform}-${target.architecture}`,
    ),
  )

export const vmNetworkProgramPath = (
  target: Pick<VmNetworkTarget, "platform" | "architecture">,
) =>
  Effect.gen(function* () {
    const path = yield* Path.Path
    const folder = yield* vmNetworkBuildFolder(
      path.resolve(import.meta.dir, "..", ".."),
      target,
    )
    return path.join(folder, VM_NETWORK_PROGRAM)
  })
