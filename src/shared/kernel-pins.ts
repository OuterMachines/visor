import { Schema } from "effect"
import pins from "#visor/kernel-pins" with { type: "json" }

const KERNEL_TARGETS = {
  apple: { arm64: "apple-arm64", x64: undefined },
  firecracker: { arm64: "firecracker-arm64", x64: "firecracker-x86_64" },
} as const

export type KernelHypervisor = keyof typeof KERNEL_TARGETS
export type KernelArchitecture = "arm64" | "x64"

const Sha256Hex = Schema.String.check(Schema.isPattern(/^[a-f0-9]{64}$/u))

const KernelPinsSchema = Schema.Struct({
  kernel: Schema.Struct({
    version: Schema.String,
    url: Schema.String,
    sha256: Sha256Hex,
    bytes: Schema.Int,
  }),
  outputs: Schema.Record(
    Schema.String,
    Schema.Struct({ sha256: Sha256Hex, bytes: Schema.Int }),
  ),
})

export const VISOR_KERNEL_PINS =
  Schema.decodeUnknownSync(KernelPinsSchema)(pins)

export const visorKernelTarget = (input: {
  readonly hypervisor: KernelHypervisor
  readonly architecture: KernelArchitecture
}): string | undefined => KERNEL_TARGETS[input.hypervisor][input.architecture]

export type PinnedVisorKernel = {
  readonly target: string
  readonly sha256: string
  readonly bytes: number
  readonly version: string
}

export const pinnedVisorKernel = (input: {
  readonly hypervisor: KernelHypervisor
  readonly architecture: KernelArchitecture
}): PinnedVisorKernel | undefined => {
  const target = visorKernelTarget(input)
  const pinned =
    target === undefined ? undefined : VISOR_KERNEL_PINS.outputs[target]
  return target === undefined || pinned === undefined
    ? undefined
    : {
        target,
        sha256: `sha256:${pinned.sha256}`,
        bytes: pinned.bytes,
        version: VISOR_KERNEL_PINS.kernel.version,
      }
}
