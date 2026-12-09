import { Effect, FileSystem, Option, Schema } from "effect"

const FirecrackerRuntimeArchitectureSchema = Schema.Literals(["arm64", "x64"])

const FIRECRACKER_KVM_DEVICE_PATH = "/dev/kvm"

export const FIRECRACKER_HOST_UNSUPPORTED =
  "Managed Firecracker requires a Linux ARM64 or x86_64 KVM host."

const FIRECRACKER_HOST_WITHOUT_KVM =
  "This computer has no KVM (/dev/kvm), which Firecracker needs to run its microVMs."

export const firecrackerHostSupported = (
  platform: string,
  architecture: string,
) =>
  platform === "linux" &&
  Schema.is(FirecrackerRuntimeArchitectureSchema)(architecture)

export const firecrackerHostRefusal = Effect.gen(function* () {
  if (!firecrackerHostSupported(process.platform, process.arch))
    return Option.some(FIRECRACKER_HOST_UNSUPPORTED)
  const fs = yield* FileSystem.FileSystem
  const device = yield* fs.stat(FIRECRACKER_KVM_DEVICE_PATH).pipe(Effect.option)
  return Option.isSome(device) && device.value.type === "CharacterDevice"
    ? Option.none<string>()
    : Option.some(FIRECRACKER_HOST_WITHOUT_KVM)
})
