import { Effect, Schema } from "effect"
import {
  type AppleVirtualizationSha256Digest,
  AppleVirtualizationSha256DigestSchema,
  digestJson,
  digestText,
} from "#visor/apple/digest"

const VIRTUALIZATION_GUEST_PROFILE_SCHEMA_VERSION =
  "visor-apple-guest-profile.v1" as const

export const APPLE_VIRTUALIZATION_LINUX_PROFILE_ID =
  "apple-virtualization-linux-aarch64"
export const APPLE_VIRTUALIZATION_MACOS_PROFILE_ID =
  "apple-virtualization-macos-arm64"
export const APPLE_VIRTUALIZATION_HOST_OS_FLOOR = { major: 14, minor: 0 }
export const APPLE_VIRTUALIZATION_EXEC_SERVER_PORT = 10_241
export const APPLE_VIRTUALIZATION_GUEST_CONTEXT_ID = 3

export const AppleVirtualizationGuestPlatformSchema = Schema.Literals([
  "linux",
  "macos",
])

export type AppleVirtualizationGuestPlatform = Schema.Schema.Type<
  typeof AppleVirtualizationGuestPlatformSchema
>

export const AppleVirtualizationProfileIdSchema = Schema.Literals([
  APPLE_VIRTUALIZATION_LINUX_PROFILE_ID,
  APPLE_VIRTUALIZATION_MACOS_PROFILE_ID,
])

export const AppleVirtualizationGuestProfileDescriptorSchema = Schema.Struct({
  schemaVersion: Schema.Literal(VIRTUALIZATION_GUEST_PROFILE_SCHEMA_VERSION),
  profileId: AppleVirtualizationProfileIdSchema,
  guestPlatform: AppleVirtualizationGuestPlatformSchema,
  architecture: Schema.Literal("aarch64"),
  templateKind: Schema.Literals(["linux_kernel_disk", "macos_restored_disk"]),
  execServerTransport: Schema.Literal("virtio_socket"),
  hostOsFloor: Schema.Literal("14.0"),
})

export type AppleVirtualizationGuestProfileDescriptor = Schema.Schema.Type<
  typeof AppleVirtualizationGuestProfileDescriptorSchema
>

export const appleVirtualizationLinuxGuestProfile: AppleVirtualizationGuestProfileDescriptor =
  {
    schemaVersion: VIRTUALIZATION_GUEST_PROFILE_SCHEMA_VERSION,
    profileId: APPLE_VIRTUALIZATION_LINUX_PROFILE_ID,
    guestPlatform: "linux",
    architecture: "aarch64",
    templateKind: "linux_kernel_disk",
    execServerTransport: "virtio_socket",
    hostOsFloor: "14.0",
  }

export const appleVirtualizationMacosGuestProfile: AppleVirtualizationGuestProfileDescriptor =
  {
    schemaVersion: VIRTUALIZATION_GUEST_PROFILE_SCHEMA_VERSION,
    profileId: APPLE_VIRTUALIZATION_MACOS_PROFILE_ID,
    guestPlatform: "macos",
    architecture: "aarch64",
    templateKind: "macos_restored_disk",
    execServerTransport: "virtio_socket",
    hostOsFloor: "14.0",
  }

export const appleVirtualizationGuestProfiles: ReadonlyArray<AppleVirtualizationGuestProfileDescriptor> =
  [appleVirtualizationLinuxGuestProfile, appleVirtualizationMacosGuestProfile]

export const appleVirtualizationGuestProfile = (
  platform: AppleVirtualizationGuestPlatform,
) =>
  platform === "macos"
    ? appleVirtualizationMacosGuestProfile
    : appleVirtualizationLinuxGuestProfile

export type AppleVirtualizationPlatformArtifactDigests = {
  readonly hardwareModelDigest: AppleVirtualizationSha256Digest
  readonly auxiliaryStorageDigest: AppleVirtualizationSha256Digest
}

export const APPLE_VIRTUALIZATION_VISOR_GENERIC_PLATFORM_LABEL =
  "visor.apple.generic-platform"

export const linuxGuestPlatformArtifactDigests = (
  genericPlatformLabel: string,
): Effect.Effect<AppleVirtualizationPlatformArtifactDigests> =>
  Effect.all({
    hardwareModelDigest: digestText(`${genericPlatformLabel}.hardware-model`),
    auxiliaryStorageDigest: digestText(
      `${genericPlatformLabel}.no-auxiliary-storage`,
    ),
  })

export const AppleVirtualizationRestoreCompatibilityInputSchema = Schema.Struct(
  {
    providerId: Schema.String,
    profileId: AppleVirtualizationProfileIdSchema,
    templateSealFingerprint: AppleVirtualizationSha256DigestSchema,
    helperArtifactDigest: AppleVirtualizationSha256DigestSchema,
    hostOsProductVersion: Schema.String,
    hostChipBrand: Schema.String,
    cpuCount: Schema.Int,
    memoryBytes: Schema.Int,
    writableDiskBytes: Schema.Int,
  },
)

export const APPLE_VIRTUALIZATION_BASELINE_NETWORK_MODE = "none"

export type AppleVirtualizationRestoreCompatibilityInput = Schema.Schema.Type<
  typeof AppleVirtualizationRestoreCompatibilityInputSchema
>

export function appleVirtualizationRestoreCompatibilityFingerprint(
  input: AppleVirtualizationRestoreCompatibilityInput,
) {
  return digestJson({
    schemaVersion: "visor-apple-restore-compatibility.v1",
    providerId: input.providerId,
    profileId: input.profileId,
    templateSealFingerprint: input.templateSealFingerprint,
    helperArtifactDigest: input.helperArtifactDigest,
    hostOsProductVersion: input.hostOsProductVersion,
    hostChipBrand: input.hostChipBrand,
    cpuCount: input.cpuCount,
    memoryBytes: input.memoryBytes,
    writableDiskBytes: input.writableDiskBytes,
    networkMode: APPLE_VIRTUALIZATION_BASELINE_NETWORK_MODE,
  })
}
