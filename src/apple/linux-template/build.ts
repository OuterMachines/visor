import { createHash } from "node:crypto"
import { gunzipSync } from "node:zlib"
import { Effect } from "effect"
import { canonicalJson, digestText } from "#visor/apple/digest"
import type { AppleVirtualizationJsonValue } from "#visor/apple/digest"
import {
  APPLE_LINUX_BUILD_IMAGE,
  APPLE_LINUX_UBUNTU_SNAPSHOT,
  APPLE_LINUX_UBUNTU_CODENAME,
  APPLE_LINUX_UBUNTU_COMPONENTS,
  APPLE_LINUX_UBUNTU_ROOT,
  APPLE_LINUX_UBUNTU_SUITES,
  AppleLinuxBuildInputsError,
  type AppleLinuxBuildInputs,
  appleLinuxDebianPackageName,
  verifyAppleLinuxBuildInputs,
} from "#visor/apple/linux-template/inputs"
import type {
  AppleVirtualizationTemplateArtifact,
  AppleVirtualizationTemplateDraft,
  AppleVirtualizationTemplateLabels,
} from "#visor/apple/template"
import { VIRTUALIZATION_TEMPLATE_SCHEMA_VERSION } from "#visor/apple/template"

export const VIRTUALIZATION_TEMPLATE_BASE_SCHEMA_VERSION =
  "visor-apple-template-base.v1" as const

export const APPLE_LINUX_TEMPLATE_ROOTFS_BYTES = 8 * 1_024 * 1_024 * 1_024

export const APPLE_LINUX_TEMPLATE_BASE_PACKAGES = [
  "apt",
  "bash",
  "ca-certificates",
  "kmod",
  "iproute2",
  "linux-image-virtual",
] as const

export const APPLE_LINUX_TEMPLATE_INPUTS_ROOT = "/inputs"
export const APPLE_LINUX_TEMPLATE_ROOTFS = "/rootfs"

export const APPLE_LINUX_BUILDER_PACKAGES = [
  "mmdebstrap",
  "e2fsprogs",
  "xz-utils",
] as const

export const APPLE_LINUX_TEMPLATE_EXCLUDED_PACKAGES = [
  "systemd-sysv",
  "snapd",
  "docker.io",
  "tailscale",
  "nginx",
  "mitmproxy",
  "ubuntu-server",
  "ubuntu-standard",
  "unminimize",
] as const

export const APPLE_LINUX_TEMPLATE_KERNEL_MODULES = [
  "vmw_vsock_virtio_transport",
  "overlay",
  "virtiofs",
  "autofs4",
  "virtio_net",
] as const

export const APPLE_LINUX_GUEST_NAME = "visor"

const KEYRING = "/usr/share/keyrings/ubuntu-archive-keyring.gpg"
const INPUTS = APPLE_LINUX_TEMPLATE_INPUTS_ROOT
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

export const APPLE_LINUX_TEMPLATE_SOURCE_DATE_EPOCH =
  Date.parse(
    APPLE_LINUX_UBUNTU_SNAPSHOT.replace(
      /^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$/u,
      "$1-$2-$3T$4:$5:$6Z",
    ),
  ) / 1000

const APPLE_LINUX_TEMPLATE_INODE_TIMES_SCRIPT = [
  'dumpe2fs /out/base.img 2>/dev/null | awk -v epoch="$SOURCE_DATE_EPOCH" \'',
  "/^Inode count:/ { count = $3 }",
  '/Free inodes: / { sub(/.*Free inodes: /, ""); n = split($0, ranges, ", "); for (i = 1; i <= n; i++) { if (ranges[i] == "") continue; split(ranges[i], bounds, "-"); low = bounds[1]; high = bounds[2] == "" ? bounds[1] : bounds[2]; for (j = low; j <= high; j++) free[j] = 1 } }',
  'END { for (k = 1; k <= count; k++) if (!(k in free)) printf "sif <%d> ctime @%d\\n", k, epoch }\' > /tmp/inode-times',
  "test -s /tmp/inode-times",
  'E2FSPROGS_FAKE_TIME="$SOURCE_DATE_EPOCH" debugfs -w -f /tmp/inode-times /out/base.img >/dev/null 2>&1',
  "e2fsck -fn /out/base.img >/dev/null",
].join("\n")

const shellQuote = (value: string) => `'${value.replaceAll("'", "'\\''")}'`

const snapshotSource = (suite: string, scheme: "file" | "copy") =>
  `deb [signed-by=${KEYRING}] ${scheme}://${INPUTS}/${APPLE_LINUX_UBUNTU_ROOT} ${suite} ${APPLE_LINUX_UBUNTU_COMPONENTS.join(" ")}`

export const APPLE_LINUX_VISOR_INIT_KERNEL_COMMAND_LINE =
  "console=hvc0 root=/dev/vda rootfstype=ext4 rw quiet init=/sbin/visor-init visor.net=dhcp"

export type AppleLinuxTemplateRecipeInput = {
  readonly templateIdPrefix: string
  readonly extraPackages: ReadonlyArray<string>
  readonly imageCommands: ReadonlyArray<string>
  readonly fingerprintInputs: Readonly<
    Record<string, AppleVirtualizationJsonValue>
  >
  readonly labels: AppleVirtualizationTemplateLabels
  readonly guestName?: string
  readonly initSha256: string
}

export const appleLinuxTemplatePackages = (
  extraPackages: ReadonlyArray<string>,
) => [...APPLE_LINUX_TEMPLATE_BASE_PACKAGES, ...extraPackages]

const diskIdOf = (packages: ReadonlyArray<string>) => {
  const hex = createHash("sha256")
    .update(
      JSON.stringify({
        image: APPLE_LINUX_BUILD_IMAGE,
        snapshot: APPLE_LINUX_UBUNTU_SNAPSHOT,
        codename: APPLE_LINUX_UBUNTU_CODENAME,
        packages,
        rootfsBytes: APPLE_LINUX_TEMPLATE_ROOTFS_BYTES,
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

const initBuildSteps = (initSha256: string) => [
  "install -m 0755 /staging/visor-init /rootfs/sbin/visor-init",
  "cmp /staging/visor-init /rootfs/sbin/visor-init",
  `test "$(sha256sum /rootfs/sbin/visor-init | cut -d ' ' -f 1)" = ${initSha256.replace(/^sha256:/u, "")}`,
]

export const appleLinuxTemplateRecipe = (
  input: AppleLinuxTemplateRecipeInput,
) => {
  const packages = appleLinuxTemplatePackages(input.extraPackages)
  const diskId = diskIdOf(packages)
  const guestName = input.guestName ?? APPLE_LINUX_GUEST_NAME
  const kernelCommandLine = APPLE_LINUX_VISOR_INIT_KERNEL_COMMAND_LINE
  const buildScript = [
    "set -eu",
    "export DEBIAN_FRONTEND=noninteractive LC_ALL=C.UTF-8",
    `export SOURCE_DATE_EPOCH=${String(APPLE_LINUX_TEMPLATE_SOURCE_DATE_EPOCH)}`,
    `test -f ${KEYRING}`,
    "rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*",
    `printf '%s\\n' ${APPLE_LINUX_UBUNTU_SUITES.map((suite) => shellQuote(snapshotSource(suite, "file"))).join(" ")} > /etc/apt/sources.list.d/${guestName}-inputs.list`,
    `printf '%s\\n' ${APT_OPTIONS.map(shellQuote).join(" ")} > /etc/apt/apt.conf.d/99${guestName}-offline`,
    "apt-get -qq update",
    `apt-get -qq install -y ${APPLE_LINUX_BUILDER_PACKAGES.join(" ")} >/dev/null`,
    [
      "mmdebstrap --quiet --mode=root --variant=minbase --format=directory",
      ...APT_OPTIONS.map((option) => `--aptopt=${shellQuote(option)}`),
      ...DPKG_EXCLUDES.map((option) => `--dpkgopt=${shellQuote(option)}`),
      `--include=${packages.join(",")}`,
      `${APPLE_LINUX_UBUNTU_CODENAME} /rootfs`,
      ...APPLE_LINUX_UBUNTU_SUITES.map((suite) =>
        shellQuote(snapshotSource(suite, "copy")),
      ),
    ].join(" "),
    `chroot /rootfs dpkg-query -W ${packages.join(" ")} >/dev/null`,
    `for excluded in ${APPLE_LINUX_TEMPLATE_EXCLUDED_PACKAGES.join(" ")}; do if chroot /rootfs dpkg-query -W -f='\${db:Status-Abbrev}' "$excluded" 2>/dev/null | grep -q '^ii'; then echo "excluded package $excluded is installed" >&2; exit 1; fi; done`,
    "printf 'LANG=C.UTF-8\\n' > /rootfs/etc/default/locale",
    "chroot /rootfs locale -a | grep -qx C.utf8",
    "rm -f /rootfs/etc/apt/sources.list /rootfs/etc/apt/sources.list.d/* /rootfs/etc/apt/apt.conf.d/99mmdebstrap",
    `printf 'Types: deb\\nURIs: http://ports.ubuntu.com/ubuntu-ports/\\nSuites: ${APPLE_LINUX_UBUNTU_SUITES.join(" ")}\\nComponents: main restricted universe multiverse\\nSigned-By: ${KEYRING}\\n' > /rootfs/etc/apt/sources.list.d/ubuntu.sources`,
    ...input.imageCommands,
    `printf '${guestName}\\n' > /rootfs/etc/hostname`,
    "printf '127.0.0.1 localhost\\n::1 localhost ip6-localhost ip6-loopback\\n' > /rootfs/etc/hosts",
    "if [ -e /rootfs/etc/machine-id ]; then : > /rootfs/etc/machine-id; fi",
    "test -x /rootfs/usr/bin/bash",
    "test -s /rootfs/etc/ssl/certs/ca-certificates.crt",
    "chroot /rootfs /usr/bin/openssl version >/dev/null",
    "chroot /rootfs /usr/bin/bash -c 'command -v apt-get && command -v ip && command -v modprobe' >/dev/null",
    "test -x /rootfs/usr/lib/apt/apt-helper",
    "set -- /rootfs/boot/vmlinuz-*-generic",
    'test "$#" -eq 1',
    'test -f "$1"',
    'kernel_version="${1#/rootfs/boot/vmlinuz-}"',
    'test -f "/rootfs/lib/modules/$kernel_version/modules.dep"',
    `for module in ${APPLE_LINUX_TEMPLATE_KERNEL_MODULES.join(" ")}; do chroot /rootfs modinfo -k "$kernel_version" "$module" >/dev/null; done`,
    'cp "$1" /out/vmlinuz.packaged',
    `mkdir -p /rootfs/usr/sbin /rootfs/var/lib/${guestName} /rootfs/proc /rootfs/sys /rootfs/dev`,
    ...initBuildSteps(input.initSha256),
    "rm -f /out/base.img",
    'find /rootfs -xdev -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +',
    `E2FSPROGS_FAKE_TIME="$SOURCE_DATE_EPOCH" mkfs.ext4 -q -F -d /rootfs -L ${guestName}-guest -U ${diskId} -E hash_seed=${diskId} /out/base.img ${String(APPLE_LINUX_TEMPLATE_ROOTFS_BYTES / 1_048_576)}M`,
    APPLE_LINUX_TEMPLATE_INODE_TIMES_SCRIPT,
    'touch -d "@$SOURCE_DATE_EPOCH" /out/base.img /out/vmlinuz.packaged',
    "chmod 0644 /out/vmlinuz.packaged /out/base.img",
    "",
  ].join("\n")

  const requirePackages = (inputs: AppleLinuxBuildInputs) => {
    const present = new Set(
      inputs.packages.map((file) => appleLinuxDebianPackageName(file.path)),
    )
    const missing = [
      ...new Set([...packages, ...APPLE_LINUX_BUILDER_PACKAGES]),
    ].filter((name) => !present.has(name))
    return missing.length === 0
      ? Effect.succeed(inputs)
      : Effect.fail(
          new AppleLinuxBuildInputsError({
            message: `The pinned Linux build inputs lack required packages: ${missing.join(", ")}.`,
          }),
        )
  }
  return {
    packages,
    diskId,
    kernelCommandLine,
    buildScript,
    requirePackages,
    verifyBuildInputs: (
      inputsRoot: string,
      extraInputRoots: ReadonlyArray<string>,
    ) =>
      verifyAppleLinuxBuildInputs(inputsRoot, extraInputRoots).pipe(
        Effect.flatMap(requirePackages),
      ),
    baseFingerprint: (fingerprint: {
      readonly buildInputs: AppleVirtualizationJsonValue
      readonly kernelDigest: string
    }) =>
      digestText(
        canonicalJson({
          ...input.fingerprintInputs,
          schemaVersion: VIRTUALIZATION_TEMPLATE_BASE_SCHEMA_VERSION,
          buildInputs: fingerprint.buildInputs,
          kernelDigest: fingerprint.kernelDigest,
          kernelCommandLine,
          rootfsBytes: APPLE_LINUX_TEMPLATE_ROOTFS_BYTES,
          packages,
          builderPackages: APPLE_LINUX_BUILDER_PACKAGES,
          excludedPackages: APPLE_LINUX_TEMPLATE_EXCLUDED_PACKAGES,
          kernelModules: APPLE_LINUX_TEMPLATE_KERNEL_MODULES,
          visorInitSha256: input.initSha256,
          buildScript,
        }),
      ),
    draft: (draft: {
      readonly baseFingerprint: string
      readonly baseDisk: AppleVirtualizationTemplateArtifact
      readonly kernel: AppleVirtualizationTemplateArtifact
    }): AppleVirtualizationTemplateDraft => ({
      schemaVersion: VIRTUALIZATION_TEMPLATE_SCHEMA_VERSION,
      templateId: `${input.templateIdPrefix}.${draft.baseFingerprint.replace(/^sha256:/u, "").slice(0, 16)}`,
      guest: { platform: "linux", architecture: "aarch64" },
      artifacts: {
        baseDisk: draft.baseDisk,
        kernel: draft.kernel,
        initialRamdisk: null,
      },
      kernelCommandLine,
      baseFingerprint: draft.baseFingerprint,
      labels: input.labels,
      sealedAtEpochMs: APPLE_LINUX_TEMPLATE_SOURCE_DATE_EPOCH * 1000,
    }),
  }
}

const ZBOOT_MAGIC = "zimg"
const ARM64_IMAGE_MAGIC = "ARMd"

const kernelError = (message: string) =>
  new AppleLinuxBuildInputsError({ message })

const gunzipKernel = (bytes: Uint8Array) =>
  Effect.try({
    try: () => new Uint8Array(gunzipSync(bytes)),
    catch: () => kernelError("The packaged kernel is not valid gzip data."),
  })

export function extractAppleLinuxKernelImage(packaged: Uint8Array) {
  return Effect.gen(function* () {
    const unwrapped =
      packaged[0] === 0x1f && packaged[1] === 0x8b
        ? yield* gunzipKernel(packaged)
        : packaged
    const decoder = new TextDecoder()
    const image =
      unwrapped[0] === 0x4d &&
      unwrapped[1] === 0x5a &&
      decoder.decode(unwrapped.subarray(4, 8)) === ZBOOT_MAGIC
        ? yield* Effect.gen(function* () {
            const view = new DataView(
              unwrapped.buffer,
              unwrapped.byteOffset,
              unwrapped.byteLength,
            )
            const payloadOffset = view.getUint32(8, true)
            const payloadSize = view.getUint32(12, true)
            const compression = decoder
              .decode(unwrapped.subarray(16, 36))
              .replaceAll("\u0000", "")
            if (compression !== "gzip")
              return yield* Effect.fail(
                kernelError(`Unsupported zboot compression: ${compression}.`),
              )
            return yield* gunzipKernel(
              unwrapped.subarray(payloadOffset, payloadOffset + payloadSize),
            )
          })
        : unwrapped
    if (
      image.byteLength < 64 ||
      decoder.decode(image.subarray(56, 60)) !== ARM64_IMAGE_MAGIC
    )
      return yield* Effect.fail(
        kernelError(
          "The packaged kernel does not unwrap to an uncompressed ARM64 Image.",
        ),
      )
    return image
  })
}
