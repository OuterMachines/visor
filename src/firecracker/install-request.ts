import { Effect, FileSystem, Path, Schema } from "effect"
import { FirecrackerArchitectureSchema } from "#visor/firecracker/cell-contract"
import { FirecrackerBrokerInstallRequestSchema } from "#visor/firecracker/install"
import {
  FirecrackerPrivilegedBrokerError,
  FIRECRACKER_BROKER_LOCATOR_SCHEMA_VERSION,
  FIRECRACKER_PRIVILEGED_BROKER_CONFIG_SCHEMA_VERSION,
} from "#visor/firecracker/protocol"
import { hashManagedGuestFile } from "#visor/firecracker/guest-image"
import { loadFirecrackerManagedImage } from "#visor/firecracker/image-runtime"
import { FIRECRACKER_ARTIFACT_PACK_SCHEMA_VERSION } from "#visor/firecracker/artifact-pack"
import {
  canonicalJsonText,
  FIRECRACKER_VMS_CONFIG_SCHEMA_VERSION,
} from "#visor/firecracker/vms"
import { sha256 } from "#visor/shared/crypto"
import { FIRECRACKER_NETWORK_PROGRAM } from "#visor/firecracker/egress-route"
import * as Hex from "effect/encoding/Hex"
import {
  firecrackerInstallPaths,
  type FirecrackerInstallLayout,
} from "#visor/firecracker/install-layout"

const AbsolutePath = Schema.String.check(Schema.isPattern(/^\/[^\0]*$/u))
const Count = Schema.NumberFromString.check(
  Schema.isInt(),
  Schema.isGreaterThan(0),
)

export const FirecrackerBrokerRequestOptionsSchema = Schema.Struct({
  image: AbsolutePath,
  firecrackerRelease: AbsolutePath,
  firecrackerReleaseArchive: Schema.optional(AbsolutePath),
  brokerExecutable: AbsolutePath,
  workerExecutable: AbsolutePath,
  networkExecutable: Schema.optional(AbsolutePath),
  packVersion: Schema.String,
  request: AbsolutePath,
  jailerUidBase: Count,
  jailerGidBase: Count,
  cgroupRoot: AbsolutePath,
  stateRoot: AbsolutePath,
})
type FirecrackerBrokerRequestOptions = Schema.Schema.Type<
  typeof FirecrackerBrokerRequestOptionsSchema
>

const refused = (code: string, message: string) =>
  new FirecrackerPrivilegedBrokerError({ code, message })

const releaseDirectoryPattern = /^release-(v\d+\.\d+\.\d+)-(x86_64|aarch64)$/u

export const makeFirecrackerBrokerInstallRequest = (
  options: FirecrackerBrokerRequestOptions,
  caller: {
    readonly uid: number
    readonly artifactPackId: string
    readonly data: Schema.Json
  },
  layout: FirecrackerInstallLayout,
) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const digestText = (text: string) =>
      sha256(new TextEncoder().encode(text)).pipe(
        Effect.map((bytes) => `sha256:${Hex.encode(bytes)}`),
      )
    const hex = (digest: string) => digest.slice("sha256:".length)
    const gatewayUid = caller.uid
    if (!Number.isSafeInteger(gatewayUid) || gatewayUid <= 0)
      return yield* refused(
        "caller_uid",
        "The broker's caller must be an account of its own, not root.",
      )
    const release = releaseDirectoryPattern.exec(
      path.basename(options.firecrackerRelease),
    )
    const version = release?.[1]
    if (version === undefined)
      return yield* refused(
        "firecracker_release",
        "Name the extracted upstream Firecracker release folder, release-v<version>-<architecture>.",
      )
    const architecture = yield* Schema.decodeUnknownEffect(
      FirecrackerArchitectureSchema,
    )(release?.[2])
    if ((architecture === "aarch64" ? "arm64" : "x64") !== process.arch)
      return yield* refused(
        "host_architecture_mismatch",
        `The Firecracker release is for ${architecture}, and this host is ${process.arch}.`,
      )
    const image = yield* loadFirecrackerManagedImage(options.image)
    const file = (
      source: string,
      relativePath: string,
      executable: boolean,
      known?: { readonly sha256: string; readonly bytes: number },
    ) =>
      Effect.gen(function* () {
        const canonical = yield* fs.realPath(source)
        const measured =
          known ??
          (yield* hashManagedGuestFile(
            canonical,
            Number((yield* fs.stat(canonical)).size),
          ))
        return {
          source: canonical,
          relativePath,
          sha256: measured.sha256,
          bytes: measured.bytes,
          executable,
        }
      })
    const firecracker = yield* file(
      path.join(
        options.firecrackerRelease,
        `firecracker-${version}-${architecture}`,
      ),
      "firecracker",
      true,
    )
    const jailer = yield* file(
      path.join(
        options.firecrackerRelease,
        `jailer-${version}-${architecture}`,
      ),
      "jailer",
      true,
    )
    const archive =
      options.firecrackerReleaseArchive === undefined
        ? []
        : [
            yield* file(
              options.firecrackerReleaseArchive,
              path.basename(options.firecrackerReleaseArchive),
              false,
            ),
          ]
    const artifacts = {
      firecracker: {
        artifactRef: `firecracker-${version}-${architecture}`,
        digest: firecracker.sha256,
        version,
        architecture,
      },
      jailer: {
        artifactRef: `jailer-${version}-${architecture}`,
        digest: jailer.sha256,
        version,
        architecture,
      },
      guestKernel: {
        artifactRef: image.kernel.artifactRef,
        digest: image.kernel.sha256,
        version: image.kernel.version,
        architecture,
      },
      rootfs: {
        artifactRef: layout.rootfsArtifactRef,
        digest: image.rootfs.sha256,
        version: `ubuntu-noble-${image.ubuntu.snapshot}`,
        architecture,
      },
    }
    const artifactPack = {
      schemaVersion: FIRECRACKER_ARTIFACT_PACK_SCHEMA_VERSION,
      packId: caller.artifactPackId,
      version: options.packVersion,
      architecture,
      contentAddress: yield* digestText(canonicalJsonText(artifacts)),
      supply: {
        mode: "managed" as const,
        authority: "runtime_pack_recipe" as const,
      },
      artifacts,
    }
    const cpuInfo = yield* fs.readFileString("/proc/cpuinfo")
    const cpuField = (name: string) =>
      new RegExp(`^${name}\\s*:\\s*(.*)$`, "mu").exec(cpuInfo)?.[1]?.trim() ??
      ""
    const vms = {
      schemaVersion: FIRECRACKER_VMS_CONFIG_SCHEMA_VERSION,
      managedImage: image,
      artifactPack,
      host: {
        cpuTemplate: null,
        cpuModelFingerprint: yield* digestText(
          JSON.stringify({
            vendor: cpuField("vendor_id"),
            family: cpuField("cpu family"),
            model: cpuField("model"),
            stepping: cpuField("stepping"),
            modelName: cpuField("model name"),
          }),
        ),
        smt: false as const,
      },
      jailer: {
        uidBase: options.jailerUidBase,
        gidBase: options.jailerGidBase,
      },
      vsockGuestCid: 3,
      cleanupTimeoutMs: 30_000,
      stateFlipDeadlineMs: 30_000,
      rateLimiterPatches: [],
      jailPaths: {
        guestKernel: "/vmlinux",
        privateDisk: "/disk.ext4",
        vsock: "/run/guest.vsock",
      },
    }
    const manifestText = yield* fs.readFileString(
      path.join(options.image, "manifest.json"),
    )
    const kernelFile = {
      sha256: image.kernel.sha256,
      bytes: image.kernel.bytes,
    }
    const rootfsFile = {
      sha256: image.rootfs.sha256,
      bytes: image.rootfs.bytes,
    }
    const files = [
      yield* file(options.brokerExecutable, "broker", true),
      yield* file(options.workerExecutable, "worker", true),
      ...(options.networkExecutable === undefined
        ? []
        : [
            yield* file(
              options.networkExecutable,
              FIRECRACKER_NETWORK_PROGRAM,
              true,
            ),
          ]),
      yield* file(
        path.join(options.image, "manifest.json"),
        "image/manifest.json",
        false,
      ),
      yield* file(
        path.join(options.image, image.kernel.fileName),
        "image/vmlinux",
        false,
        kernelFile,
      ),
      yield* file(
        path.join(options.image, image.rootfs.fileName),
        "image/rootfs.ext4",
        false,
        rootfsFile,
      ),
      yield* file(
        path.join(options.image, "packages.txt"),
        "image/packages.txt",
        false,
      ),
      {
        ...firecracker,
        relativePath: `artifacts/${hex(firecracker.sha256)}/firecracker`,
      },
      { ...jailer, relativePath: `artifacts/${hex(jailer.sha256)}/jailer` },
      ...archive.map((measured) => ({
        ...measured,
        relativePath: `artifacts/${hex(measured.sha256)}/${measured.relativePath}`,
      })),
      yield* file(
        path.join(options.image, image.kernel.fileName),
        `artifacts/${hex(image.kernel.sha256)}/vmlinux`,
        false,
        kernelFile,
      ),
      yield* file(
        path.join(options.image, image.rootfs.fileName),
        `artifacts/${hex(image.rootfs.sha256)}/rootfs.ext4`,
        false,
        rootfsFile,
      ),
    ]
    const inventory = files
      .map(({ relativePath, sha256, bytes, executable }) => ({
        relativePath,
        sha256,
        bytes,
        executable,
      }))
      .sort((left, right) =>
        left.relativePath.localeCompare(right.relativePath),
      )
    const installPaths = firecrackerInstallPaths(layout)
    const releaseRoot = `${layout.releasesRoot}/${hex(
      yield* digestText(
        canonicalJsonText({
          schemaVersion: layout.releaseAddressSchema,
          inventory,
          vms,
          caller: caller.data,
          gatewayUid,
          cgroupRoot: options.cgroupRoot,
          stateRoot: options.stateRoot,
        }),
      ),
    )}`
    const request = yield* Schema.decodeUnknownEffect(
      FirecrackerBrokerInstallRequestSchema,
      { onExcessProperty: "error" },
    )({
      configuration: {
        schemaVersion: FIRECRACKER_PRIVILEGED_BROKER_CONFIG_SCHEMA_VERSION,
        locator: {
          schemaVersion: FIRECRACKER_BROKER_LOCATOR_SCHEMA_VERSION,
          socketPath: installPaths.socketPath,
          credentialPath: installPaths.credentialPath,
          gatewayUid,
          releaseRoot,
          imageManifestSha256: yield* digestText(manifestText),
        },
        vms,
        caller: caller.data,
        host: {
          cgroupRoot: options.cgroupRoot,
          jailRootBase: path.join(options.stateRoot, "jails"),
          runtimeRoot: path.join(releaseRoot, "artifacts"),
          networkNamespaceRoot: "/run/netns",
          cgroupPollIntervalMs: 50,
          readOnlyDiskFolder: layout.readOnlyDiskFolder,
          artifactPack,
        },
        kernel: {
          cgroupRoot: options.cgroupRoot,
          logRoot: path.join(options.stateRoot, "logs"),
          namespacePrefix: layout.namespacePrefix,
          deadlineMs: 30_000,
          setupUplink: layout.setupUplink,
        },
      },
      files,
    })
    return request
  })
