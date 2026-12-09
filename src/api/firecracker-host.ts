import { Effect, FileSystem, Path, Schema } from "effect"
import { FetchHttpClient } from "effect/http"
import manifest from "#visor/manifest"
import { VISOR_VERSION } from "#visor/shared/version"
import {
  buildInit,
  readUbuntuPins,
  runHostCommand,
  visorAssetsRoot,
  visorKernel,
} from "#visor/api/assets"
import type { Architecture } from "#visor/api/schema"
import {
  buildManagedGuestImage,
  hashManagedGuestFile,
  makeManagedGuestImageBuilder,
  managedGuestBuilderPullArguments,
  ManagedGuestImageBuilder,
  ManagedGuestImageHasher,
} from "#visor/firecracker/guest-image"
import { installFirecrackerPrivilegedBroker } from "#visor/firecracker/install"
import { FIRECRACKER_WORKER_COMMAND } from "#visor/firecracker/worker"
import {
  VISOR_FIRECRACKER_INSTALL_LAYOUT,
  VISOR_FIRECRACKER_REQUEST_OPTIONS,
} from "#visor/firecracker/install-layout"
import {
  FirecrackerBrokerRequestOptionsSchema,
  makeFirecrackerBrokerInstallRequest,
} from "#visor/firecracker/install-request"
import {
  downloadPinned,
  fetchVisorFirecrackerInputs,
  pinsMatchFirecrackerMechanics,
  VISOR_FIRECRACKER_RELEASES,
  VISOR_FIRECRACKER_VERSION,
  visorFirecrackerRecipe,
} from "#visor/firecracker/visor-image"
import { VM_NETWORK_PROGRAM } from "#visor/network/program"
import { VisorError, visorError } from "#visor/shared/errors"

const DOCKER_CANDIDATES = ["/usr/bin/docker", "/usr/local/bin/docker"]
const VISOR_INIT_MAXIMUM_BYTES = 67_108_864

const refusedInstall = (message: string) =>
  visorError({ code: "validation_failed", message })

const failedInstall = (message: string) => (cause: unknown) =>
  cause instanceof VisorError
    ? cause
    : visorError({
        code: "provider_unavailable",
        message: `${message}: ${cause instanceof Error ? cause.message : String(cause)}`,
        cause,
      })

const hostArchitecture = (): Architecture =>
  process.arch === "arm64" ? "arm64" : "x64"

const compiledVisor = import.meta.dir.startsWith("/$bunfs/")

const firecrackerWorker = (architecture: Architecture) =>
  compiledVisor
    ? Effect.gen(function* () {
        const fs = yield* FileSystem.FileSystem
        return {
          executable: yield* fs.realPath(process.execPath),
          command: FIRECRACKER_WORKER_COMMAND,
        }
      })
    : Effect.map(
        firecrackerProgramPath("worker", architecture),
        (executable) => ({
          executable,
          command: undefined,
        }),
      )

export const firecrackerProgramPath = (
  program: "broker" | "worker",
  architecture: Architecture,
) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const root = yield* visorAssetsRoot
    const candidates = [
      path.join(root, "firecracker", `${program}-linux-${architecture}`),
      path.join(
        root,
        ".build",
        "firecracker",
        `linux-${architecture}`,
        program,
      ),
    ]
    for (const candidate of candidates)
      if (yield* fs.exists(candidate).pipe(Effect.orElseSucceed(() => false)))
        return yield* fs.realPath(candidate)
    return yield* Effect.fail(
      refusedInstall(
        `visor's Firecracker ${program} is not built: run bun run --cwd packages/visor build:firecracker (looked in ${candidates.join(", ")}).`,
      ),
    )
  })

export const firecrackerNetworkProgramPath = (architecture: Architecture) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const root = yield* visorAssetsRoot
    const candidates = [
      path.join(root, "network", `${VM_NETWORK_PROGRAM}-linux-${architecture}`),
      path.join(
        root,
        ".build",
        `${VM_NETWORK_PROGRAM}-linux-${architecture}`,
        VM_NETWORK_PROGRAM,
      ),
    ]
    for (const candidate of candidates)
      if (yield* fs.exists(candidate).pipe(Effect.orElseSucceed(() => false)))
        return yield* fs.realPath(candidate)
    return yield* Effect.fail(
      refusedInstall(
        `visor's network program is not built: run bun run --cwd packages/visor build:network (looked in ${candidates.join(", ")}).`,
      ),
    )
  })

export const installVisorFirecrackerHost = (input: {
  readonly user: number | undefined
}) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    if (process.platform !== "linux")
      return yield* Effect.fail(
        refusedInstall("visor installs its Firecracker broker on Linux only."),
      )
    if (process.getuid?.() !== 0)
      return yield* Effect.fail(
        refusedInstall(
          "visor's Firecracker broker is installed as root: run sudo visor host install --user <your uid>.",
        ),
      )
    const sudoUid = Number(process.env.SUDO_UID ?? "")
    const uid = input.user ?? (Number.isSafeInteger(sudoUid) ? sudoUid : 0)
    if (!Number.isSafeInteger(uid) || uid <= 0)
      return yield* Effect.fail(
        refusedInstall(
          "Name the account that will use visor with --user <uid>; the broker admits that account alone, never root.",
        ),
      )
    const architecture = hostArchitecture()
    const layout = VISOR_FIRECRACKER_INSTALL_LAYOUT
    const brokerExecutable = yield* firecrackerProgramPath(
      "broker",
      architecture,
    )
    const worker = yield* firecrackerWorker(architecture)
    const networkExecutable = yield* firecrackerNetworkProgramPath(architecture)
    const work = path.join(layout.stateRoot, "build")
    for (const [folder, mode] of [
      [layout.stateRoot, 0o755],
      [work, 0o700],
    ] as const) {
      yield* fs.makeDirectory(folder, { recursive: true, mode })
      yield* fs.chmod(folder, mode)
    }
    const pinned = VISOR_FIRECRACKER_RELEASES[architecture]
    const releaseArchive = path.join(
      work,
      "firecracker",
      path.basename(new URL(pinned.url).pathname),
    )
    yield* downloadPinned({
      url: pinned.url,
      target: releaseArchive,
      sha256Hex: pinned.sha256,
      bytes: pinned.bytes,
    })
    const extracted = path.join(work, "firecracker", "extracted")
    yield* fs.remove(extracted, { recursive: true, force: true })
    yield* fs.makeDirectory(extracted, { recursive: true, mode: 0o700 })
    yield* runHostCommand({
      executable: "tar",
      arguments: ["-xzf", releaseArchive, "-C", extracted, "--no-same-owner"],
      what: "unpack the pinned Firecracker release",
    })
    const firecrackerRelease = path.join(
      extracted,
      `release-${VISOR_FIRECRACKER_VERSION}-${pinned.architecture}`,
    )
    const pins = yield* readUbuntuPins
    if (!pinsMatchFirecrackerMechanics(pins))
      return yield* Effect.fail(
        refusedInstall(
          "The image pins do not match the Ubuntu snapshot and builder image visor's Firecracker recipe was made for.",
        ),
      )
    const kernel = yield* visorKernel({
      hypervisor: "firecracker",
      architecture,
    })
    const kernelPath = yield* fs.realPath(kernel.path)
    const initPath = yield* fs.realPath(
      yield* buildInit({ home: work, architecture }),
    )
    const init = yield* hashManagedGuestFile(
      initPath,
      VISOR_INIT_MAXIMUM_BYTES,
    ).pipe(
      Effect.mapError(
        failedInstall(`visor could not read its init program ${initPath}`),
      ),
    )
    const recipe = visorFirecrackerRecipe({
      packages: pins.packages,
      kernel: {
        sha256: kernel.sha256,
        bytes: kernel.bytes,
        artifactRef: `visor-kernel-${kernel.target}-${kernel.release}`,
        version: kernel.release,
      },
      init: { kind: "visor-init", path: initPath, ...init },
    })
    const inputsRoot = path.join(work, `inputs-${architecture}`)
    yield* fetchVisorFirecrackerInputs({
      inputsRoot,
      architecture,
      recipe,
    })
    const docker = yield* Effect.findFirst(DOCKER_CANDIDATES, (candidate) =>
      fs.exists(candidate).pipe(Effect.orElseSucceed(() => false)),
    )
    if (docker._tag === "None")
      return yield* Effect.fail(
        refusedInstall(
          `visor builds its Firecracker image with Docker, and found none at ${DOCKER_CANDIDATES.join(" or ")}.`,
        ),
      )
    const dockerExecutable = yield* fs.realPath(docker.value)
    yield* runHostCommand({
      executable: dockerExecutable,
      arguments: managedGuestBuilderPullArguments(architecture),
      what: "pull the pinned image builder visor builds its Firecracker image in",
    })
    const imageRoot = path.join(work, `image-${String(Date.now())}`)
    const builder = yield* makeManagedGuestImageBuilder
    yield* buildManagedGuestImage(
      {
        inputsRoot: yield* fs.realPath(inputsRoot),
        kernelPath,
        outputRoot: imageRoot,
        builderExecutable: dockerExecutable,
      },
      { architecture, recipe },
    ).pipe(
      Effect.provideService(ManagedGuestImageBuilder, builder),
      Effect.provideService(ManagedGuestImageHasher, {
        hash: (filePath, maximumBytes) =>
          hashManagedGuestFile(filePath, maximumBytes).pipe(
            Effect.provideService(FileSystem.FileSystem, fs),
          ),
      }),
      Effect.mapError(failedInstall("visor could not build its image")),
    )
    return yield* Effect.gen(function* () {
      const options = yield* Schema.decodeUnknownEffect(
        FirecrackerBrokerRequestOptionsSchema,
        { onExcessProperty: "error" },
      )({
        ...VISOR_FIRECRACKER_REQUEST_OPTIONS,
        image: imageRoot,
        firecrackerRelease,
        firecrackerReleaseArchive: releaseArchive,
        brokerExecutable,
        workerExecutable: worker.executable,
        networkExecutable,
        packVersion: manifest.version,
      })
      const request = yield* makeFirecrackerBrokerInstallRequest(
        options,
        {
          uid,
          artifactPackId: "visor-firecracker",
          data: { tool: "visor", version: VISOR_VERSION, uid },
        },
        layout,
      )
      yield* fs.makeDirectory(layout.configRoot, {
        recursive: true,
        mode: 0o755,
      })
      yield* fs.writeFileString(
        options.request,
        `${JSON.stringify(request, null, 2)}\n`,
        { mode: 0o644 },
      )
      const installed = yield* installFirecrackerPrivilegedBroker(request, {
        layout,
        whenIdle: false,
        ...(worker.command === undefined
          ? {}
          : { workerCommand: worker.command }),
      })
      yield* runHostCommand({
        executable: "systemctl",
        arguments: ["restart", layout.serviceName],
        what: `start ${layout.serviceName}`,
      })
      return installed
    }).pipe(
      Effect.ensuring(
        fs
          .remove(imageRoot, { recursive: true, force: true })
          .pipe(Effect.ignore),
      ),
    )
  }).pipe(
    Effect.provide(FetchHttpClient.layer),
    Effect.mapError(failedInstall("visor could not install its broker")),
    (install) =>
      Effect.acquireUseRelease(
        Effect.sync(() => process.umask(0o022)),
        () => install,
        (previous) => Effect.sync(() => process.umask(previous)),
      ),
  )
