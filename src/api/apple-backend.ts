import { awaitAgentBoot } from "#visor/agent/boot-wait"
import { createHash, randomBytes } from "node:crypto"
import * as Net from "node:net"
import * as Os from "node:os"
import {
  Cause,
  Clock,
  Context,
  Duration,
  Effect,
  Exit,
  FileSystem,
  Layer,
  Option,
  Path,
  Predicate,
  Queue,
  Ref,
  Schema,
  Scope,
  Stream,
  type Types,
} from "effect"
import { FetchHttpClient } from "effect/http"
import { ChildProcess, ChildProcessSpawner } from "effect/process"
import * as Base64Url from "effect/encoding/Base64Url"
import type { AgentLinkHost } from "#visor/agent/link-host"
import {
  EXEC_COMMAND_PROTOCOL_VERSION,
  EXEC_FENCE_PROTOCOL_VERSION,
  type ExecFenceMetadata,
} from "#visor/agent/protocol"
import {
  type ExecServerSocketTarget,
  exchangeExecServer,
} from "#visor/agent/socket-client"
import {
  type ExecRunRequest,
  requireExecRunResponse,
  reseedGuestEntropy,
  visorInitEntropyReseed,
} from "#visor/agent/exec"
import type {
  BackendFrom,
  BackendImage,
  BackendNetwork,
  BackendRecord,
  BackendSave,
  BackendStart,
  BackendVm,
  VmBackend,
} from "#visor/api/backend"
import {
  appleHelperPath,
  appleToolPath,
  buildAgent,
  buildInit,
  visorKernel,
  readUbuntuPins,
  runHostCommand,
} from "#visor/api/assets"
import type { Architecture, Lease } from "#visor/api/schema"
import { makeAppleAttachedDisks } from "#visor/apple/attached-disk"
import { VISOR_AGENT_DISK_LABEL } from "#visor/disk/read-only-disk"
import { importedImageFingerprint } from "#visor/image/import"
import {
  APPLE_VIRTUALIZATION_MACOS_BROKER_EXCHANGE_DEADLINE,
  openAppleVirtualizationBrokerSession,
} from "#visor/apple/broker-client"
import {
  appleGrownDiskDigest,
  digestFile,
  digestJson,
} from "#visor/apple/digest"
import {
  APPLE_VIRTUALIZATION_EXEC_SERVER_PORT,
  APPLE_VIRTUALIZATION_GUEST_CONTEXT_ID,
  APPLE_VIRTUALIZATION_LINUX_PROFILE_ID,
  APPLE_VIRTUALIZATION_MACOS_PROFILE_ID,
  appleVirtualizationRestoreCompatibilityFingerprint,
} from "#visor/apple/guest-profiles"
import {
  AppleVirtualizationHelperAttestationService,
  makeAppleVirtualizationHelperAttestationLayer,
  VIRTUALIZATION_HELPER_ATTESTATION_POLICY_SCHEMA_VERSION,
} from "#visor/apple/helper-attestation"
import {
  appleVirtualizationHelperObservationLive,
  observeAppleVirtualizationHelper,
} from "#visor/apple/helper-observation"
import {
  APPLE_LEASE_WITHOUT_EXPIRY_EPOCH_MS,
  type AppleLease,
  mintLease,
} from "#visor/apple/lease"
import {
  APPLE_LINUX_BUILD_IMAGE,
  APPLE_LINUX_UBUNTU_CODENAME,
  APPLE_LINUX_UBUNTU_COMPONENTS,
  APPLE_LINUX_UBUNTU_SNAPSHOT,
  APPLE_LINUX_UBUNTU_SNAPSHOT_URL,
  APPLE_LINUX_UBUNTU_SUITES,
} from "#visor/apple/linux-template/inputs"
import {
  APPLE_LINUX_GUEST_NAME,
  APPLE_LINUX_VISOR_INIT_KERNEL_COMMAND_LINE,
  appleLinuxTemplateRecipe,
  extractAppleLinuxKernelImage,
  VIRTUALIZATION_TEMPLATE_BASE_SCHEMA_VERSION,
} from "#visor/apple/linux-template/build"
import { fetchAppleLinuxBuildInputs } from "#visor/apple/linux-template/fetch"
import { appleMacosGuestRestoreImageBuild } from "#visor/apple/macos-template/restore-image"
import {
  APPLE_VIRTUALIZATION_BROKER_HARD_MAXIMUM_FRAME_BYTES,
  APPLE_VIRTUALIZATION_BROKER_PROTOCOL_VERSION,
  APPLE_VIRTUALIZATION_EXEC_SERVER_DIAL_PORT,
  APPLE_VIRTUALIZATION_RUNTIME_MAXIMUM_RETAINED_NONCES,
  APPLE_VIRTUALIZATION_SPARE_SHARE_DEVICES,
  type AppleVirtualizationBrokerOperation,
  type AppleVirtualizationBrokerStartupConfiguration,
  VIRTUALIZATION_BROKER_STARTUP_SCHEMA_VERSION,
} from "#visor/apple/protocol"
import {
  APPLE_VIRTUALIZATION_MACHINE_STATE_FILE,
  APPLE_VIRTUALIZATION_PACK_CACHE_DIRECTORY,
  APPLE_VIRTUALIZATION_PACK_CACHE_DISK_FILE,
  awaitAppleVirtualizationSeal,
} from "#visor/apple/snapshots"
import {
  AppleVirtualizationTemplateService,
  appleVirtualizationTemplateRemembering,
  describeTemplateArtifact,
  VIRTUALIZATION_TEMPLATE_SCHEMA_VERSION,
} from "#visor/apple/template"
import {
  type AppleVirtualizationLifecycleError,
  type AppleVirtualizationVmBindings,
  makeAppleVirtualizationVm,
} from "#visor/apple/vm-lifecycle"
import { readConsoleTail } from "#visor/shared/console-text"
import { VisorError, visorError } from "#visor/shared/errors"
import { hostProcessEnvironment } from "#visor/shared/host-process"
import { streamingHashLayer } from "#visor/shared/streaming-hash"

const APPLE_HELPER_PROGRAM = "visor-apple-helper"
const APPLE_MACOS_BUILDER_PROGRAM = "visor-macos-template-builder"
const APPLE_TEMPLATE_ID_PREFIX = "visor.apple.linux-arm64.ubuntu-24.04"
const APPLE_MACOS_TEMPLATE_ID_PREFIX = "visor.apple.macos-arm64"
const APPLE_IMPORTED_TEMPLATE_ID_PREFIX = "visor.apple.linux-arm64.imported"
const APPLE_HOST_DISK_RESERVE_BYTES = 2_147_483_648
const APPLE_OBSERVATION_AGE_MS = 60_000
const APPLE_FUTURE_SKEW_MS = 5_000
const APPLE_BOOT_WAIT_MS = 90_000
const APPLE_MACOS_BOOT_WAIT_MS = 180_000
const APPLE_MACOS_SETTLE_WAIT_MS = 300_000
const APPLE_MACOS_BUILD_CPUS = 4
const APPLE_MACOS_BUILD_MEMORY_BYTES = 4_294_967_296
const APPLE_MACOS_TEMPLATE_DISK_BYTES = 68_719_476_736
const APPLE_MACOS_EXEC_FRAME_BYTES = 1_048_576
const APPLE_MACOS_MAX_VMS = 2
const APPLE_MACOS_NEEDS_DISK_EXIT_CODE = 3
const APPLE_MACOS_SETTLE_TOOLS_SCRIPT =
  "#!/bin/sh\nprintf 'installed\\n' > \"$1\"\n"
const APPLE_MACOS_ARTIFACTS = [
  "base.img",
  "aux.img",
  "hardware-model.bin",
] as const
const APPLE_CONSOLE_TAIL_LINES = 20
const APPLE_CONSOLE_TAIL_BYTES = 65_536
const APPLE_CONSOLE_LINE_CHARACTERS = 4_096
const APPLE_FENCE_WAIT_MS = 30_000
const APPLE_PREPARE_TRIES = 30
const APPLE_PREPARE_PAUSE = "1 second"
const APPLE_SHARE_ROOT = "/run/visor/shares"
const APPLE_MACOS_SHARE_ROOT = "/var/run/visor/shares"
const APPLE_ENTROPY_BYTES = 64
const VM_MEMORY_BUDGET_BYTES = 2_147_483_648

const MacosBuilderEventSchema = Schema.Struct({
  event: Schema.String,
  step: Schema.optional(Schema.String),
  message: Schema.optional(Schema.String),
  requiredBytes: Schema.optional(Schema.Number),
  availableBytes: Schema.optional(Schema.Number),
})

type MacosBuilderInputLine =
  | {
      readonly dial: {
        readonly port: number
        readonly instanceId: string
        readonly credential: string
        readonly handoverSocketPath: string
        readonly notifySocketPath: string
      }
      readonly relaySocketPath: string
    }
  | { readonly fence: { readonly leaseId: string; readonly epoch: number } }
  | { readonly failed: string }

const decodeMacosBuilderEvent = Schema.decodeUnknownOption(
  Schema.fromJsonString(MacosBuilderEventSchema),
)

const gigabytes = (bytes: number) => `${(bytes / 1_073_741_824).toFixed(1)} GiB`

const ImageRecordSchema = Schema.Struct({ templateRoot: Schema.String })

const PackRecordSchema = Schema.Struct({
  templateRoot: Schema.String,
  packCacheRef: Schema.String.check(Schema.isPattern(/^[a-f0-9]{64}$/u)),
  diskStateDigest: Schema.String,
  diskBytes: Schema.Int,
  machineSaveScope: Schema.optional(
    Schema.String.check(Schema.isPattern(/^[a-f0-9]{16}$/u)),
  ),
  machineIdentity: Schema.optional(Schema.String),
  memoryBytes: Schema.optional(Schema.Int),
  cpus: Schema.optional(Schema.Int),
  networkCard: Schema.optional(Schema.Boolean),
})
type PackRecord = typeof PackRecordSchema.Type

const decodeImageRecord = Schema.decodeUnknownEffect(ImageRecordSchema)
const decodePackRecord = Schema.decodeUnknownEffect(PackRecordSchema)

const unavailable = (message: string, cause?: unknown) =>
  visorError({ code: "provider_unavailable", message, cause })

const fromLifecycle = (error: AppleVirtualizationLifecycleError) =>
  visorError({
    code:
      error.code === "capacity_exhausted"
        ? "resource_exhausted"
        : error.code === "client_failed"
          ? "transport_failed"
          : error.code === "stale_lease" || error.code === "lease_mac_invalid"
            ? "lease_refused"
            : "provider_unavailable",
    message: `${error.operation}: ${error.message}`,
    retryable: error.retryable,
    cause: error,
  })

const asVisorError =
  (message: string) =>
  (cause: unknown): VisorError =>
    cause instanceof VisorError
      ? cause
      : unavailable(
          `${message}: ${Predicate.hasProperty(cause, "message") && Predicate.isString(cause.message) ? cause.message : String(cause)}`,
          cause,
        )

const publicLease = (lease: AppleLease): Lease =>
  lease.expiresAtEpochMs === APPLE_LEASE_WITHOUT_EXPIRY_EPOCH_MS
    ? { leaseId: lease.leaseId, epoch: lease.epoch, token: lease.key }
    : {
        leaseId: lease.leaseId,
        epoch: lease.epoch,
        token: lease.key,
        expiresAtEpochMs: lease.expiresAtEpochMs,
      }

const hex = (bytes: number) => randomBytes(bytes).toString("hex")

const fenceOf = (lease: AppleLease): ExecFenceMetadata => ({
  protocol: EXEC_FENCE_PROTOCOL_VERSION,
  leaseId: lease.leaseId,
  epoch: lease.epoch,
  tokenHash: `sha256:${createHash("sha256").update(lease.key).digest("hex")}`,
})

const hostArchitecture = (): Architecture =>
  process.arch === "arm64" ? "arm64" : "x64"

const pinsMatchMechanics = (pins: {
  readonly builderImage: string
  readonly ubuntu: {
    readonly snapshot: string
    readonly url: string
    readonly codename: string
    readonly suites: ReadonlyArray<string>
    readonly components: ReadonlyArray<string>
  }
}) =>
  pins.builderImage === APPLE_LINUX_BUILD_IMAGE &&
  pins.ubuntu.snapshot === APPLE_LINUX_UBUNTU_SNAPSHOT &&
  pins.ubuntu.url === APPLE_LINUX_UBUNTU_SNAPSHOT_URL &&
  pins.ubuntu.codename === APPLE_LINUX_UBUNTU_CODENAME &&
  pins.ubuntu.suites.join(" ") === APPLE_LINUX_UBUNTU_SUITES.join(" ") &&
  pins.ubuntu.components.join(" ") === APPLE_LINUX_UBUNTU_COMPONENTS.join(" ")

const DOCKER_ENVIRONMENT_NAMES = [
  "DOCKER_HOST",
  "DOCKER_CONTEXT",
  "DOCKER_CONFIG",
] as const

const dockerEnvironment = () => {
  const environment: Record<string, string> = {}
  for (const name of DOCKER_ENVIRONMENT_NAMES) {
    const value = process.env[name]
    if (value !== undefined) environment[name] = value
  }
  return environment
}

type Services =
  | FileSystem.FileSystem
  | Path.Path
  | ChildProcessSpawner.ChildProcessSpawner

export const makeAppleBackend = (input: {
  readonly home: string
  readonly linkHost: AgentLinkHost
  readonly dialIn: {
    readonly handoverSocketPath: string
    readonly notifySocketPath: string
  }
}): Effect.Effect<VmBackend, VisorError, Services | Scope.Scope> =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const services = Context.omit(Scope.Scope)(
      yield* Effect.context<Services>(),
    )
    const privateStateRoot = path.join(input.home, "apple")
    const imagesRoot = path.join(input.home, "images")
    yield* fs
      .makeDirectory(privateStateRoot, { recursive: true, mode: 0o700 })
      .pipe(
        Effect.mapError(
          asVisorError("visor could not make its Apple state folder"),
        ),
      )
    const namedHelperPath = yield* appleHelperPath(APPLE_HELPER_PROGRAM)
    const helperPath = yield* fs
      .realPath(namedHelperPath)
      .pipe(Effect.orElseSucceed(() => namedHelperPath))
    const namedBuilderPath = yield* appleToolPath(
      APPLE_MACOS_BUILDER_PROGRAM,
      "VISOR_MACOS_TEMPLATE_BUILDER",
    )
    const macosBuilderPath = yield* fs
      .realPath(namedBuilderPath)
      .pipe(Effect.orElseSucceed(() => namedBuilderPath))
    const templateLayer = appleVirtualizationTemplateRemembering(
      path.join(privateStateRoot, "template-digests.json"),
    ).pipe(Layer.provide(Layer.succeedContext(services)))
    const templates = yield* Effect.provide(
      Effect.gen(function* () {
        return yield* AppleVirtualizationTemplateService
      }),
      templateLayer,
    )
    const observeHelper = observeAppleVirtualizationHelper({ helperPath }).pipe(
      Effect.provide(appleVirtualizationHelperObservationLive),
      Effect.provideContext(services),
    )
    const attachedDisks = yield* makeAppleAttachedDisks.pipe(
      Effect.provide(streamingHashLayer),
    )
    const linuxAgentExecutable = yield* Effect.cached(
      buildAgent({ home: input.home, architecture: "arm64", os: "linux" }),
    )
    const macosAgentExecutable = yield* Effect.cached(
      buildAgent({ home: input.home, architecture: "arm64", os: "darwin" }),
    )
    const initExecutable = yield* Effect.cached(
      buildInit({ home: input.home, architecture: "arm64" }),
    )
    const activeMacosVms = yield* Ref.make(0)
    const macosBuildRunning = yield* Ref.make(false)

    const makeAgentDisk = (guest: "linux" | "macos") =>
      Effect.gen(function* () {
        const agentPath =
          guest === "macos"
            ? yield* macosAgentExecutable
            : yield* linuxAgentExecutable
        const agentBytes = yield* fs.readFile(agentPath)
        const agentDigest = createHash("sha256")
          .update(agentBytes)
          .digest("hex")
        return yield* attachedDisks.forHost({
          privateStateRoot,
          guest,
          tree: {
            key: agentDigest,
            entries: [
              {
                kind: "file",
                path: "agent/visor-agent",
                mode: 0o755,
                source: agentPath,
                digest: `sha256:${agentDigest}`,
                byteLength: agentBytes.byteLength,
              },
            ],
            annotations: { agent: `sha256:${agentDigest}` },
            ...(guest === "linux"
              ? { linuxLabel: VISOR_AGENT_DISK_LABEL }
              : { macosVolumeName: "VisorAttached" }),
          },
        })
      })

    const openSettleRelay = (
      socketPath: string,
      openStream: Effect.Effect<Net.Socket, VisorError>,
    ) => {
      const sockets = new Set<Net.Socket>()
      const track = (socket: Net.Socket) => {
        sockets.add(socket)
        socket.once("close", () => sockets.delete(socket))
      }
      return Effect.acquireRelease(
        Effect.callback<Net.Server, VisorError>((resume) => {
          const server = Net.createServer((client) => {
            track(client)
            client.pause()
            client.on("error", () => client.destroy())
            void Effect.runPromise(openStream).then(
              (upstream) => {
                if (client.destroyed) {
                  upstream.destroy()
                  return
                }
                track(upstream)
                upstream.on("error", () => client.destroy())
                client.on("close", () => upstream.destroy())
                upstream.on("close", () => client.destroy())
                client.pipe(upstream)
                upstream.pipe(client)
                client.resume()
              },
              () => client.destroy(),
            )
          })
          const onListenError = (cause: Error) =>
            resume(
              Effect.fail(
                unavailable(
                  `visor could not listen at ${socketPath} for macOS image settle`,
                  cause,
                ),
              ),
            )
          server.once("error", onListenError)
          server.listen(socketPath, () => {
            server.off("error", onListenError)
            server.on("error", () => undefined)
            resume(Effect.succeed(server))
          })
          return Effect.sync(() => {
            server.close()
            for (const socket of sockets) socket.destroy()
            sockets.clear()
          })
        }),
        (server) =>
          Effect.sync(() => {
            server.close()
            for (const socket of sockets) socket.destroy()
            sockets.clear()
          }).pipe(
            Effect.andThen(
              fs.remove(socketPath, { force: true }).pipe(Effect.ignore),
            ),
          ),
      )
    }

    const buildMacosImage = (
      build: Parameters<VmBackend["buildImage"]>[0],
    ): Effect.Effect<BackendImage, VisorError> =>
      Effect.scoped(
        Effect.gen(function* () {
          yield* Effect.acquireRelease(
            Ref.modify(macosBuildRunning, (running) =>
              running ? [false, true] : [true, true],
            ).pipe(
              Effect.flatMap((claimed) =>
                claimed
                  ? Effect.void
                  : Effect.fail(
                      visorError({
                        code: "conflict",
                        message:
                          "Another macOS image build is already running.",
                      }),
                    ),
              ),
            ),
            () => Ref.set(macosBuildRunning, false),
          )
          if (process.platform !== "darwin" || process.arch !== "arm64")
            return yield* Effect.fail(
              visorError({
                code: "validation_failed",
                message:
                  "macOS images build and run only on an Apple-silicon Mac.",
              }),
            )
          if (
            !(yield* fs
              .exists(macosBuilderPath)
              .pipe(Effect.orElseSucceed(() => false)))
          )
            return yield* Effect.fail(
              unavailable(
                `The macOS template builder ${macosBuilderPath} is missing: run bun run --cwd packages/visor build:apple and sign:apple.`,
              ),
            )
          if (build.ipsw !== undefined) {
            const info = yield* fs.stat(build.ipsw).pipe(
              Effect.mapError(() =>
                visorError({
                  code: "not_found",
                  message: `The restore image ${build.ipsw} does not exist.`,
                }),
              ),
            )
            if (info.type !== "File")
              return yield* Effect.fail(
                visorError({
                  code: "validation_failed",
                  message: `${build.ipsw} is not a restore image file.`,
                }),
              )
          }
          const agentDisk = yield* makeAgentDisk("macos")
          const buildRoot = path.join(input.home, "cache", "macos", "build")
          yield* fs.makeDirectory(buildRoot, { recursive: true, mode: 0o700 })
          const guestToolsPath = path.join(buildRoot, "guest-tools.sh")
          yield* fs.writeFileString(
            guestToolsPath,
            APPLE_MACOS_SETTLE_TOOLS_SCRIPT,
            { mode: 0o700 },
          )
          const builderInput = yield* Queue.unbounded<Uint8Array, Cause.Done>()
          yield* Effect.addFinalizer(() => Queue.end(builderInput))
          const sendLine = (line: MacosBuilderInputLine) =>
            Queue.offer(
              builderInput,
              new TextEncoder().encode(`${JSON.stringify(line)}\n`),
            )
          const settleState = yield* Ref.make<
            | {
                readonly instanceId: string
                readonly link: {
                  readonly connected: (
                    withinMs: number,
                  ) => Effect.Effect<void, VisorError>
                  readonly openStream: Effect.Effect<Net.Socket, VisorError>
                }
              }
            | undefined
          >(undefined)
          const mintSettleDial = Effect.gen(function* () {
            if ((yield* Ref.get(settleState)) !== undefined) return
            const instanceId = `macos-build-${hex(8)}`
            const credential = Base64Url.encode(randomBytes(32))
            const link = yield* input.linkHost.expect({
              instanceId,
              credential,
            })
            yield* Effect.addFinalizer(() =>
              link.release("The macOS image build ended."),
            )
            const relaySocketPath = path.join(
              input.home,
              "run",
              `ms-${hex(6)}.sock`,
            )
            yield* fs
              .remove(relaySocketPath, { force: true })
              .pipe(Effect.ignore)
            yield* openSettleRelay(relaySocketPath, link.openStream)
            yield* fs.chmod(relaySocketPath, 0o600)
            yield* Ref.set(settleState, { instanceId, link })
            yield* sendLine({
              dial: {
                port: APPLE_VIRTUALIZATION_EXEC_SERVER_DIAL_PORT,
                instanceId,
                credential,
                handoverSocketPath: input.dialIn.handoverSocketPath,
                notifySocketPath: input.dialIn.notifySocketPath,
              },
              relaySocketPath,
            })
          })
          const answerGuest = Effect.gen(function* () {
            const minted = yield* Ref.get(settleState)
            if (minted === undefined) {
              yield* sendLine({
                failed:
                  "The macOS image's VM started before visor gave it a dial-in.",
              })
              return
            }
            const answered = yield* Effect.gen(function* () {
              yield* minted.link.connected(APPLE_MACOS_SETTLE_WAIT_MS)
              const leaseId = `settle:${minted.instanceId}`
              const metadata: ExecFenceMetadata = {
                protocol: EXEC_FENCE_PROTOCOL_VERSION,
                leaseId,
                epoch: 1,
                tokenHash: `sha256:${createHash("sha256").update(randomBytes(32)).digest("hex")}`,
              }
              const target: ExecServerSocketTarget<VisorError> = {
                path: `visor:${minted.instanceId}`,
                dial: minted.link.openStream,
              }
              const answer = yield* exchangeExecServer(
                target,
                {
                  protocol: EXEC_COMMAND_PROTOCOL_VERSION,
                  commandId: `settle-fence:${minted.instanceId}`,
                  action: "admit",
                  leaseId,
                  epoch: 1,
                  hostTimeUnixMs: yield* Clock.currentTimeMillis,
                },
                [metadata],
              ).pipe(
                Effect.timeoutOrElse({
                  duration: Duration.millis(APPLE_FENCE_WAIT_MS),
                  orElse: () =>
                    Effect.fail(
                      visorError({
                        code: "transport_failed",
                        message: `The macOS settle agent did not take its fence within ${String(APPLE_FENCE_WAIT_MS / 1_000)} s.`,
                      }),
                    ),
                }),
              )
              const taken =
                typeof answer === "object" &&
                answer !== null &&
                "disposition" in answer &&
                answer.disposition === "accepted" &&
                "epoch" in answer &&
                answer.epoch === 1
              if (!taken)
                return yield* Effect.fail(
                  unavailable("The macOS settle agent refused its fence."),
                )
              return { fence: { leaseId, epoch: 1 } }
            }).pipe(
              Effect.match({
                onFailure: (cause) => ({ failed: cause.message }),
                onSuccess: (answer) => answer,
              }),
            )
            yield* sendLine(answered)
          })
          const spawner = yield* ChildProcessSpawner.ChildProcessSpawner
          const child = yield* spawner.spawn(
            ChildProcess.make(
              macosBuilderPath,
              [
                "build",
                "--root",
                buildRoot,
                "--cpu",
                String(
                  Math.min(
                    APPLE_MACOS_BUILD_CPUS,
                    Math.max(2, Os.cpus().length),
                  ),
                ),
                "--memory-bytes",
                String(APPLE_MACOS_BUILD_MEMORY_BYTES),
                "--disk-bytes",
                String(APPLE_MACOS_TEMPLATE_DISK_BYTES),
                "--attached-disk",
                agentDisk.path,
                "--exec-port",
                String(APPLE_VIRTUALIZATION_EXEC_SERVER_PORT),
                "--max-frame-bytes",
                String(APPLE_MACOS_EXEC_FRAME_BYTES),
                "--guest-tools-script",
                guestToolsPath,
                ...(build.ipsw === undefined ? [] : ["--ipsw", build.ipsw]),
              ],
              {
                env: yield* hostProcessEnvironment,
                extendEnv: false,
                stdin: Stream.fromQueue(builderInput),
                stdout: "pipe",
                stderr: "pipe",
              },
            ),
          )
          const failure = yield* Ref.make<string | undefined>(undefined)
          const needsDisk = yield* Ref.make<
            | {
                readonly requiredBytes: number
                readonly availableBytes: number
              }
            | undefined
          >(undefined)
          const handleLine = (line: string) =>
            Effect.gen(function* () {
              const decoded = decodeMacosBuilderEvent(line)
              if (Option.isNone(decoded)) return
              const event = decoded.value
              if (event.event === "step" && event.step === "settle")
                yield* mintSettleDial
              else if (event.event === "guest_dialing")
                yield* Effect.forkScoped(answerGuest)
              else if (
                event.event === "needs_disk" &&
                event.requiredBytes !== undefined &&
                event.availableBytes !== undefined
              )
                yield* Ref.set(needsDisk, {
                  requiredBytes: event.requiredBytes,
                  availableBytes: event.availableBytes,
                })
              else if (event.event === "failed" && event.message !== undefined)
                yield* Ref.set(failure, event.message)
            })
          yield* Effect.all(
            [
              child.stdout.pipe(
                Stream.decodeText(),
                Stream.splitLines,
                Stream.runForEach(handleLine),
              ),
              Stream.runDrain(child.stderr),
            ],
            { concurrency: "unbounded", discard: true },
          )
          const exitCode = Number(yield* child.exitCode)
          yield* Queue.end(builderInput)
          const short = yield* Ref.get(needsDisk)
          if (
            exitCode === APPLE_MACOS_NEEDS_DISK_EXIT_CODE &&
            short !== undefined
          )
            return yield* Effect.fail(
              visorError({
                code: "resource_exhausted",
                message: `macOS needs ${gigabytes(short.requiredBytes)} free on this Mac to build its image, and it has ${gigabytes(short.availableBytes)}.`,
                retryable: true,
              }),
            )
          if (exitCode !== 0)
            return yield* Effect.fail(
              unavailable(
                (yield* Ref.get(failure)) ??
                  `The macOS image build stopped before it finished (exit ${String(exitCode)}). Run image build macos again to carry on from where it stopped.`,
              ),
            )
          const restoreImageBuild =
            yield* appleMacosGuestRestoreImageBuild(buildRoot)
          const templateRoot = path.join(imagesRoot, build.imageId)
          return yield* Effect.gen(function* () {
            yield* fs.makeDirectory(templateRoot, {
              recursive: true,
              mode: 0o700,
            })
            for (const fileName of APPLE_MACOS_ARTIFACTS)
              yield* runHostCommand({
                executable: "/bin/cp",
                arguments: [
                  "-c",
                  path.join(buildRoot, fileName),
                  path.join(templateRoot, fileName),
                ],
                what: `clone macOS image ${fileName}`,
              })
            const baseDisk = yield* describeTemplateArtifact({
              templateRoot,
              fileName: "base.img",
            })
            const auxiliaryStorage = yield* describeTemplateArtifact({
              templateRoot,
              fileName: "aux.img",
            })
            const hardwareModel = yield* describeTemplateArtifact({
              templateRoot,
              fileName: "hardware-model.bin",
            })
            const sealedAtEpochMs = yield* Clock.currentTimeMillis
            const sealed = yield* templates.seal({
              templateRoot,
              draft: {
                schemaVersion: VIRTUALIZATION_TEMPLATE_SCHEMA_VERSION,
                templateId: `${APPLE_MACOS_TEMPLATE_ID_PREFIX}.${restoreImageBuild}.${String(sealedAtEpochMs)}`,
                guest: { platform: "macos", architecture: "aarch64" },
                artifacts: { baseDisk, auxiliaryStorage, hardwareModel },
                baseFingerprint: yield* digestJson({
                  schemaVersion: VIRTUALIZATION_TEMPLATE_BASE_SCHEMA_VERSION,
                  baseDisk: baseDisk.sha256Digest,
                  auxiliaryStorage: auxiliaryStorage.sha256Digest,
                  hardwareModel: hardwareModel.sha256Digest,
                }),
                labels: { restoreImageBuild },
                sealedAtEpochMs,
              },
            })
            yield* fs
              .remove(buildRoot, { recursive: true, force: true })
              .pipe(Effect.ignore)
            const image: BackendImage = {
              name: "macos",
              platform: "macos",
              architecture: "arm64",
              digest: sealed.manifest.sealFingerprint,
              bytes:
                baseDisk.bytes + auxiliaryStorage.bytes + hardwareModel.bytes,
              record: { templateRoot },
            }
            return image
          }).pipe(
            Effect.onExit((exit) =>
              Exit.isSuccess(exit)
                ? Effect.void
                : fs
                    .remove(templateRoot, { recursive: true, force: true })
                    .pipe(Effect.ignore),
            ),
          )
        }),
      ).pipe(
        Effect.provideContext(services),
        Effect.mapError(asVisorError("visor could not build the macOS image")),
      )

    const check = Effect.gen(function* () {
      const problems: Array<string> = []
      if (process.platform !== "darwin")
        problems.push("Apple Virtualization runs only on macOS.")
      if (process.arch !== "arm64")
        problems.push("visor runs VMs on Apple silicon Macs only.")
      const helper = yield* fs
        .exists(helperPath)
        .pipe(Effect.orElseSucceed(() => false))
      if (!helper)
        problems.push(
          `The helper ${helperPath} is missing: run bun run --cwd packages/visor build:apple and sign:apple.`,
        )
      else {
        const observed = yield* observeHelper.pipe(Effect.result)
        if (observed._tag === "Failure")
          problems.push(
            `The helper ${helperPath} is not signed with the virtualization entitlement: ${observed.failure.message}`,
          )
      }
      const memoryBytes = Os.totalmem()
      return {
        hypervisor: "apple" as const,
        ready: problems.length === 0,
        problems,
        architecture: hostArchitecture(),
        cpus: Math.max(1, Os.cpus().length),
        memoryBytes,
        maxVms: Math.max(
          1,
          Math.floor(
            (memoryBytes - VM_MEMORY_BUDGET_BYTES) / VM_MEMORY_BUDGET_BYTES,
          ),
        ),
        helper,
      }
    })

    const buildImage: VmBackend["buildImage"] = (build) =>
      Effect.gen(function* () {
        if ((build.architecture ?? "arm64") !== "arm64")
          return yield* Effect.fail(
            visorError({
              code: "validation_failed",
              message: "Apple Virtualization builds arm64 images only.",
            }),
          )
        if (build.recipe === "macos") return yield* buildMacosImage(build)
        if (build.ipsw !== undefined)
          return yield* Effect.fail(
            visorError({
              code: "validation_failed",
              message: "--ipsw applies to the macos recipe only.",
            }),
          )
        const pins = yield* readUbuntuPins
        if (!pinsMatchMechanics(pins))
          return yield* Effect.fail(
            unavailable(
              "The image pins do not match the Ubuntu snapshot and builder image visor's Apple recipe was made for.",
            ),
          )
        const initPath = yield* initExecutable
        const init = yield* digestFile({ path: initPath })
        const recipe = appleLinuxTemplateRecipe({
          templateIdPrefix: APPLE_TEMPLATE_ID_PREFIX,
          extraPackages: pins.packages,
          imageCommands: [],
          initSha256: init.digest,
          fingerprintInputs: { recipe: pins.recipe },
          labels: {},
          guestName: APPLE_LINUX_GUEST_NAME,
        })
        const inputsRoot = path.join(
          input.home,
          "cache",
          pins.recipe,
          "apple-arm64",
        )
        yield* fetchAppleLinuxBuildInputs({
          inputsRoot,
          packages: recipe.packages,
        }).pipe(Effect.provide(FetchHttpClient.layer))
        const buildInputs = yield* recipe
          .verifyBuildInputs(inputsRoot, [])
          .pipe(
            Effect.mapError(
              asVisorError("The image's inputs are not as locked"),
            ),
          )
        const templateRoot = path.join(imagesRoot, build.imageId)
        const stagingRoot = path.join(templateRoot, ".staging")
        yield* fs.makeDirectory(stagingRoot, { recursive: true, mode: 0o700 })
        yield* fs.copyFile(initPath, path.join(stagingRoot, "visor-init"))
        yield* fs.writeFileString(
          path.join(stagingRoot, "build.sh"),
          recipe.buildScript,
        )
        yield* runHostCommand({
          executable: "docker",
          arguments: [
            "run",
            "--rm",
            "--platform",
            "linux/arm64",
            "-v",
            `${stagingRoot}:/staging:ro`,
            "-v",
            `${templateRoot}:/out`,
            "--network",
            "none",
            "-v",
            `${inputsRoot}:/inputs:ro`,
            buildInputs.image,
            "sh",
            "/staging/build.sh",
          ],
          environment: dockerEnvironment(),
          what: "build the Ubuntu 24.04 image",
        })
        const packagedKernel = path.join(templateRoot, "vmlinuz.packaged")
        yield* fs.writeFile(
          path.join(templateRoot, "vmlinuz"),
          yield* extractAppleLinuxKernelImage(
            yield* fs.readFile(packagedKernel),
          ),
        )
        yield* fs.remove(packagedKernel)
        yield* fs.remove(stagingRoot, { recursive: true })
        const kernel = yield* describeTemplateArtifact({
          templateRoot,
          fileName: "vmlinuz",
        })
        const baseDisk = yield* describeTemplateArtifact({
          templateRoot,
          fileName: "base.img",
        })
        const sealed = yield* templates.seal({
          templateRoot,
          draft: recipe.draft({
            baseDisk,
            kernel,
            baseFingerprint: yield* recipe.baseFingerprint({
              buildInputs,
              kernelDigest: kernel.sha256Digest,
            }),
          }),
        })
        const image: BackendImage = {
          name: pins.recipe,
          platform: "linux",
          architecture: "arm64",
          digest: sealed.manifest.sealFingerprint,
          bytes: baseDisk.bytes + kernel.bytes,
          record: { templateRoot },
        }
        return image
      }).pipe(
        Effect.provideContext(services),
        Effect.mapError(asVisorError("visor could not build the image")),
      )

    const importImage: NonNullable<VmBackend["importImage"]> = (imported) =>
      Effect.gen(function* () {
        const kernelFile = yield* visorKernel({
          hypervisor: "apple",
          architecture: "arm64",
        })
        const templateRoot = path.join(imagesRoot, imported.imageId)
        return yield* Effect.gen(function* () {
          yield* fs.makeDirectory(templateRoot, {
            recursive: true,
            mode: 0o700,
          })
          yield* fs.rename(
            imported.rootDisk,
            path.join(templateRoot, "base.img"),
          )
          yield* fs.chmod(path.join(templateRoot, "base.img"), 0o644)
          yield* fs.copyFile(
            kernelFile.path,
            path.join(templateRoot, "vmlinuz"),
          )
          yield* fs.chmod(path.join(templateRoot, "vmlinuz"), 0o644)
          const kernel = yield* describeTemplateArtifact({
            templateRoot,
            fileName: "vmlinuz",
          })
          const baseDisk = yield* describeTemplateArtifact({
            templateRoot,
            fileName: "base.img",
          })
          const fingerprint = yield* importedImageFingerprint({
            rootDiskDigest: baseDisk.sha256Digest,
            sourceDigest: imported.sourceDigest,
            kernelDigest: kernel.sha256Digest,
            initDigest: imported.initDigest,
          })
          yield* templates.seal({
            templateRoot,
            draft: {
              schemaVersion: VIRTUALIZATION_TEMPLATE_SCHEMA_VERSION,
              templateId: `${APPLE_IMPORTED_TEMPLATE_ID_PREFIX}.${fingerprint.replace(/^sha256:/u, "").slice(0, 16)}`,
              guest: { platform: "linux", architecture: "aarch64" },
              artifacts: { baseDisk, kernel, initialRamdisk: null },
              kernelCommandLine: APPLE_LINUX_VISOR_INIT_KERNEL_COMMAND_LINE,
              baseFingerprint: fingerprint,
              labels: {},
              sealedAtEpochMs: yield* Clock.currentTimeMillis,
            },
          })
          const image: BackendImage = {
            name: imported.name,
            platform: "linux",
            architecture: "arm64",
            digest: fingerprint,
            bytes: baseDisk.bytes + kernel.bytes,
            record: { templateRoot },
          }
          return image
        }).pipe(
          Effect.onExit((exit) =>
            Exit.isSuccess(exit)
              ? Effect.void
              : fs
                  .remove(templateRoot, { recursive: true, force: true })
                  .pipe(Effect.ignore),
          ),
        )
      }).pipe(
        Effect.provideContext(services),
        Effect.mapError(
          asVisorError("visor could not keep the imported image"),
        ),
      )

    const removeImage: VmBackend["removeImage"] = (image) =>
      Effect.gen(function* () {
        const record = yield* decodeImageRecord(image.record)
        yield* fs.remove(record.templateRoot, { recursive: true, force: true })
      }).pipe(Effect.mapError(asVisorError("visor could not remove the image")))

    const packRoot = path.join(
      privateStateRoot,
      APPLE_VIRTUALIZATION_PACK_CACHE_DIRECTORY,
    )

    const consoleTail = (vmId: string) =>
      readConsoleTail({
        fs,
        path: path.join(
          privateStateRoot,
          "places",
          createHash("sha256").update(vmId).digest("hex"),
          "console.log",
        ),
        tailBytes: APPLE_CONSOLE_TAIL_BYTES,
        lineCharacters: APPLE_CONSOLE_LINE_CHARACTERS,
        lines: APPLE_CONSOLE_TAIL_LINES,
      })

    const removeSave: VmBackend["removeSave"] = (save) =>
      Effect.gen(function* () {
        const record = yield* decodePackRecord(save)
        yield* fs.remove(path.join(packRoot, record.packCacheRef), {
          recursive: true,
          force: true,
        })
      }).pipe(
        Effect.mapError(asVisorError("visor could not remove the saved files")),
      )

    const lost: VmBackend["lost"] = (save) =>
      Effect.gen(function* () {
        const record = yield* decodePackRecord(save)
        const files = [
          APPLE_VIRTUALIZATION_PACK_CACHE_DISK_FILE,
          ...(record.machineSaveScope === undefined
            ? []
            : [APPLE_VIRTUALIZATION_MACHINE_STATE_FILE]),
        ]
        for (const file of files)
          if (
            !(yield* fs.exists(path.join(packRoot, record.packCacheRef, file)))
          )
            return Option.some(
              `its ${file} is no longer in ${path.join(packRoot, record.packCacheRef)}`,
            )
        return Option.none()
      }).pipe(
        Effect.mapError(
          asVisorError("visor could not look for the saved files"),
        ),
      )

    const start = (
      request: BackendStart & { readonly from: BackendFrom },
    ): Effect.Effect<BackendVm, VisorError, Scope.Scope> =>
      Effect.gen(function* () {
        if (request.readOnlyDisks.length > 0)
          return yield* Effect.fail(
            visorError({
              code: "validation_failed",
              message:
                "Apple Virtualization VMs take no extra read-only disks in visor 0.1.0; its one read-only disk slot holds visor's agent.",
            }),
          )
        const imageRecord = yield* decodeImageRecord(request.image.record).pipe(
          Effect.mapError(
            asVisorError("The image record is not in visor's shape"),
          ),
        )
        const pack: PackRecord | undefined =
          request.from.kind === "image"
            ? undefined
            : yield* decodePackRecord(
                request.from.kind === "save"
                  ? request.from.save
                  : request.from.snapshot,
              ).pipe(
                Effect.mapError(
                  asVisorError("The saved VM's record is not in visor's shape"),
                ),
              )
        const restoring = request.from.kind === "save"
        const template = yield* templates
          .load(pack?.templateRoot ?? imageRecord.templateRoot)
          .pipe(Effect.mapError(asVisorError("visor could not load the image")))
        const isMacos = template.manifest.guest.platform === "macos"
        if (isMacos && (restoring || pack !== undefined))
          return yield* Effect.fail(
            visorError({
              code: "validation_failed",
              message:
                "macOS VMs cannot be restored from saves or started from setup snapshots.",
            }),
          )
        if (isMacos)
          yield* Effect.acquireRelease(
            Ref.modify(activeMacosVms, (count) =>
              count >= APPLE_MACOS_MAX_VMS ? [false, count] : [true, count + 1],
            ).pipe(
              Effect.flatMap((admitted) =>
                admitted
                  ? Effect.void
                  : Effect.fail(
                      visorError({
                        code: "resource_exhausted",
                        message:
                          "This Mac is already running two macOS VMs, the most macOS allows. Stop one, including any in another app, and try again.",
                        retryable: true,
                      }),
                    ),
              ),
            ),
            () => Ref.update(activeMacosVms, (count) => Math.max(0, count - 1)),
          )
        const helperObservation = yield* observeHelper.pipe(
          Effect.mapError(asVisorError("visor could not check its helper")),
        )
        const helperArtifactDigest = helperObservation.helperArtifactDigest
        const agentDisk = yield* makeAgentDisk(isMacos ? "macos" : "linux")
        const baseDisk = template.manifest.artifacts.baseDisk
        const diskBytes = Math.max(request.size.diskBytes, baseDisk.bytes)
        const fromDigest = pack?.diskStateDigest ?? baseDisk.sha256Digest
        const fromBytes = pack?.diskBytes ?? baseDisk.bytes
        if (restoring && pack !== undefined && pack.diskBytes !== diskBytes)
          return yield* Effect.fail(
            visorError({
              code: "validation_failed",
              message:
                "A VM restored from a save keeps the disk size it was saved with.",
            }),
          )
        const diskStateDigest =
          diskBytes === fromBytes
            ? fromDigest
            : yield* appleGrownDiskDigest({
                baseDigest: fromDigest,
                bytes: diskBytes,
              })
        const nat = request.network.mode === "nat"
        const networkCard = request.network.mode === "proxy"
        const lease = yield* Ref.make(
          yield* mintLease({
            leaseId: `lease:${request.vmId}`,
            expiresAtEpochMs:
              request.expiresAtEpochMs ?? APPLE_LEASE_WITHOUT_EXPIRY_EPOCH_MS,
          }),
        )
        const machineSaveScope = isMacos
          ? undefined
          : (pack?.machineSaveScope ?? hex(8))
        const placeRef = `place:${request.vmId}`
        const bindings: AppleVirtualizationVmBindings = {
          vmId: request.vmId,
          machine: {
            restoreImageDigest: baseDisk.sha256Digest,
            hardwareModelDigest:
              template.platformArtifactDigests.hardwareModelDigest,
            auxiliaryStorageDigest:
              template.platformArtifactDigests.auxiliaryStorageDigest,
            machineIdentity:
              restoring && pack?.machineIdentity !== undefined
                ? pack.machineIdentity
                : `machine:${request.vmId}`,
            helperArtifactDigest,
            runtimeArtifactDigest: agentDisk.sha256,
            diskGeneration: 1,
            diskStateDigest,
            restoreCompatibilityFingerprint:
              yield* appleVirtualizationRestoreCompatibilityFingerprint({
                providerId: "visor",
                profileId: isMacos
                  ? APPLE_VIRTUALIZATION_MACOS_PROFILE_ID
                  : APPLE_VIRTUALIZATION_LINUX_PROFILE_ID,
                templateSealFingerprint: template.manifest.sealFingerprint,
                helperArtifactDigest,
                hostOsProductVersion: Os.release(),
                hostChipBrand: Os.cpus()[0]?.model ?? "unknown",
                cpuCount: request.size.cpus,
                memoryBytes: request.size.memoryBytes,
                writableDiskBytes: diskBytes,
              }),
            execServerChannel: {
              transport: "virtio_socket",
              channelIdentity: `agent:${request.vmId}`,
              contextId: APPLE_VIRTUALIZATION_GUEST_CONTEXT_ID,
              port: APPLE_VIRTUALIZATION_EXEC_SERVER_PORT,
            },
            ...(nat ? { networkMode: "nat" as const } : {}),
          },
        }
        const instanceId = `vm-${hex(12)}`
        const credential = Base64Url.encode(randomBytes(32))
        const link = yield* input.linkHost.expect({ instanceId, credential })
        const startup: AppleVirtualizationBrokerStartupConfiguration = {
          schemaVersion: VIRTUALIZATION_BROKER_STARTUP_SCHEMA_VERSION,
          protocolVersion: APPLE_VIRTUALIZATION_BROKER_PROTOCOL_VERSION,
          privateStateRoot,
          guestProfile: {
            ...template.brokerGuestProfile,
            attachedDisk: {
              path: agentDisk.path,
              sha256Digest: agentDisk.sha256,
            },
          },
          networkModes: nat ? ["nat", "none"] : ["none"],
          capacity: {
            minimumFreeDiskBytes: APPLE_HOST_DISK_RESERVE_BYTES,
            cpuCount: request.size.cpus,
            memoryBytes: request.size.memoryBytes,
            writableDiskBytes: diskBytes,
            maximumFrameBytes:
              APPLE_VIRTUALIZATION_BROKER_HARD_MAXIMUM_FRAME_BYTES,
            maximumInFlightOperations: 4,
            maximumRetainedNonces:
              APPLE_VIRTUALIZATION_RUNTIME_MAXIMUM_RETAINED_NONCES,
          },
          vmId: request.vmId,
          lease: yield* Ref.get(lease),
          helperRequirement: {
            expectedHelperArtifactDigest: helperArtifactDigest,
            maximumAttestationAgeMs: APPLE_OBSERVATION_AGE_MS,
            maximumFutureSkewMs: APPLE_FUTURE_SKEW_MS,
          },
          maximumRequestLifetimeMs: 30_000,
          maximumFutureSkewMs: APPLE_FUTURE_SKEW_MS,
          ...(machineSaveScope === undefined ? {} : { machineSaveScope }),
          execServerDial: {
            port: APPLE_VIRTUALIZATION_EXEC_SERVER_DIAL_PORT,
            instanceId,
            credential,
            handoverSocketPath: input.dialIn.handoverSocketPath,
            notifySocketPath: input.dialIn.notifySocketPath,
          },
        }
        const sessionInput: Types.Mutable<
          Parameters<typeof openAppleVirtualizationBrokerSession>[0]
        > = {
          helperPath,
          startupConfiguration: startup,
        }
        if (!networkCard) sessionInput.networkCard = false
        if (isMacos)
          sessionInput.exchangeDeadline =
            APPLE_VIRTUALIZATION_MACOS_BROKER_EXCHANGE_DEADLINE
        const session = yield* openAppleVirtualizationBrokerSession(
          sessionInput,
        ).pipe(
          Effect.mapError(asVisorError("visor could not start its helper")),
        )
        if (networkCard && session.networkCard === undefined)
          return yield* Effect.fail(
            unavailable(
              `A VM with a proxy needs the network program beside ${helperPath}; build it with bun run --cwd packages/visor build:network.`,
            ),
          )
        const attestation = yield* Effect.gen(function* () {
          return yield* AppleVirtualizationHelperAttestationService
        }).pipe(
          Effect.provide(
            makeAppleVirtualizationHelperAttestationLayer({
              schemaVersion:
                VIRTUALIZATION_HELPER_ATTESTATION_POLICY_SCHEMA_VERSION,
              protocolVersion: APPLE_VIRTUALIZATION_BROKER_PROTOCOL_VERSION,
              expectedHelperArtifactDigest: helperArtifactDigest,
              maximumObservationAgeMs: APPLE_OBSERVATION_AGE_MS,
              maximumFutureSkewMs: APPLE_FUTURE_SKEW_MS,
            }),
          ),
          Effect.mapError(asVisorError("visor could not trust its helper")),
        )
        const observed = yield* Effect.cachedWithTTL(
          observeHelper,
          APPLE_OBSERVATION_AGE_MS / 2,
        )
        const vm = yield* makeAppleVirtualizationVm({
          session,
          bindings,
          lease,
          helperObservation,
          observeHelper: observed,
          attestation,
          ...(pack !== undefined && !restoring
            ? { packCacheRef: pack.packCacheRef }
            : {}),
        }).pipe(Effect.mapError(fromLifecycle))
        const accepted = (operation: AppleVirtualizationBrokerOperation) =>
          vm.accepted(operation).pipe(Effect.mapError(fromLifecycle))
        const released = yield* Effect.cached(
          vm.release.pipe(
            Effect.ignore,
            Effect.andThen(link.release("The VM was deleted.")),
          ),
        )
        yield* Effect.addFinalizer(() => released)
        if (restoring && pack !== undefined)
          yield* accepted({
            _tag: "allocate",
            packCacheRef: pack.packCacheRef,
            restoreMachine: true,
          })
        else yield* vm.allocate.pipe(Effect.mapError(fromLifecycle))
        const prepare = Effect.gen(function* () {
          for (let tried = 1; ; tried += 1) {
            const response = yield* vm
              .submit({ _tag: "prepare_place", placeRef })
              .pipe(Effect.mapError(fromLifecycle))
            const result = response.result
            if (result._tag === "accepted") return
            const retry =
              result._tag === "refused" &&
              result.code === "capacity_exhausted" &&
              result.retryable &&
              tried < APPLE_PREPARE_TRIES
            if (!retry)
              yield* Effect.fail(
                visorError({
                  code:
                    result._tag === "refused" &&
                    result.code === "capacity_exhausted"
                      ? "resource_exhausted"
                      : "provider_unavailable",
                  message:
                    result._tag === "refused" &&
                    result.code === "machine_restore_failed"
                      ? `The VM could not be restored from its saved memory (a locked Mac cannot restore saved VMs): ${result.message}`
                      : result.message,
                  retryable: result._tag === "refused" && result.retryable,
                }),
              )
            yield* Effect.sleep(APPLE_PREPARE_PAUSE)
          }
        })
        yield* prepare
        if (networkCard && session.networkCard !== undefined)
          yield* writeEgress(session.networkCard.egressFile, request.network)
        const guestStopped = vm.observe.pipe(
          Effect.map(
            (observation) =>
              observation.state === "recovering" ||
              observation.state === "released",
          ),
          Effect.orElseSucceed(() => false),
        )
        yield* awaitAgentBoot({
          vmId: request.vmId,
          connected: link.connected(
            request.bootWaitMs ??
              (isMacos ? APPLE_MACOS_BOOT_WAIT_MS : APPLE_BOOT_WAIT_MS),
          ),
          stopped: guestStopped,
          consoleLines: consoleTail(request.vmId),
        })
        const target: ExecServerSocketTarget<VisorError> = {
          path: `visor:${request.vmId}`,
          dial: link.openStream,
        }
        const fence = yield* Ref.make(fenceOf(yield* Ref.get(lease)))
        const admit = (next: AppleLease) =>
          Effect.gen(function* () {
            const metadata = fenceOf(next)
            const answer = yield* exchangeExecServer(
              target,
              {
                protocol: EXEC_COMMAND_PROTOCOL_VERSION,
                commandId: `admit:${request.vmId}:${String(next.epoch)}`,
                action: "admit",
                leaseId: metadata.leaseId,
                epoch: metadata.epoch,
                hostTimeUnixMs: yield* Clock.currentTimeMillis,
              },
              [metadata],
            ).pipe(
              Effect.timeoutOrElse({
                duration: Duration.millis(APPLE_FENCE_WAIT_MS),
                orElse: () =>
                  Effect.fail(
                    visorError({
                      code: "transport_failed",
                      message: `The agent of ${request.vmId} did not take its fence within ${String(APPLE_FENCE_WAIT_MS / 1_000)} s.`,
                    }),
                  ),
              }),
            )
            const taken =
              typeof answer === "object" &&
              answer !== null &&
              "disposition" in answer &&
              answer.disposition === "accepted" &&
              "epoch" in answer &&
              answer.epoch === metadata.epoch
            if (!taken)
              yield* Effect.fail(
                unavailable(`The agent of ${request.vmId} refused its fence.`),
              )
            yield* Ref.set(fence, metadata)
          })
        yield* admit(yield* Ref.get(lease))
        if (restoring)
          yield* reseedGuestEntropy({
            fence: yield* Ref.get(fence),
            argv: visorInitEntropyReseed,
            commandId: `entropy:${request.vmId}`,
            entropy: Effect.sync(
              () => new Uint8Array(randomBytes(APPLE_ENTROPY_BYTES)),
            ),
            run: (run: ExecRunRequest) =>
              exchangeExecServer(target, run).pipe(
                Effect.flatMap((response) =>
                  requireExecRunResponse({ request: run, response }),
                ),
              ),
          }).pipe(
            Effect.mapError(
              asVisorError("The restored VM did not take fresh entropy"),
            ),
          )
        const quiesceGuest = Effect.gen(function* () {
          const current = yield* Ref.get(fence)
          yield* exchangeExecServer(target, {
            protocol: EXEC_COMMAND_PROTOCOL_VERSION,
            commandId: `quiesce:${request.vmId}:${hex(6)}`,
            action: "quiesce",
            leaseId: current.leaseId,
            epoch: current.epoch,
          })
        })
        const exportPack = (machine: boolean) =>
          Effect.gen(function* () {
            yield* quiesceGuest
            const stagingRef = `staging-${hex(16)}`
            const publishedRef = hex(32)
            yield* accepted(
              machine
                ? { _tag: "save_machine", placeRef, packCacheRef: stagingRef }
                : {
                    _tag: "export_pack_cache",
                    placeRef,
                    packCacheRef: stagingRef,
                  },
            )
            const sealed = yield* awaitAppleVirtualizationSeal(
              accepted({
                _tag: "seal_pack_cache",
                packCacheRef: stagingRef,
                publishedRef,
              }),
            )
            if (machine && !("machineState" in sealed))
              return yield* Effect.fail(
                unavailable(
                  "The helper verified the VM's disk but not its memory.",
                ),
              )
            yield* fs.rename(
              path.join(packRoot, stagingRef),
              path.join(packRoot, publishedRef),
            )
            const record: BackendRecord = {
              templateRoot: imageRecord.templateRoot,
              packCacheRef: publishedRef,
              diskStateDigest: sealed.packCacheDisk.diskStateDigest,
              diskBytes: sealed.packCacheDisk.bytes,
              ...(machine
                ? {
                    machineSaveScope,
                    machineIdentity: bindings.machine.machineIdentity,
                    memoryBytes: request.size.memoryBytes,
                    cpus: request.size.cpus,
                    networkCard,
                  }
                : {}),
            }
            const saved: BackendSave = {
              bytes:
                sealed.packCacheDisk.bytes +
                ("machineState" in sealed ? sealed.machineState.bytes : 0),
              record,
            }
            return saved
          }).pipe(Effect.mapError(asVisorError("visor could not save the VM")))
        const usedShares = new Set<number>()
        const backendVm: BackendVm = {
          vmId: request.vmId,
          lease: Effect.map(Ref.get(lease), publicLease),
          agent: {
            fence: Ref.get(fence),
            openStream: link.openStream,
            alive: link.alive,
            end: link.end,
          },
          stopped: guestStopped,
          transferLease: (expiresAtEpochMs) =>
            Effect.gen(function* () {
              const next = yield* vm
                .transferLease(
                  expiresAtEpochMs === undefined ? {} : { expiresAtEpochMs },
                )
                .pipe(Effect.mapError(fromLifecycle))
              yield* admit(next)
              return publicLease(next)
            }),
          renewLease: (expiresAtEpochMs) =>
            vm
              .renewLease(expiresAtEpochMs)
              .pipe(Effect.map(publicLease), Effect.mapError(fromLifecycle)),
          pause: accepted({ _tag: "quiesce", placeRef }).pipe(Effect.asVoid),
          resume: accepted({ _tag: "prepare_place", placeRef }).pipe(
            Effect.asVoid,
          ),
          stats: Effect.gen(function* () {
            const sampled = yield* accepted({ _tag: "sample" })
            if (!("resourceSample" in sampled))
              return yield* Effect.fail(
                unavailable("The helper returned no sample."),
              )
            return {
              cpus: sampled.resourceSample.cpuCount,
              memoryBytes: sampled.resourceSample.memoryLimitBytes,
              diskBytes: sampled.resourceSample.writableDiskLimitBytes,
              diskAllocatedBytes:
                sampled.resourceSample.writableDiskAllocatedBytes,
              agentConnected: yield* link.alive,
            }
          }),
          setNetwork: (network) =>
            session.networkCard === undefined
              ? Effect.fail(
                  visorError({
                    code: "validation_failed",
                    message:
                      "This VM was started without a network card, so its network cannot change; start it with a proxy or swap network.",
                  }),
                )
              : writeEgress(session.networkCard.egressFile, network),
          attachShare: (share) =>
            Effect.gen(function* () {
              let device = 1
              while (usedShares.has(device)) device += 1
              if (device > APPLE_VIRTUALIZATION_SPARE_SHARE_DEVICES)
                return yield* Effect.fail(
                  visorError({
                    code: "resource_exhausted",
                    message: `An Apple VM holds at most ${String(APPLE_VIRTUALIZATION_SPARE_SHARE_DEVICES)} folders.`,
                  }),
                )
              const name = createHash("sha256").update(share.host).digest("hex")
              yield* accepted({
                _tag: "attach_shares",
                placeRef,
                shareDevice: device,
                sharedDirectories: [
                  { name, hostPath: share.host, readOnly: share.readOnly },
                ],
              })
              usedShares.add(device)
              const mount = `${isMacos ? APPLE_MACOS_SHARE_ROOT : APPLE_SHARE_ROOT}/${String(device)}`
              return {
                device,
                guestCommands: isMacos
                  ? [
                      `mkdir -p ${mount}`,
                      `if [ "$(stat -f %d ${mount})" = "$(stat -f %d ${mount}/..)" ]; then /sbin/mount_virtiofs visor-folders-${String(device)} ${mount}; fi`,
                    ]
                  : [
                      `mkdir -p ${mount}`,
                      `mountpoint -q ${mount} || mount -t virtiofs visor-folders-${String(device)} ${mount}`,
                    ],
                guestSource: `${mount}/${name}`,
              }
            }),
          detachShare: (device) =>
            accepted({
              _tag: "release_shares",
              placeRef,
              shareDevice: device,
            }).pipe(
              Effect.andThen(Effect.sync(() => usedShares.delete(device))),
              Effect.asVoid,
            ),
          save: isMacos
            ? Effect.fail(
                visorError({
                  code: "validation_failed",
                  message: "macOS VMs cannot be saved, restored or forked.",
                }),
              )
            : exportPack(true),
          snapshot: isMacos
            ? Effect.fail(
                visorError({
                  code: "validation_failed",
                  message:
                    "Setup snapshots are for Linux images; macOS VMs boot straight from their image.",
                }),
              )
            : exportPack(false),
          close: released,
        }
        return backendVm
      }).pipe(
        Effect.mapError(asVisorError("visor could not start the VM")),
        Effect.provideContext(services),
      )

    const writeEgress = (file: string, network: BackendNetwork) =>
      (network.mode === "proxy"
        ? fs.writeFileString(file, `${network.egress}\n`, { mode: 0o600 })
        : fs.remove(file, { force: true })
      ).pipe(
        Effect.mapError(asVisorError("visor could not aim the VM's network")),
      )

    const backend: VmBackend = {
      hypervisor: "apple",
      check,
      buildImage,
      importImage,
      removeImage,
      start,
      removeSave,
      lost,
    }
    return backend
  })
