import {
  countRunningFirecrackerCells,
  FIRECRACKER_CELLS_RUNNING_CODE,
  firecrackerRunningRefusal,
} from "#visor/firecracker/running-cells"
import { publishFirecrackerBrokerFiles } from "#visor/firecracker/publication"
import { Effect, FileSystem, Option, Path, Schema } from "effect"
import { spawnFirecrackerHostCommand } from "#visor/firecracker/host-process"
import {
  FirecrackerBrokerConfigurationSchema,
  FirecrackerPackageFilePathSchema,
  FirecrackerPrivilegedBrokerError,
} from "#visor/firecracker/protocol"
import { hashManagedGuestFile } from "#visor/firecracker/guest-image"
import { loadFirecrackerManagedImage } from "#visor/firecracker/image-runtime"
import { firecrackerHostSupported } from "#visor/firecracker/host-architecture"
import {
  firecrackerInstallPaths,
  type FirecrackerInstallLayout,
} from "#visor/firecracker/install-layout"
import { randomBytes, randomUUIDv4 } from "#visor/shared/crypto"
import * as Hex from "effect/encoding/Hex"

export const FirecrackerBrokerInstallRequestSchema = Schema.Struct({
  configuration: FirecrackerBrokerConfigurationSchema,
  files: Schema.Array(
    Schema.Struct({
      source: FirecrackerPackageFilePathSchema,
      relativePath: Schema.String.check(
        Schema.isPattern(/^[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)*$/u),
        Schema.makeFilter((value) =>
          value.split("/").some((part) => part === "." || part === "..")
            ? "Canonical release paths are required."
            : undefined,
        ),
      ),
      sha256: Schema.String.check(Schema.isPattern(/^sha256:[a-f0-9]{64}$/u)),
      bytes: Schema.Int.check(Schema.isGreaterThan(0)),
      executable: Schema.Boolean,
    }),
  ).check(Schema.isMinLength(4), Schema.isMaxLength(32)),
})
const FIRECRACKER_WORKER_COMMAND_NAME = /^[a-z][a-z0-9-]{0,31}$/u

const refused = (code: string, detail: string) =>
  new FirecrackerPrivilegedBrokerError({
    code,
    message: `Managed Firecracker installation was refused (${code}): ${detail}`,
  })

export const installFirecrackerPrivilegedBroker = (
  input: Schema.Schema.Type<typeof FirecrackerBrokerInstallRequestSchema>,
  options: {
    readonly layout: FirecrackerInstallLayout
    readonly whenIdle: boolean
    readonly workerCommand?: string
  },
) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const request = yield* Schema.decodeUnknownEffect(
      FirecrackerBrokerInstallRequestSchema,
      { onExcessProperty: "error" },
    )(input)
    if (
      !firecrackerHostSupported(process.platform, process.arch) ||
      process.getuid?.() !== 0
    )
      return yield* Effect.fail(
        refused(
          "root_linux_kvm_host_required",
          "run the installer as root on a Linux x64 or arm64 KVM host.",
        ),
      )
    const config = request.configuration
    const imageArchitecture =
      config.vms.managedImage.platform === "linux/arm64" ? "arm64" : "x64"
    if (imageArchitecture !== process.arch)
      return yield* Effect.fail(
        refused(
          "host_architecture_mismatch",
          `the image is built for ${imageArchitecture} and this host is ${process.arch}.`,
        ),
      )
    const root = config.locator.releaseRoot
    const layout = options.layout
    const installPaths = firecrackerInstallPaths(layout)
    if (
      path.dirname(root) !== layout.releasesRoot ||
      !/^[a-f0-9]{64}$/u.test(path.basename(root)) ||
      config.locator.socketPath !== installPaths.socketPath ||
      config.locator.credentialPath !== installPaths.credentialPath ||
      config.kernel.namespacePrefix !== layout.namespacePrefix
    )
      return yield* Effect.fail(
        refused(
          "installation_paths",
          "the release root, broker socket or credential path is not the one this installer publishes.",
        ),
      )
    const trustedDirectory = (target: string) =>
      Effect.gen(function* () {
        yield* fs.makeDirectory(target, { recursive: true, mode: 0o755 })
        for (
          let current = target;
          current !== "/";
          current = path.dirname(current)
        ) {
          const info = yield* fs.stat(current)
          if (
            (yield* fs.realPath(current)) !== current ||
            info.type !== "Directory" ||
            Option.getOrUndefined(info.uid) !== 0 ||
            (info.mode & 0o022) !== 0
          )
            return yield* Effect.fail(
              refused(
                "untrusted_installation_parent",
                `${current} is not a canonical directory that root owns and only root can write.`,
              ),
            )
        }
        return undefined
      })
    for (const parent of [
      path.dirname(root),
      layout.configRoot,
      layout.stateRoot,
      layout.runRoot,
      "/etc/systemd/system",
    ])
      yield* trustedDirectory(parent)
    const names = new Set(request.files.map((file) => file.relativePath))
    if (
      names.size !== request.files.length ||
      !names.has("broker") ||
      !names.has("worker") ||
      !names.has("image/manifest.json")
    )
      return yield* Effect.fail(
        refused(
          "release_inventory",
          "the release lists a path twice, or lacks broker, worker or image/manifest.json.",
        ),
      )
    const { configPath, locatorPath, callerRecordPath, servicePath } =
      installPaths
    const workerCommand = options.workerCommand
    if (
      workerCommand !== undefined &&
      !FIRECRACKER_WORKER_COMMAND_NAME.test(workerCommand)
    )
      return yield* Effect.fail(
        refused(
          "worker_command",
          `${workerCommand} is not a command name the broker starts its worker with.`,
        ),
      )
    const workerStart =
      workerCommand === undefined
        ? `${root}/worker`
        : `${root}/worker ${workerCommand}`
    const callerRecord = JSON.stringify(config.caller)
    const serviceName = layout.serviceName
    const service = `[Unit]\nDescription=${layout.serviceDescription}\nAfter=local-fs.target\nStartLimitIntervalSec=30\nStartLimitBurst=5\n[Service]\nType=simple\nUser=root\nExecStart=${root}/broker serve --socket-directory ${layout.runRoot} ${configPath} ${workerStart}\nKillMode=control-group\nTimeoutStopSec=45\nRestart=on-failure\nRestartSec=2\nUMask=0077\n[Install]\nWantedBy=multi-user.target\n`
    const result = {
      releaseRoot: root,
      locatorPath,
      configPath,
      servicePath,
      serviceEnabled: true,
      serviceStarted: false,
    }
    const systemctl = (...arguments_: ReadonlyArray<string>) =>
      Effect.scoped(
        Effect.gen(function* () {
          const child = yield* spawnFirecrackerHostCommand(
            "systemctl",
            arguments_,
            { stdin: "ignore", stdout: "ignore", stderr: "inherit" },
          )
          const exitCode = yield* child.exitCode
          if (exitCode !== 0)
            return yield* Effect.fail(
              refused(
                "service_enable",
                `systemctl ${arguments_.join(" ")} exited with ${String(exitCode)}.`,
              ),
            )
          return undefined
        }),
      )
    const systemctlExit = (...arguments_: ReadonlyArray<string>) =>
      Effect.scoped(
        Effect.gen(function* () {
          const child = yield* spawnFirecrackerHostCommand(
            "systemctl",
            arguments_,
            { stdin: "ignore", stdout: "ignore", stderr: "ignore" },
          )
          return Number(yield* child.exitCode)
        }),
      ).pipe(Effect.orElseSucceed(() => 1))
    const enableService = systemctl("daemon-reload").pipe(
      Effect.andThen(systemctl("enable", serviceName)),
    )
    const pruneEarlierInstalls = (input: {
      readonly kept: ReadonlySet<string>
      readonly asideStamp: string
    }) =>
      Effect.gen(function* () {
        const releases = path.dirname(root)
        const asideRoots = [
          `${layout.configRoot}/replaced`,
          `${layout.stateRoot}/replaced`,
        ]
        const candidates = [
          ...(yield* fs
            .readDirectory(releases)
            .pipe(Effect.orElseSucceed(() => [])))
            .map((name) => path.join(releases, name))
            .filter((target) => !input.kept.has(target)),
          ...(yield* Effect.forEach(asideRoots, (folder) =>
            fs.readDirectory(folder).pipe(
              Effect.map((names) =>
                names
                  .filter((name) => name !== input.asideStamp)
                  .map((name) => path.join(folder, name)),
              ),
              Effect.orElseSucceed(() => []),
            ),
          )).flat(),
        ]
        return yield* Effect.forEach(candidates, (target) =>
          fs.remove(target, { recursive: true, force: true }).pipe(
            Effect.as(Option.some(target)),
            Effect.catch((error) =>
              Effect.logWarning(
                `The earlier Firecracker install at ${target} was not removed: ${error.message}`,
              ).pipe(Effect.as(Option.none<string>())),
            ),
          ),
        ).pipe(Effect.map((removed) => removed.flatMap(Option.toArray)))
      })
    const lock = installPaths.lockPath
    const lockHolder = "holder.pid"
    const lockBusy = (holder: Option.Option<number>) =>
      new FirecrackerPrivilegedBrokerError({
        code: "install_locked",
        message: Option.isSome(holder)
          ? `Another Firecracker install is running (pid ${holder.value}).`
          : "Another Firecracker install is running.",
      })
    const placeLock = Effect.gen(function* () {
      const staged = `${lock}.${yield* randomUUIDv4}`
      return yield* Effect.gen(function* () {
        yield* fs.makeDirectory(staged, { mode: 0o700 })
        yield* fs.writeFileString(
          path.join(staged, lockHolder),
          `${process.pid}\n`,
          { mode: 0o600 },
        )
        return yield* fs.rename(staged, lock).pipe(
          Effect.as(true),
          Effect.catch((error) =>
            fs
              .exists(lock)
              .pipe(
                Effect.flatMap((held) =>
                  held ? Effect.succeed(false) : Effect.fail(error),
                ),
              ),
          ),
        )
      }).pipe(
        Effect.ensuring(
          fs
            .remove(staged, { recursive: true, force: true })
            .pipe(Effect.ignore),
        ),
      )
    })
    const lockHolderPid = fs.readFileString(path.join(lock, lockHolder)).pipe(
      Effect.map((text) => Number(text.trim())),
      Effect.map((pid) =>
        Number.isSafeInteger(pid) && pid > 0 ? Option.some(pid) : Option.none(),
      ),
      Effect.orElseSucceed(() => Option.none<number>()),
    )
    const processAlive = (pid: number) =>
      Effect.sync(() => {
        try {
          process.kill(pid, 0)
          return true
        } catch (cause) {
          return !Schema.is(Schema.Struct({ code: Schema.Literal("ESRCH") }))(
            cause,
          )
        }
      })
    const acquireLock = Effect.gen(function* () {
      if (yield* placeLock) return undefined
      const holder = yield* lockHolderPid
      if (Option.isSome(holder) && (yield* processAlive(holder.value)))
        return yield* Effect.fail(lockBusy(holder))
      yield* fs.remove(lock, { recursive: true, force: true })
      if (yield* placeLock) return undefined
      return yield* Effect.fail(lockBusy(yield* lockHolderPid))
    })
    return yield* Effect.acquireUseRelease(
      acquireLock,
      () =>
        Effect.gen(function* () {
          const validateRelease = (release: string) =>
            Effect.gen(function* () {
              for (const file of request.files) {
                const destination = path.join(release, file.relativePath)
                const info = yield* fs.stat(destination)
                if (
                  (yield* fs.realPath(destination)) !== destination ||
                  Option.getOrUndefined(info.uid) !== 0 ||
                  (info.mode & 0o777) !== (file.executable ? 0o555 : 0o444)
                )
                  return yield* Effect.fail(
                    refused(
                      "release_file_owner",
                      `${destination} is not a canonical root-owned file of mode ${file.executable ? "0555" : "0444"}.`,
                    ),
                  )
                const actual = yield* hashManagedGuestFile(
                  destination,
                  file.bytes,
                )
                if (
                  actual.sha256 !== file.sha256 ||
                  actual.bytes !== file.bytes
                )
                  return yield* Effect.fail(
                    refused(
                      "release_digest",
                      `${destination} is not the ${file.bytes} bytes of ${file.sha256} the request lists.`,
                    ),
                  )
              }
              const image = yield* loadFirecrackerManagedImage(
                path.join(release, "image"),
              )
              if (
                !Schema.toEquivalence(
                  FirecrackerBrokerConfigurationSchema.fields.vms.fields
                    .managedImage,
                )(image, config.vms.managedImage)
              )
                return yield* Effect.fail(
                  refused(
                    "image_configuration",
                    "the image in the release differs from the managed image the configuration names.",
                  ),
                )
              const manifest = request.files.find(
                (file) => file.relativePath === "image/manifest.json",
              )
              if (manifest?.sha256 !== config.locator.imageManifestSha256)
                return yield* Effect.fail(
                  refused(
                    "image_manifest_digest",
                    "image/manifest.json is not the manifest digest the locator names.",
                  ),
                )
              return undefined
            })
          const earlierFiles = [
            configPath,
            locatorPath,
            callerRecordPath,
            servicePath,
            config.locator.credentialPath,
          ]
          const earlierPresent = yield* Effect.forEach(earlierFiles, (target) =>
            fs.exists(target),
          )
          const rootUsable =
            (yield* fs.exists(root)) &&
            (yield* validateRelease(root).pipe(
              Effect.as(true),
              Effect.orElseSucceed(() => false),
            ))
          const damagedRoot = !rootUsable && (yield* fs.exists(root))
          const unchanged = Effect.gen(function* () {
            if (!rootUsable || !earlierPresent.every(Boolean)) return false
            if (
              (yield* fs.readFileString(configPath)) !==
                JSON.stringify(config) ||
              (yield* fs.readFileString(locatorPath)) !==
                JSON.stringify(config.locator) ||
              (yield* fs.readFileString(callerRecordPath)) !== callerRecord ||
              (yield* fs.readFileString(servicePath)) !== service
            )
              return false
            const secret = yield* fs.stat(config.locator.credentialPath)
            return (
              (yield* fs.realPath(config.locator.credentialPath)) ===
                config.locator.credentialPath &&
              secret.size === 64n &&
              Option.getOrUndefined(secret.uid) === config.locator.gatewayUid &&
              (secret.mode & 0o777) === 0o400
            )
          }).pipe(Effect.orElseSucceed(() => false))
          if (yield* unchanged) {
            yield* enableService
            return { ...result, reused: true }
          }
          const earlierAccount = Effect.gen(function* () {
            const named = yield* fs.readFileString(locatorPath).pipe(
              Effect.flatMap(
                Schema.decodeUnknownEffect(
                  Schema.fromJsonString(
                    Schema.Struct({ gatewayUid: Schema.Int }),
                  ),
                ),
              ),
              Effect.map((locator) => Option.some(locator.gatewayUid)),
              Effect.orElseSucceed(() => Option.none<number>()),
            )
            if (Option.isSome(named)) return named
            return yield* fs.stat(config.locator.credentialPath).pipe(
              Effect.map((secret) => secret.uid),
              Effect.orElseSucceed(() => Option.none<number>()),
            )
          })
          const earlierReleaseRoot = yield* fs.readFileString(locatorPath).pipe(
            Effect.flatMap(
              Schema.decodeUnknownEffect(
                Schema.fromJsonString(
                  Schema.Struct({ releaseRoot: Schema.String }),
                ),
              ),
            ),
            Effect.map((locator) => Option.some(locator.releaseRoot)),
            Effect.orElseSucceed(() => Option.none<string>()),
          )
          const setAside: Array<{
            readonly from: string
            readonly to: string
          }> = []
          let earlierBrokerActive = false
          const stamp = new Date().toISOString().replace(/\D/gu, "")
          const asideFolders = {
            etc: `${layout.configRoot}/replaced/${stamp}`,
            state: `${layout.stateRoot}/replaced/${stamp}`,
          }
          if (earlierPresent.some(Boolean)) {
            const account = yield* earlierAccount
            if (
              Option.isSome(account) &&
              account.value !== config.locator.gatewayUid
            )
              return yield* Effect.fail(
                refused(
                  "another_account_installation",
                  `the Firecracker install on this computer belongs to uid ${account.value}, not uid ${config.locator.gatewayUid}; it does not replace another account's install.`,
                ),
              )
            if (options.whenIdle) {
              const earlierCgroupRoot = yield* fs
                .readFileString(configPath)
                .pipe(
                  Effect.flatMap(
                    Schema.decodeUnknownEffect(
                      Schema.fromJsonString(
                        Schema.Struct({
                          host: Schema.Struct({ cgroupRoot: Schema.String }),
                        }),
                      ),
                    ),
                  ),
                  Effect.map((earlier) => earlier.host.cgroupRoot),
                  Effect.orElseSucceed(() => config.host.cgroupRoot),
                )
              const running = yield* countRunningFirecrackerCells(
                earlierCgroupRoot,
              ).pipe(Effect.orElseSucceed(() => 0))
              if (running > 0)
                return yield* Effect.fail(
                  refused(
                    FIRECRACKER_CELLS_RUNNING_CODE,
                    firecrackerRunningRefusal(running),
                  ),
                )
            }
            if (yield* fs.exists(servicePath)) {
              earlierBrokerActive =
                (yield* systemctlExit("is-active", "--quiet", serviceName)) ===
                0
              yield* systemctlExit("stop", serviceName)
              if (
                (yield* systemctlExit("is-active", "--quiet", serviceName)) ===
                0
              )
                return yield* Effect.fail(
                  refused(
                    "earlier_broker_running",
                    `systemctl stop ${serviceName} did not stop the earlier broker.`,
                  ),
                )
            }
            yield* Effect.uninterruptible(
              Effect.forEach(
                earlierFiles.filter((_, index) => earlierPresent[index]),
                (target) =>
                  Effect.gen(function* () {
                    const folder =
                      target === config.locator.credentialPath
                        ? asideFolders.state
                        : asideFolders.etc
                    yield* fs.makeDirectory(folder, {
                      recursive: true,
                      mode: 0o700,
                    })
                    yield* fs.chmod(path.dirname(folder), 0o700)
                    yield* fs.chmod(folder, 0o700)
                    const destination = path.join(folder, path.basename(target))
                    yield* fs.rename(target, destination)
                    setAside.push({ from: target, to: destination })
                  }),
                { discard: true },
              ),
            )
          }
          if (damagedRoot) {
            const destination = `${root}.replaced-${stamp}`
            yield* Effect.uninterruptible(
              fs
                .rename(root, destination)
                .pipe(
                  Effect.tap(() =>
                    Effect.sync(() =>
                      setAside.push({ from: root, to: destination }),
                    ),
                  ),
                ),
            )
          }
          const restoreEarlier = Effect.gen(function* () {
            for (const moved of [...setAside].reverse())
              yield* fs.rename(moved.to, moved.from).pipe(Effect.ignore)
            for (const folder of Object.values(asideFolders))
              if (
                (yield* fs
                  .readDirectory(folder)
                  .pipe(Effect.orElseSucceed(() => ["kept"]))).length === 0
              )
                yield* fs
                  .remove(folder, { recursive: true })
                  .pipe(Effect.ignore)
            if (setAside.length === 0) return
            yield* systemctlExit("daemon-reload")
            if (earlierBrokerActive) yield* systemctlExit("start", serviceName)
          })
          const stage = path.join(
            path.dirname(root),
            `.staging-${yield* randomUUIDv4}`,
          )
          const created: string[] = []
          let stageOwned = false
          return yield* Effect.gen(function* () {
            if (!rootUsable) {
              yield* fs.makeDirectory(stage, { mode: 0o755 }).pipe(
                Effect.tap(() =>
                  Effect.sync(() => {
                    stageOwned = true
                  }),
                ),
                Effect.uninterruptible,
              )
              for (const file of request.files) {
                if ((yield* fs.realPath(file.source)) !== file.source)
                  return yield* Effect.fail(
                    refused(
                      "source_symlink",
                      `${file.source} is not a canonical path.`,
                    ),
                  )
                const destination = path.join(stage, file.relativePath)
                yield* fs.makeDirectory(path.dirname(destination), {
                  recursive: true,
                  mode: 0o755,
                })
                yield* fs.copyFile(file.source, destination)
                yield* fs.chmod(destination, file.executable ? 0o555 : 0o444)
              }
              yield* validateRelease(stage)
              yield* fs.rename(stage, root).pipe(
                Effect.tap(() =>
                  Effect.sync(() => {
                    created.push(root)
                  }),
                ),
                Effect.uninterruptible,
              )
            }
            const credential = Hex.encode(yield* randomBytes(32))
            yield* Effect.uninterruptibleMask((restore) =>
              restore(
                publishFirecrackerBrokerFiles([
                  {
                    path: config.locator.credentialPath,
                    contents: credential,
                    mode: 0o400,
                  },
                  {
                    path: configPath,
                    contents: JSON.stringify(config),
                    mode: 0o600,
                  },
                  {
                    path: locatorPath,
                    contents: JSON.stringify(config.locator),
                    mode: 0o644,
                  },
                  {
                    path: callerRecordPath,
                    contents: callerRecord,
                    mode: 0o644,
                  },
                  { path: servicePath, contents: service, mode: 0o644 },
                ]),
              ).pipe(
                Effect.tap((files) =>
                  Effect.sync(() => {
                    created.push(...files)
                  }),
                ),
              ),
            )
            yield* fs.chown(
              config.locator.credentialPath,
              config.locator.gatewayUid,
              0,
            )
            yield* enableService
            const kept = new Set([
              root,
              ...setAside.map((moved) => moved.to),
              ...Option.toArray(earlierReleaseRoot),
            ])
            const pruned = yield* pruneEarlierInstalls({
              kept,
              asideStamp: stamp,
            })
            return {
              ...result,
              reused: false,
              pruned,
              ...(setAside.length === 0
                ? {}
                : { setAside: setAside.map((moved) => moved.to) }),
            }
          }).pipe(
            Effect.onError(() =>
              Effect.forEach(
                [...created].reverse(),
                (target) => fs.remove(target, { recursive: true, force: true }),
                { discard: true },
              ).pipe(Effect.orDie, Effect.andThen(restoreEarlier)),
            ),
            Effect.ensuring(
              Effect.suspend(() =>
                stageOwned
                  ? fs
                      .remove(stage, { recursive: true, force: true })
                      .pipe(Effect.orDie)
                  : Effect.void,
              ),
            ),
          )
        }),
      () => fs.remove(lock, { recursive: true }).pipe(Effect.orDie),
    )
  })
