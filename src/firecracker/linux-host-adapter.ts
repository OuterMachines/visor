import { makeLinuxOwnedCellOperations } from "#visor/firecracker/linux-host-broker"
import { PositiveIntegerSchema } from "#visor/shared/primitives"
import {
  Context,
  Duration,
  Effect,
  Layer,
  Match,
  type Option,
  Ref,
  Schema,
} from "effect"
import { FileSystem } from "effect/FileSystem"
import { Path } from "effect/Path"
import type { PlatformError } from "effect/PlatformError"
import {
  CellCustodianHost,
  CellCustodianHostError,
  type CellCustodianHostApi,
  type CellCustodianHostArgument,
  type CellCustodianHostErrorCode,
  type CellCustodianHostExecutableHandle,
  type CellCustodianHostSpawnRequest,
} from "#visor/firecracker/cell-custodian"
import type { FirecrackerPinnedArtifact } from "#visor/firecracker/cell-contract"
import {
  decideFirecrackerEligibility,
  FirecrackerHostProbe,
  type FirecrackerEligibilityRefusal,
} from "#visor/firecracker/host-eligibility"
import {
  FirecrackerArtifactPackSchema,
  requireExactPinnedArtifacts,
} from "#visor/firecracker/artifact-pack"
import { strictBoundaryDecodeOptions } from "#visor/firecracker/schema-boundary"
import {
  firecrackerImportedImageDisk,
  firecrackerImportedImageRoot,
} from "#visor/firecracker/imported-image-layout"
import { firecrackerSetupSnapshotRoot } from "#visor/firecracker/setup-snapshot-store"
import { firecrackerReadOnlyDiskRoot } from "#visor/firecracker/read-only-disk-layout"
import { copyFileSparse } from "#visor/firecracker/sparse-copy"
import {
  FIRECRACKER_FOLDER_PLACEHOLDER_BYTES,
  firecrackerFolderImageRoot,
  firecrackerFolderSlotJailPath,
  firecrackerFolderSlotNumbers,
} from "#visor/firecracker/folder-disk-layout"
import { sha256 } from "#visor/shared/crypto"
import * as Hex from "effect/encoding/Hex"

const AbsolutePathSchema = Schema.Trim.check(
  Schema.isMinLength(1),
  Schema.isMaxLength(2_048),
  Schema.isPattern(/^\//u),
)

export const LinuxHostProcessRoleSchema = Schema.Literal("vm")

export class LinuxHostProcessError extends Schema.TaggedError<LinuxHostProcessError>()(
  "LinuxHostProcessError",
  {
    code: Schema.Literals([
      "permission_denied",
      "executable_missing",
      "spawn_failed",
      "capacity_exhausted",
      "namespace_failed",
      "exit_unobservable",
    ]),
    operation: Schema.String,
    message: Schema.String,
    cause: Schema.optionalKey(Schema.Defect()),
    exitCode: Schema.optionalKey(Schema.Int),
  },
) {}

export interface LinuxHostProcessHandle {
  readonly pid: number
  readonly exited: Effect.Effect<number, LinuxHostProcessError>
}

export interface LinuxHostSpawnRequest {
  readonly role: Schema.Schema.Type<typeof LinuxHostProcessRoleSchema>
  readonly executable: string
  readonly argv: ReadonlyArray<string>
  readonly cgroupPath: string
  readonly readiness: {
    readonly socketPath: string
    readonly uid: number
    readonly gid: number
    readonly processName: string
  }
}

export interface LinuxHostKernelApi {
  readonly attachSetupUplink: (
    networkNamespace: string,
    slotIndex: number,
  ) => Effect.Effect<void, LinuxHostProcessError>
  readonly detachSetupUplinks: (
    slotIndex: number | null,
  ) => Effect.Effect<void, LinuxHostProcessError>
  readonly prepareGuestInterface: (
    networkNamespace: string,
    uid: number,
  ) => Effect.Effect<void, LinuxHostProcessError>
  readonly attachNetworkCard: (
    networkNamespace: string,
  ) => Effect.Effect<void, LinuxHostProcessError>
  readonly spawnInCgroup: (
    request: LinuxHostSpawnRequest,
  ) => Effect.Effect<LinuxHostProcessHandle, LinuxHostProcessError>
  readonly removeCgroup: (
    cgroupPath: string,
  ) => Effect.Effect<void, LinuxHostProcessError>
  readonly consoleOf: (
    cgroupPath: string,
  ) => Effect.Effect<Option.Option<string>>
  readonly createNetworkNamespace: (
    name: string,
  ) => Effect.Effect<void, LinuxHostProcessError>
  readonly removeNetworkNamespace: (
    name: string,
  ) => Effect.Effect<void, LinuxHostProcessError>
}

export class LinuxHostKernel extends Context.Service<
  LinuxHostKernel,
  LinuxHostKernelApi
>()("@outermachines/visor/firecracker/LinuxHostKernel") {}

export const LinuxCellCustodianHostConfigSchema = Schema.Struct({
  cgroupRoot: AbsolutePathSchema,
  cgroupUnifiedRoot: Schema.optionalKey(AbsolutePathSchema),
  jailRootBase: AbsolutePathSchema,
  runtimeRoot: AbsolutePathSchema,
  networkNamespaceRoot: AbsolutePathSchema,
  cgroupPollIntervalMs: PositiveIntegerSchema,
  readOnlyDiskFolder: Schema.String.check(
    Schema.isPattern(/^[a-z][a-z0-9-]{0,31}$/u),
  ),
  artifactPack: FirecrackerArtifactPackSchema,
})

export type LinuxCellCustodianHostConfig = Schema.Schema.Type<
  typeof LinuxCellCustodianHostConfigSchema
>

export class LinuxCellCustodianHostError extends Schema.TaggedError<LinuxCellCustodianHostError>()(
  "LinuxCellCustodianHostError",
  {
    code: Schema.Literal("schema_refused"),
    message: Schema.String,
  },
) {}

export const LINUX_CGROUP_FILES = {
  subtreeControl: "cgroup.subtree_control",
  kill: "cgroup.kill",
  events: "cgroup.events",
  cpuMax: "cpu.max",
  memoryMax: "memory.max",
  pidsMax: "pids.max",
} as const

export const LINUX_CGROUP_SUBTREE_CONTROLLERS = "+cpu +memory +pids"
export const FIRECRACKER_CGROUP_MODE = 0o755

export const LINUX_JAIL_LAYOUT = {
  executableName: "firecracker",
  rootDirectory: "root",
  apiSocket: "run/firecracker.socket",
  privateDisk: "disk.ext4",
  readOnlyDisk: "agent.ext4",
  guestKernel: "vmlinux",
} as const

export const LINUX_RUNTIME_ARTIFACT_FILES = {
  firecracker: "firecracker",
  jailer: "jailer",
  guestKernel: "vmlinux",
  rootfs: "rootfs.ext4",
} as const

const hostError = (
  code: CellCustodianHostErrorCode,
  operation: string,
  message: string,
) => new CellCustodianHostError({ code, operation, message })

const platformErrorCode = (error: PlatformError): CellCustodianHostErrorCode =>
  error.reason._tag === "PermissionDenied"
    ? "privilege_unavailable"
    : "host_operation_failed"

const fromPlatformError =
  (operation: string, message: string) => (error: PlatformError) =>
    hostError(platformErrorCode(error), operation, message)

const processErrorCode = (
  error: LinuxHostProcessError,
  role: LinuxHostSpawnRequest["role"] | null,
): CellCustodianHostErrorCode => {
  switch (error.code) {
    case "permission_denied":
      return "privilege_unavailable"
    case "capacity_exhausted":
      return "capacity_exhausted"
    case "executable_missing":
      return role === "vm" ? "jailer_unavailable" : "host_operation_failed"
    default:
      return "host_operation_failed"
  }
}

const refusalErrorCode = (
  refusal: FirecrackerEligibilityRefusal,
): CellCustodianHostErrorCode => {
  switch (refusal) {
    case "kvm_device_missing":
    case "kvm_device_inaccessible":
      return "kvm_unavailable"
    case "cgroup_v2_unavailable":
    case "cgroup_controllers_missing":
      return "privilege_unavailable"
    default:
      return "host_operation_failed"
  }
}

export const firecrackerCellPrefixOf = (namespacePrefix: string) => {
  const matched = /^([a-z][a-z0-9-]{0,15})_3a$/u.exec(namespacePrefix)
  return matched?.[1]
}

export const encodeLinuxCellRef = (ref: string) =>
  ref.replace(
    /[^A-Za-z0-9_-]/gu,
    (character) =>
      `_${character.codePointAt(0)!.toString(16).padStart(2, "0")}`,
  )

const digestHex = (digest: string) => digest.slice("sha256:".length)

interface JailRootRecord {
  readonly base: string
  readonly chroot: string
  readonly apiSocket: string
  readonly privateDisk: string
  readonly uid: number
  readonly gid: number
}

const argumentValue = (argument: CellCustodianHostArgument): string =>
  Match.value(argument).pipe(
    Match.discriminator("kind")("literal", (value) => value.value),
    Match.discriminator("kind")(
      "executable_path",
      (value) => value.executable.handle,
    ),
    Match.discriminator("kind")(
      "jail_root_path",
      (value) => value.jailRoot.handle,
    ),
    Match.discriminator("kind")(
      "network_namespace_path",
      (value) => value.networkNamespace.handle,
    ),
    Match.exhaustive,
  )

const jailRootArgument = (
  request: CellCustodianHostSpawnRequest,
): string | null => {
  for (const argument of request.argv) {
    if (argument.kind === "jail_root_path") {
      return argument.jailRoot.handle
    }
  }
  return null
}

export const makeLinuxCellCustodianHost = (
  configuration: LinuxCellCustodianHostConfig,
): Effect.Effect<
  CellCustodianHostApi,
  LinuxCellCustodianHostError,
  FileSystem | Path | LinuxHostKernel | FirecrackerHostProbe
> =>
  Effect.gen(function* () {
    const config = yield* Schema.decodeUnknownEffect(
      LinuxCellCustodianHostConfigSchema,
      strictBoundaryDecodeOptions,
    )(configuration).pipe(
      Effect.mapError(
        () =>
          new LinuxCellCustodianHostError({
            code: "schema_refused",
            message: "Linux cell-custodian host configuration was refused.",
          }),
      ),
    )
    const fileSystem = yield* FileSystem
    const path = yield* Path
    const kernel = yield* LinuxHostKernel
    const hostProbe = yield* FirecrackerHostProbe
    const ownedOperations = yield* makeLinuxOwnedCellOperations(
      kernel.prepareGuestInterface,
      firecrackerSetupSnapshotRoot(path, config.jailRootBase),
      firecrackerFolderImageRoot(path, config.jailRootBase),
    )
    const exits = yield* Ref.make(
      new Map<string, Effect.Effect<number, LinuxHostProcessError>>(),
    )
    const jailRoots = yield* Ref.make(new Map<string, JailRootRecord>())

    const artifactPath = (
      file: keyof typeof LINUX_RUNTIME_ARTIFACT_FILES,
      artifact: FirecrackerPinnedArtifact,
    ) =>
      path.join(
        config.runtimeRoot,
        digestHex(artifact.digest),
        LINUX_RUNTIME_ARTIFACT_FILES[file],
      )

    const digestFile = (target: string, operation: string) =>
      fileSystem.readFile(target).pipe(
        Effect.mapError(
          fromPlatformError(operation, "Runtime artifact could not be read."),
        ),
        Effect.flatMap((bytes) =>
          sha256(bytes).pipe(
            Effect.mapError(() =>
              hostError(
                "host_operation_failed",
                operation,
                "Runtime artifact digest could not be computed.",
              ),
            ),
          ),
        ),
        Effect.map((bytes) => `sha256:${Hex.encode(bytes)}`),
      )

    const writeCgroupFile = (
      cgroupPath: string,
      file: string,
      contents: string,
      operation: string,
    ) =>
      fileSystem
        .writeFileString(path.join(cgroupPath, file), contents)
        .pipe(
          Effect.mapError(
            fromPlatformError(
              operation,
              `Cgroup ${file} could not be written.`,
            ),
          ),
        )

    const preflight: CellCustodianHostApi["preflight"] = (request) =>
      Effect.gen(function* () {
        const facts = yield* hostProbe.observe.pipe(
          Effect.mapError((error) =>
            hostError("host_operation_failed", "preflight", error.message),
          ),
        )
        const eligibility = yield* decideFirecrackerEligibility({
          facts,
          artifactPack: config.artifactPack,
        }).pipe(
          Effect.mapError((error) =>
            hostError("host_operation_failed", "preflight", error.message),
          ),
        )
        if (eligibility.disposition === "ineligible") {
          const refusal = eligibility.refusals[0]!
          return yield* Effect.fail(
            hostError(
              refusalErrorCode(refusal),
              "preflight",
              `Firecracker host is ineligible: ${eligibility.refusals.join(", ")}.`,
            ),
          )
        }
        if (eligibility.architecture !== request.architecture) {
          return yield* Effect.fail(
            hostError(
              "host_operation_failed",
              "preflight",
              "Admitted architecture does not match the eligible host architecture.",
            ),
          )
        }
        yield* requireExactPinnedArtifacts({
          binding: config.artifactPack,
          artifacts: request.artifacts,
        }).pipe(
          Effect.mapError((error) =>
            hostError("host_operation_failed", "preflight", error.message),
          ),
        )
        if (request.jailer.uid === 0 || request.jailer.gid === 0) {
          return yield* Effect.fail(
            hostError(
              "privilege_unavailable",
              "preflight",
              "Jailer privilege drop requires an unprivileged per-cell uid and gid.",
            ),
          )
        }
        if (request.reservation.overcommit) {
          return yield* Effect.fail(
            hostError(
              "capacity_exhausted",
              "preflight",
              "Firecracker cells never overcommit host capacity.",
            ),
          )
        }
        return yield* Effect.void
      })

    const resolveExecutable: CellCustodianHostApi["resolveExecutable"] = ({
      role,
      artifact,
    }) =>
      Effect.gen(function* () {
        const operation = `resolve_${role}`
        const unavailable =
          role === "jailer" ? "jailer_unavailable" : "host_operation_failed"
        const target = artifactPath(role, artifact)
        const present = yield* fileSystem
          .exists(target)
          .pipe(Effect.orElseSucceed(() => false))
        if (!present) {
          return yield* Effect.fail(
            hostError(
              unavailable,
              operation,
              `Pinned ${role} artifact is not present in the runtime root.`,
            ),
          )
        }
        const digest = yield* digestFile(target, operation)
        if (digest !== artifact.digest) {
          return yield* Effect.fail(
            hostError(
              unavailable,
              operation,
              `Pinned ${role} artifact bytes do not match the validated digest.`,
            ),
          )
        }
        const handle: CellCustodianHostExecutableHandle = { handle: target }
        return handle
      })

    const createCgroup: CellCustodianHostApi["createCgroup"] = ({ cellRef }) =>
      Effect.gen(function* () {
        const cgroupPath = path.join(
          config.cgroupRoot,
          encodeLinuxCellRef(cellRef),
        )
        yield* fileSystem
          .makeDirectory(cgroupPath)
          .pipe(
            Effect.andThen(
              fileSystem.chmod(cgroupPath, FIRECRACKER_CGROUP_MODE),
            ),
            Effect.mapError(
              fromPlatformError(
                "create_cgroup",
                "Cgroup could not be created.",
              ),
            ),
          )
        return { handle: cgroupPath }
      })

    const writeCgroupCeiling: CellCustodianHostApi["writeCgroupCeiling"] = ({
      cgroup,
      ceiling,
    }) =>
      Effect.gen(function* () {
        const operation = "write_cgroup_ceiling"
        yield* writeCgroupFile(
          cgroup.handle,
          LINUX_CGROUP_FILES.cpuMax,
          `${ceiling.cpuQuotaMicros} ${ceiling.cpuPeriodMicros}`,
          operation,
        )
        yield* writeCgroupFile(
          cgroup.handle,
          LINUX_CGROUP_FILES.memoryMax,
          String(ceiling.memoryMaxBytes),
          operation,
        )
        yield* writeCgroupFile(
          cgroup.handle,
          LINUX_CGROUP_FILES.pidsMax,
          String(ceiling.processMax),
          operation,
        )
      })

    const setupSnapshotRoot = firecrackerSetupSnapshotRoot(
      path,
      config.jailRootBase,
    )
    const readOnlyDiskRoot = firecrackerReadOnlyDiskRoot(path, config)
    const importedImageRoot = firecrackerImportedImageRoot(
      path,
      config.jailRootBase,
    )
    const createJailRoot: CellCustodianHostApi["createJailRoot"] = ({
      cellRef,
      jailerId,
      uid,
      gid,
      baseDisk,
      diskBytes,
      readOnlyDisk,
      machineState,
    }) =>
      Effect.uninterruptibleMask((restore) =>
        Effect.gen(function* () {
          const operation = "create_jail_root"
          const base = path.join(
            config.jailRootBase,
            encodeLinuxCellRef(cellRef),
          )
          const chroot = path.join(
            base,
            LINUX_JAIL_LAYOUT.executableName,
            jailerId,
            LINUX_JAIL_LAYOUT.rootDirectory,
          )
          yield* fileSystem
            .makeDirectory(base, { mode: 0o700 })
            .pipe(
              Effect.mapError(
                fromPlatformError(
                  operation,
                  "Jail root could not be exclusively acquired.",
                ),
              ),
            )
          const record = yield* restore(
            Effect.gen(function* () {
              yield* fileSystem
                .makeDirectory(path.join(chroot, "run"), { recursive: true })
                .pipe(
                  Effect.mapError(
                    fromPlatformError(
                      operation,
                      "Jail root could not be created.",
                    ),
                  ),
                )
              const privateDisk = path.join(
                chroot,
                LINUX_JAIL_LAYOUT.privateDisk,
              )
              if (
                baseDisk !== null &&
                !firecrackerImportedImageDisk(
                  path,
                  importedImageRoot,
                  baseDisk,
                ) &&
                (path.dirname(path.dirname(baseDisk)) !== setupSnapshotRoot ||
                  path.basename(baseDisk) !== "disk.ext4")
              )
                return yield* Effect.fail(
                  hostError(
                    "host_operation_failed",
                    operation,
                    "A VM disk may start only from the broker's setup snapshot store or its imported images.",
                  ),
                )
              yield* copyFileSparse(
                baseDisk ??
                  artifactPath("rootfs", config.artifactPack.artifacts.rootfs),
                privateDisk,
              ).pipe(
                Effect.provideService(FileSystem, fileSystem),
                Effect.mapError(
                  fromPlatformError(
                    operation,
                    "Private Task disk could not be materialized from the sealed rootfs.",
                  ),
                ),
              )
              const copiedBytes = yield* fileSystem.stat(privateDisk).pipe(
                Effect.map((info) => Number(info.size)),
                Effect.mapError(
                  fromPlatformError(
                    operation,
                    "Private Task disk size could not be read.",
                  ),
                ),
              )
              if (copiedBytes < diskBytes)
                yield* fileSystem
                  .truncate(privateDisk, diskBytes)
                  .pipe(
                    Effect.mapError(
                      fromPlatformError(
                        operation,
                        "Private Task disk could not be grown to its size.",
                      ),
                    ),
                  )
              for (const [source, name] of machineState === null
                ? []
                : ([
                    [machineState.snapshotPath, "machine.snap"],
                    [machineState.memoryPath, "machine.mem"],
                  ] as const)) {
                if (path.dirname(path.dirname(source)) !== setupSnapshotRoot)
                  return yield* Effect.fail(
                    hostError(
                      "host_operation_failed",
                      operation,
                      "A saved VM may restore only from the broker's snapshot store.",
                    ),
                  )
                const staged = path.join(chroot, name)
                yield* copyFileSparse(source, staged).pipe(
                  Effect.provideService(FileSystem, fileSystem),
                  Effect.andThen(fileSystem.chown(staged, uid, gid)),
                  Effect.mapError(
                    fromPlatformError(
                      operation,
                      "The saved VM could not be placed inside the jail.",
                    ),
                  ),
                )
              }
              yield* fileSystem
                .chmod(privateDisk, 0o600)
                .pipe(
                  Effect.mapError(
                    fromPlatformError(
                      operation,
                      "Private Task disk permissions could not be assigned.",
                    ),
                  ),
                )
              if (path.dirname(readOnlyDisk) !== readOnlyDiskRoot)
                return yield* Effect.fail(
                  hostError(
                    "host_operation_failed",
                    operation,
                    "A VM's agent disk may come only from the broker's disk store.",
                  ),
                )
              const jailedDrive = path.join(
                chroot,
                LINUX_JAIL_LAYOUT.readOnlyDisk,
              )
              yield* fileSystem.link(readOnlyDisk, jailedDrive).pipe(
                Effect.catch(() =>
                  copyFileSparse(readOnlyDisk, jailedDrive).pipe(
                    Effect.provideService(FileSystem, fileSystem),
                    Effect.andThen(fileSystem.chmod(jailedDrive, 0o444)),
                  ),
                ),
                Effect.mapError(
                  fromPlatformError(
                    operation,
                    "The read-only agent disk could not be placed inside the jail.",
                  ),
                ),
              )
              for (const slot of firecrackerFolderSlotNumbers) {
                const placeholder = path.join(
                  chroot,
                  firecrackerFolderSlotJailPath(slot).slice(1),
                )
                yield* fileSystem
                  .writeFile(placeholder, new Uint8Array(0), { mode: 0o600 })
                  .pipe(
                    Effect.andThen(
                      fileSystem.truncate(
                        placeholder,
                        FIRECRACKER_FOLDER_PLACEHOLDER_BYTES,
                      ),
                    ),
                    Effect.andThen(fileSystem.chown(placeholder, uid, gid)),
                    Effect.mapError(
                      fromPlatformError(
                        operation,
                        "An empty folder disk slot could not be placed inside the jail.",
                      ),
                    ),
                  )
              }
              yield* fileSystem
                .copyFile(
                  artifactPath(
                    "guestKernel",
                    config.artifactPack.artifacts.guestKernel,
                  ),
                  path.join(chroot, LINUX_JAIL_LAYOUT.guestKernel),
                )
                .pipe(
                  Effect.mapError(
                    fromPlatformError(
                      operation,
                      "Guest kernel could not be placed inside the jail.",
                    ),
                  ),
                )
              const record: JailRootRecord = {
                base,
                chroot,
                apiSocket: path.join(chroot, LINUX_JAIL_LAYOUT.apiSocket),
                privateDisk,
                uid,
                gid,
              }
              yield* fileSystem
                .chown(privateDisk, uid, gid)
                .pipe(
                  Effect.mapError(
                    fromPlatformError(
                      operation,
                      "Private disk ownership could not be assigned.",
                    ),
                  ),
                )
              yield* fileSystem
                .chown(path.join(chroot, "run"), uid, gid)
                .pipe(
                  Effect.mapError(
                    fromPlatformError(
                      operation,
                      "Jail runtime ownership could not be assigned.",
                    ),
                  ),
                )
              return record
            }),
          ).pipe(
            Effect.onError(() =>
              fileSystem.remove(base, { recursive: true }).pipe(Effect.orDie),
            ),
          )
          yield* Ref.update(jailRoots, (state) => {
            const next = new Map(state)
            next.set(base, record)
            return next
          })
          return { handle: base }
        }),
      )

    const createNetworkNamespace: CellCustodianHostApi["createNetworkNamespace"] =
      ({ cellRef }) => {
        const name = encodeLinuxCellRef(cellRef)
        return kernel.createNetworkNamespace(name).pipe(
          Effect.mapError((error) =>
            hostError(
              processErrorCode(error, null),
              "create_network_namespace",
              error.message,
            ),
          ),
          Effect.as({ handle: path.join(config.networkNamespaceRoot, name) }),
        )
      }

    const spawnAtomically: CellCustodianHostApi["spawnAtomically"] = (
      request,
    ) =>
      Effect.gen(function* () {
        const operation = `spawn_${request.role}`
        const jailRoot = yield* Ref.get(jailRoots).pipe(
          Effect.map((state) => {
            const base = jailRootArgument(request)
            return base === null ? undefined : state.get(base)
          }),
        )
        if (jailRoot === undefined) {
          return yield* Effect.fail(
            hostError(
              "host_operation_failed",
              operation,
              "Jailer launch requires a jail root created by this broker.",
            ),
          )
        }
        const parentCgroup = path.relative(
          config.cgroupUnifiedRoot ?? "/sys/fs/cgroup",
          request.cgroup.handle,
        )
        if (parentCgroup.startsWith("..") || path.isAbsolute(parentCgroup)) {
          return yield* Effect.fail(
            hostError(
              "host_operation_failed",
              operation,
              "Cell cgroup is outside the configured unified hierarchy.",
            ),
          )
        }
        const handle = yield* kernel
          .spawnInCgroup({
            role: request.role,
            executable: request.executable.handle,
            argv: [
              ...request.argv.map(argumentValue),
              "--cgroup-version",
              "2",
              "--parent-cgroup",
              parentCgroup,
              "--",
              "--api-sock",
              "/run/firecracker.socket",
            ],
            cgroupPath: request.cgroup.handle,
            readiness: {
              socketPath: jailRoot.apiSocket,
              uid: jailRoot.uid,
              gid: jailRoot.gid,
              processName: "firecracker",
            },
          })
          .pipe(
            Effect.mapError((error) =>
              hostError(
                processErrorCode(error, request.role),
                operation,
                error.message,
              ),
            ),
          )
        const processHandle = `pid:${handle.pid}`
        yield* Ref.update(exits, (state) => {
          const next = new Map(state)
          next.set(processHandle, handle.exited)
          return next
        })
        return {
          process: { handle: processHandle },
          apiSocket: { handle: jailRoot.apiSocket },
          blockDevice: { handle: jailRoot.privateDisk },
        }
      })

    const awaitProcessExit: CellCustodianHostApi["awaitProcessExit"] = (
      process,
    ) =>
      Ref.get(exits).pipe(
        Effect.flatMap((state) => {
          const exited = state.get(process.handle)
          return exited === undefined
            ? Effect.fail(
                hostError(
                  "host_operation_failed",
                  "await_process_exit",
                  "Process handle is not custody of this broker.",
                ),
              )
            : exited.pipe(
                Effect.asVoid,
                Effect.mapError((error) =>
                  hostError(
                    "host_operation_failed",
                    "await_process_exit",
                    error.message,
                  ),
                ),
              )
        }),
      )

    const killCgroup: CellCustodianHostApi["killCgroup"] = (cgroup) =>
      writeCgroupFile(
        cgroup.handle,
        LINUX_CGROUP_FILES.kill,
        "1",
        "kill_cgroup",
      )

    const awaitCgroupEmpty: CellCustodianHostApi["awaitCgroupEmpty"] = ({
      cgroup,
      timeoutMs,
    }) => {
      const eventsPath = path.join(cgroup.handle, LINUX_CGROUP_FILES.events)
      const populated = fileSystem.readFileString(eventsPath).pipe(
        Effect.mapError(
          fromPlatformError(
            "await_cgroup_empty",
            "Cgroup events could not be read.",
          ),
        ),
        Effect.map((contents) => !/(^|\n)populated 0(\n|$)/u.test(contents)),
      )
      const poll: Effect.Effect<void, CellCustodianHostError> = populated.pipe(
        Effect.flatMap((stillPopulated) =>
          stillPopulated
            ? Effect.sleep(Duration.millis(config.cgroupPollIntervalMs)).pipe(
                Effect.flatMap(() => poll),
              )
            : Effect.void,
        ),
      )
      return poll.pipe(
        Effect.timeout(Duration.millis(timeoutMs)),
        Effect.catchTag("TimeoutError", () =>
          Effect.fail(
            hostError(
              "host_operation_failed",
              "await_cgroup_empty",
              "Cell slice did not drain before the cleanup deadline.",
            ),
          ),
        ),
      )
    }

    const removePath = (
      target: string,
      operation: string,
      recursive: boolean,
    ) =>
      fileSystem
        .remove(target, { recursive, force: true })
        .pipe(
          Effect.mapError(
            fromPlatformError(operation, `Host path could not be removed.`),
          ),
        )

    const releaseBlockDevice: CellCustodianHostApi["releaseBlockDevice"] = (
      blockDevice,
    ) => removePath(blockDevice.handle, "release_block_device", false)

    const removeApiSocket: CellCustodianHostApi["removeApiSocket"] = (
      apiSocket,
    ) => removePath(apiSocket.handle, "remove_api_socket", false)

    const removeCgroup: CellCustodianHostApi["removeCgroup"] = (cgroup) =>
      kernel.removeCgroup(cgroup.handle).pipe(
        Effect.mapError((error) =>
          hostError(
            processErrorCode(error, null),
            "remove_cgroup",
            error.message,
          ),
        ),
        Effect.retry({ times: 3 }),
      )

    const removeJailRoot: CellCustodianHostApi["removeJailRoot"] = (jailRoot) =>
      removePath(jailRoot.handle, "remove_jail_root", true).pipe(
        Effect.andThen(
          Ref.update(jailRoots, (state) => {
            const next = new Map(state)
            next.delete(jailRoot.handle)
            return next
          }),
        ),
      )

    const removeNetworkNamespace: CellCustodianHostApi["removeNetworkNamespace"] =
      (networkNamespace) =>
        kernel
          .removeNetworkNamespace(path.basename(networkNamespace.handle))
          .pipe(
            Effect.mapError((error) =>
              hostError(
                processErrorCode(error, null),
                "remove_network_namespace",
                error.message,
              ),
            ),
          )

    const performOperation: CellCustodianHostApi["performOperation"] = (
      context,
      command,
    ) =>
      Effect.gen(function* () {
        const jail = (yield* Ref.get(jailRoots)).get(context.jailRoot)
        if (jail === undefined || jail.apiSocket !== context.apiSocket)
          return yield* Effect.fail(
            hostError(
              "host_operation_failed",
              "perform_operation",
              "Cell custody handles are not owned by this host.",
            ),
          )
        return yield* ownedOperations(jail, context, command)
      })

    return {
      performOperation,
      preflight,
      resolveExecutable,
      createCgroup,
      writeCgroupCeiling,
      createJailRoot,
      createNetworkNamespace,
      spawnAtomically,
      awaitProcessExit,
      killCgroup,
      awaitCgroupEmpty,
      releaseBlockDevice,
      removeApiSocket,
      removeCgroup,
      removeJailRoot,
      removeNetworkNamespace,
    }
  })

export const LinuxCellCustodianHostLive = (
  configuration: LinuxCellCustodianHostConfig,
) => Layer.effect(CellCustodianHost, makeLinuxCellCustodianHost(configuration))
