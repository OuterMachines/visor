import { sha256 } from "#visor/shared/crypto"
import {
  Duration,
  Effect,
  Exit,
  FileSystem,
  Option,
  Path,
  Schedule,
  Scope,
  Semaphore,
} from "effect"
import * as Hex from "effect/encoding/Hex"
import { ChildProcess, ChildProcessSpawner } from "effect/process"
import {
  FIRECRACKER_GUEST_NETWORK,
  FIRECRACKER_NETWORK_CARD,
  FIRECRACKER_NETWORK_PROGRAM,
} from "#visor/firecracker/egress-route"

const SOCKET_FOLDER_ROOT = "/tmp"
const READY_POLL = Duration.millis(50)
const READY_TRIES = 100
const HANDOVER_TRIES = 3
const HANDOVER_SPACING = Duration.seconds(1)
const STOP_GRACE = Duration.seconds(2)

type Reference = { readonly placeId: string; readonly generation: number }

type CardFiles = {
  readonly socketPath: string
  readonly configFile: string
  readonly readyFile: string
  readonly egressFile: string
  readonly namesFile: string
}

type Card = {
  readonly files: CardFiles
  readonly scope: Scope.Closeable
  readonly child: ChildProcessSpawner.ChildProcessHandle
}

const runningFiles = (files: CardFiles) => [
  files.socketPath,
  files.configFile,
  files.readyFile,
  files.egressFile,
]

class NetworkCardUnavailable extends Error {}

export const makeFirecrackerNetworkCards = (input: {
  readonly privateStateRoot: string
  readonly refusalHeader: string
  readonly refusalSubject: string
  readonly releaseRoot: Effect.Effect<string, Error>
  readonly handOver: (
    reference: Reference,
    socketPath: string,
  ) => Effect.Effect<void, Error>
}) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const spawner = yield* ChildProcessSpawner.ChildProcessSpawner
    const cards = new Map<string, Card>()
    const changing = yield* Semaphore.make(1)
    const uid = process.getuid?.() ?? 0
    const keyOf = (reference: Reference) =>
      `${reference.placeId}/${String(reference.generation)}`
    const unavailable = (message: string) =>
      Effect.fail(new NetworkCardUnavailable(message))

    const trustedProgram = Effect.gen(function* () {
      const program = path.join(
        yield* input.releaseRoot,
        FIRECRACKER_NETWORK_PROGRAM,
      )
      const info = yield* fs.stat(program)
      if (
        info.type !== "File" ||
        Option.getOrUndefined(info.uid) !== 0 ||
        (info.mode & 0o022) !== 0 ||
        (info.mode & 0o111) === 0 ||
        (yield* fs.realPath(program)) !== program
      )
        return yield* unavailable(
          `${program} is not a program root owns and only root may change.`,
        )
      return program
    })

    const privateFolder = (folder: string) =>
      Effect.gen(function* () {
        yield* fs.makeDirectory(folder, { recursive: true, mode: 0o700 })
        const info = yield* fs.stat(folder)
        if (
          info.type !== "Directory" ||
          Option.getOrUndefined(info.uid) !== uid ||
          (info.mode & 0o077) !== 0 ||
          (yield* fs.realPath(folder)) !== folder
        )
          return yield* unavailable(
            `${folder} is not a folder only this account can open.`,
          )
        return folder
      })

    const cardFolder = path.join(input.privateStateRoot, "network-cards")
    const socketFolder = path.join(
      SOCKET_FOLDER_ROOT,
      `visor-network-${String(uid)}`,
    )
    const filesOf = (reference: Reference) =>
      sha256(new TextEncoder().encode(keyOf(reference))).pipe(
        Effect.map((digest): CardFiles => {
          const name = Hex.encode(digest).slice(0, 32)
          return {
            socketPath: path.join(socketFolder, `${name.slice(0, 16)}.s`),
            configFile: path.join(cardFolder, `${name}.json`),
            readyFile: path.join(cardFolder, `${name}.ready`),
            egressFile: path.join(cardFolder, `${name}.egress`),
            namesFile: path.join(cardFolder, `${name}.names`),
          }
        }),
      )
    const running = (card: Card) =>
      card.child.isRunning.pipe(Effect.orElseSucceed(() => false))
    const removeAll = (files: ReadonlyArray<string>) =>
      Effect.forEach(
        files,
        (file) => fs.remove(file, { force: true }).pipe(Effect.ignore),
        { discard: true },
      )

    const stop = (card: Card, files: ReadonlyArray<string>) =>
      Effect.gen(function* () {
        yield* card.child
          .kill({ killSignal: "SIGTERM", forceKillAfter: STOP_GRACE })
          .pipe(Effect.ignore)
        yield* Scope.close(card.scope, Exit.void)
        yield* removeAll(files)
      })

    const start = (reference: Reference) =>
      Effect.gen(function* () {
        const program = yield* trustedProgram
        yield* privateFolder(cardFolder)
        yield* privateFolder(socketFolder)
        const files = yield* filesOf(reference)
        const { socketPath, configFile, readyFile, egressFile, namesFile } =
          files
        yield* Effect.forEach(
          runningFiles(files),
          (file) => fs.remove(file, { force: true }),
          { discard: true },
        )
        yield* fs.writeFileString(
          configFile,
          `${JSON.stringify({
            subnet: FIRECRACKER_NETWORK_CARD.subnet,
            gateway_ip: FIRECRACKER_GUEST_NETWORK.tapAddress,
            gateway_mac: FIRECRACKER_GUEST_NETWORK.tapMac.toLowerCase(),
            guest_ip: FIRECRACKER_GUEST_NETWORK.guestAddress,
            guest_mac: FIRECRACKER_GUEST_NETWORK.guestMac.toLowerCase(),
            listen: { tap_socket: socketPath },
            egress_file: egressFile,
            names: namesFile,
            ready_file: readyFile,
            refusal_header: input.refusalHeader,
            refusal_subject: input.refusalSubject,
          })}\n`,
          { mode: 0o600 },
        )
        const scope = yield* Scope.make()
        const child = yield* spawner
          .spawn(
            ChildProcess.make(program, ["-config", configFile], {
              stdin: "ignore",
              stdout: "ignore",
              stderr: "inherit",
              env: { LANG: "C" },
              extendEnv: false,
              detached: false,
            }),
          )
          .pipe(
            Scope.provide(scope),
            Effect.onError(() => Scope.close(scope, Exit.void)),
          )
        const card: Card = { files, scope, child }
        const exited = running(card).pipe(Effect.map((alive) => !alive))
        return yield* Effect.gen(function* () {
          const ready = yield* fs.exists(readyFile).pipe(
            Effect.flatMap((found) => (found ? Effect.succeed(true) : exited)),
            Effect.delay(READY_POLL),
            Effect.repeat({
              until: (done) => done,
              times: READY_TRIES,
            }),
          )
          if (!ready || (yield* exited))
            return yield* unavailable(
              "The VM network program did not start for this VM.",
            )
          yield* input.handOver(reference, socketPath).pipe(
            Effect.retry({
              times: HANDOVER_TRIES - 1,
              schedule: Schedule.spaced(HANDOVER_SPACING),
            }),
          )
          return card
        }).pipe(Effect.onError(() => stop(card, runningFiles(files))))
      })

    const open = (reference: Reference) =>
      changing.withPermits(1)(
        Effect.gen(function* () {
          const held = cards.get(keyOf(reference))
          if (held !== undefined && (yield* running(held)))
            return held.files.egressFile
          if (held !== undefined) {
            cards.delete(keyOf(reference))
            yield* stop(held, runningFiles(held.files))
          }
          const card = yield* start(reference)
          cards.set(keyOf(reference), card)
          return card.files.egressFile
        }),
      )

    return {
      open,
      ensure: (reference: Reference) =>
        open(reference).pipe(
          Effect.map(Option.some),
          Effect.catch((cause) =>
            Effect.logWarning(
              "This Firecracker VM has no network card of its own, so only programs that use its web proxy reach the web.",
              cause instanceof Error ? cause.message : String(cause),
            ).pipe(Effect.as(Option.none<string>())),
          ),
        ),
      end: (reference: Reference) =>
        changing.withPermits(1)(
          Effect.gen(function* () {
            const card = cards.get(keyOf(reference))
            cards.delete(keyOf(reference))
            const files = yield* filesOf(reference)
            const every = [...runningFiles(files), files.namesFile]
            yield* card === undefined ? removeAll(every) : stop(card, every)
          }).pipe(Effect.ignore),
        ),
    }
  })
