import { randomBytes } from "node:crypto"
import {
  Cause,
  Effect,
  Exit,
  FileSystem,
  Path,
  Queue,
  Schema,
  Scope,
  Stream,
} from "effect"
import type { ServerWebSocket } from "bun"
import type { ChildProcessSpawner } from "effect/process"
import { VISOR_VERSION } from "#visor/shared/version"
import type { Lease, VmLeased } from "#visor/api/schema"
import { makeVisor, type VisorProcess } from "#visor/api/visor"
import {
  ClientFrameSchema,
  isRouteName,
  PROCESS_STREAM_PATTERN,
  ROUTE_CODECS,
  type RouteInput,
  type RouteName,
  type RouteOutput,
  SERVE_PROTOCOL,
  type ServerFrame,
  ServerFrameSchema,
} from "#visor/client/protocol"
import {
  resolveVisorHome,
  SERVE_PID_FILE,
  SERVE_SOCKET,
} from "#visor/shared/home"
import {
  type VisorError,
  type VisorErrorCode,
  visorError,
} from "#visor/shared/errors"

type Services =
  | FileSystem.FileSystem
  | Path.Path
  | ChildProcessSpawner.ChildProcessSpawner

type Bound = (body: string) => Effect.Effect<string, VisorError, Services>

type StreamData = { readonly id: string }

type StreamSocket = ServerWebSocket<StreamData>

type ProcessEntry = {
  readonly id: string
  readonly vm: string
  readonly process: VisorProcess
  readonly scope: Scope.Closeable
  readonly inbound: Queue.Queue<string>
  claimedBy: StreamSocket | undefined
  finished: boolean
}

type PortEntry = {
  readonly vm: string
  readonly scope: Scope.Closeable
}

const STATUS = {
  validation_failed: 400,
  not_found: 404,
  lease_refused: 409,
  conflict: 409,
  resource_exhausted: 429,
  transport_failed: 502,
  provider_unavailable: 503,
  shutdown: 503,
} satisfies Record<VisorErrorCode, number>
const UNCLAIMED_PROCESS_LIFE = "1 minute"
const SWEEP_EVERY = "5 seconds"
const ID_ALPHABET = "abcdefghijklmnopqrstuvwxyz234567"
const CLOSE_NOT_FOUND = 4404
const CLOSE_TAKEN = 4409
const CLOSE_FAILED = 1011

const newProcessId = () =>
  `proc_${Array.from(
    randomBytes(26),
    (byte) => ID_ALPHABET[byte & 31] ?? "a",
  ).join("")}`

const errorAnswer = (error: VisorError) => ({
  code: error.code,
  message: error.message,
  retryable: error.retryable,
})

const errorResponse = (error: VisorError) =>
  Response.json({ error: errorAnswer(error) }, { status: STATUS[error.code] })

const asVisorError = (cause: Cause.Cause<VisorError>): VisorError => {
  const failure = Cause.findErrorOption(cause)
  if (failure._tag === "Some") return failure.value
  return visorError({
    code: "provider_unavailable",
    message: `visor serve failed: ${Cause.pretty(cause)}`,
  })
}

const invalid = (message: string) =>
  visorError({ code: "validation_failed", message })

const processAlive = (pid: number) =>
  Effect.try({
    try: () => process.kill(pid, 0),
    catch: (cause) => cause,
  }).pipe(
    Effect.as(true),
    Effect.catch((cause) =>
      Effect.succeed(
        typeof cause === "object" &&
          cause !== null &&
          "code" in cause &&
          cause.code === "EPERM",
      ),
    ),
  )

const holdPidFile = (file: string, home: string) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const own = `${String(process.pid)}\n`
    const claim = Effect.gen(function* () {
      for (let attempt = 0; attempt < 3; attempt += 1) {
        const written = yield* fs
          .writeFileString(file, own, { flag: "wx", mode: 0o600 })
          .pipe(Effect.result)
        if (written._tag === "Success") return yield* Effect.void
        const holder = Number.parseInt(
          (yield* fs
            .readFileString(file)
            .pipe(Effect.orElseSucceed(() => ""))).trim(),
          10,
        )
        if (
          Number.isInteger(holder) &&
          holder > 0 &&
          (yield* processAlive(holder))
        )
          return yield* Effect.fail(
            visorError({
              code: "conflict",
              message: `visor serve already runs for ${home} as process ${String(holder)}.`,
            }),
          )
        yield* fs.remove(file, { force: true }).pipe(Effect.ignore)
      }
      return yield* Effect.fail(
        visorError({
          code: "conflict",
          message: `visor serve could not take ${file}.`,
        }),
      )
    })
    yield* Effect.acquireRelease(claim, () =>
      fs.readFileString(file).pipe(
        Effect.flatMap((text) =>
          text === own ? fs.remove(file, { force: true }) : Effect.void,
        ),
        Effect.ignore,
      ),
    )
  })

export const serveVisor = (options: { readonly home?: string }) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const home = yield* resolveVisorHome(options.home)
    process.umask(0o077)
    yield* fs.makeDirectory(home, { recursive: true, mode: 0o700 }).pipe(
      Effect.andThen(fs.chmod(home, 0o700)),
      Effect.mapError((cause) =>
        visorError({
          code: "provider_unavailable",
          message: `visor serve could not prepare ${home}: ${cause.message}`,
        }),
      ),
    )
    const socketPath = path.join(home, SERVE_SOCKET)
    yield* holdPidFile(path.join(home, SERVE_PID_FILE), home)
    yield* fs.remove(socketPath, { force: true }).pipe(Effect.ignore)
    const visor = yield* makeVisor({ home })
    const daemonScope = yield* Effect.scope
    const context = yield* Effect.context<Services>()
    const runFork = Effect.runForkWith(context)
    const runPromise = Effect.runPromiseWith(context)

    const leases = new Map<string, Lease>()
    const builds = new Map<string, string>()
    const processes = new Map<string, ProcessEntry>()
    const ports = new Map<string, PortEntry>()

    const keep = (leased: VmLeased) => {
      leases.set(leased.vm.id, leased.lease)
      return leased
    }

    const holding = (reference: string) =>
      Effect.gen(function* () {
        const info = yield* visor.vm.get(reference)
        const lease = leases.get(info.id)
        if (lease === undefined)
          return yield* Effect.fail(
            visorError({
              code: "lease_refused",
              message: `visor serve does not hold the lease of ${info.id}.`,
            }),
          )
        return { id: info.id, lease }
      })

    const finish = (entry: ProcessEntry) =>
      Effect.suspend(() => {
        if (entry.finished) return Effect.void
        entry.finished = true
        processes.delete(entry.id)
        return Scope.close(entry.scope, Exit.void)
      })

    const closePort = (address: string) =>
      Effect.suspend(() => {
        const entry = ports.get(address)
        if (entry === undefined) return Effect.void
        ports.delete(address)
        return Scope.close(entry.scope, Exit.void)
      })

    const forget = (vmId: string) =>
      Effect.gen(function* () {
        leases.delete(vmId)
        for (const [build, owner] of builds)
          if (owner === vmId) builds.delete(build)
        for (const entry of processes.values())
          if (entry.vm === vmId) yield* finish(entry)
        for (const [address, entry] of ports)
          if (entry.vm === vmId) yield* closePort(address)
      })

    const register = (
      vmId: string,
      open: Effect.Effect<VisorProcess, VisorError, Services | Scope.Scope>,
    ) =>
      Effect.gen(function* () {
        const scope = yield* Scope.fork(daemonScope)
        const opened = yield* open.pipe(
          Scope.provide(scope),
          Effect.onError(() => Scope.close(scope, Exit.void)),
        )
        const entry: ProcessEntry = {
          id: newProcessId(),
          vm: vmId,
          process: opened,
          scope,
          inbound: yield* Queue.unbounded<string>(),
          claimedBy: undefined,
          finished: false,
        }
        processes.set(entry.id, entry)
        yield* Effect.sleep(UNCLAIMED_PROCESS_LIFE).pipe(
          Effect.andThen(
            Effect.suspend(() =>
              entry.claimedBy === undefined ? finish(entry) : Effect.void,
            ),
          ),
          Effect.forkIn(scope),
        )
        return { id: entry.id }
      })

    const processEntry = (id: string) =>
      Effect.suspend(() => {
        const entry = processes.get(id)
        return entry === undefined
          ? Effect.fail(
              visorError({
                code: "not_found",
                message: `visor serve has no process ${id}.`,
              }),
            )
          : Effect.succeed(entry)
      })

    const bind =
      <R extends RouteName>(
        name: R,
        handler: (
          input: RouteInput<R>,
        ) => Effect.Effect<RouteOutput<R>, VisorError, Services>,
      ): Bound =>
      (body) => {
        const spec = ROUTE_CODECS[name]
        const decode = Schema.decodeEffect(Schema.fromJsonString(spec.input))
        const encode = Schema.encodeEffect(Schema.fromJsonString(spec.output))
        return decode(body.trim().length === 0 ? "{}" : body).pipe(
          Effect.mapError((cause) => invalid(`${name}: ${cause.message}`)),
          Effect.flatMap(handler),
          Effect.flatMap((output) =>
            encode(output).pipe(
              Effect.mapError((cause) =>
                visorError({
                  code: "provider_unavailable",
                  message: `visor serve could not encode its answer to ${name}: ${cause.message}`,
                }),
              ),
            ),
          ),
        )
      }

    const empty = {}
    const handlers = {
      "host/check": bind("host/check", () => visor.host.check),
      "host/install": bind("host/install", (input) =>
        visor.host.install(input).pipe(Effect.as(empty)),
      ),
      "image/build": bind("image/build", (input) => visor.image.build(input)),
      "image/import": bind("image/import", (input) =>
        visor.image.import(input),
      ),
      "image/list": bind("image/list", () => visor.image.list),
      "image/remove": bind("image/remove", (input) =>
        visor.image.remove(input.image).pipe(Effect.as(empty)),
      ),
      "vm/create": bind("vm/create", (input) =>
        visor.vm.create(input).pipe(Effect.map(keep)),
      ),
      "vm/list": bind("vm/list", (input) => visor.vm.list(input)),
      "vm/get": bind("vm/get", (input) => visor.vm.get(input.vm)),
      "vm/stats": bind("vm/stats", (input) => visor.vm.stats(input.vm)),
      "vm/pause": bind("vm/pause", (input) =>
        holding(input.vm).pipe(
          Effect.flatMap((held) => visor.vm.pause(held.id, held.lease)),
        ),
      ),
      "vm/resume": bind("vm/resume", (input) =>
        holding(input.vm).pipe(
          Effect.flatMap((held) => visor.vm.resume(held.id, held.lease)),
        ),
      ),
      "vm/network": bind("vm/network", (input) =>
        holding(input.vm).pipe(
          Effect.flatMap((held) =>
            visor.vm.network(held.id, held.lease, input.network),
          ),
        ),
      ),
      "vm/save": bind("vm/save", (input) =>
        holding(input.vm).pipe(
          Effect.flatMap((held) =>
            visor.vm.save(
              held.id,
              held.lease,
              input.name === undefined ? {} : { name: input.name },
            ),
          ),
        ),
      ),
      "vm/restore": bind("vm/restore", (input) =>
        visor.vm.restore(input).pipe(Effect.map(keep)),
      ),
      "vm/fork": bind("vm/fork", (input) =>
        visor.vm
          .fork(input)
          .pipe(Effect.map((forked) => forked.map((leased) => keep(leased)))),
      ),
      "vm/delete": bind("vm/delete", (input) =>
        Effect.gen(function* () {
          const held = yield* holding(input.vm)
          yield* forget(held.id)
          yield* visor.vm.delete(held.id, held.lease)
          return empty
        }),
      ),
      "vm/survey": bind("vm/survey", (input) =>
        holding(input.vm).pipe(
          Effect.flatMap((held) =>
            visor.survey(held.id, held.lease, input.path),
          ),
        ),
      ),
      "save/list": bind("save/list", () => visor.save.list),
      "save/remove": bind("save/remove", (input) =>
        visor.save.remove(input.save).pipe(Effect.as(empty)),
      ),
      "lease/renew": bind("lease/renew", (input) =>
        Effect.gen(function* () {
          const held = yield* holding(input.vm)
          const renewed = yield* visor.lease.renew(held.id, held.lease, {
            expiresAtEpochMs: input.expiresAtEpochMs,
          })
          leases.set(held.id, renewed)
          return renewed
        }),
      ),
      "lease/transfer": bind("lease/transfer", (input) =>
        Effect.gen(function* () {
          const held = yield* holding(input.vm)
          const next = yield* visor.lease.transfer(held.id, held.lease)
          leases.set(held.id, next)
          return next
        }),
      ),
      "folder/add": bind("folder/add", (input) =>
        holding(input.vm).pipe(
          Effect.flatMap((held) =>
            visor.folder.add(held.id, held.lease, input.folder),
          ),
        ),
      ),
      "folder/remove": bind("folder/remove", (input) =>
        holding(input.vm).pipe(
          Effect.flatMap((held) =>
            visor.folder.remove(held.id, held.lease, input.guest),
          ),
          Effect.as(empty),
        ),
      ),
      "folder/sync": bind("folder/sync", (input) =>
        holding(input.vm).pipe(
          Effect.flatMap((held) =>
            visor.folder.sync(held.id, held.lease, input.guest),
          ),
          Effect.as(empty),
        ),
      ),
      "folder/list": bind("folder/list", (input) =>
        visor.folder.list(input.vm),
      ),
      "snapshot/begin": bind("snapshot/begin", (input) =>
        visor.snapshot.begin(input).pipe(
          Effect.tap((begun) =>
            Effect.sync(() => {
              leases.set(begun.vm.id, begun.lease)
              builds.set(begun.buildId, begun.vm.id)
            }),
          ),
        ),
      ),
      "snapshot/commit": bind("snapshot/commit", (input) =>
        Effect.gen(function* () {
          const vmId = builds.get(input.build) ?? input.build
          const held = yield* holding(vmId)
          const committed = yield* visor.snapshot.commit(
            input.build,
            held.lease,
            input.name === undefined ? {} : { name: input.name },
          )
          yield* forget(held.id)
          return committed
        }),
      ),
      "snapshot/abort": bind("snapshot/abort", (input) =>
        Effect.gen(function* () {
          const vmId = builds.get(input.build) ?? input.build
          const held = yield* holding(vmId)
          yield* visor.snapshot.abort(input.build, held.lease)
          yield* forget(held.id)
          return empty
        }),
      ),
      "snapshot/list": bind("snapshot/list", () => visor.snapshot.list),
      "snapshot/remove": bind("snapshot/remove", (input) =>
        visor.snapshot.remove(input.snapshot).pipe(Effect.as(empty)),
      ),
      "spare/keep": bind("spare/keep", (input) => visor.spare.keep(input)),
      "spare/claim": bind("spare/claim", (input) =>
        visor.spare.claim(input).pipe(Effect.map(keep)),
      ),
      "secret/add": bind("secret/add", ({ vm, ...input }) =>
        holding(vm).pipe(
          Effect.flatMap((held) =>
            visor.secret.add(held.id, held.lease, input),
          ),
        ),
      ),
      "secret/remove": bind("secret/remove", (input) =>
        holding(input.vm).pipe(
          Effect.flatMap((held) =>
            visor.secret.remove(held.id, held.lease, input.placeholder),
          ),
          Effect.as(empty),
        ),
      ),
      "secret/list": bind("secret/list", (input) =>
        visor.secret.list(input.vm),
      ),
      "process/exec": bind("process/exec", ({ vm, ...input }) =>
        holding(vm).pipe(
          Effect.flatMap((held) => visor.exec(held.id, held.lease, input)),
        ),
      ),
      "process/spawn": bind("process/spawn", ({ vm, ...input }) =>
        holding(vm).pipe(
          Effect.flatMap((held) =>
            register(held.id, visor.spawn(held.id, held.lease, input)),
          ),
        ),
      ),
      "process/attach": bind("process/attach", (input) =>
        holding(input.vm).pipe(
          Effect.flatMap((held) =>
            register(held.id, visor.attach(held.id, held.lease, input.process)),
          ),
        ),
      ),
      "process/signal": bind("process/signal", (input) =>
        processEntry(input.id).pipe(
          Effect.flatMap((entry) => entry.process.signal(input.signal)),
          Effect.as(empty),
        ),
      ),
      "process/resize": bind("process/resize", (input) =>
        processEntry(input.id).pipe(
          Effect.flatMap((entry) =>
            entry.process.resize(input.columns, input.rows),
          ),
          Effect.as(empty),
        ),
      ),
      "process/close": bind("process/close", (input) =>
        processEntry(input.id).pipe(Effect.flatMap(finish), Effect.as(empty)),
      ),
      "cp/in": bind("cp/in", ({ vm, ...input }) =>
        holding(vm).pipe(
          Effect.flatMap((held) => visor.cp.in(held.id, held.lease, input)),
        ),
      ),
      "cp/out": bind("cp/out", ({ vm, ...input }) =>
        holding(vm).pipe(
          Effect.flatMap((held) => visor.cp.out(held.id, held.lease, input)),
        ),
      ),
      "port/forward": bind("port/forward", ({ vm, ...input }) =>
        Effect.gen(function* () {
          const held = yield* holding(vm)
          const scope = yield* Scope.fork(daemonScope)
          const forwarded = yield* visor.port
            .forward(held.id, held.lease, input)
            .pipe(
              Scope.provide(scope),
              Effect.onError(() => Scope.close(scope, Exit.void)),
            )
          ports.set(forwarded.address, { vm: held.id, scope })
          return forwarded
        }),
      ),
      "port/close": bind("port/close", (input) =>
        Effect.gen(function* () {
          if (!ports.has(input.address))
            return yield* Effect.fail(
              visorError({
                code: "not_found",
                message: `visor serve forwards nothing at ${input.address}.`,
              }),
            )
          yield* closePort(input.address)
          return empty
        }),
      ),
    } satisfies Record<RouteName, Bound>

    const answer = (name: RouteName, request: Request) =>
      Effect.gen(function* () {
        const started = Date.now()
        const text = yield* Effect.tryPromise({
          try: () => request.text(),
          catch: () => invalid("visor serve could not read the request body."),
        })
        const exit = yield* handlers[name](text).pipe(Effect.exit)
        const elapsed = Date.now() - started
        if (Exit.isSuccess(exit)) {
          yield* Effect.logInfo(`${name} ok in ${String(elapsed)} ms`)
          return new Response(exit.value, {
            headers: { "content-type": "application/json" },
          })
        }
        const error = asVisorError(exit.cause)
        yield* Effect.logWarning(
          `${name} failed in ${String(elapsed)} ms: ${error.code}: ${error.message}`,
        )
        return errorResponse(error)
      }).pipe(Effect.catch((error) => Effect.succeed(errorResponse(error))))

    const sendFrame = (socket: StreamSocket, frame: ServerFrame) =>
      Schema.encodeEffect(ServerFrameSchema)(frame).pipe(
        Effect.flatMap((encoded) =>
          Effect.sync(() => socket.send(JSON.stringify(encoded))),
        ),
        Effect.ignore,
      )

    const applyFrame = (entry: ProcessEntry, text: string) =>
      Effect.gen(function* () {
        const frame = yield* Schema.decodeUnknownEffect(
          Schema.fromJsonString(ClientFrameSchema),
        )(text).pipe(
          Effect.mapError((cause) =>
            invalid(`A stream frame is not in visor's shape: ${cause.message}`),
          ),
        )
        if ("stdin" in frame) return yield* entry.process.write(frame.stdin)
        if ("closeStdin" in frame) return yield* entry.process.closeStdin
        if ("resize" in frame)
          return yield* entry.process.resize(
            frame.resize.columns,
            frame.resize.rows,
          )
        return yield* entry.process.signal(frame.signal)
      }).pipe(
        Effect.catch((error) =>
          Effect.logWarning(
            `A frame for ${entry.id} failed: ${error.code}: ${error.message}`,
          ),
        ),
      )

    const claimStream = (socket: StreamSocket) => {
      const entry = processes.get(socket.data.id)
      if (entry === undefined) {
        socket.close(CLOSE_NOT_FOUND, "visor serve has no such process")
        return undefined
      }
      if (entry.claimedBy !== undefined) {
        socket.close(CLOSE_TAKEN, "another stream reads this process")
        return undefined
      }
      entry.claimedBy = socket
      return entry
    }

    const claimedEntry = (socket: StreamSocket) => {
      const entry = processes.get(socket.data.id)
      return entry?.claimedBy === socket ? entry : undefined
    }

    const openStream = (socket: StreamSocket, entry: ProcessEntry) =>
      Effect.gen(function* () {
        yield* Effect.gen(function* () {
          for (;;) yield* applyFrame(entry, yield* Queue.take(entry.inbound))
        }).pipe(Effect.forkIn(entry.scope))
        const pump = Effect.gen(function* () {
          yield* Effect.all(
            [
              Stream.runForEach(entry.process.stdout, (chunk) =>
                sendFrame(socket, { stdout: chunk }),
              ),
              Stream.runForEach(entry.process.stderr, (chunk) =>
                sendFrame(socket, { stderr: chunk }),
              ),
            ],
            { concurrency: "unbounded", discard: true },
          )
          const exit = yield* entry.process.exit
          yield* sendFrame(socket, { exit })
          socket.close(1000, "exited")
        }).pipe(
          Effect.catch((error) =>
            sendFrame(socket, { error: errorAnswer(error) }).pipe(
              Effect.andThen(
                Effect.sync(() => socket.close(CLOSE_FAILED, "failed")),
              ),
            ),
          ),
        )
        yield* pump.pipe(
          Effect.ensuring(finish(entry)),
          Effect.forkIn(daemonScope),
        )
      })

    const sweep = Effect.gen(function* () {
      const present = new Set((yield* visor.vm.list({})).map((info) => info.id))
      for (const vmId of leases.keys())
        if (!present.has(vmId)) yield* forget(vmId)
      for (const [address, entry] of ports)
        if (!present.has(entry.vm)) yield* closePort(address)
    })
    yield* sweep.pipe(
      Effect.andThen(Effect.sleep(SWEEP_EVERY)),
      Effect.forever,
      Effect.forkIn(daemonScope),
    )

    const version = { visor: VISOR_VERSION, protocol: SERVE_PROTOCOL }

    yield* Effect.acquireRelease(
      Effect.try({
        try: () =>
          Bun.serve<StreamData>({
            unix: socketPath,
            fetch: (request, bunServer) => {
              const url = new URL(request.url)
              if (request.method === "GET" && url.pathname === "/v0/version")
                return Response.json(version)
              const stream = PROCESS_STREAM_PATTERN.exec(url.pathname)
              if (request.method === "GET" && stream !== null) {
                const id = decodeURIComponent(stream[1] ?? "")
                if (bunServer.upgrade(request, { data: { id } }))
                  return undefined
                return errorResponse(
                  invalid("A process stream is a WebSocket upgrade."),
                )
              }
              const name = url.pathname.slice("/v0/".length)
              if (
                request.method === "POST" &&
                url.pathname.startsWith("/v0/") &&
                isRouteName(name)
              ) {
                bunServer.timeout(request, 0)
                return runPromise(answer(name, request))
              }
              return errorResponse(
                visorError({
                  code: "not_found",
                  message: `visor serve has no ${request.method} ${url.pathname}.`,
                }),
              )
            },
            websocket: {
              idleTimeout: 0,
              open: (socket) => {
                const entry = claimStream(socket)
                if (entry !== undefined) runFork(openStream(socket, entry))
              },
              message: (socket, message) => {
                const entry = claimedEntry(socket)
                if (entry !== undefined)
                  Queue.offerUnsafe(
                    entry.inbound,
                    typeof message === "string"
                      ? message
                      : new TextDecoder().decode(message),
                  )
              },
              close: (socket) => {
                const entry = claimedEntry(socket)
                if (entry !== undefined) runFork(finish(entry))
              },
            },
          }),
        catch: (cause) =>
          visorError({
            code: "provider_unavailable",
            message: `visor serve could not listen on ${socketPath}: ${String(cause)}`,
            cause,
          }),
      }),
      (listening) =>
        Effect.promise(() => listening.stop(true)).pipe(
          Effect.andThen(fs.remove(socketPath, { force: true })),
          Effect.ignore,
        ),
    )
    yield* fs.chmod(socketPath, 0o600).pipe(
      Effect.mapError((cause) =>
        visorError({
          code: "provider_unavailable",
          message: `visor serve could not make ${socketPath} owner-only: ${cause.message}`,
        }),
      ),
    )
    yield* Effect.addFinalizer(() =>
      Effect.logInfo(
        `visor serve is stopping; it stops the ${String(leases.size)} VMs it holds.`,
      ),
    )
    yield* Effect.logInfo(
      `visor serve ${VISOR_VERSION} (pid ${String(process.pid)}) listens on ${socketPath} for ${visor.hypervisor} VMs.`,
    )
    return yield* Effect.never
  })
