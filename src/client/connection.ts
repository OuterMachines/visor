import * as Http from "node:http"
import {
  Cause,
  Effect,
  FileSystem,
  Path,
  Queue,
  Schema,
  type Scope,
  Stream,
} from "effect"
import { ChildProcess, ChildProcessSpawner } from "effect/process"
import { VersionSchema } from "#visor/api/schema"
import {
  type ClientFrame,
  ClientFrameSchema,
  ErrorAnswerSchema,
  processStreamPath,
  ROUTE_CODECS,
  type RouteInput,
  type RouteName,
  type RouteOutput,
  type ServerFrame,
  ServerFrameSchema,
} from "#visor/client/protocol"
import {
  resolveVisorHome,
  SERVE_LOG_FILE,
  SERVE_SOCKET,
} from "#visor/shared/home"
import { type VisorError, visorError } from "#visor/shared/errors"
import { hostProcessEnvironment } from "#visor/shared/host-process"
import { platformBinary } from "#visor/cli/platform-binary"

const START_DEADLINE_MS = 60_000
const START_POLL = "100 millis"
const PASSED_TO_THE_DAEMON = [
  "VISOR_ASSETS",
  "VISOR_APPLE_HELPER",
  "VISOR_MACOS_TEMPLATE_BUILDER",
  "GOCACHE",
  "GOMODCACHE",
  "GOPATH",
  "XDG_DATA_HOME",
  "NODE_EXTRA_CA_CERTS",
] as const

export type ProcessStream = {
  readonly frames: Stream.Stream<ServerFrame, VisorError>
  readonly send: (frame: ClientFrame) => Effect.Effect<void>
}

export type Connection = {
  readonly home: string
  readonly socketPath: string
  readonly call: <R extends RouteName>(
    route: R,
    input: RouteInput<R>,
  ) => Effect.Effect<RouteOutput<R>, VisorError>
  readonly stream: (
    id: string,
  ) => Effect.Effect<ProcessStream, VisorError, Scope.Scope>
}

const transport = (message: string, cause?: unknown) =>
  visorError({ code: "transport_failed", message, cause, retryable: true })

const exchange = (input: {
  readonly socketPath: string
  readonly method: "GET" | "POST"
  readonly path: string
  readonly body?: string
}) =>
  Effect.callback<
    { readonly status: number; readonly text: string },
    VisorError
  >((resume) => {
    const request = Http.request(
      {
        socketPath: input.socketPath,
        method: input.method,
        path: input.path,
        headers:
          input.body === undefined
            ? {}
            : {
                "content-type": "application/json",
                "content-length": String(Buffer.byteLength(input.body)),
              },
      },
      (response) => {
        const chunks: Array<Buffer> = []
        response.on("data", (chunk: Buffer) => chunks.push(chunk))
        response.on("error", (cause) =>
          resume(
            Effect.fail(transport("visor serve stopped answering.", cause)),
          ),
        )
        response.on("end", () =>
          resume(
            Effect.succeed({
              status: response.statusCode ?? 0,
              text: Buffer.concat(chunks).toString("utf8"),
            }),
          ),
        )
      },
    )
    request.on("error", (cause) =>
      resume(
        Effect.fail(
          transport(
            `visor serve does not answer on ${input.socketPath}: ${cause.message}`,
            cause,
          ),
        ),
      ),
    )
    request.end(input.body)
    return Effect.sync(() => request.destroy())
  })

const RefusalSchema = Schema.fromJsonString(
  Schema.Struct({ error: ErrorAnswerSchema }),
)

const answered = <A, E>(
  status: number,
  text: string,
  schema: Schema.Codec<A, E>,
  what: string,
) =>
  Effect.gen(function* () {
    if (status >= 200 && status < 300)
      return yield* Schema.decodeEffect(Schema.fromJsonString(schema))(
        text,
      ).pipe(
        Effect.mapError((cause) =>
          transport(
            `visor serve answered ${what} in a shape visor cannot read: ${cause.message}`,
          ),
        ),
      )
    const refused = yield* Schema.decodeEffect(RefusalSchema)(text).pipe(
      Effect.mapError(() =>
        transport(`visor serve answered ${String(status)}: ${text}`),
      ),
    )
    return yield* Effect.fail(
      visorError({
        code: refused.error.code,
        message: refused.error.message,
        retryable: refused.error.retryable,
      }),
    )
  })

const answersVersion = (socketPath: string) =>
  exchange({ socketPath, method: "GET", path: "/v0/version" }).pipe(
    Effect.flatMap((response) =>
      answered(response.status, response.text, VersionSchema, "version"),
    ),
  )

const installedDaemonCommand = platformBinary.pipe(
  Effect.map((binary) => [binary, "serve"]),
  Effect.orElseSucceed(() => ["visor", "serve"]),
)

const daemonCommand = Effect.gen(function* () {
  const configured = process.env.VISOR_BIN
  if (configured !== undefined && configured.length > 0)
    return [configured, "serve"]
  if (process.versions.bun === undefined) return yield* installedDaemonCommand
  if (
    Bun.main.startsWith("/$bunfs/") ||
    import.meta.path.startsWith("/$bunfs/")
  )
    return [process.execPath, "serve"]
  const fs = yield* FileSystem.FileSystem
  const path = yield* Path.Path
  const cli = path.join(
    import.meta.dir,
    "..",
    "cli",
    import.meta.path.endsWith(".ts") ? "main.ts" : "main.js",
  )
  if (yield* fs.exists(cli).pipe(Effect.orElseSucceed(() => false)))
    return [process.execPath, cli, "serve"]
  return yield* installedDaemonCommand
})

const startDaemon = (home: string) =>
  Effect.scoped(
    Effect.gen(function* () {
      const path = yield* Path.Path
      const spawner = yield* ChildProcessSpawner.ChildProcessSpawner
      const command = yield* daemonCommand
      const passed = PASSED_TO_THE_DAEMON.flatMap((name) => {
        const value = process.env[name]
        return value === undefined ? [] : [[name, value] as const]
      })
      const environment = {
        ...(yield* hostProcessEnvironment),
        ...Object.fromEntries(passed),
        VISOR_HOME: home,
        VISOR_SERVE_LOG: path.join(home, SERVE_LOG_FILE),
      }
      const handle = yield* spawner
        .spawn(
          ChildProcess.make(
            "/bin/sh",
            [
              "-c",
              'umask 077; exec "$@" >>"$VISOR_SERVE_LOG" 2>&1 </dev/null',
              "visor-serve",
              ...command,
            ],
            {
              env: environment,
              extendEnv: false,
              detached: true,
              stdin: "ignore",
              stdout: "ignore",
              stderr: "ignore",
            },
          ),
        )
        .pipe(
          Effect.mapError((cause) =>
            visorError({
              code: "provider_unavailable",
              message: `visor could not start visor serve: ${cause.message}`,
              cause,
            }),
          ),
        )
      yield* handle.unref.pipe(Effect.ignore)
    }),
  )

const waitForDaemon = (socketPath: string, logFile: string) =>
  Effect.gen(function* () {
    const deadline = Date.now() + START_DEADLINE_MS
    for (;;) {
      const answer = yield* answersVersion(socketPath).pipe(Effect.result)
      if (answer._tag === "Success") return yield* Effect.void
      if (Date.now() > deadline)
        return yield* Effect.fail(
          visorError({
            code: "provider_unavailable",
            message: `visor serve did not start within ${String(START_DEADLINE_MS / 1_000)} s; its log is ${logFile}.`,
          }),
        )
      yield* Effect.sleep(START_POLL)
    }
  })

const openSocket = (socketPath: string, id: string) =>
  Effect.gen(function* () {
    const frames = yield* Queue.unbounded<
      ServerFrame,
      VisorError | Cause.Done
    >()
    const socket = yield* Effect.acquireRelease(
      Effect.callback<WebSocket, VisorError>((resume) => {
        const opened = new WebSocket(
          `ws+unix://${socketPath}:${processStreamPath(id)}`,
        )
        const decode = Schema.decodeUnknownEffect(
          Schema.fromJsonString(ServerFrameSchema),
        )
        let ready = false
        opened.addEventListener("open", () => {
          ready = true
          resume(Effect.succeed(opened))
        })
        opened.addEventListener("message", (event) => {
          Effect.runSync(
            decode(event.data).pipe(
              Effect.match({
                onFailure: () =>
                  Queue.failCauseUnsafe(
                    frames,
                    Cause.fail(
                      transport("visor serve sent a frame visor cannot read."),
                    ),
                  ),
                onSuccess: (frame) => Queue.offerUnsafe(frames, frame),
              }),
              Effect.asVoid,
            ),
          )
        })
        opened.addEventListener("close", (event) => {
          if (!ready)
            resume(
              Effect.fail(
                transport(
                  `visor serve refused the stream of ${id}: ${event.reason || String(event.code)}`,
                ),
              ),
            )
          else Queue.endUnsafe(frames)
        })
        opened.addEventListener("error", () => {
          if (!ready)
            resume(
              Effect.fail(transport(`visor serve has no stream for ${id}.`)),
            )
        })
      }),
      (opened) => Effect.sync(() => opened.close()),
    )
    const encode = Schema.encodeEffect(ClientFrameSchema)
    const stream: ProcessStream = {
      frames: Stream.fromQueue(frames),
      send: (frame) =>
        encode(frame).pipe(
          Effect.flatMap((encoded) =>
            Effect.sync(() => socket.send(JSON.stringify(encoded))),
          ),
          Effect.ignore,
        ),
    }
    return stream
  })

export const connectVisor = (
  options: { readonly home?: string; readonly start?: boolean } = {},
) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const home = yield* resolveVisorHome(options.home)
    const socketPath = path.join(home, SERVE_SOCKET)
    const running = yield* answersVersion(socketPath).pipe(Effect.result)
    if (running._tag === "Failure") {
      if (options.start === false) return yield* Effect.fail(running.failure)
      yield* fs.makeDirectory(home, { recursive: true, mode: 0o700 }).pipe(
        Effect.mapError((cause) =>
          visorError({
            code: "provider_unavailable",
            message: `visor could not make ${home}: ${cause.message}`,
          }),
        ),
      )
      yield* startDaemon(home)
      yield* waitForDaemon(socketPath, path.join(home, SERVE_LOG_FILE))
    }
    const connection: Connection = {
      home,
      socketPath,
      call: (route, input) =>
        Effect.gen(function* () {
          const spec = ROUTE_CODECS[route]
          const body = yield* Schema.encodeEffect(
            Schema.fromJsonString(spec.input),
          )(input).pipe(
            Effect.mapError((cause) =>
              visorError({
                code: "validation_failed",
                message: `${route}: ${cause.message}`,
              }),
            ),
          )
          const response = yield* exchange({
            socketPath,
            method: "POST",
            path: `/v0/${route}`,
            body,
          })
          return yield* answered(
            response.status,
            response.text,
            spec.output,
            route,
          )
        }),
      stream: (id) => openSocket(socketPath, id),
    }
    return connection
  })
