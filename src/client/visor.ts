import { BunServices } from "@effect/platform-bun"
import { Cause, Deferred, Effect, Exit, Queue, Scope, Stream } from "effect"
import type {
  Exit as ProcessExit,
  FolderInfo,
  GuestPlatform,
  HostCheck,
  ImageInfo,
  Network,
  Recipe,
  SaveInfo,
  SecretInfo,
  Signal,
  VmCreateInput,
  VmInfo,
  VmLeased,
  VmStats,
} from "#visor/api/schema"
import { type Connection, connectVisor } from "#visor/client/connection"
import { type VisorError, visorError } from "#visor/shared/errors"

export { VisorError } from "#visor/shared/errors"
export type {
  Exit as ProcessExit,
  FolderInfo,
  GuestPlatform,
  HostCheck,
  ImageInfo,
  Lease,
  Network,
  Recipe,
  SaveInfo,
  SecretInfo,
  Signal,
  VmCreateInput,
  VmInfo,
  VmStats,
} from "#visor/api/schema"

export type ConnectOptions = {
  readonly home?: string
}

export type ExecOptions = {
  readonly env?: Readonly<Record<string, string>>
  readonly cwd?: string
  readonly stdin?: string | Uint8Array
  readonly timeoutMs?: number
}

export type ExecOutcome = {
  readonly exitCode: number | null
  readonly signal?: string
  readonly timedOut?: boolean
  readonly stdout: string
  readonly stderr: string
  readonly stdoutBytes: Uint8Array
  readonly stderrBytes: Uint8Array
}

export type SpawnOptions = {
  readonly env?: Readonly<Record<string, string>>
  readonly cwd?: string
  readonly tty?: { readonly columns: number; readonly rows: number }
}

export type OutputChunk = {
  readonly stream: "stdout" | "stderr"
  readonly data: Uint8Array
}

export type SecretOptions = {
  readonly site: string
  readonly value: string
  readonly paths?: ReadonlyArray<string>
  readonly methods?: ReadonlyArray<string>
  readonly placeholder?: string
}

export type FolderOptions = {
  readonly host: string
  readonly guest: string
  readonly readOnly?: boolean
}

const bytesOf = (input: string | Uint8Array) =>
  typeof input === "string" ? new TextEncoder().encode(input) : input

const failureOf = (cause: Cause.Cause<VisorError>) => {
  const found = Cause.findErrorOption(cause)
  return found._tag === "Some"
    ? found.value
    : visorError({
        code: "provider_unavailable",
        message: Cause.pretty(cause),
      })
}

const run = <A>(effect: Effect.Effect<A, VisorError>) =>
  Effect.runPromiseExit(effect).then((exit) => {
    if (Exit.isSuccess(exit)) return exit.value
    throw failureOf(exit.cause)
  })

export class VmProcess implements AsyncIterable<OutputChunk> {
  readonly exit: Promise<ProcessExit>

  constructor(
    readonly id: string,
    private readonly connection: Connection,
    private readonly output: AsyncIterable<OutputChunk>,
    exit: Promise<ProcessExit>,
    private readonly sendFrame: (
      frame:
        | { readonly stdin: Uint8Array }
        | { readonly closeStdin: true }
        | {
            readonly resize: {
              readonly columns: number
              readonly rows: number
            }
          },
    ) => void,
    private readonly scope: Scope.Closeable,
  ) {
    this.exit = exit
  }

  [Symbol.asyncIterator]() {
    return this.output[Symbol.asyncIterator]()
  }

  write(data: string | Uint8Array) {
    this.sendFrame({ stdin: bytesOf(data) })
  }

  closeStdin() {
    this.sendFrame({ closeStdin: true })
  }

  resize(columns: number, rows: number) {
    this.sendFrame({ resize: { columns, rows } })
  }

  signal(name: Signal) {
    return run(
      this.connection
        .call("process/signal", { id: this.id, signal: name })
        .pipe(Effect.asVoid),
    )
  }

  close() {
    return run(Scope.close(this.scope, Exit.void))
  }
}

export class Vm {
  readonly id: string
  readonly name: string | undefined
  readonly secrets: {
    readonly add: (secret: SecretOptions) => Promise<{ placeholder: string }>
    readonly remove: (placeholder: string) => Promise<void>
    readonly list: () => Promise<ReadonlyArray<SecretInfo>>
  }
  readonly folders: {
    readonly add: (folder: FolderOptions) => Promise<FolderInfo>
    readonly remove: (guest: string) => Promise<void>
    readonly sync: (guest: string) => Promise<void>
    readonly list: () => Promise<ReadonlyArray<FolderInfo>>
  }
  readonly cp: {
    readonly in: (from: string, to: string) => Promise<{ bytes: number }>
    readonly out: (from: string, to: string) => Promise<{ bytes: number }>
  }

  constructor(
    private readonly connection: Connection,
    readonly info: VmInfo,
  ) {
    this.id = info.id
    this.name = info.name
    const vm = info.id
    this.secrets = {
      add: (secret) =>
        run(
          connection.call("secret/add", {
            vm,
            site: secret.site,
            value: secret.value,
            paths: secret.paths,
            methods: secret.methods,
            placeholder: secret.placeholder,
          }),
        ),
      remove: (placeholder) =>
        run(
          connection
            .call("secret/remove", { vm, placeholder })
            .pipe(Effect.asVoid),
        ),
      list: () => run(connection.call("secret/list", { vm })),
    }
    this.folders = {
      add: (folder) =>
        run(
          connection.call("folder/add", {
            vm,
            folder: {
              host: folder.host,
              guest: folder.guest,
              readOnly: folder.readOnly,
            },
          }),
        ),
      remove: (guest) =>
        run(
          connection.call("folder/remove", { vm, guest }).pipe(Effect.asVoid),
        ),
      sync: (guest) =>
        run(connection.call("folder/sync", { vm, guest }).pipe(Effect.asVoid)),
      list: () => run(connection.call("folder/list", { vm })),
    }
    this.cp = {
      in: (from, to) => run(connection.call("cp/in", { vm, from, to })),
      out: (from, to) => run(connection.call("cp/out", { vm, from, to })),
    }
  }

  exec(argv: ReadonlyArray<string>, options: ExecOptions = {}) {
    return run(
      this.connection
        .call("process/exec", {
          vm: this.id,
          argv,
          env: options.env,
          cwd: options.cwd,
          stdin:
            options.stdin === undefined ? undefined : bytesOf(options.stdin),
          timeoutMs: options.timeoutMs,
        })
        .pipe(
          Effect.map(
            (result): ExecOutcome => ({
              exitCode: result.exitCode,
              signal: result.signal,
              timedOut: result.timedOut,
              stdout: new TextDecoder().decode(result.stdout),
              stderr: new TextDecoder().decode(result.stderr),
              stdoutBytes: result.stdout,
              stderrBytes: result.stderr,
            }),
          ),
        ),
    )
  }

  spawn(argv: ReadonlyArray<string>, options: SpawnOptions = {}) {
    const connection = this.connection
    const vm = this.id
    return run(
      Effect.gen(function* () {
        const scope = yield* Scope.make()
        return yield* Effect.gen(function* () {
          const spawned = yield* connection.call("process/spawn", {
            vm,
            argv,
            env: options.env,
            cwd: options.cwd,
            tty: options.tty,
          })
          const stream = yield* connection
            .stream(spawned.id)
            .pipe(Scope.provide(scope))
          const output = yield* Queue.unbounded<OutputChunk, Cause.Done>()
          const exited = yield* Deferred.make<ProcessExit, VisorError>()
          yield* Stream.runForEach(stream.frames, (frame) =>
            "stdout" in frame
              ? Queue.offer(output, { stream: "stdout", data: frame.stdout })
              : "stderr" in frame
                ? Queue.offer(output, { stream: "stderr", data: frame.stderr })
                : "exit" in frame
                  ? Deferred.succeed(exited, frame.exit)
                  : Deferred.fail(exited, visorError(frame.error)),
          ).pipe(
            Effect.andThen(
              Deferred.fail(
                exited,
                visorError({
                  code: "transport_failed",
                  message: `The stream of ${spawned.id} ended before the process did.`,
                }),
              ),
            ),
            Effect.catch((error) => Deferred.fail(exited, error)),
            Effect.ensuring(Queue.end(output)),
            Effect.ensuring(Scope.close(scope, Exit.void)),
            Effect.forkDetach,
          )
          const send = (frame: Parameters<typeof stream.send>[0]) => {
            Effect.runSync(stream.send(frame))
          }
          return new VmProcess(
            spawned.id,
            connection,
            Stream.toAsyncIterable(Stream.fromQueue(output)),
            run(Deferred.await(exited)),
            send,
            scope,
          )
        }).pipe(Effect.onError(() => Scope.close(scope, Exit.void)))
      }),
    )
  }

  stats(): Promise<VmStats> {
    return run(this.connection.call("vm/stats", { vm: this.id }))
  }

  refresh(): Promise<VmInfo> {
    return run(this.connection.call("vm/get", { vm: this.id }))
  }

  network(network: Network): Promise<VmInfo> {
    return run(this.connection.call("vm/network", { vm: this.id, network }))
  }

  pause(): Promise<VmInfo> {
    return run(this.connection.call("vm/pause", { vm: this.id }))
  }

  resume(): Promise<VmInfo> {
    return run(this.connection.call("vm/resume", { vm: this.id }))
  }

  save(options: { readonly name?: string } = {}): Promise<SaveInfo> {
    return run(
      this.connection.call("vm/save", {
        vm: this.id,
        name: options.name,
      }),
    )
  }

  async fork(
    count = 1,
    options: { readonly save?: string } = {},
  ): Promise<ReadonlyArray<Vm>> {
    const save = options.save ?? (await this.save()).id
    const forked = await run(this.connection.call("vm/fork", { save, count }))
    return forked.map((leased) => new Vm(this.connection, leased.vm))
  }

  delete(): Promise<void> {
    return run(
      this.connection.call("vm/delete", { vm: this.id }).pipe(Effect.asVoid),
    )
  }
}

export class Visor {
  readonly vms: {
    readonly create: (input?: VmCreateInput) => Promise<Vm>
    readonly list: (input?: {
      readonly namespace?: string
    }) => Promise<ReadonlyArray<Vm>>
    readonly get: (reference: string) => Promise<Vm>
    readonly restore: (input: {
      readonly save: string
      readonly name?: string
    }) => Promise<Vm>
    readonly fork: (input: {
      readonly save: string
      readonly count: number
    }) => Promise<ReadonlyArray<Vm>>
  }
  readonly images: {
    readonly build: (input?: {
      readonly recipe?: Recipe
      readonly architecture?: "arm64" | "x64"
      readonly ipsw?: string
    }) => Promise<ImageInfo>
    readonly import: (input: {
      readonly source: string
      readonly name?: string
    }) => Promise<ImageInfo>
    readonly list: () => Promise<ReadonlyArray<ImageInfo>>
    readonly remove: (image: string) => Promise<void>
  }
  readonly host: {
    readonly check: () => Promise<HostCheck>
  }

  private constructor(readonly connection: Connection) {
    const vmOf = (leased: VmLeased) => new Vm(connection, leased.vm)
    this.vms = {
      create: (input = {}) =>
        run(connection.call("vm/create", input).pipe(Effect.map(vmOf))),
      list: (input = {}) =>
        run(
          connection
            .call("vm/list", input)
            .pipe(
              Effect.map((list) =>
                list.map((info) => new Vm(connection, info)),
              ),
            ),
        ),
      get: (reference) =>
        run(
          connection
            .call("vm/get", { vm: reference })
            .pipe(Effect.map((info) => new Vm(connection, info))),
        ),
      restore: (input) =>
        run(connection.call("vm/restore", input).pipe(Effect.map(vmOf))),
      fork: (input) =>
        run(
          connection
            .call("vm/fork", input)
            .pipe(Effect.map((forked) => forked.map(vmOf))),
        ),
    }
    this.images = {
      build: (input = {}) =>
        run(
          connection.call("image/build", {
            recipe: input.recipe ?? "ubuntu-24.04",
            architecture: input.architecture,
            ipsw: input.ipsw,
          }),
        ),
      import: (input) => run(connection.call("image/import", input)),
      list: () => run(connection.call("image/list", {})),
      remove: (image) =>
        run(connection.call("image/remove", { image }).pipe(Effect.asVoid)),
    }
    this.host = {
      check: () => run(connection.call("host/check", {})),
    }
  }

  static connect(options: ConnectOptions = {}): Promise<Visor> {
    return run(
      connectVisor({ home: options.home }).pipe(
        Effect.map((connection) => new Visor(connection)),
        Effect.provide(BunServices.layer),
      ),
    )
  }
}
