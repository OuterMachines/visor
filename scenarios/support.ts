import { BunServices } from "@effect/platform-bun"
import { Data, Duration, Effect, FileSystem, Path, Schema } from "effect"
import type { PlatformError } from "effect/PlatformError"

export class CheckpointFailed extends Data.TaggedError("CheckpointFailed")<{
  readonly message: string
}> {}

type Hypervisor = "apple" | "firecracker"
type Lane = "L1" | "L2"
export type Fields = Readonly<Record<string, string | number | boolean>>
type Services = FileSystem.FileSystem | Path.Path

export type Run = {
  readonly base: string
  readonly root: string
  readonly home: string
  readonly work: string
  readonly certificates: string
  readonly environment: Readonly<Record<string, string>>
}

export type Scenario = {
  readonly name: string
  readonly run: Run
  readonly work: string
  readonly emit: (kind: string, fields?: Fields) => Effect.Effect<void>
  readonly checkpoint: <A, E extends ScenarioError, R>(
    name: string,
    step: Effect.Effect<A, E, R>,
  ) => Effect.Effect<A, E, R>
}

type Ran = {
  readonly code: number
  readonly stdout: string
  readonly stderr: string
  readonly ms: number
}

export const IMAGE = "ubuntu-24.04"
const PACKAGE = new URL("..", import.meta.url).pathname.replace(/\/$/u, "")
const DEFAULT_BASE = "/tmp/visor-scenarios"
const HOME_FOLDER = "h"

const visorCommandLine = (): ReadonlyArray<string> => {
  const built = process.env.VISOR_SCENARIO_BIN
  return built === undefined || built === ""
    ? [process.execPath, `${PACKAGE}/src/cli/main.ts`]
    : [built]
}

export const packageFolder = PACKAGE

export const failed = (message: string) => new CheckpointFailed({ message })

export const expectThat = (holds: boolean, message: string) =>
  holds ? Effect.void : Effect.fail(failed(message))

const onDisk =
  (what: string) =>
  <A, R>(effect: Effect.Effect<A, PlatformError, R>) =>
    effect.pipe(Effect.mapError((cause) => failed(`${what}: ${cause.message}`)))

const stringEnvironment = () => {
  const environment: Record<string, string> = {}
  for (const [name, value] of Object.entries(process.env))
    if (value !== undefined && !name.startsWith("VISOR_SCENARIO_"))
      environment[name] = value
  return environment
}

export const runCommand = (
  cmd: ReadonlyArray<string>,
  input: {
    readonly environment: Readonly<Record<string, string>>
    readonly cwd: string
    readonly stdin?: string | Uint8Array | undefined
    readonly seconds: number
  },
) =>
  Effect.tryPromise({
    try: async () => {
      const started = performance.now()
      const child = Bun.spawn({
        cmd: [...cmd],
        cwd: input.cwd,
        env: { ...input.environment },
        stdin:
          input.stdin === undefined
            ? "ignore"
            : typeof input.stdin === "string"
              ? new TextEncoder().encode(input.stdin)
              : input.stdin,
        stdout: "pipe",
        stderr: "pipe",
      })
      let late = false
      const timer = setTimeout(() => {
        late = true
        child.kill("SIGKILL")
      }, input.seconds * 1000)
      const [stdout, stderr, code] = await Promise.all([
        new Response(child.stdout).text(),
        new Response(child.stderr).text(),
        child.exited,
      ])
      clearTimeout(timer)
      return {
        late,
        code,
        stdout,
        stderr,
        ms: Math.round(performance.now() - started),
      }
    },
    catch: (cause) =>
      failed(
        `${cmd.join(" ")}: ${cause instanceof Error ? cause.message : String(cause)}`,
      ),
  }).pipe(
    Effect.flatMap(
      ({ late, ...ran }): Effect.Effect<Ran, CheckpointFailed> =>
        late
          ? Effect.fail(
              failed(
                `${cmd.join(" ")}: it did not finish within ${String(input.seconds)} s; it printed ${JSON.stringify((ran.stdout + ran.stderr).slice(-600))}`,
              ),
            )
          : Effect.succeed(ran),
    ),
  )

const makeCertificates = (folder: string) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    yield* onDisk("the stand-in certificates")(
      Effect.gen(function* () {
        yield* fs.makeDirectory(folder, { recursive: true, mode: 0o700 })
        yield* fs.writeFileString(
          `${folder}/openssl.cnf`,
          [
            "[req]",
            "distinguished_name = dn",
            "[dn]",
            "[authority]",
            "basicConstraints = critical,CA:TRUE",
            "keyUsage = critical,keyCertSign,cRLSign",
            "subjectKeyIdentifier = hash",
            "",
          ].join("\n"),
        )
        yield* fs.writeFileString(
          `${folder}/site.ext`,
          [
            "basicConstraints = CA:FALSE",
            "keyUsage = digitalSignature,keyEncipherment",
            "extendedKeyUsage = serverAuth",
            `subjectAltName = DNS:${SITE_HOST},DNS:${OTHER_SITE_HOST},IP:${REGISTRY_HOST}`,
            "",
          ].join("\n"),
        )
      }),
    )
    const steps: ReadonlyArray<ReadonlyArray<string>> = [
      [
        "req",
        "-x509",
        "-new",
        "-nodes",
        "-newkey",
        "rsa:2048",
        "-days",
        "2",
        "-subj",
        "/CN=visor scenario stand-in authority",
        "-config",
        "openssl.cnf",
        "-extensions",
        "authority",
        "-keyout",
        "authority.key",
        "-out",
        "authority.pem",
      ],
      [
        "req",
        "-new",
        "-nodes",
        "-newkey",
        "rsa:2048",
        "-subj",
        `/CN=${SITE_HOST}`,
        "-config",
        "openssl.cnf",
        "-keyout",
        "site.key",
        "-out",
        "site.csr",
      ],
      [
        "x509",
        "-req",
        "-in",
        "site.csr",
        "-CA",
        "authority.pem",
        "-CAkey",
        "authority.key",
        "-set_serial",
        "2",
        "-days",
        "2",
        "-extfile",
        "site.ext",
        "-out",
        "site.pem",
      ],
    ]
    for (const step of steps) {
      const made = yield* runCommand(["openssl", ...step], {
        environment: stringEnvironment(),
        cwd: folder,
        seconds: 30,
      })
      if (made.code !== 0)
        yield* Effect.fail(
          failed(`openssl ${step[0] ?? ""} failed: ${made.stderr.slice(-600)}`),
        )
    }
  })

export const SITE_HOST = "site.visor.test"
export const OTHER_SITE_HOST = "other.visor.test"
export const REGISTRY_HOST = "127.0.0.1"

let current: Run | undefined

const prepareRun = Effect.gen(function* () {
  const fs = yield* FileSystem.FileSystem
  const path = yield* Path.Path
  const requested = process.env.VISOR_SCENARIO_ROOT ?? DEFAULT_BASE
  const base = yield* onDisk(`the scenario folder ${requested}`)(
    fs
      .makeDirectory(requested, { recursive: true })
      .pipe(Effect.andThen(fs.realPath(requested))),
  )
  const root = yield* onDisk("the run folder")(
    fs.makeTempDirectory({ directory: base, prefix: "run-" }),
  )
  const home = path.join(root, HOME_FOLDER)
  const work = path.join(root, "w")
  const certificates = path.join(root, "certs")
  yield* onDisk("the run's VISOR_HOME")(
    fs
      .makeDirectory(home, { recursive: true, mode: 0o700 })
      .pipe(Effect.andThen(fs.makeDirectory(work, { recursive: true }))),
  )
  const inputs = process.env.VISOR_SCENARIO_IMAGE_INPUTS
  if (inputs !== undefined && inputs !== "")
    yield* onDisk(`the image inputs ${inputs}`)(
      fs.copy(inputs, path.join(home, "cache")),
    )
  const ociCache = process.env.VISOR_SCENARIO_OCI_CACHE
  if (ociCache !== undefined && ociCache !== "")
    yield* onDisk(`the OCI cache ${ociCache}`)(
      fs.copy(ociCache, path.join(home, "cache", "oci")),
    )
  yield* makeCertificates(certificates)
  const run: Run = {
    base,
    root,
    home,
    work,
    certificates,
    environment: {
      ...stringEnvironment(),
      VISOR_HOME: home,
      NODE_EXTRA_CA_CERTS: path.join(certificates, "authority.pem"),
    },
  }
  return run
})

const visorRun = Effect.suspend(() =>
  current === undefined
    ? prepareRun.pipe(
        Effect.tap((run) =>
          Effect.sync(() => {
            current = run
          }),
        ),
      )
    : Effect.succeed(current),
)

const emitter = (run: Run, scenario: string) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    return (kind: string, fields: Fields = {}) =>
      Effect.suspend(() => {
        const line = JSON.stringify({
          at: new Date().toISOString(),
          scenario,
          kind,
          ...fields,
        })
        process.stdout.write(`${line}\n`)
        return fs
          .writeFileString(`${run.root}/report.jsonl`, `${line}\n`, {
            flag: "a",
          })
          .pipe(Effect.ignore)
      })
  })

export type ScenarioError = { readonly message: string }

export const visor = (
  scenario: Scenario,
  args: ReadonlyArray<string>,
  input: {
    readonly stdin?: string | Uint8Array
    readonly seconds?: number
    readonly environment?: Readonly<Record<string, string>>
  } = {},
) =>
  runCommand([...visorCommandLine(), ...args], {
    environment: input.environment ?? scenario.run.environment,
    cwd: scenario.work,
    stdin: input.stdin,
    seconds: input.seconds ?? 120,
  })

export const succeeded = (
  scenario: Scenario,
  args: ReadonlyArray<string>,
  input: {
    readonly stdin?: string | Uint8Array
    readonly seconds?: number
  } = {},
) =>
  Effect.gen(function* () {
    const ran = yield* visor(scenario, args, input)
    if (ran.code !== 0)
      return yield* Effect.fail(
        failed(
          `visor ${args.join(" ")} exited ${String(ran.code)}: ${ran.stderr.trim()}`,
        ),
      )
    return ran
  })

export const answer = <
  S extends Schema.Top & { readonly DecodingServices: never },
>(
  scenario: Scenario,
  args: ReadonlyArray<string>,
  schema: S,
  input: {
    readonly stdin?: string | Uint8Array
    readonly seconds?: number
  } = {},
) =>
  Effect.gen(function* () {
    const ran = yield* succeeded(scenario, [...args, "--json"], input)
    return yield* Schema.decodeUnknownEffect(Schema.fromJsonString(schema))(
      ran.stdout,
    ).pipe(
      Effect.mapError((cause) =>
        failed(
          `visor ${args.join(" ")} --json printed ${ran.stdout.slice(0, 600)}, not what a person reads: ${cause.message}`,
        ),
      ),
    )
  })

export const refused = (
  scenario: Scenario,
  args: ReadonlyArray<string>,
  expected: { readonly exit: number; readonly code?: string },
) =>
  Effect.gen(function* () {
    const ran = yield* visor(scenario, args)
    yield* expectThat(
      ran.code === expected.exit,
      `visor ${args.join(" ")} exited ${String(ran.code)}, not ${String(expected.exit)}: ${ran.stdout}${ran.stderr}`,
    )
    if (expected.code !== undefined)
      yield* expectThat(
        ran.stderr.includes(`(${expected.code})`),
        `visor ${args.join(" ")} said ${ran.stderr.trim()}, without (${expected.code})`,
      )
    return ran
  })

export const inGuest = (
  scenario: Scenario,
  vm: string,
  script: string,
  input: { readonly seconds?: number; readonly env?: Fields } = {},
) =>
  visor(
    scenario,
    [
      "exec",
      ...Object.entries(input.env ?? {}).flatMap(([name, value]) => [
        "-e",
        `${name}=${String(value)}`,
      ]),
      vm,
      "--",
      "/bin/sh",
      "-c",
      script,
    ],
    { seconds: input.seconds ?? 60 },
  )

export const guestPrints = (
  scenario: Scenario,
  vm: string,
  script: string,
  input: { readonly seconds?: number; readonly env?: Fields } = {},
) =>
  Effect.gen(function* () {
    const ran = yield* inGuest(scenario, vm, script, input)
    if (ran.code !== 0)
      return yield* Effect.fail(
        failed(
          `${script} exited ${String(ran.code)} in ${vm}: ${ran.stdout}${ran.stderr}`,
        ),
      )
    return ran.stdout
  })

export const waitUntil = <E, R>(
  scenario: Scenario,
  name: string,
  seconds: number,
  probe: Effect.Effect<boolean, E, R>,
) =>
  Effect.gen(function* () {
    const started = Date.now()
    while (!(yield* probe)) {
      if (Date.now() - started > seconds * 1000)
        yield* Effect.fail(
          failed(`${name} did not happen within ${String(seconds)} s`),
        )
      yield* Effect.sleep(Duration.millis(200))
    }
    yield* scenario.emit("wait_done", {
      wait: name,
      ms: Date.now() - started,
    })
  })

const HostCheckSchema = Schema.Struct({
  hypervisor: Schema.Literals(["apple", "firecracker"]),
  ready: Schema.Boolean,
  problems: Schema.Array(Schema.String),
})

let checkedHypervisor: Hypervisor | undefined

export const hostHypervisor = (scenario: Scenario) =>
  Effect.gen(function* () {
    if (checkedHypervisor !== undefined) return checkedHypervisor
    const ran = yield* visor(scenario, ["host", "check", "--json"])
    const checked = yield* Schema.decodeUnknownEffect(
      Schema.fromJsonString(HostCheckSchema),
    )(ran.stdout).pipe(
      Effect.mapError((cause) =>
        failed(
          `visor host check --json printed ${ran.stdout}${ran.stderr}: ${cause.message}`,
        ),
      ),
    )
    yield* expectThat(
      checked.ready && ran.code === 0,
      `visor host check says this host cannot run VMs (exit ${String(ran.code)}): ${checked.problems.join("; ")}`,
    )
    checkedHypervisor = checked.hypervisor
    return checked.hypervisor
  })

export const byHypervisor = <A, E extends ScenarioError, R>(
  scenario: Scenario,
  name: string,
  steps: {
    readonly apple: Effect.Effect<A, E, R>
    readonly firecracker: Effect.Effect<A, E, R>
  },
) =>
  hostHypervisor(scenario).pipe(
    Effect.flatMap((hypervisor) =>
      scenario.checkpoint(`${name} (${hypervisor})`, steps[hypervisor]),
    ),
  )

export const ImageSchema = Schema.Struct({
  id: Schema.String,
  name: Schema.String,
  source: Schema.String,
  sourceDigest: Schema.optional(Schema.String),
  architecture: Schema.String,
  hypervisor: Schema.String,
  digest: Schema.String,
  bytes: Schema.Number,
})

export const imageReady = (scenario: Scenario) =>
  scenario.checkpoint(
    "image-ready",
    Effect.gen(function* () {
      yield* hostHypervisor(scenario)
      const listed = yield* answer(
        scenario,
        ["image", "list"],
        Schema.Array(ImageSchema),
      )
      const found = listed.find((image) => image.name === IMAGE)
      if (found !== undefined) return found
      const started = Date.now()
      const built = yield* answer(
        scenario,
        ["image", "build", IMAGE],
        ImageSchema,
        { seconds: 1_200 },
      )
      yield* scenario.emit("measured", {
        what: "image build",
        ms: Date.now() - started,
        bytes: built.bytes,
      })
      return built
    }),
  )

export const VmSchema = Schema.Struct({
  id: Schema.String,
  name: Schema.optional(Schema.String),
  state: Schema.String,
  cpus: Schema.Number,
  memoryMiB: Schema.Number,
  network: Schema.Struct({ mode: Schema.String }),
  leaseEpoch: Schema.Number,
  createdAt: Schema.String,
  expiresAt: Schema.optional(Schema.String),
  folders: Schema.Array(
    Schema.Struct({
      host: Schema.String,
      guest: Schema.String,
      readOnly: Schema.Boolean,
      mode: Schema.String,
    }),
  ),
})

export const LeaseSchema = Schema.Struct({
  leaseId: Schema.String,
  epoch: Schema.Number,
  token: Schema.String,
  expiresAtEpochMs: Schema.optional(Schema.Number),
})

export const LeasedSchema = Schema.Struct({
  vm: VmSchema,
  lease: LeaseSchema,
})

export const createVm = (
  scenario: Scenario,
  name: string,
  flags: ReadonlyArray<string> = [],
) =>
  Effect.gen(function* () {
    const started = Date.now()
    const made = yield* answer(
      scenario,
      ["vm", "create", ...flags, "--name", name],
      LeasedSchema,
    )
    yield* scenario.emit("measured", {
      what: `vm create ${name}`,
      ms: Date.now() - started,
    })
    return made
  })

export const listVms = (scenario: Scenario) =>
  answer(scenario, ["vm", "list"], Schema.Array(VmSchema))

const clearVms = (scenario: Scenario) =>
  Effect.gen(function* () {
    const listed = yield* listVms(scenario)
    for (const vm of listed) yield* visor(scenario, ["vm", "rm", vm.id])
  }).pipe(Effect.ignore)

export const sha256Hex = (bytes: Uint8Array) =>
  new Bun.CryptoHasher("sha256").update(bytes).digest("hex")

type ProcessRow = {
  readonly pid: number
  readonly parent: number
  readonly command: string
}

export const processTable = Effect.gen(function* () {
  const listed = yield* runCommand(["ps", "-axo", "pid=,ppid=,args="], {
    environment: stringEnvironment(),
    cwd: "/",
    seconds: 20,
  })
  const rows: Array<ProcessRow> = []
  for (const line of listed.stdout.split("\n")) {
    const match = /^\s*(\d+)\s+(\d+)\s+(.*)$/u.exec(line)
    if (match !== null)
      rows.push({
        pid: Number(match[1]),
        parent: Number(match[2]),
        command: match[3] ?? "",
      })
  }
  return rows
})

export const descendantsOf = (pid: number) =>
  Effect.map(processTable, (rows) => {
    const found: Array<ProcessRow> = []
    const frontier = [pid]
    while (frontier.length > 0) {
      const parent = frontier.pop()
      for (const row of rows)
        if (row.parent === parent) {
          found.push(row)
          frontier.push(row.pid)
        }
    }
    return found
  })

export const stillRunning = (rows: ReadonlyArray<ProcessRow>) =>
  Effect.map(processTable, (now) =>
    rows.filter((row) =>
      now.some(
        (candidate) =>
          candidate.pid === row.pid && candidate.command === row.command,
      ),
    ),
  )

export const daemonPid = (run: Run) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const text = yield* fs
      .readFileString(`${run.home}/serve.pid`)
      .pipe(Effect.orElseSucceed(() => ""))
    const pid = Number.parseInt(text.trim(), 10)
    return Number.isInteger(pid) && pid > 1 ? pid : undefined
  })

export const runsDaemon = (pid: number) =>
  Effect.map(processTable, (rows) => {
    const row = rows.find((candidate) => candidate.pid === pid)
    const program = visorCommandLine().at(-1) ?? ""
    return row !== undefined && row.command.endsWith(`${program} serve`)
      ? row
      : undefined
  })

export const stopDaemon = (scenario: Scenario) =>
  Effect.gen(function* () {
    const pid = yield* daemonPid(scenario.run)
    if (pid === undefined) return undefined
    const row = yield* runsDaemon(pid)
    if (row === undefined) return undefined
    const children = yield* descendantsOf(pid)
    const started = Date.now()
    yield* Effect.sync(() => process.kill(pid, "SIGTERM"))
    yield* waitUntil(
      scenario,
      `visor serve ${String(pid)} exits after SIGTERM`,
      30,
      Effect.map(stillRunning([row]), (left) => left.length === 0),
    )
    yield* scenario.emit("measured", {
      what: "visor serve stops on SIGTERM",
      ms: Date.now() - started,
      children: children.length,
    })
    return { pid, children }
  })

const startScenario = (name: string, lane: Lane) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const run = yield* visorRun
    const work = `${run.work}/${name}`
    yield* onDisk("the scenario's work folder")(
      fs.makeDirectory(work, { recursive: true }),
    )
    const emit = yield* emitter(run, name)
    const scenario: Scenario = {
      name,
      run,
      work,
      emit,
      checkpoint: (checkpoint, step) =>
        Effect.gen(function* () {
          const started = Date.now()
          return yield* step.pipe(
            Effect.tap(() =>
              emit("checkpoint_reached", {
                checkpoint,
                ms: Date.now() - started,
              }),
            ),
            Effect.tapError((error) =>
              emit("checkpoint_failed", {
                checkpoint,
                error: error.message.slice(0, 2_000),
              }),
            ),
          )
        }),
    }
    yield* emit("scenario_started", { lane, root: run.root, work })
    return scenario
  })

export const journey = (
  name: string,
  lane: Lane,
  body: (scenario: Scenario) => Effect.Effect<void, ScenarioError, Services>,
) =>
  Effect.gen(function* () {
    const scenario = yield* startScenario(name, lane)
    const started = Date.now()
    yield* body(scenario).pipe(Effect.ensuring(clearVms(scenario)))
    yield* scenario.emit("scenario_completed", { ms: Date.now() - started })
  }).pipe(Effect.provide(BunServices.layer))

export const finishRun = Effect.gen(function* () {
  const run = current
  if (run === undefined) return
  const fs = yield* FileSystem.FileSystem
  const path = yield* Path.Path
  const emit = yield* emitter(run, "run")
  const scenario: Scenario = {
    name: "run",
    run,
    work: run.work,
    emit,
    checkpoint: (_, step) => step,
  }
  const pid = yield* daemonPid(run)
  if (pid !== undefined && (yield* runsDaemon(pid)) !== undefined) {
    yield* clearVms(scenario)
    const stopped = yield* stopDaemon(scenario)
    if (stopped !== undefined)
      yield* waitUntil(
        scenario,
        "every process visor serve started exits",
        30,
        Effect.map(stillRunning(stopped.children), (left) => left.length === 0),
      ).pipe(Effect.ignore)
  }
  yield* fs
    .copy(path.join(run.home, "serve.log"), path.join(run.root, "serve.log"))
    .pipe(Effect.ignore)
  const home = path.resolve(run.home)
  if (
    home === path.join(run.root, HOME_FOLDER) &&
    path.dirname(run.root) === run.base &&
    path.basename(run.root).startsWith("run-")
  )
    yield* fs.remove(home, { recursive: true, force: true }).pipe(Effect.ignore)
  yield* emit("run_finished", { root: run.root })
  current = undefined
}).pipe(Effect.provide(BunServices.layer))

type Background = {
  readonly pid: number
  readonly output: () => string
  readonly waitFor: (
    name: string,
    seconds: number,
    found: (output: string) => boolean,
  ) => Effect.Effect<void, CheckpointFailed>
  readonly signal: (signal: "SIGINT" | "SIGTERM") => Effect.Effect<void>
  readonly exited: (seconds: number) => Effect.Effect<number, CheckpointFailed>
  readonly running: () => boolean
}

const watched = (
  name: string,
  child: { readonly pid: number; readonly exited: Promise<number> },
  output: () => string,
  kill: (signal: "SIGINT" | "SIGTERM" | "SIGKILL") => void,
): Background => {
  let done = false
  void child.exited.then(() => {
    done = true
  })
  return {
    pid: child.pid,
    output,
    running: () => !done,
    waitFor: (wait, seconds, found) =>
      Effect.gen(function* () {
        const started = Date.now()
        while (!found(output())) {
          if (Date.now() - started > seconds * 1000)
            yield* Effect.fail(
              failed(
                `${wait} not seen from ${name} within ${String(seconds)} s; it printed ${JSON.stringify(output().slice(-800))}`,
              ),
            )
          yield* Effect.sleep(Duration.millis(50))
        }
      }),
    signal: (signal) =>
      Effect.sync(() => {
        if (!done) kill(signal)
      }),
    exited: (seconds) =>
      Effect.tryPromise({
        try: () =>
          Promise.race([
            child.exited,
            new Promise<never>((_, reject) =>
              setTimeout(
                () =>
                  reject(
                    new Error(`${name} still runs after ${String(seconds)} s`),
                  ),
                seconds * 1000,
              ),
            ),
          ]),
        catch: (cause) =>
          failed(cause instanceof Error ? cause.message : String(cause)),
      }),
  }
}

export const background = (scenario: Scenario, args: ReadonlyArray<string>) =>
  Effect.acquireRelease(
    Effect.sync(() => {
      let seen = ""
      const decoder = new TextDecoder()
      const child = Bun.spawn({
        cmd: [...visorCommandLine(), ...args],
        cwd: scenario.work,
        env: { ...scenario.run.environment },
        stdin: "ignore",
        stdout: "pipe",
        stderr: "pipe",
      })
      const collect = async (stream: ReadableStream<Uint8Array>) => {
        for await (const chunk of stream)
          seen += decoder.decode(chunk, { stream: true })
      }
      void collect(child.stdout)
      void collect(child.stderr)
      return watched(
        `visor ${args.join(" ")}`,
        child,
        () => seen,
        (signal) => child.kill(signal),
      )
    }),
    (handle) =>
      Effect.gen(function* () {
        if (!handle.running()) return
        yield* handle.signal("SIGTERM")
        yield* handle.exited(10).pipe(Effect.ignore)
      }),
  )

type Pty = Background & {
  readonly type: (text: string) => Effect.Effect<void>
  readonly resize: (columns: number, rows: number) => Effect.Effect<void>
}

export const inPty = (
  scenario: Scenario,
  args: ReadonlyArray<string>,
  size: { readonly columns: number; readonly rows: number },
) =>
  Effect.acquireRelease(
    Effect.sync((): Pty => {
      let seen = ""
      const decoder = new TextDecoder()
      const child = Bun.spawn({
        cmd: [...visorCommandLine(), ...args],
        cwd: scenario.work,
        env: { ...scenario.run.environment, TERM: "xterm-256color" },
        terminal: {
          cols: size.columns,
          rows: size.rows,
          data: (_terminal, bytes) => {
            seen += decoder.decode(bytes, { stream: true })
          },
        },
      })
      return {
        ...watched(
          `visor ${args.join(" ")} in a terminal`,
          child,
          () => seen,
          (signal) => child.kill(signal),
        ),
        type: (text) =>
          Effect.sync(() => {
            child.terminal?.write(text)
          }),
        resize: (columns, rows) =>
          Effect.sync(() => {
            child.terminal?.resize(columns, rows)
          }),
      }
    }),
    (handle) =>
      Effect.gen(function* () {
        if (!handle.running()) return
        yield* handle.signal("SIGTERM")
        yield* handle.exited(10).pipe(Effect.ignore)
      }),
  )
