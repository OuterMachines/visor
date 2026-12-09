#!/usr/bin/env bun
import * as Os from "node:os"
import { type ParseArgsOptionsConfig, parseArgs } from "node:util"
import { BunRuntime, BunServices } from "@effect/platform-bun"
import { Data, Effect, FileSystem, Path, Schema, Stream } from "effect"
import type { ChildProcessSpawner } from "effect/process"
import { VISOR_VERSION } from "#visor/shared/version"
import type {
  Exit as ProcessExit,
  Folder,
  Network,
  ReadOnlyDisk,
  SnapshotNetwork,
} from "#visor/api/schema"
import { installVisorFirecrackerHost } from "#visor/api/firecracker-host"
import { redactAddress } from "#visor/api/network-credentials"
import { serveVisor } from "#visor/cli/serve"
import { FIRECRACKER_WORKER_COMMAND } from "#visor/firecracker/worker"
import { runVisorFirecrackerWorker } from "#visor/firecracker/worker-program"
import { type Connection, connectVisor } from "#visor/client/connection"
import {
  ROUTE_CODECS,
  type RouteInput,
  type RouteName,
  type RouteOutput,
} from "#visor/client/protocol"
import { printableText } from "#visor/shared/console-text"
import { type VisorError, visorError } from "#visor/shared/errors"

const USAGE = `visor ${VISOR_VERSION}: fresh, isolated Linux and macOS VMs on hardware you own

Usage: visor <command> [options]      --json on any command prints the API's answer

  serve                                  Run visor serve in the foreground
  host check                             Say whether this host can run VMs
  host install [--user <uid>]            Put in the root broker (Linux, as root)
  image build [ubuntu-24.04|macos] [--arch arm64|x64] [--ipsw <file>]
  image import <oci:ref | dockerfile:<folder>[#<file>] | ext4:<file>> [--name <n>]
  image list | image rm <image>...
  vm create [image] [--snapshot <s>] [--name <n>] [--namespace <ns>] [--cpus <n>]
            [--memory <8G>] [--disk <20G>] [--network none|proxy=<addr>|swap[=<upstream>]]
            [--folder <host>:<guest>[:ro]]... [--read-only-disk <path>:<name>]... [--ttl <30m>]
  vm list [--namespace <ns>] | vm show <vm> | vm stats <vm>
  vm save <vm> [--name <n>] | vm restore <save> [--name <n>] [--folder ...] [--ttl <d>] [--network ...]
  vm fork <save> <count> [--folder ...] [--ttl <d>] [--network ...]
  vm pause <vm> | vm resume <vm> | vm network <vm> <network> | vm rm <vm>...
                                         --network-from-env <NAME> reads the network from NAME,
                                         so a proxy's password stays out of the command line
  save list | save rm <save>...
  lease renew <vm> --expires <duration> | lease transfer <vm>
  secret add <vm> <site> [--from-env <NAME>] [--path <prefix>]... [--method <M>]...
             [--placeholder <p>]          (the value is read from stdin without --from-env)
  secret rm <vm> <placeholder> | secret ls <vm>
  folder add <vm> <host>:<guest>[:ro] | folder rm <vm> <guest> | folder sync <vm> <guest>
  folder ls <vm>
  snapshot begin <image> [--network nat|swap[=<upstream>]] [--name <n>]
  snapshot commit <build> [--name <n>] | snapshot abort <build> | snapshot ls | snapshot rm <s>
  spare keep [image] <count> [--snapshot <s>] | spare claim [image] [--snapshot <s>] [--name <n>]
  exec [-i] [-t] [-e K=V]... [-w <dir>] <vm> -- <command> [args...]
  shell <vm>                             Open a terminal in the VM
  cp [vm:]<src> [vm:]<dst>               Copy into or out of a VM
  port <vm> <guest>[:<host>]             Forward a guest port to the host until stopped
  version | help

Every command takes a VM's id (vm_...) or name. VISOR_HOME chooses the state folder.
`

class UsageError extends Data.TaggedError("UsageError")<{
  readonly message: string
}> {}

type Services =
  | FileSystem.FileSystem
  | Path.Path
  | ChildProcessSpawner.ChildProcessSpawner

type Parsed = {
  readonly values: Readonly<
    Record<string, string | boolean | ReadonlyArray<string> | undefined>
  >
  readonly positionals: ReadonlyArray<string>
  readonly rest: ReadonlyArray<string>
  readonly json: boolean
}

type CommandSpec = {
  readonly options?: ParseArgsOptionsConfig
  readonly run: (
    parsed: Parsed,
  ) => Effect.Effect<number, VisorError | UsageError, Services>
}

const usage = (message: string) => new UsageError({ message })

const print = (text: string) =>
  Effect.sync(() => {
    process.stdout.write(text.endsWith("\n") ? text : `${text}\n`)
  })

const encodeAnswer = <R extends RouteName>(route: R, value: RouteOutput<R>) =>
  Schema.encodeEffect(ROUTE_CODECS[route].output)(value).pipe(
    Effect.mapError((cause) =>
      visorError({
        code: "validation_failed",
        message: `visor could not print ${route}: ${cause.message}`,
      }),
    ),
  )

const connection = connectVisor()

const call = <R extends RouteName>(route: R, input: RouteInput<R>) =>
  connection.pipe(Effect.flatMap((connected) => connected.call(route, input)))

const show = <R extends RouteName>(
  parsed: Parsed,
  route: R,
  value: RouteOutput<R>,
  human: (value: RouteOutput<R>) => string,
) =>
  Effect.gen(function* () {
    if (parsed.json)
      yield* print(JSON.stringify(yield* encodeAnswer(route, value), null, 2))
    else {
      const text = human(value)
      if (text.length > 0) yield* print(text)
    }
    return 0
  })

const answer = <R extends RouteName>(
  parsed: Parsed,
  route: R,
  input: RouteInput<R>,
  human: (value: RouteOutput<R>) => string,
) =>
  call(route, input).pipe(
    Effect.flatMap((value) => show(parsed, route, value, human)),
  )

const table = (
  header: ReadonlyArray<string>,
  rows: ReadonlyArray<ReadonlyArray<string>>,
) => {
  const widths = header.map((title, column) =>
    Math.max(title.length, ...rows.map((row) => (row[column] ?? "").length)),
  )
  return [header, ...rows]
    .map((row) =>
      row
        .map((cell, column) => cell.padEnd(widths[column] ?? 0))
        .join("  ")
        .trimEnd(),
    )
    .join("\n")
}

const gib = (bytes: number) => `${(bytes / 1_073_741_824).toFixed(1)} GiB`

const text = (parsed: Parsed, name: string) => {
  const value = parsed.values[name]
  return typeof value === "string" ? value : undefined
}

const texts = (parsed: Parsed, name: string): ReadonlyArray<string> => {
  const value = parsed.values[name]
  return Array.isArray(value) ? value : typeof value === "string" ? [value] : []
}

const flag = (parsed: Parsed, name: string) => parsed.values[name] === true

const positional = (parsed: Parsed, index: number, what: string) => {
  const value = parsed.positionals[index]
  return value === undefined
    ? Effect.fail(usage(`Name the ${what}.`))
    : Effect.succeed(value)
}

const atMost = (parsed: Parsed, count: number) =>
  parsed.positionals.length > count
    ? Effect.fail(
        usage(
          `Unexpected ${parsed.positionals.slice(count).join(" ")}; see visor help.`,
        ),
      )
    : Effect.void

const wholeNumber = (value: string, what: string) => {
  const parsed = /^\d+$/u.test(value) ? Number(value) : Number.NaN
  return Number.isSafeInteger(parsed)
    ? Effect.succeed(parsed)
    : Effect.fail(usage(`${what} must be a whole number, not ${value}.`))
}

const SIZE_PATTERN = /^(\d+(?:\.\d+)?)\s*([kmgt]?)(?:i?b)?$/iu
const SIZE_UNITS = new Map([
  ["", 1],
  ["k", 1_024],
  ["m", 1_048_576],
  ["g", 1_073_741_824],
  ["t", 1_099_511_627_776],
])

const size = (value: string, unit: number, assumed: string, what: string) => {
  const match = SIZE_PATTERN.exec(value)
  const suffix = (match?.[2] ?? "").toLowerCase()
  const amount = Number(match?.[1] ?? Number.NaN)
  const bytes = amount * (SIZE_UNITS.get(suffix === "" ? assumed : suffix) ?? 1)
  const counted = Math.ceil(bytes / unit)
  return Number.isSafeInteger(counted) && counted > 0
    ? Effect.succeed(counted)
    : Effect.fail(usage(`${what} must be a size such as 8G, not ${value}.`))
}

const DURATION_UNITS = new Map([
  ["ms", 1],
  ["s", 1_000],
  ["m", 60_000],
  ["h", 3_600_000],
  ["d", 86_400_000],
])

const duration = (value: string, what: string) => {
  const match = /^(\d+(?:\.\d+)?)(ms|s|m|h|d)?$/u.exec(value)
  const amount = Number(match?.[1] ?? Number.NaN)
  const milliseconds = Math.round(
    amount * (DURATION_UNITS.get(match?.[2] ?? "s") ?? 1),
  )
  return Number.isSafeInteger(milliseconds) && milliseconds > 0
    ? Effect.succeed(milliseconds)
    : Effect.fail(
        usage(
          `${what} must be a duration such as 30m, 2h or 90s, not ${value}.`,
        ),
      )
}

const redactedNetwork = (value: string) => {
  const equals = value.indexOf("=")
  return equals === -1
    ? redactAddress(value)
    : `${value.slice(0, equals + 1)}${redactAddress(value.slice(equals + 1))}`
}

const network = (value: string): Effect.Effect<Network, UsageError> => {
  if (value === "none") return Effect.succeed({ mode: "none" })
  if (value.startsWith("proxy=") && value.length > "proxy=".length)
    return Effect.succeed({ mode: "proxy", address: value.slice(6) })
  if (value === "swap") return Effect.succeed({ mode: "swap" })
  if (value.startsWith("swap=") && value.length > "swap=".length)
    return Effect.succeed({ mode: "swap", upstream: value.slice(5) })
  return Effect.fail(
    usage(
      `--network takes none, proxy=<address> or swap[=<upstream>], not ${redactedNetwork(value)}.`,
    ),
  )
}

const networkSpec = (parsed: Parsed, given?: string) =>
  Effect.gen(function* () {
    const variable = text(parsed, "network-from-env")
    const named = given ?? text(parsed, "network")
    if (variable === undefined) return named
    if (named !== undefined)
      return yield* Effect.fail(
        usage("Give the network or --network-from-env, not both."),
      )
    const value = process.env[variable]
    if (value === undefined || value.length === 0)
      return yield* Effect.fail(usage(`${variable} is not set.`))
    return value
  })

const NETWORK_FLAGS = {
  network: { type: "string" },
  "network-from-env": { type: "string" },
} as const satisfies ParseArgsOptionsConfig

const snapshotNetwork = (
  value: string | undefined,
): Effect.Effect<SnapshotNetwork, UsageError> => {
  if (value === undefined || value === "nat")
    return Effect.succeed({ mode: "nat" })
  if (value === "swap") return Effect.succeed({ mode: "swap" })
  if (value.startsWith("swap=") && value.length > "swap=".length)
    return Effect.succeed({ mode: "swap", upstream: value.slice(5) })
  return Effect.fail(
    usage(
      `A setup snapshot's network is nat or swap[=<upstream>], not ${value}.`,
    ),
  )
}

const hostPath = (value: string) =>
  Effect.map(Path.Path, (path) =>
    path.resolve(
      value === "~" || value.startsWith("~/")
        ? `${Os.homedir()}${value.slice(1)}`
        : value,
    ),
  )

const importSource = (value: string) =>
  Effect.gen(function* () {
    if (value.startsWith("ext4:"))
      return `ext4:${yield* hostPath(value.slice("ext4:".length))}`
    if (!value.startsWith("dockerfile:")) return value
    const rest = value.slice("dockerfile:".length)
    const mark = rest.lastIndexOf("#")
    const context = mark === -1 ? rest : rest.slice(0, mark)
    const file = mark === -1 ? "" : rest.slice(mark)
    return `dockerfile:${yield* hostPath(context)}${file}`
  })

const folder = (value: string) =>
  Effect.gen(function* () {
    const parts = value.split(":")
    const last = parts.at(-1)
    const readOnly = parts.length >= 3 && (last === "ro" || last === "rw")
    const kept = readOnly ? parts.slice(0, -1) : parts
    const guest = kept.at(-1) ?? ""
    const host = kept.slice(0, -1).join(":")
    if (host.length === 0 || !guest.startsWith("/"))
      return yield* Effect.fail(
        usage(`--folder takes <host path>:<guest path>[:ro], not ${value}.`),
      )
    const resolved: Folder = {
      host: yield* hostPath(host),
      guest,
      ...(readOnly && last === "ro" ? { readOnly: true } : {}),
    }
    return resolved
  })

const folders = (parsed: Parsed) =>
  Effect.forEach(texts(parsed, "folder"), folder)

const readOnlyDisk = (value: string) =>
  Effect.gen(function* () {
    const at = value.lastIndexOf(":")
    if (at <= 0 || at === value.length - 1)
      return yield* Effect.fail(
        usage(`--read-only-disk takes <path>:<name>, not ${value}.`),
      )
    const disk: ReadOnlyDisk = {
      path: yield* hostPath(value.slice(0, at)),
      name: value.slice(at + 1),
    }
    return disk
  })

const optionalEffect = <A, E, R>(
  value: string | undefined,
  make: (value: string) => Effect.Effect<A, E, R>,
) => (value === undefined ? Effect.succeed(undefined) : make(value))

const readStdin = Effect.tryPromise({
  try: () => Bun.stdin.bytes(),
  catch: () => usage("visor could not read stdin."),
})

const SIGNAL_NUMBERS: Readonly<Record<string, number>> = Os.constants.signals

const signalName = (signal: string) =>
  signal.startsWith("SIG") ? signal : `SIG${signal}`

const exitCodeOf = (exit: ProcessExit) =>
  exit.exitCode ??
  128 + (SIGNAL_NUMBERS[signalName(exit.signal ?? "KILL")] ?? 9)

const vmLine = (info: {
  readonly id: string
  readonly name?: string | undefined
}) => (info.name === undefined ? info.id : `${info.id} ${info.name}`)

const SIZE_FLAGS = {
  cpus: { type: "string" },
  memory: { type: "string" },
  disk: { type: "string" },
} as const satisfies ParseArgsOptionsConfig

const sizeInput = (parsed: Parsed) =>
  Effect.gen(function* () {
    const cpus = yield* optionalEffect(text(parsed, "cpus"), (value) =>
      wholeNumber(value, "--cpus"),
    )
    const memoryMiB = yield* optionalEffect(text(parsed, "memory"), (value) =>
      size(value, 1_048_576, "m", "--memory"),
    )
    const diskGiB = yield* optionalEffect(text(parsed, "disk"), (value) =>
      size(value, 1_073_741_824, "g", "--disk"),
    )
    return { cpus, memoryMiB, diskGiB }
  })

const ttlInput = (parsed: Parsed) =>
  Effect.map(
    optionalEffect(text(parsed, "ttl"), (value) => duration(value, "--ttl")),
    (ttlMs) => ({ ttlMs }),
  )

const environment = (parsed: Parsed) =>
  Effect.forEach(texts(parsed, "env"), (pair) => {
    const at = pair.indexOf("=")
    return at <= 0
      ? Effect.fail(usage(`--env takes NAME=value, not ${pair}.`))
      : Effect.succeed([pair.slice(0, at), pair.slice(at + 1)] as const)
  }).pipe(
    Effect.map((pairs) =>
      pairs.length === 0 ? undefined : Object.fromEntries(pairs),
    ),
  )

const relay = (
  connected: Connection,
  input: {
    readonly vm: string
    readonly argv: ReadonlyArray<string>
    readonly env: Readonly<Record<string, string>> | undefined
    readonly cwd: string | undefined
    readonly tty: boolean
    readonly stdin: boolean
  },
) =>
  Effect.scoped(
    Effect.gen(function* () {
      const terminal = input.tty && process.stdin.isTTY && process.stdout.isTTY
      const spawned = yield* connected.call("process/spawn", {
        vm: input.vm,
        argv: input.argv,
        env: input.env,
        cwd: input.cwd,
        ...(input.tty
          ? {
              tty: {
                columns: process.stdout.columns ?? 80,
                rows: process.stdout.rows ?? 24,
                term: process.env.TERM ?? "xterm-256color",
              },
            }
          : {}),
      })
      const stream = yield* connected.stream(spawned.id)
      const send = (frame: Parameters<typeof stream.send>[0]) =>
        Effect.runSync(stream.send(frame))
      if (terminal)
        yield* Effect.acquireRelease(
          Effect.sync(() => process.stdin.setRawMode(true)),
          () => Effect.sync(() => process.stdin.setRawMode(false)),
        )
      if (input.tty) {
        const resized = () =>
          send({
            resize: {
              columns: process.stdout.columns ?? 80,
              rows: process.stdout.rows ?? 24,
            },
          })
        yield* Effect.acquireRelease(
          Effect.sync(() => process.on("SIGWINCH", resized)),
          () => Effect.sync(() => process.off("SIGWINCH", resized)),
        )
      }
      if (input.stdin || input.tty) {
        const data = (chunk: Buffer) => send({ stdin: new Uint8Array(chunk) })
        const ended = () => send({ closeStdin: true })
        yield* Effect.acquireRelease(
          Effect.sync(() => {
            process.stdin.on("data", data)
            process.stdin.on("end", ended)
            process.stdin.resume()
          }),
          () =>
            Effect.sync(() => {
              process.stdin.off("data", data)
              process.stdin.off("end", ended)
              process.stdin.pause()
            }),
        )
      } else send({ closeStdin: true })
      let exit: ProcessExit | undefined
      let failed: VisorError | undefined
      yield* Stream.runForEach(stream.frames, (frame) =>
        Effect.sync(() => {
          if ("stdout" in frame) process.stdout.write(frame.stdout)
          else if ("stderr" in frame) process.stderr.write(frame.stderr)
          else if ("exit" in frame) exit = frame.exit
          else failed = visorError(frame.error)
        }),
      )
      if (failed !== undefined) return yield* Effect.fail(failed)
      if (exit === undefined)
        return yield* Effect.fail(
          visorError({
            code: "transport_failed",
            message: "visor serve closed the stream before the command ended.",
          }),
        )
      return exitCodeOf(exit)
    }),
  )

const vmFlags = {
  snapshot: { type: "string" },
  name: { type: "string" },
  namespace: { type: "string" },
  ...NETWORK_FLAGS,
  folder: { type: "string", multiple: true },
  "read-only-disk": { type: "string", multiple: true },
  ttl: { type: "string" },
  ...SIZE_FLAGS,
} as const satisfies ParseArgsOptionsConfig

const cpTarget = (value: string) => {
  const match =
    /^([A-Za-z0-9][A-Za-z0-9._-]{0,62}(?:\/[A-Za-z0-9][A-Za-z0-9._-]{0,62})?):(.*)$/u.exec(
      value,
    )
  if (
    match === null ||
    value.startsWith("./") ||
    value.startsWith("../") ||
    value.startsWith("/")
  )
    return { vm: undefined, path: value }
  return {
    vm: match[1],
    path: match[2] ?? "",
  }
}

const resolveGuestCopyPath = (vm: string, guest: string) =>
  guest.startsWith("/")
    ? Effect.succeed(guest)
    : call("vm/get", { vm }).pipe(
        Effect.map((info) =>
          info.platform === "macos" ? `/var/root/${guest}` : `/root/${guest}`,
        ),
      )

const COMMANDS = {
  "host check": {
    run: (parsed) =>
      Effect.gen(function* () {
        const checked = yield* call("host/check", {})
        if (parsed.json)
          yield* print(
            JSON.stringify(yield* encodeAnswer("host/check", checked), null, 2),
          )
        else
          yield* print(
            [
              `hypervisor:   ${checked.hypervisor}`,
              `ready:        ${checked.ready ? "yes" : "no"}`,
              `architecture: ${checked.architecture}`,
              `cpus:         ${String(checked.cpus)}`,
              `memory:       ${gib(checked.memoryBytes)}`,
              `most VMs:     ${String(checked.maxVms)}`,
              `helper:       ${checked.installed.helper ? "installed" : "missing"}`,
              `images:       ${checked.installed.images.map((image) => `${image.name} (${image.id})`).join(", ") || "none"}`,
              ...checked.problems.map((problem) => `problem:      ${problem}`),
            ].join("\n"),
          )
        return checked.ready ? 0 : 1
      }),
  },
  "host install": {
    options: { user: { type: "string" } },
    run: (parsed) =>
      Effect.gen(function* () {
        const user = yield* optionalEffect(text(parsed, "user"), (value) =>
          wholeNumber(value, "--user"),
        )
        if (process.platform === "darwin")
          return yield* Effect.fail(
            visorError({
              code: "validation_failed",
              message:
                "Apple Virtualization needs no install: build and sign the helper with bun run --cwd packages/visor build:apple and sign:apple.",
            }),
          )
        yield* installVisorFirecrackerHost({ user })
        const installed = {}
        return yield* show(
          parsed,
          "host/install",
          installed,
          () => "visor's broker is installed.",
        )
      }),
  },
  "image build": {
    options: { arch: { type: "string" }, ipsw: { type: "string" } },
    run: (parsed) =>
      Effect.gen(function* () {
        yield* atMost(parsed, 1)
        const recipe = parsed.positionals[0] ?? "ubuntu-24.04"
        if (recipe !== "ubuntu-24.04" && recipe !== "macos")
          return yield* Effect.fail(
            usage(
              `visor has no recipe ${recipe}; it builds ubuntu-24.04 or macos.`,
            ),
          )
        const arch = text(parsed, "arch")
        if (arch !== undefined && arch !== "arm64" && arch !== "x64")
          return yield* Effect.fail(usage("--arch is arm64 or x64."))
        const ipsw = yield* optionalEffect(text(parsed, "ipsw"), hostPath)
        return yield* answer(
          parsed,
          "image/build",
          { recipe, architecture: arch, ipsw },
          (image) =>
            `${image.id} ${image.name} ${image.architecture} ${image.digest} ${gib(image.bytes)}`,
        )
      }),
  },
  "image import": {
    options: { name: { type: "string" } },
    run: (parsed) =>
      Effect.gen(function* () {
        const source = yield* importSource(
          yield* positional(parsed, 0, "source"),
        )
        yield* atMost(parsed, 1)
        const name = text(parsed, "name")
        return yield* answer(
          parsed,
          "image/import",
          name === undefined ? { source } : { source, name },
          (image) =>
            `${image.id} ${image.name} ${image.source} ${image.digest} ${gib(image.bytes)}`,
        )
      }),
  },
  "image list": {
    run: (parsed) =>
      answer(parsed, "image/list", {}, (list) =>
        table(
          ["ID", "NAME", "SOURCE", "IMAGE ID", "ARCH", "SIZE", "CREATED"],
          list.map((image) => [
            image.id,
            image.name,
            image.source,
            image.digest,
            image.architecture,
            gib(image.bytes),
            image.createdAt,
          ]),
        ),
      ),
  },
  "image rm": {
    run: (parsed) =>
      Effect.gen(function* () {
        yield* positional(parsed, 0, "image")
        for (const image of parsed.positionals)
          yield* answer(parsed, "image/remove", { image }, () => image)
        return 0
      }),
  },
  "vm create": {
    options: vmFlags,
    run: (parsed) =>
      Effect.gen(function* () {
        yield* atMost(parsed, 1)
        const networkInput = yield* optionalEffect(
          yield* networkSpec(parsed),
          network,
        )
        return yield* answer(
          parsed,
          "vm/create",
          {
            image: parsed.positionals[0],
            snapshot: text(parsed, "snapshot"),
            name: text(parsed, "name"),
            namespace: text(parsed, "namespace"),
            ...(yield* sizeInput(parsed)),
            network: networkInput,
            folders: yield* folders(parsed),
            readOnlyDisks: yield* Effect.forEach(
              texts(parsed, "read-only-disk"),
              readOnlyDisk,
            ),
            ...(yield* ttlInput(parsed)),
          },
          (leased) => vmLine(leased.vm),
        )
      }),
  },
  "vm list": {
    options: { namespace: { type: "string" } },
    run: (parsed) =>
      answer(
        parsed,
        "vm/list",
        { namespace: text(parsed, "namespace") },
        (list) =>
          table(
            ["ID", "NAME", "STATE", "CPUS", "MEMORY", "NETWORK", "EXPIRES"],
            list.map((info) => [
              info.id,
              info.name ?? "",
              info.state,
              String(info.cpus),
              `${String(info.memoryMiB)} MiB`,
              info.network.mode,
              info.expiresAt ?? "",
            ]),
          ),
      ),
  },
  "vm show": {
    run: (parsed) =>
      Effect.gen(function* () {
        const vm = yield* positional(parsed, 0, "VM")
        const info = yield* call("vm/get", { vm })
        yield* print(
          JSON.stringify(yield* encodeAnswer("vm/get", info), null, 2),
        )
        return 0
      }),
  },
  "vm stats": {
    run: (parsed) =>
      Effect.gen(function* () {
        const vm = yield* positional(parsed, 0, "VM")
        return yield* answer(parsed, "vm/stats", { vm }, (stats) =>
          [
            `state:     ${stats.state}`,
            `cpus:      ${String(stats.cpus)}`,
            `memory:    ${gib(stats.memoryBytes)}`,
            `disk:      ${gib(stats.diskAllocatedBytes)} of ${gib(stats.diskBytes)}`,
            `network:   ${stats.network}`,
            `agent:     ${stats.agentConnected ? "connected" : "not connected"}`,
          ].join("\n"),
        )
      }),
  },
  "vm pause": {
    run: (parsed) =>
      Effect.gen(function* () {
        const vm = yield* positional(parsed, 0, "VM")
        return yield* answer(
          parsed,
          "vm/pause",
          { vm },
          (info) => `${info.id} ${info.state}`,
        )
      }),
  },
  "vm resume": {
    run: (parsed) =>
      Effect.gen(function* () {
        const vm = yield* positional(parsed, 0, "VM")
        return yield* answer(
          parsed,
          "vm/resume",
          { vm },
          (info) => `${info.id} ${info.state}`,
        )
      }),
  },
  "vm network": {
    options: { "network-from-env": { type: "string" } },
    run: (parsed) =>
      Effect.gen(function* () {
        const vm = yield* positional(parsed, 0, "VM")
        const spec =
          (yield* networkSpec(parsed, parsed.positionals[1])) ??
          (yield* positional(parsed, 1, "network"))
        return yield* answer(
          parsed,
          "vm/network",
          { vm, network: yield* network(spec) },
          (info) => `${info.id} ${info.network.mode}`,
        )
      }),
  },
  "vm save": {
    options: { name: { type: "string" } },
    run: (parsed) =>
      Effect.gen(function* () {
        const vm = yield* positional(parsed, 0, "VM")
        return yield* answer(
          parsed,
          "vm/save",
          { vm, name: text(parsed, "name") },
          (save) => vmLine(save),
        )
      }),
  },
  "vm restore": {
    options: {
      name: { type: "string" },
      namespace: { type: "string" },
      folder: { type: "string", multiple: true },
      ttl: { type: "string" },
      ...NETWORK_FLAGS,
    },
    run: (parsed) =>
      Effect.gen(function* () {
        const save = yield* positional(parsed, 0, "save")
        return yield* answer(
          parsed,
          "vm/restore",
          {
            save,
            name: text(parsed, "name"),
            namespace: text(parsed, "namespace"),
            folders: yield* folders(parsed),
            network: yield* optionalEffect(yield* networkSpec(parsed), network),
            ...(yield* ttlInput(parsed)),
          },
          (leased) => vmLine(leased.vm),
        )
      }),
  },
  "vm fork": {
    options: {
      namespace: { type: "string" },
      folder: { type: "string", multiple: true },
      ttl: { type: "string" },
      ...NETWORK_FLAGS,
    },
    run: (parsed) =>
      Effect.gen(function* () {
        const save = yield* positional(parsed, 0, "save")
        const count = yield* wholeNumber(
          parsed.positionals[1] ?? "1",
          "The count",
        )
        return yield* answer(
          parsed,
          "vm/fork",
          {
            save,
            count,
            namespace: text(parsed, "namespace"),
            folders: yield* folders(parsed),
            network: yield* optionalEffect(yield* networkSpec(parsed), network),
            ...(yield* ttlInput(parsed)),
          },
          (forked) => forked.map((leased) => vmLine(leased.vm)).join("\n"),
        )
      }),
  },
  "vm rm": {
    run: (parsed) =>
      Effect.gen(function* () {
        yield* positional(parsed, 0, "VM")
        for (const vm of parsed.positionals)
          yield* answer(parsed, "vm/delete", { vm }, () => vm)
        return 0
      }),
  },
  "save list": {
    run: (parsed) =>
      answer(parsed, "save/list", {}, (list) =>
        table(
          ["ID", "NAME", "VM", "SIZE", "CREATED"],
          list.map((save) => [
            save.id,
            save.name ?? "",
            save.vm,
            gib(save.bytes),
            save.createdAt,
          ]),
        ),
      ),
  },
  "save rm": {
    run: (parsed) =>
      Effect.gen(function* () {
        yield* positional(parsed, 0, "save")
        for (const save of parsed.positionals)
          yield* answer(parsed, "save/remove", { save }, () => save)
        return 0
      }),
  },
  "lease renew": {
    options: { expires: { type: "string" } },
    run: (parsed) =>
      Effect.gen(function* () {
        const vm = yield* positional(parsed, 0, "VM")
        const expires = text(parsed, "expires")
        if (expires === undefined)
          return yield* Effect.fail(
            usage("Say how long the lease lasts with --expires <duration>."),
          )
        const lasting = yield* duration(expires, "--expires")
        return yield* answer(
          parsed,
          "lease/renew",
          { vm, expiresAtEpochMs: Date.now() + lasting },
          (lease) =>
            `epoch ${String(lease.epoch)} until ${new Date(lease.expiresAtEpochMs ?? 0).toISOString()}`,
        )
      }),
  },
  "lease transfer": {
    run: (parsed) =>
      Effect.gen(function* () {
        const vm = yield* positional(parsed, 0, "VM")
        return yield* answer(
          parsed,
          "lease/transfer",
          { vm },
          (lease) => `epoch ${String(lease.epoch)}`,
        )
      }),
  },
  "secret add": {
    options: {
      "from-env": { type: "string" },
      path: { type: "string", multiple: true },
      method: { type: "string", multiple: true },
      placeholder: { type: "string" },
    },
    run: (parsed) =>
      Effect.gen(function* () {
        const vm = yield* positional(parsed, 0, "VM")
        const site = yield* positional(parsed, 1, "site")
        const fromEnv = text(parsed, "from-env")
        const value =
          fromEnv === undefined
            ? new TextDecoder().decode(yield* readStdin).replace(/\r?\n$/u, "")
            : process.env[fromEnv]
        if (value === undefined || value.length === 0)
          return yield* Effect.fail(
            usage(
              fromEnv === undefined
                ? "Give the secret's value on stdin or with --from-env <NAME>."
                : `${fromEnv} is not set.`,
            ),
          )
        const paths = texts(parsed, "path")
        const methods = texts(parsed, "method")
        return yield* answer(
          parsed,
          "secret/add",
          {
            vm,
            site,
            value,
            paths: paths.length === 0 ? undefined : paths,
            methods:
              methods.length === 0
                ? undefined
                : methods.map((method) => method.toUpperCase()),
            placeholder: text(parsed, "placeholder"),
          },
          (added) => added.placeholder,
        )
      }),
  },
  "secret rm": {
    run: (parsed) =>
      Effect.gen(function* () {
        const vm = yield* positional(parsed, 0, "VM")
        const placeholder = yield* positional(parsed, 1, "placeholder")
        return yield* answer(
          parsed,
          "secret/remove",
          { vm, placeholder },
          () => placeholder,
        )
      }),
  },
  "secret ls": {
    run: (parsed) =>
      Effect.gen(function* () {
        const vm = yield* positional(parsed, 0, "VM")
        return yield* answer(parsed, "secret/list", { vm }, (list) =>
          table(
            ["PLACEHOLDER", "SITE", "PATHS", "METHODS", "BOUND"],
            list.map((secret) => [
              secret.placeholder,
              secret.site,
              secret.paths.join(",") || "*",
              secret.methods.join(",") || "*",
              secret.bound ? "yes" : "no",
            ]),
          ),
        )
      }),
  },
  "folder add": {
    run: (parsed) =>
      Effect.gen(function* () {
        const vm = yield* positional(parsed, 0, "VM")
        const spec = yield* positional(parsed, 1, "<host>:<guest>[:ro]")
        return yield* answer(
          parsed,
          "folder/add",
          { vm, folder: yield* folder(spec) },
          (info) => `${info.host} -> ${info.guest} (${info.mode})`,
        )
      }),
  },
  "folder rm": {
    run: (parsed) =>
      Effect.gen(function* () {
        const vm = yield* positional(parsed, 0, "VM")
        const guest = yield* positional(parsed, 1, "guest path")
        return yield* answer(
          parsed,
          "folder/remove",
          { vm, guest },
          () => guest,
        )
      }),
  },
  "folder sync": {
    run: (parsed) =>
      Effect.gen(function* () {
        const vm = yield* positional(parsed, 0, "VM")
        const guest = yield* positional(parsed, 1, "guest path")
        return yield* answer(parsed, "folder/sync", { vm, guest }, () => guest)
      }),
  },
  "folder ls": {
    run: (parsed) =>
      Effect.gen(function* () {
        const vm = yield* positional(parsed, 0, "VM")
        return yield* answer(parsed, "folder/list", { vm }, (list) =>
          table(
            ["HOST", "GUEST", "MODE", "READ-ONLY"],
            list.map((info) => [
              info.host,
              info.guest,
              info.mode,
              info.readOnly ? "yes" : "no",
            ]),
          ),
        )
      }),
  },
  "snapshot begin": {
    options: {
      ...NETWORK_FLAGS,
      name: { type: "string" },
      namespace: { type: "string" },
      ...SIZE_FLAGS,
    },
    run: (parsed) =>
      Effect.gen(function* () {
        const image = yield* positional(parsed, 0, "image")
        return yield* answer(
          parsed,
          "snapshot/begin",
          {
            image,
            network: yield* snapshotNetwork(yield* networkSpec(parsed)),
            name: text(parsed, "name"),
            namespace: text(parsed, "namespace"),
            ...(yield* sizeInput(parsed)),
          },
          (begun) => `${begun.buildId} ${vmLine(begun.vm)}`,
        )
      }),
  },
  "snapshot commit": {
    options: { name: { type: "string" } },
    run: (parsed) =>
      Effect.gen(function* () {
        const build = yield* positional(parsed, 0, "build")
        return yield* answer(
          parsed,
          "snapshot/commit",
          { build, name: text(parsed, "name") },
          (snapshot) => vmLine(snapshot),
        )
      }),
  },
  "snapshot abort": {
    run: (parsed) =>
      Effect.gen(function* () {
        const build = yield* positional(parsed, 0, "build")
        return yield* answer(parsed, "snapshot/abort", { build }, () => build)
      }),
  },
  "snapshot ls": {
    run: (parsed) =>
      answer(parsed, "snapshot/list", {}, (list) =>
        table(
          ["ID", "NAME", "IMAGE", "SECRETS", "SIZE", "CREATED"],
          list.map((snapshot) => [
            snapshot.id,
            snapshot.name ?? "",
            snapshot.image,
            String(snapshot.secrets.length),
            gib(snapshot.bytes),
            snapshot.createdAt,
          ]),
        ),
      ),
  },
  "snapshot rm": {
    run: (parsed) =>
      Effect.gen(function* () {
        const snapshot = yield* positional(parsed, 0, "snapshot")
        return yield* answer(
          parsed,
          "snapshot/remove",
          { snapshot },
          () => snapshot,
        )
      }),
  },
  "spare keep": {
    options: { snapshot: { type: "string" }, namespace: { type: "string" } },
    run: (parsed) =>
      Effect.gen(function* () {
        const snapshot = text(parsed, "snapshot")
        const image = snapshot === undefined ? parsed.positionals[0] : undefined
        const count = yield* wholeNumber(
          parsed.positionals[snapshot === undefined ? 1 : 0] ?? "",
          "The count",
        )
        return yield* answer(
          parsed,
          "spare/keep",
          {
            count,
            image: image,
            snapshot: snapshot,
            namespace: text(parsed, "namespace"),
          },
          (kept) => `kept ${String(kept.kept)}`,
        )
      }),
  },
  "spare claim": {
    options: {
      snapshot: { type: "string" },
      name: { type: "string" },
      namespace: { type: "string" },
    },
    run: (parsed) =>
      answer(
        parsed,
        "spare/claim",
        {
          image: parsed.positionals[0],
          snapshot: text(parsed, "snapshot"),
          name: text(parsed, "name"),
          namespace: text(parsed, "namespace"),
        },
        (leased) => vmLine(leased.vm),
      ),
  },
  exec: {
    options: {
      interactive: { type: "boolean", short: "i" },
      tty: { type: "boolean", short: "t" },
      env: { type: "string", short: "e", multiple: true },
      cwd: { type: "string", short: "w" },
      timeout: { type: "string" },
    },
    run: (parsed) =>
      Effect.gen(function* () {
        const vm = yield* positional(parsed, 0, "VM")
        yield* atMost(parsed, 1)
        if (parsed.rest.length === 0)
          return yield* Effect.fail(
            usage("Put the command after --: visor exec <vm> -- <command>."),
          )
        const env = yield* environment(parsed)
        const cwd = text(parsed, "cwd")
        if (parsed.json) {
          const timeoutMs = yield* optionalEffect(
            text(parsed, "timeout"),
            (value) => duration(value, "--timeout"),
          )
          const stdin = flag(parsed, "interactive")
            ? yield* readStdin
            : undefined
          const result = yield* call("process/exec", {
            vm,
            argv: parsed.rest,
            env: env,
            cwd: cwd,
            stdin: stdin,
            timeoutMs: timeoutMs,
          })
          yield* print(
            JSON.stringify(
              yield* encodeAnswer("process/exec", result),
              null,
              2,
            ),
          )
          return exitCodeOf(result)
        }
        return yield* relay(yield* connection, {
          vm,
          argv: parsed.rest,
          env,
          cwd,
          tty: flag(parsed, "tty"),
          stdin: flag(parsed, "interactive"),
        })
      }),
  },
  shell: {
    run: (parsed) =>
      Effect.gen(function* () {
        const vm = yield* positional(parsed, 0, "VM")
        yield* atMost(parsed, 1)
        const connected = yield* connection
        const argv =
          parsed.rest.length > 0
            ? parsed.rest
            : (yield* connected.call("vm/get", { vm })).platform === "macos"
              ? ["/bin/zsh", "-l"]
              : ["/bin/bash", "-l"]
        return yield* relay(connected, {
          vm,
          argv,
          env: undefined,
          cwd: undefined,
          tty: true,
          stdin: true,
        })
      }),
  },
  cp: {
    run: (parsed) =>
      Effect.gen(function* () {
        const from = cpTarget(yield* positional(parsed, 0, "source"))
        const to = cpTarget(yield* positional(parsed, 1, "destination"))
        yield* atMost(parsed, 2)
        if ((from.vm === undefined) === (to.vm === undefined))
          return yield* Effect.fail(
            usage(
              "cp copies between the host and one VM: write vm:<path> on exactly one side.",
            ),
          )
        if (from.vm !== undefined)
          return yield* answer(
            parsed,
            "cp/out",
            {
              vm: from.vm,
              from: yield* resolveGuestCopyPath(from.vm, from.path),
              to: yield* hostPath(to.path),
            },
            (copied) => `${String(copied.bytes)} bytes`,
          )
        const targetVm = to.vm ?? ""
        return yield* answer(
          parsed,
          "cp/in",
          {
            vm: targetVm,
            from: yield* hostPath(from.path),
            to: yield* resolveGuestCopyPath(targetVm, to.path),
          },
          (copied) => `${String(copied.bytes)} bytes`,
        )
      }),
  },
  port: {
    run: (parsed) =>
      Effect.gen(function* () {
        const vm = yield* positional(parsed, 0, "VM")
        const spec = yield* positional(parsed, 1, "<guest port>[:<host port>]")
        const [guest = "", host] = spec.split(":", 2)
        const guestPort = yield* wholeNumber(guest, "The guest port")
        const hostPort = yield* optionalEffect(host, (value) =>
          wholeNumber(value, "The host port"),
        )
        const forwarded = yield* Effect.acquireRelease(
          call("port/forward", {
            vm,
            guestPort,
            hostPort: hostPort,
          }),
          (opened) =>
            call("port/close", { address: opened.address }).pipe(Effect.ignore),
        )
        yield* print(
          parsed.json
            ? JSON.stringify(forwarded)
            : `${forwarded.address} -> ${vm}:${String(guestPort)} (Ctrl-C stops it)`,
        )
        return yield* Effect.never
      }).pipe(Effect.scoped),
  },
} satisfies Record<string, CommandSpec>

type CommandName = keyof typeof COMMANDS

const isCommand = (name: string): name is CommandName =>
  Object.hasOwn(COMMANDS, name)

const ALIASES = new Map<string, CommandName>([
  ["image ls", "image list"],
  ["image remove", "image rm"],
  ["vm ls", "vm list"],
  ["vm get", "vm show"],
  ["vm delete", "vm rm"],
  ["save ls", "save list"],
  ["secret list", "secret ls"],
  ["secret remove", "secret rm"],
  ["folder list", "folder ls"],
  ["folder remove", "folder rm"],
  ["snapshot list", "snapshot ls"],
  ["snapshot remove", "snapshot rm"],
])

const commandNamed = (name: string) =>
  ALIASES.get(name) ?? (isCommand(name) ? name : undefined)

const parse = (
  spec: CommandSpec,
  own: ReadonlyArray<string>,
  rest: ReadonlyArray<string>,
) =>
  Effect.try({
    try: (): Parsed => {
      const parsed = parseArgs({
        args: [...own],
        allowPositionals: true,
        strict: true,
        options: { ...spec.options, json: { type: "boolean" } },
      })
      return {
        values: parsed.values,
        positionals: parsed.positionals,
        rest,
        json: parsed.values.json === true,
      }
    },
    catch: (cause) =>
      usage(cause instanceof Error ? cause.message : String(cause)),
  })

const main = Effect.gen(function* () {
  const argv = process.argv.slice(2)
  const separator = argv.indexOf("--")
  const own = separator === -1 ? argv : argv.slice(0, separator)
  const rest = separator === -1 ? [] : argv.slice(separator + 1)
  const [first, second] = own
  if (
    first === undefined ||
    first === "help" ||
    first === "--help" ||
    first === "-h"
  ) {
    yield* print(USAGE)
    return 0
  }
  if (first === "version" || first === "--version") {
    yield* print(VISOR_VERSION)
    return 0
  }
  if (first === "serve") {
    if (own.length > 1)
      return yield* Effect.fail(usage("visor serve takes no arguments."))
    return yield* Effect.scoped(serveVisor({}))
  }
  const pair = second === undefined ? undefined : `${first} ${second}`
  const named =
    (pair === undefined ? undefined : commandNamed(pair)) ?? commandNamed(first)
  if (named === undefined)
    return yield* Effect.fail(usage(`visor has no command ${own.join(" ")}.`))
  const spec: CommandSpec = COMMANDS[named]
  const words = named.split(" ").length
  return yield* spec.run(yield* parse(spec, own.slice(words), rest))
})

const runVisorCli = () =>
  BunRuntime.runMain(
    main.pipe(
      Effect.flatMap((code) =>
        Effect.sync(() => {
          process.exitCode = code
        }),
      ),
      Effect.catch((error: VisorError | UsageError) =>
        Effect.sync(() => {
          if (error._tag === "UsageError") {
            process.stderr.write(`visor: ${error.message}\nRun visor help.\n`)
            process.exitCode = 2
            return
          }
          process.stderr.write(
            `visor: ${printableText(error.message)} (${printableText(error.code)})\n`,
          )
          process.exitCode = 1
        }),
      ),
      Effect.provide(BunServices.layer),
    ),
    { disableErrorReporting: false },
  )

if (process.argv[2] === FIRECRACKER_WORKER_COMMAND) runVisorFirecrackerWorker()
else runVisorCli()
