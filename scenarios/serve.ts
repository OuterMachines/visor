import { Effect, FileSystem, Option, Schema } from "effect"
import { processStreamPath } from "#visor/client/protocol"
import { Visor, VisorError } from "#visor/client/visor"
import {
  createVm,
  daemonPid,
  descendantsOf,
  expectThat,
  failed,
  imageReady,
  listVms,
  processTable,
  runsDaemon,
  type Scenario,
  stillRunning,
  stopDaemon,
  waitUntil,
} from "#visor/scenarios/support"

const VersionSchema = Schema.Struct({
  visor: Schema.String,
  protocol: Schema.Literal("visor.serve.v0"),
})

const rejectionOf = (cause: unknown) =>
  cause instanceof VisorError ? Option.some(cause) : Option.none()

const modeOf = (mode: number) => mode & 0o777

export const serveSocket = (scenario: Scenario) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const home = scenario.run.home
    const socket = `${home}/visor.sock`
    yield* imageReady(scenario)
    const pid = yield* scenario.checkpoint(
      "socket-and-home-owner-only",
      Effect.gen(function* () {
        yield* listVms(scenario)
        const [homeInfo, socketInfo] = yield* Effect.all([
          fs.stat(home),
          fs.stat(socket),
        ]).pipe(Effect.mapError((cause) => failed(cause.message)))
        yield* expectThat(
          modeOf(homeInfo.mode) === 0o700 && modeOf(socketInfo.mode) === 0o600,
          `VISOR_HOME is ${modeOf(homeInfo.mode).toString(8)} and visor.sock ${modeOf(socketInfo.mode).toString(8)}, not 700 and 600`,
        )
        const pid = yield* daemonPid(scenario.run)
        yield* expectThat(
          pid !== undefined && (yield* runsDaemon(pid ?? 0)) !== undefined,
          `serve.pid names ${String(pid)}, which is not this run's visor serve`,
        )
        const log = yield* fs
          .exists(`${home}/serve.log`)
          .pipe(Effect.orElseSucceed(() => false))
        yield* expectThat(log, "visor serve writes no serve.log")
        return pid ?? 0
      }),
    )
    yield* scenario.checkpoint(
      "version-over-the-socket",
      Effect.gen(function* () {
        const text = yield* Effect.tryPromise({
          try: () =>
            fetch("http://visor/v0/version", { unix: socket }).then(
              (response) => response.text(),
            ),
          catch: (cause) => failed(`GET /v0/version failed: ${String(cause)}`),
        })
        const version = yield* Schema.decodeUnknownEffect(
          Schema.fromJsonString(VersionSchema),
        )(text).pipe(Effect.mapError((cause) => failed(cause.message)))
        yield* expectThat(
          /^\d+\.\d+\.\d+/u.test(version.visor),
          `GET /v0/version answered ${text}`,
        )
        const missing = yield* Effect.tryPromise({
          try: () =>
            fetch("http://visor/v0/no/such", {
              unix: socket,
              method: "POST",
              body: "{}",
            }).then((response) => response.status),
          catch: (cause) => failed(String(cause)),
        })
        yield* expectThat(
          missing === 404,
          `POST /v0/no/such answered ${String(missing)}`,
        )
      }),
    )
    yield* scenario.checkpoint(
      "sigterm-stops-every-vm",
      Effect.gen(function* () {
        const before = yield* processTable
        yield* createVm(scenario, "kept-one")
        yield* createVm(scenario, "kept-two")
        const below = yield* descendantsOf(pid)
        const started = (yield* processTable).filter(
          (row) =>
            /visor-apple-helper|visor-network|jailer|firecracker/u.test(
              row.command,
            ) &&
            !before.some(
              (earlier) =>
                earlier.pid === row.pid && earlier.command === row.command,
            ),
        )
        const children = [
          ...below,
          ...started.filter(
            (row) => !below.some((child) => child.pid === row.pid),
          ),
        ]
        yield* scenario.emit("held_processes", {
          count: children.length,
          commands: children
            .map((row) => row.command.slice(0, 120))
            .join(" | "),
        })
        yield* expectThat(
          children.length >= 2,
          `visor serve holding two VMs has ${String(children.length)} processes for them`,
        )
        const stopped = yield* stopDaemon(scenario)
        yield* expectThat(
          stopped !== undefined && stopped.pid === pid,
          "visor serve was not running to stop",
        )
        yield* waitUntil(
          scenario,
          "every process below visor serve exits",
          30,
          Effect.map(stillRunning(children), (left) => left.length === 0),
        )
        const [socketLeft, pidLeft] = yield* Effect.all([
          fs.exists(socket),
          fs.exists(`${home}/serve.pid`),
        ]).pipe(Effect.orElseSucceed(() => [true, true] as const))
        yield* expectThat(
          !socketLeft && !pidLeft,
          `after SIGTERM visor.sock exists: ${String(socketLeft)}, serve.pid exists: ${String(pidLeft)}`,
        )
      }),
    )
    yield* scenario.checkpoint(
      "cli-starts-serve-when-the-socket-is-silent",
      Effect.gen(function* () {
        const listed = yield* listVms(scenario)
        yield* expectThat(
          listed.length === 0,
          `visor serve came back holding ${JSON.stringify(listed.map((vm) => vm.name))}`,
        )
        const again = yield* daemonPid(scenario.run)
        yield* expectThat(
          again !== undefined && again !== pid,
          `serve.pid after the restart names ${String(again)}`,
        )
      }),
    )
  })

const visorAt = (home: string) =>
  Effect.tryPromise({
    try: () => Visor.connect({ home }),
    catch: (cause) => failed(`Visor.connect failed: ${String(cause)}`),
  })

const settled = <A>(what: string, promise: () => Promise<A>) =>
  Effect.tryPromise({
    try: promise,
    catch: (cause) =>
      failed(
        `${what} failed: ${cause instanceof Error ? cause.message : String(cause)}`,
      ),
  })

export const promiseClient = (scenario: Scenario) =>
  Effect.gen(function* () {
    yield* imageReady(scenario)
    yield* listVms(scenario)
    const client = yield* visorAt(scenario.run.home)
    const vm = yield* scenario.checkpoint(
      "created",
      Effect.gen(function* () {
        const vm = yield* settled("vms.create", () =>
          client.vms.create({ name: "promised", cpus: 2 }),
        )
        yield* expectThat(
          /^vm_[a-z2-7]{26}$/u.test(vm.id) && vm.name === "promised",
          `vms.create gave ${vm.id} named ${String(vm.name)}`,
        )
        return vm
      }),
    )
    yield* scenario.checkpoint(
      "exec-resolves-with-output",
      Effect.gen(function* () {
        const ran = yield* settled("vm.exec", () =>
          vm.exec(
            [
              "/bin/sh",
              "-c",
              "read line; echo out:$line; echo err >&2; exit 3",
            ],
            {
              stdin: "typed\n",
            },
          ),
        )
        yield* expectThat(
          ran.exitCode === 3 &&
            ran.stdout === "out:typed\n" &&
            ran.stderr === "err\n",
          `vm.exec resolved ${JSON.stringify({ exitCode: ran.exitCode, stdout: ran.stdout, stderr: ran.stderr })}`,
        )
      }),
    )
    yield* scenario.checkpoint(
      "spawn-streams-output",
      Effect.gen(function* () {
        const arrivals = yield* settled("vm.spawn", async () => {
          const started = Date.now()
          const process = await vm.spawn([
            "/bin/sh",
            "-c",
            "for i in 1 2 3; do echo tick $i; sleep 1; done",
          ])
          const seen: Array<{ readonly at: number; readonly text: string }> = []
          for await (const chunk of process)
            seen.push({
              at: Date.now() - started,
              text: new TextDecoder().decode(chunk.data),
            })
          const exit = await process.exit
          return { seen, exit }
        })
        const text = arrivals.seen.map((chunk) => chunk.text).join("")
        const first = arrivals.seen.at(0)?.at ?? 0
        const last = arrivals.seen.at(-1)?.at ?? 0
        yield* expectThat(
          text === "tick 1\ntick 2\ntick 3\n" &&
            arrivals.exit.exitCode === 0 &&
            last - first >= 1_500,
          `vm.spawn streamed ${JSON.stringify(arrivals.seen)} and exited ${JSON.stringify(arrivals.exit)}`,
        )
      }),
    )
    yield* scenario.checkpoint(
      "second-stream-refused",
      Effect.gen(function* () {
        const outcome = yield* settled("a second stream", async () => {
          const process = await vm.spawn([
            "/bin/sh",
            "-c",
            "sleep 1; for i in 1 2; do echo tick $i; sleep 1; done",
          ])
          const closed = await new Promise<number>((resolve) => {
            const second = new WebSocket(
              `ws+unix://${scenario.run.home}/visor.sock:${processStreamPath(process.id)}`,
            )
            second.addEventListener("open", () => {
              second.send(JSON.stringify({ signal: "KILL" }))
              second.close()
            })
            second.addEventListener("close", (event) => resolve(event.code))
          })
          let text = ""
          for await (const chunk of process)
            text += new TextDecoder().decode(chunk.data)
          return { closed, text, exit: await process.exit }
        })
        yield* expectThat(
          outcome.text === "tick 1\ntick 2\n" && outcome.exit.exitCode === 0,
          `after a second stream on the same process closed (${String(outcome.closed)}), the first read ${JSON.stringify(outcome.text)} and exited ${JSON.stringify(outcome.exit)}`,
        )
      }),
    )
    yield* scenario.checkpoint(
      "stats",
      Effect.gen(function* () {
        const stats = yield* settled("vm.stats", () => vm.stats())
        yield* expectThat(
          stats.vm === vm.id && stats.cpus === 2 && stats.agentConnected,
          `vm.stats resolved ${JSON.stringify(stats)}`,
        )
      }),
    )
    yield* scenario.checkpoint(
      "deleted-then-not-found",
      Effect.gen(function* () {
        yield* settled("vm.delete", () => vm.delete())
        const rejection = yield* Effect.tryPromise({
          try: () => client.vms.get(vm.id),
          catch: rejectionOf,
        }).pipe(
          Effect.flip,
          Effect.mapError(() => failed("vms.get found the deleted VM")),
        )
        yield* expectThat(
          Option.isSome(rejection) && rejection.value.code === "not_found",
          `vms.get after delete rejected with ${JSON.stringify(rejection)}`,
        )
        const listed = yield* listVms(scenario)
        yield* expectThat(
          !listed.some((candidate) => candidate.id === vm.id),
          "vm list still shows the VM the client deleted",
        )
      }),
    )
  })
