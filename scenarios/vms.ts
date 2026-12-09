import { Effect, FileSystem, Schema } from "effect"
import {
  answer,
  background,
  createVm,
  expectThat,
  failed,
  guestPrints,
  imageReady,
  inGuest,
  inPty,
  listVms,
  refused,
  type Scenario,
  sha256Hex,
  succeeded,
  visor,
  VmSchema,
  waitUntil,
} from "#visor/scenarios/support"

const StatsSchema = Schema.Struct({
  vm: Schema.String,
  state: Schema.String,
  cpus: Schema.Number,
  memoryBytes: Schema.Number,
  agentConnected: Schema.Boolean,
})

const CopiedSchema = Schema.Struct({ bytes: Schema.Number })
const ForwardSchema = Schema.Struct({ address: Schema.String })

const GUEST_SERVER =
  'use IO::Socket::INET; my $s = IO::Socket::INET->new(LocalAddr => "127.0.0.1", LocalPort => 8080, Listen => 5, ReuseAddr => 1) or die "no listen: $!"; $| = 1; print "listening\\n"; while (my $c = $s->accept) { my $line = <$c>; $c->print("HTTP/1.0 200 OK\\r\\nContent-Type: text/plain\\r\\n\\r\\nhello from guest port 8080\\n"); close $c }'

export const vmLifecycle = (scenario: Scenario) =>
  Effect.gen(function* () {
    yield* imageReady(scenario)
    const made = yield* scenario.checkpoint(
      "created-with-name-cpus-memory",
      Effect.gen(function* () {
        const made = yield* createVm(scenario, "life", [
          "--cpus",
          "3",
          "--memory",
          "1536M",
        ])
        yield* expectThat(
          /^vm_[a-z2-7]{26}$/u.test(made.vm.id) &&
            made.vm.name === "life" &&
            made.vm.cpus === 3 &&
            made.vm.memoryMiB === 1536 &&
            made.vm.state === "running",
          `vm create answered ${JSON.stringify(made.vm)}`,
        )
        const inside = yield* guestPrints(
          scenario,
          "life",
          "nproc; awk '/MemTotal/ {print int($2 / 1024)}' /proc/meminfo",
        )
        const [cpus, memory] = inside.trim().split("\n").map(Number)
        yield* expectThat(
          cpus === 3 &&
            memory !== undefined &&
            memory > 1_000 &&
            memory <= 1_536,
          `the guest counts ${inside.trim()} (cpus, MiB)`,
        )
        return made
      }),
    )
    yield* scenario.checkpoint(
      "listed-shown-and-measured",
      Effect.gen(function* () {
        const listed = yield* listVms(scenario)
        yield* expectThat(
          listed.some((vm) => vm.id === made.vm.id && vm.name === "life"),
          `vm list showed ${JSON.stringify(listed)}`,
        )
        const words = yield* succeeded(scenario, ["vm", "list"])
        yield* expectThat(
          words.stdout.includes(made.vm.id) && words.stdout.includes("life"),
          `vm list printed ${words.stdout}`,
        )
        for (const reference of ["life", made.vm.id]) {
          const shown = yield* succeeded(scenario, ["vm", "show", reference])
          const decoded = yield* Schema.decodeUnknownEffect(
            Schema.fromJsonString(VmSchema),
          )(shown.stdout).pipe(
            Effect.mapError((cause) => failed(cause.message)),
          )
          yield* expectThat(
            decoded.id === made.vm.id,
            `vm show ${reference} showed ${decoded.id}`,
          )
        }
        const stats = yield* answer(
          scenario,
          ["vm", "stats", "life"],
          StatsSchema,
        )
        yield* expectThat(
          stats.vm === made.vm.id &&
            stats.cpus === 3 &&
            stats.memoryBytes === 1536 * 1_048_576 &&
            stats.agentConnected,
          `vm stats answered ${JSON.stringify(stats)}`,
        )
      }),
    )
    yield* scenario.checkpoint(
      "paused-command-waits-for-resume",
      Effect.scoped(
        Effect.gen(function* () {
          const started = Date.now()
          const waiting = yield* background(scenario, [
            "exec",
            "life",
            "--",
            "/bin/sh",
            "-c",
            "echo started; sleep 2; echo finished",
          ])
          yield* waiting.waitFor("started", 30, (output) =>
            output.includes("started"),
          )
          const paused = yield* answer(
            scenario,
            ["vm", "pause", "life"],
            VmSchema,
          )
          yield* expectThat(
            paused.state === "paused",
            `vm pause answered ${paused.state}`,
          )
          const listed = yield* listVms(scenario)
          yield* expectThat(
            listed.find((vm) => vm.id === made.vm.id)?.state === "paused",
            "vm list does not show life paused",
          )
          yield* Effect.sleep("4 seconds")
          yield* expectThat(
            waiting.running() && !waiting.output().includes("finished"),
            `the command finished while its VM was paused: ${waiting.output()}`,
          )
          const resumed = yield* answer(
            scenario,
            ["vm", "resume", "life"],
            VmSchema,
          )
          yield* expectThat(
            resumed.state === "running",
            `vm resume answered ${resumed.state}`,
          )
          const code = yield* waiting.exited(30)
          yield* expectThat(
            code === 0 && waiting.output().includes("finished"),
            `the paused command exited ${String(code)}: ${waiting.output()}`,
          )
          yield* scenario.emit("measured", {
            what: "a 2 s command across a 4 s pause",
            ms: Date.now() - started,
          })
        }),
      ),
    )
    yield* scenario.checkpoint(
      "unknown-vm-exits-1",
      Effect.gen(function* () {
        yield* refused(scenario, ["vm", "show", "no-such-vm"], {
          exit: 1,
          code: "not_found",
        })
        yield* refused(scenario, ["exec", "no-such-vm", "--", "true"], {
          exit: 1,
          code: "not_found",
        })
      }),
    )
    yield* scenario.checkpoint(
      "usage-mistake-exits-2",
      Effect.gen(function* () {
        yield* refused(scenario, ["vm", "create", "--cpus", "two"], {
          exit: 2,
        })
        yield* refused(scenario, ["vm", "frobnicate"], { exit: 2 })
        yield* refused(scenario, ["exec", "life"], { exit: 2 })
      }),
    )
    yield* scenario.checkpoint(
      "removed-by-name",
      Effect.gen(function* () {
        yield* succeeded(scenario, ["vm", "rm", "life"])
        const listed = yield* listVms(scenario)
        yield* expectThat(
          !listed.some((vm) => vm.id === made.vm.id),
          "vm list still shows life after vm rm",
        )
        yield* refused(scenario, ["vm", "show", made.vm.id], {
          exit: 1,
          code: "not_found",
        })
      }),
    )
    yield* scenario.checkpoint(
      "guest-power-off-shows-stopped",
      Effect.scoped(
        Effect.gen(function* () {
          const halting = yield* createVm(scenario, "halts")
          const waiting = yield* background(scenario, [
            "exec",
            "halts",
            "--",
            "/bin/sh",
            "-c",
            "echo waiting; sleep 600",
          ])
          yield* waiting.waitFor("waiting", 30, (output) =>
            output.includes("waiting"),
          )
          const started = Date.now()
          yield* visor(scenario, [
            "exec",
            "halts",
            "--",
            "/bin/sh",
            "-c",
            "kill -TERM 1",
          ])
          yield* waitUntil(
            scenario,
            "vm show reports the powered-off VM stopped",
            30,
            Effect.map(
              answer(scenario, ["vm", "show", "halts"], VmSchema),
              (shown) => shown.state === "stopped",
            ),
          )
          const shownStoppedMs = Date.now() - started
          const listed = yield* listVms(scenario)
          yield* expectThat(
            listed.find((vm) => vm.id === halting.vm.id)?.state === "stopped",
            `vm list showed ${JSON.stringify(listed.map((vm) => [vm.name, vm.state]))}`,
          )
          const code = yield* waiting.exited(30)
          const execEndedMs = Date.now() - started
          yield* expectThat(
            code !== 0 && waiting.output().includes("stopped"),
            `the command running when its guest powered off exited ${String(code)}: ${waiting.output()}`,
          )
          yield* refused(scenario, ["exec", "halts", "--", "true"], {
            exit: 1,
            code: "conflict",
          })
          yield* succeeded(scenario, ["vm", "rm", "halts"])
          yield* expectThat(
            !(yield* listVms(scenario)).some((vm) => vm.id === halting.vm.id),
            "vm list still shows halts after vm rm",
          )
          yield* scenario.emit("measured", {
            what: "guest power-off until vm show reads stopped",
            ms: shownStoppedMs,
          })
          yield* scenario.emit("measured", {
            what: "guest power-off until the running exec ended",
            ms: execEndedMs,
          })
        }),
      ),
    )
    yield* scenario.checkpoint(
      "ttl-removes-the-vm",
      Effect.gen(function* () {
        const made = yield* createVm(scenario, "brief", ["--ttl", "5s"])
        yield* expectThat(
          made.vm.expiresAt !== undefined &&
            Math.abs(Date.parse(made.vm.expiresAt) - Date.now() - 5_000) <
              5_000,
          `vm create --ttl 5s answered expiresAt ${String(made.vm.expiresAt)}`,
        )
        yield* waitUntil(
          scenario,
          "the VM with --ttl 5s is gone from vm list",
          30,
          Effect.map(
            listVms(scenario),
            (listed) => !listed.some((vm) => vm.id === made.vm.id),
          ),
        )
      }),
    )
  })

export const execShellCpPort = (scenario: Scenario) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    yield* imageReady(scenario)
    yield* createVm(scenario, "xs")
    yield* scenario.checkpoint(
      "exit-code-passes-through",
      Effect.gen(function* () {
        const seven = yield* inGuest(scenario, "xs", "exit 7")
        yield* expectThat(
          seven.code === 7,
          `exit 7 in the guest gave ${String(seven.code)}`,
        )
        const output = yield* visor(scenario, [
          "exec",
          "xs",
          "--",
          "/bin/sh",
          "-c",
          "echo to-stdout; echo to-stderr >&2",
        ])
        yield* expectThat(
          output.code === 0 &&
            output.stdout === "to-stdout\n" &&
            output.stderr === "to-stderr\n",
          `the guest's streams arrived as ${JSON.stringify(output)}`,
        )
      }),
    )
    yield* scenario.checkpoint(
      "signal-exits-128-plus-its-number",
      Effect.gen(function* () {
        const terminated = yield* inGuest(scenario, "xs", "kill -TERM $$")
        const interrupted = yield* inGuest(scenario, "xs", "kill -INT $$")
        yield* expectThat(
          terminated.code === 143 && interrupted.code === 130,
          `SIGTERM gave ${String(terminated.code)} and SIGINT ${String(interrupted.code)}, not 143 and 130`,
        )
      }),
    )
    yield* scenario.checkpoint(
      "stdin-with-i",
      Effect.gen(function* () {
        const ran = yield* visor(
          scenario,
          ["exec", "-i", "xs", "--", "tr", "a-z", "A-Z"],
          { stdin: "piped into the guest\n" },
        )
        yield* expectThat(
          ran.code === 0 && ran.stdout === "PIPED INTO THE GUEST\n",
          `exec -i answered ${JSON.stringify(ran)}`,
        )
      }),
    )
    yield* scenario.checkpoint(
      "terminal-with-t-sees-its-size",
      Effect.scoped(
        Effect.gen(function* () {
          const terminal = yield* inPty(
            scenario,
            [
              "exec",
              "-t",
              "xs",
              "--",
              "/bin/sh",
              "-c",
              'echo "tty=$(tty)"; echo "size=$(stty size)"; read line; echo "size=$(stty size)"; exit 5',
            ],
            { columns: 100, rows: 30 },
          )
          yield* terminal.waitFor("size=30 100", 30, (screen) =>
            screen.includes("size=30 100"),
          )
          yield* terminal.resize(120, 40)
          yield* Effect.sleep("500 millis")
          yield* terminal.type("\r")
          yield* terminal.waitFor("size=40 120", 30, (screen) =>
            screen.includes("size=40 120"),
          )
          const code = yield* terminal.exited(30)
          yield* expectThat(
            code === 5 && /tty=\/dev\/pts\/\d+/u.test(terminal.output()),
            `exec -t exited ${String(code)} after ${JSON.stringify(terminal.output())}`,
          )
        }),
      ),
    )
    yield* scenario.checkpoint(
      "shell-opens-a-terminal",
      Effect.scoped(
        Effect.gen(function* () {
          const shell = yield* inPty(scenario, ["shell", "xs"], {
            columns: 100,
            rows: 30,
          })
          yield* shell.type("echo answer-$((6*7))\r")
          yield* shell.waitFor("answer-42", 30, (screen) =>
            screen.includes("answer-42"),
          )
          yield* shell.type("exit 3\r")
          const code = yield* shell.exited(30)
          yield* expectThat(
            code === 3,
            `visor shell exited ${String(code)} after exit 3: ${JSON.stringify(shell.output().slice(-400))}`,
          )
        }),
      ),
    )
    const work = scenario.work
    yield* scenario.checkpoint(
      "cp-a-file-both-ways",
      Effect.gen(function* () {
        const bytes = crypto.getRandomValues(new Uint8Array(1_048_576 + 17))
        yield* fs
          .writeFile(`${work}/in.bin`, bytes)
          .pipe(Effect.mapError((cause) => failed(cause.message)))
        const copied = yield* answer(
          scenario,
          ["cp", `${work}/in.bin`, "xs:/root/in.bin"],
          CopiedSchema,
        )
        yield* expectThat(
          copied.bytes >= bytes.byteLength,
          `cp in answered ${String(copied.bytes)} bytes`,
        )
        const inside = yield* guestPrints(
          scenario,
          "xs",
          "sha256sum /root/in.bin",
        )
        yield* expectThat(
          inside.startsWith(sha256Hex(bytes)),
          `the guest's sha256 ${inside.trim()} differs from the host's ${sha256Hex(bytes)}`,
        )
        const made = yield* guestPrints(
          scenario,
          "xs",
          "head -c 2097155 /dev/urandom > /root/out.bin && sha256sum /root/out.bin",
        )
        yield* succeeded(scenario, [
          "cp",
          "xs:/root/out.bin",
          `${work}/out.bin`,
        ])
        const out = yield* fs
          .readFile(`${work}/out.bin`)
          .pipe(Effect.mapError((cause) => failed(cause.message)))
        yield* expectThat(
          out.byteLength === 2_097_155 && made.startsWith(sha256Hex(out)),
          `the host's copy (${String(out.byteLength)} bytes, ${sha256Hex(out)}) differs from the guest's ${made.trim()}`,
        )
      }),
    )
    yield* scenario.checkpoint(
      "cp-a-folder-both-ways",
      Effect.gen(function* () {
        const tree = `${work}/tree`
        const files: ReadonlyArray<readonly [string, Uint8Array]> = [
          ["a.txt", new TextEncoder().encode("alpha\n")],
          ["nested/b.bin", crypto.getRandomValues(new Uint8Array(65_537))],
          ["nested/deeper/c.txt", new TextEncoder().encode("gamma\n")],
        ]
        for (const [name, bytes] of files) {
          const file = `${tree}/${name}`
          yield* fs
            .makeDirectory(file.slice(0, file.lastIndexOf("/")), {
              recursive: true,
            })
            .pipe(
              Effect.andThen(fs.writeFile(file, bytes)),
              Effect.mapError((cause) => failed(cause.message)),
            )
        }
        const expected = files
          .map(([name, bytes]) => `${sha256Hex(bytes)}  ./${name}`)
          .toSorted()
          .join("\n")
        yield* succeeded(scenario, ["cp", tree, "xs:/root/tree"])
        const inside = yield* guestPrints(
          scenario,
          "xs",
          "cd /root/tree && find . -type f -exec sha256sum {} + | sort",
        )
        yield* expectThat(
          inside.trim() === expected,
          `the guest's tree is\n${inside}\nnot\n${expected}`,
        )
        yield* guestPrints(
          scenario,
          "xs",
          "echo made-in-guest > /root/tree/nested/d.txt",
        )
        yield* succeeded(scenario, ["cp", "xs:/root/tree", `${work}/back`])
        for (const [name, bytes] of files) {
          const back = yield* fs
            .readFile(`${work}/back/${name}`)
            .pipe(Effect.mapError((cause) => failed(cause.message)))
          yield* expectThat(
            sha256Hex(back) === sha256Hex(bytes),
            `${name} came back different`,
          )
        }
        const made = yield* fs
          .readFileString(`${work}/back/nested/d.txt`)
          .pipe(Effect.mapError((cause) => failed(cause.message)))
        yield* expectThat(
          made === "made-in-guest\n",
          `the guest's new file came back as ${JSON.stringify(made)}`,
        )
      }),
    )
    yield* scenario.checkpoint(
      "port-reaches-a-guest-server",
      Effect.scoped(
        Effect.gen(function* () {
          const server = yield* background(scenario, [
            "exec",
            "xs",
            "--",
            "perl",
            "-e",
            GUEST_SERVER,
          ])
          yield* server.waitFor("listening", 30, (output) =>
            output.includes("listening"),
          )
          const forward = yield* background(scenario, [
            "port",
            "xs",
            "8080",
            "--json",
          ])
          yield* forward.waitFor("the forwarded address", 30, (output) =>
            output.includes("}"),
          )
          const opened = yield* Schema.decodeUnknownEffect(
            Schema.fromJsonString(ForwardSchema),
          )(forward.output().trim().split("\n")[0] ?? "").pipe(
            Effect.mapError((cause) =>
              failed(
                `visor port printed ${forward.output()}: ${cause.message}`,
              ),
            ),
          )
          const body = yield* Effect.tryPromise({
            try: () =>
              fetch(`http://${opened.address}/`).then((response) =>
                response.text(),
              ),
            catch: (cause) =>
              failed(`the forwarded port did not answer: ${String(cause)}`),
          })
          yield* expectThat(
            body === "hello from guest port 8080\n",
            `the forwarded port answered ${JSON.stringify(body)}`,
          )
          yield* forward.signal("SIGINT")
          yield* forward.exited(15)
          const after = yield* Effect.tryPromise(() =>
            fetch(`http://${opened.address}/`).then((response) =>
              response.text(),
            ),
          ).pipe(Effect.result)
          yield* expectThat(
            after._tag === "Failure",
            "the host port still answers after visor port stopped",
          )
        }),
      ),
    )
    yield* succeeded(scenario, ["vm", "rm", "xs"])
  })
