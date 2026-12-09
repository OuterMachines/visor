import { Effect, Schema } from "effect"
import {
  answer,
  byHypervisor,
  createVm,
  daemonPid,
  expectThat,
  failed,
  guestPrints,
  imageReady,
  LeasedSchema,
  LeaseSchema,
  listVms,
  packageFolder,
  refused,
  runCommand,
  type Scenario,
  stopDaemon,
  succeeded,
  VmSchema,
} from "#visor/scenarios/support"

const SaveSchema = Schema.Struct({
  id: Schema.String,
  name: Schema.optional(Schema.String),
  vm: Schema.String,
  bytes: Schema.Number,
})

const HeldStepSchema = Schema.Struct({
  step: Schema.String,
  ok: Schema.Boolean,
  code: Schema.optional(Schema.String),
  epoch: Schema.optional(Schema.Number),
  exitCode: Schema.optional(Schema.Number),
})

export const saveRestoreFork = (scenario: Scenario) =>
  Effect.gen(function* () {
    yield* imageReady(scenario)
    const marker = crypto.randomUUID()
    const save = yield* scenario.checkpoint(
      "saved-with-a-marker",
      Effect.gen(function* () {
        yield* createVm(scenario, "sv-source")
        yield* guestPrints(
          scenario,
          "sv-source",
          `echo ${marker} > /root/marker.txt && sync`,
        )
        const started = Date.now()
        const save = yield* answer(
          scenario,
          ["vm", "save", "sv-source", "--name", "sv-one"],
          SaveSchema,
          { seconds: 180 },
        )
        yield* scenario.emit("measured", {
          what: "vm save",
          ms: Date.now() - started,
          bytes: save.bytes,
        })
        const listed = yield* answer(
          scenario,
          ["save", "list"],
          Schema.Array(SaveSchema),
        )
        yield* expectThat(
          listed.some(
            (candidate) =>
              candidate.id === save.id && candidate.name === "sv-one",
          ),
          `save list showed ${JSON.stringify(listed)}`,
        )
        return save
      }),
    )
    const restored = yield* scenario.checkpoint(
      "restored-keeps-the-marker",
      Effect.gen(function* () {
        const started = Date.now()
        const restored = yield* answer(
          scenario,
          ["vm", "restore", "sv-one", "--name", "sv-restored"],
          LeasedSchema,
          { seconds: 180 },
        )
        yield* scenario.emit("measured", {
          what: "vm restore",
          ms: Date.now() - started,
        })
        const seen = yield* guestPrints(
          scenario,
          "sv-restored",
          "cat /root/marker.txt",
        )
        yield* expectThat(
          seen.trim() === marker,
          `the restored VM holds ${JSON.stringify(seen)}, not the marker`,
        )
        return restored
      }),
    )
    yield* scenario.checkpoint(
      "forked-twice-each-fresh",
      Effect.gen(function* () {
        const started = Date.now()
        const forked = yield* answer(
          scenario,
          ["vm", "fork", save.id, "2"],
          Schema.Array(LeasedSchema),
          { seconds: 240 },
        )
        yield* scenario.emit("measured", {
          what: "vm fork 2",
          ms: Date.now() - started,
        })
        yield* expectThat(
          forked.length === 2 &&
            new Set(forked.map((leased) => leased.vm.id)).size === 2 &&
            forked.every((leased) => leased.vm.id !== restored.vm.id),
          `vm fork 2 answered ${JSON.stringify(forked.map((leased) => leased.vm.id))}`,
        )
        const uuids: Array<string> = []
        for (const vm of [
          restored.vm.id,
          ...forked.map((leased) => leased.vm.id),
        ]) {
          const seen = yield* guestPrints(
            scenario,
            vm,
            "cat /root/marker.txt; cat /proc/sys/kernel/random/uuid; date +%s",
          )
          const [kept = "", uuid = "", clock = ""] = seen.trim().split("\n")
          yield* expectThat(
            kept === marker,
            `${vm} holds ${JSON.stringify(kept)}, not the marker`,
          )
          yield* expectThat(
            Math.abs(Number(clock) - Date.now() / 1_000) < 15,
            `${vm}'s clock says ${clock}, the host's ${String(Math.round(Date.now() / 1_000))}`,
          )
          uuids.push(uuid)
        }
        yield* expectThat(
          new Set(uuids).size === uuids.length,
          `the restored VM and its forks drew the same random uuid: ${uuids.join(", ")}`,
        )
      }),
    )
    yield* byHypervisor(scenario, "saved-again", {
      apple: Effect.gen(function* () {
        const again = yield* answer(
          scenario,
          ["vm", "save", "sv-source", "--name", "sv-two"],
          SaveSchema,
          { seconds: 180 },
        )
        const listed = yield* answer(
          scenario,
          ["save", "list"],
          Schema.Array(SaveSchema),
        )
        yield* expectThat(
          again.id !== save.id &&
            listed.some((candidate) => candidate.id === again.id) &&
            listed.some((candidate) => candidate.id === save.id),
          `a second save answered ${again.id} and save list showed ${JSON.stringify(listed)}`,
        )
        yield* succeeded(scenario, ["save", "rm", "sv-two"])
      }),
      firecracker: Effect.gen(function* () {
        const again = yield* refused(scenario, ["vm", "save", "sv-source"], {
          exit: 1,
          code: "conflict",
        })
        yield* expectThat(
          again.stderr.includes("was already saved"),
          `a second save of sv-source said ${again.stderr.trim()}`,
        )
        const restoredAgain = yield* refused(
          scenario,
          ["vm", "save", "sv-restored"],
          { exit: 1, code: "conflict" },
        )
        yield* expectThat(
          restoredAgain.stderr.includes("was restored from a save"),
          `saving the restored VM said ${restoredAgain.stderr.trim()}`,
        )
      }),
    })
    yield* scenario.checkpoint(
      "save-removed",
      Effect.gen(function* () {
        for (const vm of yield* listVms(scenario))
          yield* succeeded(scenario, ["vm", "rm", vm.id])
        yield* succeeded(scenario, ["save", "rm", "sv-one"])
        const listed = yield* answer(
          scenario,
          ["save", "list"],
          Schema.Array(SaveSchema),
        )
        yield* expectThat(
          !listed.some((candidate) => candidate.id === save.id),
          "save list still shows the removed save",
        )
      }),
    )
  })

export const leases = (scenario: Scenario) =>
  Effect.gen(function* () {
    yield* imageReady(scenario)
    yield* scenario.checkpoint(
      "transfer-raises-the-epoch",
      Effect.gen(function* () {
        const made = yield* createVm(scenario, "held")
        yield* expectThat(
          made.lease.epoch === 1 && made.vm.leaseEpoch === 1,
          `vm create answered lease epoch ${String(made.lease.epoch)}`,
        )
        const moved = yield* answer(
          scenario,
          ["lease", "transfer", "held"],
          LeaseSchema,
        )
        yield* expectThat(
          moved.epoch === 2 &&
            moved.leaseId === made.lease.leaseId &&
            moved.token !== made.lease.token,
          `lease transfer answered epoch ${String(moved.epoch)}, same token ${String(moved.token === made.lease.token)}`,
        )
        const shown = yield* succeeded(scenario, ["vm", "show", "held"])
        const info = yield* Schema.decodeUnknownEffect(
          Schema.fromJsonString(VmSchema),
        )(shown.stdout).pipe(Effect.mapError((cause) => failed(cause.message)))
        yield* expectThat(
          info.leaseEpoch === 2,
          `vm show says lease epoch ${String(info.leaseEpoch)} after the transfer`,
        )
        const still = yield* guestPrints(scenario, "held", "echo still held")
        yield* expectThat(
          still === "still held\n",
          "the CLI could not use the VM after its lease moved",
        )
      }),
    )
    yield* scenario.checkpoint(
      "renew-sets-an-expiry",
      Effect.gen(function* () {
        const before = Date.now()
        const renewed = yield* answer(
          scenario,
          ["lease", "renew", "held", "--expires", "10m"],
          LeaseSchema,
        )
        const expires = renewed.expiresAtEpochMs ?? 0
        yield* expectThat(
          expires >= before + 590_000 && expires <= Date.now() + 610_000,
          `lease renew --expires 10m answered ${String(expires)}`,
        )
        yield* succeeded(scenario, ["vm", "rm", "held"])
      }),
    )
    yield* scenario.checkpoint(
      "old-lease-refused-through-the-library",
      Effect.gen(function* () {
        yield* stopDaemon(scenario)
        const pid = yield* daemonPid(scenario.run)
        yield* expectThat(
          pid === undefined,
          `visor serve ${String(pid)} still holds the home`,
        )
        const ran = yield* runCommand(
          [
            process.execPath,
            `${packageFolder}/scenarios/lease-holder.ts`,
            scenario.run.home,
          ],
          {
            environment: scenario.run.environment,
            cwd: scenario.work,
            seconds: 180,
          },
        )
        const steps = new Map<string, typeof HeldStepSchema.Type>()
        for (const line of ran.stdout.split("\n")) {
          if (line.trim() === "") continue
          const step = yield* Schema.decodeUnknownEffect(
            Schema.fromJsonString(HeldStepSchema),
          )(line).pipe(
            Effect.mapError((cause) =>
              failed(`the lease holder printed ${line}: ${cause.message}`),
            ),
          )
          steps.set(step.step, step)
        }
        yield* scenario.emit("lease_holder", {
          exit: ran.code,
          steps: [...steps.values()]
            .map(
              (step) => `${step.step}=${step.ok ? "ok" : (step.code ?? "?")}`,
            )
            .join(" "),
        })
        const expect = (
          step: string,
          holds: (seen: typeof HeldStepSchema.Type) => boolean,
        ) => {
          const seen = steps.get(step)
          return expectThat(
            seen !== undefined && holds(seen),
            `the library's ${step} answered ${JSON.stringify(seen)}; the holder exited ${String(ran.code)}: ${ran.stderr.slice(-800)}`,
          )
        }
        yield* expect("create", (seen) => seen.ok && seen.epoch === 1)
        yield* expect("exec-first", (seen) => seen.ok && seen.exitCode === 0)
        yield* expect("transfer", (seen) => seen.ok && seen.epoch === 2)
        yield* expect(
          "exec-old",
          (seen) => !seen.ok && seen.code === "lease_refused",
        )
        yield* expect(
          "transfer-old",
          (seen) => !seen.ok && seen.code === "lease_refused",
        )
        yield* expect(
          "delete-old",
          (seen) => !seen.ok && seen.code === "lease_refused",
        )
        yield* expect("exec-new", (seen) => seen.ok && seen.exitCode === 0)
        yield* expect("delete-new", (seen) => seen.ok)
        yield* expectThat(
          ran.code === 0,
          `the lease holder exited ${String(ran.code)}`,
        )
      }),
    )
    yield* scenario.checkpoint(
      "cli-starts-serve-again",
      Effect.gen(function* () {
        const listed = yield* listVms(scenario)
        yield* expectThat(
          !listed.some((vm) => vm.name === "lease-held"),
          "the library's VM outlived the library",
        )
        const pid = yield* daemonPid(scenario.run)
        yield* expectThat(
          pid !== undefined,
          "the CLI did not start visor serve again",
        )
      }),
    )
  })
