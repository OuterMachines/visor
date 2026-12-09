import { Effect, Schema } from "effect"
import {
  answer,
  createVm,
  expectThat,
  guestPrints,
  IMAGE,
  imageReady,
  listVms,
  refused,
  type Scenario,
  succeeded,
  VmSchema,
} from "#visor/scenarios/support"

const BegunSchema = Schema.Struct({
  buildId: Schema.String,
  vm: VmSchema,
})

const SnapshotSchema = Schema.Struct({
  id: Schema.String,
  name: Schema.optional(Schema.String),
  image: Schema.String,
})

const KeptSchema = Schema.Struct({ kept: Schema.Number })

const SaveSchema = Schema.Struct({
  id: Schema.String,
  snapshot: Schema.optional(Schema.String),
})

const NetworkStatsSchema = Schema.Struct({ network: Schema.String })

const LeasedVmSchema = Schema.Struct({ vm: VmSchema })

export const snapshots = (scenario: Scenario) =>
  Effect.gen(function* () {
    const image = yield* imageReady(scenario)
    const begun = yield* scenario.checkpoint(
      "setup-begun-on-nat",
      Effect.gen(function* () {
        const started = Date.now()
        const begun = yield* answer(
          scenario,
          ["snapshot", "begin", IMAGE, "--network", "nat", "--name", "setup"],
          BegunSchema,
          { seconds: 180 },
        )
        yield* scenario.emit("measured", {
          what: "snapshot begin",
          ms: Date.now() - started,
        })
        const shown = yield* answer(scenario, ["vm", "show", "setup"], VmSchema)
        const stats = yield* answer(
          scenario,
          ["vm", "stats", "setup"],
          NetworkStatsSchema,
        )
        yield* expectThat(
          begun.vm.network.mode === "nat" &&
            shown.network.mode === "nat" &&
            stats.network === "nat",
          `the setup VM's network is ${begun.vm.network.mode} at begin, ${shown.network.mode} in vm show and ${stats.network} in vm stats`,
        )
        yield* guestPrints(
          scenario,
          "setup",
          "echo baked into the snapshot > /root/baked.txt && sync",
        )
        return begun
      }),
    )
    yield* scenario.checkpoint(
      "nat-build-neither-saved-nor-moved",
      Effect.gen(function* () {
        yield* refused(scenario, ["vm", "save", "setup"], {
          exit: 1,
          code: "validation_failed",
        })
        yield* refused(scenario, ["vm", "network", "setup", "none"], {
          exit: 1,
          code: "validation_failed",
        })
        const shown = yield* answer(scenario, ["vm", "show", "setup"], VmSchema)
        yield* expectThat(
          shown.network.mode === "nat" && shown.state === "running",
          `after the refusals vm show says ${shown.state} on ${shown.network.mode}`,
        )
      }),
    )
    const snapshot = yield* scenario.checkpoint(
      "setup-committed",
      Effect.gen(function* () {
        const committing = Date.now()
        const committed = yield* answer(
          scenario,
          ["snapshot", "commit", begun.buildId, "--name", "baked"],
          SnapshotSchema,
          { seconds: 300 },
        )
        yield* scenario.emit("measured", {
          what: "snapshot commit",
          ms: Date.now() - committing,
        })
        yield* expectThat(
          committed.name === "baked" && committed.image === image.id,
          `snapshot commit answered ${JSON.stringify(committed)}`,
        )
        const listed = yield* answer(
          scenario,
          ["snapshot", "ls"],
          Schema.Array(SnapshotSchema),
        )
        yield* expectThat(
          listed.some((candidate) => candidate.id === committed.id),
          `snapshot ls showed ${JSON.stringify(listed)}`,
        )
        const vms = yield* listVms(scenario)
        yield* expectThat(
          !vms.some((vm) => vm.id === begun.vm.id),
          "the setup VM still runs after its snapshot was committed",
        )
        return committed
      }),
    )
    yield* scenario.checkpoint(
      "vm-from-the-snapshot-sees-the-file",
      Effect.gen(function* () {
        const made = yield* createVm(scenario, "from-snapshot", [
          "--snapshot",
          "baked",
        ])
        yield* expectThat(
          made.vm.state === "running",
          `vm create --snapshot answered ${made.vm.state}`,
        )
        const seen = yield* guestPrints(
          scenario,
          "from-snapshot",
          "cat /root/baked.txt",
        )
        yield* expectThat(
          seen === "baked into the snapshot\n",
          `the VM made from the snapshot read ${JSON.stringify(seen)}`,
        )
      }),
    )
    yield* scenario.checkpoint(
      "snapshot-and-image-in-use-refused",
      Effect.gen(function* () {
        const save = yield* answer(
          scenario,
          ["vm", "save", "from-snapshot", "--name", "from-baked"],
          SaveSchema,
          { seconds: 180 },
        )
        yield* expectThat(
          save.snapshot === snapshot.id,
          `vm save of a VM made from the snapshot answered snapshot ${String(save.snapshot)}`,
        )
        const snapshotKept = yield* refused(
          scenario,
          ["snapshot", "rm", "baked"],
          { exit: 1, code: "conflict" },
        )
        yield* expectThat(
          snapshotKept.stderr.includes(save.id),
          `snapshot rm with a save made from it said ${snapshotKept.stderr.trim()}, naming no ${save.id}`,
        )
        yield* succeeded(scenario, ["vm", "rm", "from-snapshot"])
        const imageKept = yield* refused(scenario, ["image", "rm", IMAGE], {
          exit: 1,
          code: "conflict",
        })
        yield* expectThat(
          imageKept.stderr.includes(snapshot.id),
          `image rm with a snapshot made from it said ${imageKept.stderr.trim()}, naming no ${snapshot.id}`,
        )
        yield* succeeded(scenario, ["save", "rm", "from-baked"])
        const listed = yield* answer(
          scenario,
          ["snapshot", "ls"],
          Schema.Array(SnapshotSchema),
        )
        yield* expectThat(
          listed.some((candidate) => candidate.id === snapshot.id),
          "a refused snapshot rm removed the snapshot",
        )
      }),
    )
    yield* scenario.checkpoint(
      "abort-drops-the-build",
      Effect.gen(function* () {
        const before = yield* answer(
          scenario,
          ["snapshot", "ls"],
          Schema.Array(SnapshotSchema),
        )
        const begun = yield* answer(
          scenario,
          ["snapshot", "begin", IMAGE, "--network", "nat", "--name", "scrap"],
          BegunSchema,
          { seconds: 180 },
        )
        yield* guestPrints(scenario, "scrap", "echo scrap > /root/scrap.txt")
        yield* succeeded(scenario, ["snapshot", "abort", begun.buildId])
        const after = yield* answer(
          scenario,
          ["snapshot", "ls"],
          Schema.Array(SnapshotSchema),
        )
        const vms = yield* listVms(scenario)
        yield* expectThat(
          after.length === before.length &&
            !vms.some((vm) => vm.id === begun.vm.id),
          `after snapshot abort, snapshot ls has ${String(after.length)} (was ${String(before.length)}) and the build VM runs: ${String(vms.some((vm) => vm.id === begun.vm.id))}`,
        )
        yield* refused(scenario, ["snapshot", "commit", begun.buildId], {
          exit: 1,
        })
      }),
    )
    yield* scenario.checkpoint(
      "spare-claimed-already-booted",
      Effect.gen(function* () {
        const keeping = Date.now()
        const kept = yield* answer(
          scenario,
          ["spare", "keep", "--snapshot", "baked", "1"],
          KeptSchema,
          { seconds: 180 },
        )
        yield* scenario.emit("measured", {
          what: "spare keep 1",
          ms: Date.now() - keeping,
        })
        yield* expectThat(
          kept.kept === 1,
          `spare keep answered ${String(kept.kept)}`,
        )
        const hidden = yield* listVms(scenario)
        yield* expectThat(
          hidden.length === 0,
          `vm list shows the spare: ${JSON.stringify(hidden.map((vm) => vm.id))}`,
        )
        const claiming = Date.now()
        const claimed = yield* answer(
          scenario,
          ["spare", "claim", "--snapshot", "baked", "--name", "claimed"],
          LeasedVmSchema,
          { seconds: 180 },
        )
        yield* scenario.emit("measured", {
          what: "spare claim",
          ms: Date.now() - claiming,
        })
        yield* expectThat(
          claimed.vm.name === "claimed" &&
            Date.parse(claimed.vm.createdAt) < claiming,
          `spare claim answered ${claimed.vm.name ?? "no name"} made at ${claimed.vm.createdAt}, after the claim began`,
        )
        const seen = yield* guestPrints(
          scenario,
          "claimed",
          "cat /root/baked.txt",
        )
        yield* expectThat(
          seen === "baked into the snapshot\n",
          `the claimed spare read ${JSON.stringify(seen)}`,
        )
        const dropped = yield* answer(
          scenario,
          ["spare", "keep", "--snapshot", "baked", "0"],
          KeptSchema,
          { seconds: 180 },
        )
        yield* expectThat(
          dropped.kept === 0,
          `spare keep 0 answered ${String(dropped.kept)}`,
        )
        yield* succeeded(scenario, ["vm", "rm", "claimed"])
      }),
    )
    yield* scenario.checkpoint(
      "snapshot-removed",
      Effect.gen(function* () {
        yield* succeeded(scenario, ["snapshot", "rm", "baked"])
        const listed = yield* answer(
          scenario,
          ["snapshot", "ls"],
          Schema.Array(SnapshotSchema),
        )
        yield* expectThat(
          !listed.some((candidate) => candidate.id === snapshot.id),
          "snapshot ls still shows the removed snapshot",
        )
      }),
    )
  })
