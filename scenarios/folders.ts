import { Effect, FileSystem, Schema } from "effect"
import {
  answer,
  byHypervisor,
  createVm,
  expectThat,
  failed,
  guestPrints,
  hostHypervisor,
  imageReady,
  inGuest,
  refused,
  type Scenario,
  succeeded,
} from "#visor/scenarios/support"

const FolderListSchema = Schema.Array(
  Schema.Struct({
    host: Schema.String,
    guest: Schema.String,
    readOnly: Schema.Boolean,
    mode: Schema.Literals(["share", "disk"]),
  }),
)

export const folders = (scenario: Scenario) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const onHost = <A>(
      effect: Effect.Effect<A, { readonly message: string }>,
    ) => effect.pipe(Effect.mapError((cause) => failed(cause.message)))
    const work = `${scenario.work}/shared`
    const locked = `${scenario.work}/locked`
    yield* onHost(
      Effect.all([
        fs.makeDirectory(work, { recursive: true }),
        fs.makeDirectory(locked, { recursive: true }),
      ]),
    )
    yield* onHost(
      Effect.all([
        fs.writeFileString(`${work}/from-host.txt`, "made on the host\n"),
        fs.writeFileString(`${locked}/kept.txt`, "kept\n"),
      ]),
    )
    yield* imageReady(scenario)
    const mode =
      (yield* hostHypervisor(scenario)) === "apple" ? "share" : "disk"
    yield* scenario.checkpoint(
      "folder-given-at-create",
      Effect.gen(function* () {
        const made = yield* createVm(scenario, "fo", [
          "--folder",
          `${work}:/mnt/work`,
        ])
        yield* expectThat(
          made.vm.folders.length === 1 &&
            made.vm.folders[0]?.guest === "/mnt/work" &&
            made.vm.folders[0]?.mode === mode,
          `vm create answered folders ${JSON.stringify(made.vm.folders)}`,
        )
        const seen = yield* guestPrints(
          scenario,
          "fo",
          "cat /mnt/work/from-host.txt",
        )
        yield* expectThat(
          seen === "made on the host\n",
          `the guest read ${JSON.stringify(seen)} from the folder`,
        )
      }),
    )
    yield* scenario.checkpoint(
      "read-only-folder-added-live",
      Effect.gen(function* () {
        yield* succeeded(scenario, [
          "folder",
          "add",
          "fo",
          `${locked}:/mnt/locked:ro`,
        ])
        const listed = yield* answer(
          scenario,
          ["folder", "ls", "fo"],
          FolderListSchema,
        )
        yield* expectThat(
          listed.length === 2 &&
            listed.every((folder) => folder.mode === mode) &&
            listed.find((folder) => folder.guest === "/mnt/locked")
              ?.readOnly === true &&
            listed.find((folder) => folder.guest === "/mnt/work")?.readOnly ===
              false,
          `folder ls answered ${JSON.stringify(listed)}`,
        )
        const words = yield* succeeded(scenario, ["folder", "ls", "fo"])
        yield* expectThat(
          words.stdout.includes(mode) && words.stdout.includes("/mnt/locked"),
          `folder ls printed ${words.stdout}`,
        )
        const kept = yield* guestPrints(
          scenario,
          "fo",
          "cat /mnt/locked/kept.txt",
        )
        yield* expectThat(kept === "kept\n", `the guest read ${kept}`)
      }),
    )
    yield* scenario.checkpoint(
      "read-only-folder-refuses-writes",
      Effect.gen(function* () {
        const write = yield* inGuest(
          scenario,
          "fo",
          "echo no > /mnt/locked/refused.txt",
        )
        yield* succeeded(scenario, ["folder", "sync", "fo", "/mnt/locked"])
        const exists = yield* onHost(fs.exists(`${locked}/refused.txt`))
        yield* expectThat(
          write.code !== 0 && !exists,
          `a write into the :ro folder exited ${String(write.code)} and the host file exists: ${String(exists)}`,
        )
      }),
    )
    yield* byHypervisor(scenario, "guest-changes-reach-the-host", {
      apple: Effect.gen(function* () {
        yield* guestPrints(
          scenario,
          "fo",
          "echo made in the guest > /mnt/work/from-guest.txt && rm /mnt/work/from-host.txt",
        )
        const arrived = yield* onHost(
          fs.readFileString(`${work}/from-guest.txt`),
        )
        const removed = !(yield* onHost(fs.exists(`${work}/from-host.txt`)))
        yield* expectThat(
          arrived === "made in the guest\n" && removed,
          `the host read ${JSON.stringify(arrived)} from the live share and still has the file the guest removed: ${String(!removed)}`,
        )
        yield* onHost(
          fs.writeFileString(`${work}/later.txt`, "written after boot\n"),
        )
        const later = yield* guestPrints(
          scenario,
          "fo",
          "cat /mnt/work/later.txt",
        )
        yield* expectThat(
          later === "written after boot\n",
          `the guest read ${JSON.stringify(later)} from a file the host wrote later`,
        )
      }),
      firecracker: Effect.gen(function* () {
        yield* guestPrints(
          scenario,
          "fo",
          "echo made in the guest > /mnt/work/from-guest.txt && rm /mnt/work/from-host.txt",
        )
        const early = yield* onHost(fs.exists(`${work}/from-guest.txt`))
        const kept = yield* onHost(fs.exists(`${work}/from-host.txt`))
        yield* expectThat(
          !early && kept,
          `before folder sync the host has the guest's file: ${String(early)}, and still has the file the guest removed: ${String(kept)}`,
        )
        yield* succeeded(scenario, ["folder", "sync", "fo", "/mnt/work"])
        const arrived = yield* onHost(
          fs.readFileString(`${work}/from-guest.txt`),
        )
        const removed = !(yield* onHost(fs.exists(`${work}/from-host.txt`)))
        yield* expectThat(
          arrived === "made in the guest\n" && removed,
          `folder sync brought back ${JSON.stringify(arrived)} and removed the file the guest removed: ${String(removed)}`,
        )
      }),
    })
    const outside = `${scenario.work}/outside`
    yield* onHost(fs.makeDirectory(outside, { recursive: true }))
    const outsideUntouched = Effect.gen(function* () {
      const names = yield* onHost(fs.readDirectory(outside))
      yield* expectThat(
        names.length === 0,
        `the folder outside the shared one now holds ${JSON.stringify(names)}`,
      )
    })
    yield* byHypervisor(scenario, "guest-links-stay-inside", {
      apple: Effect.gen(function* () {
        const through = yield* inGuest(
          scenario,
          "fo",
          `ln -s ${outside} /mnt/work/escape && echo planted > /mnt/work/escape/planted.txt`,
        )
        yield* scenario.emit("write_through_link", { exit: through.code })
        yield* outsideUntouched
        yield* guestPrints(scenario, "fo", "rm -f /mnt/work/escape")
      }),
      firecracker: Effect.gen(function* () {
        yield* guestPrints(scenario, "fo", `ln -s ${outside} /mnt/work/escape`)
        yield* succeeded(scenario, ["folder", "sync", "fo", "/mnt/work"])
        const link = yield* onHost(fs.readLink(`${work}/escape`))
        yield* expectThat(
          link === outside,
          `folder sync brought the guest's link back as ${JSON.stringify(link)}`,
        )
        yield* guestPrints(
          scenario,
          "fo",
          [
            "mkdir -p /root/crafted/escape",
            "echo planted > /root/crafted/escape/planted.txt",
            "tar -C /root/crafted -cf /root/crafted.tar ./escape/planted.txt",
            "printf '#!/bin/sh\\nexec cat /root/crafted.tar\\n' > /usr/bin/tar.crafted",
            "chmod 755 /usr/bin/tar.crafted",
            "mv /usr/bin/tar /usr/bin/tar.real",
            "mv /usr/bin/tar.crafted /usr/bin/tar",
          ].join(" && "),
        )
        const sync = yield* refused(
          scenario,
          ["folder", "sync", "fo", "/mnt/work"],
          { exit: 1, code: "conflict" },
        ).pipe(
          Effect.ensuring(
            inGuest(
              scenario,
              "fo",
              "mv /usr/bin/tar.real /usr/bin/tar && rm -f /mnt/work/escape",
            ).pipe(Effect.ignore),
          ),
        )
        yield* expectThat(
          sync.stderr.includes("escape"),
          `folder sync of a stream that writes through a link said ${sync.stderr.trim()}`,
        )
        yield* outsideUntouched
        yield* succeeded(scenario, ["folder", "sync", "fo", "/mnt/work"])
        const gone = !(yield* onHost(fs.exists(`${work}/escape`)))
        yield* expectThat(gone, "folder sync kept the link the guest removed")
      }),
    })
    yield* scenario.checkpoint(
      "folder-removed",
      Effect.gen(function* () {
        yield* succeeded(scenario, ["folder", "rm", "fo", "/mnt/locked"])
        const listed = yield* answer(
          scenario,
          ["folder", "ls", "fo"],
          FolderListSchema,
        )
        yield* expectThat(
          listed.length === 1 && listed[0]?.guest === "/mnt/work",
          `folder ls after folder rm answered ${JSON.stringify(listed)}`,
        )
        const gone = yield* inGuest(
          scenario,
          "fo",
          "test -e /mnt/locked/kept.txt",
        )
        yield* expectThat(
          gone.code !== 0,
          "the guest still sees the removed folder",
        )
        const host = yield* onHost(fs.readFileString(`${locked}/kept.txt`))
        yield* expectThat(
          host === "kept\n",
          "removing the folder changed it on the host",
        )
      }),
    )
    yield* succeeded(scenario, ["vm", "rm", "fo"])
  })
