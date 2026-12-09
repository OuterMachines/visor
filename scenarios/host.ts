import { Effect, Schema } from "effect"
import {
  answer,
  createVm,
  expectThat,
  hostHypervisor,
  IMAGE,
  ImageSchema,
  imageReady,
  refused,
  type Scenario,
  succeeded,
  visor,
} from "#visor/scenarios/support"

const HostCheckSchema = Schema.Struct({
  hypervisor: Schema.Literals(["apple", "firecracker"]),
  ready: Schema.Boolean,
  problems: Schema.Array(Schema.String),
  architecture: Schema.Literals(["arm64", "x64"]),
  cpus: Schema.Number,
  memoryBytes: Schema.Number,
  maxVms: Schema.Number,
  installed: Schema.Struct({
    helper: Schema.Boolean,
    images: Schema.Array(ImageSchema),
  }),
})

export const hostCheck = (scenario: Scenario) =>
  Effect.gen(function* () {
    const checked = yield* scenario.checkpoint(
      "host-check-answers",
      Effect.gen(function* () {
        const checked = yield* answer(
          scenario,
          ["host", "check"],
          HostCheckSchema,
        )
        yield* expectThat(
          checked.ready && checked.problems.length === 0,
          `visor host check says the host is not ready: ${checked.problems.join("; ")}`,
        )
        yield* expectThat(
          checked.installed.helper,
          "visor host check says the helper or broker is missing",
        )
        yield* expectThat(
          checked.cpus >= 1 && checked.memoryBytes > 0 && checked.maxVms >= 1,
          `visor host check counts cpus ${String(checked.cpus)}, memory ${String(checked.memoryBytes)}, most VMs ${String(checked.maxVms)}`,
        )
        yield* expectThat(
          checked.hypervisor ===
            (process.platform === "darwin" ? "apple" : "firecracker"),
          `visor host check chose ${checked.hypervisor} on ${process.platform}`,
        )
        yield* expectThat(
          checked.architecture === (process.arch === "arm64" ? "arm64" : "x64"),
          `visor host check says ${checked.architecture} on ${process.arch}`,
        )
        return checked
      }),
    )
    yield* scenario.emit("host", {
      hypervisor: checked.hypervisor,
      architecture: checked.architecture,
      cpus: checked.cpus,
      maxVms: checked.maxVms,
    })
    yield* scenario.checkpoint(
      "host-check-in-words",
      Effect.gen(function* () {
        const ran = yield* succeeded(scenario, ["host", "check"])
        yield* expectThat(
          ran.stdout.includes(`hypervisor:   ${checked.hypervisor}`) &&
            ran.stdout.includes("ready:        yes"),
          `visor host check printed ${ran.stdout}`,
        )
      }),
    )
    yield* scenario.checkpoint(
      "version-and-help",
      Effect.gen(function* () {
        const version = yield* succeeded(scenario, ["version"])
        yield* expectThat(
          /^\d+\.\d+\.\d+/u.test(version.stdout.trim()),
          `visor version printed ${version.stdout}`,
        )
        const help = yield* succeeded(scenario, ["help"])
        yield* expectThat(
          ["vm create", "exec", "snapshot begin", "secret add", "serve"].every(
            (command) => help.stdout.includes(command),
          ),
          `visor help printed ${help.stdout}`,
        )
      }),
    )
  })

export const imageBuild = (scenario: Scenario) =>
  Effect.gen(function* () {
    const hypervisor = yield* hostHypervisor(scenario)
    const image = yield* imageReady(scenario)
    yield* scenario.checkpoint(
      "image-listed",
      Effect.gen(function* () {
        const listed = yield* answer(
          scenario,
          ["image", "list"],
          Schema.Array(ImageSchema),
        )
        const found = listed.find((candidate) => candidate.id === image.id)
        yield* expectThat(
          found !== undefined &&
            found.name === IMAGE &&
            found.source === `recipe:${IMAGE}` &&
            found.hypervisor === hypervisor &&
            found.digest.startsWith("sha256:") &&
            found.bytes > 0,
          `visor image list showed ${JSON.stringify(listed)}`,
        )
        const words = yield* succeeded(scenario, ["image", "list"])
        yield* expectThat(
          words.stdout.includes(image.id) && words.stdout.includes(IMAGE),
          `visor image list printed ${words.stdout}`,
        )
        const checked = yield* answer(
          scenario,
          ["host", "check"],
          HostCheckSchema,
        )
        yield* expectThat(
          checked.installed.images.some(
            (candidate) => candidate.id === image.id,
          ),
          "visor host check does not list the image as installed",
        )
      }),
    )
    yield* scenario.checkpoint(
      "image-in-use-refused",
      Effect.gen(function* () {
        yield* createVm(scenario, "image-user")
        yield* refused(scenario, ["image", "rm", image.id], {
          exit: 1,
          code: "conflict",
        })
        yield* succeeded(scenario, ["vm", "rm", "image-user"])
      }),
    )
    yield* scenario.checkpoint(
      "unused-image-removed",
      Effect.gen(function* () {
        yield* succeeded(scenario, ["image", "rm", IMAGE])
        const listed = yield* answer(
          scenario,
          ["image", "list"],
          Schema.Array(ImageSchema),
        )
        yield* expectThat(
          !listed.some((candidate) => candidate.id === image.id),
          `visor image list still shows ${image.id} after image rm`,
        )
        const create = yield* visor(scenario, ["vm", "create", "--name", "x"])
        yield* expectThat(
          create.code === 1 && create.stderr.includes("(not_found)"),
          `vm create with no image exited ${String(create.code)}: ${create.stderr}`,
        )
      }),
    )
    yield* scenario.checkpoint(
      "unknown-recipe-is-a-usage-mistake",
      refused(scenario, ["image", "build", "debian-13"], { exit: 2 }).pipe(
        Effect.asVoid,
      ),
    )
  })
