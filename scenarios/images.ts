import { Effect, FileSystem, Path, Schema } from "effect"
import {
  type RegistryAnswer,
  standInRegistry,
} from "#visor/scenarios/stand-ins"
import {
  answer,
  byHypervisor,
  createVm,
  expectThat,
  failed,
  guestPrints,
  ImageSchema,
  LeasedSchema,
  REGISTRY_HOST,
  refused,
  runCommand,
  type Scenario,
  sha256Hex,
  succeeded,
  visor,
} from "#visor/scenarios/support"

const ALPINE =
  "oci:docker.io/library/alpine@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f"
const GREETING = "from-the-image-config"
const HELLO_UID = 1000

const HELLO_SOURCE = `package main

import (
\t"fmt"
\t"os"
)

func main() {
\twd, _ := os.Getwd()
\tfmt.Printf("hello uid=%d greeting=%s cwd=%s home=%s\\n", os.Getuid(), os.Getenv("GREETING"), wd, os.Getenv("HOME"))
}
`

const HELLO_DOCKERFILE = `FROM scratch
COPY hello /usr/local/bin/hello
ENV GREETING=${GREETING}
WORKDIR /work
USER ${String(HELLO_UID)}:${String(HELLO_UID)}
`

const UNBOOTABLE_DOCKERFILE = `FROM scratch
COPY hello /usr/lib/visor
`

const onDisk =
  (what: string) =>
  <A, E extends { readonly message: string }, R>(
    effect: Effect.Effect<A, E, R>,
  ) =>
    effect.pipe(Effect.mapError((cause) => failed(`${what}: ${cause.message}`)))

const importImage = (
  scenario: Scenario,
  source: string,
  name: string | undefined,
) =>
  Effect.gen(function* () {
    const started = Date.now()
    const imported = yield* answer(
      scenario,
      [
        "image",
        "import",
        source,
        ...(name === undefined ? [] : ["--name", name]),
      ],
      ImageSchema,
      { seconds: 900 },
    )
    yield* scenario.emit("measured", {
      what: `image import ${imported.name}`,
      ms: Date.now() - started,
      bytes: imported.bytes,
    })
    yield* expectThat(
      imported.digest.startsWith("sha256:") && imported.bytes > 0,
      `visor image import ${source} answered ${JSON.stringify(imported)}`,
    )
    return imported
  })

const bootsAndAnswers = (
  scenario: Scenario,
  image: string,
  argv: ReadonlyArray<string>,
) =>
  Effect.gen(function* () {
    const made = yield* createVm(scenario, `${image}-vm`, [image])
    const ran = yield* visor(scenario, ["exec", made.vm.id, "--", ...argv], {
      seconds: 60,
    })
    yield* succeeded(scenario, ["vm", "rm", made.vm.id])
    return { exitCode: ran.code, stdout: ran.stdout, stderr: ran.stderr }
  })

const goArchitecture = process.arch === "arm64" ? "arm64" : "amd64"

const buildHello = (scenario: Scenario, output: string) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const source = path.join(scenario.work, "hello-src")
    yield* onDisk("the hello program's source")(
      fs
        .makeDirectory(source, { recursive: true })
        .pipe(
          Effect.andThen(
            fs.writeFileString(
              path.join(source, "go.mod"),
              "module example.com/hello\n\ngo 1.26.0\n",
            ),
          ),
          Effect.andThen(
            fs.writeFileString(path.join(source, "main.go"), HELLO_SOURCE),
          ),
        ),
    )
    const built = yield* runCommand(
      ["go", "build", "-trimpath", "-buildvcs=false", "-o", output, "."],
      {
        environment: {
          ...scenario.run.environment,
          GOOS: "linux",
          GOARCH: goArchitecture,
          CGO_ENABLED: "0",
          GOTOOLCHAIN: "local",
          GOPROXY: "off",
          GOFLAGS: "",
        },
        cwd: source,
        seconds: 180,
      },
    )
    yield* expectThat(
      built.code === 0,
      `go build of the hello program exited ${String(built.code)}: ${built.stderr}`,
    )
  })

const dockerContext = (
  scenario: Scenario,
  name: string,
  dockerfile: string,
  hello: string,
) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const context = path.join(scenario.work, name)
    yield* onDisk(`the ${name} build context`)(
      fs
        .makeDirectory(context, { recursive: true })
        .pipe(
          Effect.andThen(fs.copyFile(hello, path.join(context, "hello"))),
          Effect.andThen(fs.chmod(path.join(context, "hello"), 0o755)),
          Effect.andThen(
            fs.writeFileString(path.join(context, "Dockerfile"), dockerfile),
          ),
        ),
    )
    return context
  })

const listImages = (scenario: Scenario) =>
  answer(scenario, ["image", "list"], Schema.Array(ImageSchema))

const SaveSchema = Schema.Struct({ id: Schema.String })

const BegunSchema = Schema.Struct({ buildId: Schema.String })

const SnapshotSchema = Schema.Struct({
  id: Schema.String,
  image: Schema.String,
})

const IMAGE_CONFIG = JSON.stringify({
  Env: ["PATH=/usr/local/bin:/usr/bin:/bin", `GREETING=${GREETING}`],
  WorkingDir: "/work",
  User: `${String(HELLO_UID)}:${String(HELLO_UID)}`,
})

const dockerUsable = (scenario: Scenario) =>
  runCommand(["docker", "info", "--format", "{{.ServerVersion}}"], {
    environment: scenario.run.environment,
    cwd: scenario.work,
    seconds: 30,
  }).pipe(
    Effect.map((ran) => ran.code === 0),
    Effect.orElseSucceed(() => false),
  )

const scratchTreeDisk = (
  scenario: Scenario,
  name: string,
  hello: string,
  bootable: boolean,
) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const tree = path.join(scenario.work, `${name}-tree`)
    const disk = path.join(scenario.work, `${name}.ext4`)
    yield* onDisk(`the ${name} tree`)(
      Effect.gen(function* () {
        for (const [folder, mode] of [
          ["usr/local/bin", 0o755],
          ["usr/lib", 0o755],
          ["etc/visor", 0o755],
          ["sbin", 0o755],
          ["work", 0o755],
          ["proc", 0o555],
          ["sys", 0o555],
          ["dev", 0o755],
          ["run", 0o755],
          ["tmp", 0o1777],
        ] as const) {
          yield* fs.makeDirectory(path.join(tree, folder), { recursive: true })
          yield* fs.chmod(path.join(tree, folder), mode)
        }
        const program = path.join(
          tree,
          bootable ? "usr/local/bin/hello" : "usr/lib/visor",
        )
        yield* fs.copyFile(hello, program)
        yield* fs.chmod(program, 0o755)
        yield* fs.writeFileString(
          path.join(tree, "etc/visor/image.json"),
          `${IMAGE_CONFIG}\n`,
        )
        yield* fs.writeFile(disk, new Uint8Array(0))
        yield* fs.truncate(disk, 134_217_728)
      }),
    )
    const made = yield* runCommand(
      [
        "mkfs.ext4",
        "-q",
        "-F",
        "-t",
        "ext4",
        "-E",
        "root_owner=0:0",
        "-d",
        tree,
        disk,
      ],
      {
        environment: scenario.run.environment,
        cwd: scenario.work,
        seconds: 60,
      },
    )
    yield* expectThat(
      made.code === 0,
      `mkfs.ext4 -d of the ${name} tree exited ${String(made.code)}: ${made.stderr}`,
    )
    return disk
  })

const TAR_BLOCK = 512
const OCI_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
const OCI_CONFIG = "application/vnd.oci.image.config.v1+json"
const OCI_PLAIN_LAYER = "application/vnd.oci.image.layer.v1.tar"
const DANGLING_RESOLVERS = "../run/systemd/resolve/stub-resolv.conf"
const OVERSIZED_LAYER_BYTES = 9 * 1_073_741_824
const HEAVY_LAYER_BYTES = 7 * 1_073_741_824
const HEAVY_LAYER_COUNT = 5
const HUGE_MANIFEST_BYTES = 5 * 1_048_576

type TarEntry =
  | { readonly name: string; readonly kind: "directory" }
  | { readonly name: string; readonly kind: "file"; readonly body: string }
  | { readonly name: string; readonly kind: "symlink"; readonly target: string }
  | { readonly name: string; readonly kind: "fifo" }

const tarText = (block: Uint8Array, offset: number, text: string) =>
  block.set(new TextEncoder().encode(text), offset)

const tarOctal = (
  block: Uint8Array,
  offset: number,
  size: number,
  value: number,
) => tarText(block, offset, `${value.toString(8).padStart(size - 1, "0")}\0`)

const TAR_TYPEFLAGS = {
  directory: "5",
  file: "0",
  symlink: "2",
  fifo: "6",
} as const satisfies Readonly<Record<TarEntry["kind"], string>>

const tarArchive = (entries: ReadonlyArray<TarEntry>) => {
  const parts: Array<Uint8Array> = []
  for (const entry of entries) {
    const body =
      entry.kind === "file"
        ? new TextEncoder().encode(entry.body)
        : new Uint8Array(0)
    const header = new Uint8Array(TAR_BLOCK)
    tarText(header, 0, entry.name)
    tarOctal(header, 100, 8, entry.kind === "directory" ? 0o755 : 0o644)
    tarOctal(header, 108, 8, 0)
    tarOctal(header, 116, 8, 0)
    tarOctal(header, 124, 12, body.byteLength)
    tarOctal(header, 136, 12, 0)
    header.fill(0x20, 148, 156)
    tarText(header, 156, TAR_TYPEFLAGS[entry.kind])
    if (entry.kind === "symlink") tarText(header, 157, entry.target)
    tarText(header, 257, "ustar\0")
    tarText(header, 263, "00")
    const sum = header.reduce((total, byte) => total + byte, 0)
    tarText(header, 148, `${sum.toString(8).padStart(6, "0")}\0 `)
    parts.push(header, body)
    const padding = (TAR_BLOCK - (body.byteLength % TAR_BLOCK)) % TAR_BLOCK
    parts.push(new Uint8Array(padding))
  }
  parts.push(new Uint8Array(TAR_BLOCK * 2))
  const out = new Uint8Array(
    parts.reduce((total, part) => total + part.byteLength, 0),
  )
  let offset = 0
  for (const part of parts) {
    out.set(part, offset)
    offset += part.byteLength
  }
  return out
}

const LOWER_LAYER = tarArchive([
  { name: "visor-test/", kind: "directory" },
  { name: "visor-test/kept/", kind: "directory" },
  { name: "visor-test/kept/old", kind: "file", body: "lower\n" },
  { name: "visor-test/plain/", kind: "directory" },
  { name: "visor-test/plain/old", kind: "file", body: "lower\n" },
  { name: "other/", kind: "directory" },
  { name: "other/sub/", kind: "directory" },
  { name: "other/sub/old", kind: "file", body: "lower\n" },
])

const UPPER_LAYER = tarArchive([
  { name: "visor-test/kept/new", kind: "file", body: "upper\n" },
  { name: "visor-test/.wh..wh..opq", kind: "file", body: "" },
  { name: "other/sub/new", kind: "file", body: "upper\n" },
  { name: "other/.wh.sub", kind: "file", body: "" },
  { name: "etc/resolv.conf", kind: "symlink", target: DANGLING_RESOLVERS },
])

const FIFO_RESOLVERS_LAYER = tarArchive([
  { name: "etc/", kind: "directory" },
  { name: "etc/resolv.conf", kind: "fifo" },
])

type CraftedDescriptor = {
  readonly mediaType: string
  readonly digest: string
  readonly size: number
}

type CraftedConfig = {
  readonly architecture: string
  readonly os: "linux"
  readonly config?: { readonly Env: ReadonlyArray<string> }
  readonly rootfs: {
    readonly type: "layers"
    readonly diff_ids: ReadonlyArray<string>
  }
}

type CraftedManifest = {
  readonly schemaVersion: 2
  readonly mediaType: string
  readonly config: CraftedDescriptor
  readonly layers: ReadonlyArray<CraftedDescriptor>
}

const json = (document: CraftedConfig | CraftedManifest) =>
  new TextEncoder().encode(`${JSON.stringify(document)}\n`)

const digestOf = (bytes: Uint8Array) => `sha256:${sha256Hex(bytes)}`

const CachedIndexSchema = Schema.Struct({
  manifests: Schema.Array(
    Schema.Struct({
      digest: Schema.String,
      platform: Schema.optional(
        Schema.Struct({
          os: Schema.String,
          architecture: Schema.String,
          variant: Schema.optional(Schema.String),
        }),
      ),
    }),
  ),
})

const CachedManifestSchema = Schema.Struct({
  config: Schema.Struct({ digest: Schema.String }),
  layers: Schema.Array(
    Schema.Struct({
      mediaType: Schema.String,
      digest: Schema.String,
      size: Schema.Number,
    }),
  ),
})

const CachedConfigSchema = Schema.Struct({
  rootfs: Schema.Struct({ diff_ids: Schema.Array(Schema.String) }),
})

const cachedBlob = (scenario: Scenario, digest: string) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    return yield* onDisk(`the cached blob ${digest}`)(
      fs.readFile(
        path.join(
          scenario.run.home,
          "cache",
          "oci",
          "blobs",
          "sha256",
          digest.replace(/^sha256:/u, ""),
        ),
      ),
    )
  })

const cachedJson = <
  S extends Schema.Top & { readonly DecodingServices: never },
>(
  scenario: Scenario,
  digest: string,
  schema: S,
) =>
  cachedBlob(scenario, digest).pipe(
    Effect.flatMap((bytes) =>
      Schema.decodeUnknownEffect(Schema.fromJsonString(schema))(
        new TextDecoder().decode(bytes),
      ).pipe(
        Effect.mapError((cause) =>
          failed(
            `the cached ${digest} is not what visor pulled: ${cause.message}`,
          ),
        ),
      ),
    ),
  )

const alpineBase = (scenario: Scenario) =>
  Effect.gen(function* () {
    const index = yield* cachedJson(
      scenario,
      ALPINE.slice(ALPINE.indexOf("@") + 1),
      CachedIndexSchema,
    )
    const chosen = index.manifests.find(
      (entry) =>
        entry.platform?.os === "linux" &&
        entry.platform.architecture === goArchitecture &&
        (entry.platform.variant === undefined ||
          entry.platform.variant === "v8"),
    )
    if (chosen === undefined)
      return yield* Effect.fail(
        failed(`the cached Alpine index names no linux/${goArchitecture}`),
      )
    const manifest = yield* cachedJson(
      scenario,
      chosen.digest,
      CachedManifestSchema,
    )
    const config = yield* cachedJson(
      scenario,
      manifest.config.digest,
      CachedConfigSchema,
    )
    const layer = manifest.layers[0]
    const diffId = config.rootfs.diff_ids[0]
    if (
      layer === undefined ||
      diffId === undefined ||
      manifest.layers.length !== 1
    )
      return yield* Effect.fail(
        failed("the cached Alpine image is not one layer"),
      )
    return { layer, diffId, bytes: yield* cachedBlob(scenario, layer.digest) }
  })

const registryAnswer = (
  body: Uint8Array,
  contentType: string,
  chunked = false,
): RegistryAnswer => ({ body, contentType, chunked })

const craftedImages = (scenario: Scenario) =>
  Effect.gen(function* () {
    const base = yield* alpineBase(scenario)
    const answers = new Map<string, RegistryAnswer>()
    const blob = (repository: string, bytes: Uint8Array, type: string) => {
      const digest = digestOf(bytes)
      answers.set(
        `/v2/${repository}/blobs/${digest}`,
        registryAnswer(bytes, type),
      )
      const descriptor: CraftedDescriptor = {
        mediaType: type,
        digest,
        size: bytes.byteLength,
      }
      return descriptor
    }
    const manifest = (repository: string, body: Uint8Array) => {
      const digest = digestOf(body)
      answers.set(
        `/v2/${repository}/manifests/${digest}`,
        registryAnswer(body, OCI_MANIFEST),
      )
      return digest
    }
    const baseLayer = blob("visor/layers", base.bytes, base.layer.mediaType)
    const lower = blob("visor/layers", LOWER_LAYER, OCI_PLAIN_LAYER)
    const upper = blob("visor/layers", UPPER_LAYER, OCI_PLAIN_LAYER)
    const layersConfig = blob(
      "visor/layers",
      json({
        architecture: goArchitecture,
        os: "linux",
        config: { Env: ["PATH=/usr/sbin:/usr/bin:/sbin:/bin"] },
        rootfs: {
          type: "layers",
          diff_ids: [base.diffId, lower.digest, upper.digest],
        },
      }),
      OCI_CONFIG,
    )
    const layers = manifest(
      "visor/layers",
      json({
        schemaVersion: 2,
        mediaType: OCI_MANIFEST,
        config: layersConfig,
        layers: [baseLayer, lower, upper],
      }),
    )
    const fifoBase = blob("visor/fifo", base.bytes, base.layer.mediaType)
    const fifoLayer = blob("visor/fifo", FIFO_RESOLVERS_LAYER, OCI_PLAIN_LAYER)
    const fifoConfig = blob(
      "visor/fifo",
      json({
        architecture: goArchitecture,
        os: "linux",
        config: { Env: ["PATH=/usr/sbin:/usr/bin:/sbin:/bin"] },
        rootfs: { type: "layers", diff_ids: [base.diffId, fifoLayer.digest] },
      }),
      OCI_CONFIG,
    )
    const fifo = manifest(
      "visor/fifo",
      json({
        schemaVersion: 2,
        mediaType: OCI_MANIFEST,
        config: fifoConfig,
        layers: [fifoBase, fifoLayer],
      }),
    )
    const heavyLayers = Array.from(
      { length: HEAVY_LAYER_COUNT },
      (_, index): CraftedDescriptor => ({
        mediaType: `${OCI_PLAIN_LAYER}+gzip`,
        digest: `sha256:${String(index + 1).repeat(64)}`,
        size: HEAVY_LAYER_BYTES,
      }),
    )
    const heavyConfig = blob(
      "visor/heavy",
      json({
        architecture: goArchitecture,
        os: "linux",
        rootfs: {
          type: "layers",
          diff_ids: heavyLayers.map((layer) => layer.digest),
        },
      }),
      OCI_CONFIG,
    )
    const heavy = manifest(
      "visor/heavy",
      json({
        schemaVersion: 2,
        mediaType: OCI_MANIFEST,
        config: heavyConfig,
        layers: heavyLayers,
      }),
    )
    const oversizedLayer = `sha256:${"0".repeat(64)}`
    const oversizedConfig = blob(
      "visor/oversized",
      json({
        architecture: goArchitecture,
        os: "linux",
        rootfs: { type: "layers", diff_ids: [oversizedLayer] },
      }),
      OCI_CONFIG,
    )
    const oversized = manifest(
      "visor/oversized",
      json({
        schemaVersion: 2,
        mediaType: OCI_MANIFEST,
        config: oversizedConfig,
        layers: [
          {
            mediaType: `${OCI_PLAIN_LAYER}+gzip`,
            digest: oversizedLayer,
            size: OVERSIZED_LAYER_BYTES,
          },
        ],
      }),
    )
    const hugeBody = new Uint8Array(HUGE_MANIFEST_BYTES).fill(0x20)
    const huge = digestOf(hugeBody)
    answers.set(
      `/v2/visor/huge/manifests/${huge}`,
      registryAnswer(hugeBody, OCI_MANIFEST, true),
    )
    const registry = yield* standInRegistry(scenario, answers)
    const at = `${REGISTRY_HOST}:${String(registry.port)}`
    return {
      registry,
      layers: `oci:${at}/visor/layers@${layers}`,
      fifo: `oci:${at}/visor/fifo@${fifo}`,
      heavy: `oci:${at}/visor/heavy@${heavy}`,
      heavyLayerPaths: heavyLayers.map(
        (layer) => `/v2/visor/heavy/blobs/${layer.digest}`,
      ),
      oversized: `oci:${at}/visor/oversized@${oversized}`,
      oversizedLayerPath: `/v2/visor/oversized/blobs/${oversizedLayer}`,
      huge: `oci:${at}/visor/huge@${huge}`,
    }
  })

const layersAndLimits = (
  scenario: Scenario,
  hypervisor: "apple" | "firecracker",
  imported: Array<string>,
) =>
  Effect.scoped(
    Effect.gen(function* () {
      const crafted = yield* craftedImages(scenario)
      yield* scenario.checkpoint(
        "layers-hide-only-lower-content",
        Effect.gen(function* () {
          const image = yield* importImage(scenario, crafted.layers, "layers")
          imported.push(image.id)
          const made = yield* createVm(scenario, "layers-vm", [image.name])
          yield* Effect.gen(function* () {
            const listed = yield* guestPrints(
              scenario,
              made.vm.id,
              "ls -A /visor-test; echo --; ls -A /visor-test/kept; echo --; ls -A /other/sub",
            )
            yield* expectThat(
              listed.trim() === "kept\n--\nnew\n--\nnew",
              `the VM from a layer that hides lower folders holding its own files listed ${JSON.stringify(listed)}, not kept, new and new`,
            )
            if (hypervisor !== "firecracker") {
              yield* scenario.emit("skipped", {
                what: "kernel-resolvers-replace-a-dangling-link",
                why: "an Apple VM takes its resolvers from DHCP, and a VM on network none gets none",
              })
              return
            }
            const resolvers = yield* guestPrints(
              scenario,
              made.vm.id,
              "if [ -L /etc/resolv.conf ]; then echo link; else echo file; fi; grep '^nameserver ' /etc/resolv.conf; echo --; grep '^nameserver ' /proc/net/pnp",
            )
            const [kind, written, , offered] = resolvers.trim().split("\n")
            yield* scenario.checkpoint(
              "kernel-resolvers-replace-a-dangling-link",
              expectThat(
                kind === "file" &&
                  written !== undefined &&
                  written.startsWith("nameserver ") &&
                  written === offered,
                `an image whose /etc/resolv.conf links to ${DANGLING_RESOLVERS} showed ${JSON.stringify(resolvers)} on Firecracker`,
              ),
            )
          }).pipe(
            Effect.ensuring(
              visor(scenario, ["vm", "rm", made.vm.id]).pipe(Effect.ignore),
            ),
          )
        }),
      )
      yield* scenario.checkpoint(
        "fifo-resolvers-never-stall-boot",
        Effect.gen(function* () {
          const image = yield* importImage(scenario, crafted.fifo, "fifo")
          imported.push(image.id)
          const made = yield* createVm(scenario, "fifo-vm", [image.name])
          yield* Effect.gen(function* () {
            const resolvers = yield* guestPrints(
              scenario,
              made.vm.id,
              "if [ -p /etc/resolv.conf ]; then echo fifo; echo; elif [ -f /etc/resolv.conf ]; then echo file; grep -m1 '^nameserver ' /etc/resolv.conf || echo; else echo other; echo; fi; echo --; grep -m1 -s '^nameserver ' /proc/net/pnp || true",
            )
            const [kind, written, , offered] = resolvers.trim().split("\n")
            if (hypervisor !== "firecracker") {
              yield* expectThat(
                kind === "fifo",
                `an Apple VM on network none from an image whose /etc/resolv.conf is a FIFO showed ${JSON.stringify(resolvers)}`,
              )
              return
            }
            yield* scenario.checkpoint(
              "kernel-resolvers-replace-a-fifo",
              expectThat(
                kind === "file" &&
                  written !== undefined &&
                  written.startsWith("nameserver ") &&
                  written === offered,
                `an image whose /etc/resolv.conf is a FIFO showed ${JSON.stringify(resolvers)} on Firecracker`,
              ),
            )
          }).pipe(
            Effect.ensuring(
              visor(scenario, ["vm", "rm", made.vm.id]).pipe(Effect.ignore),
            ),
          )
        }),
      )
      yield* scenario.checkpoint(
        "over-limit-image-refused-naming-the-limit",
        Effect.gen(function* () {
          const before = yield* listImages(scenario)
          const oversized = yield* refused(
            scenario,
            ["image", "import", crafted.oversized, "--name", "oversized"],
            { exit: 1, code: "resource_exhausted" },
          )
          yield* expectThat(
            oversized.stderr.includes("blobBytes") &&
              oversized.stderr.includes("8 GiB") &&
              !crafted.registry.asked().includes(crafted.oversizedLayerPath),
            `visor image import of a 9 GiB layer said ${oversized.stderr.trim()} after asking for ${JSON.stringify(crafted.registry.asked())}`,
          )
          const huge = yield* refused(
            scenario,
            ["image", "import", crafted.huge, "--name", "huge"],
            { exit: 1, code: "resource_exhausted" },
          )
          yield* expectThat(
            huge.stderr.includes("documentBytes") &&
              huge.stderr.includes("4 MiB"),
            `visor image import of a 5 MiB manifest said ${huge.stderr.trim()}`,
          )
          const heavy = yield* refused(
            scenario,
            ["image", "import", crafted.heavy, "--name", "heavy"],
            { exit: 1, code: "resource_exhausted" },
          )
          const asked = crafted.registry.asked()
          yield* expectThat(
            heavy.stderr.includes("downloadBytes") &&
              heavy.stderr.includes("32 GiB") &&
              crafted.heavyLayerPaths.every((layer) => !asked.includes(layer)),
            `visor image import of five 7 GiB layers said ${heavy.stderr.trim()} after asking for ${JSON.stringify(asked)}`,
          )
          const after = yield* listImages(scenario)
          yield* expectThat(
            after.length === before.length,
            `after the refusals visor lists ${JSON.stringify(after.map((image) => image.name))}`,
          )
        }),
      )
    }),
  )

const imageImportJourney = (
  scenario: Scenario,
  hypervisor: "apple" | "firecracker",
) =>
  Effect.gen(function* () {
    const path = yield* Path.Path
    const fs = yield* FileSystem.FileSystem
    const imported: Array<string> = []
    const docker = hypervisor === "apple" || (yield* dockerUsable(scenario))
    yield* Effect.gen(function* () {
      const alpine = yield* scenario.checkpoint(
        "oci-image-imported-by-digest",
        Effect.gen(function* () {
          const image = yield* importImage(scenario, ALPINE, undefined)
          imported.push(image.id)
          yield* expectThat(
            image.name === "alpine" &&
              image.source === ALPINE &&
              image.sourceDigest !== undefined,
            `visor image import ${ALPINE} answered ${JSON.stringify(image)}`,
          )
          return image
        }),
      )
      yield* scenario.checkpoint(
        "oci-image-boots-and-answers",
        Effect.gen(function* () {
          const ran = yield* bootsAndAnswers(scenario, alpine.name, [
            "/bin/sh",
            "-c",
            "cat /etc/alpine-release; cat /proc/1/comm; pwd",
          ])
          const lines = ran.stdout.trim().split("\n")
          yield* expectThat(
            ran.exitCode === 0 &&
              /^\d+\.\d+\.\d+$/u.test(lines[0] ?? "") &&
              lines[1] === "visor-init" &&
              lines[2] === "/",
            `the Alpine VM answered ${JSON.stringify(ran)}`,
          )
        }),
      )
      yield* layersAndLimits(scenario, hypervisor, imported)
      yield* scenario.checkpoint(
        "imported-image-saves-restores-forks-and-snapshots",
        importedImageKeeps(scenario, alpine.name),
      )
      const hello = path.join(scenario.work, "hello")
      yield* buildHello(scenario, hello)
      if (docker) {
        const scratch = yield* scenario.checkpoint(
          "dockerfile-scratch-image-imported",
          Effect.gen(function* () {
            const context = yield* dockerContext(
              scenario,
              "hello-image",
              HELLO_DOCKERFILE,
              hello,
            )
            const image = yield* importImage(
              scenario,
              `dockerfile:${context}`,
              "hello",
            )
            imported.push(image.id)
            yield* expectThat(
              image.name === "hello" &&
                image.source === `dockerfile:${context}#Dockerfile`,
              `visor image import dockerfile:${context} answered ${JSON.stringify(image)}`,
            )
            return image
          }),
        )
        yield* scenario.checkpoint(
          "scratch-program-runs-by-bare-name-with-image-defaults",
          helloAnswers(scenario, scratch.name),
        )
      } else
        yield* scenario.emit("skipped", {
          what: "dockerfile-scratch-image-imported",
          why: "docker info fails for this user, so visor cannot build a Dockerfile here",
        })
      const ext4 = yield* scenario.checkpoint(
        "ext4-image-imported",
        Effect.gen(function* () {
          const disk =
            hypervisor === "apple"
              ? path.join(scenario.work, "alpine-root.ext4")
              : yield* scratchTreeDisk(scenario, "hello-root", hello, true)
          if (hypervisor === "apple")
            yield* onDisk("the ext4 source")(
              fs.copyFile(
                path.join(scenario.run.home, "images", alpine.id, "base.img"),
                disk,
              ),
            )
          const image = yield* importImage(scenario, `ext4:${disk}`, undefined)
          imported.push(image.id)
          yield* expectThat(
            image.name === path.basename(disk, ".ext4") &&
              image.source === `ext4:${disk}`,
            `visor image import ext4:${disk} answered ${JSON.stringify(image)}`,
          )
          return image
        }),
      )
      yield* scenario.checkpoint(
        "ext4-image-boots-and-answers",
        hypervisor === "apple"
          ? Effect.gen(function* () {
              const ran = yield* bootsAndAnswers(scenario, ext4.name, [
                "cat",
                "/etc/alpine-release",
              ])
              yield* expectThat(
                ran.exitCode === 0 &&
                  /^\d+\.\d+\.\d+$/u.test(ran.stdout.trim()),
                `the ext4 VM answered ${JSON.stringify(ran)}`,
              )
            })
          : helloAnswers(scenario, ext4.name),
      )
      yield* scenario.checkpoint(
        "unbootable-image-refused-with-console-lines",
        Effect.gen(function* () {
          const before = yield* listImages(scenario)
          const source = docker
            ? `dockerfile:${yield* dockerContext(
                scenario,
                "unbootable-image",
                UNBOOTABLE_DOCKERFILE,
                hello,
              )}`
            : `ext4:${yield* scratchTreeDisk(scenario, "unbootable", hello, false)}`
          const started = Date.now()
          const ran = yield* refused(
            scenario,
            ["image", "import", source, "--name", "unbootable"],
            { exit: 1 },
          )
          const ms = Date.now() - started
          yield* scenario.emit("measured", {
            what: "unbootable image refused",
            ms,
          })
          yield* expectThat(
            ran.stderr.includes("visor-init:") &&
              ran.stderr.includes("/usr/lib/visor/agent-disk"),
            `visor image import of an unbootable image said ${ran.stderr.trim()}`,
          )
          const after = yield* listImages(scenario)
          yield* expectThat(
            after.length === before.length &&
              !after.some((image) => image.name === "unbootable"),
            `after the refusal visor lists ${JSON.stringify(after.map((image) => image.name))}`,
          )
          if (hypervisor === "apple") {
            const kept = yield* onDisk("the images folder")(
              fs.readDirectory(path.join(scenario.run.home, "images")),
            )
            yield* expectThat(
              kept.every((entry) => after.some((image) => image.id === entry)),
              `after the refusal visor keeps ${JSON.stringify(kept)} in its images folder`,
            )
          }
        }),
      )
      yield* scenario.checkpoint(
        "image-list-shows-source-and-id",
        Effect.gen(function* () {
          const listed = yield* listImages(scenario)
          for (const id of imported) {
            const found = listed.find((image) => image.id === id)
            yield* expectThat(
              found !== undefined &&
                found.source.length > 0 &&
                found.digest.startsWith("sha256:"),
              `visor image list --json showed ${JSON.stringify(listed)}`,
            )
          }
          const words = yield* succeeded(scenario, ["image", "list"])
          yield* expectThat(
            words.stdout.includes("SOURCE") &&
              words.stdout.includes(ALPINE) &&
              words.stdout.includes(alpine.digest),
            `visor image list printed ${words.stdout}`,
          )
        }),
      )
    }).pipe(
      Effect.ensuring(
        Effect.forEach(
          imported,
          (id) => visor(scenario, ["image", "rm", id]).pipe(Effect.ignore),
          { discard: true },
        ),
      ),
    )
  })

const helloAnswers = (scenario: Scenario, image: string) =>
  Effect.gen(function* () {
    const ran = yield* bootsAndAnswers(scenario, image, ["hello"])
    yield* expectThat(
      ran.exitCode === 0 &&
        ran.stdout.trim() ===
          `hello uid=${String(HELLO_UID)} greeting=${GREETING} cwd=/work home=/`,
      `hello in the VM from ${image} answered ${JSON.stringify(ran)}`,
    )
  })

const importedImageKeeps = (scenario: Scenario, image: string) =>
  Effect.gen(function* () {
    const marker = crypto.randomUUID()
    const made: Array<string> = []
    const kept: Array<readonly [string, string]> = []
    yield* Effect.gen(function* () {
      const source = yield* createVm(scenario, "imported-source", [image])
      made.push(source.vm.id)
      yield* guestPrints(
        scenario,
        source.vm.id,
        `echo ${marker} > /root/marker.txt && sync`,
      )
      const inUse = yield* refused(scenario, ["image", "rm", image], {
        exit: 1,
        code: "conflict",
      })
      yield* expectThat(
        inUse.stderr.includes("uses image"),
        `image rm of an image a VM runs from said ${inUse.stderr.trim()}`,
      )
      const save = yield* answer(
        scenario,
        ["vm", "save", source.vm.id, "--name", "imported-save"],
        SaveSchema,
        { seconds: 180 },
      )
      kept.push(["save", save.id])
      const restored = yield* answer(
        scenario,
        ["vm", "restore", save.id, "--name", "imported-restored"],
        LeasedSchema,
        { seconds: 180 },
      )
      made.push(restored.vm.id)
      const forked = yield* answer(
        scenario,
        ["vm", "fork", save.id, "1"],
        Schema.Array(LeasedSchema),
        { seconds: 180 },
      )
      made.push(...forked.map((leased) => leased.vm.id))
      for (const vm of [
        restored.vm.id,
        ...forked.map((leased) => leased.vm.id),
      ]) {
        const seen = yield* guestPrints(scenario, vm, "cat /root/marker.txt")
        yield* expectThat(
          seen.trim() === marker,
          `${vm}, from a save of a VM on an imported image, holds ${JSON.stringify(seen)}, not the marker`,
        )
      }
      const begun = yield* answer(
        scenario,
        [
          "snapshot",
          "begin",
          image,
          "--network",
          "nat",
          "--name",
          "imported-setup",
        ],
        BegunSchema,
        { seconds: 180 },
      )
      yield* guestPrints(
        scenario,
        "imported-setup",
        `echo ${marker} > /root/baked.txt && sync`,
      )
      const snapshot = yield* answer(
        scenario,
        ["snapshot", "commit", begun.buildId, "--name", "imported-baked"],
        SnapshotSchema,
        { seconds: 300 },
      )
      kept.push(["snapshot", snapshot.id])
      const fromSnapshot = yield* createVm(scenario, "imported-from-snapshot", [
        "--snapshot",
        snapshot.id,
      ])
      made.push(fromSnapshot.vm.id)
      const baked = yield* guestPrints(
        scenario,
        fromSnapshot.vm.id,
        "cat /root/baked.txt",
      )
      yield* expectThat(
        baked.trim() === marker,
        `the VM from a snapshot of an imported image read ${JSON.stringify(baked)}`,
      )
    }).pipe(
      Effect.ensuring(
        Effect.gen(function* () {
          for (const vm of made)
            yield* visor(scenario, ["vm", "rm", vm]).pipe(Effect.ignore)
          for (const [kind, id] of kept)
            yield* visor(scenario, [kind, "rm", id]).pipe(Effect.ignore)
        }),
      ),
    )
  })

export const imageImport = (scenario: Scenario) =>
  byHypervisor(scenario, "image-import", {
    apple: imageImportJourney(scenario, "apple"),
    firecracker: imageImportJourney(scenario, "firecracker"),
  })
