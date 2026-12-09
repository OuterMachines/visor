import { createHash } from "node:crypto"
import { Readable } from "node:stream"
import { createGunzip, createZstdDecompress } from "node:zlib"
import { Effect, FileSystem, Path, Stream } from "effect"
import {
  beyondImageLimit,
  IMAGE_LIMITS,
  withinImageLimit,
} from "#visor/image/limits"
import type { OciImageConfig, OciLayer } from "#visor/image/oci"
import {
  encodeTarHeader,
  makeTarParser,
  type TarEvent,
  type TarHeader,
  type TarXattr,
  tarEnd,
  tarPaddingBytes,
} from "#visor/image/tar"
import { visorError } from "#visor/shared/errors"

const WHITEOUT_PREFIX = ".wh."
const OPAQUE_MARKER = ".wh..wh..opq"
const LINK_FOLLOW_LIMIT = 40
const WRITE_BUFFER_BYTES = 1_048_576
const BLOCK_BYTES = 4_096
const DEVICE_NAMES_SHOWN = 8
const DEFAULT_HOSTNAME = "visor\n"

type Meta = {
  mode: number
  uid: number
  gid: number
  mtime: number
  xattrs: ReadonlyArray<TarXattr>
}

type Content =
  | {
      readonly kind: "layer"
      readonly layer: number
      readonly ordinal: number
      readonly size: number
    }
  | {
      readonly kind: "bytes"
      readonly bytes: Uint8Array
      readonly size: number
    }

type DirectoryNode = {
  readonly kind: "directory"
  meta: Meta
  layer: number
  readonly children: Map<string, TreeNode>
}

type TreeNode =
  | DirectoryNode
  | {
      readonly kind: "file"
      readonly meta: Meta
      readonly layer: number
      readonly content: Content
    }
  | {
      readonly kind: "symlink"
      readonly meta: Meta
      readonly layer: number
      readonly target: string
    }
  | { readonly kind: "fifo"; readonly meta: Meta; readonly layer: number }

export type RootFilesystem = {
  readonly tar: string
  readonly inodes: number
  readonly contentBytes: number
  readonly devicesSkipped: number
}

const invalid = (message: string, cause?: unknown) =>
  visorError({ code: "validation_failed", message, cause })

const metaOf = (header: TarHeader): Meta => ({
  mode: header.mode,
  uid: header.uid,
  gid: header.gid,
  mtime: header.mtime,
  xattrs: header.xattrs,
})

const plainMeta = (mode: number): Meta => ({
  mode,
  uid: 0,
  gid: 0,
  mtime: 0,
  xattrs: [],
})

const directory = (meta: Meta, layer: number): DirectoryNode => ({
  kind: "directory",
  meta,
  layer,
  children: new Map(),
})

const splitPath = (raw: string, what: string) => {
  if (raw.startsWith("/"))
    return { problem: `${what} names the absolute path ${raw}` } as const
  const parts = raw.split("/").filter((part) => part !== "" && part !== ".")
  if (parts.includes(".."))
    return {
      problem: `${what} names ${raw}, which climbs out with ..`,
    } as const
  return { parts } as const
}

const makeTree = () => {
  const root = directory(plainMeta(0o755), -1)
  let devicesSkipped = 0
  const deviceNames: Array<string> = []

  const parentFor = (
    parts: ReadonlyArray<string>,
    layer: number,
    what: string,
  ) => {
    let current = root
    for (const [index, name] of parts.slice(0, -1).entries()) {
      const child = current.children.get(name)
      if (child?.kind === "directory") {
        current = child
        continue
      }
      if (child?.kind === "symlink")
        return {
          problem: `${what} would be written through the link /${parts.slice(0, index + 1).join("/")}`,
        } as const
      const made = directory(plainMeta(0o755), layer)
      current.children.set(name, made)
      current = made
    }
    return { parent: current } as const
  }

  const find = (parts: ReadonlyArray<string>) => {
    let current: TreeNode = root
    for (const name of parts) {
      if (current.kind !== "directory") return undefined
      const next: TreeNode | undefined = current.children.get(name)
      if (next === undefined) return undefined
      current = next
    }
    return current
  }

  const hideLower = (node: DirectoryNode, layer: number): boolean => {
    let keepsLayer = false
    for (const [name, child] of node.children) {
      if (child.layer >= layer) {
        keepsLayer = true
        if (child.kind === "directory") hideLower(child, layer)
      } else if (child.kind === "directory" && hideLower(child, layer)) {
        child.layer = layer
        keepsLayer = true
      } else node.children.delete(name)
    }
    return keepsLayer
  }

  const apply = (
    header: TarHeader,
    layer: number,
    ordinal: number,
    what: string,
  ): string | undefined => {
    const split = splitPath(header.path, what)
    if ("problem" in split) return split.problem
    const parts = split.parts
    const name = parts.at(-1)
    if (name === undefined) {
      if (header.kind !== "directory")
        return `${what} gives the root a type other than a folder`
      root.meta = metaOf(header)
      return undefined
    }
    const located = parentFor(parts, layer, what)
    if ("problem" in located) return located.problem
    const parent = located.parent
    if (name === OPAQUE_MARKER) {
      hideLower(parent, layer)
      parent.layer = layer
      return undefined
    }
    if (name.startsWith(`${WHITEOUT_PREFIX}${WHITEOUT_PREFIX}`))
      return undefined
    if (name.startsWith(WHITEOUT_PREFIX)) {
      const hidden = name.slice(WHITEOUT_PREFIX.length)
      const existing = parent.children.get(hidden)
      if (existing === undefined) return undefined
      if (existing.layer >= layer) {
        if (existing.kind === "directory") hideLower(existing, layer)
      } else if (existing.kind === "directory" && hideLower(existing, layer))
        existing.layer = layer
      else parent.children.delete(hidden)
      return undefined
    }
    const existing = parent.children.get(name)
    const meta = metaOf(header)
    if (header.kind === "directory") {
      if (existing?.kind === "directory") {
        existing.meta = meta
        existing.layer = layer
      } else parent.children.set(name, directory(meta, layer))
      return undefined
    }
    if (header.kind === "device") {
      devicesSkipped += 1
      if (deviceNames.length < DEVICE_NAMES_SHOWN)
        deviceNames.push(`/${parts.join("/")}`)
      return undefined
    }
    if (header.kind === "hardlink") {
      const target = splitPath(
        header.linkTarget,
        `The hard link /${parts.join("/")}`,
      )
      if ("problem" in target) return target.problem
      const linked = find(target.parts)
      if (linked?.kind !== "file")
        return `${what} links /${parts.join("/")} to /${target.parts.join("/")}, which is not a file the layers hold`
      if (linked === existing) return undefined
      parent.children.set(name, {
        kind: "file",
        meta,
        layer,
        content: linked.content,
      })
      return undefined
    }
    if (header.kind === "symlink")
      parent.children.set(name, {
        kind: "symlink",
        meta,
        layer,
        target: header.linkTarget,
      })
    else if (header.kind === "fifo")
      parent.children.set(name, { kind: "fifo", meta, layer })
    else
      parent.children.set(name, {
        kind: "file",
        meta,
        layer,
        content: { kind: "layer", layer, ordinal, size: header.size },
      })
    return undefined
  }

  const resolveDirectory = (
    path: string,
    layer: number,
    mode: number,
  ): DirectoryNode | string => {
    let pending = path.split("/").filter((part) => part.length > 0)
    let walked: Array<string> = []
    let current = root
    let follows = 0
    while (pending.length > 0) {
      const name = pending[0] ?? ""
      pending = pending.slice(1)
      if (name === ".") continue
      if (name === "..") {
        walked = walked.slice(0, -1)
        const back = find(walked)
        current = back?.kind === "directory" ? back : root
        continue
      }
      const child = current.children.get(name)
      if (child === undefined) {
        const made = directory(plainMeta(mode), layer)
        current.children.set(name, made)
        current = made
        walked = [...walked, name]
        continue
      }
      if (child.kind === "directory") {
        current = child
        walked = [...walked, name]
        continue
      }
      if (child.kind === "symlink") {
        follows += 1
        if (follows > LINK_FOLLOW_LIMIT)
          return `/${[...walked, name].join("/")} follows too many links`
        const target = child.target.split("/").filter((part) => part.length > 0)
        if (child.target.startsWith("/")) {
          walked = []
          current = root
        }
        pending = [...target, ...pending]
        continue
      }
      return `/${[...walked, name].join("/")} is not a folder`
    }
    return current
  }

  const add = (input: {
    readonly folder: string
    readonly name: string
    readonly bytes: Uint8Array
    readonly mode: number
    readonly layer: number
    readonly keepExisting: boolean
  }) => {
    const folder = resolveDirectory(input.folder, input.layer, 0o755)
    if (typeof folder === "string") return folder
    if (input.keepExisting && folder.children.has(input.name)) return undefined
    folder.children.set(input.name, {
      kind: "file",
      meta: plainMeta(input.mode),
      layer: input.layer,
      content: {
        kind: "bytes",
        bytes: input.bytes,
        size: input.bytes.byteLength,
      },
    })
    return undefined
  }

  const ensureFolder = (name: string, mode: number, layer: number) => {
    if (!root.children.has(name))
      root.children.set(name, directory(plainMeta(mode), layer))
  }

  return {
    root,
    apply,
    add,
    ensureFolder,
    devices: () => ({ count: devicesSkipped, names: deviceNames }),
  }
}

type Tree = ReturnType<typeof makeTree>

type Plan = {
  readonly directories: ReadonlyArray<readonly [string, DirectoryNode]>
  readonly specials: ReadonlyArray<readonly [string, TreeNode]>
  readonly files: Map<Content, Array<readonly [string, Meta]>>
  readonly inodes: number
  readonly contentBytes: number
}

const planOf = (tree: Tree): Plan => {
  const directories: Array<readonly [string, DirectoryNode]> = []
  const specials: Array<readonly [string, TreeNode]> = []
  const files = new Map<Content, Array<readonly [string, Meta]>>()
  let blocks = 0
  const walk = (prefix: string, node: DirectoryNode) => {
    directories.push([prefix === "" ? "./" : prefix, node])
    blocks += 1
    for (const name of [...node.children.keys()].toSorted()) {
      const child = node.children.get(name)
      if (child === undefined) continue
      const path = prefix === "" ? name : `${prefix}/${name}`
      if (child.kind === "directory") walk(path, child)
      else if (child.kind === "file") {
        const names = files.get(child.content)
        if (names === undefined) {
          files.set(child.content, [[path, child.meta]])
          blocks += Math.ceil(child.content.size / BLOCK_BYTES)
        } else names.push([path, child.meta])
      } else {
        specials.push([path, child])
        if (child.kind === "symlink" && child.target.length >= 60) blocks += 1
      }
    }
  }
  walk("", tree.root)
  const inodes = directories.length + specials.length + files.size
  return {
    directories,
    specials,
    files,
    inodes,
    contentBytes: blocks * BLOCK_BYTES,
  }
}

const decompressed = (layer: OciLayer) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const raw = fs.stream(layer.path, { chunkSize: WRITE_BUFFER_BYTES })
    if (layer.compression === "none")
      return raw.pipe(
        Stream.mapError((cause) =>
          invalid(`visor could not read the layer ${layer.digest}.`, cause),
        ),
      )
    const source = Readable.from(yield* Stream.toAsyncIterableEffect(raw))
    const inflater =
      layer.compression === "gzip" ? createGunzip() : createZstdDecompress()
    return Stream.fromAsyncIterable(source.pipe(inflater), (cause) =>
      invalid(
        `The layer ${layer.digest} is not valid ${layer.compression} data.`,
        cause,
      ),
    ).pipe(
      Stream.filter(
        (chunk: unknown): chunk is Uint8Array => chunk instanceof Uint8Array,
      ),
    )
  })

type Unpacked = { bytes: number; entries: number }

const tarProblem = (
  event: Extract<TarEvent, { readonly kind: "invalid" }>,
  what: string,
) =>
  event.limit === undefined
    ? invalid(`${what}: ${event.message}.`)
    : beyondImageLimit(event.limit, `${what}: ${event.message}`)

const forEachEvent = <E, R>(
  layer: OciLayer,
  what: string,
  unpacked: Unpacked | undefined,
  handle: (event: TarEvent) => Effect.Effect<void, E, R>,
) =>
  Effect.gen(function* () {
    const parser = makeTarParser()
    const hash = createHash("sha256")
    const stream = yield* decompressed(layer)
    let ended = false
    yield* stream.pipe(
      Stream.runForEach((chunk) =>
        Effect.gen(function* () {
          hash.update(chunk)
          if (unpacked !== undefined) {
            unpacked.bytes += chunk.byteLength
            yield* withinImageLimit(
              "unpackedBytes",
              unpacked.bytes,
              `${what} and the layers before it unpack to more`,
            )
          }
          const events = ended ? [] : parser.push(chunk)
          for (const event of events) {
            if (event.kind === "invalid")
              yield* Effect.fail(tarProblem(event, what))
            if (event.kind === "end") ended = true
            yield* handle(event)
          }
        }),
      ),
    )
    if (!ended) {
      const last = parser.finish()
      if (last.kind === "invalid")
        return yield* Effect.fail(tarProblem(last, what))
    }
    const diffId = `sha256:${hash.digest("hex")}`
    if (diffId !== layer.diffId)
      return yield* Effect.fail(
        invalid(
          `${what} unpacks to ${diffId}, not the ${layer.diffId} its config names.`,
        ),
      )
    return diffId
  })

const makeWriter = (file: FileSystem.File) => {
  let parts: Array<Uint8Array> = []
  let buffered = 0
  const flush = Effect.suspend(() => {
    if (buffered === 0) return Effect.void
    const joined = new Uint8Array(buffered)
    let offset = 0
    for (const part of parts) {
      joined.set(part, offset)
      offset += part.length
    }
    parts = []
    buffered = 0
    return file.writeAll(joined)
  })
  const write = (bytes: Uint8Array) =>
    Effect.suspend(() => {
      parts.push(bytes.slice())
      buffered += bytes.byteLength
      return buffered >= WRITE_BUFFER_BYTES ? flush : Effect.void
    })
  return { write, flush }
}

const headerFor = (
  path: string,
  meta: Meta,
  kind: TarHeader["kind"],
  size: number,
  linkTarget: string,
): TarHeader => ({
  path,
  kind,
  mode: meta.mode,
  uid: meta.uid,
  gid: meta.gid,
  mtime: meta.mtime,
  size,
  linkTarget,
  xattrs: meta.xattrs,
})

const imageConfigJson = (config: OciImageConfig) => {
  const body: Record<string, string | ReadonlyArray<string>> = {}
  if (config.env.length > 0) body.Env = config.env
  if (config.workingDir !== undefined) body.WorkingDir = config.workingDir
  if (config.user !== undefined) body.User = config.user
  return new TextEncoder().encode(`${JSON.stringify(body)}\n`)
}

const SYSTEM_FOLDERS: ReadonlyArray<readonly [string, number]> = [
  ["proc", 0o555],
  ["sys", 0o555],
  ["dev", 0o755],
  ["run", 0o755],
  ["tmp", 0o1777],
]

export const buildRootFilesystem = (input: {
  readonly layers: ReadonlyArray<OciLayer>
  readonly config: OciImageConfig
  readonly init: Uint8Array
  readonly workRoot: string
  readonly name: string
}) =>
  Effect.scoped(
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem
      const path = yield* Path.Path
      const tree = makeTree()
      const unpacked: Unpacked = { bytes: 0, entries: 0 }
      for (const [index, layer] of input.layers.entries()) {
        const what = `Layer ${String(index + 1)} (${layer.digest}) of ${input.name}`
        let ordinal = 0
        yield* forEachEvent(layer, what, unpacked, (event) => {
          if (event.kind !== "header") return Effect.void
          ordinal += 1
          unpacked.entries += 1
          if (unpacked.entries > IMAGE_LIMITS.entries.value)
            return Effect.fail(
              beyondImageLimit(
                "entries",
                `${what} and the layers before it hold more entries`,
              ),
            )
          const problem = tree.apply(event.header, index, ordinal, what)
          return problem === undefined
            ? Effect.void
            : Effect.fail(invalid(`${problem}; visor refuses it.`))
        })
      }
      const visorLayer = input.layers.length
      for (const [name, mode] of SYSTEM_FOLDERS)
        tree.ensureFolder(name, mode, visorLayer)
      const additions = [
        {
          folder: "/sbin",
          name: "visor-init",
          bytes: input.init,
          mode: 0o755,
          keepExisting: false,
        },
        {
          folder: "/etc/visor",
          name: "image.json",
          bytes: imageConfigJson(input.config),
          mode: 0o644,
          keepExisting: false,
        },
        {
          folder: "/etc",
          name: "hostname",
          bytes: new TextEncoder().encode(DEFAULT_HOSTNAME),
          mode: 0o644,
          keepExisting: true,
        },
      ]
      for (const addition of additions) {
        const problem = tree.add({ ...addition, layer: visorLayer })
        if (problem !== undefined)
          return yield* Effect.fail(
            invalid(
              `visor cannot add ${addition.folder}/${addition.name} to ${input.name}: ${problem}.`,
            ),
          )
      }
      const devices = tree.devices()
      if (devices.count > 0)
        yield* Effect.logInfo(
          `visor left out ${String(devices.count)} device nodes of ${input.name} (${devices.names.join(", ")}); the kernel's devtmpfs makes them at boot.`,
        )
      const plan = planOf(tree)
      yield* fs.makeDirectory(input.workRoot, { recursive: true, mode: 0o700 })
      const tar = path.join(input.workRoot, "rootfs.tar")
      const file = yield* fs.open(tar, { flag: "w", mode: 0o600 })
      const writer = makeWriter(file)
      for (const [name, node] of plan.directories)
        yield* writer.write(
          encodeTarHeader(headerFor(name, node.meta, "directory", 0, "")),
        )
      for (const [name, node] of plan.specials)
        yield* writer.write(
          encodeTarHeader(
            headerFor(
              name,
              node.meta,
              node.kind === "symlink" ? "symlink" : "fifo",
              0,
              node.kind === "symlink" ? node.target : "",
            ),
          ),
        )
      const links = (names: ReadonlyArray<readonly [string, Meta]>) =>
        Effect.forEach(
          names.slice(1),
          ([name, meta]) =>
            writer.write(
              encodeTarHeader(
                headerFor(name, meta, "hardlink", 0, names[0]?.[0] ?? ""),
              ),
            ),
          { discard: true },
        )
      const wanted = new Map<
        number,
        Map<number, Array<readonly [string, Meta]>>
      >()
      for (const [content, names] of plan.files) {
        const first = names[0]
        if (first === undefined) continue
        if (content.kind === "bytes") {
          yield* writer.write(
            encodeTarHeader(
              headerFor(first[0], first[1], "file", content.size, ""),
            ),
          )
          yield* writer.write(content.bytes)
          yield* writer.write(new Uint8Array(tarPaddingBytes(content.size)))
          yield* links(names)
          continue
        }
        const byOrdinal = wanted.get(content.layer) ?? new Map()
        byOrdinal.set(content.ordinal, names)
        wanted.set(content.layer, byOrdinal)
      }
      for (const [index, layer] of input.layers.entries()) {
        const byOrdinal = wanted.get(index)
        if (byOrdinal === undefined) continue
        const what = `Layer ${String(index + 1)} (${layer.digest}) of ${input.name}`
        let ordinal = 0
        let copying: ReadonlyArray<readonly [string, Meta]> | undefined
        let written = 0
        yield* forEachEvent(layer, what, undefined, (event) =>
          Effect.gen(function* () {
            if (event.kind === "header") {
              ordinal += 1
              copying = byOrdinal.get(ordinal)
              written = 0
              const first = copying?.[0]
              if (first !== undefined)
                yield* writer.write(
                  encodeTarHeader(
                    headerFor(
                      first[0],
                      first[1],
                      "file",
                      event.header.size,
                      "",
                    ),
                  ),
                )
              return
            }
            if (copying === undefined) return
            if (event.kind === "data") {
              written += event.bytes.byteLength
              yield* writer.write(event.bytes)
              return
            }
            if (event.kind === "entry_end") {
              yield* writer.write(new Uint8Array(tarPaddingBytes(written)))
              yield* links(copying)
              copying = undefined
            }
          }),
        )
      }
      yield* writer.write(tarEnd())
      yield* writer.flush
      const result: RootFilesystem = {
        tar,
        inodes: plan.inodes,
        contentBytes: plan.contentBytes,
        devicesSkipped: devices.count,
      }
      return result
    }),
  ).pipe(
    Effect.mapError((cause) =>
      cause._tag === "VisorError"
        ? cause
        : invalid(
            `visor could not unpack ${input.name}: ${cause.message}`,
            cause,
          ),
    ),
  )
