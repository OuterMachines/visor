import { StreamingHash } from "#visor/shared/streaming-hash"
import { Data, Effect, FileSystem } from "effect"
import * as Hex from "effect/encoding/Hex"

export const READ_ONLY_DISK_FORMAT = "visor.read-only-disk.v1"
export const VISOR_AGENT_DISK_LABEL = "visor-agent"
export const READ_ONLY_DISK_MAXIMUM_BYTES = 1_073_741_824
export const READ_ONLY_DISK_MAXIMUM_NODES = 65_536

const BLOCK_BYTES = 4096
const BLOCKS_PER_GROUP = 32_768
const INODE_BYTES = 128
const INODES_PER_BLOCK = BLOCK_BYTES / INODE_BYTES
const POINTERS_PER_BLOCK = BLOCK_BYTES / 4
const DIRECT_POINTERS = 12
const ROOT_INODE = 2
const FIRST_UNRESERVED_INODE = 11
const LOST_AND_FOUND_INODE = 11
const FIRST_FREE_INODE = 12
const EMPTY_CONTENT_DIGEST =
  "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
const DISK_TIME = 1_767_225_600
const WRITE_BUFFER_BYTES = 1_048_576
const CONTENT_WINDOW_BYTES = 4_194_304
const MAXIMUM_FILE_BLOCKS =
  DIRECT_POINTERS + POINTERS_PER_BLOCK + POINTERS_PER_BLOCK * POINTERS_PER_BLOCK

export type ReadOnlyDiskFile = {
  readonly kind: "file"
  readonly path: string
  readonly mode: number
  readonly byteLength: number
  readonly contentDigest: string
}

export type ReadOnlyDiskDirectory = {
  readonly kind: "directory"
  readonly path: string
  readonly mode: number
}

export type ReadOnlyDiskTree = {
  readonly name: string
  readonly entries: ReadonlyArray<ReadOnlyDiskFile | ReadOnlyDiskDirectory>
}

export type ReadOnlyDiskContentReader = (input: {
  readonly contentDigest: string
  readonly offset: number
  readonly maxBytes: number
}) => Effect.Effect<Uint8Array, Error>

export class ReadOnlyDiskImageError extends Data.TaggedError(
  "ReadOnlyDiskImageError",
)<{ readonly message: string }> {}

const imageError = (message: string) => new ReadOnlyDiskImageError({ message })

type DirectoryNode = {
  readonly kind: "directory"
  readonly name: string
  mode: number
  inode: number
  readonly children: Map<string, DirectoryNode | FileNode>
}

type FileNode = {
  readonly kind: "file"
  readonly name: string
  readonly mode: number
  inode: number
  readonly byteLength: number
  readonly contentDigest: string
}

type Run = { readonly start: number; readonly count: number }

type Segment =
  | {
      readonly start: number
      readonly kind: "memory"
      readonly bytes: Uint8Array
    }
  | {
      readonly start: number
      readonly kind: "file"
      readonly count: number
      readonly file: FileNode
      readonly firstBlock: number
    }

type GroupLayout = {
  readonly start: number
  readonly superblock: boolean
  readonly blockBitmap: number
  readonly inodeBitmap: number
  readonly inodeTable: number
  readonly dataStart: number
  readonly end: number
}

const encoder = new TextEncoder()

const hasSuperblockCopy = (group: number) => {
  if (group <= 1) return true
  for (const base of [3, 5, 7]) {
    let power = base
    while (power < group) power *= base
    if (power === group) return true
  }
  return false
}

const directoryNode = (name: string, mode: number): DirectoryNode => ({
  kind: "directory",
  name,
  mode,
  inode: 0,
  children: new Map(),
})

const sortedChildren = (directory: DirectoryNode) =>
  [...directory.children.values()].sort((left, right) =>
    left.name < right.name ? -1 : left.name > right.name ? 1 : 0,
  )

const blockMapBlocks = (dataBlocks: number) => {
  if (dataBlocks <= DIRECT_POINTERS) return 0
  const beyondSingle = dataBlocks - DIRECT_POINTERS - POINTERS_PER_BLOCK
  return beyondSingle <= 0
    ? 1
    : 2 + Math.ceil(beyondSingle / POINTERS_PER_BLOCK)
}

const directoryRecordBytes = (name: string) =>
  Math.ceil((8 + encoder.encode(name).byteLength) / 4) * 4

const directoryBlockCount = (directory: DirectoryNode) => {
  let blocks = 1
  let used = 0
  for (const name of [
    ".",
    "..",
    ...sortedChildren(directory).map((child) => child.name),
  ]) {
    const bytes = directoryRecordBytes(name)
    if (used + bytes > BLOCK_BYTES) {
      blocks += 1
      used = 0
    }
    used += bytes
  }
  return blocks
}

const encodeDirectory = (
  directory: DirectoryNode,
  parentInode: number,
  blocks: number,
) => {
  const bytes = new Uint8Array(blocks * BLOCK_BYTES)
  const view = new DataView(bytes.buffer)
  const records = [
    { name: ".", inode: directory.inode, type: 2 },
    { name: "..", inode: parentInode, type: 2 },
    ...sortedChildren(directory).map((child) => ({
      name: child.name,
      inode: child.inode,
      type: child.kind === "directory" ? 2 : 1,
    })),
  ]
  let block = 0
  let used = 0
  let previous = -1
  for (const record of records) {
    const size = directoryRecordBytes(record.name)
    if (used + size > BLOCK_BYTES) {
      view.setUint16(
        previous + 4,
        block * BLOCK_BYTES + BLOCK_BYTES - previous,
        true,
      )
      block += 1
      used = 0
    }
    const at = block * BLOCK_BYTES + used
    const name = encoder.encode(record.name)
    view.setUint32(at, record.inode, true)
    view.setUint16(at + 4, size, true)
    view.setUint8(at + 6, name.byteLength)
    view.setUint8(at + 7, record.type)
    bytes.set(name, at + 8)
    previous = at
    used += size
  }
  view.setUint16(
    previous + 4,
    block * BLOCK_BYTES + BLOCK_BYTES - previous,
    true,
  )
  return bytes
}

const pointerBlock = (pointers: ReadonlyArray<number>) => {
  const bytes = new Uint8Array(BLOCK_BYTES)
  const view = new DataView(bytes.buffer)
  pointers.forEach((pointer, index) => view.setUint32(index * 4, pointer, true))
  return bytes
}

const blockNumbers = (runs: ReadonlyArray<Run>) =>
  runs.flatMap((run) =>
    Array.from({ length: run.count }, (_, index) => run.start + index),
  )

const addEntry = (
  tree: DirectoryNode,
  entry: ReadOnlyDiskFile | ReadOnlyDiskDirectory,
) => {
  const parts = entry.path.split("/")
  if (
    parts.some(
      (part) =>
        part === "" ||
        part === "." ||
        part === ".." ||
        part.includes("\0") ||
        encoder.encode(part).byteLength > 255,
    )
  )
    return false
  let directory = tree
  for (const part of parts.slice(0, -1)) {
    const found = directory.children.get(part)
    if (found !== undefined && found.kind !== "directory") return false
    const next = found ?? directoryNode(part, 0o700)
    directory.children.set(part, next)
    directory = next
  }
  const name = parts.at(-1)!
  const existing = directory.children.get(name)
  if (entry.kind === "directory") {
    if (existing !== undefined && existing.kind !== "directory") return false
    if (existing === undefined)
      directory.children.set(name, directoryNode(name, entry.mode & 0o7777))
    else existing.mode = entry.mode & 0o7777
    return true
  }
  if (
    existing !== undefined ||
    !Number.isSafeInteger(entry.byteLength) ||
    entry.byteLength < 0 ||
    Math.ceil(entry.byteLength / BLOCK_BYTES) > MAXIMUM_FILE_BLOCKS ||
    (entry.byteLength === 0 && entry.contentDigest !== EMPTY_CONTENT_DIGEST)
  )
    return false
  directory.children.set(name, {
    kind: "file",
    name,
    mode: entry.mode & 0o7777,
    inode: 0,
    byteLength: entry.byteLength,
    contentDigest: entry.contentDigest,
  })
  return true
}

export const planReadOnlyDiskImage = (input: {
  readonly uuid: Uint8Array
  readonly label: string
  readonly trees: ReadonlyArray<ReadOnlyDiskTree>
}) =>
  Effect.gen(function* () {
    if (input.uuid.byteLength !== 16)
      return yield* Effect.fail(imageError("A disk UUID is 16 bytes."))
    const label = encoder.encode(input.label)
    if (label.byteLength === 0 || label.byteLength > 16)
      return yield* Effect.fail(
        imageError("A disk label is 1 to 16 bytes of text."),
      )
    const root = directoryNode("", 0o700)
    const lostAndFound = directoryNode("lost+found", 0o700)
    root.children.set(lostAndFound.name, lostAndFound)
    let fileBytes = 0
    for (const tree of [...input.trees].sort((left, right) =>
      left.name < right.name ? -1 : left.name > right.name ? 1 : 0,
    )) {
      if (!/^[a-f0-9]{64}$/u.test(tree.name) || root.children.has(tree.name))
        return yield* Effect.fail(
          imageError("A disk holds each tree once, by its key."),
        )
      const node = directoryNode(tree.name, 0o700)
      root.children.set(tree.name, node)
      for (const entry of tree.entries) {
        if (!addEntry(node, entry))
          return yield* Effect.fail(
            imageError(`A disk cannot hold ${entry.path} as given.`),
          )
        if (entry.kind === "file") fileBytes += entry.byteLength
      }
    }
    if (fileBytes > READ_ONLY_DISK_MAXIMUM_BYTES)
      return yield* Effect.fail(
        imageError(
          `A disk holds at most ${String(READ_ONLY_DISK_MAXIMUM_BYTES)} bytes of files; these trees hold ${String(fileBytes)}.`,
        ),
      )
    const ordered: Array<{
      readonly node: DirectoryNode | FileNode
      readonly parent: DirectoryNode
    }> = []
    const walk = (directory: DirectoryNode) => {
      for (const child of sortedChildren(directory)) {
        ordered.push({ node: child, parent: directory })
        if (child.kind === "directory") walk(child)
      }
    }
    walk(root)
    root.inode = ROOT_INODE
    let nextInode = FIRST_FREE_INODE
    for (const { node } of ordered)
      node.inode = node === lostAndFound ? LOST_AND_FOUND_INODE : nextInode++
    const usedInodes = nextInode - 1
    if (usedInodes > READ_ONLY_DISK_MAXIMUM_NODES)
      return yield* Effect.fail(
        imageError(
          `A disk holds at most ${String(READ_ONLY_DISK_MAXIMUM_NODES)} files and folders.`,
        ),
      )
    const objects = [{ node: root, parent: root } as const, ...ordered].map(
      ({ node, parent }) => {
        const dataBlocks =
          node.kind === "directory"
            ? directoryBlockCount(node)
            : Math.ceil(node.byteLength / BLOCK_BYTES)
        return {
          node,
          parent,
          dataBlocks,
          mapBlocks: blockMapBlocks(dataBlocks),
        }
      },
    )
    const neededBlocks = objects.reduce(
      (total, object) => total + object.dataBlocks + object.mapBlocks,
      0,
    )
    const layoutFor = (groups: number) => {
      const inodesPerGroup =
        Math.ceil(Math.ceil(usedInodes / groups) / INODES_PER_BLOCK) *
        INODES_PER_BLOCK
      const descriptorBlocks = Math.ceil((groups * 32) / BLOCK_BYTES)
      const tableBlocks = inodesPerGroup / INODES_PER_BLOCK
      const layouts: Array<GroupLayout> = []
      let capacity = 0
      for (let group = 0; group < groups; group += 1) {
        const start = group * BLOCKS_PER_GROUP
        const superblock = hasSuperblockCopy(group)
        const blockBitmap = start + (superblock ? 1 + descriptorBlocks : 0)
        const dataStart = blockBitmap + 2 + tableBlocks
        layouts.push({
          start,
          superblock,
          blockBitmap,
          inodeBitmap: blockBitmap + 1,
          inodeTable: blockBitmap + 2,
          dataStart,
          end: start + BLOCKS_PER_GROUP,
        })
        capacity += start + BLOCKS_PER_GROUP - dataStart
      }
      return {
        inodesPerGroup,
        descriptorBlocks,
        tableBlocks,
        layouts,
        capacity,
      }
    }
    let groups = 1
    let layout = layoutFor(groups)
    while (layout.capacity < neededBlocks) {
      groups += 1
      layout = layoutFor(groups)
    }
    if (layout.inodesPerGroup > BLOCK_BYTES * 8)
      return yield* Effect.fail(
        imageError("A disk group holds too many files."),
      )
    const lastGroup = layout.layouts[groups - 1]!
    const usedBeforeLast = layout.layouts
      .slice(0, -1)
      .reduce((total, group) => total + group.end - group.dataStart, 0)
    const totalBlocks =
      lastGroup.dataStart + Math.max(1, neededBlocks - usedBeforeLast)
    const groupLayouts = layout.layouts.map((group, index) =>
      index === groups - 1 ? { ...group, end: totalBlocks } : group,
    )
    let cursorGroup = 0
    let cursor = groupLayouts[0]!.dataStart
    const allocate = (count: number) => {
      const runs: Array<Run> = []
      let remaining = count
      while (remaining > 0) {
        const group = groupLayouts[cursorGroup]!
        if (cursor >= group.end) {
          cursorGroup += 1
          cursor = groupLayouts[cursorGroup]!.dataStart
          continue
        }
        const take = Math.min(remaining, group.end - cursor)
        runs.push({ start: cursor, count: take })
        cursor += take
        remaining -= take
      }
      return runs
    }
    const segments: Array<Segment> = []
    const inodes = new Uint8Array(groups * layout.inodesPerGroup * INODE_BYTES)
    const inodeView = new DataView(inodes.buffer)
    const directoriesByGroup = Array.from({ length: groups }, () => 0)
    for (const object of objects) {
      const dataRuns = allocate(object.dataBlocks)
      const mapRuns = allocate(object.mapBlocks)
      const data = blockNumbers(dataRuns)
      const map = blockNumbers(mapRuns)
      const node = object.node
      if (node.kind === "directory") {
        const encoded = encodeDirectory(
          node,
          object.parent.inode,
          object.dataBlocks,
        )
        let offset = 0
        for (const run of dataRuns) {
          segments.push({
            start: run.start,
            kind: "memory",
            bytes: encoded.subarray(
              offset * BLOCK_BYTES,
              (offset + run.count) * BLOCK_BYTES,
            ),
          })
          offset += run.count
        }
      } else {
        let offset = 0
        for (const run of dataRuns) {
          segments.push({
            start: run.start,
            kind: "file",
            count: run.count,
            file: node,
            firstBlock: offset,
          })
          offset += run.count
        }
      }
      const pointers = Array.from({ length: 15 }, () => 0)
      data.slice(0, DIRECT_POINTERS).forEach((block, index) => {
        pointers[index] = block
      })
      const mapBlocks: Array<Uint8Array> = []
      if (object.mapBlocks > 0) {
        pointers[12] = map[0]!
        mapBlocks.push(
          pointerBlock(
            data.slice(DIRECT_POINTERS, DIRECT_POINTERS + POINTERS_PER_BLOCK),
          ),
        )
      }
      if (object.mapBlocks > 1) {
        pointers[13] = map[1]!
        const children = map.slice(2)
        mapBlocks.push(pointerBlock(children))
        children.forEach((_, index) => {
          const from =
            DIRECT_POINTERS + POINTERS_PER_BLOCK + index * POINTERS_PER_BLOCK
          mapBlocks.push(
            pointerBlock(data.slice(from, from + POINTERS_PER_BLOCK)),
          )
        })
      }
      mapBlocks.forEach((bytes, index) => {
        segments.push({ start: map[index]!, kind: "memory", bytes })
      })
      const at = (node.inode - 1) * INODE_BYTES
      const isDirectory = node.kind === "directory"
      const size = isDirectory
        ? object.dataBlocks * BLOCK_BYTES
        : node.byteLength
      inodeView.setUint16(
        at,
        (isDirectory ? 0o040000 : 0o100000) | node.mode,
        true,
      )
      inodeView.setUint32(at + 0x04, size % 2 ** 32, true)
      inodeView.setUint32(at + 0x08, DISK_TIME, true)
      inodeView.setUint32(at + 0x0c, DISK_TIME, true)
      inodeView.setUint32(at + 0x10, DISK_TIME, true)
      inodeView.setUint16(
        at + 0x1a,
        isDirectory
          ? 2 +
              [...node.children.values()].filter(
                (child) => child.kind === "directory",
              ).length
          : 1,
        true,
      )
      inodeView.setUint32(
        at + 0x1c,
        (object.dataBlocks + object.mapBlocks) * (BLOCK_BYTES / 512),
        true,
      )
      pointers.forEach((pointer, index) =>
        inodeView.setUint32(at + 0x28 + index * 4, pointer, true),
      )
      inodeView.setUint32(at + 0x6c, Math.floor(size / 2 ** 32), true)
      if (isDirectory)
        directoriesByGroup[
          Math.floor((node.inode - 1) / layout.inodesPerGroup)
        ]! += 1
    }
    segments.sort((left, right) => left.start - right.start)
    const usedDataEnd = groupLayouts.map((group, index) =>
      index < cursorGroup
        ? group.end
        : index === cursorGroup
          ? cursor
          : group.dataStart,
    )
    const freeBlocks = groupLayouts.map(
      (group, index) => group.end - usedDataEnd[index]!,
    )
    const totalFreeBlocks = freeBlocks.reduce((total, free) => total + free, 0)
    const totalInodes = groups * layout.inodesPerGroup
    const usedInodeCount = (group: number) =>
      Math.max(
        0,
        Math.min(usedInodes, (group + 1) * layout.inodesPerGroup) -
          group * layout.inodesPerGroup,
      )
    const descriptors = new Uint8Array(layout.descriptorBlocks * BLOCK_BYTES)
    const descriptorView = new DataView(descriptors.buffer)
    groupLayouts.forEach((group, index) => {
      const at = index * 32
      descriptorView.setUint32(at, group.blockBitmap, true)
      descriptorView.setUint32(at + 4, group.inodeBitmap, true)
      descriptorView.setUint32(at + 8, group.inodeTable, true)
      descriptorView.setUint16(at + 12, freeBlocks[index]!, true)
      descriptorView.setUint16(
        at + 14,
        layout.inodesPerGroup - usedInodeCount(index),
        true,
      )
      descriptorView.setUint16(at + 16, directoriesByGroup[index]!, true)
    })
    const superblock = (group: number) => {
      const bytes = new Uint8Array(1024)
      const view = new DataView(bytes.buffer)
      view.setUint32(0x00, totalInodes, true)
      view.setUint32(0x04, totalBlocks, true)
      view.setUint32(0x0c, totalFreeBlocks, true)
      view.setUint32(0x10, totalInodes - usedInodes, true)
      view.setUint32(0x18, 2, true)
      view.setUint32(0x1c, 2, true)
      view.setUint32(0x20, BLOCKS_PER_GROUP, true)
      view.setUint32(0x24, BLOCKS_PER_GROUP, true)
      view.setUint32(0x28, layout.inodesPerGroup, true)
      view.setUint32(0x30, DISK_TIME, true)
      view.setUint16(0x36, 0xffff, true)
      view.setUint16(0x38, 0xef53, true)
      view.setUint16(0x3a, 1, true)
      view.setUint16(0x3c, 1, true)
      view.setUint32(0x40, DISK_TIME, true)
      view.setUint32(0x4c, 1, true)
      view.setUint32(0x54, FIRST_UNRESERVED_INODE, true)
      view.setUint16(0x58, INODE_BYTES, true)
      view.setUint16(0x5a, group, true)
      view.setUint32(0x60, 0x0002, true)
      view.setUint32(0x64, 0x0001 | 0x0002, true)
      bytes.set(input.uuid, 0x68)
      bytes.set(label, 0x78)
      view.setUint32(0x108, DISK_TIME, true)
      return bytes
    }
    const header = (index: number) => {
      const group = groupLayouts[index]!
      const bytes = new Uint8Array(
        (group.dataStart - group.start) * BLOCK_BYTES,
      )
      if (group.superblock) {
        bytes.set(superblock(index), index === 0 ? 1024 : 0)
        bytes.set(descriptors, BLOCK_BYTES)
      }
      const blockBitmapAt = (group.blockBitmap - group.start) * BLOCK_BYTES
      const usedEnd = usedDataEnd[index]! - group.start
      const groupEnd = group.end - group.start
      for (let bit = 0; bit < BLOCK_BYTES * 8; bit += 1)
        if (bit < usedEnd || bit >= groupEnd)
          bytes[blockBitmapAt + (bit >> 3)]! |= 1 << (bit & 7)
      const inodeBitmapAt = (group.inodeBitmap - group.start) * BLOCK_BYTES
      const used = usedInodeCount(index)
      for (let bit = 0; bit < BLOCK_BYTES * 8; bit += 1)
        if (bit < used || bit >= layout.inodesPerGroup)
          bytes[inodeBitmapAt + (bit >> 3)]! |= 1 << (bit & 7)
      const tableAt = (group.inodeTable - group.start) * BLOCK_BYTES
      bytes.set(
        inodes.subarray(
          index * layout.inodesPerGroup * INODE_BYTES,
          (index + 1) * layout.inodesPerGroup * INODE_BYTES,
        ),
        tableAt,
      )
      return bytes
    }
    return {
      totalBlocks,
      bytes: totalBlocks * BLOCK_BYTES,
      fileBytes,
      groups: groupLayouts.map((group, index) => ({
        start: group.start,
        dataStart: group.dataStart,
        end: group.end,
        header: () => header(index),
      })),
      segments,
    }
  })

export type ReadOnlyDiskImagePlan = Effect.Success<
  ReturnType<typeof planReadOnlyDiskImage>
>

export const writeReadOnlyDiskImage = (input: {
  readonly plan: ReadOnlyDiskImagePlan
  readonly target: string
  readonly content: ReadOnlyDiskContentReader
}) =>
  Effect.scoped(
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem
      const hashing = yield* StreamingHash
      const imageHash = yield* hashing.makeSha256
      const file = yield* fs.open(input.target, { flag: "wx", mode: 0o644 })
      let buffer = new Uint8Array(WRITE_BUFFER_BYTES)
      let filled = 0
      let written = 0
      const flush = Effect.gen(function* () {
        if (filled === 0) return
        const chunk = buffer.subarray(0, filled)
        yield* imageHash.update(chunk)
        yield* file.writeAll(chunk)
        written += filled
        buffer = new Uint8Array(WRITE_BUFFER_BYTES)
        filled = 0
      })
      const push = (bytes: Uint8Array) =>
        Effect.gen(function* () {
          let at = 0
          while (at < bytes.byteLength) {
            const take = Math.min(
              WRITE_BUFFER_BYTES - filled,
              bytes.byteLength - at,
            )
            buffer.set(bytes.subarray(at, at + take), filled)
            filled += take
            at += take
            if (filled === WRITE_BUFFER_BYTES) yield* flush
          }
        })
      const zeros = (blocks: number) =>
        Effect.gen(function* () {
          let remaining = blocks * BLOCK_BYTES
          const empty = new Uint8Array(Math.min(remaining, WRITE_BUFFER_BYTES))
          while (remaining > 0) {
            const take = Math.min(remaining, empty.byteLength)
            yield* push(empty.subarray(0, take))
            remaining -= take
          }
        })
      const fileHashes = new Map<
        FileNode,
        {
          readonly hash: Effect.Success<typeof hashing.makeSha256>
          read: number
        }
      >()
      const fileData = (segment: Extract<Segment, { kind: "file" }>) =>
        Effect.gen(function* () {
          const node = segment.file
          let state = fileHashes.get(node)
          if (state === undefined) {
            state = { hash: yield* hashing.makeSha256, read: 0 }
            fileHashes.set(node, state)
          }
          const from = segment.firstBlock * BLOCK_BYTES
          const until = Math.min(
            node.byteLength,
            (segment.firstBlock + segment.count) * BLOCK_BYTES,
          )
          if (state.read !== from)
            yield* Effect.fail(
              imageError(`The disk read ${node.name} out of order.`),
            )
          let offset = from
          while (offset < until) {
            const window = yield* input.content({
              contentDigest: node.contentDigest,
              offset,
              maxBytes: Math.min(CONTENT_WINDOW_BYTES, until - offset),
            })
            if (window.byteLength === 0 || offset + window.byteLength > until)
              yield* Effect.fail(
                imageError(
                  `The content of ${node.name} did not supply its declared bytes.`,
                ),
              )
            yield* state.hash.update(window)
            yield* push(window)
            offset += window.byteLength
          }
          state.read = until
          const padding = segment.count * BLOCK_BYTES - (until - from)
          if (padding > 0) yield* push(new Uint8Array(padding))
          if (until === node.byteLength) {
            const digest = `sha256:${Hex.encode(yield* state.hash.finalize)}`
            if (digest !== node.contentDigest)
              yield* Effect.fail(
                imageError(
                  `The content of ${node.name} does not match its digest ${node.contentDigest}.`,
                ),
              )
          }
        })
      let segmentIndex = 0
      for (const group of input.plan.groups) {
        yield* push(group.header())
        let at = group.dataStart
        while (
          at < group.end &&
          input.plan.segments[segmentIndex]?.start === at
        ) {
          const segment = input.plan.segments[segmentIndex]!
          segmentIndex += 1
          if (segment.kind === "memory") {
            yield* push(segment.bytes)
            at += segment.bytes.byteLength / BLOCK_BYTES
          } else {
            yield* fileData(segment)
            at += segment.count
          }
        }
        if (at !== group.end) yield* zeros(group.end - at)
      }
      yield* flush
      yield* file.sync
      if (
        written !== input.plan.bytes ||
        segmentIndex !== input.plan.segments.length
      )
        return yield* Effect.fail(
          imageError("The disk was not written to its planned size."),
        )
      return {
        sha256: `sha256:${Hex.encode(yield* imageHash.finalize)}`,
        bytes: written,
      }
    }),
  )
