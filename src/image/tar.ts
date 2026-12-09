import { IMAGE_LIMITS, type ImageLimitName } from "#visor/image/limits"

export const TAR_BLOCK_BYTES = 512
const LINUX_PATH_BYTES = 4_096
const USTAR_NAME_BYTES = 100
const USTAR_OCTAL_LIMIT = 0o7777777
const USTAR_SIZE_LIMIT = 0o77777777777

export type TarEntryKind =
  | "file"
  | "hardlink"
  | "symlink"
  | "directory"
  | "fifo"
  | "device"

export type TarXattr = readonly [name: string, value: Uint8Array]

export type TarHeader = {
  readonly path: string
  readonly kind: TarEntryKind
  readonly mode: number
  readonly uid: number
  readonly gid: number
  readonly mtime: number
  readonly size: number
  readonly linkTarget: string
  readonly xattrs: ReadonlyArray<TarXattr>
}

export type TarEvent =
  | { readonly kind: "header"; readonly header: TarHeader }
  | { readonly kind: "data"; readonly bytes: Uint8Array }
  | { readonly kind: "entry_end" }
  | { readonly kind: "end" }
  | {
      readonly kind: "invalid"
      readonly message: string
      readonly limit?: ImageLimitName
    }

type PaxValues = {
  path?: string
  linkpath?: string
  size?: number
  uid?: number
  gid?: number
  mtime?: number
  xattrs: Array<TarXattr>
  xattrBytes: number
}

type TarProblem = { readonly message: string; readonly limit?: ImageLimitName }

const encoder = new TextEncoder()
const decoder = new TextDecoder("utf-8")

const field = (block: Uint8Array, offset: number, size: number) => {
  const slice = block.subarray(offset, offset + size)
  const end = slice.indexOf(0)
  return decoder.decode(end === -1 ? slice : slice.subarray(0, end))
}

const numberField = (block: Uint8Array, offset: number, size: number) => {
  const slice = block.subarray(offset, offset + size)
  const first = slice[0] ?? 0
  if ((first & 0x80) !== 0) {
    if ((first & 0x40) !== 0) return Number.NaN
    let value = first & 0x3f
    for (const byte of slice.subarray(1)) value = value * 256 + byte
    return Number.isSafeInteger(value) ? value : Number.NaN
  }
  const text = field(block, offset, size).replaceAll(" ", "")
  if (text.length === 0) return 0
  return /^[0-7]+$/u.test(text) ? Number.parseInt(text, 8) : Number.NaN
}

const checksumMatches = (block: Uint8Array) => {
  const recorded = numberField(block, 148, 8)
  let unsigned = 0
  let signed = 0
  for (let index = 0; index < TAR_BLOCK_BYTES; index += 1) {
    const byte = index >= 148 && index < 156 ? 0x20 : (block[index] ?? 0)
    unsigned += byte
    signed += byte > 127 ? byte - 256 : byte
  }
  return recorded === unsigned || recorded === signed
}

const isZeroBlock = (block: Uint8Array) => block.every((byte) => byte === 0)

const parsePax = (
  body: Uint8Array,
  into: PaxValues,
): TarProblem | undefined => {
  let offset = 0
  while (offset < body.length) {
    const space = body.indexOf(0x20, offset)
    if (space === -1) return { message: "a pax record has no length" }
    const length = Number.parseInt(
      decoder.decode(body.subarray(offset, space)),
      10,
    )
    if (!Number.isSafeInteger(length) || length <= 0)
      return { message: "a pax record has no length" }
    const record = body.subarray(space + 1, offset + length - 1)
    const equals = record.indexOf(0x3d)
    if (equals === -1 || body[offset + length - 1] !== 0x0a)
      return { message: "a pax record is malformed" }
    const key = decoder.decode(record.subarray(0, equals))
    const raw = record.subarray(equals + 1)
    const value = decoder.decode(raw)
    if (key === "path") into.path = value
    else if (key === "linkpath") into.linkpath = value
    else if (key === "size") into.size = Number(value)
    else if (key === "uid") into.uid = Number(value)
    else if (key === "gid") into.gid = Number(value)
    else if (key === "mtime") into.mtime = Math.floor(Number(value))
    else if (key.startsWith("SCHILY.xattr.")) {
      const xattrName = key.slice("SCHILY.xattr.".length)
      into.xattrBytes += encoder.encode(xattrName).length + raw.length
      if (into.xattrBytes > IMAGE_LIMITS.entryXattrBytes.value)
        return {
          message: `a tar entry carries more than ${String(IMAGE_LIMITS.entryXattrBytes.value)} bytes of extended attributes`,
          limit: "entryXattrBytes",
        }
      into.xattrs.push([xattrName, raw.slice()])
    } else if (key.startsWith("GNU.sparse."))
      return { message: "sparse files are not supported" }
    offset += length
  }
  return undefined
}

const KIND_BY_TYPEFLAG = new Map<string, TarEntryKind>([
  ["0", "file"],
  ["", "file"],
  ["7", "file"],
  ["1", "hardlink"],
  ["2", "symlink"],
  ["3", "device"],
  ["4", "device"],
  ["5", "directory"],
  ["6", "fifo"],
])

export const makeTarParser = () => {
  let pending = new Uint8Array(0)
  let state:
    | { readonly kind: "header" }
    | {
        readonly kind: "data"
        remaining: number
        readonly padding: number
      }
    | {
        readonly kind: "meta"
        readonly typeflag: string
        readonly size: number
        readonly padding: number
        readonly parts: Array<Uint8Array>
        received: number
      }
    | { readonly kind: "skip"; remaining: number }
    | { readonly kind: "done" } = { kind: "header" }
  let local: PaxValues = { xattrs: [], xattrBytes: 0 }
  let longName: string | undefined
  let longLink: string | undefined
  let zeroBlocks = 0

  const take = (chunk: Uint8Array, count: number) => {
    if (pending.length === 0 && chunk.length >= count)
      return { taken: chunk.subarray(0, count), rest: chunk.subarray(count) }
    const need = count - pending.length
    const joined = new Uint8Array(pending.length + Math.min(need, chunk.length))
    joined.set(pending)
    joined.set(chunk.subarray(0, need), pending.length)
    if (joined.length < count) {
      pending = joined
      return { taken: undefined, rest: new Uint8Array(0) }
    }
    pending = new Uint8Array(0)
    return { taken: joined, rest: chunk.subarray(need) }
  }

  const header = (block: Uint8Array): TarEvent | undefined => {
    if (isZeroBlock(block)) {
      zeroBlocks += 1
      if (zeroBlocks >= 2) {
        state = { kind: "done" }
        return { kind: "end" }
      }
      return undefined
    }
    zeroBlocks = 0
    if (!checksumMatches(block))
      return { kind: "invalid", message: "a tar header's checksum is wrong" }
    const typeflag = field(block, 156, 1)
    const size = numberField(block, 124, 12)
    if (!Number.isSafeInteger(size) || size < 0)
      return { kind: "invalid", message: "a tar header's size is unreadable" }
    const padding =
      (TAR_BLOCK_BYTES - (size % TAR_BLOCK_BYTES)) % TAR_BLOCK_BYTES
    if (
      typeflag === "x" ||
      typeflag === "g" ||
      typeflag === "L" ||
      typeflag === "K"
    ) {
      if (size > IMAGE_LIMITS.extendedHeaderBytes.value)
        return {
          kind: "invalid",
          message: `a tar extended header holds ${String(size)} bytes`,
          limit: "extendedHeaderBytes",
        }
      state = { kind: "meta", typeflag, size, padding, parts: [], received: 0 }
      return undefined
    }
    const magic = field(block, 257, 6)
    const prefix = magic.startsWith("ustar") ? field(block, 345, 155) : ""
    const name = field(block, 0, USTAR_NAME_BYTES)
    const pathName =
      longName ?? local.path ?? (prefix.length > 0 ? `${prefix}/${name}` : name)
    const linkTarget = longLink ?? local.linkpath ?? field(block, 157, 100)
    if (
      encoder.encode(pathName).length > LINUX_PATH_BYTES ||
      encoder.encode(linkTarget).length > LINUX_PATH_BYTES
    )
      return {
        kind: "invalid",
        message: `an entry names a path or link longer than Linux's ${String(LINUX_PATH_BYTES)} bytes`,
      }
    const declaredKind = KIND_BY_TYPEFLAG.get(typeflag)
    if (declaredKind === undefined)
      return {
        kind: "invalid",
        message: `${pathName} has the tar type ${JSON.stringify(typeflag)}, which visor does not read`,
      }
    const kind =
      declaredKind === "file" && pathName.endsWith("/")
        ? "directory"
        : declaredKind
    const entrySize = local.size ?? size
    const parsed: TarHeader = {
      path: pathName,
      kind,
      mode: numberField(block, 100, 8) & 0o7777,
      uid: local.uid ?? numberField(block, 108, 8),
      gid: local.gid ?? numberField(block, 116, 8),
      mtime: local.mtime ?? numberField(block, 136, 12),
      size: kind === "file" ? entrySize : 0,
      linkTarget,
      xattrs: local.xattrs,
    }
    local = { xattrs: [], xattrBytes: 0 }
    longName = undefined
    longLink = undefined
    if (
      [parsed.uid, parsed.gid, parsed.mtime, entrySize].some(
        (value) => !Number.isSafeInteger(value) || value < 0,
      )
    )
      return {
        kind: "invalid",
        message: `${pathName} has an unreadable owner, time or size`,
      }
    const dataBytes = kind === "file" ? entrySize : 0
    state = {
      kind: "data",
      remaining: dataBytes,
      padding:
        (TAR_BLOCK_BYTES - (dataBytes % TAR_BLOCK_BYTES)) % TAR_BLOCK_BYTES,
    }
    return { kind: "header", header: parsed }
  }

  const finishMeta = (meta: {
    readonly typeflag: string
    readonly parts: ReadonlyArray<Uint8Array>
    readonly size: number
  }): TarEvent | undefined => {
    const body = new Uint8Array(meta.size)
    let offset = 0
    for (const part of meta.parts) {
      body.set(part, offset)
      offset += part.length
    }
    if (meta.typeflag === "L") longName = field(body, 0, body.length)
    else if (meta.typeflag === "K") longLink = field(body, 0, body.length)
    else {
      const problem = parsePax(
        body,
        meta.typeflag === "g" ? { xattrs: [], xattrBytes: 0 } : local,
      )
      if (problem !== undefined) return { kind: "invalid", ...problem }
    }
    return undefined
  }

  const push = (input: Uint8Array): ReadonlyArray<TarEvent> => {
    const events: Array<TarEvent> = []
    let chunk = input
    for (;;) {
      if (state.kind === "done") return events
      if (state.kind === "header") {
        if (chunk.length === 0) return events
        const { taken, rest } = take(chunk, TAR_BLOCK_BYTES)
        chunk = rest
        if (taken === undefined) return events
        const event = header(taken)
        if (event !== undefined) events.push(event)
        if (event?.kind === "invalid" || event?.kind === "end") return events
        continue
      }
      if (state.kind === "data") {
        if (state.remaining > 0) {
          const count = Math.min(state.remaining, chunk.length)
          if (count === 0) return events
          events.push({ kind: "data", bytes: chunk.subarray(0, count) })
          state.remaining -= count
          chunk = chunk.subarray(count)
          if (state.remaining > 0) return events
        }
        events.push({ kind: "entry_end" })
        state = { kind: "skip", remaining: state.padding }
        continue
      }
      if (state.kind === "meta") {
        const count = Math.min(state.size - state.received, chunk.length)
        if (count > 0) {
          state.parts.push(chunk.slice(0, count))
          state.received += count
          chunk = chunk.subarray(count)
        }
        if (state.received < state.size) return events
        const event = finishMeta(state)
        if (event !== undefined) {
          events.push(event)
          return events
        }
        state = { kind: "skip", remaining: state.padding }
        continue
      }
      const count = Math.min(state.remaining, chunk.length)
      state.remaining -= count
      chunk = chunk.subarray(count)
      if (state.remaining > 0) return events
      state = { kind: "header" }
    }
  }

  const finish = (): TarEvent =>
    state.kind === "done" || (state.kind === "header" && pending.length === 0)
      ? { kind: "end" }
      : { kind: "invalid", message: "the tar stream ends inside an entry" }

  return { push, finish }
}

const writeText = (
  block: Uint8Array,
  offset: number,
  size: number,
  text: string,
) => {
  block.set(encoder.encode(text).subarray(0, size), offset)
}

const writeOctal = (
  block: Uint8Array,
  offset: number,
  size: number,
  value: number,
) => {
  writeText(
    block,
    offset,
    size,
    `${value.toString(8).padStart(size - 1, "0")}\0`,
  )
}

const paxRecord = (key: string, value: Uint8Array) => {
  const keyBytes = encoder.encode(key)
  const bodyBytes = keyBytes.length + value.length + 3
  let length = bodyBytes + 1
  while (String(length).length + bodyBytes !== length)
    length = String(length).length + bodyBytes
  const record = new Uint8Array(length)
  let offset = 0
  for (const part of [
    encoder.encode(`${String(length)} `),
    keyBytes,
    encoder.encode("="),
    value,
    encoder.encode("\n"),
  ]) {
    record.set(part, offset)
    offset += part.length
  }
  return record
}

const TYPEFLAG_BY_KIND = {
  file: "0",
  hardlink: "1",
  symlink: "2",
  device: "3",
  directory: "5",
  fifo: "6",
} as const satisfies Readonly<Record<TarEntryKind, string>>

const ustarBlock = (input: {
  readonly name: string
  readonly typeflag: string
  readonly mode: number
  readonly uid: number
  readonly gid: number
  readonly mtime: number
  readonly size: number
  readonly linkTarget: string
}) => {
  const block = new Uint8Array(TAR_BLOCK_BYTES)
  writeText(block, 0, USTAR_NAME_BYTES, input.name)
  writeOctal(block, 100, 8, input.mode)
  writeOctal(block, 108, 8, Math.min(input.uid, USTAR_OCTAL_LIMIT))
  writeOctal(block, 116, 8, Math.min(input.gid, USTAR_OCTAL_LIMIT))
  writeOctal(block, 124, 12, Math.min(input.size, USTAR_SIZE_LIMIT))
  writeOctal(block, 136, 12, Math.min(input.mtime, USTAR_SIZE_LIMIT))
  block.fill(0x20, 148, 156)
  writeText(block, 156, 1, input.typeflag)
  writeText(block, 157, 100, input.linkTarget)
  writeText(block, 257, 6, "ustar\0")
  writeText(block, 263, 2, "00")
  let sum = 0
  for (const byte of block) sum += byte
  writeText(block, 148, 8, `${sum.toString(8).padStart(6, "0")}\0 `)
  return block
}

const fitsUstarText = (text: string, limit: number) =>
  /^[\x20-\x7e]*$/u.test(text) && text.length < limit

export const encodeTarHeader = (header: TarHeader) => {
  const records: Array<Uint8Array> = []
  if (!fitsUstarText(header.path, USTAR_NAME_BYTES))
    records.push(paxRecord("path", encoder.encode(header.path)))
  if (!fitsUstarText(header.linkTarget, 100))
    records.push(paxRecord("linkpath", encoder.encode(header.linkTarget)))
  if (header.size > USTAR_SIZE_LIMIT)
    records.push(paxRecord("size", encoder.encode(String(header.size))))
  if (header.uid > USTAR_OCTAL_LIMIT)
    records.push(paxRecord("uid", encoder.encode(String(header.uid))))
  if (header.gid > USTAR_OCTAL_LIMIT)
    records.push(paxRecord("gid", encoder.encode(String(header.gid))))
  if (header.mtime > USTAR_SIZE_LIMIT)
    records.push(paxRecord("mtime", encoder.encode(String(header.mtime))))
  for (const [name, value] of header.xattrs)
    records.push(paxRecord(`SCHILY.xattr.${name}`, value))
  const main = ustarBlock({
    name: fitsUstarText(header.path, USTAR_NAME_BYTES)
      ? header.path
      : "visor-long-name",
    typeflag: TYPEFLAG_BY_KIND[header.kind],
    mode: header.mode,
    uid: header.uid,
    gid: header.gid,
    mtime: header.mtime,
    size: header.size,
    linkTarget: fitsUstarText(header.linkTarget, 100) ? header.linkTarget : "",
  })
  if (records.length === 0) return main
  const bodyLength = records.reduce((total, record) => total + record.length, 0)
  const paxHeader = ustarBlock({
    name: "visor-pax-header",
    typeflag: "x",
    mode: 0o644,
    uid: 0,
    gid: 0,
    mtime: 0,
    size: bodyLength,
    linkTarget: "",
  })
  const padded = bodyLength + tarPaddingBytes(bodyLength)
  const out = new Uint8Array(TAR_BLOCK_BYTES + padded + TAR_BLOCK_BYTES)
  out.set(paxHeader, 0)
  let offset = TAR_BLOCK_BYTES
  for (const record of records) {
    out.set(record, offset)
    offset += record.length
  }
  out.set(main, TAR_BLOCK_BYTES + padded)
  return out
}

export const tarPaddingBytes = (size: number) =>
  (TAR_BLOCK_BYTES - (size % TAR_BLOCK_BYTES)) % TAR_BLOCK_BYTES

export const tarEnd = () => new Uint8Array(TAR_BLOCK_BYTES * 2)
