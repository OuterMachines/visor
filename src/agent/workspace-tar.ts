export const WORKSPACE_TAR_BLOCK_BYTES = 512
export const WORKSPACE_TAR_DIGEST_RECORD = "VISOR.sha256"
export const WORKSPACE_TAR_SIZE_RECORD = "VISOR.size"
export const WORKSPACE_TAR_REMOVED_TYPEFLAG = "R"
export const WORKSPACE_TAR_BASE_RECORD = "VISOR.base"
export const WORKSPACE_TAR_STORE_RECORD = "VISOR.store"
export const WORKSPACE_TAR_KEEP_RECORD = "VISOR.keep"
export const WORKSPACE_TAR_STORED_TYPEFLAG = "O"
export const WORKSPACE_TAR_STORED_LIST_BYTES = 524_288
export const WORKSPACE_TAR_IMAGE_TYPEFLAG = "I"
const WORKSPACE_TAR_EXTENDED_HEADER_BYTES = 1_048_576

export type WorkspaceTarStoredFile = {
  readonly path: string
  readonly mode: number
  readonly byteLength: number
  readonly contentDigest: string
}

export type WorkspaceTarEntry =
  | { readonly kind: "directory"; readonly path: string; readonly mode: number }
  | {
      readonly kind: "file"
      readonly path: string
      readonly mode: number
      readonly byteLength: number
      readonly contentDigest: string
    }
  | { readonly kind: "symlink"; readonly path: string; readonly target: string }

export type WorkspaceTarHeader =
  | { readonly kind: "directory"; readonly path: string; readonly mode: number }
  | {
      readonly kind: "file"
      readonly path: string
      readonly mode: number
      readonly contentBytes: number
      readonly rememberedDigest: string | null
      readonly rememberedBytes: number | null
    }
  | { readonly kind: "symlink"; readonly path: string; readonly target: string }
  | { readonly kind: "removed"; readonly path: string }

export type WorkspaceTarEvent =
  | { readonly kind: "header"; readonly header: WorkspaceTarHeader }
  | { readonly kind: "content"; readonly bytes: Uint8Array }
  | { readonly kind: "entry_end" }
  | { readonly kind: "end" }
  | { readonly kind: "invalid"; readonly message: string }

const encoder = new TextEncoder()
const decoder = new TextDecoder("utf-8", { fatal: true })

const paxRecord = (key: string, value: string) => {
  const body = ` ${key}=${value}\n`
  const bodyBytes = encoder.encode(body).byteLength
  let length = bodyBytes + 1
  while (String(length).length + bodyBytes !== length)
    length = String(length).length + bodyBytes
  return `${String(length)}${body}`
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
    `${value.toString(8).padStart(size - 1, "0")}\u0000`,
  )
}

const ustarHeader = (input: {
  readonly typeflag: string
  readonly mode: number
  readonly size: number
}) => {
  const block = new Uint8Array(WORKSPACE_TAR_BLOCK_BYTES)
  writeText(block, 0, 100, "visor-entry")
  writeOctal(block, 100, 8, input.mode)
  writeOctal(block, 108, 8, 0)
  writeOctal(block, 116, 8, 0)
  writeOctal(block, 124, 12, input.size)
  writeOctal(block, 136, 12, 0)
  block.fill(0x20, 148, 156)
  writeText(block, 156, 1, input.typeflag)
  writeText(block, 257, 6, "ustar\u0000")
  writeText(block, 263, 2, "00")
  let checksum = 0
  for (const byte of block) checksum += byte
  writeText(block, 148, 8, `${checksum.toString(8).padStart(6, "0")}\u0000 `)
  return block
}

const padded = (bytes: number) =>
  (WORKSPACE_TAR_BLOCK_BYTES - (bytes % WORKSPACE_TAR_BLOCK_BYTES)) %
  WORKSPACE_TAR_BLOCK_BYTES

export const workspaceTarPadding = (bytes: number) =>
  new Uint8Array(padded(bytes))

export const workspaceTarEnd = () =>
  new Uint8Array(WORKSPACE_TAR_BLOCK_BYTES * 2)

export type WorkspaceTarChange =
  | WorkspaceTarEntry
  | { readonly kind: "removed"; readonly path: string }

export const workspaceTarBase = (entry: WorkspaceTarEntry | undefined) =>
  entry === undefined
    ? "absent"
    : entry.kind === "directory"
      ? "directory"
      : entry.kind === "symlink"
        ? `symlink:${entry.target}`
        : `file:${entry.contentDigest}:${entry.mode.toString(8)}`

const extendedHeader = (records: string) => {
  const pax = encoder.encode(records)
  const extended = ustarHeader({
    typeflag: "x",
    mode: 0o644,
    size: pax.byteLength,
  })
  const bytes = new Uint8Array(
    WORKSPACE_TAR_BLOCK_BYTES + pax.byteLength + padded(pax.byteLength),
  )
  bytes.set(extended, 0)
  bytes.set(pax, WORKSPACE_TAR_BLOCK_BYTES)
  return bytes
}

export const workspaceTarStoredLine = (file: WorkspaceTarStoredFile) =>
  encoder.encode(
    `${file.mode.toString(8)} ${file.contentDigest.slice(7)} ${String(file.byteLength)} ${file.path}\u0000`,
  )

export const encodeWorkspaceTarStoredList = (
  store: string,
  lines: ReadonlyArray<Uint8Array>,
) => {
  const size = lines.reduce((total, line) => total + line.byteLength, 0)
  const extended = extendedHeader(
    [
      paxRecord("path", "visor-stored"),
      paxRecord("size", String(size)),
      paxRecord(WORKSPACE_TAR_STORE_RECORD, store),
    ].join(""),
  )
  const header = ustarHeader({
    typeflag: WORKSPACE_TAR_STORED_TYPEFLAG,
    mode: 0o600,
    size: 0,
  })
  const bytes = new Uint8Array(
    extended.byteLength + WORKSPACE_TAR_BLOCK_BYTES + size + padded(size),
  )
  bytes.set(extended, 0)
  bytes.set(header, extended.byteLength)
  let offset = extended.byteLength + WORKSPACE_TAR_BLOCK_BYTES
  for (const line of lines) {
    bytes.set(line, offset)
    offset += line.byteLength
  }
  return bytes
}

export const encodeWorkspaceTarImageList = (
  lines: ReadonlyArray<Uint8Array>,
) => {
  const size = lines.reduce((total, line) => total + line.byteLength, 0)
  const extended = extendedHeader(
    [paxRecord("path", "visor-image"), paxRecord("size", String(size))].join(
      "",
    ),
  )
  const header = ustarHeader({
    typeflag: WORKSPACE_TAR_IMAGE_TYPEFLAG,
    mode: 0o600,
    size: 0,
  })
  const bytes = new Uint8Array(
    extended.byteLength + WORKSPACE_TAR_BLOCK_BYTES + size + padded(size),
  )
  bytes.set(extended, 0)
  bytes.set(header, extended.byteLength)
  let offset = extended.byteLength + WORKSPACE_TAR_BLOCK_BYTES
  for (const line of lines) {
    bytes.set(line, offset)
    offset += line.byteLength
  }
  return bytes
}

export const encodeWorkspaceTarHeader = (
  entry: WorkspaceTarChange,
  base?: string,
  store?: string,
  keep?: boolean,
) => {
  const records = [
    paxRecord(
      "path",
      entry.kind === "directory" ? `${entry.path}/` : entry.path,
    ),
    ...(base === undefined ? [] : [paxRecord(WORKSPACE_TAR_BASE_RECORD, base)]),
    ...(entry.kind === "file"
      ? [
          paxRecord("size", String(entry.byteLength)),
          paxRecord(WORKSPACE_TAR_DIGEST_RECORD, entry.contentDigest),
          ...(store === undefined
            ? []
            : [paxRecord(WORKSPACE_TAR_STORE_RECORD, store)]),
          ...(keep === true ? [paxRecord(WORKSPACE_TAR_KEEP_RECORD, "1")] : []),
        ]
      : []),
    ...(entry.kind === "symlink" ? [paxRecord("linkpath", entry.target)] : []),
  ].join("")
  const pax = encoder.encode(records)
  const header = ustarHeader({
    typeflag:
      entry.kind === "directory"
        ? "5"
        : entry.kind === "symlink"
          ? "2"
          : entry.kind === "removed"
            ? WORKSPACE_TAR_REMOVED_TYPEFLAG
            : "0",
    mode:
      entry.kind === "symlink" || entry.kind === "removed" ? 0o777 : entry.mode,
    size: 0,
  })
  const extended = ustarHeader({
    typeflag: "x",
    mode: 0o644,
    size: pax.byteLength,
  })
  const bytes = new Uint8Array(
    WORKSPACE_TAR_BLOCK_BYTES +
      pax.byteLength +
      padded(pax.byteLength) +
      WORKSPACE_TAR_BLOCK_BYTES,
  )
  bytes.set(extended, 0)
  bytes.set(pax, WORKSPACE_TAR_BLOCK_BYTES)
  bytes.set(header, bytes.byteLength - WORKSPACE_TAR_BLOCK_BYTES)
  return bytes
}

const cString = (block: Uint8Array, offset: number, size: number) => {
  const field = block.subarray(offset, offset + size)
  const end = field.indexOf(0)
  return decoder.decode(end === -1 ? field : field.subarray(0, end))
}

const octal = (block: Uint8Array, offset: number, size: number) => {
  const text = cString(block, offset, size).replaceAll(" ", "")
  if (!/^[0-7]*$/u.test(text)) return null
  const value = text === "" ? 0 : Number.parseInt(text, 8)
  return Number.isSafeInteger(value) ? value : null
}

const parsePaxRecords = (bytes: Uint8Array) => {
  const records = new Map<string, string>()
  let offset = 0
  while (offset < bytes.byteLength) {
    const space = bytes.indexOf(0x20, offset)
    if (space === -1) return null
    const length = Number(decoder.decode(bytes.subarray(offset, space)))
    if (!Number.isSafeInteger(length) || length <= 0) return null
    const record = bytes.subarray(space + 1, offset + length)
    if (record.at(-1) !== 0x0a) return null
    const text = decoder.decode(record.subarray(0, record.byteLength - 1))
    const separator = text.indexOf("=")
    if (separator <= 0) return null
    records.set(text.slice(0, separator), text.slice(separator + 1))
    offset += length
  }
  return records
}

export const makeWorkspaceTarDecoder = () => {
  let pending = new Uint8Array(0)
  let state:
    | { readonly mode: "header" }
    | { readonly mode: "pax"; remaining: number; readonly chunks: Uint8Array[] }
    | { readonly mode: "content"; remaining: number; padding: number }
    | { readonly mode: "skip"; remaining: number }
    | { readonly mode: "done" } = { mode: "header" }
  let pax: Map<string, string> | null = null
  let paxBytes = 0
  const invalid = (message: string): WorkspaceTarEvent => {
    state = { mode: "done" }
    return { kind: "invalid", message }
  }
  const header = (block: Uint8Array): WorkspaceTarEvent | null => {
    if (block.every((byte) => byte === 0)) {
      state = { mode: "done" }
      return { kind: "end" }
    }
    let checksum = 0
    for (const [index, byte] of block.entries())
      checksum += index >= 148 && index < 156 ? 0x20 : byte
    if (octal(block, 148, 8) !== checksum)
      return invalid("Workspace archive header checksum does not match.")
    if (cString(block, 257, 6) !== "ustar")
      return invalid("Workspace archive header is not ustar.")
    const typeflag = String.fromCharCode(block[156]!)
    const size = octal(block, 124, 12)
    const mode = octal(block, 100, 8)
    if (size === null || mode === null)
      return invalid("Workspace archive header has an invalid number.")
    if (typeflag === "x") {
      if (size > WORKSPACE_TAR_EXTENDED_HEADER_BYTES)
        return invalid(
          `Workspace archive extended header is larger than ${String(WORKSPACE_TAR_EXTENDED_HEADER_BYTES)} bytes.`,
        )
      state = { mode: "pax", remaining: size + padded(size), chunks: [] }
      paxBytes = size
      return null
    }
    const records = pax ?? new Map<string, string>()
    pax = null
    const prefix = cString(block, 345, 155)
    const name = cString(block, 0, 100)
    const path = (
      records.get("path") ?? (prefix === "" ? name : `${prefix}/${name}`)
    ).replace(/\/$/u, "")
    const declared = records.has("size") ? Number(records.get("size")) : size
    if (!Number.isSafeInteger(declared) || declared < 0)
      return invalid("Workspace archive entry has an invalid size.")
    if (typeflag === "5") {
      state = { mode: "skip", remaining: declared + padded(declared) }
      return {
        kind: "header",
        header: { kind: "directory", path, mode: mode & 0o777 },
      }
    }
    if (typeflag === "2") {
      state = { mode: "skip", remaining: declared + padded(declared) }
      return {
        kind: "header",
        header: {
          kind: "symlink",
          path,
          target: records.get("linkpath") ?? cString(block, 157, 100),
        },
      }
    }
    if (typeflag === WORKSPACE_TAR_REMOVED_TYPEFLAG) {
      if (declared !== 0)
        return invalid("Workspace archive removal carries content.")
      state = { mode: "header" }
      return { kind: "header", header: { kind: "removed", path } }
    }
    if (typeflag === "0" || typeflag === "\u0000") {
      const rememberedBytes = records.has(WORKSPACE_TAR_SIZE_RECORD)
        ? Number(records.get(WORKSPACE_TAR_SIZE_RECORD))
        : null
      if (
        rememberedBytes !== null &&
        (!Number.isSafeInteger(rememberedBytes) ||
          rememberedBytes < 0 ||
          declared !== 0)
      )
        return invalid(
          "Workspace archive remembered entry carries content or an invalid size.",
        )
      state =
        declared === 0
          ? { mode: "header" }
          : { mode: "content", remaining: declared, padding: padded(declared) }
      return {
        kind: "header",
        header: {
          kind: "file",
          path,
          mode: mode & 0o777,
          contentBytes: declared,
          rememberedDigest: records.get(WORKSPACE_TAR_DIGEST_RECORD) ?? null,
          rememberedBytes,
        },
      }
    }
    return invalid(
      `Workspace archive entry type ${JSON.stringify(typeflag)} is not supported.`,
    )
  }
  const push = (bytes: Uint8Array): ReadonlyArray<WorkspaceTarEvent> => {
    const events: WorkspaceTarEvent[] = []
    let input = bytes
    if (pending.byteLength > 0) {
      const joined = new Uint8Array(pending.byteLength + bytes.byteLength)
      joined.set(pending, 0)
      joined.set(bytes, pending.byteLength)
      input = joined
      pending = new Uint8Array(0)
    }
    let offset = 0
    while (offset < input.byteLength) {
      if (state.mode === "done") {
        if (input.subarray(offset).some((byte) => byte !== 0))
          events.push(invalid("Workspace archive continues past its end."))
        return events
      }
      if (state.mode === "content") {
        if (state.remaining > 0) {
          const take = Math.min(state.remaining, input.byteLength - offset)
          events.push({
            kind: "content",
            bytes: input.slice(offset, offset + take),
          })
          state.remaining -= take
          offset += take
          continue
        }
        const skip = Math.min(state.padding, input.byteLength - offset)
        state.padding -= skip
        offset += skip
        if (state.padding === 0) {
          events.push({ kind: "entry_end" })
          state = { mode: "header" }
        }
        continue
      }
      if (state.mode === "skip") {
        const skip = Math.min(state.remaining, input.byteLength - offset)
        state.remaining -= skip
        offset += skip
        if (state.remaining === 0) state = { mode: "header" }
        continue
      }
      if (state.mode === "pax") {
        const take = Math.min(state.remaining, input.byteLength - offset)
        state.chunks.push(input.slice(offset, offset + take))
        state.remaining -= take
        offset += take
        if (state.remaining === 0) {
          const joined = new Uint8Array(
            state.chunks.reduce((total, chunk) => total + chunk.byteLength, 0),
          )
          let at = 0
          for (const chunk of state.chunks) {
            joined.set(chunk, at)
            at += chunk.byteLength
          }
          const records = parsePaxRecords(joined.subarray(0, paxBytes))
          if (records === null) {
            events.push(
              invalid("Workspace archive extended header is malformed."),
            )
            return events
          }
          pax = records
          state = { mode: "header" }
        }
        continue
      }
      if (input.byteLength - offset < WORKSPACE_TAR_BLOCK_BYTES) {
        pending = input.slice(offset)
        return events
      }
      const block = input.subarray(offset, offset + WORKSPACE_TAR_BLOCK_BYTES)
      offset += WORKSPACE_TAR_BLOCK_BYTES
      const event = header(block)
      if (event !== null) {
        events.push(event)
        if (event.kind === "invalid") return events
        if (
          event.kind === "header" &&
          event.header.kind === "file" &&
          event.header.contentBytes === 0
        )
          events.push({ kind: "entry_end" })
      }
    }
    return events
  }
  return {
    push,
    complete: () => state.mode === "done" && pending.byteLength === 0,
  }
}
