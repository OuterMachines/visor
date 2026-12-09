import { availableVolumeBytes } from "#visor/shared/volume"
import { StreamingHash, type Sha256Hasher } from "#visor/shared/streaming-hash"
import { randomUUIDv4, sha256, sha256Digest } from "#visor/shared/crypto"
import {
  Clock,
  Deferred,
  Effect,
  Exit,
  Fiber,
  Option,
  Schema,
  Scope,
  Semaphore,
  type Types,
} from "effect"
import { FileSystem, type File } from "effect/FileSystem"
import { Path } from "effect/Path"
import {
  EXEC_WORKSPACE_PROTOCOL_VERSION,
  type ExecFenceMetadata,
} from "#visor/agent/protocol"
import {
  EXEC_WORKSPACE_MAX_BATCH_CHUNKS,
  ExecWorkspaceEntrySchema,
  ExecWorkspaceExtractBatchSchema,
  ExecWorkspacePathSchema,
  ExecWorkspaceProtocolError,
  ExecWorkspaceRequestSchema,
  ExecWorkspaceStorageInsufficient,
  execWorkspaceStreamChunkBytes,
  requireExecWorkspaceResponse,
  type ExecWorkspaceExtractBatch,
  type ExecWorkspaceOpenFailureReason,
  type ExecWorkspaceRequest,
  type ExecWorkspaceResponse,
} from "#visor/agent/workspace"
import {
  encodeWorkspaceTarHeader,
  encodeWorkspaceTarImageList,
  encodeWorkspaceTarStoredList,
  makeWorkspaceTarDecoder,
  WORKSPACE_TAR_STORED_LIST_BYTES,
  workspaceTarBase,
  workspaceTarEnd,
  workspaceTarPadding,
  workspaceTarStoredLine,
} from "#visor/agent/workspace-tar"
import * as Base64 from "effect/encoding/Base64"
import * as Hex from "effect/encoding/Hex"

type Entry = Schema.Schema.Type<typeof ExecWorkspaceEntrySchema>
export type ExecWorkspaceMaterializationEntry = Entry
export type ExecWorkspaceCapture =
  | {
      readonly kind: "full"
      readonly cursor: string | null
      readonly entries: ReadonlyArray<Entry>
    }
  | {
      readonly kind: "changes"
      readonly since: string | null
      readonly cursor: string | null
      readonly entries: ReadonlyArray<Entry>
      readonly removed: ReadonlyArray<string>
    }

const unchangedSince = (
  since: string | null | undefined,
  entries: ReadonlyArray<Entry>,
): ExecWorkspaceCapture =>
  since === null
    ? { kind: "changes", since, cursor: null, entries: [], removed: [] }
    : { kind: "full", cursor: null, entries: [...entries] }
export type ExecWorkspaceContentReader = (input: {
  readonly contentDigest: string
  readonly offset: number
  readonly maxBytes: number
}) => Effect.Effect<Uint8Array, Error>

const CONTENT_WINDOW_BYTES = 4_194_304
export const EXEC_WORKSPACE_CAPTURE_CHUNK_BYTES = 16_384
const STORE_RESERVE_BYTES = 1_073_741_824
const CAPTURE_ENTRIES = 2_000_000
const SHOWN_PATH_CHARACTERS = 200

const shownPath = (value: string) =>
  JSON.stringify(Array.from(value).slice(0, SHOWN_PATH_CHARACTERS).join(""))

const unfitEntry = (entry: {
  readonly kind: string
  readonly path: string
  readonly target?: string
}) =>
  `Nothing was taken back from the guest's copy of the folder: it named ${shownPath(entry.path)}${entry.kind === "symlink" && entry.target !== undefined ? ` as a link to ${shownPath(entry.target)}` : ""}, and a folder holds only relative paths inside it with no empty, . or .. part, no NUL or backslash, and at most 4096 characters.`
const EXEC_WORKSPACE_KEEP_GROUP_BYTES = 33_554_432

type KnownWorkspace = {
  readonly cursor: string | undefined
  readonly root: string
  readonly entries: ReadonlyMap<string, Entry>
}

export type ExecWorkspaceChanges = {
  readonly entries: ReadonlyArray<Entry>
  readonly removed: ReadonlyArray<string>
}

export type ExecWorkspaceUpdate =
  | { readonly kind: "applied"; readonly bytes: number }
  | { readonly kind: "clash"; readonly paths: ReadonlyArray<string> }

export type ExecStoreContent = {
  readonly contentDigest: string
  readonly byteLength: number
}

export type ExecStoreFolder = {
  readonly folderId: string
  readonly contents: ReadonlyArray<ExecStoreContent>
  readonly workingBytes: number
}

export type ExecStoreKept = {
  readonly contents: number
  readonly sent: number
  readonly bytes: number
  readonly roomBytes: number
  readonly skipped: ReadonlyArray<string>
}

export type ExecWorkspaceWithin = {
  readonly workspaceId: string
  readonly name: string
}

export type ExecWorkspaceDiskAsk = {
  readonly serial: string
  readonly fresh: boolean
}

export type ExecKeyedMaterializationOptions = {
  readonly content: ExecWorkspaceContentReader
  readonly store?: { readonly name: string; readonly again: string } | undefined
  readonly within?: ExecWorkspaceWithin | undefined
  readonly disk?: ExecWorkspaceDiskAsk | undefined
}

export type ExecKeyedMaterialization = {
  readonly root: string
  readonly workspaceId: string
  readonly reused: boolean
  readonly sent: number
  readonly clashes: ReadonlyArray<string>
  readonly onDisk: boolean
  readonly imageHeld: number
}

const IMAGE_HOLDS_QUESTION_BYTES = 524_288

const sameWorkspaceEntry = (left: Entry, right: Entry) => {
  if (left.kind === "directory" && right.kind === "directory")
    return left.mode === right.mode
  if (left.kind === "file" && right.kind === "file")
    return (
      left.contentDigest === right.contentDigest && left.mode === right.mode
    )
  return (
    left.kind === "symlink" &&
    right.kind === "symlink" &&
    left.target === right.target
  )
}

const withinFolder = (entryPath: string, folderPath: string) =>
  entryPath.startsWith(`${folderPath}/`)

export const withWorkspaceChanges = (
  held: ReadonlyMap<string, Entry>,
  changes: ExecWorkspaceChanges,
) => {
  const next = new Map(held)
  for (const removed of changes.removed) {
    next.delete(removed)
    for (const entryPath of next.keys())
      if (withinFolder(entryPath, removed)) next.delete(entryPath)
  }
  for (const entry of changes.entries) next.set(entry.path, entry)
  return next
}

export const execWorkspaceDelta = (
  held: ReadonlyMap<string, Entry>,
  wanted: ReadonlyArray<Entry>,
): ExecWorkspaceChanges => {
  const target = new Map(wanted.map((entry) => [entry.path, entry]))
  const removed = [...held.values()]
    .filter((entry) => {
      const kept = target.get(entry.path)
      return kept === undefined || kept.kind !== entry.kind
    })
    .map((entry) => entry.path)
    .sort(
      (left, right) => right.length - left.length || (left < right ? -1 : 1),
    )
  const entries = [...target.values()]
    .filter((entry) => {
      const before = held.get(entry.path)
      return before === undefined || !sameWorkspaceEntry(before, entry)
    })
    .sort((left, right) =>
      left.path < right.path ? -1 : left.path > right.path ? 1 : 0,
    )
  return { entries, removed }
}

const refused = (message: string) => new ExecWorkspaceProtocolError({ message })

const failedAgain = (first: Error, retry: Error): Error => {
  const message = `${retry.message} Before it, the copy that laid out contents this VM kept failed: ${first.message}`
  if (retry instanceof ExecWorkspaceStorageInsufficient)
    return new ExecWorkspaceStorageInsufficient({
      code: retry.code,
      message,
      requiredBytes: retry.requiredBytes,
      availableBytes: retry.availableBytes,
    })
  if (retry instanceof ExecWorkspaceProtocolError) return refused(message)
  return retry
}

const openFailureReason = (cause: unknown): ExecWorkspaceOpenFailureReason =>
  cause instanceof ExecWorkspaceStorageInsufficient
    ? "it is too large for this VM's free disk"
    : cause instanceof Error &&
        "code" in cause &&
        cause.code === "content_missing"
      ? "the Folder was removed"
      : "the copy stopped"

type DeferredOpen = {
  readonly entries: ReadonlyArray<Entry>
  readonly content: ExecWorkspaceContentReader
  readonly folder: string
}

type ExecWorkspaceReceivingFile = {
  readonly path: string
  readonly mode: number
  readonly bytes: number
  readonly temporary: string
  readonly file: File
  readonly hasher: Sha256Hasher
  readonly scope: Scope.Closeable
}

type ExecWorkspaceSpoolWindow = {
  readonly contentDigest: string
  readonly offset: number
  readonly data: Uint8Array
}

type ExecWorkspaceSpoolCursor = {
  current: ExecWorkspaceSpoolWindow | null
}

type ExecWorkspaceReceiving = {
  current: ExecWorkspaceReceivingFile | null
}

const sortedEntries = (source: ReadonlyArray<Entry>) =>
  source
    .map((entry) => ({ ...entry }))
    .sort((left, right) =>
      left.path < right.path ? -1 : left.path > right.path ? 1 : 0,
    )

export const describeExecWorkspaceEntries = (source: ReadonlyArray<Entry>) =>
  Effect.gen(function* () {
    const entries = sortedEntries(source)
    const metadata: Entry[] = []
    for (const [index, entry] of entries.entries()) {
      if (index > 0 && entries[index - 1]!.path === entry.path)
        return yield* Effect.fail(
          refused("Exec server workspace inputs contain duplicate paths."),
        )
      metadata.push(
        yield* Schema.decodeUnknownEffect(ExecWorkspaceEntrySchema, {
          onExcessProperty: "error",
        })(entry),
      )
    }
    const hash = yield* sha256(
      new TextEncoder().encode(JSON.stringify(metadata)),
    )
    return {
      metadata,
      inputFingerprint: `sha256:${Hex.encode(hash)}` as const,
    }
  })

export const makeExecWorkspaceTransfer = (input: {
  readonly fence: ExecFenceMetadata
  readonly maxFrameBytes: number
  readonly workspaceBase: string
  readonly exchange: (
    request: ExecWorkspaceRequest,
  ) => Effect.Effect<ExecWorkspaceResponse, Error>
  readonly exchangeBatch?:
    | ((
        requests: ExecWorkspaceExtractBatch,
      ) => Effect.Effect<ReadonlyArray<ExecWorkspaceResponse>, Error>)
    | undefined
  readonly spoolDirectory?: string
}) =>
  Effect.gen(function* () {
    const hashing = yield* StreamingHash
    const scope = yield* Effect.scope
    const gate = yield* Semaphore.make(1)
    const deferred = new Map<string, DeferredOpen>()
    const failedOpens = new Map<string, ReadonlyArray<Entry>>()
    const inputs = new Map<
      string,
      {
        readonly entries: ReadonlyArray<Entry>
        readonly content: ExecWorkspaceContentReader
      }
    >()
    const failed = yield* Deferred.make<never, Error>()
    let server: Fiber.Fiber<void> | undefined
    let serving = false
    let failure: Error | undefined
    let closed = false
    const chunkBytes = execWorkspaceStreamChunkBytes(input.maxFrameBytes)
    if (chunkBytes <= 0)
      return yield* Effect.fail(
        refused(
          "Exec server workspace frames are too small to carry a stream.",
        ),
      )
    const digest = sha256Digest
    const identity = (workspaceId: string) =>
      randomUUIDv4.pipe(
        Effect.map((commandId) => ({
          protocol: EXEC_WORKSPACE_PROTOCOL_VERSION,
          commandId: `workspace:${commandId}`,
          leaseId: input.fence.leaseId,
          epoch: input.fence.epoch,
          workspaceId,
        })),
      )
    const exchange = (request: ExecWorkspaceRequest) =>
      Effect.gen(function* () {
        const expected = yield* Schema.decodeUnknownEffect(
          ExecWorkspaceRequestSchema,
          { onExcessProperty: "error" },
        )(request)
        const response = yield* input.exchange(expected).pipe(
          Effect.timeoutOrElse({
            duration: "30 seconds",
            orElse: () =>
              Effect.fail(
                refused(
                  `Exec server workspace ${expected.action} timed out after 30 seconds${"offset" in expected ? ` at byte ${expected.offset}` : ""}.`,
                ),
              ),
          }),
          Effect.flatMap((value) =>
            requireExecWorkspaceResponse(expected, value),
          ),
        )
        const rootDigest = yield* digest(
          new TextEncoder().encode(expected.workspaceId),
        )
        if (
          response.root !==
          (keyedRoots.get(expected.workspaceId) ??
            `${input.workspaceBase}/${rootDigest.slice(7)}`)
        )
          return yield* Effect.fail(
            refused(
              "Exec server workspace root does not match its workspace identity.",
            ),
          )
        return response
      })
    const sendStream = (
      workspaceId: string,
      root: string,
      frames: ReadonlyArray<{
        readonly offset: number
        readonly data: Uint8Array
        readonly final: boolean
      }>,
      action: "extract" | "apply" = "extract",
      clashes?: Array<string>,
    ) =>
      Effect.gen(function* () {
        const requests: ExecWorkspaceRequest[] = []
        for (const frame of frames)
          requests.push({
            ...(yield* identity(workspaceId)),
            action,
            offset: frame.offset,
            data: Buffer.from(
              frame.data.buffer,
              frame.data.byteOffset,
              frame.data.byteLength,
            ).toString("base64"),
            final: frame.final,
          })
        const batch = yield* Schema.decodeUnknownEffect(
          ExecWorkspaceExtractBatchSchema,
          { onExcessProperty: "error" },
        )(requests)
        const responses = yield* input.exchangeBatch
          ? input.exchangeBatch(batch).pipe(
              Effect.timeoutOrElse({
                duration: "60 seconds",
                orElse: () =>
                  Effect.fail(
                    refused(
                      "Exec server workspace stream batch timed out after 60 seconds.",
                    ),
                  ),
              }),
            )
          : Effect.forEach(batch, exchange)
        if (responses.length !== batch.length)
          yield* Effect.fail(
            refused(
              "Exec server workspace stream batch lost an acknowledgement.",
            ),
          )
        for (const [index, response] of responses.entries()) {
          const verified = yield* requireExecWorkspaceResponse(
            batch[index]!,
            response,
          )
          const frame = frames[index]!
          if (
            verified.root !== root ||
            verified.offset !== frame.offset + frame.data.byteLength
          )
            yield* Effect.fail(
              refused(
                "Exec server workspace stream acknowledged another root or byte frontier.",
              ),
            )
          if (clashes !== undefined) clashes.push(...(verified.clashes ?? []))
        }
        return batch.find(
          (request) =>
            (request.action === "extract" || request.action === "apply") &&
            request.final,
        )?.commandId
      })
    const materialized = new Map<
      string,
      { readonly fingerprint: string; readonly root: string }
    >()
    const inputCursors = new Map<string, string>()
    const sentSince = new Map<
      string,
      { readonly since: string; readonly cursor: string }
    >()
    const storedIn = new Set<string>()
    const onDisk = new Map<string, number>()
    const imageHoldsOf = (
      workspaceId: string,
      metadata: ReadonlyArray<Entry>,
    ) =>
      Effect.gen(function* () {
        const files = metadata.flatMap((entry) =>
          entry.kind === "file" ? [entry] : [],
        )
        const holding = new Set<string>()
        let start = 0
        while (start < files.length) {
          const asked: Array<(typeof files)[number]> = []
          let bytes = 0
          while (start < files.length && bytes < IMAGE_HOLDS_QUESTION_BYTES) {
            const file = files[start]!
            asked.push(file)
            bytes += file.path.length + 80
            start += 1
          }
          const answer = yield* exchange({
            ...(yield* identity(workspaceId)),
            action: "holds",
            data: Buffer.from(
              asked
                .map(
                  (file) =>
                    `${file.contentDigest.slice(7)} ${file.mode.toString(8)} ${file.path}`,
                )
                .join("\n"),
            ).toString("base64"),
          })
          const bits = Buffer.from(answer.data, "base64")
          if (bits.byteLength !== Math.ceil(asked.length / 8))
            return yield* Effect.fail(
              refused(
                "The exec server's answer about the files its disk holds did not cover what was asked.",
              ),
            )
          for (const [index, file] of asked.entries())
            if ((bits[index >> 3]! & (1 << (index & 7))) !== 0)
              holding.add(file.path)
        }
        return holding
      })
    const diskCall = (
      workspaceId: string,
      action: "survey" | "thaw" | "seal",
      data?: string,
    ) =>
      gate.withPermits(1)(
        Effect.gen(function* () {
          if (!onDisk.has(workspaceId))
            return yield* Effect.fail(
              refused("This copy of the folder is not on a disk of its own."),
            )
          const base = yield* identity(workspaceId)
          return yield* action === "seal"
            ? exchange({ ...base, action, data: data ?? "" })
            : exchange({ ...base, action })
        }),
      )
    const known = new Map<string, KnownWorkspace>()
    const keyedCopies = new Map<string, string>()
    const keyedRoots = new Map<string, string>()
    let changesRefused = false
    const describe = describeExecWorkspaceEntries
    const lackedBy = (
      store: string,
      copyKey: string,
      names: ReadonlyArray<string>,
    ) =>
      Effect.gen(function* () {
        const perFrame = Math.max(1, Math.floor(chunkBytes / 65) - 1)
        const lacking = new Set<string>()
        for (let start = 0; start < names.length; start += perFrame) {
          const asked = names.slice(start, start + perFrame)
          const answer = yield* exchange({
            ...(yield* identity(store)),
            action: "lacks",
            data: Buffer.from([`pin ${copyKey}`, ...asked].join("\n")).toString(
              "base64",
            ),
          })
          const bits = Buffer.from(answer.data, "base64")
          if (bits.byteLength !== Math.ceil(asked.length / 8))
            return yield* Effect.fail(
              refused(
                "The exec server's answer about the contents it holds did not cover what was asked.",
              ),
            )
          for (const [index, name] of asked.entries())
            if ((bits[index >> 3]! & (1 << (index & 7))) !== 0)
              lacking.add(name)
        }
        return new Set(names.filter((name) => !lacking.has(name)))
      })
    const heldBy = (
      store: string | undefined,
      copyKey: string,
      metadata: ReadonlyArray<Entry>,
    ): Effect.Effect<ReadonlySet<string>> => {
      if (store === undefined) return Effect.succeed(new Set())
      const names = [
        ...new Set(
          metadata.flatMap((entry) =>
            entry.kind === "file" && entry.byteLength > 0
              ? [entry.contentDigest.slice(7)]
              : [],
          ),
        ),
      ].sort()
      return names.length === 0
        ? Effect.succeed(new Set())
        : lackedBy(store, copyKey, names).pipe(
            Effect.catch((cause) =>
              Effect.logWarning(
                "This VM could not say which contents it already holds, so every file of the copy is sent.",
                { cause: cause.message },
              ).pipe(Effect.as(new Set<string>())),
            ),
          )
    }
    const roomAndFreeOf = (store: string, bytes: number) =>
      Effect.gen(function* () {
        const answer = yield* exchange({
          ...(yield* identity(store)),
          action: "room",
          offset: bytes,
        })
        return {
          room: answer.storeRoomBytes ?? 0,
          free: answer.availableBytes ?? 0,
        }
      }).pipe(
        Effect.catch((cause) =>
          Effect.logWarning(
            "This VM could not give back room from the contents it keeps, so the copy is checked against its free disk as it is and keeps nothing.",
            { cause: cause.message },
          ).pipe(Effect.as({ room: 0, free: 0 })),
        ),
      )
    const roomFor = (store: string, bytes: number) =>
      roomAndFreeOf(store, bytes).pipe(Effect.map((answer) => answer.room))
    const storeName = (store: string) =>
      digest(new TextEncoder().encode(store)).pipe(
        Effect.map((value) => value.slice(7)),
      )
    const materialize = (
      workspaceId: string,
      source: ReadonlyArray<ExecWorkspaceMaterializationEntry>,
      options: {
        readonly content: ExecWorkspaceContentReader
        readonly store?: string | undefined
        readonly reuse?: boolean | undefined
        readonly keep?: true | undefined
        readonly within?: ExecWorkspaceWithin | undefined
        readonly reopen?: true | undefined
        readonly takeOver?: true | undefined
        readonly disk?: ExecWorkspaceDiskAsk | undefined
      },
    ) =>
      Effect.gen(function* () {
        if (failure !== undefined) return yield* Effect.fail(failure)
        if (closed)
          return yield* Effect.fail(
            refused("Exec server workspace transfer is closed."),
          )
        const { metadata, inputFingerprint } = yield* describe(source)
        const existing = materialized.get(workspaceId)
        if (existing !== undefined) {
          if (existing.fingerprint !== inputFingerprint)
            return yield* Effect.fail(
              refused(
                "A materialized exec server workspace cannot replace its committed input.",
              ),
            )
          return existing.root
        }
        const copyKey = (yield* digest(
          new TextEncoder().encode(workspaceId),
        )).slice(7)
        const requiredBytes = metadata.reduce(
          (total, entry) =>
            total + (entry.kind === "file" ? entry.byteLength : 0),
          0,
        )
        const lookedAt = yield* Clock.currentTimeMillis
        const held =
          options.reuse === false || options.keep === true
            ? new Set<string>()
            : yield* heldBy(options.store, copyKey, metadata)
        const lookMs = (yield* Clock.currentTimeMillis) - lookedAt
        const storeRoom =
          options.store === undefined || options.keep === true
            ? 0
            : yield* roomFor(options.store, requiredBytes)
        const within = options.within
        if (within !== undefined)
          keyedRoots.set(
            workspaceId,
            `${input.workspaceBase}/${(yield* digest(new TextEncoder().encode(within.workspaceId))).slice(7)}/${within.name}`,
          )
        const preparation: Types.Mutable<
          Extract<ExecWorkspaceRequest, { readonly action: "prepare" }>
        > = {
          ...(yield* identity(workspaceId)),
          action: "prepare",
          inputFingerprint,
        }
        if (within !== undefined) {
          preparation.within = within.workspaceId
          preparation.name = within.name
        }
        if (options.reopen === true) preparation.reopen = true
        if (options.reopen === true && options.takeOver === true)
          preparation.takeOver = true
        const disk = options.disk
        if (disk !== undefined) {
          preparation.disk = disk.serial
          if (disk.fresh) preparation.diskFresh = true
        }
        const prepared = yield* exchange(preparation)
        inputs.set(workspaceId, { entries: metadata, content: options.content })
        const imageHeld =
          disk === undefined || disk.fresh
            ? new Set<string>()
            : yield* imageHoldsOf(workspaceId, metadata)
        onDisk.set(workspaceId, imageHeld.size)
        if (prepared.availableBytes === undefined)
          return yield* Effect.fail(
            refused(
              "The exec server did not report the free space on the guest's disk.",
            ),
          )
        if (
          options.keep !== true &&
          disk === undefined &&
          requiredBytes > prepared.availableBytes
        )
          return yield* Effect.fail(
            new ExecWorkspaceStorageInsufficient({
              code: "storage_insufficient",
              message: `The guest's disk has ${prepared.availableBytes} free bytes, and the workspace needs ${requiredBytes}.`,
              requiredBytes,
              availableBytes: prepared.availableBytes,
            }),
          )
        let storeBudget = Math.min(
          storeRoom,
          prepared.availableBytes - requiredBytes - STORE_RESERVE_BYTES,
        )
        const store =
          options.store === undefined
            ? undefined
            : yield* storeName(options.store)
        if (held.size > 0) storedIn.add(workspaceId)
        const batchFrames =
          input.exchangeBatch === undefined
            ? 1
            : EXEC_WORKSPACE_MAX_BATCH_CHUNKS
        const ready: Array<{
          offset: number
          data: Uint8Array
          final: boolean
        }> = []
        let buffer = new Uint8Array(chunkBytes)
        let filled = 0
        let streamOffset = 0
        let sentFrames = 0
        let storedFiles = 0
        let storedBytes = 0
        let sendMs = 0
        let contentMs = 0
        let finalCommand: string | undefined
        const flush = (keepLast: boolean) =>
          Effect.gen(function* () {
            while (ready.length > (keepLast ? batchFrames : 0)) {
              const frames = ready.splice(0, batchFrames)
              const sentAt = yield* Clock.currentTimeMillis
              finalCommand =
                (yield* sendStream(workspaceId, prepared.root, frames)) ??
                finalCommand
              sendMs += (yield* Clock.currentTimeMillis) - sentAt
              sentFrames += frames.length
            }
          })
        const push = (bytes: Uint8Array) =>
          Effect.gen(function* () {
            let at = 0
            while (at < bytes.byteLength) {
              const take = Math.min(chunkBytes - filled, bytes.byteLength - at)
              buffer.set(bytes.subarray(at, at + take), filled)
              filled += take
              at += take
              if (filled === chunkBytes) {
                ready.push({ offset: streamOffset, data: buffer, final: false })
                streamOffset += filled
                buffer = new Uint8Array(chunkBytes)
                filled = 0
                yield* flush(true)
              }
            }
          })
        const writeTar = <E, R>(
          sink: (bytes: Uint8Array) => Effect.Effect<void, E, R>,
        ) =>
          Effect.gen(function* () {
            let listed: Array<Uint8Array> = []
            let listedBytes = 0
            const flushListed = Effect.suspend(() => {
              if (store === undefined || listed.length === 0) return Effect.void
              const list = encodeWorkspaceTarStoredList(store, listed)
              listed = []
              listedBytes = 0
              return sink(list)
            })
            let imaged: Array<Uint8Array> = []
            let imagedBytes = 0
            const flushImaged = Effect.suspend(() => {
              if (imaged.length === 0) return Effect.void
              const list = encodeWorkspaceTarImageList(imaged)
              imaged = []
              imagedBytes = 0
              return sink(list)
            })
            for (const entry of metadata) {
              if (entry.kind === "file" && imageHeld.has(entry.path)) {
                const line = workspaceTarStoredLine(entry)
                imaged.push(line)
                imagedBytes += line.byteLength
                if (imagedBytes >= WORKSPACE_TAR_STORED_LIST_BYTES)
                  yield* flushImaged
                continue
              }
              if (
                store !== undefined &&
                entry.kind === "file" &&
                entry.byteLength > 0 &&
                held.has(entry.contentDigest.slice(7))
              ) {
                const line = workspaceTarStoredLine(entry)
                listed.push(line)
                listedBytes += line.byteLength
                storedFiles += 1
                storedBytes += entry.byteLength
                if (listedBytes >= WORKSPACE_TAR_STORED_LIST_BYTES)
                  yield* flushListed
                continue
              }
              yield* flushListed
              const storing =
                store !== undefined &&
                entry.kind === "file" &&
                entry.byteLength > 0 &&
                (options.keep === true || entry.byteLength <= storeBudget)
              if (storing && options.keep !== true)
                storeBudget -= entry.byteLength
              yield* sink(
                encodeWorkspaceTarHeader(
                  entry,
                  undefined,
                  storing ? store : undefined,
                  options.keep === true,
                ),
              )
              if (entry.kind !== "file") continue
              let offset = 0
              while (offset < entry.byteLength) {
                const readAt = yield* Clock.currentTimeMillis
                const window = yield* options.content({
                  contentDigest: entry.contentDigest,
                  offset,
                  maxBytes: Math.min(
                    CONTENT_WINDOW_BYTES,
                    entry.byteLength - offset,
                  ),
                })
                contentMs += (yield* Clock.currentTimeMillis) - readAt
                if (
                  window.byteLength === 0 ||
                  offset + window.byteLength > entry.byteLength
                )
                  return yield* Effect.fail(
                    refused(
                      "Folder content did not supply its exact declared bytes.",
                    ),
                  )
                yield* sink(window)
                offset += window.byteLength
              }
              yield* sink(workspaceTarPadding(entry.byteLength))
            }
            yield* flushListed
            yield* flushImaged
            return yield* sink(workspaceTarEnd())
          })
        yield* writeTar(push)
        if (filled > 0) {
          ready.push({
            offset: streamOffset,
            data: buffer.slice(0, filled),
            final: false,
          })
          streamOffset += filled
        }
        const last = ready.at(-1)
        if (last === undefined)
          return yield* Effect.fail(
            refused("Exec server workspace stream is empty."),
          )
        last.final = true
        yield* flush(false)
        if (finalCommand !== undefined)
          inputCursors.set(workspaceId, finalCommand)
        materialized.set(workspaceId, {
          fingerprint: inputFingerprint,
          root: prepared.root,
        })
        known.set(workspaceId, {
          cursor: finalCommand,
          root: prepared.root,
          entries: new Map(metadata.map((entry) => [entry.path, entry])),
        })
        storedIn.delete(workspaceId)
        yield* Effect.annotateCurrentSpan({
          frames: sentFrames,
          bytes: streamOffset,
          sendMs,
          contentMs,
          lookMs,
          storedFiles,
          storedBytes,
        })
        return prepared.root
      })
    const update = (
      workspaceId: string,
      changes: ExecWorkspaceChanges,
      options: { readonly content: ExecWorkspaceContentReader },
    ): Effect.Effect<ExecWorkspaceUpdate, Error> =>
      Effect.gen(function* () {
        if (failure !== undefined) return yield* Effect.fail(failure)
        if (closed)
          return yield* Effect.fail(
            refused("Exec server workspace transfer is closed."),
          )
        const held = known.get(workspaceId)
        if (held === undefined)
          return yield* Effect.fail(
            refused(
              "This guest's copy of the folder is not one this transfer holds, so changes cannot be sent into it.",
            ),
          )
        if (changes.entries.length === 0 && changes.removed.length === 0) {
          if (held.cursor !== undefined)
            inputCursors.set(workspaceId, held.cursor)
          return { kind: "applied" as const, bytes: 0 }
        }
        const batchFrames =
          input.exchangeBatch === undefined
            ? 1
            : EXEC_WORKSPACE_MAX_BATCH_CHUNKS
        const ready: Array<{
          offset: number
          data: Uint8Array
          final: boolean
        }> = []
        const clashes: Array<string> = []
        let buffer = new Uint8Array(chunkBytes)
        let filled = 0
        let streamOffset = 0
        let finalCommand: string | undefined
        const flush = (keepLast: boolean) =>
          Effect.gen(function* () {
            while (ready.length > (keepLast ? batchFrames : 0)) {
              const frames = ready.splice(0, batchFrames)
              finalCommand =
                (yield* sendStream(
                  workspaceId,
                  held.root,
                  frames,
                  "apply",
                  clashes,
                )) ?? finalCommand
            }
          })
        const push = (bytes: Uint8Array) =>
          Effect.gen(function* () {
            let at = 0
            while (at < bytes.byteLength) {
              const take = Math.min(chunkBytes - filled, bytes.byteLength - at)
              buffer.set(bytes.subarray(at, at + take), filled)
              filled += take
              at += take
              if (filled === chunkBytes) {
                ready.push({ offset: streamOffset, data: buffer, final: false })
                streamOffset += filled
                buffer = new Uint8Array(chunkBytes)
                filled = 0
                yield* flush(true)
              }
            }
          })
        for (const removedPath of changes.removed)
          yield* push(
            encodeWorkspaceTarHeader(
              { kind: "removed", path: removedPath },
              workspaceTarBase(held.entries.get(removedPath)),
            ),
          )
        for (const entry of changes.entries) {
          yield* push(
            encodeWorkspaceTarHeader(
              entry,
              workspaceTarBase(held.entries.get(entry.path)),
            ),
          )
          if (entry.kind !== "file") continue
          let offset = 0
          while (offset < entry.byteLength) {
            const window = yield* options.content({
              contentDigest: entry.contentDigest,
              offset,
              maxBytes: Math.min(
                CONTENT_WINDOW_BYTES,
                entry.byteLength - offset,
              ),
            })
            if (
              window.byteLength === 0 ||
              offset + window.byteLength > entry.byteLength
            )
              return yield* Effect.fail(
                refused(
                  "Folder content did not supply its exact declared bytes.",
                ),
              )
            yield* push(window)
            offset += window.byteLength
          }
          yield* push(workspaceTarPadding(entry.byteLength))
        }
        yield* push(workspaceTarEnd())
        if (filled > 0) {
          ready.push({
            offset: streamOffset,
            data: buffer.slice(0, filled),
            final: false,
          })
          streamOffset += filled
        }
        const last = ready.at(-1)
        if (last === undefined)
          return yield* Effect.fail(
            refused("Exec server workspace change stream is empty."),
          )
        last.final = true
        yield* flush(false)
        yield* Effect.annotateCurrentSpan({
          bytes: streamOffset,
          entries: changes.entries.length,
          removed: changes.removed.length,
          clashes: clashes.length,
        })
        if (clashes.length > 0)
          return { kind: "clash" as const, paths: [...new Set(clashes)] }
        const entries = withWorkspaceChanges(held.entries, changes)
        const followed = sentSince.get(workspaceId)
        const sentAfter =
          followed !== undefined && followed.cursor === held.cursor
            ? followed.since
            : held.cursor
        if (sentAfter === undefined || finalCommand === undefined)
          sentSince.delete(workspaceId)
        else
          sentSince.set(workspaceId, { since: sentAfter, cursor: finalCommand })
        known.set(workspaceId, {
          root: held.root,
          cursor: finalCommand,
          entries,
        })
        if (finalCommand !== undefined)
          inputCursors.set(workspaceId, finalCommand)
        inputs.set(workspaceId, {
          entries: [...entries.values()],
          content: options.content,
        })
        return { kind: "applied" as const, bytes: streamOffset }
      }).pipe(
        Effect.withSpan("task.invocation.native.workspace.update", {
          attributes: { workspaceId },
        }),
      )
    const materializeFresh = (
      fresh: string,
      source: ReadonlyArray<ExecWorkspaceMaterializationEntry>,
      options: ExecKeyedMaterializationOptions,
    ) => {
      const store = options.store
      return materialize(fresh, source, {
        content: options.content,
        store: store?.name,
        within: options.within,
        disk: options.disk,
      }).pipe(
        Effect.map((root) => ({ root, workspaceId: fresh })),
        Effect.catch((cause) =>
          store === undefined || !storedIn.has(fresh)
            ? Effect.fail(cause)
            : Effect.logWarning(
                "A content this VM held could not be used, so its copy of the folder is made again with every file sent.",
                { workspaceId: fresh, cause: cause.message },
              ).pipe(
                Effect.andThen(Effect.sync(() => storedIn.delete(fresh))),
                Effect.andThen(discard(fresh).pipe(Effect.ignore)),
                Effect.andThen(
                  materialize(store.again, source, {
                    content: options.content,
                    store: store.name,
                    reuse: false,
                    within: options.within,
                  }).pipe(
                    Effect.catch((retry) =>
                      discard(store.again).pipe(
                        Effect.ignore,
                        Effect.andThen(Effect.fail(failedAgain(cause, retry))),
                      ),
                    ),
                  ),
                ),
                Effect.map((root) => ({ root, workspaceId: store.again })),
              ),
        ),
      )
    }
    const materializeKeyed = (
      key: string,
      fresh: string,
      source: ReadonlyArray<ExecWorkspaceMaterializationEntry>,
      options: ExecKeyedMaterializationOptions,
    ): Effect.Effect<ExecKeyedMaterialization, Error> =>
      Effect.gen(function* () {
        const held = keyedCopies.get(key)
        const holding = held === undefined ? undefined : known.get(held)
        if (held !== undefined && holding !== undefined) {
          const { metadata } = yield* describe(source)
          const delta = execWorkspaceDelta(holding.entries, metadata)
          const updated = yield* update(held, delta, options).pipe(
            Effect.catch((cause) =>
              Effect.logWarning(
                "This guest's copy of the folder could not take the source's changes, so its copy is made again from the source.",
                { workspaceId: held, cause: cause.message },
              ).pipe(Effect.as({ kind: "clash" as const, paths: [] })),
            ),
          )
          if (updated.kind === "applied") {
            yield* Effect.annotateCurrentSpan({
              reused: true,
              sentEntries: delta.entries.length,
              sentRemovals: delta.removed.length,
              bytes: updated.bytes,
            })
            return {
              root: holding.root,
              workspaceId: held,
              reused: true,
              sent: delta.entries.length + delta.removed.length,
              clashes: [],
              onDisk: onDisk.has(held),
              imageHeld: 0,
            }
          }
          yield* Effect.logWarning(
            "This guest changed files of its copy of the folder that the source also changed, so its copy is made again from the source.",
            { workspaceId: held, paths: updated.paths },
          )
          known.delete(held)
          keyedCopies.delete(key)
          const made = yield* materializeFresh(fresh, source, options)
          if (
            options.within !== undefined &&
            keyedRoots.get(held) === made.root
          )
            keyedRoots.delete(held)
          keyedCopies.set(key, made.workspaceId)
          return {
            root: made.root,
            workspaceId: made.workspaceId,
            reused: false,
            sent: source.length,
            clashes: updated.paths,
            onDisk: onDisk.has(made.workspaceId),
            imageHeld: onDisk.get(made.workspaceId) ?? 0,
          }
        }
        const made = yield* materializeFresh(fresh, source, options)
        keyedCopies.set(key, made.workspaceId)
        yield* Effect.annotateCurrentSpan({ reused: false })
        return {
          root: made.root,
          workspaceId: made.workspaceId,
          reused: false,
          sent: source.length,
          clashes: [],
          onDisk: onDisk.has(made.workspaceId),
          imageHeld: onDisk.get(made.workspaceId) ?? 0,
        }
      }).pipe(
        Effect.withSpan("task.invocation.native.workspace.place", {
          attributes: { place: key },
        }),
      )
    const spool = new Map<
      string,
      { readonly file: string; readonly bytes: number }
    >()
    const capturedStreams = new Map<string, string>()
    const capture = (
      workspaceId: string,
      since: string | null | undefined,
    ): Effect.Effect<ExecWorkspaceCapture, Error, FileSystem | Path> => {
      const receiving: ExecWorkspaceReceiving = { current: null }
      return Effect.gen(function* () {
        if (failure !== undefined) return yield* Effect.fail(failure)
        if (closed)
          return yield* Effect.fail(
            refused("Exec server workspace transfer is closed."),
          )
        const failedOpen = failedOpens.get(workspaceId)
        if (failedOpen !== undefined) {
          yield* Effect.annotateCurrentSpan({
            bytes: 0,
            entries: failedOpen.length,
          })
          return unchangedSince(since, failedOpen)
        }
        const unopened = deferred.get(workspaceId)
        if (unopened !== undefined) {
          const inputFingerprint = yield* digest(
            new TextEncoder().encode(JSON.stringify(unopened.entries)),
          )
          const state = yield* exchange({
            ...(yield* identity(workspaceId)),
            action: "defer",
            inputFingerprint,
          })
          if (state.loadState === "deferred") {
            yield* Effect.annotateCurrentSpan({
              bytes: 0,
              entries: unopened.entries.length,
            })
            return unchangedSince(since, unopened.entries)
          }
          if (state.loadState === "requested") {
            if (!(yield* open(workspaceId, unopened)))
              return unchangedSince(since, unopened.entries)
          } else if (state.loadState !== "ready") {
            yield* failOpen(
              workspaceId,
              refused("The guest stopped waiting for its copy."),
            )
            return unchangedSince(since, unopened.entries)
          }
          deferred.delete(workspaceId)
        }
        const spoolDirectory = input.spoolDirectory
        if (spoolDirectory === undefined)
          return yield* Effect.fail(
            refused(
              "Exec server workspace capture has no host spool directory.",
            ),
          )
        const fileSystem = yield* FileSystem
        const path = yield* Path
        yield* fileSystem.makeDirectory(spoolDirectory, {
          recursive: true,
          mode: 0o700,
        })
        const sent =
          typeof since === "string" ? sentSince.get(workspaceId) : undefined
        sentSince.delete(workspaceId)
        const asked =
          since === undefined || changesRefused
            ? undefined
            : since === null
              ? inputCursors.get(workspaceId)
              : sent !== undefined &&
                  sent.since === since &&
                  known.get(workspaceId)?.cursor === sent.cursor
                ? sent.cursor
                : since
        const tar = makeWorkspaceTarDecoder()
        const entries: Entry[] = []
        const removed: string[] = []
        let previousPath: string | null = null
        let offset = 0
        let ended = false
        let final = false
        let answered: string | undefined
        const ordered = (entryPath: string) =>
          Effect.gen(function* () {
            if (previousPath !== null && entryPath <= previousPath)
              yield* Effect.fail(
                refused(
                  "Exec server workspace capture is not one ordered path set.",
                ),
              )
            if (entries.length + removed.length >= CAPTURE_ENTRIES)
              yield* Effect.fail(
                refused(
                  `Nothing was taken back from the guest's copy of the folder: it lists more than ${String(CAPTURE_ENTRIES)} entries, more than one capture takes back at once.`,
                ),
              )
            previousPath = entryPath
          })
        let spooledBytes = 0
        let spoolRoom = 0
        const roomFor = (bytes: number, entryPath: string) =>
          Effect.gen(function* () {
            spooledBytes += bytes
            if (spooledBytes <= spoolRoom) return
            const available = yield* availableVolumeBytes(spoolDirectory).pipe(
              Effect.mapError((cause) => refused(cause.message)),
            )
            spoolRoom =
              spooledBytes -
              bytes +
              Math.max(0, available - STORE_RESERVE_BYTES)
            if (spooledBytes > spoolRoom)
              yield* Effect.fail(
                new ExecWorkspaceStorageInsufficient({
                  code: "storage_insufficient",
                  message: `Nothing was taken back from the guest's copy of the folder: it sent ${String(bytes)} bytes for ${shownPath(entryPath)}, and this computer has ${String(available)} bytes free, ${String(STORE_RESERVE_BYTES)} of which it keeps free.`,
                  requiredBytes: spooledBytes,
                  availableBytes: available,
                }),
              )
          })
        const accept = (entry: Entry) =>
          Effect.gen(function* () {
            yield* ordered(entry.path)
            entries.push(
              yield* Schema.decodeUnknownEffect(ExecWorkspaceEntrySchema, {
                onExcessProperty: "error",
              })(entry).pipe(Effect.mapError(() => refused(unfitEntry(entry)))),
            )
          })
        const acceptRemoved = (removedPath: string) =>
          Effect.gen(function* () {
            if (answered === undefined)
              yield* Effect.fail(
                refused(
                  "Exec server workspace capture removed a path from a full listing.",
                ),
              )
            yield* ordered(removedPath)
            removed.push(
              yield* Schema.decodeUnknownEffect(ExecWorkspacePathSchema)(
                removedPath,
              ).pipe(
                Effect.mapError(() =>
                  refused(unfitEntry({ kind: "removed", path: removedPath })),
                ),
              ),
            )
          })
        const acknowledged = capturedStreams.get(workspaceId)
        capturedStreams.delete(workspaceId)
        materialized.delete(workspaceId)
        let finalCommand: string | null = null
        while (!final) {
          const plain = {
            ...(yield* identity(workspaceId)),
            action: "archive" as const,
            offset,
            ...(offset === 0 && acknowledged !== undefined
              ? { acknowledged }
              : {}),
          }
          const request =
            offset === 0 && asked !== undefined
              ? { ...plain, since: asked }
              : plain
          const exchanged = yield* exchange(request).pipe(
            Effect.map((response) => ({ request, response })),
            Effect.catch((cause) =>
              request === plain
                ? Effect.fail(cause)
                : exchange(plain).pipe(
                    Effect.map((response) => {
                      changesRefused = true
                      return { request: plain, response }
                    }),
                  ),
            ),
          )
          const response: ExecWorkspaceResponse = exchanged.response
          if (offset === 0) answered = response.since
          if (
            response.since !== answered ||
            (answered !== undefined && answered !== asked)
          )
            return yield* Effect.fail(
              refused(
                "Exec server workspace capture answered changes since another capture.",
              ),
            )
          final = response.final === true
          if (final) finalCommand = exchanged.request.commandId
          const data = yield* Effect.fromResult(Base64.decode(response.data))
          if (
            response.offset !== offset ||
            (data.byteLength === 0 && response.final !== true)
          )
            return yield* Effect.fail(
              refused(
                "Exec server workspace capture made no exact byte progress.",
              ),
            )
          offset += data.byteLength
          for (const event of tar.push(data)) {
            if (event.kind === "invalid")
              return yield* Effect.fail(refused(event.message))
            if (event.kind === "end") ended = true
            if (event.kind === "header") {
              const header = event.header
              if (header.kind === "removed") {
                yield* acceptRemoved(header.path)
                continue
              }
              if (header.kind !== "file") {
                yield* accept(header)
                continue
              }
              if (header.rememberedDigest !== null) {
                yield* accept({
                  kind: "file",
                  path: header.path,
                  mode: header.mode,
                  byteLength: header.rememberedBytes ?? 0,
                  contentDigest: header.rememberedDigest,
                })
                continue
              }
              yield* Schema.decodeUnknownEffect(ExecWorkspacePathSchema)(
                header.path,
              ).pipe(
                Effect.mapError(() =>
                  refused(unfitEntry({ kind: "file", path: header.path })),
                ),
              )
              yield* roomFor(header.contentBytes, header.path)
              const scope = yield* Scope.make()
              const temporary = path.join(
                spoolDirectory,
                `.receiving-${(yield* randomUUIDv4).replaceAll("-", "")}`,
              )
              const file = yield* fileSystem
                .open(temporary, { flag: "w", mode: 0o600 })
                .pipe(Scope.provide(scope))
              const hasher = yield* hashing.makeSha256.pipe(
                Scope.provide(scope),
              )
              receiving.current = {
                path: header.path,
                mode: header.mode,
                bytes: header.contentBytes,
                temporary,
                file,
                hasher,
                scope,
              }
              continue
            }
            if (event.kind === "content") {
              if (receiving.current === null)
                return yield* Effect.fail(
                  refused(
                    "Exec server workspace capture sent content outside a file.",
                  ),
                )
              yield* receiving.current.file.writeAll(event.bytes)
              yield* receiving.current.hasher.update(event.bytes)
              continue
            }
            if (event.kind === "entry_end" && receiving.current !== null) {
              const finished = receiving.current
              receiving.current = null
              const contentDigest = `sha256:${Hex.encode(yield* finished.hasher.finalize)}`
              yield* Scope.close(finished.scope, Exit.void)
              const stored = path.join(spoolDirectory, contentDigest.slice(7))
              yield* fileSystem.rename(finished.temporary, stored)
              spool.set(contentDigest, { file: stored, bytes: finished.bytes })
              yield* accept({
                kind: "file",
                path: finished.path,
                mode: finished.mode,
                byteLength: finished.bytes,
                contentDigest,
              })
            }
          }
        }
        if (
          !ended ||
          receiving.current !== null ||
          !tar.complete() ||
          finalCommand === null
        )
          return yield* Effect.fail(
            refused("Exec server workspace capture ended inside an entry."),
          )
        capturedStreams.set(workspaceId, finalCommand)
        const held = known.get(workspaceId)
        if (held !== undefined) {
          if (answered === undefined)
            known.set(workspaceId, {
              ...held,
              cursor: finalCommand,
              entries: new Map(entries.map((entry) => [entry.path, entry])),
            })
          else if (held.cursor === answered)
            known.set(workspaceId, {
              ...held,
              cursor: finalCommand,
              entries: withWorkspaceChanges(held.entries, { entries, removed }),
            })
          else known.delete(workspaceId)
        }
        yield* Effect.annotateCurrentSpan({
          bytes: offset,
          entries: entries.length,
          removed: removed.length,
          changes: answered !== undefined,
        })
        return answered === undefined
          ? { kind: "full" as const, cursor: finalCommand, entries }
          : {
              kind: "changes" as const,
              since: since ?? null,
              cursor: finalCommand,
              entries,
              removed,
            }
      }).pipe(
        Effect.withSpan("task.invocation.native.workspace.capture", {
          attributes: { workspaceId },
        }),
        Effect.ensuring(
          Effect.suspend(() => {
            const unfinished = receiving.current
            if (unfinished === null) return Effect.void
            receiving.current = null
            return Effect.gen(function* () {
              yield* Scope.close(unfinished.scope, Exit.void)
              const fileSystem = yield* FileSystem
              yield* fileSystem.remove(unfinished.temporary, { force: true })
            }).pipe(Effect.ignore)
          }),
        ),
      )
    }
    const window: ExecWorkspaceSpoolCursor = { current: null }
    const read = (
      workspaceId: string,
      entry: {
        readonly path: string
        readonly contentDigest: string
        readonly offset: number
      },
    ) =>
      Effect.gen(function* () {
        const source = inputs.get(workspaceId)
        const original = source?.entries.find(
          (candidate) =>
            candidate.kind === "file" &&
            candidate.path === entry.path &&
            candidate.contentDigest === entry.contentDigest,
        )
        if (
          original?.kind === "file" &&
          source !== undefined &&
          entry.offset < original.byteLength
        )
          return yield* source.content({
            contentDigest: entry.contentDigest,
            offset: entry.offset,
            maxBytes: Math.min(
              EXEC_WORKSPACE_CAPTURE_CHUNK_BYTES,
              original.byteLength - entry.offset,
            ),
          })
        const spooled = spool.get(entry.contentDigest)
        if (spooled === undefined || entry.offset >= spooled.bytes)
          return yield* Effect.fail(
            refused(
              "Exec server workspace content was not captured in this guest's stream.",
            ),
          )
        const cached = window.current
        if (
          cached !== null &&
          cached.contentDigest === entry.contentDigest &&
          entry.offset >= cached.offset &&
          entry.offset < cached.offset + cached.data.byteLength
        )
          return cached.data.subarray(
            entry.offset - cached.offset,
            entry.offset - cached.offset + EXEC_WORKSPACE_CAPTURE_CHUNK_BYTES,
          )
        const fileSystem = yield* FileSystem
        const data = yield* Effect.scoped(
          Effect.gen(function* () {
            const file = yield* fileSystem.open(spooled.file, { flag: "r" })
            yield* file.seek(BigInt(entry.offset), "start")
            return yield* file.readAlloc(
              Math.min(CONTENT_WINDOW_BYTES, spooled.bytes - entry.offset),
            )
          }),
        )
        if (Option.isNone(data) || data.value.byteLength === 0)
          return yield* Effect.fail(
            refused(
              "Exec server workspace content read made no exact progress.",
            ),
          )
        window.current = {
          contentDigest: entry.contentDigest,
          offset: entry.offset,
          data: data.value,
        }
        return data.value.subarray(0, EXEC_WORKSPACE_CAPTURE_CHUNK_BYTES)
      })
    const discard = (workspaceId: string) =>
      Effect.gen(function* () {
        yield* exchange({
          ...(yield* identity(workspaceId)),
          action: "discard",
        })
        capturedStreams.delete(workspaceId)
        materialized.delete(workspaceId)
        deferred.delete(workspaceId)
        failedOpens.delete(workspaceId)
        inputs.delete(workspaceId)
        known.delete(workspaceId)
        keyedRoots.delete(workspaceId)
        onDisk.delete(workspaceId)
      })
    const keepEntriesOf = (contents: ReadonlyArray<ExecStoreContent>) =>
      contents.map((content) => ({
        kind: "file" as const,
        path: `visor-keep/${content.contentDigest.slice(7)}`,
        mode: 0o600,
        byteLength: content.byteLength,
        contentDigest: content.contentDigest,
      }))
    const keepGroupsOf = (entries: ReadonlyArray<Entry>) => {
      const groups: Array<Array<Entry>> = []
      let groupBytes = 0
      for (const entry of entries) {
        const size = entry.kind === "file" ? entry.byteLength : 0
        const last = groups.at(-1)
        if (
          last === undefined ||
          groupBytes + size > EXEC_WORKSPACE_KEEP_GROUP_BYTES
        ) {
          groups.push([entry])
          groupBytes = size
        } else {
          last.push(entry)
          groupBytes += size
        }
      }
      return groups
    }
    const keep = (
      store: string,
      folders: ReadonlyArray<ExecStoreFolder>,
      options: {
        readonly content: ExecWorkspaceContentReader
        readonly pause: Effect.Effect<void>
      },
    ) =>
      Effect.gen(function* () {
        const unique = new Map<string, ExecStoreContent>()
        for (const folder of folders)
          for (const content of folder.contents)
            if (content.byteLength > 0)
              unique.set(content.contentDigest, content)
        const pinnedBy = `${store}:keep:${yield* randomUUIDv4}`
        const copyKey = (yield* digest(
          new TextEncoder().encode(pinnedBy),
        )).slice(7)
        yield* options.pause
        const held =
          unique.size === 0
            ? new Set<string>()
            : yield* heldBy(store, copyKey, keepEntriesOf([...unique.values()]))
        const asked = yield* roomAndFreeOf(store, 0)
        const roomBytes = asked.room
        let room = roomBytes
        let free = asked.free
        let working = 0
        const admitted = new Map<string, ExecStoreContent>()
        const skipped: Array<string> = []
        for (const folder of folders) {
          const lacking = new Map<string, ExecStoreContent>()
          for (const content of folder.contents)
            if (
              content.byteLength > 0 &&
              !held.has(content.contentDigest.slice(7)) &&
              !admitted.has(content.contentDigest)
            )
              lacking.set(content.contentDigest, content)
          const bytes = [...lacking.values()].reduce(
            (total, content) => total + content.byteLength,
            0,
          )
          if (
            bytes > room ||
            free - bytes < working + folder.workingBytes + STORE_RESERVE_BYTES
          ) {
            skipped.push(folder.folderId)
            yield* Effect.logInfo(
              "A prewarmed folder does not fit the room this VM's store offers, so none of it is sent and later copies send it instead.",
              {
                code: "vm_spare_prewarm_no_room",
                folderId: folder.folderId,
                lackingBytes: bytes,
                roomBytes: room,
                workingBytes: folder.workingBytes,
                freeBytes: free,
              },
            )
            continue
          }
          room -= bytes
          free -= bytes
          working += folder.workingBytes
          for (const [contentDigest, content] of lacking)
            admitted.set(contentDigest, content)
        }
        const groups = keepGroupsOf(keepEntriesOf([...admitted.values()]))
        const sendGroup = (workspaceId: string, group: ReadonlyArray<Entry>) =>
          materialize(workspaceId, group, {
            content: options.content,
            store,
            keep: true,
          }).pipe(Effect.ensuring(discard(workspaceId).pipe(Effect.ignore)))
        const sends = groups.length > 0 ? groups : unique.size > 0 ? [[]] : []
        yield* Effect.forEach(
          sends,
          (group, index) =>
            Effect.gen(function* () {
              yield* options.pause
              yield* sendGroup(
                index === sends.length - 1
                  ? pinnedBy
                  : `${store}:keep:${yield* randomUUIDv4}`,
                group,
              )
            }),
          { discard: true },
        )
        const kept = {
          contents: unique.size,
          sent: admitted.size,
          bytes: [...admitted.values()].reduce(
            (total, content) => total + content.byteLength,
            0,
          ),
          roomBytes,
          skipped,
        } satisfies ExecStoreKept
        yield* Effect.annotateCurrentSpan({
          keptFolders: folders.map((folder) => folder.folderId).join(","),
          keptContents: kept.contents,
          keptSent: kept.sent,
          keptBytes: kept.bytes,
          keptRoomBytes: kept.roomBytes,
          keptSkipped: kept.skipped.join(","),
        })
        return kept
      }).pipe(
        Effect.withSpan("task.invocation.native.workspace.keep", {
          attributes: { store },
        }),
      )
    const lockedMaterialize = (
      workspaceId: string,
      entries: ReadonlyArray<Entry>,
      options: {
        readonly content: ExecWorkspaceContentReader
        readonly reopen?: true | undefined
        readonly takeOver?: true | undefined
      },
    ) => gate.withPermits(1)(materialize(workspaceId, entries, options))
    const close = Effect.gen(function* () {
      if (closed) return
      closed = true
      if (server !== undefined) yield* Fiber.interrupt(server)
      yield* Effect.forEach([...deferred.keys()], (workspaceId) =>
        execAction(workspaceId, {
          action: "fail",
          reason: "the copy stopped",
        }),
      )
      deferred.clear()
      inputs.clear()
    })
    const execAction = (
      workspaceId: string,
      request:
        | { readonly action: "discard" }
        | {
            readonly action: "fail"
            readonly reason: ExecWorkspaceOpenFailureReason
          },
    ) =>
      identity(workspaceId).pipe(
        Effect.flatMap((fenced) => exchange({ ...fenced, ...request })),
        Effect.ignore,
      )
    const failOpen = (workspaceId: string, cause: unknown) =>
      Effect.gen(function* () {
        const pending = deferred.get(workspaceId)
        if (pending === undefined) return
        deferred.delete(workspaceId)
        failedOpens.set(workspaceId, pending.entries)
        yield* Effect.logWarning(
          `The Folder ${pending.folder} could not be opened in this environment: ${cause instanceof Error ? cause.message : String(cause)}`,
        )
        yield* execAction(workspaceId, {
          action: "fail",
          reason: openFailureReason(cause),
        })
        yield* execAction(workspaceId, { action: "discard" })
      })
    const open = (workspaceId: string, pending: DeferredOpen) =>
      materialize(workspaceId, pending.entries, {
        content: pending.content,
      }).pipe(
        Effect.withSpan("task.invocation.native.workspace.open", {
          attributes: { folder: pending.folder, workspaceId },
        }),
        Effect.tap(() => Effect.sync(() => deferred.delete(workspaceId))),
        Effect.as(true),
        Effect.catch((cause) =>
          failOpen(workspaceId, cause).pipe(Effect.as(false)),
        ),
      )
    const serve = Effect.gen(function* () {
      while (deferred.size > 0) {
        const polled = yield* exchange({
          ...(yield* identity("visor:deferred-folders")),
          action: "pending",
        })
        for (const workspaceId of polled.failedWorkspaces ?? [])
          yield* failOpen(
            workspaceId,
            refused("The guest stopped waiting for its copy."),
          )
        for (const workspaceId of polled.pendingWorkspaces ?? []) {
          const pending = deferred.get(workspaceId)
          if (pending === undefined) continue
          yield* gate.withPermits(1)(open(workspaceId, pending))
        }
        if (deferred.size > 0) yield* Effect.sleep("100 millis")
      }
    }).pipe(
      Effect.catch((cause) =>
        Effect.gen(function* () {
          failure = cause instanceof Error ? cause : refused(String(cause))
          yield* Deferred.fail(failed, failure)
          for (const workspaceId of deferred.keys())
            yield* execAction(workspaceId, {
              action: "fail",
              reason: "the copy stopped",
            })
        }),
      ),
      Effect.ensuring(
        Effect.sync(() => {
          serving = false
        }),
      ),
    )
    const defer = (
      workspaceId: string,
      source: ReadonlyArray<Entry>,
      options: {
        readonly content: ExecWorkspaceContentReader
        readonly folder: string
      },
    ) =>
      Effect.gen(function* () {
        if (failure !== undefined) return yield* Effect.fail(failure)
        if (closed)
          return yield* Effect.fail(
            refused("Exec server workspace transfer is closed."),
          )
        const entries = yield* Schema.decodeUnknownEffect(
          Schema.Array(ExecWorkspaceEntrySchema),
        )(sortedEntries(source))
        if (new Set(entries.map((entry) => entry.path)).size !== entries.length)
          return yield* Effect.fail(
            refused("Exec server workspace inputs contain duplicate paths."),
          )
        const inputFingerprint = yield* digest(
          new TextEncoder().encode(JSON.stringify(entries)),
        )
        const response = yield* exchange({
          ...(yield* identity(workspaceId)),
          action: "defer",
          inputFingerprint,
        })
        inputs.set(workspaceId, { entries, content: options.content })
        if (response.loadState === "ready") return response.root
        if (
          response.loadState !== "deferred" &&
          response.loadState !== "requested"
        )
          return yield* Effect.fail(
            refused(
              "The exec server cannot load the secondary Folder when it is opened.",
            ),
          )
        deferred.set(workspaceId, {
          entries,
          content: options.content,
          folder: options.folder,
        })
        if (!serving) {
          serving = true
          server = yield* Effect.forkIn(serve, scope)
        }
        return response.root
      })
    yield* Effect.addFinalizer(() => close)
    return {
      materialize: lockedMaterialize,
      materializeKeyed: (...given: Parameters<typeof materializeKeyed>) =>
        gate.withPermits(1)(materializeKeyed(...given)),
      update: (...given: Parameters<typeof update>) =>
        gate.withPermits(1)(update(...given)),
      holds: (workspaceId: string) => known.has(workspaceId),
      onDisk: (workspaceId: string) => onDisk.has(workspaceId),
      survey: (workspaceId: string) =>
        diskCall(workspaceId, "survey").pipe(
          Effect.map((answer) =>
            Buffer.from(answer.data, "base64")
              .toString("utf8")
              .split("\n")
              .filter((line) => line.length > 2)
              .map((line) => ({
                path: line.slice(2),
                directory: line.startsWith("d "),
              })),
          ),
        ),
      seal: (workspaceId: string, drop: ReadonlyArray<string>) =>
        diskCall(
          workspaceId,
          "seal",
          Buffer.from(drop.join("\u0000")).toString("base64"),
        ).pipe(Effect.asVoid),
      thaw: (workspaceId: string) =>
        diskCall(workspaceId, "thaw").pipe(Effect.asVoid),
      letDiskGo: (workspaceId: string, serial: string) =>
        gate.withPermits(1)(
          identity(workspaceId).pipe(
            Effect.flatMap((base) =>
              exchange({ ...base, action: "letGo", disk: serial }),
            ),
            Effect.asVoid,
          ),
        ),
      hold: (workspaceId: string, changes: ExecWorkspaceChanges) =>
        gate.withPermits(1)(
          Effect.sync(() => {
            const held = known.get(workspaceId)
            if (held === undefined) return false
            known.set(workspaceId, {
              ...held,
              entries: withWorkspaceChanges(held.entries, changes),
            })
            return true
          }),
        ),
      defer: (...input: Parameters<typeof defer>) =>
        gate.withPermits(1)(defer(...input)),
      capture: (workspaceId: string) =>
        gate.withPermits(1)(
          capture(workspaceId, undefined).pipe(
            Effect.map((captured) => captured.entries),
          ),
        ),
      captureChanges: (workspaceId: string, since: string | null) =>
        gate.withPermits(1)(capture(workspaceId, since)),
      read,
      discard,
      discardAll: (kept: ReadonlySet<string> = new Set()) =>
        gate.withPermits(1)(
          Effect.forEach(
            [
              ...new Set([
                ...known.keys(),
                ...materialized.keys(),
                ...deferred.keys(),
                ...failedOpens.keys(),
              ]),
            ].filter((workspaceId) => !kept.has(workspaceId)),
            (workspaceId) => discard(workspaceId).pipe(Effect.ignore),
            { discard: true },
          ),
        ),
      keep: (...given: Parameters<typeof keep>) =>
        gate.withPermits(1)(keep(...given)),
      failure: Deferred.await(failed),
      close,
    }
  })
