import { Effect, type FileSystem, Option } from "effect"

const ESCAPE = 0x1b
const BELL = 0x07
const TAB = 0x09
const NEWLINE = 0x0a
const SPACE = 0x20
const DELETE = 0x7f
const LAST_C1 = 0x9f

const isControl = (code: number) =>
  code !== TAB &&
  code !== NEWLINE &&
  (code < SPACE || (code >= DELETE && code <= LAST_C1))

const escapeLength = (text: string, start: number) => {
  const kind = text.charCodeAt(start + 1)
  if (Number.isNaN(kind)) return 1
  if (kind === 0x5b) {
    let index = start + 2
    while (index < text.length) {
      const code = text.charCodeAt(index)
      index += 1
      if (code >= 0x40 && code <= 0x7e) break
    }
    return index - start
  }
  if (kind === 0x5d) {
    let index = start + 2
    while (index < text.length) {
      const code = text.charCodeAt(index)
      if (code === BELL) return index + 1 - start
      if (code === ESCAPE && text.charCodeAt(index + 1) === 0x5c)
        return index + 2 - start
      index += 1
    }
    return index - start
  }
  return 2
}

export const printableText = (text: string) => {
  let out = ""
  let index = 0
  while (index < text.length) {
    const code = text.charCodeAt(index)
    if (code === ESCAPE) {
      index += escapeLength(text, index)
      continue
    }
    if (!isControl(code)) out += text[index] ?? ""
    index += 1
  }
  return out
}

export const readConsoleTail = (input: {
  readonly fs: FileSystem.FileSystem
  readonly path: string
  readonly tailBytes: number
  readonly lineCharacters: number
  readonly lines: number
}): Effect.Effect<ReadonlyArray<string>> =>
  Effect.scoped(
    Effect.gen(function* () {
      const size = Number((yield* input.fs.stat(input.path)).size)
      const start = Math.max(0, size - input.tailBytes)
      const file = yield* input.fs.open(input.path, { flag: "r" })
      yield* file.seek(BigInt(start), "start")
      const read = yield* file.readAlloc(size - start)
      return Option.match(read, {
        onNone: () => "",
        onSome: (bytes) => new TextDecoder().decode(bytes),
      })
    }),
  ).pipe(
    Effect.orElseSucceed(() => ""),
    Effect.map((text) =>
      text
        .split("\n")
        .map((line) =>
          printableText(line).trimEnd().slice(0, input.lineCharacters),
        )
        .filter((line) => line.trim().length > 0)
        .slice(-input.lines),
    ),
  )
