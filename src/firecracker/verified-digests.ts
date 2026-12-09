import { stat } from "node:fs/promises"
import { Sha256Schema } from "#visor/shared/primitives"
import { Effect, FileSystem, Option, Schema } from "effect"

const VerifiedDigestsSchema = Schema.Record(
  Schema.String,
  Schema.Struct({
    identity: Schema.String,
    sha256: Sha256Schema,
  }),
)
export type VerifiedDigests = Schema.Schema.Type<typeof VerifiedDigestsSchema>

const decodeVerifiedDigests = Schema.decodeUnknownEffect(
  Schema.fromJsonString(VerifiedDigestsSchema),
  { onExcessProperty: "error" },
)

export const fileIdentityOf = (filePath: string) =>
  Effect.tryPromise(() => stat(filePath, { bigint: true })).pipe(
    Effect.map((info) =>
      [info.dev, info.ino, info.size, info.mtimeMs, info.ctimeNs].join(":"),
    ),
    Effect.option,
  )

export const fileIdentityAcrossLinksOf = (filePath: string) =>
  Effect.tryPromise(() => stat(filePath, { bigint: true })).pipe(
    Effect.map((info) =>
      [info.dev, info.ino, info.size, info.mtimeNs].join(":"),
    ),
    Effect.option,
  )

export const readVerifiedDigests = (recordPath: string) =>
  Effect.flatMap(FileSystem.FileSystem, (fs) =>
    fs.readFileString(recordPath).pipe(
      Effect.flatMap(decodeVerifiedDigests),
      Effect.orElseSucceed((): VerifiedDigests => ({})),
    ),
  )

export const writeVerifiedDigests = (
  recordPath: string,
  record: VerifiedDigests,
) =>
  Effect.flatMap(FileSystem.FileSystem, (fs) =>
    fs.writeFileString(recordPath, `${JSON.stringify(record)}\n`, {
      mode: 0o600,
    }),
  )

export const keptOnlyByThisUser = (directory: string) =>
  Effect.flatMap(FileSystem.FileSystem, (fs) =>
    Effect.gen(function* () {
      const info = yield* fs.stat(directory)
      return (
        (yield* fs.realPath(directory)) === directory &&
        info.type === "Directory" &&
        Option.getOrUndefined(info.uid) === process.getuid?.() &&
        (info.mode & 0o022) === 0
      )
    }).pipe(Effect.orElseSucceed(() => false)),
  )
