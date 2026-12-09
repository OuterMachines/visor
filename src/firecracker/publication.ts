import { Effect, FileSystem } from "effect"

export const publishFirecrackerBrokerFiles = (
  files: ReadonlyArray<{
    readonly path: string
    readonly contents: string
    readonly mode: number
  }>,
) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const owned: string[] = []
    return yield* Effect.gen(function* () {
      for (const file of files)
        yield* Effect.scoped(
          Effect.gen(function* () {
            const handle = yield* fs
              .open(file.path, { mode: file.mode, flag: "wx" })
              .pipe(
                Effect.tap(() =>
                  Effect.sync(() => {
                    owned.push(file.path)
                  }),
                ),
                Effect.uninterruptible,
              )
            yield* handle.writeAll(new TextEncoder().encode(file.contents))
          }),
        )
      return owned
    }).pipe(
      Effect.onError(() =>
        Effect.forEach(
          [...owned].reverse(),
          (target) => fs.remove(target, { force: true }),
          { discard: true },
        ).pipe(Effect.orDie),
      ),
    )
  })
