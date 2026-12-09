import { Effect, Ref, Schema, Stream } from "effect"
import type { ChildProcessSpawner } from "effect/process"
import { spawnHostCommand } from "#visor/shared/host-process"

export const APPLE_VIRTUALIZATION_HOST_COMMAND_MAX_OUTPUT_BYTES = 65_536

export class AppleVirtualizationHostCommandError extends Schema.TaggedError<AppleVirtualizationHostCommandError>()(
  "AppleVirtualizationHostCommandError",
  {
    code: Schema.Literals([
      "spawn_failed",
      "exit_nonzero",
      "output_limit",
      "output_invalid",
    ]),
    executable: Schema.String,
    message: Schema.String,
  },
) {}

export type AppleVirtualizationHostCommandOutput = {
  readonly stdout: string
  readonly stderr: string
}

type OutputStream = Stream.Stream<Uint8Array, unknown>

function concatBytes(chunks: Iterable<Uint8Array>) {
  const values = Array.from(chunks)
  const size = values.reduce((total, value) => total + value.byteLength, 0)
  const result = new Uint8Array(size)
  let offset = 0
  for (const value of values) {
    result.set(value, offset)
    offset += value.byteLength
  }
  return result
}

export function runBoundedHostCommand(input: {
  readonly executable: string
  readonly arguments_: ReadonlyArray<string>
}): Effect.Effect<
  AppleVirtualizationHostCommandOutput,
  AppleVirtualizationHostCommandError,
  ChildProcessSpawner.ChildProcessSpawner
> {
  const failure = (
    code: AppleVirtualizationHostCommandError["code"],
    message: string,
  ) =>
    new AppleVirtualizationHostCommandError({
      code,
      executable: input.executable,
      message,
    })
  return Effect.scoped(
    Effect.gen(function* () {
      const handle = yield* spawnHostCommand(
        input.executable,
        input.arguments_,
        {
          detached: false,
          stdin: "ignore",
          stdout: "pipe",
          stderr: "pipe",
        },
      ).pipe(
        Effect.mapError(() =>
          failure(
            "spawn_failed",
            "Apple Virtualization host command could not be spawned.",
          ),
        ),
      )
      const capturedBytes = yield* Ref.make(0)
      const collect = (stream: OutputStream) =>
        stream.pipe(
          Stream.mapError(() =>
            failure(
              "spawn_failed",
              "Apple Virtualization host command output could not be read.",
            ),
          ),
          Stream.mapEffect((chunk) =>
            Ref.modify(capturedBytes, (current) => {
              const next = current + chunk.byteLength
              return [next, next]
            }).pipe(
              Effect.flatMap((next) =>
                next > APPLE_VIRTUALIZATION_HOST_COMMAND_MAX_OUTPUT_BYTES
                  ? Effect.fail(
                      failure(
                        "output_limit",
                        "Apple Virtualization host command output exceeded its bound.",
                      ),
                    )
                  : Effect.succeed(chunk),
              ),
            ),
          ),
          Stream.runCollect,
          Effect.map(concatBytes),
        )
      const [stdoutBytes, stderrBytes, exitCode] = yield* Effect.all(
        [
          collect(handle.stdout),
          collect(handle.stderr),
          handle.exitCode.pipe(
            Effect.mapError(() =>
              failure(
                "spawn_failed",
                "Apple Virtualization host command exit could not be observed.",
              ),
            ),
          ),
        ],
        { concurrency: 3 },
      )
      const decode = (bytes: Uint8Array) =>
        Effect.try({
          try: () => new TextDecoder("utf-8", { fatal: true }).decode(bytes),
          catch: () =>
            failure(
              "output_invalid",
              "Apple Virtualization host command output was not UTF-8.",
            ),
        })
      const output: AppleVirtualizationHostCommandOutput = {
        stdout: yield* decode(stdoutBytes),
        stderr: yield* decode(stderrBytes),
      }
      if (Number(exitCode) !== 0) {
        return yield* Effect.fail(
          failure(
            "exit_nonzero",
            `Apple Virtualization host command exited with ${String(exitCode)}.`,
          ),
        )
      }
      return output
    }),
  )
}
