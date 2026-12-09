import { Clock, Context, Effect, Layer, Ref, Schema, Stream } from "effect"
import { FileSystem } from "effect/FileSystem"
import { Path } from "effect/Path"
import {
  AppleVirtualizationHelperObservationSchema,
  type AppleVirtualizationHelperObservation,
  VIRTUALIZATION_HELPER_CODESIGN_OBSERVATION_SCHEMA_VERSION,
} from "#visor/apple/helper-attestation"
import { APPLE_VIRTUALIZATION_BROKER_PROTOCOL_VERSION } from "#visor/apple/protocol"
import { sha256Digest } from "#visor/shared/crypto"
import {
  captureProcessSpawner,
  spawnHostCommand,
} from "#visor/shared/host-process"

const codesignExecutable = "/usr/bin/codesign"
const maximumCommandOutputBytes = 65_536
const maximumHelperBytes = 268_435_456n
const maximumOutputLines = 256
const maximumOutputLineBytes = 4_096
const textEncoder = new TextEncoder()

const HelperPathSchema = Schema.Trim.check(
  Schema.isMinLength(1),
  Schema.isMaxLength(2_048),
)

export const AppleVirtualizationHelperObservationInputSchema = Schema.Struct({
  helperPath: HelperPathSchema,
})

export type AppleVirtualizationHelperObservationInput = Schema.Schema.Type<
  typeof AppleVirtualizationHelperObservationInputSchema
>

const AppleVirtualizationHelperObservationCheckpointSchema = Schema.Literals([
  "input",
  "path",
  "read",
  "strict_initial",
  "entitlement",
  "currentness",
  "strict_final",
  "output",
])

export class AppleVirtualizationHelperObservationError extends Schema.TaggedError<AppleVirtualizationHelperObservationError>()(
  "AppleVirtualizationHelperObservationError",
  {
    code: Schema.Literals([
      "helper_observation_invalid",
      "helper_path_invalid",
      "helper_io_failed",
      "helper_codesign_failed",
      "helper_codesign_output_limit",
      "helper_tamper",
    ]),
    checkpoint: AppleVirtualizationHelperObservationCheckpointSchema,
    message: Schema.String,
  },
) {}

export type AppleVirtualizationHelperObservationBoundaryValue =
  Schema.Schema.Type<typeof Schema.Unknown>

export interface AppleVirtualizationHelperObservationServiceApi {
  readonly observe: (
    input: AppleVirtualizationHelperObservationBoundaryValue,
  ) => Effect.Effect<
    AppleVirtualizationHelperObservation,
    AppleVirtualizationHelperObservationError
  >
}

export class AppleVirtualizationHelperObservationService extends Context.Service<
  AppleVirtualizationHelperObservationService,
  AppleVirtualizationHelperObservationServiceApi
>()("@outermachines/visor/apple/HelperObservationService") {}

type ObservationCheckpoint = Schema.Schema.Type<
  typeof AppleVirtualizationHelperObservationCheckpointSchema
>

type CommandOutput = {
  readonly stdout: string
  readonly stderr: string
}

type CodesignOutputStream = Stream.Stream<Uint8Array, unknown>

function observationError(
  code: AppleVirtualizationHelperObservationError["code"],
  checkpoint: ObservationCheckpoint,
  message: string,
) {
  return new AppleVirtualizationHelperObservationError({
    code,
    checkpoint,
    message,
  })
}

function invalidOutput(checkpoint: ObservationCheckpoint) {
  return observationError(
    "helper_observation_invalid",
    checkpoint,
    "Apple Virtualization helper signing output was malformed.",
  )
}

function commandFailure(checkpoint: ObservationCheckpoint) {
  return observationError(
    "helper_codesign_failed",
    checkpoint,
    "Apple Virtualization helper signing verification failed.",
  )
}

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

function decodeBoundedLines(value: string, checkpoint: ObservationCheckpoint) {
  return Effect.gen(function* () {
    if (value.includes("\u0000"))
      return yield* Effect.fail(invalidOutput(checkpoint))
    const lines = value
      .split("\n")
      .map((line) => (line.endsWith("\r") ? line.slice(0, -1) : line))
    if (lines.length > maximumOutputLines) {
      return yield* Effect.fail(invalidOutput(checkpoint))
    }
    for (const line of lines) {
      if (
        textEncoder.encode(line).byteLength > maximumOutputLineBytes ||
        !Array.from(line).every((character) => {
          const codePoint = character.codePointAt(0) ?? 0
          return codePoint === 0x09 || codePoint >= 0x20
        })
      ) {
        return yield* Effect.fail(invalidOutput(checkpoint))
      }
    }
    return lines
  })
}

function singleBoundedLine(value: string, checkpoint: ObservationCheckpoint) {
  return Effect.gen(function* () {
    const lines = yield* decodeBoundedLines(value, checkpoint)
    if (
      !(lines.length === 1 || (lines.length === 2 && lines[1]?.length === 0))
    ) {
      return yield* Effect.fail(invalidOutput(checkpoint))
    }
    const line = lines[0]
    if (line === undefined || line.length === 0) {
      return yield* Effect.fail(invalidOutput(checkpoint))
    }
    return line
  })
}

function parseVirtualizationEntitlement(
  output: CommandOutput,
  helperPath: string,
) {
  return Effect.gen(function* () {
    const lines = yield* decodeBoundedLines(output.stdout, "entitlement")
    const entitlementLines =
      lines.at(-1)?.length === 0 ? lines.slice(0, -1) : lines
    const executableLine = yield* singleBoundedLine(
      output.stderr,
      "entitlement",
    )
    const expectedLines = [
      "[Dict]",
      "\t[Key] com.apple.security.virtualization",
      "\t[Value]",
      "\t\t[Bool] true",
    ]
    if (
      executableLine !== `Executable=${helperPath}` ||
      entitlementLines.length !== expectedLines.length ||
      entitlementLines.some((line, index) => line !== expectedLines[index])
    ) {
      return yield* Effect.fail(invalidOutput("entitlement"))
    }
    return true
  })
}

const decodeInput = Schema.decodeUnknownEffect(
  AppleVirtualizationHelperObservationInputSchema,
  { onExcessProperty: "error" },
)

const decodeObservation = Schema.decodeUnknownEffect(
  AppleVirtualizationHelperObservationSchema,
  { onExcessProperty: "error" },
)

const makeAppleVirtualizationHelperObservationService = Effect.gen(
  function* () {
    const fileSystem = yield* FileSystem
    const path = yield* Path
    const provideChildProcesses = yield* captureProcessSpawner

    const digest = (bytes: Uint8Array) =>
      sha256Digest(bytes).pipe(
        Effect.mapError(() =>
          observationError(
            "helper_io_failed",
            "read",
            "Apple Virtualization helper digest could not be computed.",
          ),
        ),
      )

    const readHelper = (helperPath: string) =>
      fileSystem
        .readFile(helperPath)
        .pipe(
          Effect.mapError(() =>
            observationError(
              "helper_io_failed",
              "read",
              "Apple Virtualization helper bytes could not be read.",
            ),
          ),
        )

    const validatePath = (helperPath: string) =>
      Effect.gen(function* () {
        if (
          !path.isAbsolute(helperPath) ||
          path.normalize(helperPath) !== helperPath
        ) {
          return yield* Effect.fail(
            observationError(
              "helper_path_invalid",
              "path",
              "Apple Virtualization helper path is not canonical.",
            ),
          )
        }
        const canonicalPath = yield* fileSystem
          .realPath(helperPath)
          .pipe(
            Effect.mapError(() =>
              observationError(
                "helper_path_invalid",
                "path",
                "Apple Virtualization helper path is unavailable.",
              ),
            ),
          )
        const info = yield* fileSystem
          .stat(helperPath)
          .pipe(
            Effect.mapError(() =>
              observationError(
                "helper_path_invalid",
                "path",
                "Apple Virtualization helper path is unavailable.",
              ),
            ),
          )
        if (
          canonicalPath !== helperPath ||
          info.type !== "File" ||
          info.size <= 0n ||
          info.size > maximumHelperBytes
        ) {
          return yield* Effect.fail(
            observationError(
              "helper_path_invalid",
              "path",
              "Apple Virtualization helper path is not an authorized regular file.",
            ),
          )
        }
        return true
      })

    const runCodesign = (
      checkpoint: ObservationCheckpoint,
      arguments_: ReadonlyArray<string>,
    ) =>
      Effect.scoped(
        Effect.gen(function* () {
          const handle = yield* spawnHostCommand(
            codesignExecutable,
            arguments_,
            {
              detached: false,
              stdin: "ignore",
              stdout: "pipe",
              stderr: "pipe",
            },
          ).pipe(
            provideChildProcesses,
            Effect.mapError(() => commandFailure(checkpoint)),
          )
          const capturedBytes = yield* Ref.make(0)
          const collect = (stream: CodesignOutputStream) =>
            stream.pipe(
              Stream.mapError(() => commandFailure(checkpoint)),
              Stream.mapEffect((chunk) =>
                Ref.modify(capturedBytes, (current) => {
                  const next = current + chunk.byteLength
                  return [next, next]
                }).pipe(
                  Effect.flatMap((next) =>
                    next > maximumCommandOutputBytes
                      ? Effect.fail(
                          observationError(
                            "helper_codesign_output_limit",
                            "output",
                            "Apple Virtualization helper signing output exceeded its custody limit.",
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
                Effect.mapError(() => commandFailure(checkpoint)),
              ),
            ],
            { concurrency: 3 },
          )
          if (Number(exitCode) !== 0) {
            return yield* Effect.fail(commandFailure(checkpoint))
          }
          const decode = (bytes: Uint8Array) =>
            Effect.try({
              try: () =>
                new TextDecoder("utf-8", { fatal: true }).decode(bytes),
              catch: () => invalidOutput(checkpoint),
            })
          return {
            stdout: yield* decode(stdoutBytes),
            stderr: yield* decode(stderrBytes),
          } satisfies CommandOutput
        }),
      )

    const assertCurrent = (expectedDigest: string, bytes: Uint8Array) =>
      digest(bytes).pipe(
        Effect.flatMap((actualDigest) =>
          actualDigest === expectedDigest
            ? Effect.void
            : Effect.fail(
                observationError(
                  "helper_tamper",
                  "currentness",
                  "Apple Virtualization helper bytes changed during signing observation.",
                ),
              ),
        ),
      )

    const observe: AppleVirtualizationHelperObservationServiceApi["observe"] = (
      rawInput,
    ) =>
      Effect.gen(function* () {
        const input = yield* decodeInput(rawInput).pipe(
          Effect.mapError(() =>
            observationError(
              "helper_observation_invalid",
              "input",
              "Apple Virtualization helper observation input failed strict decoding.",
            ),
          ),
        )
        yield* validatePath(input.helperPath)
        const initialBytes = yield* readHelper(input.helperPath)
        const helperArtifactDigest = yield* digest(initialBytes)
        yield* runCodesign("strict_initial", [
          "--verify",
          "--strict",
          "--verbose=6",
          input.helperPath,
        ])
        yield* assertCurrent(
          helperArtifactDigest,
          yield* readHelper(input.helperPath),
        )
        yield* runCodesign("entitlement", [
          "--display",
          "--entitlements",
          "-",
          input.helperPath,
        ]).pipe(
          Effect.flatMap((output) =>
            parseVirtualizationEntitlement(output, input.helperPath),
          ),
        )
        yield* assertCurrent(
          helperArtifactDigest,
          yield* readHelper(input.helperPath),
        )
        yield* validatePath(input.helperPath)
        yield* runCodesign("strict_final", [
          "--verify",
          "--strict",
          "--verbose=6",
          input.helperPath,
        ])
        yield* assertCurrent(
          helperArtifactDigest,
          yield* readHelper(input.helperPath),
        )
        const observedAtEpochMs = yield* Clock.currentTimeMillis
        const helperDigestHex = helperArtifactDigest.slice("sha256:".length)
        return yield* decodeObservation({
          schemaVersion:
            VIRTUALIZATION_HELPER_CODESIGN_OBSERVATION_SCHEMA_VERSION,
          observationRef: `codesign-observation:${helperDigestHex.slice(0, 48)}`,
          verificationSource: "gateway_codesign_preflight",
          helperArtifactDigest,
          protocolVersion: APPLE_VIRTUALIZATION_BROKER_PROTOCOL_VERSION,
          signatureValidity: "valid",
          observedAtEpochMs,
        }).pipe(Effect.mapError(() => invalidOutput("output")))
      })

    return AppleVirtualizationHelperObservationService.of({ observe })
  },
)

export const appleVirtualizationHelperObservationLive = Layer.effect(
  AppleVirtualizationHelperObservationService,
  makeAppleVirtualizationHelperObservationService,
)

export function observeAppleVirtualizationHelper(
  input: AppleVirtualizationHelperObservationBoundaryValue,
) {
  return Effect.flatMap(
    AppleVirtualizationHelperObservationService,
    (service) => service.observe(input),
  )
}
