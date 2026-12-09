import { RefSchema, Sha256Schema } from "#visor/shared/primitives"
import { Effect, Schema } from "effect"
import {
  FirecrackerArchitectureSchema,
  FirecrackerPinnedArtifactsSchema,
  type FirecrackerPinnedArtifact,
  type FirecrackerPinnedArtifacts,
} from "#visor/firecracker/cell-contract"
import { strictBoundaryDecodeOptions } from "#visor/firecracker/schema-boundary"

export const FIRECRACKER_ARTIFACT_PACK_SCHEMA_VERSION =
  "visor.firecracker-runtime-pack-binding.v1" as const

const SemanticVersionSchema = Schema.String.check(
  Schema.isPattern(/^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/u),
)

const FirecrackerArtifactPackSupplySchema = Schema.Struct({
  mode: Schema.Literal("managed"),
  authority: Schema.Literal("runtime_pack_recipe"),
})

export const FirecrackerArtifactPackSchema = Schema.Struct({
  schemaVersion: Schema.Literal(FIRECRACKER_ARTIFACT_PACK_SCHEMA_VERSION),
  packId: RefSchema,
  version: SemanticVersionSchema,
  architecture: FirecrackerArchitectureSchema,
  contentAddress: Sha256Schema,
  supply: FirecrackerArtifactPackSupplySchema,
  artifacts: FirecrackerPinnedArtifactsSchema,
}).check(
  Schema.makeFilter((binding) => {
    if (
      Object.values(binding.artifacts).some(
        (artifact) => artifact.architecture !== binding.architecture,
      )
    ) {
      return "Every pinned artifact must match the pack architecture."
    }
    return binding.artifacts.firecracker.version ===
      binding.artifacts.jailer.version
      ? undefined
      : "Firecracker and Jailer must be pinned at the same version."
  }),
)

export type FirecrackerArtifactPack = Schema.Schema.Type<
  typeof FirecrackerArtifactPackSchema
>

const FirecrackerPinnedArtifactRoleSchema = Schema.Literals([
  "firecracker",
  "jailer",
  "guestKernel",
  "rootfs",
])

type FirecrackerPinnedArtifactRole = Schema.Schema.Type<
  typeof FirecrackerPinnedArtifactRoleSchema
>

const pinnedArtifactRoles: ReadonlyArray<FirecrackerPinnedArtifactRole> = [
  "firecracker",
  "jailer",
  "guestKernel",
  "rootfs",
]

const FirecrackerPinnedArtifactsRequestSchema = Schema.Struct({
  binding: FirecrackerArtifactPackSchema,
  artifacts: FirecrackerPinnedArtifactsSchema,
})

type FirecrackerArtifactPackBoundaryValue = Schema.Schema.Type<
  typeof Schema.Unknown
>

export class FirecrackerArtifactPackError extends Schema.TaggedError<FirecrackerArtifactPackError>()(
  "FirecrackerArtifactPackError",
  {
    code: Schema.Literals(["schema_refused", "artifact_mismatch"]),
    message: Schema.String,
    role: Schema.NullOr(FirecrackerPinnedArtifactRoleSchema),
  },
) {}

const packError = (
  code: FirecrackerArtifactPackError["code"],
  message: string,
  role: FirecrackerPinnedArtifactRole | null = null,
) => new FirecrackerArtifactPackError({ code, message, role })

const samePinnedArtifact = (
  left: FirecrackerPinnedArtifact,
  right: FirecrackerPinnedArtifact,
) =>
  left.artifactRef === right.artifactRef &&
  left.digest === right.digest &&
  left.version === right.version &&
  left.architecture === right.architecture

export const requireExactPinnedArtifacts = (
  boundaryValue: FirecrackerArtifactPackBoundaryValue,
): Effect.Effect<FirecrackerPinnedArtifacts, FirecrackerArtifactPackError> =>
  Schema.decodeUnknownEffect(
    FirecrackerPinnedArtifactsRequestSchema,
    strictBoundaryDecodeOptions,
  )(boundaryValue).pipe(
    Effect.mapError(() =>
      packError(
        "schema_refused",
        "Firecracker pinned-artifact request was refused.",
      ),
    ),
    Effect.flatMap(({ binding, artifacts }) => {
      const mismatch = pinnedArtifactRoles.find(
        (role) => !samePinnedArtifact(binding.artifacts[role], artifacts[role]),
      )
      return mismatch === undefined
        ? Effect.succeed(binding.artifacts)
        : Effect.fail(
            packError(
              "artifact_mismatch",
              `Admitted ${mismatch} artifact is not the exact pinned artifact.`,
              mismatch,
            ),
          )
    }),
  )
