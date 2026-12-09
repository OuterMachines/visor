import { ExecFenceMetadataSchema } from "#visor/agent/protocol"
import { ExecFenceInstallPlanSchema } from "#visor/agent/fence"
import {
  PositiveIntegerSchema,
  RefSchema,
  Sha256Schema,
} from "#visor/shared/primitives"
import { Effect, Schema } from "effect"
import { CellSlicePlanSchema } from "#visor/firecracker/cell-slice"
import { strictBoundaryDecodeOptions } from "#visor/firecracker/schema-boundary"

export const FirecrackerArchitectureSchema = Schema.Literals([
  "aarch64",
  "x86_64",
])

export const FirecrackerPinnedArtifactSchema = Schema.Struct({
  artifactRef: RefSchema,
  digest: Sha256Schema,
  version: RefSchema,
  architecture: FirecrackerArchitectureSchema,
})

export type FirecrackerPinnedArtifact = Schema.Schema.Type<
  typeof FirecrackerPinnedArtifactSchema
>

export const FirecrackerPinnedArtifactsSchema = Schema.Struct({
  firecracker: FirecrackerPinnedArtifactSchema,
  jailer: FirecrackerPinnedArtifactSchema,
  guestKernel: FirecrackerPinnedArtifactSchema,
  rootfs: FirecrackerPinnedArtifactSchema,
})

export type FirecrackerPinnedArtifacts = Schema.Schema.Type<
  typeof FirecrackerPinnedArtifactsSchema
>

export const FirecrackerResourceReservationSchema = Schema.Struct({
  vcpuCount: PositiveIntegerSchema,
  memoryBytes: PositiveIntegerSchema,
  diskBytes: PositiveIntegerSchema,
  overcommit: Schema.Literal(false),
})

export type FirecrackerResourceReservation = Schema.Schema.Type<
  typeof FirecrackerResourceReservationSchema
>

export const FirecrackerCellAdmissionSchema = Schema.Struct({
  operation: Schema.Literal("allocate_cell"),
  providerId: Schema.Literal("visor-firecracker"),
  placeId: RefSchema,
  generation: PositiveIntegerSchema,
  fence: PositiveIntegerSchema,
  architecture: FirecrackerArchitectureSchema,
  workspaceIsolationOwner: Schema.Literal("place_owned"),
  reservation: FirecrackerResourceReservationSchema,
  slice: CellSlicePlanSchema,
  artifacts: FirecrackerPinnedArtifactsSchema,
  execFenceInstall: ExecFenceInstallPlanSchema,
})

export type FirecrackerCellAdmission = Schema.Schema.Type<
  typeof FirecrackerCellAdmissionSchema
>

const FirecrackerCellStartSchema = Schema.Struct({
  operation: Schema.Literal("start_cell"),
  placeId: RefSchema,
  generation: PositiveIntegerSchema,
  fence: PositiveIntegerSchema,
  execFence: ExecFenceMetadataSchema,
})

const FirecrackerCellFenceSchema = Schema.Struct({
  operation: Schema.Literal("fence_cell"),
  placeId: RefSchema,
  generation: PositiveIntegerSchema,
  fence: PositiveIntegerSchema,
  execFence: ExecFenceMetadataSchema,
  target: Schema.Literal("whole_slice"),
})

const FirecrackerCellReleaseSchema = Schema.Struct({
  operation: Schema.Literal("release_cell"),
  placeId: RefSchema,
  generation: PositiveIntegerSchema,
  fence: PositiveIntegerSchema,
  execFence: ExecFenceMetadataSchema,
  target: Schema.Literal("whole_slice"),
})

export const FirecrackerCellBrokerOperationSchema = Schema.Union([
  FirecrackerCellAdmissionSchema,
  FirecrackerCellStartSchema,
  FirecrackerCellFenceSchema,
  FirecrackerCellReleaseSchema,
])

type FirecrackerCellBoundaryValue = Schema.Schema.Type<typeof Schema.Unknown>

export const decodeFirecrackerCellOperation = (
  boundaryValue: FirecrackerCellBoundaryValue,
) =>
  Schema.decodeUnknownEffect(
    FirecrackerCellBrokerOperationSchema,
    strictBoundaryDecodeOptions,
  )(boundaryValue)

class FirecrackerCellContractError extends Schema.TaggedError<FirecrackerCellContractError>()(
  "FirecrackerCellContractError",
  {
    code: Schema.Literals([
      "schema_refused",
      "slice_topology_invalid",
      "lineage_mismatch",
    ]),
    message: Schema.String,
  },
) {}

export const requireFirecrackerCellAdmission = (
  boundaryValue: FirecrackerCellBoundaryValue,
): Effect.Effect<FirecrackerCellAdmission, FirecrackerCellContractError> =>
  Schema.decodeUnknownEffect(
    FirecrackerCellAdmissionSchema,
    strictBoundaryDecodeOptions,
  )(boundaryValue).pipe(
    Effect.mapError(
      () =>
        new FirecrackerCellContractError({
          code: "schema_refused",
          message: "Firecracker cell admission was refused.",
        }),
    ),
  )
