import {
  NonNegativeIntegerSchema,
  PositiveIntegerSchema,
  RefSchema,
} from "#visor/shared/primitives"
import { Context, Effect, Schema } from "effect"
import type { FirecrackerEgressRoutePlan } from "#visor/firecracker/egress-route"

export const FirecrackerCellTargetSchema = Schema.Struct({
  placeId: RefSchema,
  generation: PositiveIntegerSchema,
  fence: PositiveIntegerSchema,
  sliceRef: RefSchema,
  jailerId: RefSchema,
})

export type FirecrackerCellTarget = Schema.Schema.Type<
  typeof FirecrackerCellTargetSchema
>

const FirecrackerVmmApiPathSchema = Schema.String.check(
  Schema.isPattern(/^\/[A-Za-z0-9/_-]*$/u),
  Schema.isMaxLength(256),
)

export const FirecrackerVmmCallSchema = Schema.Struct({
  method: Schema.Literals(["PUT", "PATCH", "GET"]),
  path: FirecrackerVmmApiPathSchema,
  body: Schema.NullOr(Schema.Json),
})

export type FirecrackerVmmCall = Schema.Schema.Type<
  typeof FirecrackerVmmCallSchema
>

export const FirecrackerVmmResponseSchema = Schema.Struct({
  status: Schema.Int.check(
    Schema.isGreaterThanOrEqualTo(100),
    Schema.isLessThanOrEqualTo(599),
  ),
  body: Schema.NullOr(Schema.Json),
})

export type FirecrackerVmmResponse = Schema.Schema.Type<
  typeof FirecrackerVmmResponseSchema
>

const FirecrackerHostBrokerErrorCodeSchema = Schema.Literals([
  "cell_unknown",
  "api_unreachable",
  "api_refused",
  "disk_operation_failed",
  "network_operation_failed",
  "deadline_exceeded",
  "schema_refused",
])

export class FirecrackerHostBrokerError extends Schema.TaggedError<FirecrackerHostBrokerError>()(
  "FirecrackerHostBrokerError",
  {
    code: FirecrackerHostBrokerErrorCodeSchema,
    operation: Schema.String,
    message: Schema.String,
  },
) {}

export const FirecrackerSliceSampleSchema = Schema.Struct({
  rssBytes: NonNegativeIntegerSchema,
  cpuTimeMs: NonNegativeIntegerSchema,
  processCount: NonNegativeIntegerSchema,
})

export type FirecrackerSliceSample = Schema.Schema.Type<
  typeof FirecrackerSliceSampleSchema
>

export type FirecrackerJsonValue = Schema.Schema.Type<typeof Schema.Json>

export const FirecrackerOwnedOperationSchema = Schema.Union([
  Schema.Struct({ operation: Schema.Literal("dial_target") }),
  Schema.Struct({
    operation: Schema.Literal("vmm"),
    call: FirecrackerVmmCallSchema,
  }),
  Schema.Struct({ operation: Schema.Literal("sample") }),
  Schema.Struct({
    operation: Schema.Literal("export_machine"),
    directory: Schema.String.check(
      Schema.isMinLength(1),
      Schema.isMaxLength(4_096),
    ),
    part: Schema.Literals(["disk", "state"]),
  }),
  Schema.Struct({
    operation: Schema.Literal("folder_disk_place"),
    slot: PositiveIntegerSchema,
    source: Schema.NullOr(
      Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(4_096)),
    ),
    bytes: PositiveIntegerSchema,
  }),
  Schema.Struct({
    operation: Schema.Literal("folder_disk_export"),
    slot: PositiveIntegerSchema,
    directory: Schema.String.check(
      Schema.isMinLength(1),
      Schema.isMaxLength(4_096),
    ),
  }),
])

export type FirecrackerOwnedOperation = Schema.Schema.Type<
  typeof FirecrackerOwnedOperationSchema
>

export const FirecrackerOwnedCommandSchema = Schema.Struct({
  target: FirecrackerCellTargetSchema,
  command: FirecrackerOwnedOperationSchema,
})

export interface FirecrackerOwnedCellContext {
  readonly networkNamespace: string
  readonly placeId: string
  readonly generation: number
  readonly fence: number
  readonly memoryBytes: number
  readonly jailRoot: string
  readonly apiSocket: string
  readonly cgroup: string
}

export interface FirecrackerHostBrokerApi {
  readonly vmm: {
    readonly call: (
      target: FirecrackerCellTarget,
      call: FirecrackerVmmCall,
    ) => Effect.Effect<FirecrackerVmmResponse, FirecrackerHostBrokerError>
  }
  readonly network: {
    readonly applyRoute: (
      target: FirecrackerCellTarget,
      plan: FirecrackerEgressRoutePlan,
    ) => Effect.Effect<void, FirecrackerHostBrokerError>
    readonly releaseRoute: (
      target: FirecrackerCellTarget,
    ) => Effect.Effect<void, FirecrackerHostBrokerError>
    readonly attachSetupUplink: (
      target: FirecrackerCellTarget,
      slotIndex: number,
    ) => Effect.Effect<void, FirecrackerHostBrokerError>
    readonly detachSetupUplink: (
      slotIndex: number,
    ) => Effect.Effect<void, FirecrackerHostBrokerError>
  }
  readonly slice: {
    readonly sample: (
      target: FirecrackerCellTarget,
    ) => Effect.Effect<FirecrackerSliceSample, FirecrackerHostBrokerError>
  }
}

export class FirecrackerHostBroker extends Context.Service<
  FirecrackerHostBroker,
  FirecrackerHostBrokerApi
>()("@outermachines/visor/firecracker/FirecrackerHostBroker") {}

export const requireFirecrackerVmmSuccess = (
  operation: string,
  response: FirecrackerVmmResponse,
): Effect.Effect<FirecrackerVmmResponse, FirecrackerHostBrokerError> =>
  response.status >= 200 && response.status < 300
    ? Effect.succeed(response)
    : Effect.fail(
        new FirecrackerHostBrokerError({
          code: "api_refused",
          operation,
          message: `Firecracker API refused ${operation} with status ${response.status}.`,
        }),
      )
