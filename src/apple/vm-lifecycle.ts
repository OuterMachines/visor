import { Clock, Effect, Ref, Schema } from "effect"
import type {
  AppleVirtualizationBrokerClientError,
  AppleVirtualizationBrokerSessionApi,
} from "#visor/apple/broker-client"
import type { AppleVirtualizationHelperAttestationServiceApi } from "#visor/apple/helper-attestation"
import { type AppleLease, nextLease } from "#visor/apple/lease"
import {
  APPLE_VIRTUALIZATION_BROKER_PROTOCOL_VERSION,
  type AppleVirtualizationBrokerObservation,
  type AppleVirtualizationBrokerOperation,
  type AppleVirtualizationBrokerOperationKind,
  type AppleVirtualizationPackCacheDisk,
  type AppleVirtualizationBrokerRefusalCode,
  type AppleVirtualizationBrokerRequest,
  type AppleVirtualizationBrokerResourceSample,
  type AppleVirtualizationBrokerResponse,
  AppleVirtualizationBrokerRefusalCodeSchema,
  AppleVirtualizationMachineBindingSchema,
  AppleVirtualizationVmIdSchema,
  VIRTUALIZATION_BROKER_REQUEST_SCHEMA_VERSION,
} from "#visor/apple/protocol"
import { awaitAppleVirtualizationSeal } from "#visor/apple/snapshots"
import { randomBytes } from "#visor/shared/crypto"
import * as Hex from "effect/encoding/Hex"

export const AppleVirtualizationMachineIdentitySchema =
  AppleVirtualizationMachineBindingSchema

export type AppleVirtualizationMachineIdentity = Schema.Schema.Type<
  typeof AppleVirtualizationMachineIdentitySchema
>

export const AppleVirtualizationVmBindingsSchema = Schema.Struct({
  vmId: AppleVirtualizationVmIdSchema,
  machine: AppleVirtualizationMachineIdentitySchema,
})

export type AppleVirtualizationVmBindings = Schema.Schema.Type<
  typeof AppleVirtualizationVmBindingsSchema
>

export type AppleVirtualizationLifecycleBoundaryValue = Schema.Schema.Type<
  typeof Schema.Unknown
>

export const APPLE_VIRTUALIZATION_REQUEST_LIFETIME_MS = 10_000

export class AppleVirtualizationLifecycleError extends Schema.TaggedError<AppleVirtualizationLifecycleError>()(
  "AppleVirtualizationLifecycleError",
  {
    code: Schema.Union([
      AppleVirtualizationBrokerRefusalCodeSchema,
      Schema.Literals([
        "broker_failed",
        "client_failed",
        "attestation_refused",
      ]),
    ]),
    operation: Schema.String,
    message: Schema.String,
    retryable: Schema.Boolean,
  },
) {}

export type AppleVirtualizationAcceptedResult = Extract<
  AppleVirtualizationBrokerResponse["result"],
  { _tag: "accepted" }
>

export interface AppleVirtualizationVmApi {
  readonly lease: Effect.Effect<AppleLease>
  readonly submit: (
    operation: AppleVirtualizationBrokerOperation,
  ) => Effect.Effect<
    AppleVirtualizationBrokerResponse,
    AppleVirtualizationLifecycleError
  >
  readonly accepted: (
    operation: AppleVirtualizationBrokerOperation,
  ) => Effect.Effect<
    AppleVirtualizationAcceptedResult,
    AppleVirtualizationLifecycleError
  >
  readonly transferLease: <E = never>(options?: {
    readonly expiresAtEpochMs?: number | undefined
    readonly recordPending?:
      | ((next: AppleLease) => Effect.Effect<void, E>)
      | undefined
  }) => Effect.Effect<AppleLease, AppleVirtualizationLifecycleError | E>
  readonly renewLease: (
    expiresAtEpochMs: number,
  ) => Effect.Effect<AppleLease, AppleVirtualizationLifecycleError>
  readonly preflight: Effect.Effect<
    AppleVirtualizationBrokerObservation,
    AppleVirtualizationLifecycleError
  >
  readonly allocate: Effect.Effect<
    AppleVirtualizationBrokerObservation,
    AppleVirtualizationLifecycleError
  >
  readonly exportPackCache: (input: {
    readonly attemptRef: string
    readonly stagingRef: string
    readonly publishedRef: string
  }) => Effect.Effect<
    AppleVirtualizationPackCacheDisk,
    AppleVirtualizationLifecycleError
  >
  readonly quiesce: (
    attemptRef: string,
  ) => Effect.Effect<
    AppleVirtualizationBrokerObservation,
    AppleVirtualizationLifecycleError
  >
  readonly observe: Effect.Effect<
    AppleVirtualizationBrokerObservation,
    AppleVirtualizationLifecycleError
  >
  readonly sample: Effect.Effect<
    AppleVirtualizationBrokerResourceSample,
    AppleVirtualizationLifecycleError
  >
  readonly release: Effect.Effect<
    AppleVirtualizationBrokerObservation,
    AppleVirtualizationLifecycleError
  >
  readonly recover: Effect.Effect<
    AppleVirtualizationBrokerObservation,
    AppleVirtualizationLifecycleError
  >
}

const decodeBindings = Schema.decodeUnknownEffect(
  AppleVirtualizationVmBindingsSchema,
  { onExcessProperty: "error" },
)

function lifecycleError(
  code: AppleVirtualizationLifecycleError["code"],
  operation: AppleVirtualizationBrokerOperationKind,
  message: string,
  retryable = false,
) {
  return new AppleVirtualizationLifecycleError({
    code,
    operation,
    message,
    retryable,
  })
}

function refusalCode(code: string): AppleVirtualizationBrokerRefusalCode {
  return Schema.is(AppleVirtualizationBrokerRefusalCodeSchema)(code)
    ? code
    : "broker_implementation_unavailable"
}

export function makeAppleVirtualizationVm(input: {
  readonly session: AppleVirtualizationBrokerSessionApi
  readonly bindings: AppleVirtualizationLifecycleBoundaryValue
  readonly lease: Ref.Ref<AppleLease>
  readonly pendingLease?: AppleLease | undefined
  readonly helperObservation: AppleVirtualizationLifecycleBoundaryValue
  readonly observeHelper?: Effect.Effect<
    AppleVirtualizationLifecycleBoundaryValue,
    Error
  >
  readonly attestation: AppleVirtualizationHelperAttestationServiceApi
  readonly packCacheRef?: string
}): Effect.Effect<AppleVirtualizationVmApi, AppleVirtualizationLifecycleError> {
  return Effect.gen(function* () {
    const bindings = yield* decodeBindings(input.bindings).pipe(
      Effect.mapError(() =>
        lifecycleError(
          "attestation_refused",
          "preflight",
          "Apple Virtualization VM bindings failed strict decoding.",
        ),
      ),
    )
    const counter = yield* Ref.make(0)
    const pending = yield* Ref.make(input.pendingLease)

    const bind = (
      operation: AppleVirtualizationBrokerOperation,
      lease: AppleLease,
    ): Effect.Effect<
      AppleVirtualizationBrokerRequest,
      AppleVirtualizationLifecycleError
    > =>
      Effect.gen(function* () {
        const helperObservation = input.observeHelper
          ? yield* input.observeHelper.pipe(
              Effect.mapError((error) =>
                lifecycleError(
                  "attestation_refused",
                  operation._tag,
                  error.message,
                ),
              ),
            )
          : input.helperObservation
        const nowEpochMs = yield* Clock.currentTimeMillis
        const sequence = yield* Ref.updateAndGet(
          counter,
          (current) => current + 1,
        )
        const entropy = yield* randomBytes(8).pipe(Effect.orDie)
        const draft = {
          schemaVersion: VIRTUALIZATION_BROKER_REQUEST_SCHEMA_VERSION,
          protocolVersion: APPLE_VIRTUALIZATION_BROKER_PROTOCOL_VERSION,
          vmId: bindings.vmId,
          lease: { leaseId: lease.leaseId, epoch: lease.epoch },
          requestNonce: `nonce:${String(lease.epoch)}:${String(sequence)}:${Hex.encode(entropy)}`,
          issuedAtEpochMs: nowEpochMs,
          expiresAtEpochMs:
            nowEpochMs + APPLE_VIRTUALIZATION_REQUEST_LIFETIME_MS,
          machine: bindings.machine,
          operation,
        }
        return yield* input.attestation
          .bindRequest({
            draft,
            helperObservation,
            lease,
            nowEpochMs,
          })
          .pipe(
            Effect.mapError((error) =>
              lifecycleError(
                "attestation_refused",
                operation._tag,
                error.message,
              ),
            ),
          )
      })

    const clientFailed =
      (operation: AppleVirtualizationBrokerOperationKind) =>
      (error: AppleVirtualizationBrokerClientError) =>
        lifecycleError(
          "client_failed",
          operation,
          error.message,
          error.code === "transport_failed",
        )

    const send = (
      operation: AppleVirtualizationBrokerOperation,
      lease: AppleLease,
    ) =>
      input.session
        .submit(bind(operation, lease))
        .pipe(
          Effect.catchTag("AppleVirtualizationBrokerClientError", (error) =>
            Effect.fail(clientFailed(operation._tag)(error)),
          ),
        )

    const refusedAsStale = (response: AppleVirtualizationBrokerResponse) =>
      response.result._tag === "refused" &&
      response.result.code === "stale_lease"

    const submit = (operation: AppleVirtualizationBrokerOperation) =>
      Effect.gen(function* () {
        const lease = yield* Ref.get(input.lease)
        const response = yield* send(operation, lease)
        const waiting = yield* Ref.get(pending)
        if (
          waiting === undefined ||
          waiting.epoch <= lease.epoch ||
          !refusedAsStale(response)
        )
          return response
        const retried = yield* send(operation, waiting)
        if (refusedAsStale(retried)) return response
        yield* Ref.set(input.lease, waiting)
        yield* Ref.set(pending, undefined)
        return retried
      })

    const acceptedResult = (
      operation: AppleVirtualizationBrokerOperation,
      response: AppleVirtualizationBrokerResponse,
    ): Effect.Effect<
      AppleVirtualizationAcceptedResult,
      AppleVirtualizationLifecycleError
    > => {
      const result = response.result
      if (result._tag === "accepted") return Effect.succeed(result)
      if (result._tag === "refused") {
        return Effect.fail(
          lifecycleError(
            refusalCode(result.code),
            operation._tag,
            result.message,
            result.retryable,
          ),
        )
      }
      return Effect.fail(
        lifecycleError("broker_failed", operation._tag, result.message),
      )
    }

    const accepted = (operation: AppleVirtualizationBrokerOperation) =>
      submit(operation).pipe(
        Effect.flatMap((response) => acceptedResult(operation, response)),
      )

    const observed = (operation: AppleVirtualizationBrokerOperation) =>
      accepted(operation).pipe(Effect.map((result) => result.observation))

    const transferLease: AppleVirtualizationVmApi["transferLease"] = (
      options,
    ) =>
      Effect.gen(function* () {
        if ((yield* Ref.get(pending)) !== undefined)
          yield* observed({ _tag: "observe" })
        const current = yield* Ref.get(input.lease)
        const next = yield* nextLease(current, options?.expiresAtEpochMs)
        if (options?.recordPending !== undefined)
          yield* options.recordPending(next)
        yield* Ref.set(pending, next)
        const operation: AppleVirtualizationBrokerOperation = {
          _tag: "lease_transfer",
          nextKey: next.key,
          expiresAtEpochMs: next.expiresAtEpochMs,
        }
        yield* send(operation, current).pipe(
          Effect.flatMap((response) => acceptedResult(operation, response)),
        )
        yield* Ref.set(input.lease, next)
        yield* Ref.set(pending, undefined)
        return next
      })

    const renewLease = (expiresAtEpochMs: number) =>
      observed({ _tag: "lease_renew", expiresAtEpochMs }).pipe(
        Effect.andThen(
          Ref.updateAndGet(input.lease, (lease) => ({
            ...lease,
            expiresAtEpochMs,
          })),
        ),
      )

    return {
      lease: Ref.get(input.lease),
      submit,
      accepted,
      transferLease,
      renewLease,
      preflight: observed({ _tag: "preflight" }),
      allocate: observed(
        input.packCacheRef !== undefined
          ? { _tag: "allocate", packCacheRef: input.packCacheRef }
          : { _tag: "allocate" },
      ),
      exportPackCache: (input_) =>
        accepted({
          _tag: "export_pack_cache",
          attemptRef: input_.attemptRef,
          packCacheRef: input_.stagingRef,
        }).pipe(
          Effect.andThen(
            awaitAppleVirtualizationSeal(
              accepted({
                _tag: "seal_pack_cache",
                packCacheRef: input_.stagingRef,
                publishedRef: input_.publishedRef,
              }),
            ),
          ),
          Effect.map((sealed) => sealed.packCacheDisk),
          Effect.catchTag("AppleVirtualizationPackCacheError", (error) =>
            Effect.fail(
              lifecycleError("broker_failed", "seal_pack_cache", error.message),
            ),
          ),
        ),
      quiesce: (attemptRef) => observed({ _tag: "quiesce", attemptRef }),
      observe: observed({ _tag: "observe" }),
      sample: accepted({ _tag: "sample" }).pipe(
        Effect.flatMap((result) =>
          "resourceSample" in result
            ? Effect.succeed(result.resourceSample)
            : Effect.fail(
                lifecycleError(
                  "broker_failed",
                  "sample",
                  "Apple Virtualization sample returned no resource sample.",
                ),
              ),
        ),
      ),
      release: observed({ _tag: "release" }),
      recover: observed({ _tag: "recover" }),
    }
  })
}
