import { Context, Effect, Layer, Schema } from "effect"
import { type AppleLease, signRequest } from "#visor/apple/lease"
import {
  APPLE_VIRTUALIZATION_BROKER_PROTOCOL_VERSION,
  AppleVirtualizationBrokerRequestDraftSchema,
  AppleVirtualizationBrokerUnsignedRequestSchema,
  type AppleVirtualizationBrokerRequest,
  AppleVirtualizationHelperAttestationBindingSchema,
  type AppleVirtualizationHelperAttestationBinding,
  VIRTUALIZATION_HELPER_ATTESTATION_SCHEMA_VERSION,
} from "#visor/apple/protocol"

export const VIRTUALIZATION_HELPER_ATTESTATION_POLICY_SCHEMA_VERSION =
  "visor-apple-helper-attestation-policy.v1" as const
export const VIRTUALIZATION_HELPER_CODESIGN_OBSERVATION_SCHEMA_VERSION =
  "visor-apple-helper-codesign-observation.v1" as const

const Sha256DigestSchema = Schema.String.check(
  Schema.isPattern(/^sha256:[a-f0-9]{64}$/u),
)
const PositiveIntegerSchema = Schema.Int.check(Schema.isGreaterThanOrEqualTo(1))
const NonNegativeIntegerSchema = Schema.Int.check(
  Schema.isGreaterThanOrEqualTo(0),
)
const BoundedStringSchema = Schema.Trim.check(
  Schema.isMinLength(1),
  Schema.isMaxLength(2048),
)

export type AppleVirtualizationHelperAttestationBoundaryValue =
  Schema.Schema.Type<typeof Schema.Unknown>

export const AppleVirtualizationHelperAttestationPolicySchema = Schema.Struct({
  schemaVersion: Schema.Literal(
    VIRTUALIZATION_HELPER_ATTESTATION_POLICY_SCHEMA_VERSION,
  ),
  protocolVersion: Schema.Literal(APPLE_VIRTUALIZATION_BROKER_PROTOCOL_VERSION),
  expectedHelperArtifactDigest: Sha256DigestSchema,
  maximumObservationAgeMs: PositiveIntegerSchema,
  maximumFutureSkewMs: NonNegativeIntegerSchema,
})

export type AppleVirtualizationHelperAttestationPolicy = Schema.Schema.Type<
  typeof AppleVirtualizationHelperAttestationPolicySchema
>

export const AppleVirtualizationHelperObservationSchema = Schema.Struct({
  schemaVersion: Schema.Literal(
    VIRTUALIZATION_HELPER_CODESIGN_OBSERVATION_SCHEMA_VERSION,
  ),
  observationRef: BoundedStringSchema,
  verificationSource: Schema.Literal("gateway_codesign_preflight"),
  helperArtifactDigest: Sha256DigestSchema,
  protocolVersion: Schema.Literal(APPLE_VIRTUALIZATION_BROKER_PROTOCOL_VERSION),
  signatureValidity: Schema.Literal("valid"),
  observedAtEpochMs: NonNegativeIntegerSchema,
})

export type AppleVirtualizationHelperObservation = Schema.Schema.Type<
  typeof AppleVirtualizationHelperObservationSchema
>

export class AppleVirtualizationHelperAttestationError extends Schema.TaggedError<AppleVirtualizationHelperAttestationError>()(
  "AppleVirtualizationHelperAttestationError",
  {
    code: Schema.Literals([
      "helper_attestation_invalid",
      "helper_tamper",
      "helper_clock_skew",
    ]),
    message: Schema.String,
    observationRef: Schema.NullOr(Schema.String),
  },
) {}

export interface AppleVirtualizationHelperAttestationServiceApi {
  readonly attest: (
    observation: AppleVirtualizationHelperAttestationBoundaryValue,
    nowEpochMs: number,
  ) => Effect.Effect<
    AppleVirtualizationHelperAttestationBinding,
    AppleVirtualizationHelperAttestationError
  >
  readonly bindRequest: (input: {
    readonly draft: AppleVirtualizationHelperAttestationBoundaryValue
    readonly helperObservation: AppleVirtualizationHelperAttestationBoundaryValue
    readonly lease: AppleLease
    readonly nowEpochMs: number
  }) => Effect.Effect<
    AppleVirtualizationBrokerRequest,
    AppleVirtualizationHelperAttestationError
  >
}

export class AppleVirtualizationHelperAttestationService extends Context.Service<
  AppleVirtualizationHelperAttestationService,
  AppleVirtualizationHelperAttestationServiceApi
>()("@outermachines/visor/apple/HelperAttestationService") {}

const decodePolicy = Schema.decodeUnknownEffect(
  AppleVirtualizationHelperAttestationPolicySchema,
  { onExcessProperty: "error" },
)
const decodeObservation = Schema.decodeUnknownEffect(
  AppleVirtualizationHelperObservationSchema,
  { onExcessProperty: "error" },
)
const decodeBinding = Schema.decodeUnknownEffect(
  AppleVirtualizationHelperAttestationBindingSchema,
  { onExcessProperty: "error" },
)
const decodeRequestDraft = Schema.decodeUnknownEffect(
  AppleVirtualizationBrokerRequestDraftSchema,
  { onExcessProperty: "error" },
)
const decodeRequest = Schema.decodeUnknownEffect(
  AppleVirtualizationBrokerUnsignedRequestSchema,
  { onExcessProperty: "error" },
)

export function makeAppleVirtualizationHelperAttestationService(
  rawPolicy: AppleVirtualizationHelperAttestationBoundaryValue,
): Effect.Effect<
  AppleVirtualizationHelperAttestationServiceApi,
  AppleVirtualizationHelperAttestationError
> {
  return decodePolicy(rawPolicy).pipe(
    Effect.mapError(
      () =>
        new AppleVirtualizationHelperAttestationError({
          code: "helper_attestation_invalid",
          message:
            "Apple Virtualization helper attestation policy failed strict decoding.",
          observationRef: null,
        }),
    ),
    Effect.map((policy) => {
      const attest: AppleVirtualizationHelperAttestationServiceApi["attest"] = (
        rawObservation,
        nowEpochMs,
      ) =>
        decodeObservation(rawObservation).pipe(
          Effect.mapError(
            () =>
              new AppleVirtualizationHelperAttestationError({
                code: "helper_attestation_invalid",
                message:
                  "Apple Virtualization helper observation failed strict decoding.",
                observationRef: null,
              }),
          ),
          Effect.flatMap((observation) => {
            if (
              observation.helperArtifactDigest !==
                policy.expectedHelperArtifactDigest ||
              observation.protocolVersion !== policy.protocolVersion
            ) {
              return Effect.fail(
                new AppleVirtualizationHelperAttestationError({
                  code: "helper_tamper",
                  message:
                    "Apple Virtualization helper does not match its pinned artifact digest.",
                  observationRef: observation.observationRef,
                }),
              )
            }
            const observationAge = nowEpochMs - observation.observedAtEpochMs
            if (
              observationAge > policy.maximumObservationAgeMs ||
              observationAge < -policy.maximumFutureSkewMs
            ) {
              return Effect.fail(
                new AppleVirtualizationHelperAttestationError({
                  code: "helper_clock_skew",
                  message:
                    "Apple Virtualization helper identity observation is outside its currentness window.",
                  observationRef: observation.observationRef,
                }),
              )
            }
            return decodeBinding({
              schemaVersion: VIRTUALIZATION_HELPER_ATTESTATION_SCHEMA_VERSION,
              attestationRef: `helper-attestation:${observation.observationRef}`,
              observationRef: observation.observationRef,
              verificationSource: observation.verificationSource,
              helperArtifactDigest: observation.helperArtifactDigest,
              protocolVersion: observation.protocolVersion,
              observedAtEpochMs: observation.observedAtEpochMs,
            }).pipe(
              Effect.mapError(
                () =>
                  new AppleVirtualizationHelperAttestationError({
                    code: "helper_attestation_invalid",
                    message:
                      "Apple Virtualization helper attestation binding failed strict encoding.",
                    observationRef: observation.observationRef,
                  }),
              ),
            )
          }),
        )
      return {
        attest,
        bindRequest: (input) =>
          Effect.all({
            draft: decodeRequestDraft(input.draft),
            helperAttestation: attest(
              input.helperObservation,
              input.nowEpochMs,
            ),
          }).pipe(
            Effect.mapError((error) =>
              error instanceof AppleVirtualizationHelperAttestationError
                ? error
                : new AppleVirtualizationHelperAttestationError({
                    code: "helper_attestation_invalid",
                    message:
                      "Apple Virtualization broker request bindings failed strict decoding.",
                    observationRef: null,
                  }),
            ),
            Effect.flatMap(({ draft, helperAttestation }) =>
              decodeRequest({
                ...draft,
                helperAttestation,
              }).pipe(
                Effect.mapError(
                  () =>
                    new AppleVirtualizationHelperAttestationError({
                      code: "helper_attestation_invalid",
                      message:
                        "Apple Virtualization broker request failed trusted binding.",
                      observationRef: helperAttestation.observationRef,
                    }),
                ),
                Effect.flatMap((unsigned) =>
                  signRequest(input.lease, unsigned).pipe(
                    Effect.mapError(
                      (error) =>
                        new AppleVirtualizationHelperAttestationError({
                          code: "helper_attestation_invalid",
                          message: error.message,
                          observationRef: helperAttestation.observationRef,
                        }),
                    ),
                  ),
                ),
              ),
            ),
          ),
      }
    }),
  )
}

export function makeAppleVirtualizationHelperAttestationLayer(
  policy: AppleVirtualizationHelperAttestationBoundaryValue,
) {
  return Layer.effect(
    AppleVirtualizationHelperAttestationService,
    makeAppleVirtualizationHelperAttestationService(policy),
  )
}
