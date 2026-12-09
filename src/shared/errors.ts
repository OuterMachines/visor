import { Data, type Types } from "effect"

export type VisorErrorCode =
  | "transport_failed"
  | "validation_failed"
  | "resource_exhausted"
  | "shutdown"
  | "provider_unavailable"
  | "not_found"
  | "lease_refused"
  | "conflict"

export type VisorDelivery = "not_sent" | "unanswered"

type VisorErrorFields = {
  readonly code: VisorErrorCode
  readonly message: string
  readonly retryable: boolean
  readonly delivery?: VisorDelivery
  readonly cause?: unknown
}

export class VisorError extends Data.TaggedError(
  "VisorError",
)<VisorErrorFields> {}

export type VisorFailure = {
  readonly code: string
  readonly message: string
  readonly retryable: boolean
  readonly delivery?: VisorDelivery | undefined
  readonly cause?: unknown
}

export const visorError = (input: {
  readonly code: VisorErrorCode
  readonly message: string
  readonly retryable?: boolean
  readonly delivery?: VisorDelivery | undefined
  readonly cause?: unknown
}) => {
  const fields: Types.Mutable<VisorErrorFields> = {
    code: input.code,
    message: input.message,
    retryable: input.retryable ?? false,
  }
  if (input.delivery !== undefined) fields.delivery = input.delivery
  if (input.cause !== undefined) fields.cause = input.cause
  return new VisorError(fields)
}

export const withDelivery = (cause: VisorError, delivery: VisorDelivery) =>
  visorError({
    code: cause.code,
    message: cause.message,
    retryable: cause.retryable,
    delivery,
    cause: cause.cause,
  })
