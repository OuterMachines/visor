import { BunSocket } from "@effect/platform-bun"
import {
  Clock,
  Deferred,
  Effect,
  FileSystem,
  Path,
  Option,
  Schema,
  type Types,
} from "effect"
import {
  FIRECRACKER_BROKER_MAX_BYTES,
  FIRECRACKER_BROKER_PROTOCOL,
  FirecrackerBrokerProtocolEnvelopeSchema,
  FIRECRACKER_BROKER_REQUEST_LIFETIME_MS,
  type FirecrackerBootFailure,
  FirecrackerBrokerLocatorSchema,
  FirecrackerBrokerResponseSchema,
  FirecrackerBrokerRequestSchema,
  FirecrackerPrivilegedBrokerError,
  type FirecrackerBrokerRequest,
} from "#visor/firecracker/protocol"
import { randomBytes } from "#visor/shared/crypto"
import * as Hex from "effect/encoding/Hex"
import { runSocket } from "#visor/shared/socket"

const FIRECRACKER_BROKER_INSTALLED_AGAIN =
  "The root broker on this computer was installed again after this connection to it was made, so it holds none of the VMs opened before."

type BrokerRefusalFields = Types.Mutable<
  ConstructorParameters<typeof FirecrackerPrivilegedBrokerError>[0]
>

const refused = (
  code: string,
  detail?: string,
  bootFailure?: FirecrackerBootFailure,
) => {
  const fields: BrokerRefusalFields = {
    code,
    message:
      `Privileged Firecracker broker request failed: ${code}. ${detail ?? ""}`.trim(),
  }
  if (detail !== undefined) fields.detail = detail
  if (bootFailure !== undefined) fields.bootFailure = bootFailure
  return new FirecrackerPrivilegedBrokerError(fields)
}
const versionMismatch = (spoken: string) =>
  new FirecrackerPrivilegedBrokerError({
    code: "protocol_version_mismatch",
    message: `The Firecracker broker on this computer speaks ${spoken.slice(0, 128)}, and this client speaks ${FIRECRACKER_BROKER_PROTOCOL}.`,
    detail: spoken.slice(0, 128),
  })

const exchangeFirecrackerBroker = (socketPath: string, payload: Uint8Array) =>
  Effect.scoped(
    Effect.gen(function* () {
      if (payload.byteLength > FIRECRACKER_BROKER_MAX_BYTES - 256)
        return yield* Effect.fail(refused("request_limit"))
      const socket = yield* BunSocket.makeNet({
        path: socketPath,
        openTimeout: "5 seconds",
      })
      const writer = yield* socket.writer
      const result = yield* Deferred.make<
        Uint8Array,
        FirecrackerPrivilegedBrokerError
      >()
      let incoming = new Uint8Array(0)
      const read = runSocket(socket, (chunk) =>
        Effect.gen(function* () {
          if (
            incoming.byteLength + chunk.byteLength >
            FIRECRACKER_BROKER_MAX_BYTES + 4
          )
            return yield* Deferred.fail(result, refused("response_limit"))
          const next = new Uint8Array(incoming.byteLength + chunk.byteLength)
          next.set(incoming)
          next.set(chunk, incoming.byteLength)
          incoming = next
          if (incoming.byteLength < 4) return undefined
          const length = new DataView(incoming.buffer).getUint32(0, false)
          if (
            length === 0 ||
            length > FIRECRACKER_BROKER_MAX_BYTES ||
            incoming.byteLength > length + 4
          )
            return yield* Deferred.fail(result, refused("response_frame"))
          if (incoming.byteLength === length + 4)
            return yield* Deferred.succeed(result, incoming.slice(4))
          return undefined
        }),
      )
      const frame = new Uint8Array(payload.byteLength + 4)
      new DataView(frame.buffer).setUint32(0, payload.byteLength, false)
      frame.set(payload, 4)
      return yield* Effect.raceFirst(
        Effect.gen(function* () {
          yield* writer.write(frame)
          return yield* Deferred.await(result)
        }),
        read.pipe(
          Effect.matchEffect({
            onFailure: () =>
              Deferred.fail(result, refused("connection_closed")),
            onSuccess: () =>
              Deferred.fail(result, refused("connection_closed")),
          }),
          Effect.andThen(Deferred.await(result)),
        ),
      )
    }),
  ).pipe(
    Effect.mapError(() => refused("transport")),
    Effect.timeoutOrElse({
      duration: "65 seconds",
      orElse: () => Effect.fail(refused("deadline")),
    }),
  )

export const makeFirecrackerBrokerClient = (
  locatorInput: Schema.Schema.Type<typeof FirecrackerBrokerLocatorSchema>,
) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const locator = yield* Schema.decodeUnknownEffect(
      FirecrackerBrokerLocatorSchema,
      { onExcessProperty: "error" },
    )(locatorInput)
    if (
      process.platform !== "linux" ||
      process.getuid?.() !== locator.gatewayUid ||
      locator.gatewayUid === 0
    )
      return yield* Effect.fail(refused("caller_uid"))
    const secretInfo = yield* fs.stat(locator.credentialPath)
    if (
      (yield* fs.realPath(locator.credentialPath)) !== locator.credentialPath ||
      secretInfo.type !== "File" ||
      secretInfo.size !== 64n ||
      Option.getOrUndefined(secretInfo.uid) !== locator.gatewayUid ||
      (secretInfo.mode & 0o777) !== 0o400
    )
      return yield* Effect.fail(refused("credential_owner"))
    const credential = yield* fs.readFileString(locator.credentialPath)
    if (!/^[a-f0-9]{64}$/u.test(credential))
      return yield* Effect.fail(refused("credential_format"))
    const parent = path.dirname(locator.socketPath)
    const info = yield* fs.stat(parent)
    if (
      (yield* fs.realPath(parent)) !== parent ||
      Option.getOrUndefined(info.uid) !== 0 ||
      (info.mode & 0o022) !== 0
    )
      return yield* Effect.fail(refused("socket_owner"))
    const credentialReplaced = fs.readFileString(locator.credentialPath).pipe(
      Effect.map((current) => current !== credential),
      Effect.orElseSucceed(() => false),
    )
    return {
      request: (operation: FirecrackerBrokerRequest["operation"]) =>
        Effect.gen(function* () {
          const requestId = Hex.encode(yield* randomBytes(16))
          const issuedAtEpochMs = yield* Clock.currentTimeMillis
          const request = {
            protocol: FIRECRACKER_BROKER_PROTOCOL,
            requestId,
            credential,
            issuedAtEpochMs,
            deadlineEpochMs:
              issuedAtEpochMs + FIRECRACKER_BROKER_REQUEST_LIFETIME_MS,
            operation,
          }
          yield* Schema.decodeUnknownEffect(FirecrackerBrokerRequestSchema, {
            onExcessProperty: "error",
          })(request)
          const payload = new TextEncoder().encode(JSON.stringify(request))
          yield* Effect.annotateCurrentSpan({
            requestBytes: payload.byteLength,
          })
          const bytes = yield* exchangeFirecrackerBroker(
            locator.socketPath,
            payload,
          )
          const text = new TextDecoder().decode(bytes)
          const spoken = yield* Schema.decodeUnknownEffect(
            Schema.fromJsonString(FirecrackerBrokerProtocolEnvelopeSchema),
          )(text)
          if (spoken.protocol !== FIRECRACKER_BROKER_PROTOCOL)
            return yield* Effect.fail(versionMismatch(spoken.protocol))
          const response = yield* Schema.decodeUnknownEffect(
            Schema.fromJsonString(FirecrackerBrokerResponseSchema),
            { onExcessProperty: "error" },
          )(text)
          if (response.requestId !== requestId)
            return yield* Effect.fail(refused("response_identity"))
          if (
            response.result.status === "refused" &&
            response.result.code === "request_authority" &&
            (yield* credentialReplaced)
          )
            return yield* Effect.fail(
              refused("stale_vm", FIRECRACKER_BROKER_INSTALLED_AGAIN),
            )
          if (response.result.status === "refused")
            return yield* Effect.fail(
              refused(
                response.result.code,
                response.result.message,
                response.result.bootFailure,
              ),
            )
          return response.result.value
        }).pipe(
          Effect.mapError((error) =>
            error instanceof FirecrackerPrivilegedBrokerError
              ? error
              : refused("request_failed"),
          ),
          Effect.withSpan("firecracker.broker.request", {
            attributes: { operation: operation.operation },
          }),
        ),
    }
  }).pipe(
    Effect.mapError((error) =>
      error instanceof FirecrackerPrivilegedBrokerError
        ? error
        : refused("locator_refused"),
    ),
  )
