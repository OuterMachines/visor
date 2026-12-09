import { makeFirecrackerBrokerRequestAdmission } from "#visor/firecracker/admission"
import {
  Clock,
  Effect,
  FileSystem,
  Option,
  Schema,
  SchemaIssue,
  Stdio,
  Stream,
} from "effect"
import {
  FIRECRACKER_BROKER_MAX_BYTES,
  FIRECRACKER_BROKER_PROTOCOL,
  FirecrackerBrokerProtocolEnvelopeSchema,
  FirecrackerBrokerConfigurationSchema,
  FirecrackerBrokerPeerRequestSchema,
  FirecrackerPrivilegedBrokerError,
} from "#visor/firecracker/protocol"
import {
  makeFirecrackerPrivilegedRuntime,
  type FirecrackerRuntimeHooks,
} from "#visor/firecracker/runtime"

const FIRECRACKER_WORKER_CONCURRENT_REQUESTS = 96

export const FIRECRACKER_WORKER_COMMAND = "firecracker-worker"

const RequestIdSchema = Schema.String.check(Schema.isMaxLength(64))

const RequestIdentitySchema = Schema.Struct({
  request: Schema.Struct({ requestId: RequestIdSchema }),
})

const PeerProtocolSchema = Schema.Struct({
  request: Schema.Struct({
    ...FirecrackerBrokerProtocolEnvelopeSchema.fields,
    requestId: RequestIdSchema,
  }),
})

const refused = (code: string) =>
  new FirecrackerPrivilegedBrokerError({
    code,
    message: "Privileged worker refused the request.",
  })

const reply = (requestId: string, result: Schema.Json) =>
  JSON.stringify({ protocol: FIRECRACKER_BROKER_PROTOCOL, requestId, result }) +
  "\n"

const refusal = (requestId: string, code: string, message: string) =>
  Effect.logWarning(
    `Privileged worker refused request ${requestId}: ${code}: ${message}`,
  ).pipe(
    Effect.as(
      reply(requestId, {
        status: "refused",
        code,
        message: message.slice(0, 1024),
      }),
    ),
  )

const unreadableFields = (error: Schema.SchemaError) =>
  [
    ...new Set(
      SchemaIssue.makeFormatterStandardSchemaV1()(error.issue).issues.map(
        (issue) =>
          (issue.path ?? [])
            .map((segment) =>
              String(typeof segment === "object" ? segment.key : segment),
            )
            .join(".") || "the request",
      ),
    ),
  ].join(", ")

export const runFirecrackerPrivilegedWorker = (
  hooks: FirecrackerRuntimeHooks,
) =>
  Effect.scoped(
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem
      const stdio = yield* Stdio.Stdio
      const given = yield* stdio.args
      const args =
        given[0] === FIRECRACKER_WORKER_COMMAND ? given.slice(1) : given
      const configPath = args[1]
      if (
        args.length !== 2 ||
        args[0] !== "--config" ||
        configPath === undefined ||
        process.platform !== "linux" ||
        process.getuid?.() !== 0
      )
        return yield* Effect.fail(refused("worker_arguments"))
      const config = yield* fs
        .readFileString(configPath)
        .pipe(
          Effect.flatMap(
            Schema.decodeUnknownEffect(
              Schema.fromJsonString(FirecrackerBrokerConfigurationSchema),
              { onExcessProperty: "error" },
            ),
          ),
        )
      const credential = yield* fs.readFileString(config.locator.credentialPath)
      if (!/^[a-f0-9]{64}$/u.test(credential))
        return yield* Effect.fail(refused("credential_format"))
      const runtime = yield* makeFirecrackerPrivilegedRuntime(config, hooks)
      const admit = yield* makeFirecrackerBrokerRequestAdmission(
        config.locator.gatewayUid,
        credential,
      )
      const answer = (line: string, requestId: string) =>
        Effect.gen(function* () {
          const spoken = yield* Schema.decodeUnknownEffect(
            Schema.fromJsonString(PeerProtocolSchema),
          )(line)
          if (spoken.request.protocol !== FIRECRACKER_BROKER_PROTOCOL)
            return yield* refusal(
              requestId,
              "protocol_version_mismatch",
              `This privileged Firecracker broker speaks ${FIRECRACKER_BROKER_PROTOCOL} and its caller spoke ${spoken.request.protocol.slice(0, 128)}; install the broker and worker built with the caller.`,
            )
          const peer = yield* Schema.decodeUnknownEffect(
            Schema.fromJsonString(FirecrackerBrokerPeerRequestSchema),
            { onExcessProperty: "error" },
          )(line)
          const request = peer.request
          const now = yield* Clock.currentTimeMillis
          const result = yield* admit(peer).pipe(
            Effect.flatMap(() =>
              runtime.execute(request.operation, peer.peerPid).pipe(
                Effect.timeoutOrElse({
                  duration: request.deadlineEpochMs - now,
                  orElse: () => Effect.fail(refused("operation_deadline")),
                }),
                Effect.catchDefect((defect) =>
                  Effect.logError(
                    `Privileged worker failed while running ${request.operation.operation} request ${requestId}.`,
                    defect,
                  ).pipe(
                    Effect.andThen(
                      Effect.fail(
                        new FirecrackerPrivilegedBrokerError({
                          code: "operation_failed",
                          message:
                            "The privileged worker failed while running the request.",
                        }),
                      ),
                    ),
                  ),
                ),
              ),
            ),
            Effect.map((value) => ({ status: "accepted" as const, value })),
            Effect.catch((error) =>
              Effect.logWarning(
                `Privileged worker refused ${request.operation.operation} request ${requestId}: ${error.code}: ${error.message}`,
              ).pipe(
                Effect.as({
                  status: "refused" as const,
                  code: error.code,
                  message: error.message.slice(0, 1024),
                  ...(error.bootFailure === undefined
                    ? {}
                    : { bootFailure: error.bootFailure }),
                }),
              ),
            ),
          )
          const response = reply(requestId, result)
          const bytes = new TextEncoder().encode(response).byteLength
          if (bytes > FIRECRACKER_BROKER_MAX_BYTES)
            return yield* refusal(
              requestId,
              "response_limit",
              `The privileged worker's answer to ${request.operation.operation} is ${String(bytes)} bytes, beyond the ${String(FIRECRACKER_BROKER_MAX_BYTES)}-byte frame.`,
            )
          return response
        }).pipe(
          Effect.catchTag("SchemaError", (error) =>
            refusal(
              requestId,
              "request_schema",
              `The privileged worker could not read ${unreadableFields(error)} of the request in ${FIRECRACKER_BROKER_PROTOCOL}.`,
            ),
          ),
        )
      let pending = ""
      yield* stdio.stdin.pipe(
        Stream.decodeText,
        Stream.mapEffect((chunk) =>
          Effect.gen(function* () {
            const text = pending + chunk
            const lines = text.split("\n")
            pending = lines.pop() ?? ""
            if (
              pending.length > FIRECRACKER_BROKER_MAX_BYTES ||
              lines.some((line) => line.length > FIRECRACKER_BROKER_MAX_BYTES)
            )
              return yield* Effect.fail(refused("frame_limit"))
            return lines
          }),
        ),
        Stream.flatMap((lines) => Stream.fromIterable(lines)),
        Stream.mapEffect(
          (line) =>
            Option.match(
              Schema.decodeUnknownOption(
                Schema.fromJsonString(RequestIdentitySchema),
              )(line),
              {
                onNone: () =>
                  Effect.logWarning(
                    "Privileged worker dropped a line that names no request id; the broker refuses it at its deadline.",
                  ).pipe(Effect.as("")),
                onSome: (identity) => answer(line, identity.request.requestId),
              },
            ),
          {
            concurrency: FIRECRACKER_WORKER_CONCURRENT_REQUESTS,
            unordered: true,
          },
        ),
        Stream.runForEach((response) =>
          response.length === 0
            ? Effect.void
            : Stream.make(response).pipe(
                Stream.run(stdio.stdout({ endOnDone: false })),
              ),
        ),
      )
      if (pending.length !== 0)
        return yield* Effect.fail(refused("truncated_frame"))
      return undefined
    }),
  )
