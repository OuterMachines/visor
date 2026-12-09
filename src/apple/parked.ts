import {
  Effect,
  FileSystem,
  Option,
  Path,
  Ref,
  Schema,
  type Scope,
} from "effect"
import type { AppleVirtualizationBrokerSessionApi } from "#visor/apple/broker-client"
import { canonicalJson, digestText } from "#visor/apple/digest"
import {
  AppleVirtualizationVmBindingsSchema,
  makeAppleVirtualizationVm,
} from "#visor/apple/vm-lifecycle"
import {
  AppleVirtualizationHelperAttestationPolicySchema,
  AppleVirtualizationHelperAttestationService,
  makeAppleVirtualizationHelperAttestationLayer,
} from "#visor/apple/helper-attestation"
import type { AppleVirtualizationHelperObservationServiceApi } from "#visor/apple/helper-observation"
import {
  type AppleLease,
  AppleLeaseSchema,
  leaseProof,
  newestLease,
} from "#visor/apple/lease"
import {
  type AppleVirtualizationBrokerReattach,
  type AppleVirtualizationBrokerStartupConfiguration,
  AppleVirtualizationBrokerStartupConfigurationSchema,
} from "#visor/apple/protocol"
import { randomUUIDv4 } from "#visor/shared/crypto"

export const APPLE_PARKED_MACHINE_SCHEMA_VERSION =
  "visor-apple-parked-vm.v1" as const

export const AppleParkedMachineRecordSchema = Schema.Struct({
  schemaVersion: Schema.Literal(APPLE_PARKED_MACHINE_SCHEMA_VERSION),
  helperPath: Schema.NonEmptyString,
  helperAttestationPolicy: AppleVirtualizationHelperAttestationPolicySchema,
  startup: AppleVirtualizationBrokerStartupConfigurationSchema,
  bindings: AppleVirtualizationVmBindingsSchema,
  lease: AppleLeaseSchema,
  pendingLease: Schema.optional(AppleLeaseSchema),
  helper: Schema.optional(
    Schema.Struct({
      processId: Schema.Int.check(Schema.isGreaterThan(0)),
      controlSocketPath: Schema.NonEmptyString,
      instanceId: Schema.NonEmptyString,
      instanceKey: Schema.NonEmptyString,
      owner: Schema.optional(Schema.NonEmptyString),
      ownerIdentity: Schema.optional(Schema.NonEmptyString),
      agentDigest: Schema.optional(Schema.NonEmptyString),
    }),
  ),
})

export type AppleParkedMachineRecord =
  typeof AppleParkedMachineRecordSchema.Type

export const makeAppleParkedMachineLedger = (
  dataRoot: string,
  parkedFolder: string,
) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const root = path.join(dataRoot, "native-host-parked", parkedFolder)
    const location = (id: string) =>
      digestText(id).pipe(
        Effect.map((digest) => path.join(root, `${digest.slice(7)}.json`)),
      )
    const decode = Schema.decodeUnknownEffect(
      Schema.fromJsonString(AppleParkedMachineRecordSchema),
      { onExcessProperty: "error" },
    )
    const record = (id: string, value: AppleParkedMachineRecord) =>
      Effect.scoped(
        Effect.gen(function* () {
          yield* fs.makeDirectory(root, { recursive: true, mode: 0o700 })
          const file = yield* location(id)
          const temporary = `${file}.${yield* randomUUIDv4.pipe(Effect.orDie)}.pending`
          yield* Effect.addFinalizer(() =>
            fs.remove(temporary, { force: true }).pipe(Effect.ignore),
          )
          const handle = yield* fs.open(temporary, { flag: "wx", mode: 0o600 })
          yield* handle.writeAll(new TextEncoder().encode(canonicalJson(value)))
          yield* handle.sync
          yield* fs.rename(temporary, file)
        }),
      )
    const forget = (id: string) =>
      location(id).pipe(
        Effect.flatMap((file) => fs.remove(file, { force: true })),
        Effect.ignore,
      )
    const read = (id: string) =>
      Effect.gen(function* () {
        const file = yield* location(id)
        return (yield* fs.exists(file))
          ? yield* fs.readFileString(file).pipe(Effect.flatMap(decode))
          : null
      })
    const drain = Effect.gen(function* () {
      if (!(yield* fs.exists(root))) return []
      const names = yield* fs.readDirectory(root)
      const files = names
        .filter((name) => name.endsWith(".json"))
        .map((name) => path.join(root, name))
      return yield* Effect.forEach(files, (file) =>
        fs.readFileString(file).pipe(
          Effect.flatMap(decode),
          Effect.map((value) => Option.some({ file, value })),
          Effect.catch(() =>
            Effect.logWarning(
              "Apple Virtualization removed a parked VM record it could not read.",
              { file },
            ).pipe(
              Effect.andThen(fs.remove(file, { force: true })),
              Effect.ignore,
              Effect.as(Option.none()),
            ),
          ),
        ),
      ).pipe(Effect.map((entries) => entries.flatMap(Option.toArray)))
    })
    const remove = (file: string) =>
      fs.remove(file, { force: true }).pipe(Effect.ignore)
    return { record, forget, read, drain, remove }
  })

export type AppleParkedMachineLedger = Effect.Success<
  ReturnType<typeof makeAppleParkedMachineLedger>
>

export const releaseRecordedParkedMachines = <
  Recovered,
  Released,
  OpenError,
  StepError,
  R,
>(input: {
  readonly ledger: AppleParkedMachineLedger
  readonly open: (record: AppleParkedMachineRecord) => Effect.Effect<
    {
      readonly recover: Effect.Effect<Recovered, StepError>
      readonly release: Effect.Effect<Released, StepError>
    },
    OpenError,
    R | Scope.Scope
  >
}) =>
  input.ledger.drain.pipe(
    Effect.flatMap((records) =>
      Effect.forEach(
        records.filter(({ value }) => value.helper?.owner === undefined),
        ({ file, value }) =>
          Effect.scoped(
            input
              .open(value)
              .pipe(
                Effect.flatMap((machine) =>
                  machine.recover.pipe(Effect.andThen(machine.release)),
                ),
              ),
          ).pipe(
            Effect.tap(() => input.ledger.remove(file)),
            Effect.catchCause((cause) =>
              Effect.logWarning(
                "Apple Virtualization could not release a VM parked before its controller restarted.",
                cause,
              ),
            ),
          ),
        { discard: true },
      ),
    ),
  )

export const reattachWithRecordedLease = <A, E, R>(input: {
  readonly vmId: string
  readonly lease: AppleLease
  readonly pendingLease?: AppleLease | undefined
  readonly open: (
    reattach: AppleVirtualizationBrokerReattach,
  ) => Effect.Effect<A, E, R>
}) => {
  const attempt = (lease: AppleLease) =>
    leaseProof({ vmId: input.vmId, lease }).pipe(
      Effect.flatMap(input.open),
      Effect.map((session) => ({ session, lease })),
    )
  const pending = newestLease(input.lease, input.pendingLease)
  return pending === input.lease
    ? attempt(input.lease)
    : attempt(input.lease).pipe(Effect.catch(() => attempt(pending)))
}

export const startupWithRecordedLease = (
  value: Pick<AppleParkedMachineRecord, "startup" | "lease" | "pendingLease">,
) => {
  const lease = newestLease(value.lease, value.pendingLease)
  return { lease, startup: { ...value.startup, lease } }
}

export const openRecordedParkedMachine =
  <SessionError, SessionRequirements>(input: {
    readonly openSession: (session: {
      readonly helperPath: string
      readonly startupConfiguration: AppleVirtualizationBrokerStartupConfiguration
      readonly controlSocketPath?: string | undefined
      readonly reattach?: AppleVirtualizationBrokerReattach | undefined
    }) => Effect.Effect<
      AppleVirtualizationBrokerSessionApi,
      SessionError,
      SessionRequirements
    >
    readonly observations: AppleVirtualizationHelperObservationServiceApi
  }) =>
  (value: AppleParkedMachineRecord) =>
    Effect.gen(function* () {
      const helper = value.helper
      const fresh = startupWithRecordedLease(value)
      const { session, lease } =
        helper === undefined
          ? {
              session: yield* input.openSession({
                helperPath: value.helperPath,
                startupConfiguration: fresh.startup,
              }),
              lease: fresh.lease,
            }
          : yield* reattachWithRecordedLease({
              vmId: value.bindings.vmId,
              lease: value.lease,
              pendingLease: value.pendingLease,
              open: (reattach) =>
                input.openSession({
                  helperPath: value.helperPath,
                  startupConfiguration: value.startup,
                  controlSocketPath: helper.controlSocketPath,
                  reattach,
                }),
            })
      const attestation =
        yield* AppleVirtualizationHelperAttestationService.pipe(
          Effect.provide(
            makeAppleVirtualizationHelperAttestationLayer(
              value.helperAttestationPolicy,
            ),
          ),
        )
      const observe = input.observations.observe({
        helperPath: value.helperPath,
      })
      return yield* makeAppleVirtualizationVm({
        session,
        bindings: value.bindings,
        lease: yield* Ref.make(lease),
        helperObservation: yield* observe,
        observeHelper: observe,
        attestation,
      })
    })
