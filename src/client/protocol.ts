import { Schema } from "effect"
import {
  CopyInputSchema,
  CopyResultSchema,
  ErrorCodeSchema,
  ExecInputSchema,
  ExecResultSchema,
  ExitSchema,
  FolderInfoSchema,
  FolderSchema,
  HostCheckSchema,
  ImageBuildInputSchema,
  ImageImportInputSchema,
  ImageInfoSchema,
  LeaseSchema,
  NameSchema,
  NetworkSchema,
  PortForwardInputSchema,
  PortForwardSchema,
  SaveInfoSchema,
  SecretAddedSchema,
  SecretAddInputSchema,
  SecretInfoSchema,
  SignalSchema,
  SnapshotBeginInputSchema,
  SnapshotBegunSchema,
  SnapshotInfoSchema,
  SpareClaimInputSchema,
  SpareKeepInputSchema,
  SpawnInputSchema,
  SurveyEntrySchema,
  TerminalSizeSchema,
  VmCreateInputSchema,
  VmForkInputSchema,
  VmInfoSchema,
  VmLeasedSchema,
  VmListInputSchema,
  VmRestoreInputSchema,
  VmStatsSchema,
} from "#visor/api/schema"

export const SERVE_PROTOCOL = "visor.serve.v0"

const Reference = Schema.String.check(
  Schema.isMinLength(1),
  Schema.isMaxLength(256),
)
const GuestPath = Schema.String.check(
  Schema.isPattern(/^\/(?!.*\0).{0,4095}$/u),
)
const Empty = Schema.Struct({})
const OnVm = Schema.Struct({ vm: Reference })

const route = <
  I extends Schema.Top & {
    readonly DecodingServices: never
    readonly EncodingServices: never
  },
  O extends Schema.Top & {
    readonly DecodingServices: never
    readonly EncodingServices: never
  },
>(
  input: I,
  output: O,
) => ({ input, output })

const ROUTES = {
  "host/check": route(Empty, HostCheckSchema),
  "host/install": route(
    Schema.Struct({ user: Schema.optional(Schema.Int) }),
    Empty,
  ),
  "image/build": route(ImageBuildInputSchema, ImageInfoSchema),
  "image/import": route(ImageImportInputSchema, ImageInfoSchema),
  "image/list": route(Empty, Schema.Array(ImageInfoSchema)),
  "image/remove": route(Schema.Struct({ image: Reference }), Empty),
  "vm/create": route(VmCreateInputSchema, VmLeasedSchema),
  "vm/list": route(VmListInputSchema, Schema.Array(VmInfoSchema)),
  "vm/get": route(OnVm, VmInfoSchema),
  "vm/stats": route(OnVm, VmStatsSchema),
  "vm/pause": route(OnVm, VmInfoSchema),
  "vm/resume": route(OnVm, VmInfoSchema),
  "vm/network": route(
    Schema.Struct({ vm: Reference, network: NetworkSchema }),
    VmInfoSchema,
  ),
  "vm/save": route(
    Schema.Struct({ vm: Reference, name: Schema.optional(NameSchema) }),
    SaveInfoSchema,
  ),
  "vm/restore": route(VmRestoreInputSchema, VmLeasedSchema),
  "vm/fork": route(VmForkInputSchema, Schema.Array(VmLeasedSchema)),
  "vm/delete": route(OnVm, Empty),
  "vm/survey": route(
    Schema.Struct({ vm: Reference, path: GuestPath }),
    Schema.Array(SurveyEntrySchema),
  ),
  "save/list": route(Empty, Schema.Array(SaveInfoSchema)),
  "save/remove": route(Schema.Struct({ save: Reference }), Empty),
  "lease/renew": route(
    Schema.Struct({
      vm: Reference,
      expiresAtEpochMs: Schema.Int.check(Schema.isGreaterThanOrEqualTo(0)),
    }),
    LeaseSchema,
  ),
  "lease/transfer": route(OnVm, LeaseSchema),
  "folder/add": route(
    Schema.Struct({ vm: Reference, folder: FolderSchema }),
    FolderInfoSchema,
  ),
  "folder/remove": route(
    Schema.Struct({ vm: Reference, guest: GuestPath }),
    Empty,
  ),
  "folder/sync": route(
    Schema.Struct({ vm: Reference, guest: GuestPath }),
    Empty,
  ),
  "folder/list": route(OnVm, Schema.Array(FolderInfoSchema)),
  "snapshot/begin": route(SnapshotBeginInputSchema, SnapshotBegunSchema),
  "snapshot/commit": route(
    Schema.Struct({ build: Reference, name: Schema.optional(NameSchema) }),
    SnapshotInfoSchema,
  ),
  "snapshot/abort": route(Schema.Struct({ build: Reference }), Empty),
  "snapshot/list": route(Empty, Schema.Array(SnapshotInfoSchema)),
  "snapshot/remove": route(Schema.Struct({ snapshot: Reference }), Empty),
  "spare/keep": route(
    SpareKeepInputSchema,
    Schema.Struct({ kept: Schema.Int }),
  ),
  "spare/claim": route(SpareClaimInputSchema, VmLeasedSchema),
  "secret/add": route(
    Schema.Struct({ vm: Reference, ...SecretAddInputSchema.fields }),
    SecretAddedSchema,
  ),
  "secret/remove": route(
    Schema.Struct({ vm: Reference, placeholder: Reference }),
    Empty,
  ),
  "secret/list": route(OnVm, Schema.Array(SecretInfoSchema)),
  "process/exec": route(
    Schema.Struct({ vm: Reference, ...ExecInputSchema.fields }),
    ExecResultSchema,
  ),
  "process/spawn": route(
    Schema.Struct({ vm: Reference, ...SpawnInputSchema.fields }),
    Schema.Struct({ id: Reference }),
  ),
  "process/attach": route(
    Schema.Struct({ vm: Reference, process: Reference }),
    Schema.Struct({ id: Reference }),
  ),
  "process/signal": route(
    Schema.Struct({ id: Reference, signal: SignalSchema }),
    Empty,
  ),
  "process/resize": route(
    Schema.Struct({
      id: Reference,
      columns: TerminalSizeSchema.fields.columns,
      rows: TerminalSizeSchema.fields.rows,
    }),
    Empty,
  ),
  "process/close": route(Schema.Struct({ id: Reference }), Empty),
  "cp/in": route(
    Schema.Struct({ vm: Reference, ...CopyInputSchema.fields }),
    CopyResultSchema,
  ),
  "cp/out": route(
    Schema.Struct({ vm: Reference, ...CopyInputSchema.fields }),
    CopyResultSchema,
  ),
  "port/forward": route(
    Schema.Struct({ vm: Reference, ...PortForwardInputSchema.fields }),
    PortForwardSchema,
  ),
  "port/close": route(Schema.Struct({ address: Reference }), Empty),
}

export type RouteName = keyof typeof ROUTES
export type RouteInput<R extends RouteName> =
  (typeof ROUTES)[R]["input"]["Type"]
export type RouteOutput<R extends RouteName> =
  (typeof ROUTES)[R]["output"]["Type"]

type RouteCodecs = {
  readonly [R in RouteName]: {
    readonly input: Schema.Codec<
      RouteInput<R>,
      (typeof ROUTES)[R]["input"]["Encoded"]
    >
    readonly output: Schema.Codec<
      RouteOutput<R>,
      (typeof ROUTES)[R]["output"]["Encoded"]
    >
  }
}

export const ROUTE_CODECS: RouteCodecs = ROUTES

export const isRouteName = (name: string): name is RouteName =>
  Object.hasOwn(ROUTES, name)

export const ErrorAnswerSchema = Schema.Struct({
  code: ErrorCodeSchema,
  message: Schema.String,
  retryable: Schema.Boolean,
})

export const ServerFrameSchema = Schema.Union([
  Schema.Struct({ stdout: Schema.Uint8ArrayFromBase64 }),
  Schema.Struct({ stderr: Schema.Uint8ArrayFromBase64 }),
  Schema.Struct({ exit: ExitSchema }),
  Schema.Struct({ error: ErrorAnswerSchema }),
])
export type ServerFrame = typeof ServerFrameSchema.Type

export const ClientFrameSchema = Schema.Union([
  Schema.Struct({ stdin: Schema.Uint8ArrayFromBase64 }),
  Schema.Struct({ closeStdin: Schema.Literal(true) }),
  Schema.Struct({
    resize: Schema.Struct({
      columns: TerminalSizeSchema.fields.columns,
      rows: TerminalSizeSchema.fields.rows,
    }),
  }),
  Schema.Struct({ signal: SignalSchema }),
])
export type ClientFrame = typeof ClientFrameSchema.Type

export const processStreamPath = (id: string) =>
  `/v0/processes/${encodeURIComponent(id)}/stream`

export const PROCESS_STREAM_PATTERN = /^\/v0\/processes\/([^/]+)\/stream$/u
