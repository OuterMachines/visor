import type { Effect, Option, Schema, Scope } from "effect"
import type * as Net from "node:net"
import type {
  Architecture,
  GuestPlatform,
  HostCheck,
  Hypervisor,
  ImageBuildInput,
  Lease,
} from "#visor/api/schema"
import type { ExecFenceMetadata } from "#visor/agent/protocol"
import type { VisorError } from "#visor/shared/errors"

export type BackendRecord = Schema.JsonObject

export type BackendImage = {
  readonly name: string
  readonly platform?: GuestPlatform
  readonly architecture: Architecture
  readonly digest: string
  readonly bytes: number
  readonly record: BackendRecord
}

export type BackendNetwork =
  | { readonly mode: "none" }
  | { readonly mode: "proxy"; readonly egress: string }
  | { readonly mode: "nat" }

export type BackendSize = {
  readonly cpus: number
  readonly memoryBytes: number
  readonly diskBytes: number
}

export type BackendShare = {
  readonly host: string
  readonly readOnly: boolean
}

export type BackendShareMount = {
  readonly device: number
  readonly mode?: "share" | "disk"
  readonly guestCommands: ReadonlyArray<string>
  readonly guestSource: string
}

export type BackendStats = {
  readonly cpus: number
  readonly memoryBytes: number
  readonly diskBytes: number
  readonly diskAllocatedBytes: number
  readonly agentConnected: boolean
}

export type BackendSave = {
  readonly bytes: number
  readonly record: BackendRecord
}

export type AgentChannel = {
  readonly fence: Effect.Effect<ExecFenceMetadata>
  readonly openStream: Effect.Effect<Net.Socket, VisorError>
  readonly alive: Effect.Effect<boolean>
  readonly end: (reason: string) => Effect.Effect<void>
}

export type BackendVm = {
  readonly vmId: string
  readonly lease: Effect.Effect<Lease>
  readonly agent: AgentChannel
  readonly stopped: Effect.Effect<boolean>
  readonly transferLease: (
    expiresAtEpochMs: number | undefined,
  ) => Effect.Effect<Lease, VisorError>
  readonly renewLease: (
    expiresAtEpochMs: number,
  ) => Effect.Effect<Lease, VisorError>
  readonly pause: Effect.Effect<void, VisorError>
  readonly resume: Effect.Effect<void, VisorError>
  readonly stats: Effect.Effect<BackendStats, VisorError>
  readonly setNetwork: (
    network: BackendNetwork,
  ) => Effect.Effect<void, VisorError>
  readonly attachShare: (
    share: BackendShare,
  ) => Effect.Effect<BackendShareMount, VisorError>
  readonly detachShare: (device: number) => Effect.Effect<void, VisorError>
  readonly save: Effect.Effect<BackendSave, VisorError>
  readonly snapshot: Effect.Effect<BackendSave, VisorError>
  readonly close: Effect.Effect<void>
}

export type BackendStart = {
  readonly vmId: string
  readonly image: BackendImage
  readonly size: BackendSize
  readonly network: BackendNetwork
  readonly readOnlyDisks: ReadonlyArray<{
    readonly path: string
    readonly name: string
  }>
  readonly expiresAtEpochMs: number | undefined
  readonly build?: boolean
  readonly bootWaitMs?: number | undefined
}

export type BackendFrom =
  | { readonly kind: "image" }
  | { readonly kind: "snapshot"; readonly snapshot: BackendRecord }
  | { readonly kind: "save"; readonly save: BackendRecord }

export interface VmBackend {
  readonly hypervisor: Hypervisor
  readonly check: Effect.Effect<
    Omit<HostCheck, "installed"> & {
      readonly helper: boolean
    }
  >
  readonly buildImage: (
    input: ImageBuildInput & { readonly imageId: string },
  ) => Effect.Effect<BackendImage, VisorError>
  readonly removeImage: (image: BackendImage) => Effect.Effect<void, VisorError>
  readonly importImage:
    | ((input: {
        readonly imageId: string
        readonly name: string
        readonly rootDisk: string
        readonly rootDiskDigest: string
        readonly sourceDigest: string
        readonly initDigest: string
      }) => Effect.Effect<BackendImage, VisorError>)
    | undefined
  readonly start: (
    input: BackendStart & { readonly from: BackendFrom },
  ) => Effect.Effect<BackendVm, VisorError, Scope.Scope>
  readonly removeSave: (save: BackendRecord) => Effect.Effect<void, VisorError>
  readonly lost: (
    save: BackendRecord,
  ) => Effect.Effect<Option.Option<string>, VisorError>
  readonly install?: (input: {
    readonly user: number | undefined
  }) => Effect.Effect<void, VisorError>
}
