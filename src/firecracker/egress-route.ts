import {
  PositiveIntegerSchema,
  RefSchema,
  Sha256Schema,
} from "#visor/shared/primitives"
import { Effect, Schema } from "effect"
import { strictBoundaryDecodeOptions } from "#visor/firecracker/schema-boundary"

export const FIRECRACKER_EGRESS_POLICY_SNAPSHOT_SCHEMA_VERSION =
  "visor.firecracker-egress-policy-snapshot.v1" as const
const FIRECRACKER_EGRESS_POLICY_UPDATE_SCHEMA_VERSION =
  "visor.firecracker-egress-policy-update.v1" as const
const FIRECRACKER_EGRESS_ROUTE_SCHEMA_VERSION =
  "visor.firecracker-egress-route.v1" as const

export const FIRECRACKER_NETWORK_SLOT_MAX = 32_767

export const FIRECRACKER_GUEST_NETWORK = {
  guestAddress: "169.254.0.21",
  tapAddress: "169.254.0.22",
  prefixLength: 30,
  guestMac: "02:FC:00:00:00:05",
  tapMac: "02:FC:00:00:00:06",
  brokerPhantomAddress: "192.0.2.1",
} as const

export const FIRECRACKER_NETWORK_PROGRAM = "network"

export const FIRECRACKER_NETWORK_CARD = {
  guestDevice: "tap0",
  guestDeviceMac: "02:FC:00:00:00:07",
  bridge: "br0",
  bridgeMac: "02:FC:00:00:00:09",
  device: "tap1",
  deviceMac: "02:FC:00:00:00:08",
  subnet: "169.254.0.20/30",
} as const

export const FIRECRACKER_EGRESS_HARD_DENY: ReadonlyArray<string> = [
  "10.0.0.0/8",
  "172.16.0.0/12",
  "192.168.0.0/16",
  "100.64.0.0/10",
  "127.0.0.0/8",
  "169.254.0.0/16",
  "::1/128",
  "fc00::/7",
  "fe80::/10",
]

export const FIRECRACKER_SETUP_UPLINK = {
  namespaceInterface: "uplink0",
  resolvers: ["1.1.1.1", "8.8.8.8"],
  deniedIpv4: [
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/3",
  ],
} as const

export const firecrackerSetupUplinkPair = (
  slotIndex: number,
  addressBlock: number,
) => {
  const pair = slotIndex % 2_048
  const subnet = `169.254.${String(addressBlock + (pair >> 7))}`
  const host = (pair & 127) * 2
  return {
    hostAddress: `${subnet}.${String(host)}`,
    namespaceAddress: `${subnet}.${String(host + 1)}`,
    prefixLength: 31 as const,
  }
}

export const FIRECRACKER_EGRESS_PROXY_PORTS = {
  http: 5_016,
  tls: 5_017,
  other: 5_018,
} as const

const Ipv4AddressSchema = Schema.String.check(
  Schema.isPattern(
    /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/u,
  ),
)

const CidrSchema = Schema.String.check(
  Schema.isPattern(
    /^((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}\/(3[0-2]|[12]?\d)|[0-9a-f:]+\/(12[0-8]|1[01]\d|[1-9]?\d))$/u,
  ),
)

const DomainSchema = Schema.String.check(
  Schema.isPattern(
    /^(\*\.)?([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/u,
  ),
)

const orderedUnique = (values: ReadonlyArray<string>) =>
  values.every((value, index) => index === 0 || values[index - 1]! < value)

const OrderedUniqueDomainsSchema = Schema.Array(DomainSchema).check(
  Schema.makeFilter((values) =>
    orderedUnique(values)
      ? undefined
      : "Egress domains must be sorted and unique.",
  ),
)

const OrderedUniqueCidrsSchema = Schema.Array(CidrSchema).check(
  Schema.makeFilter((values) =>
    orderedUnique(values)
      ? undefined
      : "Egress CIDRs must be sorted and unique.",
  ),
)

const FirecrackerNetworkSlotRequestSchema = Schema.Struct({
  slotIndex: Schema.Int.check(
    Schema.isGreaterThanOrEqualTo(1),
    Schema.isLessThanOrEqualTo(FIRECRACKER_NETWORK_SLOT_MAX),
  ),
  uplink: Schema.Boolean,
})

export const FirecrackerNetworkSlotSchema = Schema.Struct({
  slotIndex: Schema.Int.check(
    Schema.isGreaterThanOrEqualTo(1),
    Schema.isLessThanOrEqualTo(FIRECRACKER_NETWORK_SLOT_MAX),
  ),
  networkNamespace: RefSchema,
  hostAddress: Ipv4AddressSchema,
  guest: Schema.Struct({
    address: Schema.Literal(FIRECRACKER_GUEST_NETWORK.guestAddress),
    tapAddress: Schema.Literal(FIRECRACKER_GUEST_NETWORK.tapAddress),
    prefixLength: Schema.Literal(FIRECRACKER_GUEST_NETWORK.prefixLength),
    guestMac: Schema.Literal(FIRECRACKER_GUEST_NETWORK.guestMac),
    tapMac: Schema.Literal(FIRECRACKER_GUEST_NETWORK.tapMac),
    tapDevice: Schema.Literal("tap0"),
  }),
  kernelBootArgument: RefSchema,
  reclaimAnchor: Schema.Literal("network_namespace"),
})

export type FirecrackerNetworkSlot = Schema.Schema.Type<
  typeof FirecrackerNetworkSlotSchema
>

type FirecrackerEgressBoundaryValue = Schema.Schema.Type<typeof Schema.Unknown>

export class FirecrackerEgressRouteError extends Schema.TaggedError<FirecrackerEgressRouteError>()(
  "FirecrackerEgressRouteError",
  {
    code: Schema.Literals([
      "schema_refused",
      "policy_identity_mismatch",
      "policy_unchanged",
    ]),
    message: Schema.String,
  },
) {}

const routeError = (
  code: FirecrackerEgressRouteError["code"],
  message: string,
) => new FirecrackerEgressRouteError({ code, message })

const octets = (high: number, low: number) => `${high}.${low}`

export const planFirecrackerNetworkSlot = (
  boundaryValue: FirecrackerEgressBoundaryValue,
): Effect.Effect<FirecrackerNetworkSlot, FirecrackerEgressRouteError> =>
  Schema.decodeUnknownEffect(
    FirecrackerNetworkSlotRequestSchema,
    strictBoundaryDecodeOptions,
  )(boundaryValue).pipe(
    Effect.mapError(() =>
      routeError(
        "schema_refused",
        "Firecracker network-slot request was refused.",
      ),
    ),
    Effect.flatMap(({ slotIndex, uplink }) => {
      const guest = FIRECRACKER_GUEST_NETWORK
      return Schema.decodeUnknownEffect(
        FirecrackerNetworkSlotSchema,
        strictBoundaryDecodeOptions,
      )({
        slotIndex,
        networkNamespace: `visor-cell-${slotIndex}`,
        hostAddress: `10.11.${octets(slotIndex >> 8, slotIndex & 255)}`,
        guest: {
          address: guest.guestAddress,
          tapAddress: guest.tapAddress,
          prefixLength: guest.prefixLength,
          guestMac: guest.guestMac,
          tapMac: guest.tapMac,
          tapDevice: "tap0",
        },
        kernelBootArgument: `ip=${guest.guestAddress}::${guest.tapAddress}:255.255.255.252:instance:eth0:off:${uplink ? FIRECRACKER_SETUP_UPLINK.resolvers.join(":") : guest.tapAddress}`,
        reclaimAnchor: "network_namespace",
      }).pipe(
        Effect.mapError(() =>
          routeError("schema_refused", "Firecracker network slot was refused."),
        ),
      )
    }),
  )

export const FirecrackerEgressPolicySnapshotSchema = Schema.Struct({
  schemaVersion: Schema.Literal(
    FIRECRACKER_EGRESS_POLICY_SNAPSHOT_SCHEMA_VERSION,
  ),
  policyRef: RefSchema,
  policyFingerprint: Sha256Schema,
  foldedAt: RefSchema,
  foldedAtAdmission: Schema.Literal(true),
  mode: Schema.Literals(["brokered", "deny_all"]),
  allowedDomains: OrderedUniqueDomainsSchema,
  allowedUdpCidrs: OrderedUniqueCidrsSchema,
})

export type FirecrackerEgressPolicySnapshot = Schema.Schema.Type<
  typeof FirecrackerEgressPolicySnapshotSchema
>

const FirecrackerEgressRouteRequestSchema = Schema.Struct({
  operation: Schema.Literal("plan_egress_route"),
  placeId: RefSchema,
  generation: PositiveIntegerSchema,
  fence: PositiveIntegerSchema,
  slot: FirecrackerNetworkSlotSchema,
  policy: FirecrackerEgressPolicySnapshotSchema,
})

const ControlPlaneAllowSchema = Schema.Struct({
  address: Ipv4AddressSchema,
  protocol: Schema.Literals(["tcp", "udp"]),
  port: PositiveIntegerSchema,
})

const EnforcementModeSchema = Schema.Literals(["enforce", "deny_all"])

export const FirecrackerEgressRoutePlanSchema = Schema.Struct({
  schemaVersion: Schema.Literal(FIRECRACKER_EGRESS_ROUTE_SCHEMA_VERSION),
  placeId: RefSchema,
  generation: PositiveIntegerSchema,
  fence: PositiveIntegerSchema,
  slot: FirecrackerNetworkSlotSchema,
  policy: FirecrackerEgressPolicySnapshotSchema,
  shipping: Schema.Literal("both_layers_or_none"),
  kernelTable: Schema.Struct({
    layer: Schema.Literal("netns_nftables"),
    networkNamespace: RefSchema,
    tableName: RefSchema,
    hook: Schema.Struct({
      chain: Schema.Literal("prerouting"),
      priority: Schema.Literal(-150),
    }),
    mode: EnforcementModeSchema,
    establishedAccept: Schema.Literal(true),
    controlPlaneAllow: Schema.Array(ControlPlaneAllowSchema).check(
      Schema.isMinLength(1),
    ),
    hardDeny: Schema.Array(CidrSchema).check(Schema.isMinLength(9)),
    tcpRedirect: Schema.Struct({
      target: Schema.Literal(FIRECRACKER_GUEST_NETWORK.brokerPhantomAddress),
      classes: Schema.Tuple([
        Schema.Struct({
          match: Schema.Literal("port_80"),
          toPort: Schema.Literal(FIRECRACKER_EGRESS_PROXY_PORTS.http),
        }),
        Schema.Struct({
          match: Schema.Literal("port_443"),
          toPort: Schema.Literal(FIRECRACKER_EGRESS_PROXY_PORTS.tls),
        }),
        Schema.Struct({
          match: Schema.Literal("other_tcp"),
          toPort: Schema.Literal(FIRECRACKER_EGRESS_PROXY_PORTS.other),
        }),
      ]),
      directTcpAllowed: Schema.Literal(false),
    }),
    udp: Schema.Struct({
      default: Schema.Literal("drop"),
      quic443: Schema.Literal("blocked"),
      allowedCidrs: OrderedUniqueCidrsSchema,
    }),
    otherProtocols: Schema.Literal("drop"),
    mutation: Schema.Literal("atomic_flush"),
  }),
  userspaceProxy: Schema.Struct({
    layer: Schema.Literal("broker_tcp_proxy"),
    mode: EnforcementModeSchema,
    processPlacement: Schema.Literal("gateway_broker"),
    listener: Schema.Struct({
      address: Schema.Literal(FIRECRACKER_GUEST_NETWORK.brokerPhantomAddress),
      httpPort: Schema.Literal(FIRECRACKER_EGRESS_PROXY_PORTS.http),
      tlsPort: Schema.Literal(FIRECRACKER_EGRESS_PROXY_PORTS.tls),
      otherPort: Schema.Literal(FIRECRACKER_EGRESS_PROXY_PORTS.other),
    }),
    attribution: Schema.Struct({
      kind: Schema.Literal("slot_host_address"),
      address: Ipv4AddressSchema,
    }),
    domainPolicy: Schema.Struct({
      allowedDomains: OrderedUniqueDomainsSchema,
      matching: Schema.Tuple([
        Schema.Literal("http_host"),
        Schema.Literal("tls_sni"),
      ]),
      unmatched: Schema.Literal("refuse"),
    }),
    redialByHostname: Schema.Literal(true),
    resolvedAddressRecheck: Schema.Literal("hard_deny_ranges"),
    credentialRoute: Schema.Literal("gateway_credential_broker"),
    originalDestinationRecovery: Schema.Literal("so_original_dst"),
  }),
  livePolicyUpdate: Schema.Struct({
    atomicSetSwap: Schema.Literal(true),
    terminatesForbiddenEstablishedFlows: Schema.Literal(true),
  }),
})

export type FirecrackerEgressRoutePlan = Schema.Schema.Type<
  typeof FirecrackerEgressRoutePlanSchema
>

const decodeRoutePlan = Schema.decodeUnknownEffect(
  FirecrackerEgressRoutePlanSchema,
  strictBoundaryDecodeOptions,
)

export const planFirecrackerEgressRoute = (
  boundaryValue: FirecrackerEgressBoundaryValue,
): Effect.Effect<FirecrackerEgressRoutePlan, FirecrackerEgressRouteError> =>
  Schema.decodeUnknownEffect(
    FirecrackerEgressRouteRequestSchema,
    strictBoundaryDecodeOptions,
  )(boundaryValue).pipe(
    Effect.mapError(() =>
      routeError(
        "schema_refused",
        "Firecracker egress-route request was refused.",
      ),
    ),
    Effect.flatMap((request) => {
      const mode = request.policy.mode === "deny_all" ? "deny_all" : "enforce"
      const proxyAddress = FIRECRACKER_GUEST_NETWORK.brokerPhantomAddress
      return decodeRoutePlan({
        schemaVersion: FIRECRACKER_EGRESS_ROUTE_SCHEMA_VERSION,
        placeId: request.placeId,
        generation: request.generation,
        fence: request.fence,
        slot: request.slot,
        policy: request.policy,
        shipping: "both_layers_or_none",
        kernelTable: {
          layer: "netns_nftables",
          networkNamespace: request.slot.networkNamespace,
          tableName: `visor-cell-${request.slot.slotIndex}`,
          hook: { chain: "prerouting", priority: -150 },
          mode,
          establishedAccept: true,
          controlPlaneAllow: [
            {
              address: proxyAddress,
              protocol: "tcp",
              port: FIRECRACKER_EGRESS_PROXY_PORTS.http,
            },
            {
              address: proxyAddress,
              protocol: "tcp",
              port: FIRECRACKER_EGRESS_PROXY_PORTS.tls,
            },
            {
              address: proxyAddress,
              protocol: "tcp",
              port: FIRECRACKER_EGRESS_PROXY_PORTS.other,
            },
            { address: proxyAddress, protocol: "udp", port: 53 },
            { address: proxyAddress, protocol: "tcp", port: 53 },
          ],
          hardDeny: FIRECRACKER_EGRESS_HARD_DENY,
          tcpRedirect: {
            target: proxyAddress,
            classes: [
              { match: "port_80", toPort: FIRECRACKER_EGRESS_PROXY_PORTS.http },
              { match: "port_443", toPort: FIRECRACKER_EGRESS_PROXY_PORTS.tls },
              {
                match: "other_tcp",
                toPort: FIRECRACKER_EGRESS_PROXY_PORTS.other,
              },
            ],
            directTcpAllowed: false,
          },
          udp: {
            default: "drop",
            quic443: "blocked",
            allowedCidrs:
              mode === "deny_all" ? [] : request.policy.allowedUdpCidrs,
          },
          otherProtocols: "drop",
          mutation: "atomic_flush",
        },
        userspaceProxy: {
          layer: "broker_tcp_proxy",
          mode,
          processPlacement: "gateway_broker",
          listener: {
            address: proxyAddress,
            httpPort: FIRECRACKER_EGRESS_PROXY_PORTS.http,
            tlsPort: FIRECRACKER_EGRESS_PROXY_PORTS.tls,
            otherPort: FIRECRACKER_EGRESS_PROXY_PORTS.other,
          },
          attribution: {
            kind: "slot_host_address",
            address: request.slot.hostAddress,
          },
          domainPolicy: {
            allowedDomains:
              mode === "deny_all" ? [] : request.policy.allowedDomains,
            matching: ["http_host", "tls_sni"],
            unmatched: "refuse",
          },
          redialByHostname: true,
          resolvedAddressRecheck: "hard_deny_ranges",
          credentialRoute: "gateway_credential_broker",
          originalDestinationRecovery: "so_original_dst",
        },
        livePolicyUpdate: {
          atomicSetSwap: true,
          terminatesForbiddenEstablishedFlows: true,
        },
      }).pipe(
        Effect.mapError(() =>
          routeError(
            "schema_refused",
            "Firecracker egress route plan was refused.",
          ),
        ),
      )
    }),
  )

const FirecrackerEgressPolicyUpdateRequestSchema = Schema.Struct({
  operation: Schema.Literal("update_egress_policy"),
  current: FirecrackerEgressRoutePlanSchema,
  next: FirecrackerEgressPolicySnapshotSchema,
})

export const FirecrackerEgressPolicyUpdateSchema = Schema.Struct({
  schemaVersion: Schema.Literal(
    FIRECRACKER_EGRESS_POLICY_UPDATE_SCHEMA_VERSION,
  ),
  placeId: RefSchema,
  generation: PositiveIntegerSchema,
  fence: PositiveIntegerSchema,
  previousPolicyFingerprint: Sha256Schema,
  route: FirecrackerEgressRoutePlanSchema,
  atomicSetSwap: Schema.Literal(true),
  terminateEstablishedFlows: Schema.Struct({
    all: Schema.Boolean,
    domainsRemoved: OrderedUniqueDomainsSchema,
    udpCidrsRemoved: OrderedUniqueCidrsSchema,
  }),
  denialsAreEvidence: Schema.Literal(true),
})

export type FirecrackerEgressPolicyUpdate = Schema.Schema.Type<
  typeof FirecrackerEgressPolicyUpdateSchema
>

export const tightenFirecrackerEgressRoute = (
  boundaryValue: FirecrackerEgressBoundaryValue,
): Effect.Effect<FirecrackerEgressPolicyUpdate, FirecrackerEgressRouteError> =>
  Schema.decodeUnknownEffect(
    FirecrackerEgressPolicyUpdateRequestSchema,
    strictBoundaryDecodeOptions,
  )(boundaryValue).pipe(
    Effect.mapError(() =>
      routeError(
        "schema_refused",
        "Firecracker egress-policy update request was refused.",
      ),
    ),
    Effect.flatMap(({ current, next }) => {
      if (next.policyRef !== current.policy.policyRef) {
        return Effect.fail(
          routeError(
            "policy_identity_mismatch",
            "A live egress update must fold the same policy identity the cell was admitted under.",
          ),
        )
      }
      if (next.policyFingerprint === current.policy.policyFingerprint) {
        return Effect.fail(
          routeError(
            "policy_unchanged",
            "The folded egress policy is already pinned in the cell record.",
          ),
        )
      }
      return planFirecrackerEgressRoute({
        operation: "plan_egress_route",
        placeId: current.placeId,
        generation: current.generation,
        fence: current.fence,
        slot: current.slot,
        policy: next,
      }).pipe(
        Effect.flatMap((route) =>
          Schema.decodeUnknownEffect(
            FirecrackerEgressPolicyUpdateSchema,
            strictBoundaryDecodeOptions,
          )({
            schemaVersion: FIRECRACKER_EGRESS_POLICY_UPDATE_SCHEMA_VERSION,
            placeId: current.placeId,
            generation: current.generation,
            fence: current.fence,
            previousPolicyFingerprint: current.policy.policyFingerprint,
            route,
            atomicSetSwap: true,
            terminateEstablishedFlows: {
              all: next.mode === "deny_all",
              domainsRemoved: current.policy.allowedDomains.filter(
                (domain) => !next.allowedDomains.includes(domain),
              ),
              udpCidrsRemoved: current.policy.allowedUdpCidrs.filter(
                (cidr) => !next.allowedUdpCidrs.includes(cidr),
              ),
            },
            denialsAreEvidence: true,
          }).pipe(
            Effect.mapError(() =>
              routeError(
                "schema_refused",
                "Firecracker egress-policy update was refused.",
              ),
            ),
          ),
        ),
      )
    }),
  )
