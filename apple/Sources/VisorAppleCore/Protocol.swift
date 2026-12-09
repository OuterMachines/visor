import Foundation

public let visorAppleBrokerProtocolVersion = "visor.apple-broker.v12"
public let visorSpareShareDevices = 8

public func visorShareDeviceTag(_ index: Int, base: String) -> String {
  index == 0 ? base : "\(base)-\(index)"
}

public struct VisorAppleNames: Codable, Sendable, Equatable {
  public let kernelArgumentPrefix: String
  public let folderShareTag: String
  public let bootShareTag: String
  public let macAddressLabel: String
  public let grownDiskLabel: String
  public let diskGuardPrefix: String
  public let refusalHeader: String
  public let refusalSubject: String

  public init(
    kernelArgumentPrefix: String,
    folderShareTag: String,
    bootShareTag: String,
    macAddressLabel: String,
    grownDiskLabel: String,
    diskGuardPrefix: String,
    refusalHeader: String,
    refusalSubject: String
  ) {
    self.kernelArgumentPrefix = kernelArgumentPrefix
    self.folderShareTag = folderShareTag
    self.bootShareTag = bootShareTag
    self.macAddressLabel = macAddressLabel
    self.grownDiskLabel = grownDiskLabel
    self.diskGuardPrefix = diskGuardPrefix
    self.refusalHeader = refusalHeader
    self.refusalSubject = refusalSubject
  }

  public static let visor = VisorAppleNames(
    kernelArgumentPrefix: "visor",
    folderShareTag: "visor-folders",
    bootShareTag: "visor-boot",
    macAddressLabel: "visor.apple.mac",
    grownDiskLabel: "visor.apple.grown-disk.v1",
    diskGuardPrefix: "visor-disk-guard:",
    refusalHeader: "X-Visor-Refusal",
    refusalSubject: "the proxy"
  )

  public func validated() -> Bool {
    Self.matches(kernelArgumentPrefix, "^[a-z][a-z0-9_-]{0,31}$")
      && Self.matches(folderShareTag, "^[a-z0-9][a-z0-9._-]{0,31}$")
      && Self.matches(bootShareTag, "^[a-z0-9][a-z0-9._-]{0,31}$")
      && Self.matches(macAddressLabel, "^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
      && Self.matches(grownDiskLabel, "^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
      && Self.matches(diskGuardPrefix, "^[A-Za-z0-9][A-Za-z0-9._-]{0,62}:$")
      && Self.matches(refusalHeader, "^[A-Za-z0-9-]{1,64}$")
      && Self.matches(refusalSubject, "^[a-z ]{1,64}$")
  }

  private static func matches(_ value: String, _ pattern: String) -> Bool {
    value.range(of: pattern, options: .regularExpression) == value.startIndex..<value.endIndex
  }
}

public enum VisorBrokerOperationKind: String, Codable, Sendable {
  case preflight
  case allocate
  case preparePlace = "prepare_place"
  case quiesce
  case leaseTransfer = "lease_transfer"
  case leaseRenew = "lease_renew"
  case observe
  case sample
  case release
  case recover
  case exportPackCache = "export_pack_cache"
  case saveMachine = "save_machine"
  case sealPackCache = "seal_pack_cache"
  case attachShares = "attach_shares"
  case releaseShares = "release_shares"
}

public enum VisorBrokerResultTag: String, Codable, Sendable {
  case accepted
  case refused
  case failed
}

public enum VisorBrokerRefusalCode: String, Codable, Sendable {
  case helperProtocolVersionMismatch = "helper_protocol_version_mismatch"
  case helperTamper = "helper_tamper"
  case clockSkew = "clock_skew"
  case staleRequest = "stale_request"
  case replayedNonce = "replayed_nonce"
  case staleLease = "stale_lease"
  case leaseMacInvalid = "lease_mac_invalid"
  case unsupportedHost = "unsupported_host"
  case frameworkUnavailable = "framework_unavailable"
  case entitlementMissing = "entitlement_missing"
  case restoreImageIncompatible = "restore_image_incompatible"
  case hardwareModelIncompatible = "hardware_model_incompatible"
  case capacityExhausted = "capacity_exhausted"
  case foreignDiskStatePairing = "foreign_disk_state_pairing"
  case execServerUnavailable = "exec_server_unavailable"
  case brokerImplementationUnavailable = "broker_implementation_unavailable"
  case networkModeUnavailable = "network_mode_unavailable"
  case machineRestoreFailed = "machine_restore_failed"
}

public enum VisorBrokerFailureCode: String, Codable, Sendable {
  case protocolDecodeFailure = "protocol_decode_failure"
  case brokerOperationFailed = "broker_operation_failed"
}

public enum VisorBrokerObservationState: String, Codable, Sendable {
  case allocated
  case ready
  case active
  case quiesced
  case recovering
  case released
}

public struct VisorBrokerResourceSample: Codable, Sendable, Equatable {
  public let cpuCount: Int
  public let memoryLimitBytes: UInt64
  public let writableDiskLimitBytes: UInt64
  public let writableDiskAllocatedBytes: UInt64
  public let networkMode: VisorNetworkMode
  public let execServerChannelConnected: Bool

  public init(
    cpuCount: Int,
    memoryLimitBytes: UInt64,
    writableDiskLimitBytes: UInt64,
    writableDiskAllocatedBytes: UInt64,
    networkMode: VisorNetworkMode,
    execServerChannelConnected: Bool
  ) {
    self.cpuCount = cpuCount
    self.memoryLimitBytes = memoryLimitBytes
    self.writableDiskLimitBytes = writableDiskLimitBytes
    self.writableDiskAllocatedBytes = writableDiskAllocatedBytes
    self.networkMode = networkMode
    self.execServerChannelConnected = execServerChannelConnected
  }
}

public struct VisorHelperAttestationBinding: Codable, Sendable, Equatable {
  public let schemaVersion: String
  public let attestationRef: String
  public let observationRef: String
  public let verificationSource: String
  public let helperArtifactDigest: String
  public let protocolVersion: String
  public let observedAtEpochMs: Int64

  public init(
    schemaVersion: String,
    attestationRef: String,
    observationRef: String,
    verificationSource: String,
    helperArtifactDigest: String,
    protocolVersion: String,
    observedAtEpochMs: Int64
  ) {
    self.schemaVersion = schemaVersion
    self.attestationRef = attestationRef
    self.observationRef = observationRef
    self.verificationSource = verificationSource
    self.helperArtifactDigest = helperArtifactDigest
    self.protocolVersion = protocolVersion
    self.observedAtEpochMs = observedAtEpochMs
  }
}

public struct VisorRequestLease: Codable, Sendable, Equatable {
  public let leaseId: String
  public let epoch: Int

  public init(leaseId: String, epoch: Int) {
    self.leaseId = leaseId
    self.epoch = epoch
  }
}

public struct VisorExecServerChannelBinding: Codable, Sendable, Equatable {
  public let transport: String
  public let channelIdentity: String
  public let contextId: Int
  public let port: Int

  public init(
    transport: String,
    channelIdentity: String,
    contextId: Int,
    port: Int
  ) {
    self.transport = transport
    self.channelIdentity = channelIdentity
    self.contextId = contextId
    self.port = port
  }
}

public struct VisorMachineBinding: Codable, Sendable {
  public let restoreImageDigest: String
  public let hardwareModelDigest: String
  public let auxiliaryStorageDigest: String
  public let machineIdentity: String
  public let helperArtifactDigest: String
  public let runtimeArtifactDigest: String
  public let diskGeneration: Int
  public let diskStateDigest: String
  public let restoreCompatibilityFingerprint: String
  public let execServerChannel: VisorExecServerChannelBinding
  public let networkMode: VisorNetworkMode?

  public var requestedNetworkMode: VisorNetworkMode {
    networkMode ?? VisorNetworkMode.none
  }

  public init(
    restoreImageDigest: String,
    hardwareModelDigest: String,
    auxiliaryStorageDigest: String,
    machineIdentity: String,
    helperArtifactDigest: String,
    runtimeArtifactDigest: String,
    diskGeneration: Int,
    diskStateDigest: String,
    restoreCompatibilityFingerprint: String,
    execServerChannel: VisorExecServerChannelBinding,
    networkMode: VisorNetworkMode? = nil
  ) {
    self.restoreImageDigest = restoreImageDigest
    self.hardwareModelDigest = hardwareModelDigest
    self.auxiliaryStorageDigest = auxiliaryStorageDigest
    self.machineIdentity = machineIdentity
    self.helperArtifactDigest = helperArtifactDigest
    self.runtimeArtifactDigest = runtimeArtifactDigest
    self.diskGeneration = diskGeneration
    self.diskStateDigest = diskStateDigest
    self.restoreCompatibilityFingerprint = restoreCompatibilityFingerprint
    self.execServerChannel = execServerChannel
    self.networkMode = networkMode
  }

  public func encode(to encoder: any Encoder) throws {
    var container = encoder.container(keyedBy: CodingKeys.self)
    try container.encode(restoreImageDigest, forKey: .restoreImageDigest)
    try container.encode(hardwareModelDigest, forKey: .hardwareModelDigest)
    try container.encode(auxiliaryStorageDigest, forKey: .auxiliaryStorageDigest)
    try container.encode(machineIdentity, forKey: .machineIdentity)
    try container.encode(helperArtifactDigest, forKey: .helperArtifactDigest)
    try container.encode(runtimeArtifactDigest, forKey: .runtimeArtifactDigest)
    try container.encode(diskGeneration, forKey: .diskGeneration)
    try container.encode(diskStateDigest, forKey: .diskStateDigest)
    try container.encode(restoreCompatibilityFingerprint, forKey: .restoreCompatibilityFingerprint)
    try container.encode(execServerChannel, forKey: .execServerChannel)
    try container.encodeIfPresent(networkMode, forKey: .networkMode)
  }
}

public struct VisorBrokerOperation: Codable, Sendable {
  public let tag: VisorBrokerOperationKind
  public let attemptRef: String?
  public let placeRef: String?
  public var runtimeReference: String? {
    if let placeRef { return "place:\(placeRef)" }
    return attemptRef.map { "attempt:\($0)" }
  }
  public let nextKey: String?
  public let expiresAtEpochMs: Int64?
  public let packCacheRef: String?
  public let publishedRef: String?
  public let restoreMachine: Bool?
  public let sharedDirectories: [VisorSharedDirectory]?
  public let shareDevice: Int?

  enum CodingKeys: String, CodingKey {
    case tag = "_tag"
    case attemptRef
    case placeRef
    case nextKey
    case expiresAtEpochMs
    case packCacheRef
    case publishedRef
    case restoreMachine
    case sharedDirectories
    case shareDevice
  }

  public init(
    tag: VisorBrokerOperationKind,
    attemptRef: String? = nil,
    placeRef: String? = nil,
    nextKey: String? = nil,
    expiresAtEpochMs: Int64? = nil,
    packCacheRef: String? = nil,
    publishedRef: String? = nil,
    restoreMachine: Bool? = nil,
    sharedDirectories: [VisorSharedDirectory]? = nil,
    shareDevice: Int? = nil
  ) {
    self.tag = tag
    self.attemptRef = attemptRef
    self.placeRef = placeRef
    self.nextKey = nextKey
    self.expiresAtEpochMs = expiresAtEpochMs
    self.packCacheRef = packCacheRef
    self.publishedRef = publishedRef
    self.restoreMachine = restoreMachine
    self.sharedDirectories = sharedDirectories
    self.shareDevice = shareDevice
  }
}

public func visorPackCacheEntryRefIsValid(_ value: String) -> Bool {
  value.count == 64 && value.allSatisfy { ("0"..."9").contains($0) || ("a"..."f").contains($0) }
}

public func visorPackCacheStagingRefIsValid(_ value: String) -> Bool {
  guard value.hasPrefix("staging-"), value.count == 40 else { return false }
  return value.dropFirst(8).allSatisfy { ("0"..."9").contains($0) || ("a"..."f").contains($0) }
}

public struct VisorPackCacheDisk: Codable, Sendable, Equatable {
  public let diskStateDigest: String
  public let bytes: UInt64

  public init(diskStateDigest: String, bytes: UInt64) {
    self.diskStateDigest = diskStateDigest
    self.bytes = bytes
  }
}

public struct VisorMachineState: Codable, Sendable, Equatable {
  public let machineStateDigest: String
  public let bytes: UInt64

  public init(machineStateDigest: String, bytes: UInt64) {
    self.machineStateDigest = machineStateDigest
    self.bytes = bytes
  }
}

public struct VisorBrokerRequest: Codable, Sendable {
  public let schemaVersion: String
  public let protocolVersion: String
  public let vmId: String
  public let lease: VisorRequestLease
  public let requestNonce: String
  public let issuedAtEpochMs: Int64
  public let expiresAtEpochMs: Int64
  public let helperAttestation: VisorHelperAttestationBinding
  public let machine: VisorMachineBinding
  public let operation: VisorBrokerOperation
  public let mac: String?

  public init(
    schemaVersion: String,
    protocolVersion: String,
    vmId: String,
    lease: VisorRequestLease,
    requestNonce: String,
    issuedAtEpochMs: Int64,
    expiresAtEpochMs: Int64,
    helperAttestation: VisorHelperAttestationBinding,
    machine: VisorMachineBinding,
    operation: VisorBrokerOperation,
    mac: String?
  ) {
    self.schemaVersion = schemaVersion
    self.protocolVersion = protocolVersion
    self.vmId = vmId
    self.lease = lease
    self.requestNonce = requestNonce
    self.issuedAtEpochMs = issuedAtEpochMs
    self.expiresAtEpochMs = expiresAtEpochMs
    self.helperAttestation = helperAttestation
    self.machine = machine
    self.operation = operation
    self.mac = mac
  }
}

public struct VisorBrokerReattach: Codable, Sendable {
  public let schemaVersion: String
  public let protocolVersion: String
  public let vmId: String
  public let lease: VisorRequestLease
  public let nonce: String
  public let mac: String?
}

public struct VisorBrokerObservation: Codable, Sendable {
  public let vmId: String
  public let leaseId: String
  public let epoch: Int
  public let machineIdentity: String
  public let diskGeneration: Int
  public let execServerChannelIdentity: String
  public let operation: VisorBrokerOperationKind
  public let state: VisorBrokerObservationState
  public let observedAtEpochMs: Int64

  public init(
    vmId: String,
    leaseId: String,
    epoch: Int,
    machineIdentity: String,
    diskGeneration: Int,
    execServerChannelIdentity: String,
    operation: VisorBrokerOperationKind,
    state: VisorBrokerObservationState,
    observedAtEpochMs: Int64
  ) {
    self.vmId = vmId
    self.leaseId = leaseId
    self.epoch = epoch
    self.machineIdentity = machineIdentity
    self.diskGeneration = diskGeneration
    self.execServerChannelIdentity = execServerChannelIdentity
    self.operation = operation
    self.state = state
    self.observedAtEpochMs = observedAtEpochMs
  }
}

public struct VisorBrokerResult: Codable, Sendable {
  public let tag: VisorBrokerResultTag
  public let observation: VisorBrokerObservation?
  public let code: String?
  public let message: String?
  public let retryable: Bool?
  public let resourceSample: VisorBrokerResourceSample?
  public let packCacheDisk: VisorPackCacheDisk?
  public let machineState: VisorMachineState?

  enum CodingKeys: String, CodingKey {
    case tag = "_tag"
    case observation
    case code
    case message
    case retryable
    case resourceSample
    case packCacheDisk
    case machineState
  }

  public static func accepted(
    _ observation: VisorBrokerObservation,
    resourceSample: VisorBrokerResourceSample? = nil,
    packCacheDisk: VisorPackCacheDisk? = nil,
    machineState: VisorMachineState? = nil
  ) -> VisorBrokerResult {
    VisorBrokerResult(
      tag: .accepted,
      observation: observation,
      code: nil,
      message: nil,
      retryable: nil,
      resourceSample: resourceSample,
      packCacheDisk: packCacheDisk,
      machineState: machineState
    )
  }

  public static func refused(
    _ code: VisorBrokerRefusalCode,
    message: String,
    retryable: Bool
  ) -> VisorBrokerResult {
    VisorBrokerResult(
      tag: .refused,
      observation: nil,
      code: code.rawValue,
      message: message,
      retryable: retryable,
      resourceSample: nil,
      packCacheDisk: nil,
      machineState: nil
    )
  }

  public static func failed(
    _ code: VisorBrokerFailureCode,
    message: String
  ) -> VisorBrokerResult {
    VisorBrokerResult(
      tag: .failed,
      observation: nil,
      code: code.rawValue,
      message: message,
      retryable: nil,
      resourceSample: nil,
      packCacheDisk: nil,
      machineState: nil
    )
  }

  private init(
    tag: VisorBrokerResultTag,
    observation: VisorBrokerObservation?,
    code: String?,
    message: String?,
    retryable: Bool?,
    resourceSample: VisorBrokerResourceSample?,
    packCacheDisk: VisorPackCacheDisk?,
    machineState: VisorMachineState?
  ) {
    self.tag = tag
    self.observation = observation
    self.code = code
    self.message = message
    self.retryable = retryable
    self.resourceSample = resourceSample
    self.packCacheDisk = packCacheDisk
    self.machineState = machineState
  }
}

public struct VisorBrokerResponse: Codable, Sendable {
  public let schemaVersion: String
  public let protocolVersion: String
  public let requestNonce: String
  public let operation: VisorBrokerOperationKind
  public let result: VisorBrokerResult

  public init(
    schemaVersion: String = "visor-apple-broker-response.v1",
    protocolVersion: String = visorAppleBrokerProtocolVersion,
    requestNonce: String,
    operation: VisorBrokerOperationKind,
    result: VisorBrokerResult
  ) {
    self.schemaVersion = schemaVersion
    self.protocolVersion = protocolVersion
    self.requestNonce = requestNonce
    self.operation = operation
    self.result = result
  }
}

public enum VisorBrokerOutputFrameTag: String, Codable, Sendable {
  case startupAccepted = "startup_accepted"
  case brokerResponse = "broker_response"
  case transportFailed = "transport_failed"
}

private struct VisorBrokerProtocolEnvelope: Decodable {
  let protocolVersion: String
}

public struct VisorBrokerOutputFrame: Codable, Sendable {
  public let schemaVersion: String
  public let protocolVersion: String
  public let tag: VisorBrokerOutputFrameTag
  public let response: VisorBrokerResponse?
  public let failureCode: String?
  public let processId: Int32?

  enum CodingKeys: String, CodingKey {
    case schemaVersion
    case protocolVersion
    case tag = "_tag"
    case response
    case failureCode
    case processId
  }

  public static func startupAccepted() -> VisorBrokerOutputFrame {
    VisorBrokerOutputFrame(
      tag: .startupAccepted,
      response: nil,
      failureCode: nil,
      processId: getpid()
    )
  }

  public static func brokerResponse(
    _ response: VisorBrokerResponse
  ) -> VisorBrokerOutputFrame {
    VisorBrokerOutputFrame(
      tag: .brokerResponse,
      response: response,
      failureCode: nil
    )
  }

  public static func transportFailed(
    _ failureCode: String
  ) -> VisorBrokerOutputFrame {
    VisorBrokerOutputFrame(
      tag: .transportFailed,
      response: nil,
      failureCode: failureCode
    )
  }

  public static func startupProtocolVersionMismatch(
    startupPayload: Data
  ) -> VisorBrokerOutputFrame? {
    guard
      let envelope = try? JSONDecoder().decode(
        VisorBrokerProtocolEnvelope.self,
        from: startupPayload
      ),
      envelope.protocolVersion != visorAppleBrokerProtocolVersion,
      !envelope.protocolVersion.isEmpty,
      envelope.protocolVersion.utf8.count <= 128
    else {
      return nil
    }
    return VisorBrokerOutputFrame(
      protocolVersion: envelope.protocolVersion,
      tag: .transportFailed,
      response: nil,
      failureCode: "protocol_version_mismatch"
    )
  }

  private init(
    schemaVersion: String = "visor-apple-broker-output-frame.v1",
    protocolVersion: String = visorAppleBrokerProtocolVersion,
    tag: VisorBrokerOutputFrameTag,
    response: VisorBrokerResponse?,
    failureCode: String?,
    processId: Int32? = nil
  ) {
    self.schemaVersion = schemaVersion
    self.protocolVersion = protocolVersion
    self.tag = tag
    self.response = response
    self.failureCode = failureCode
    self.processId = processId
  }
}
