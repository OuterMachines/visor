import Foundation

public enum VisorBrokerConfigurationError: Error, Sendable {
  case invalidCapacity
  case invalidLease
  case invalidHelperRequirement
}

public struct VisorBrokerHelperRequirement: Codable, Sendable, Equatable {
  public let expectedHelperArtifactDigest: String
  public let maximumAttestationAgeMs: Int64
  public let maximumFutureSkewMs: Int64

  public init(
    expectedHelperArtifactDigest: String,
    maximumAttestationAgeMs: Int64,
    maximumFutureSkewMs: Int64
  ) {
    self.expectedHelperArtifactDigest = expectedHelperArtifactDigest
    self.maximumAttestationAgeMs = maximumAttestationAgeMs
    self.maximumFutureSkewMs = maximumFutureSkewMs
  }
}

public struct VisorBrokerConfiguration: Sendable {
  public let vmId: String
  public var lease: VisorLeaseState
  public let helperRequirement: VisorBrokerHelperRequirement
  public let maximumInFlightOperations: Int
  public let maximumRetainedNonces: Int
  public let maximumRequestLifetimeMs: Int64
  public let maximumFutureSkewMs: Int64

  public init(
    vmId: String,
    lease: VisorLeaseState,
    helperRequirement: VisorBrokerHelperRequirement,
    maximumInFlightOperations: Int,
    maximumRetainedNonces: Int,
    maximumRequestLifetimeMs: Int64 = 30_000,
    maximumFutureSkewMs: Int64 = 5_000
  ) throws {
    guard
      maximumInFlightOperations > 0,
      maximumRetainedNonces > 0,
      maximumRequestLifetimeMs > 0,
      maximumFutureSkewMs >= 0
    else {
      throw VisorBrokerConfigurationError.invalidCapacity
    }
    guard
      visorVmIdIsValid(vmId),
      visorLeaseIdIsValid(lease.leaseId),
      lease.epoch >= 1
    else {
      throw VisorBrokerConfigurationError.invalidLease
    }
    guard
      isSha256Digest(helperRequirement.expectedHelperArtifactDigest),
      helperRequirement.maximumAttestationAgeMs > 0,
      helperRequirement.maximumFutureSkewMs >= 0
    else {
      throw VisorBrokerConfigurationError.invalidHelperRequirement
    }
    self.vmId = vmId
    self.lease = lease
    self.helperRequirement = helperRequirement
    self.maximumInFlightOperations = maximumInFlightOperations
    self.maximumRetainedNonces = maximumRetainedNonces
    self.maximumRequestLifetimeMs = maximumRequestLifetimeMs
    self.maximumFutureSkewMs = maximumFutureSkewMs
  }
}

public protocol VisorBrokerOperationExecutor: Sendable {
  func execute(
    _ request: VisorBrokerRequest,
    at nowEpochMs: Int64
  ) async -> VisorBrokerResult
}

public struct VisorBrokerUnavailableExecutor:
  VisorBrokerOperationExecutor
{
  public init() {}

  public func execute(
    _ request: VisorBrokerRequest,
    at nowEpochMs: Int64
  ) async -> VisorBrokerResult {
    .refused(
      .brokerImplementationUnavailable,
      message:
        "Apple Virtualization physical broker implementation is not present in this construction packet.",
      retryable: false
    )
  }
}

public actor VisorBroker {
  private var configuration: VisorBrokerConfiguration
  private let executor: any VisorBrokerOperationExecutor
  private var inFlightOperations = 0
  private var retainedNonces: [String: Int64] = [:]
  private var retainedReattachNonces: Set<String> = []

  public init(
    configuration: VisorBrokerConfiguration,
    executor: any VisorBrokerOperationExecutor
  ) {
    self.configuration = configuration
    self.executor = executor
  }

  public func admitReattach(
    _ reattach: VisorBrokerReattach,
    payload: Data
  ) -> Bool {
    let lease = configuration.lease
    guard
      reattach.schemaVersion == "visor-apple-broker-reattach.v1",
      reattach.protocolVersion == visorAppleBrokerProtocolVersion,
      reattach.vmId == configuration.vmId,
      reattach.lease.leaseId == lease.leaseId,
      reattach.lease.epoch == lease.epoch,
      lease.admits(payload: payload, mac: reattach.mac),
      !reattach.nonce.isEmpty,
      reattach.nonce.count <= visorLeaseTextLimit,
      !retainedReattachNonces.contains(reattach.nonce),
      retainedReattachNonces.count < configuration.maximumRetainedNonces
    else { return false }
    retainedReattachNonces.insert(reattach.nonce)
    return true
  }

  public func handle(
    _ request: VisorBrokerRequest,
    payload: Data,
    at now: Date = Date()
  ) async -> VisorBrokerResponse {
    let nowEpochMs = Int64(now.timeIntervalSince1970 * 1_000)
    purgeExpiredNonces(at: nowEpochMs)
    if let refusal = validate(request, payload: payload, at: nowEpochMs) {
      return response(for: request, result: refusal)
    }
    guard retainedNonces.count < configuration.maximumRetainedNonces else {
      return response(
        for: request,
        result: .refused(
          .capacityExhausted,
          message: "Apple Virtualization broker live nonce capacity is exhausted.",
          retryable: true
        )
      )
    }
    retainedNonces[request.requestNonce] = request.expiresAtEpochMs
    guard inFlightOperations < configuration.maximumInFlightOperations else {
      return response(
        for: request,
        result: .refused(
          .capacityExhausted,
          message: "Apple Virtualization broker capacity is exhausted.",
          retryable: true
        )
      )
    }
    inFlightOperations += 1
    defer { inFlightOperations -= 1 }
    let result = validateExecutorResult(
      await executor.execute(request, at: nowEpochMs),
      for: request,
      at: nowEpochMs
    )
    guard result.tag == .accepted, request.operation.tag == .leaseTransfer
      || request.operation.tag == .leaseRenew
    else { return response(for: request, result: result) }
    guard
      configuration.lease.epoch == request.lease.epoch,
      let expiresAtEpochMs = request.operation.expiresAtEpochMs
    else {
      return response(
        for: request,
        result: .refused(
          .staleLease,
          message: "Apple Virtualization broker lease moved while this request ran.",
          retryable: false
        )
      )
    }
    if request.operation.tag == .leaseRenew {
      configuration.lease = configuration.lease.renewed(until: expiresAtEpochMs)
    } else if let nextKey = request.operation.nextKey.flatMap(visorLeaseKey) {
      configuration.lease = configuration.lease.transferred(
        to: nextKey, expiresAtEpochMs: expiresAtEpochMs)
    }
    return response(for: request, result: result)
  }

  private func validate(
    _ request: VisorBrokerRequest,
    payload: Data,
    at nowEpochMs: Int64
  ) -> VisorBrokerResult? {
    guard
      request.schemaVersion == "visor-apple-broker-request.v1",
      request.protocolVersion == visorAppleBrokerProtocolVersion,
      request.helperAttestation.protocolVersion == visorAppleBrokerProtocolVersion
    else {
      return .refused(
        .helperProtocolVersionMismatch,
        message: "Apple Virtualization broker protocol version is not supported.",
        retryable: false
      )
    }
    let lease = configuration.lease
    guard request.vmId == configuration.vmId, request.lease.leaseId == lease.leaseId else {
      return .refused(
        .staleLease,
        message: "Apple Virtualization broker request names another VM or lease.",
        retryable: false
      )
    }
    guard request.lease.epoch == lease.epoch else {
      return .refused(
        .staleLease,
        message: "Apple Virtualization broker request is not at the lease's current epoch.",
        retryable: false
      )
    }
    guard lease.admits(payload: payload, mac: request.mac) else {
      return .refused(
        .leaseMacInvalid,
        message: "Apple Virtualization broker request is not signed with the lease's current key.",
        retryable: false
      )
    }
    guard nowEpochMs <= lease.expiresAtEpochMs || lease.admitsAfterExpiry(request.operation.tag)
    else {
      return .refused(
        .staleLease,
        message: "Apple Virtualization broker lease has expired, so it only releases or recovers.",
        retryable: false
      )
    }
    if let expiresAtEpochMs = request.operation.expiresAtEpochMs,
      expiresAtEpochMs < nowEpochMs
    {
      return .refused(
        .staleLease,
        message: "Apple Virtualization broker lease cannot be given an expiry already past.",
        retryable: false
      )
    }
    let requestLifetime = request.expiresAtEpochMs - request.issuedAtEpochMs
    guard
      requestLifetime >= 0,
      requestLifetime <= configuration.maximumRequestLifetimeMs,
      request.issuedAtEpochMs - nowEpochMs <= configuration.maximumFutureSkewMs
    else {
      return .refused(
        .clockSkew,
        message: "Apple Virtualization broker request has an invalid currentness window.",
        retryable: false
      )
    }
    guard nowEpochMs <= request.expiresAtEpochMs else {
      return .refused(
        .staleRequest,
        message: "Apple Virtualization broker request is stale.",
        retryable: false
      )
    }
    guard !request.requestNonce.isEmpty, retainedNonces[request.requestNonce] == nil else {
      return .refused(
        .replayedNonce,
        message: "Apple Virtualization broker request nonce was already consumed.",
        retryable: false
      )
    }
    let helperRequirement = configuration.helperRequirement
    let attestationAge = nowEpochMs - request.helperAttestation.observedAtEpochMs
    guard
      request.helperAttestation.schemaVersion == "visor-apple-helper-attestation.v1",
      request.helperAttestation.verificationSource == "gateway_codesign_preflight",
      !request.helperAttestation.attestationRef.isEmpty,
      !request.helperAttestation.observationRef.isEmpty,
      request.helperAttestation.helperArtifactDigest
        == helperRequirement.expectedHelperArtifactDigest,
      attestationAge <= helperRequirement.maximumAttestationAgeMs,
      attestationAge >= -helperRequirement.maximumFutureSkewMs,
      request.helperAttestation.helperArtifactDigest == request.machine.helperArtifactDigest
    else {
      return .refused(
        .helperTamper,
        message: "Apple Virtualization helper identity binding is invalid.",
        retryable: false
      )
    }
    guard
      request.machine.diskGeneration > 0,
      !request.machine.machineIdentity.isEmpty,
      isSha256Digest(request.machine.restoreImageDigest),
      isSha256Digest(request.machine.hardwareModelDigest),
      isSha256Digest(request.machine.auxiliaryStorageDigest),
      isSha256Digest(request.machine.helperArtifactDigest),
      isSha256Digest(request.machine.runtimeArtifactDigest),
      isSha256Digest(request.machine.diskStateDigest),
      isSha256Digest(request.machine.restoreCompatibilityFingerprint),
      request.machine.execServerChannel.transport == "virtio_socket",
      !request.machine.execServerChannel.channelIdentity.isEmpty,
      request.machine.execServerChannel.contextId > 0,
      request.machine.execServerChannel.port > 0
    else {
      return .refused(
        .execServerUnavailable,
        message: "Apple Virtualization exec server channel binding is invalid.",
        retryable: false
      )
    }
    guard operationShapeIsValid(request.operation) else {
      return .failed(
        .protocolDecodeFailure,
        message: "Apple Virtualization broker operation has invalid logical fields."
      )
    }
    return nil
  }

  private func operationShapeIsValid(
    _ operation: VisorBrokerOperation
  ) -> Bool {
    if let placeRef = operation.placeRef {
      guard !placeRef.isEmpty, operation.attemptRef == nil,
        operation.tag == .preparePlace || operation.tag == .saveMachine
          || operation.tag == .attachShares || operation.tag == .releaseShares
          || operation.tag == .exportPackCache || operation.tag == .quiesce
      else { return false }
    }
    switch operation.tag {
    case .allocate:
      guard
        operation.packCacheRef.map(visorPackCacheEntryRefIsValid) ?? true,
        operation.restoreMachine ?? true,
        operation.restoreMachine == nil || operation.packCacheRef != nil
      else {
        return false
      }
    case .exportPackCache, .saveMachine, .sealPackCache:
      guard operation.packCacheRef.map(visorPackCacheStagingRefIsValid) ?? false
      else {
        return false
      }
    default:
      guard operation.packCacheRef == nil else { return false }
    }
    guard
      operation.tag == .sealPackCache
        ? operation.publishedRef.map(visorPackCacheEntryRefIsValid) ?? false
        : operation.publishedRef == nil
    else { return false }
    guard operation.tag == .allocate || operation.restoreMachine == nil else { return false }
    guard operation.tag == .attachShares || operation.tag == .releaseShares
      || (operation.sharedDirectories == nil && operation.shareDevice == nil)
    else { return false }
    guard
      operation.tag == .releaseShares
        ? operation.sharedDirectories == nil && operation.shareDevice != nil
        : (operation.sharedDirectories == nil) == (operation.shareDevice == nil),
      operation.shareDevice.map({ (1...visorSpareShareDevices).contains($0) }) ?? true
    else { return false }
    guard operation.tag == .leaseTransfer
      ? operation.nextKey.flatMap(visorLeaseKey) != nil
      : operation.nextKey == nil
    else { return false }
    guard operation.tag == .leaseTransfer || operation.tag == .leaseRenew
      ? operation.expiresAtEpochMs != nil
      : operation.expiresAtEpochMs == nil
    else { return false }
    switch operation.tag {
    case .preflight, .allocate, .observe, .sample, .release, .recover, .sealPackCache,
      .leaseTransfer, .leaseRenew:
      return operation.attemptRef == nil
    case .exportPackCache:
      return (operation.attemptRef?.isEmpty == false) != (operation.placeRef?.isEmpty == false)
    case .quiesce:
      return (operation.attemptRef?.isEmpty == false) != (operation.placeRef?.isEmpty == false)
    case .preparePlace, .saveMachine, .attachShares, .releaseShares:
      return !(operation.placeRef?.isEmpty ?? true)
        && operation.attemptRef == nil
    }
  }

  private func validateExecutorResult(
    _ result: VisorBrokerResult,
    for request: VisorBrokerRequest,
    at nowEpochMs: Int64
  ) -> VisorBrokerResult {
    guard result.tag == .accepted else { return result }
    guard
      let observation = result.observation,
      observation.vmId == request.vmId,
      observation.leaseId == request.lease.leaseId,
      observation.epoch == request.lease.epoch,
      observation.machineIdentity == request.machine.machineIdentity,
      observation.diskGeneration == request.machine.diskGeneration,
      observation.execServerChannelIdentity == request.machine.execServerChannel.channelIdentity,
      observation.operation == request.operation.tag,
      observation.observedAtEpochMs >= request.issuedAtEpochMs,
      observation.observedAtEpochMs <= nowEpochMs + configuration.maximumFutureSkewMs
    else {
      return .failed(
        .brokerOperationFailed,
        message: "Apple Virtualization broker executor substituted accepted observation authority."
      )
    }
    let sealed = request.operation.tag == .sealPackCache
    if (result.machineState != nil && (!sealed || result.packCacheDisk == nil))
      || !(result.machineState.map { isSha256Digest($0.machineStateDigest) && $0.bytes > 0 } ?? true)
    {
      return .failed(
        .brokerOperationFailed,
        message: "Apple Virtualization broker executor substituted saved machine state authority."
      )
    }
    if let packCacheDisk = result.packCacheDisk {
      guard
        sealed,
        isSha256Digest(packCacheDisk.diskStateDigest),
        packCacheDisk.bytes > 0
      else {
        return .failed(
          .brokerOperationFailed,
          message: "Apple Virtualization broker executor substituted pack cache disk authority."
        )
      }
    }
    if result.resourceSample != nil, request.operation.tag != .sample {
      return .failed(
        .brokerOperationFailed,
        message: "Apple Virtualization broker executor substituted resource sampling authority."
      )
    }
    return result
  }

  private func purgeExpiredNonces(at nowEpochMs: Int64) {
    retainedNonces = retainedNonces.filter { $0.value >= nowEpochMs }
  }

  private func response(
    for request: VisorBrokerRequest,
    result: VisorBrokerResult
  ) -> VisorBrokerResponse {
    VisorBrokerResponse(
      requestNonce: request.requestNonce,
      operation: request.operation.tag,
      result: result
    )
  }
}

private func isSha256Digest(_ value: String) -> Bool {
  guard value.hasPrefix("sha256:"), value.count == 71 else { return false }
  return value.dropFirst(7).allSatisfy { character in
    character.isNumber || ("a"..."f").contains(String(character))
  }
}
