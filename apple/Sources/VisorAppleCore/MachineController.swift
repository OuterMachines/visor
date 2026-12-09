import CryptoKit
import Darwin
import Foundation
import Security
import Virtualization

public enum VisorControllerError: Error, Sendable, Equatable {
  case refused(VisorBrokerRefusalCode, String, Bool)
  case failed(String)
}

@MainActor
public protocol VisorMachineControlling: AnyObject {
  func execute(
    _ request: VisorBrokerRequest,
    at nowEpochMs: Int64
  ) async throws -> VisorBrokerResult
}

public final class VisorFrameworkExecutor:
  VisorBrokerOperationExecutor,
  @unchecked Sendable
{
  private let controller: any VisorMachineControlling

  public init(controller: any VisorMachineControlling) {
    self.controller = controller
  }

  public func execute(
    _ request: VisorBrokerRequest,
    at nowEpochMs: Int64
  ) async -> VisorBrokerResult {
    do {
      return try await controller.execute(request, at: nowEpochMs)
    } catch let VisorControllerError.refused(code, message, retryable) {
      return .refused(code, message: message, retryable: retryable)
    } catch let VisorControllerError.failed(message) {
      return .failed(.brokerOperationFailed, message: message)
    } catch {
      let nsError = error as NSError
      return .failed(
        .brokerOperationFailed,
        message:
          "Apple Virtualization broker operation failed. [\(nsError.domain) \(nsError.code)]"
      )
    }
  }
}

public let visorPersistedVMSchemaVersion = "visor-apple-persisted-vm.v1"

public enum VisorPersistedState: String, Codable, Sendable {
  case allocated
  case ready
  case active
  case quiesced
  case recovering
}

public struct VisorPersistedVM: Codable, Sendable, Equatable {
  public let schemaVersion: String
  public let vmId: String
  public let leaseId: String
  public let epoch: Int
  public let logicalMachineIdentity: String
  public let guestKind: VisorGuestKind
  public let platformMachineIdentifier: String
  public let diskGeneration: Int
  public let diskStateDigest: String
  public let writableDiskFileName: String
  public let restoreImageDigest: String
  public let hardwareModelDigest: String
  public let auxiliaryStorageDigest: String
  public let runtimeArtifactDigest: String
  public let restoreCompatibilityFingerprint: String
  public let execServerChannel: VisorExecServerChannelBinding
  public let activeRuntimeRef: String?
  public let state: VisorPersistedState
  public let cpuCount: Int?
  public let memoryBytes: UInt64?
  public let networkMode: VisorNetworkMode?
  public let diskCopy: VisorDiskCopy?
  public let restoreRef: String?

  public var effectiveNetworkMode: VisorNetworkMode {
    networkMode ?? VisorNetworkMode.none
  }

  public init(
    schemaVersion: String = visorPersistedVMSchemaVersion,
    vmId: String,
    leaseId: String,
    epoch: Int,
    logicalMachineIdentity: String,
    guestKind: VisorGuestKind,
    platformMachineIdentifier: String,
    diskGeneration: Int,
    diskStateDigest: String,
    writableDiskFileName: String,
    restoreImageDigest: String,
    hardwareModelDigest: String,
    auxiliaryStorageDigest: String,
    runtimeArtifactDigest: String,
    restoreCompatibilityFingerprint: String,
    execServerChannel: VisorExecServerChannelBinding,
    activeRuntimeRef: String?,
    state: VisorPersistedState,
    cpuCount: Int? = nil,
    memoryBytes: UInt64? = nil,
    networkMode: VisorNetworkMode? = nil,
    diskCopy: VisorDiskCopy? = nil,
    restoreRef: String? = nil
  ) {
    self.schemaVersion = schemaVersion
    self.vmId = vmId
    self.leaseId = leaseId
    self.epoch = epoch
    self.logicalMachineIdentity = logicalMachineIdentity
    self.guestKind = guestKind
    self.platformMachineIdentifier = platformMachineIdentifier
    self.diskGeneration = diskGeneration
    self.diskStateDigest = diskStateDigest
    self.writableDiskFileName = writableDiskFileName
    self.restoreImageDigest = restoreImageDigest
    self.hardwareModelDigest = hardwareModelDigest
    self.auxiliaryStorageDigest = auxiliaryStorageDigest
    self.runtimeArtifactDigest = runtimeArtifactDigest
    self.restoreCompatibilityFingerprint = restoreCompatibilityFingerprint
    self.execServerChannel = execServerChannel
    self.activeRuntimeRef = activeRuntimeRef
    self.state = state
    self.cpuCount = cpuCount
    self.memoryBytes = memoryBytes
    self.networkMode = networkMode
    self.diskCopy = diskCopy
    self.restoreRef = restoreRef
  }
}

public func visorMACAddress(
  machineIdentity: String,
  label: String = VisorAppleNames.visor.macAddressLabel
) -> String {
  var bytes = Array(
    SHA256.hash(data: Data("\(label):\(machineIdentity)".utf8)).prefix(6))
  bytes[0] = (bytes[0] & 0xFC) | 0x02
  return bytes.map { String(format: "%02x", $0) }.joined(separator: ":")
}

public func visorNetworkDevices(
  mode: VisorNetworkMode,
  machineIdentity: String,
  card: (card: VisorNetworkCard, placeRoot: URL)? = nil,
  names: VisorAppleNames
) throws -> [VZNetworkDeviceConfiguration] {
  switch mode {
  case .none:
    guard let card else { return [] }
    return [
      try visorNetworkCardDevice(
        card: card.card, placeRoot: card.placeRoot, refusalHeader: names.refusalHeader,
        refusalSubject: names.refusalSubject)
    ]
  case .nat:
    guard
      let macAddress = VZMACAddress(
        string: visorMACAddress(machineIdentity: machineIdentity, label: names.macAddressLabel))
    else {
      throw VisorControllerError.refused(
        .networkModeUnavailable,
        "Apple Virtualization could not derive the place network address.",
        false
      )
    }
    let network = VZVirtioNetworkDeviceConfiguration()
    network.attachment = VZNATNetworkDeviceAttachment()
    network.macAddress = macAddress
    return [network]
  }
}

public func visorDiskCachingMode(
  guestKind: VisorGuestKind
) -> VZDiskImageCachingMode {
  .cached
}

func visorAllocatedMachines(
  in root: URL,
  read: (URL) throws -> VisorPersistedVM
) throws -> [VisorPersistedVM] {
  guard FileManager.default.fileExists(atPath: root.path) else { return [] }
  let candidates: [URL]
  do {
    candidates = try FileManager.default.contentsOfDirectory(
      at: root,
      includingPropertiesForKeys: [.isDirectoryKey],
      options: [.skipsHiddenFiles]
    )
  } catch {
    guard FileManager.default.fileExists(atPath: root.path) else { return [] }
    throw VisorControllerError.failed(
      "Apple Virtualization could not list allocated places to account host capacity."
    )
  }
  var places: [VisorPersistedVM] = []
  for candidate in candidates {
    let manifestURL = candidate.appendingPathComponent("place.json")
    let values: URLResourceValues
    do {
      values = try candidate.resourceValues(forKeys: [.isDirectoryKey])
    } catch {
      guard FileManager.default.fileExists(atPath: candidate.path) else { continue }
      throw VisorControllerError.failed(
        "Apple Virtualization could not inspect an allocated place to account host capacity."
      )
    }
    guard
      values.isDirectory == true,
      FileManager.default.fileExists(atPath: manifestURL.path)
    else { continue }
    do {
      places.append(try read(manifestURL))
    } catch {
      guard FileManager.default.fileExists(atPath: manifestURL.path) else { continue }
      throw VisorControllerError.failed(
        "Apple Virtualization could not read an allocated place's manifest to account host capacity."
      )
    }
  }
  return places
}

public struct VisorPlaceSize: Sendable, Equatable {
  public let cpuCount: Int
  public let memoryBytes: UInt64

  public init(cpuCount: Int, memoryBytes: UInt64) {
    self.cpuCount = cpuCount
    self.memoryBytes = memoryBytes
  }
}

private enum VisorGenerationSource {
  case template
  case packCache(disk: URL)
}

private struct VisorLivePlace {
  var persisted: VisorPersistedVM
  var virtualMachine: VZVirtualMachine?
  var machineConfiguration: VZVirtualMachineConfiguration? = nil
}

private let visorDiskWatchNanoseconds: UInt64 = 5_000_000_000
private let visorDiskResumeMarginBytes: UInt64 = 1_073_741_824
private let visorExecServerChannelSettleNanoseconds: UInt64 = 300_000_000

func visorSanitizedFailure(_ context: String, _ error: any Error) -> VisorControllerError {
  let nsError = error as NSError
  return .failed("\(context) [\(nsError.domain) \(nsError.code)]")
}

private enum VisorStagedSeal: Sendable {
  case hashing
  case hashed(disk: VisorStagedDigest, machineState: VisorStagedDigest?)
  case unverified
}

private enum VisorOptionalReplacement<Value> {
  case keep
  case set(Value?)
}

@MainActor
public final class VisorMachineController:
  VisorMachineControlling
{
  private let configuration: VisorValidatedStartupConfiguration
  private let digests: VisorDigestMemo
  private var places: [String: VisorLivePlace] = [:]
  private var stagedSeals: [String: VisorStagedSeal] = [:]
  private var runLocks: [String: Int32] = [:]
  private var diskPausedPlaces: Set<String> = []
  private var diskWatch: Task<Void, Never>? = nil
  private let execServerDial: VisorExecServerDialListener?

  public init(configuration: VisorValidatedStartupConfiguration) {
    self.configuration = configuration
    self.execServerDial = configuration.execServerDial.map {
      VisorExecServerDialListener(dial: $0)
    }
    self.digests = VisorDigestMemo(
      privateStateRoot: configuration.privateStateRoot)
  }

  public func execute(
    _ request: VisorBrokerRequest,
    at nowEpochMs: Int64
  ) async throws -> VisorBrokerResult {
    if request.operation.tag != .release && request.operation.tag != .observe
      && request.operation.tag != .sample
    {
      guard configuration.networkModes.contains(request.machine.requestedNetworkMode) else {
        throw VisorControllerError.refused(
          .networkModeUnavailable,
          "Apple Virtualization broker was not started with the requested place network mode.",
          false
        )
      }
    }
    if request.operation.tag != .preflight && request.operation.tag != .allocate {
      _ = try loadPlace(for: request)
    }
    switch request.operation.tag {
    case .preflight:
      return try preflight(request, at: nowEpochMs)
    case .allocate:
      return try allocate(request, at: nowEpochMs)
    case .preparePlace:
      return try await startEnvironment(request, at: nowEpochMs)
    case .quiesce:
      return try await quiesce(request, at: nowEpochMs)
    case .leaseTransfer:
      return try leaseTransfer(request, at: nowEpochMs)
    case .leaseRenew:
      return try leaseRenew(request, at: nowEpochMs)
    case .observe:
      return try observe(request, at: nowEpochMs)
    case .sample:
      return try sample(request, at: nowEpochMs)
    case .release:
      return try await release(request, at: nowEpochMs)
    case .recover:
      return try recover(request, at: nowEpochMs)
    case .exportPackCache:
      return try exportPackCache(request, at: nowEpochMs)
    case .saveMachine:
      return try await saveMachine(request, at: nowEpochMs)
    case .sealPackCache:
      return try sealPackCache(request, at: nowEpochMs)
    case .attachShares:
      return try attachShares(request, at: nowEpochMs)
    case .releaseShares:
      return try releaseShares(request, at: nowEpochMs)
    }
  }

  private func preflight(
    _ request: VisorBrokerRequest,
    at nowEpochMs: Int64
  ) throws -> VisorBrokerResult {
    guard ProcessInfo.processInfo.processorCount >= configuration.capacity.cpuCount else {
      throw VisorControllerError.refused(
        .capacityExhausted,
        "Apple Virtualization host CPU capacity is insufficient.",
        true
      )
    }
    guard
      configuration.capacity.memoryBytes <= VZVirtualMachineConfiguration.maximumAllowedMemorySize
    else {
      throw VisorControllerError.refused(
        .capacityExhausted,
        "Apple Virtualization host memory capacity is insufficient.",
        true
      )
    }
    guard hasVirtualizationEntitlement() else {
      throw VisorControllerError.refused(
        .entitlementMissing,
        "Apple Virtualization helper entitlement is unavailable.",
        false
      )
    }
    let virtualMachineConfiguration = try makeVirtualMachineConfiguration(for: request)
    do {
      try virtualMachineConfiguration.validate()
      try virtualMachineConfiguration.validateSaveRestoreSupport()
    } catch {
      throw VisorControllerError.refused(
        .frameworkUnavailable,
        "Apple Virtualization framework rejected the authorized guest profile.",
        false
      )
    }
    return accepted(request, state: .allocated, at: nowEpochMs)
  }

  private func allocate(
    _ request: VisorBrokerRequest,
    at nowEpochMs: Int64
  ) throws -> VisorBrokerResult {
    try withCapacityLock {
      try allocateWithCapacityLock(request, at: nowEpochMs)
    }
  }

  private func allocateWithCapacityLock(
    _ request: VisorBrokerRequest,
    at nowEpochMs: Int64
  ) throws -> VisorBrokerResult {
    if let existing = try loadPlace(for: request) {
      places[placeKey(for: request)] = existing
      return accepted(request, state: state(existing.persisted.state), at: nowEpochMs)
    }
    try requireGenerationCapacity()
    if let packCacheRef = request.operation.packCacheRef {
      guard visorPackCacheEntryRefIsValid(packCacheRef) else {
        throw invalidLifecycle()
      }
      return try materializeGeneration(
        request,
        source: .packCache(
          disk: packCacheRoot()
            .appendingPathComponent(packCacheRef, isDirectory: true)
            .appendingPathComponent("disk.img")
        ),
        restoreRef: request.operation.restoreMachine == true ? packCacheRef : nil,
        at: nowEpochMs
      )
    }
    return try materializeGeneration(request, source: .template, restoreRef: nil, at: nowEpochMs)
  }

  private func saveMachine(
    _ request: VisorBrokerRequest,
    at nowEpochMs: Int64
  ) async throws -> VisorBrokerResult {
    let place = try requirePlace(for: request)
    let persisted = place.persisted
    guard
      configuration.machineSaveScope != nil,
      let stagingRef = request.operation.packCacheRef,
      visorPackCacheStagingRefIsValid(stagingRef),
      persisted.state == .active,
      persisted.activeRuntimeRef == request.operation.runtimeReference,
      let virtualMachine = place.virtualMachine,
      virtualMachine.state == .running,
      let machineConfiguration = place.machineConfiguration
    else {
      throw invalidLifecycle()
    }
    do {
      try machineConfiguration.validateSaveRestoreSupport()
    } catch {
      throw VisorControllerError.refused(
        .frameworkUnavailable,
        "Apple Virtualization cannot save this VM's memory.",
        false
      )
    }
    let stagingRoot = packCacheRoot().appendingPathComponent(stagingRef, isDirectory: true)
    try FileManager.default.createDirectory(
      at: packCacheRoot(),
      withIntermediateDirectories: true,
      attributes: [.posixPermissions: 0o700]
    )
    guard !FileManager.default.fileExists(atPath: stagingRoot.path) else {
      throw VisorControllerError.refused(
        .foreignDiskStatePairing,
        "Apple Virtualization machine save staging slot is already occupied.",
        false
      )
    }
    try FileManager.default.createDirectory(
      at: stagingRoot,
      withIntermediateDirectories: false,
      attributes: [.posixPermissions: 0o700]
    )
    try? await Task.sleep(nanoseconds: visorExecServerChannelSettleNanoseconds)
    do {
      try await virtualMachine.pause()
      let stateURL = stagingRoot.appendingPathComponent("machine.vzsave")
      let stagedDisk = stagingRoot.appendingPathComponent("disk.img")
      try await virtualMachine.saveMachineStateTo(url: stateURL)
      try visorFullSynchronize(diskURL(for: persisted))
      _ = try cloneDisk(from: diskURL(for: persisted), to: stagedDisk)
      try stageAuxiliaryStorage(for: persisted, in: stagingRoot)
      try Data(persisted.platformMachineIdentifier.utf8).write(
        to: stagingRoot.appendingPathComponent("machine-identifier"),
        options: [.atomic]
      )
      try await virtualMachine.resume()
      try visorFullSynchronize(stagedDisk)
      try visorFullSynchronize(stateURL)
      let diskBytes = UInt64(try visorFileStamp(of: stagedDisk).size)
      let stateBytes = UInt64(try visorFileStamp(of: stateURL).size)
      guard diskBytes == configuration.capacity.writableDiskBytes, stateBytes > 0 else {
        throw VisorControllerError.refused(
          .foreignDiskStatePairing,
          "Apple Virtualization saved machine does not match the committed writable size.",
          false
        )
      }
      try synchronizeDirectory(stagingRoot)
      sealInBackground(stagingRef, disk: stagedDisk, machineState: stateURL)
      return accepted(request, state: .active, at: nowEpochMs)
    } catch {
      if virtualMachine.state == .paused {
        try? await virtualMachine.resume()
      }
      try? FileManager.default.removeItem(at: stagingRoot)
      if let controllerError = error as? VisorControllerError {
        throw controllerError
      }
      throw VisorControllerError.failed(
        visorErrorDetail(
          "Apple Virtualization could not save this VM's memory", error,
          privateStateRoot: configuration.privateStateRoot))
    }
  }

  private func sealInBackground(_ stagingRef: String, disk: URL, machineState: URL?) {
    stagedSeals[stagingRef] = .hashing
    Task.detached { [weak self] in
      let outcome: VisorStagedSeal
      do {
        outcome = .hashed(
          disk: try visorStagedDigest(of: disk),
          machineState: try machineState.map(visorStagedDigest(of:))
        )
      } catch {
        outcome = .unverified
      }
      await self?.finishSeal(stagingRef, outcome)
    }
  }

  private func finishSeal(_ stagingRef: String, _ outcome: VisorStagedSeal) {
    guard case .hashing = stagedSeals[stagingRef] else { return }
    stagedSeals[stagingRef] = outcome
  }

  private func sealPackCache(
    _ request: VisorBrokerRequest,
    at nowEpochMs: Int64
  ) throws -> VisorBrokerResult {
    let place = try requirePlace(for: request)
    guard
      let stagingRef = request.operation.packCacheRef,
      let publishedRef = request.operation.publishedRef,
      let seal = stagedSeals[stagingRef]
    else {
      throw invalidLifecycle()
    }
    switch seal {
    case .hashing:
      return accepted(request, state: observedState(place), at: nowEpochMs)
    case .unverified:
      stagedSeals[stagingRef] = nil
      throw VisorControllerError.refused(
        .foreignDiskStatePairing,
        "Apple Virtualization could not verify the files it staged for the pack cache.",
        false
      )
    case .hashed(let disk, let machineState):
      stagedSeals[stagingRef] = nil
      digests.remember(
        disk,
        at: packCacheRoot()
          .appendingPathComponent(publishedRef, isDirectory: true)
          .appendingPathComponent("disk.img")
      )
      return accepted(
        request,
        state: observedState(place),
        at: nowEpochMs,
        packCacheDisk: VisorPackCacheDisk(
          diskStateDigest: disk.digest,
          bytes: disk.bytes
        ),
        machineState: machineState.map {
          VisorMachineState(machineStateDigest: $0.digest, bytes: $0.bytes)
        }
      )
    }
  }

  private func attachShares(
    _ request: VisorBrokerRequest,
    at nowEpochMs: Int64
  ) throws -> VisorBrokerResult {
    let place = try requirePlace(for: request)
    guard
      place.persisted.state == .active,
      place.persisted.activeRuntimeRef == request.operation.runtimeReference,
      let virtualMachine = place.virtualMachine,
      virtualMachine.state == .running
    else {
      throw invalidLifecycle()
    }
    let devices = virtualMachine.directorySharingDevices.compactMap { $0 as? VZVirtioFileSystemDevice }
    let tag = visorShareDeviceTag(
      request.operation.shareDevice ?? 0, base: configuration.names.folderShareTag)
    guard let device = devices.first(where: { $0.tag == tag }),
      let current = device.share as? VZMultipleDirectoryShare,
      current.directories.isEmpty
    else {
      throw VisorControllerError.failed(
        "Apple Virtualization has no unused share device for these directories.")
    }
    let directories = request.operation.sharedDirectories ?? configuration.sharedDirectories
    if request.operation.shareDevice != nil {
      let held = Set(devices.flatMap { device -> [String] in
        guard let share = device.share as? VZMultipleDirectoryShare else { return [] }
        return share.directories.values.map(\.url.path)
      })
      do {
        guard !directories.isEmpty, directories.count <= 1024,
          Set(directories.map(\.name)).count == directories.count,
          Set(directories.map(\.hostPath)).count == directories.count,
          directories.allSatisfy({ !held.contains($0.hostPath) })
        else { throw VisorBrokerStartupError.invalidSharedDirectory }
        for directory in directories { try directory.validate() }
      } catch {
        throw VisorControllerError.failed(
          "Apple Virtualization cannot share these directories with the running VM.")
      }
    }
    device.share = configuredShare(directories)
    return accepted(request, state: .active, at: nowEpochMs)
  }

  private func releaseShares(
    _ request: VisorBrokerRequest,
    at nowEpochMs: Int64
  ) throws -> VisorBrokerResult {
    let place = try requirePlace(for: request)
    guard
      place.persisted.state == .active,
      place.persisted.activeRuntimeRef == request.operation.runtimeReference,
      let virtualMachine = place.virtualMachine,
      virtualMachine.state == .running,
      let index = request.operation.shareDevice
    else {
      throw invalidLifecycle()
    }
    let tag = visorShareDeviceTag(index, base: configuration.names.folderShareTag)
    guard
      index > 0,
      let device = virtualMachine.directorySharingDevices
        .compactMap({ $0 as? VZVirtioFileSystemDevice })
        .first(where: { $0.tag == tag })
    else {
      throw VisorControllerError.failed(
        "Apple Virtualization has no share device to release.")
    }
    device.share = configuredShare([])
    return accepted(request, state: .active, at: nowEpochMs)
  }

  private func restoreMachine(_ virtualMachine: VZVirtualMachine, from restoreRef: String) async throws {
    guard visorPackCacheEntryRefIsValid(restoreRef) else { throw invalidLifecycle() }
    let stateURL = packCacheRoot()
      .appendingPathComponent(restoreRef, isDirectory: true)
      .appendingPathComponent("machine.vzsave")
    do {
      try await virtualMachine.restoreMachineStateFrom(url: stateURL)
    } catch {
      guard visorRestoreRefusedWhileLocked(error) else {
        throw restoreRefusal("Apple Virtualization could not restore the saved VM memory", error)
      }
      throw restoreRefusal(
        "This Mac is locked, so Apple Virtualization could not open the saved VM memory", error,
        retryable: true)
    }
    do {
      try await virtualMachine.resume()
    } catch {
      throw restoreRefusal("Apple Virtualization restored the saved VM memory but could not resume it", error)
    }
  }

  private func restoreRefusal(
    _ context: String,
    _ error: any Error,
    retryable: Bool = false
  ) -> VisorControllerError {
    .refused(
      .machineRestoreFailed,
      visorErrorDetail(context, error, privateStateRoot: configuration.privateStateRoot),
      retryable
    )
  }

  private func savedMachineIdentifier(in slot: URL) throws -> String {
    guard
      let data = try? Data(contentsOf: slot.appendingPathComponent("machine-identifier")),
      let value = String(data: data, encoding: .utf8),
      let decoded = Data(base64Encoded: value),
      machineIdentifierIsValid(decoded)
    else {
      throw VisorControllerError.refused(
        .machineRestoreFailed,
        "Apple Virtualization saved VM has no readable machine identifier.",
        false
      )
    }
    return value
  }

  private func machineIdentifierIsValid(_ data: Data) -> Bool {
    switch configuration.guestProfile.platform {
    case .linux:
      VZGenericMachineIdentifier(dataRepresentation: data) != nil
    case .macos:
      VZMacMachineIdentifier(dataRepresentation: data) != nil
    }
  }

  private func freshMachineIdentifier() -> String {
    switch configuration.guestProfile.platform {
    case .linux:
      VZGenericMachineIdentifier().dataRepresentation.base64EncodedString()
    case .macos:
      VZMacMachineIdentifier().dataRepresentation.base64EncodedString()
    }
  }

  private func stageAuxiliaryStorage(
    for persisted: VisorPersistedVM,
    in stagingRoot: URL
  ) throws {
    guard case .macos = configuration.guestProfile.platform else { return }
    _ = try cloneDisk(
      from: placeRoot(for: persisted)
        .appendingPathComponent(visorMacAuxiliaryStorageFileName),
      to: stagingRoot.appendingPathComponent(visorMacAuxiliaryStorageFileName)
    )
  }

  private func exportPackCache(
    _ request: VisorBrokerRequest,
    at nowEpochMs: Int64
  ) throws -> VisorBrokerResult {
    let place = try requirePlace(for: request)
    let persisted = place.persisted
    guard
      let stagingRef = request.operation.packCacheRef,
      visorPackCacheStagingRefIsValid(stagingRef),
      persisted.state == .active,
      persisted.activeRuntimeRef == request.operation.runtimeReference,
      persisted.diskGeneration == 1,
      persisted.diskStateDigest == request.machine.diskStateDigest
    else {
      throw invalidLifecycle()
    }
    let cacheRoot = packCacheRoot()
    try FileManager.default.createDirectory(
      at: cacheRoot,
      withIntermediateDirectories: true,
      attributes: [.posixPermissions: 0o700]
    )
    let stagingRoot = cacheRoot.appendingPathComponent(stagingRef, isDirectory: true)
    guard !FileManager.default.fileExists(atPath: stagingRoot.path) else {
      throw VisorControllerError.refused(
        .foreignDiskStatePairing,
        "Apple Virtualization pack cache staging slot is already occupied.",
        false
      )
    }
    try FileManager.default.createDirectory(
      at: stagingRoot,
      withIntermediateDirectories: false,
      attributes: [.posixPermissions: 0o700]
    )
    do {
      let stagedDisk = stagingRoot.appendingPathComponent("disk.img")
      try visorFullSynchronize(diskURL(for: persisted))
      _ = try cloneDisk(from: diskURL(for: persisted), to: stagedDisk)
      try stageAuxiliaryStorage(for: persisted, in: stagingRoot)
      try visorFullSynchronize(stagedDisk)
      let attributes = try FileManager.default.attributesOfItem(atPath: stagedDisk.path)
      guard
        attributes[.type] as? FileAttributeType == .typeRegular,
        let size = attributes[.size] as? NSNumber,
        size.uint64Value == configuration.capacity.writableDiskBytes
      else {
        throw VisorControllerError.refused(
          .foreignDiskStatePairing,
          "Apple Virtualization exported pack cache disk does not match the committed writable size.",
          false
        )
      }
      try synchronizeDirectory(stagingRoot)
      sealInBackground(stagingRef, disk: stagedDisk, machineState: nil)
      return accepted(request, state: observedState(place), at: nowEpochMs)
    } catch {
      try? FileManager.default.removeItem(at: stagingRoot)
      throw error
    }
  }

  private func requireFreeDisk(beyond bytes: UInt64) throws {
    let available = try visorFreeBytes(at: configuration.privateStateRoot)
    let floor = configuration.capacity.minimumFreeDiskBytes
    guard available >= bytes, available - bytes >= floor else {
      throw VisorControllerError.refused(
        .capacityExhausted,
        "Apple Virtualization needs \(bytes + floor) free bytes on the host disk (\(bytes) for the VM disk and \(floor) kept free) and has \(available).",
        true
      )
    }
  }

  private func requireGenerationCapacity() throws {
    let allocated = try allocatedPlaceSizes()
    try requireFreeDisk(beyond: 0)
    guard let budget = configuration.capacity.hostMemoryBudgetBytes else { return }
    let reserved = allocated.reduce(UInt64(0)) { total, size in
      total.addingReportingOverflow(size.memoryBytes).partialValue
    }
    guard
      reserved <= budget,
      configuration.capacity.memoryBytes <= budget - reserved
    else {
      throw VisorControllerError.refused(
        .capacityExhausted,
        "Apple Virtualization host memory budget is exhausted.",
        true
      )
    }
  }

  var sessionSize: VisorPlaceSize {
    VisorPlaceSize(
      cpuCount: configuration.capacity.cpuCount,
      memoryBytes: configuration.capacity.memoryBytes
    )
  }

  var legacyPlaceSize: VisorPlaceSize {
    VisorPlaceSize(
      cpuCount: configuration.capacity.defaultPlaceCpuCount
        ?? configuration.capacity.cpuCount,
      memoryBytes: configuration.capacity.defaultPlaceMemoryBytes
        ?? configuration.capacity.memoryBytes
    )
  }

  func placeSize(
    for persisted: VisorPersistedVM?
  ) -> VisorPlaceSize {
    guard let persisted else { return sessionSize }
    guard let cpuCount = persisted.cpuCount, let memoryBytes = persisted.memoryBytes else {
      return legacyPlaceSize
    }
    return VisorPlaceSize(cpuCount: cpuCount, memoryBytes: memoryBytes)
  }

  private func requireSessionSize(
    _ persisted: VisorPersistedVM
  ) throws {
    guard placeSize(for: persisted) == sessionSize else {
      throw VisorControllerError.refused(
        .restoreImageIncompatible,
        "Apple Virtualization place was allocated at a different VM size than this session requests.",
        false
      )
    }
  }

  private func materializeGeneration(
    _ request: VisorBrokerRequest,
    source: VisorGenerationSource,
    restoreRef: String?,
    at nowEpochMs: Int64
  ) throws -> VisorBrokerResult {
    let profile = configuration.guestProfile
    let authorizedBaseDiskDigest = try digests.digest(of: profile.baseDisk)
    guard
      request.machine.restoreImageDigest == authorizedBaseDiskDigest,
      authorizedBaseDiskDigest == profile.baseDiskDigest
    else {
      throw VisorControllerError.refused(
        .restoreImageIncompatible,
        "Apple Virtualization base disk does not match the authorized guest template.",
        false
      )
    }
    let finalRoot = placeRoot(vmId: request.vmId)
    let temporaryRoot = configuration.privateStateRoot
      .appendingPathComponent(".allocate-\(UUID().uuidString)", isDirectory: true)
    do {
      try FileManager.default.createDirectory(
        at: temporaryRoot,
        withIntermediateDirectories: false,
        attributes: [.posixPermissions: 0o700]
      )
      let diskURL = temporaryRoot.appendingPathComponent("disk.img")
      let diskCopy: VisorDiskCopy
      var sourceDigest: String? = nil
      var rememberSourceDigest = true
      switch source {
      case .template:
        diskCopy = try cloneDisk(from: profile.baseDisk, to: diskURL)
        let clonedBytes = UInt64(try visorFileStamp(of: diskURL).size)
        if clonedBytes == configuration.capacity.writableDiskBytes {
          sourceDigest = authorizedBaseDiskDigest
        } else if clonedBytes < configuration.capacity.writableDiskBytes {
          let disk = try FileHandle(forWritingTo: diskURL)
          try disk.truncate(atOffset: configuration.capacity.writableDiskBytes)
          try disk.close()
          sourceDigest = visorGrownDiskDigest(
            baseDigest: authorizedBaseDiskDigest,
            bytes: configuration.capacity.writableDiskBytes,
            label: configuration.names.grownDiskLabel
          )
          rememberSourceDigest = false
        } else {
          throw VisorControllerError.refused(
            .restoreImageIncompatible,
            "Apple Virtualization template disk is larger than the committed writable size.",
            false
          )
        }
      case .packCache(let cachedDisk):
        let attributes = try? FileManager.default.attributesOfItem(atPath: cachedDisk.path)
        guard
          attributes?[.type] as? FileAttributeType == .typeRegular,
          let cachedBytes = (attributes?[.size] as? NSNumber)?.uint64Value,
          cachedBytes <= configuration.capacity.writableDiskBytes
        else {
          throw VisorControllerError.refused(
            .restoreImageIncompatible,
            "Apple Virtualization pack cache disk is unavailable or does not match the committed writable size.",
            false
          )
        }
        let cachedDigest = try digests.digest(of: cachedDisk)
        diskCopy = try cloneDisk(from: cachedDisk, to: diskURL)
        if cachedBytes < configuration.capacity.writableDiskBytes {
          let disk = try FileHandle(forWritingTo: diskURL)
          try disk.truncate(atOffset: configuration.capacity.writableDiskBytes)
          try disk.close()
          sourceDigest = visorGrownDiskDigest(
            baseDigest: cachedDigest,
            bytes: configuration.capacity.writableDiskBytes,
            label: configuration.names.grownDiskLabel
          )
          rememberSourceDigest = false
        } else {
          sourceDigest = cachedDigest
        }
      }
      let diskStateDigest: String
      if let sourceDigest {
        diskStateDigest = sourceDigest
        if rememberSourceDigest {
          try digests.remember(diskURL, digest: sourceDigest)
        }
      } else {
        diskStateDigest = try digests.digest(of: diskURL)
      }
      guard diskStateDigest == request.machine.diskStateDigest else {
        throw VisorControllerError.refused(
          .restoreImageIncompatible,
          "Apple Virtualization initial private disk bytes do not match the committed generation.",
          false
        )
      }
      if case .macos(let templateAuxiliaryStorage, _) = profile.platform {
        let sourceAuxiliaryStorage: URL
        switch source {
        case .template:
          sourceAuxiliaryStorage = templateAuxiliaryStorage
        case .packCache(let cachedDisk):
          sourceAuxiliaryStorage = cachedDisk.deletingLastPathComponent()
            .appendingPathComponent(visorMacAuxiliaryStorageFileName)
        }
        _ = try cloneDisk(
          from: sourceAuxiliaryStorage,
          to: temporaryRoot.appendingPathComponent(visorMacAuxiliaryStorageFileName)
        )
      }
      let platformMachineIdentifier = try restoreRef.map { ref in
        try savedMachineIdentifier(in: packCacheRoot().appendingPathComponent(ref, isDirectory: true))
      } ?? freshMachineIdentifier()
      let persisted = VisorPersistedVM(
        vmId: request.vmId,
        leaseId: request.lease.leaseId,
        epoch: request.lease.epoch,
        logicalMachineIdentity: request.machine.machineIdentity,
        guestKind: profile.kind,
        platformMachineIdentifier: platformMachineIdentifier,
        diskGeneration: request.machine.diskGeneration,
        diskStateDigest: diskStateDigest,
        writableDiskFileName: "disk.img",
        restoreImageDigest: request.machine.restoreImageDigest,
        hardwareModelDigest: request.machine.hardwareModelDigest,
        auxiliaryStorageDigest: request.machine.auxiliaryStorageDigest,
        runtimeArtifactDigest: request.machine.runtimeArtifactDigest,
        restoreCompatibilityFingerprint: request.machine.restoreCompatibilityFingerprint,
        execServerChannel: request.machine.execServerChannel,
        activeRuntimeRef: nil,
        state: .allocated,
        cpuCount: configuration.capacity.cpuCount,
        memoryBytes: configuration.capacity.memoryBytes,
        networkMode: request.machine.requestedNetworkMode,
        diskCopy: diskCopy,
        restoreRef: restoreRef
      )
      try writePersistedPlace(persisted, in: temporaryRoot)
      try FileManager.default.createDirectory(
        at: configuration.privateStateRoot.appendingPathComponent(
          "places", isDirectory: true),
        withIntermediateDirectories: true,
        attributes: [.posixPermissions: 0o700]
      )
      try FileManager.default.moveItem(at: temporaryRoot, to: finalRoot)
      try synchronizeDirectory(finalRoot.deletingLastPathComponent())
      places[placeKey(for: request)] = VisorLivePlace(
        persisted: persisted,
        virtualMachine: nil
      )
      return accepted(request, state: .allocated, at: nowEpochMs)
    } catch let error as VisorControllerError {
      try? FileManager.default.removeItem(at: temporaryRoot)
      throw error
    } catch {
      try? FileManager.default.removeItem(at: temporaryRoot)
      throw visorSanitizedFailure(
        "Apple Virtualization private place allocation failed.",
        error
      )
    }
  }

  private func startEnvironment(
    _ request: VisorBrokerRequest,
    at nowEpochMs: Int64
  ) async throws -> VisorBrokerResult {
    guard execServerDial != nil else {
      throw VisorControllerError.refused(
        .execServerUnavailable,
        "This helper was started without the Gateway's dial-in, so a VM it started could not reach the Gateway.",
        false
      )
    }
    var place = try requirePlace(for: request)
    let leftRunningByEndedBroker =
      place.virtualMachine == nil && place.persisted.state == .active
    guard
      leftRunningByEndedBroker
        || (place.persisted.activeRuntimeRef == nil
          && (place.persisted.state == .allocated || place.persisted.state == .ready
            || place.persisted.state == .quiesced))
    else {
      throw invalidLifecycle()
    }
    if place.virtualMachine == nil {
      try holdRunLock(for: request)
    }
    let virtualMachine: VZVirtualMachine
    if let existing = place.virtualMachine {
      virtualMachine = existing
      if virtualMachine.state == .paused {
        try await virtualMachine.resume()
        try? await Task.sleep(nanoseconds: visorExecServerChannelSettleNanoseconds)
      } else if virtualMachine.state != .running {
        throw invalidLifecycle()
      }
    } else {
      let vmConfiguration = try makeVirtualMachineConfiguration(
        for: request, place: place.persisted)
      do {
        try vmConfiguration.validate()
      } catch {
        throw VisorControllerError.refused(
          .frameworkUnavailable,
          "Apple Virtualization guest configuration is invalid.",
          false
        )
      }
      virtualMachine = VZVirtualMachine(configuration: vmConfiguration)
      execServerDial?.attach(to: virtualMachine)
      place.machineConfiguration = vmConfiguration
      if let restoreRef = place.persisted.restoreRef {
        try await restoreMachine(virtualMachine, from: restoreRef)
        place.persisted = replacing(
          place.persisted,
          restoreRef: .set(nil),
          state: place.persisted.state
        )
      } else {
        do {
          try await virtualMachine.start()
        } catch let error as NSError
          where error.domain == VZErrorDomain
          && error.code == VZError.Code.virtualMachineLimitExceeded.rawValue
        {
          throw VisorControllerError.refused(
            .capacityExhausted,
            "This Mac is already running two macOS VMs, the most macOS allows. Stop one, including any in another app, and try again.",
            true
          )
        }
      }
    }
    place.virtualMachine = virtualMachine
    startDiskWatch()
    place.persisted = replacing(
      place.persisted,
      activeRuntimeRef: .set(request.operation.runtimeReference),
      state: .active
    )
    try persist(place)
    places[placeKey(for: request)] = place
    return accepted(request, state: .active, at: nowEpochMs)
  }

  public var runsMachine: Bool {
    places.values.contains { place in
      guard let virtualMachine = place.virtualMachine else { return false }
      return virtualMachine.state != .stopped && virtualMachine.state != .error
    }
  }

  private func quiesce(
    _ request: VisorBrokerRequest,
    at nowEpochMs: Int64
  ) async throws -> VisorBrokerResult {
    var place = try requirePlace(for: request)
    guard
      place.persisted.state == .active,
      place.persisted.activeRuntimeRef == request.operation.runtimeReference,
      let virtualMachine = place.virtualMachine,
      virtualMachine.state == .running
    else {
      throw invalidLifecycle()
    }
    try? await Task.sleep(nanoseconds: visorExecServerChannelSettleNanoseconds)
    try await virtualMachine.pause()
    place.persisted = replacing(
      place.persisted,
      activeRuntimeRef: .set(nil),
      state: .quiesced
    )
    try persist(place)
    places[placeKey(for: request)] = place
    return accepted(request, state: .quiesced, at: nowEpochMs)
  }

  private func leaseTransfer(
    _ request: VisorBrokerRequest,
    at nowEpochMs: Int64
  ) throws -> VisorBrokerResult {
    guard request.operation.nextKey.flatMap(visorLeaseKey) != nil else {
      throw invalidLifecycle()
    }
    guard places[placeKey(for: request)] != nil || persistedVMExists(for: request) else {
      return accepted(request, state: .released, at: nowEpochMs)
    }
    var place = try requirePlace(for: request)
    place.persisted = replacing(
      place.persisted,
      epoch: request.lease.epoch + 1,
      state: place.persisted.state
    )
    try persist(place)
    places[placeKey(for: request)] = place
    return accepted(request, state: observedState(place), at: nowEpochMs)
  }

  private func leaseRenew(
    _ request: VisorBrokerRequest,
    at nowEpochMs: Int64
  ) throws -> VisorBrokerResult {
    guard places[placeKey(for: request)] != nil || persistedVMExists(for: request) else {
      return accepted(request, state: .released, at: nowEpochMs)
    }
    let place = try requirePlace(for: request)
    return accepted(request, state: observedState(place), at: nowEpochMs)
  }

  private func observe(
    _ request: VisorBrokerRequest,
    at nowEpochMs: Int64
  ) throws -> VisorBrokerResult {
    let place = try requirePlace(for: request)
    try validateCurrentDisk(place.persisted, for: request)
    return accepted(request, state: observedState(place), at: nowEpochMs)
  }

  private func sample(
    _ request: VisorBrokerRequest,
    at nowEpochMs: Int64
  ) throws -> VisorBrokerResult {
    let place = try requirePlace(for: request)
    try validateCurrentDisk(place.persisted, for: request)
    let diskValues = try diskURL(for: place.persisted)
      .resourceValues(forKeys: [.fileAllocatedSizeKey])
    let size = placeSize(for: place.persisted)
    let sample = VisorBrokerResourceSample(
      cpuCount: size.cpuCount,
      memoryLimitBytes: size.memoryBytes,
      writableDiskLimitBytes: configuration.capacity.writableDiskBytes,
      writableDiskAllocatedBytes: UInt64(max(0, diskValues.fileAllocatedSize ?? 0)),
      networkMode: place.persisted.effectiveNetworkMode,
      execServerChannelConnected: execServerDial != nil && place.virtualMachine?.state == .running
    )
    return accepted(
      request,
      state: observedState(place),
      at: nowEpochMs,
      resourceSample: sample
    )
  }

  private func holdRunLock(for request: VisorBrokerRequest) throws {
    let key = placeKey(for: request)
    if runLocks[key] != nil { return }
    let lockPath = placeRoot(vmId: request.vmId).appendingPathComponent("run.lock").path
    let descriptor = Darwin.open(lockPath, O_CREAT | O_RDWR | O_CLOEXEC, 0o600)
    guard descriptor >= 0 else {
      throw VisorControllerError.failed(
        "Apple Virtualization could not open the place's run lock.")
    }
    guard flock(descriptor, LOCK_EX | LOCK_NB) == 0 else {
      Darwin.close(descriptor)
      throw VisorControllerError.refused(
        .staleLease,
        "Apple Virtualization place is already running in another broker.",
        false
      )
    }
    runLocks[key] = descriptor
  }

  private func releaseRunLock(for request: VisorBrokerRequest) {
    if let descriptor = runLocks.removeValue(forKey: placeKey(for: request)) {
      Darwin.close(descriptor)
    }
  }

  private func release(
    _ request: VisorBrokerRequest,
    at nowEpochMs: Int64
  ) async throws -> VisorBrokerResult {
    if let place = places.removeValue(forKey: placeKey(for: request)) {
      if let virtualMachine = place.virtualMachine, virtualMachine.canStop {
        try await stop(virtualMachine)
      }
    }
    releaseRunLock(for: request)
    let root = placeRoot(vmId: request.vmId)
    if FileManager.default.fileExists(atPath: root.path) {
      do {
        try FileManager.default.removeItem(at: root)
      } catch {
        throw visorSanitizedFailure(
          "Apple Virtualization private place cleanup failed.",
          error
        )
      }
    }
    return accepted(request, state: .released, at: nowEpochMs)
  }

  private func recover(
    _ request: VisorBrokerRequest,
    at nowEpochMs: Int64
  ) throws -> VisorBrokerResult {
    guard let recovered = try loadPlace(for: request) else {
      let root = placeRoot(vmId: request.vmId)
      let remaining = try FileManager.default.contentsOfDirectory(
        atPath: root.deletingLastPathComponent().path
      )
      if !remaining.contains(root.lastPathComponent)
        && places[placeKey(for: request)] == nil
      {
        return accepted(request, state: .released, at: nowEpochMs)
      }
      throw VisorControllerError.refused(
        .staleLease,
        "Apple Virtualization place recovery found unproven private generation residue.",
        false
      )
    }
    var place = recovered
    try validateCurrentDisk(place.persisted, for: request)
    place.persisted = replacing(place.persisted, state: .recovering)
    try persist(place)
    places[placeKey(for: request)] = place
    return accepted(request, state: .recovering, at: nowEpochMs)
  }

  private func liveMachineIdentities() throws -> Set<String> {
    let root = configuration.privateStateRoot.appendingPathComponent(
      "places",
      isDirectory: true
    )
    guard FileManager.default.fileExists(atPath: root.path) else { return [] }
    var identities: Set<String> = []
    for candidate in try FileManager.default.contentsOfDirectory(
      at: root,
      includingPropertiesForKeys: [.isDirectoryKey],
      options: [.skipsHiddenFiles]
    ) {
      let manifestURL = candidate.appendingPathComponent("place.json")
      guard FileManager.default.fileExists(atPath: manifestURL.path) else { continue }
      if let persisted = try? readJSON(
        VisorPersistedVM.self,
        from: manifestURL
      ) {
        identities.insert(persisted.logicalMachineIdentity)
      }
    }
    return identities
  }

  private func allocatedPlaceSizes() throws -> [VisorPlaceSize] {
    try visorAllocatedMachines(
      in: configuration.privateStateRoot.appendingPathComponent(
        "places",
        isDirectory: true
      ),
      read: { url in
        try readJSON(VisorPersistedVM.self, from: url)
      }
    ).map { placeSize(for: $0) }
  }

  private func requirePlace(
    for request: VisorBrokerRequest
  ) throws -> VisorLivePlace {
    if let place = places[placeKey(for: request)] {
      try validate(place.persisted, for: request)
      guard place.persisted.epoch == request.lease.epoch else { throw staleLease() }
      return place
    }
    guard let place = try loadPlace(for: request) else {
      throw invalidLifecycle()
    }
    places[placeKey(for: request)] = place
    return place
  }

  private func loadPlace(
    for request: VisorBrokerRequest
  ) throws -> VisorLivePlace? {
    let manifestURL = placeRoot(vmId: request.vmId)
      .appendingPathComponent("place.json")
    guard FileManager.default.fileExists(atPath: manifestURL.path) else { return nil }
    do {
      var persisted: VisorPersistedVM = try readJSON(
        VisorPersistedVM.self,
        from: manifestURL
      )
      try validate(persisted, for: request)
      guard persisted.epoch <= request.lease.epoch else { throw staleLease() }
      if persisted.epoch < request.lease.epoch {
        persisted = replacing(persisted, epoch: request.lease.epoch, state: persisted.state)
        try writePersistedPlace(persisted, in: placeRoot(for: persisted))
      }
      return VisorLivePlace(
        persisted: persisted,
        virtualMachine: nil
      )
    } catch let error as VisorControllerError {
      throw error
    } catch {
      throw VisorControllerError.refused(
        .staleLease,
        "Apple Virtualization persisted place is not current.",
        false
      )
    }
  }

  private func persistedVMExists(for request: VisorBrokerRequest) -> Bool {
    FileManager.default.fileExists(atPath: placeRoot(vmId: request.vmId).path)
  }

  private func validate(
    _ place: VisorPersistedVM,
    for request: VisorBrokerRequest
  ) throws {
    guard
      place.schemaVersion == visorPersistedVMSchemaVersion,
      place.vmId == request.vmId,
      place.leaseId == request.lease.leaseId,
      place.logicalMachineIdentity == request.machine.machineIdentity,
      place.diskGeneration == request.machine.diskGeneration,
      place.restoreImageDigest == request.machine.restoreImageDigest,
      place.hardwareModelDigest == request.machine.hardwareModelDigest,
      place.auxiliaryStorageDigest == request.machine.auxiliaryStorageDigest,
      place.runtimeArtifactDigest == request.machine.runtimeArtifactDigest,
      place.restoreCompatibilityFingerprint
        == request.machine.restoreCompatibilityFingerprint,
      place.execServerChannel == request.machine.execServerChannel,
      place.effectiveNetworkMode == request.machine.requestedNetworkMode,
      place.guestKind == configuration.guestProfile.kind,
      validWritableDiskFileName(place.writableDiskFileName),
      Data(base64Encoded: place.platformMachineIdentifier) != nil
    else {
      throw VisorControllerError.refused(
        .staleLease,
        "Apple Virtualization persisted place binding is not current.",
        false
      )
    }
  }

  private func makeVirtualMachineConfiguration(
    for request: VisorBrokerRequest,
    place: VisorPersistedVM? = nil,
    writableDiskURL: URL? = nil
  ) throws -> VZVirtualMachineConfiguration {
    if let place {
      try requireSessionSize(place)
    }
    let profile = configuration.guestProfile
    let virtualMachineConfiguration = VZVirtualMachineConfiguration()
    switch profile.platform {
    case .linux(let kernel, let initialRamdisk, let commandLine):
      let machineIdentifier: VZGenericMachineIdentifier
      if let place {
        guard
          let data = Data(base64Encoded: place.platformMachineIdentifier),
          let restoredIdentifier = VZGenericMachineIdentifier(dataRepresentation: data)
        else {
          throw VisorControllerError.refused(
            .hardwareModelIncompatible,
            "Apple Virtualization machine identity is incompatible.",
            false
          )
        }
        machineIdentifier = restoredIdentifier
      } else {
        machineIdentifier = VZGenericMachineIdentifier()
      }
      let bootLoader = VZLinuxBootLoader(kernelURL: kernel)
      let prefix = configuration.names.kernelArgumentPrefix
      let dialArgument = configuration.execServerDial.map { " \(prefix).dial=\($0.port)" } ?? ""
      bootLoader.commandLine = (configuration.machineSaveScope.map { scope in
        "\(commandLine) \(prefix).generation=1 \(prefix).machine=\(scope)"
      } ?? "\(commandLine) \(prefix).generation=\(request.lease.epoch) \(prefix).machine=\(machineScopeToken(request.machine.machineIdentity))") + dialArgument
      bootLoader.initialRamdiskURL = initialRamdisk
      let platform = VZGenericPlatformConfiguration()
      platform.machineIdentifier = machineIdentifier
      virtualMachineConfiguration.bootLoader = bootLoader
      virtualMachineConfiguration.platform = platform
    case .macos(let templateAuxiliaryStorage, let hardwareModel):
      do {
        visorApplyMacPlatform(
          to: virtualMachineConfiguration,
          hardwareModel: try visorMacHardwareModel(at: hardwareModel),
          machineIdentifier: try place.map {
            try visorMacMachineIdentifier(base64Encoded: $0.platformMachineIdentifier)
          } ?? VZMacMachineIdentifier(),
          auxiliaryStorage: VZMacAuxiliaryStorage(
            url: place.map {
              placeRoot(for: $0)
                .appendingPathComponent(visorMacAuxiliaryStorageFileName)
            } ?? templateAuxiliaryStorage
          )
        )
      } catch {
        throw VisorControllerError.refused(
          .hardwareModelIncompatible,
          "Apple Virtualization macOS hardware model or machine identity is incompatible.",
          false
        )
      }
    }
    let size = placeSize(for: place)
    virtualMachineConfiguration.cpuCount = size.cpuCount
    virtualMachineConfiguration.memorySize = size.memoryBytes
    let storageURL: URL
    let storageIsReadOnly: Bool
    if let place {
      storageURL = writableDiskURL ?? diskURL(for: place)
      storageIsReadOnly = false
    } else {
      storageURL = profile.baseDisk
      storageIsReadOnly = true
    }
    let storageAttachment = try VZDiskImageStorageDeviceAttachment(
      url: storageURL,
      readOnly: storageIsReadOnly,
      cachingMode: visorDiskCachingMode(guestKind: profile.kind),
      synchronizationMode: .fsync
    )
    virtualMachineConfiguration.storageDevices =
      [VZVirtioBlockDeviceConfiguration(attachment: storageAttachment)]
      + (try profile.attachedDisk.map {
        [
          VZVirtioBlockDeviceConfiguration(
            attachment: try VZDiskImageStorageDeviceAttachment(
              url: $0,
              readOnly: true,
              cachingMode: .cached,
              synchronizationMode: .none
            ))
        ]
      } ?? [])
    let folderShareDevices = (0...visorSpareShareDevices).map {
      index in
      let shareDevice = VZVirtioFileSystemDeviceConfiguration(
        tag: visorShareDeviceTag(index, base: configuration.names.folderShareTag))
      shareDevice.share = configuredShare(
        index == 0 && configuration.machineSaveScope == nil ? configuration.sharedDirectories : [])
      return shareDevice
    }
    switch profile.platform {
    case .linux:
      virtualMachineConfiguration.directorySharingDevices = folderShareDevices
    case .macos:
      virtualMachineConfiguration.directorySharingDevices =
        folderShareDevices + [try macBootShareDevice(for: request, place: place)]
    }
    virtualMachineConfiguration.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]
    virtualMachineConfiguration.socketDevices = [VZVirtioSocketDeviceConfiguration()]
    if let place {
      let consoleURL = placeRoot(for: place).appendingPathComponent("console.log")
      if !FileManager.default.fileExists(atPath: consoleURL.path) {
        FileManager.default.createFile(
          atPath: consoleURL.path, contents: nil, attributes: [.posixPermissions: 0o600])
      }
      if let consoleHandle = try? FileHandle(forWritingTo: consoleURL) {
        _ = try? consoleHandle.seekToEnd()
        let serial = VZVirtioConsoleDeviceSerialPortConfiguration()
        serial.attachment = VZFileHandleSerialPortAttachment(
          fileHandleForReading: nil, fileHandleForWriting: consoleHandle)
        virtualMachineConfiguration.serialPorts = [serial]
      }
    }
    virtualMachineConfiguration.networkDevices = try visorNetworkDevices(
      mode: place?.effectiveNetworkMode ?? request.machine.requestedNetworkMode,
      machineIdentity: request.machine.machineIdentity,
      card: place.flatMap { place in
        configuration.networkCard.map { (card: $0, placeRoot: placeRoot(for: place)) }
      },
      names: configuration.names
    )
    return virtualMachineConfiguration
  }

  private func macBootShareDevice(
    for request: VisorBrokerRequest,
    place: VisorPersistedVM?
  ) throws -> VZVirtioFileSystemDeviceConfiguration {
    let bootRoot = configuration.privateStateRoot
      .appendingPathComponent("macos-boot", isDirectory: true)
    let scope: String
    let directory: URL
    if let saveScope = configuration.machineSaveScope {
      scope = "g1-\(saveScope)"
      directory = bootRoot.appendingPathComponent(saveScope, isDirectory: true)
    } else {
      scope = "g\(request.lease.epoch)-\(machineScopeToken(request.machine.machineIdentity))"
      directory =
        place.map { placeRoot(for: $0).appendingPathComponent("boot", isDirectory: true) }
        ?? bootRoot.appendingPathComponent("preflight", isDirectory: true)
    }
    return try visorMacBootShareDevice(
      directory: directory,
      scope: scope,
      dialPort: configuration.execServerDial.map(\.port),
      tag: configuration.names.bootShareTag,
      kernelArgumentPrefix: configuration.names.kernelArgumentPrefix
    )
  }

  private func configuredShare(
    _ directories: [VisorSharedDirectory]
  ) -> VZMultipleDirectoryShare {
    VZMultipleDirectoryShare(directories: Dictionary(uniqueKeysWithValues:
      directories.map { directory in
        (directory.name, VZSharedDirectory(url: URL(fileURLWithPath: directory.hostPath), readOnly: directory.readOnly))
      }))
  }

  private func validateCurrentDisk(
    _ place: VisorPersistedVM,
    for request: VisorBrokerRequest
  ) throws {
    guard place.diskStateDigest == request.machine.diskStateDigest else {
      throw foreignCurrentDiskRefusal()
    }
    switch place.state {
    case .active, .quiesced:
      return
    case .allocated, .ready, .recovering:
      break
    }
    do {
      guard try digests.digest(of: diskURL(for: place)) == place.diskStateDigest
      else {
        throw foreignCurrentDiskRefusal()
      }
    } catch let error as VisorControllerError {
      throw error
    } catch {
      throw foreignCurrentDiskRefusal()
    }
  }

  private func foreignCurrentDiskRefusal() -> VisorControllerError {
    .refused(
      .foreignDiskStatePairing,
      "Apple Virtualization current writable disk does not match persisted lineage.",
      false
    )
  }

  private func validWritableDiskFileName(_ value: String) -> Bool {
    if value == "disk.img" { return true }
    guard
      value.hasPrefix("disk-"),
      value.hasSuffix(".img"),
      value.count == 45
    else {
      return false
    }
    return value.dropFirst(5).dropLast(4).allSatisfy { character in
      character.isHexDigit || character == "-"
    }
  }

  private func accepted(
    _ request: VisorBrokerRequest,
    state: VisorBrokerObservationState,
    at nowEpochMs: Int64,
    resourceSample: VisorBrokerResourceSample? = nil,
    packCacheDisk: VisorPackCacheDisk? = nil,
    machineState: VisorMachineState? = nil
  ) -> VisorBrokerResult {
    .accepted(
      VisorBrokerObservation(
        vmId: request.vmId,
        leaseId: request.lease.leaseId,
        epoch: request.lease.epoch,
        machineIdentity: request.machine.machineIdentity,
        diskGeneration: request.machine.diskGeneration,
        execServerChannelIdentity: request.machine.execServerChannel.channelIdentity,
        operation: request.operation.tag,
        state: state,
        observedAtEpochMs: nowEpochMs
      ),
      resourceSample: resourceSample,
      packCacheDisk: packCacheDisk,
      machineState: machineState
    )
  }

  private func persist(_ place: VisorLivePlace) throws {
    try writePersistedPlace(
      place.persisted,
      in: placeRoot(for: place.persisted)
    )
  }

  private func writePersistedPlace(
    _ place: VisorPersistedVM,
    in root: URL
  ) throws {
    try writeJSON(place, to: root.appendingPathComponent("place.json"))
  }

  private func writeJSON<T: Encodable>(_ value: T, to url: URL) throws {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
    let data = try encoder.encode(value)
    try data.write(to: url, options: [.atomic])
  }

  private func readJSON<T: Decodable>(_ type: T.Type, from url: URL) throws -> T {
    let data = try Data(contentsOf: url, options: [.mappedIfSafe])
    return try JSONDecoder().decode(type, from: data)
  }

  private func cloneDisk(from source: URL, to target: URL) throws -> VisorDiskCopy {
    let copy = try visorCloneDisk(from: source, to: target) { bytes in
      try requireFreeDisk(beyond: bytes)
    }
    try FileManager.default.setAttributes(
      [.posixPermissions: 0o600], ofItemAtPath: target.path)
    return copy
  }

  private func synchronize(_ url: URL) throws {
    let handle = try FileHandle(forWritingTo: url)
    try handle.synchronize()
    try handle.close()
  }

  private func synchronizeDirectory(_ url: URL) throws {
    let descriptor = Darwin.open(url.path, O_RDONLY)
    guard descriptor >= 0 else {
      throw VisorControllerError.failed(
        "Apple Virtualization private state synchronization failed."
      )
    }
    defer { Darwin.close(descriptor) }
    guard Darwin.fsync(descriptor) == 0 else {
      throw VisorControllerError.failed(
        "Apple Virtualization private state synchronization failed."
      )
    }
  }

  private func withCapacityLock<Value>(_ body: () throws -> Value) throws -> Value {
    let lockURL = configuration.privateStateRoot.appendingPathComponent("capacity.lock")
    let descriptor = Darwin.open(lockURL.path, O_CREAT | O_RDWR, S_IRUSR | S_IWUSR)
    guard descriptor >= 0 else {
      throw VisorControllerError.failed(
        "Apple Virtualization capacity lock acquisition failed."
      )
    }
    defer { Darwin.close(descriptor) }
    guard Darwin.lockf(descriptor, F_LOCK, 0) == 0 else {
      throw VisorControllerError.failed(
        "Apple Virtualization capacity lock acquisition failed."
      )
    }
    defer { Darwin.lockf(descriptor, F_ULOCK, 0) }
    return try body()
  }

  private func placeRoot(
    for place: VisorPersistedVM
  ) -> URL {
    placeRoot(vmId: place.vmId)
  }

  private func placeRoot(vmId: String) -> URL {
    configuration.privateStateRoot
      .appendingPathComponent("places", isDirectory: true)
      .appendingPathComponent(opaquePathSegment(vmId), isDirectory: true)
  }

  private func diskURL(
    for place: VisorPersistedVM
  ) -> URL {
    placeRoot(for: place)
      .appendingPathComponent(place.writableDiskFileName)
  }

  private func placeKey(
    for request: VisorBrokerRequest
  ) -> String {
    request.vmId
  }

  private func packCacheRoot() -> URL {
    configuration.privateStateRoot.appendingPathComponent("pack-cache", isDirectory: true)
  }

  private func startDiskWatch() {
    guard diskWatch == nil else { return }
    diskWatch = Task { @MainActor [weak self] in
      while !Task.isCancelled {
        try? await Task.sleep(nanoseconds: visorDiskWatchNanoseconds)
        guard let self else { return }
        await self.watchHostDisk()
      }
    }
  }

  private func reportDiskGuard(_ message: String) {
    FileHandle.standardError.write(Data("\(configuration.names.diskGuardPrefix)\(message)\n".utf8))
  }

  private func watchHostDisk() async {
    guard let available = try? visorFreeBytes(at: configuration.privateStateRoot)
    else { return }
    let floor = configuration.capacity.minimumFreeDiskBytes
    if available < floor {
      var paused = 0
      for key in places.keys.sorted() where !diskPausedPlaces.contains(key) {
        guard let virtualMachine = places[key]?.virtualMachine,
          virtualMachine.state == .running,
          virtualMachine.canPause
        else { continue }
        do {
          try await virtualMachine.pause()
          diskPausedPlaces.insert(key)
          paused += 1
        } catch {
          reportDiskGuard("A VM could not be paused while this computer's disk is nearly full: \(error.localizedDescription)")
        }
      }
      if paused > 0 {
        reportDiskGuard("This computer has \(available) bytes free, under the \(floor) bytes kept free, so the helper paused \(paused) VM(s) until space is freed.")
      }
      return
    }
    guard !diskPausedPlaces.isEmpty,
      available >= floor + visorDiskResumeMarginBytes
    else { return }
    var resumed = 0
    for key in diskPausedPlaces.sorted() {
      diskPausedPlaces.remove(key)
      guard let virtualMachine = places[key]?.virtualMachine,
        virtualMachine.state == .paused,
        virtualMachine.canResume
      else { continue }
      do {
        try await virtualMachine.resume()
        resumed += 1
      } catch {
        reportDiskGuard("A VM paused for disk space could not be resumed: \(error.localizedDescription)")
      }
    }
    if resumed > 0 {
      reportDiskGuard("This computer has \(available) bytes free again, so the helper resumed \(resumed) VM(s) it paused for disk space.")
    }
  }

  func machineScopeToken(_ machineIdentity: String) -> String {
    String(opaquePathSegment(machineIdentity).prefix(16))
  }

  private func opaquePathSegment(_ value: String) -> String {
    SHA256.hash(data: Data(value.utf8)).map { String(format: "%02x", $0) }.joined()
  }

  private func invalidLifecycle() -> VisorControllerError {
    .refused(
      .staleLease,
      "Apple Virtualization lifecycle operation is not current for this VM.",
      false
    )
  }

  private func staleLease() -> VisorControllerError {
    .refused(
      .staleLease,
      "Apple Virtualization persisted VM is at another lease epoch.",
      false
    )
  }

  private func observedState(
    _ place: VisorLivePlace
  ) -> VisorBrokerObservationState {
    if let virtualMachine = place.virtualMachine {
      switch virtualMachine.state {
      case .running, .starting, .resuming:
        return .active
      case .paused, .pausing, .saving, .restoring:
        return .quiesced
      case .stopped, .stopping, .error:
        break
      @unknown default:
        break
      }
    }
    return place.persisted.state == .active ? .recovering : state(place.persisted.state)
  }

  private func state(
    _ persisted: VisorPersistedState
  ) -> VisorBrokerObservationState {
    switch persisted {
    case .allocated: .allocated
    case .ready: .ready
    case .active: .active
    case .quiesced: .quiesced
    case .recovering: .recovering
    }
  }

  private func replacing(
    _ value: VisorPersistedVM,
    epoch: Int? = nil,
    diskStateDigest: String? = nil,
    writableDiskFileName: String? = nil,
    activeRuntimeRef: VisorOptionalReplacement<String> = .keep,
    restoreRef: VisorOptionalReplacement<String> = .keep,
    state: VisorPersistedState
  ) -> VisorPersistedVM {
    VisorPersistedVM(
      vmId: value.vmId,
      leaseId: value.leaseId,
      epoch: epoch ?? value.epoch,
      logicalMachineIdentity: value.logicalMachineIdentity,
      guestKind: value.guestKind,
      platformMachineIdentifier: value.platformMachineIdentifier,
      diskGeneration: value.diskGeneration,
      diskStateDigest: diskStateDigest ?? value.diskStateDigest,
      writableDiskFileName: writableDiskFileName ?? value.writableDiskFileName,
      restoreImageDigest: value.restoreImageDigest,
      hardwareModelDigest: value.hardwareModelDigest,
      auxiliaryStorageDigest: value.auxiliaryStorageDigest,
      runtimeArtifactDigest: value.runtimeArtifactDigest,
      restoreCompatibilityFingerprint: value.restoreCompatibilityFingerprint,
      execServerChannel: value.execServerChannel,
      activeRuntimeRef: replacement(activeRuntimeRef, current: value.activeRuntimeRef),
      state: state,
      cpuCount: value.cpuCount,
      memoryBytes: value.memoryBytes,
      networkMode: value.networkMode,
      diskCopy: value.diskCopy,
      restoreRef: replacement(restoreRef, current: value.restoreRef)
    )
  }

  private func replacement<Value>(
    _ replacement: VisorOptionalReplacement<Value>,
    current: Value?
  ) -> Value? {
    switch replacement {
    case .keep: current
    case .set(let value): value
    }
  }

  private func hasVirtualizationEntitlement() -> Bool {
    guard let task = SecTaskCreateFromSelf(nil) else { return false }
    let value = SecTaskCopyValueForEntitlement(
      task,
      "com.apple.security.virtualization" as CFString,
      nil
    )
    return value as? Bool == true
  }

  private static func stopVirtualMachine(_ virtualMachine: VZVirtualMachine) async throws {
    try await withCheckedThrowingContinuation {
      (continuation: CheckedContinuation<Void, any Error>) in
      virtualMachine.stop { error in
        if let error {
          continuation.resume(throwing: error)
        } else {
          continuation.resume(returning: ())
        }
      }
    }
  }

  private func stop(_ virtualMachine: VZVirtualMachine) async throws {
    try await withCheckedThrowingContinuation {
      (continuation: CheckedContinuation<Void, any Error>) in
      virtualMachine.stop { error in
        if let error {
          continuation.resume(throwing: error)
        } else {
          continuation.resume(returning: ())
        }
      }
    }
  }
}
