import CryptoKit
import Foundation

public let visorBrokerHardMaximumFrameBytes = 2_097_152

public enum VisorBrokerStartupError: Error, Sendable, Equatable {
  case invalidSchema
  case invalidProtocolVersion
  case invalidStateRoot
  case invalidArtifactBinding
  case artifactDigestMismatch
  case invalidCapacity
  case invalidNetworkMode
  case invalidSharedDirectory
  case invalidKernelCommandLine
  case invalidGuestProfile
  case invalidBrokerConfiguration
  case invalidVmId
  case invalidLease
}

public struct VisorBrokerStartupLease: Codable, Sendable, Equatable {
  public let leaseId: String
  public let epoch: Int
  public let key: String
  public let expiresAtEpochMs: Int64

  public init(leaseId: String, epoch: Int, key: String, expiresAtEpochMs: Int64) {
    self.leaseId = leaseId
    self.epoch = epoch
    self.key = key
    self.expiresAtEpochMs = expiresAtEpochMs
  }
}

public enum VisorGuestKind: String, Codable, Sendable {
  case linux
  case macos
}

public struct VisorGuestProfile: Codable, Sendable, Equatable {
  public let kind: VisorGuestKind
  public let kernel: VisorArtifactBinding?
  public let initialRamdisk: VisorArtifactBinding?
  public let baseDisk: VisorArtifactBinding
  public let kernelCommandLine: String?
  public let auxiliaryStorage: VisorArtifactBinding?
  public let hardwareModel: VisorArtifactBinding?
  public let attachedDisk: VisorArtifactBinding?

  enum CodingKeys: String, CodingKey {
    case kind
    case kernel
    case initialRamdisk
    case baseDisk
    case kernelCommandLine
    case auxiliaryStorage
    case hardwareModel
    case attachedDisk
  }

  public static func linux(
    kernel: VisorArtifactBinding,
    initialRamdisk: VisorArtifactBinding?,
    baseDisk: VisorArtifactBinding,
    kernelCommandLine: String,
    attachedDisk: VisorArtifactBinding? = nil
  ) -> VisorGuestProfile {
    VisorGuestProfile(
      kind: .linux,
      kernel: kernel,
      initialRamdisk: initialRamdisk,
      baseDisk: baseDisk,
      kernelCommandLine: kernelCommandLine,
      auxiliaryStorage: nil,
      hardwareModel: nil,
      attachedDisk: attachedDisk
    )
  }

  public static func macos(
    baseDisk: VisorArtifactBinding,
    auxiliaryStorage: VisorArtifactBinding,
    hardwareModel: VisorArtifactBinding,
    attachedDisk: VisorArtifactBinding? = nil
  ) -> VisorGuestProfile {
    VisorGuestProfile(
      kind: .macos,
      kernel: nil,
      initialRamdisk: nil,
      baseDisk: baseDisk,
      kernelCommandLine: nil,
      auxiliaryStorage: auxiliaryStorage,
      hardwareModel: hardwareModel,
      attachedDisk: attachedDisk
    )
  }

  private init(
    kind: VisorGuestKind,
    kernel: VisorArtifactBinding?,
    initialRamdisk: VisorArtifactBinding?,
    baseDisk: VisorArtifactBinding,
    kernelCommandLine: String?,
    auxiliaryStorage: VisorArtifactBinding?,
    hardwareModel: VisorArtifactBinding?,
    attachedDisk: VisorArtifactBinding?
  ) {
    self.attachedDisk = attachedDisk
    self.kind = kind
    self.kernel = kernel
    self.initialRamdisk = initialRamdisk
    self.baseDisk = baseDisk
    self.kernelCommandLine = kernelCommandLine
    self.auxiliaryStorage = auxiliaryStorage
    self.hardwareModel = hardwareModel
  }

  public func encode(to encoder: any Encoder) throws {
    var container = encoder.container(keyedBy: CodingKeys.self)
    try container.encode(kind, forKey: .kind)
    try container.encode(baseDisk, forKey: .baseDisk)
    switch kind {
    case .linux:
      try container.encode(kernel, forKey: .kernel)
      try container.encode(initialRamdisk, forKey: .initialRamdisk)
      try container.encode(kernelCommandLine, forKey: .kernelCommandLine)
      try container.encodeIfPresent(attachedDisk, forKey: .attachedDisk)
    case .macos:
      try container.encode(auxiliaryStorage, forKey: .auxiliaryStorage)
      try container.encode(hardwareModel, forKey: .hardwareModel)
      try container.encodeIfPresent(attachedDisk, forKey: .attachedDisk)
    }
  }
}

public enum VisorValidatedGuestPlatform: Sendable {
  case linux(kernel: URL, initialRamdisk: URL?, kernelCommandLine: String)
  case macos(auxiliaryStorage: URL, hardwareModel: URL)
}

public struct VisorValidatedGuestProfile: Sendable {
  public let kind: VisorGuestKind
  public let platform: VisorValidatedGuestPlatform
  public let baseDisk: URL
  public let baseDiskDigest: String
  public let attachedDisk: URL?
}

public struct VisorArtifactBinding: Codable, Sendable, Equatable {
  public let path: String
  public let sha256Digest: String

  public init(path: String, sha256Digest: String) {
    self.path = path
    self.sha256Digest = sha256Digest
  }
}

public enum VisorNetworkMode: String, Codable, Sendable {
  case none
  case nat
}

public struct VisorBrokerCapacity: Codable, Sendable, Equatable {
  public let minimumFreeDiskBytes: UInt64
  public let cpuCount: Int
  public let memoryBytes: UInt64
  public let writableDiskBytes: UInt64
  public let maximumFrameBytes: Int
  public let maximumInFlightOperations: Int
  public let maximumRetainedNonces: Int
  public let hostMemoryBudgetBytes: UInt64?
  public let defaultPlaceCpuCount: Int?
  public let defaultPlaceMemoryBytes: UInt64?

  public init(
    minimumFreeDiskBytes: UInt64,
    cpuCount: Int,
    memoryBytes: UInt64,
    writableDiskBytes: UInt64,
    maximumFrameBytes: Int,
    maximumInFlightOperations: Int,
    maximumRetainedNonces: Int,
    hostMemoryBudgetBytes: UInt64? = nil,
    defaultPlaceCpuCount: Int? = nil,
    defaultPlaceMemoryBytes: UInt64? = nil
  ) {
    self.minimumFreeDiskBytes = minimumFreeDiskBytes
    self.cpuCount = cpuCount
    self.memoryBytes = memoryBytes
    self.writableDiskBytes = writableDiskBytes
    self.maximumFrameBytes = maximumFrameBytes
    self.maximumInFlightOperations = maximumInFlightOperations
    self.maximumRetainedNonces = maximumRetainedNonces
    self.hostMemoryBudgetBytes = hostMemoryBudgetBytes
    self.defaultPlaceCpuCount = defaultPlaceCpuCount
    self.defaultPlaceMemoryBytes = defaultPlaceMemoryBytes
  }
}

public struct VisorSharedDirectory: Codable, Sendable, Equatable {
  public let name: String
  public let hostPath: String
  public let readOnly: Bool

  public init(name: String, hostPath: String, readOnly: Bool) {
    self.name = name
    self.hostPath = hostPath
    self.readOnly = readOnly
  }

  public func validate() throws {
    let protected = ["/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib64", "/proc", "/root", "/run", "/sbin", "/sys", "/tmp", "/usr", "/var", "/workspace"]
    guard name.count == 64, name.allSatisfy({ ("a"..."f").contains(String($0)) || ("0"..."9").contains(String($0)) }),
      hostPath.hasPrefix("/"), hostPath.utf8.count <= 4096, !hostPath.contains("\0"),
      VisorBrokerStartupConfiguration.isCanonicalAbsolutePath(hostPath),
      hostPath != "/", !protected.contains(where: { hostPath == $0 || hostPath.hasPrefix($0 + "/") })
    else { throw VisorBrokerStartupError.invalidSharedDirectory }
    let values = try URL(fileURLWithPath: hostPath).resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
    guard values.isDirectory == true, values.isSymbolicLink != true else { throw VisorBrokerStartupError.invalidSharedDirectory }
  }
}

public struct VisorBrokerStartupConfiguration: Codable, Sendable {
  public let schemaVersion: String
  public let protocolVersion: String
  public let privateStateRoot: String
  public let sharedDirectories: [VisorSharedDirectory]?
  public let guestProfile: VisorGuestProfile
  public let networkModes: [VisorNetworkMode]
  public let capacity: VisorBrokerCapacity
  public let vmId: String
  public let lease: VisorBrokerStartupLease
  public let helperRequirement: VisorBrokerHelperRequirement
  public let maximumRequestLifetimeMs: Int64
  public let maximumFutureSkewMs: Int64
  public let machineSaveScope: String?
  public let execServerDial: VisorExecServerDial?
  public let networkCard: VisorNetworkCard?
  public let names: VisorAppleNames?

  public init(
    schemaVersion: String = "visor-apple-broker-startup.v1",
    protocolVersion: String = visorAppleBrokerProtocolVersion,
    privateStateRoot: String,
    sharedDirectories: [VisorSharedDirectory]? = nil,
    guestProfile: VisorGuestProfile,
    networkModes: [VisorNetworkMode],
    capacity: VisorBrokerCapacity,
    vmId: String,
    lease: VisorBrokerStartupLease,
    helperRequirement: VisorBrokerHelperRequirement,
    maximumRequestLifetimeMs: Int64 = 30_000,
    maximumFutureSkewMs: Int64 = 5_000,
    machineSaveScope: String? = nil,
    execServerDial: VisorExecServerDial? = nil,
    networkCard: VisorNetworkCard? = nil,
    names: VisorAppleNames? = nil
  ) {
    self.schemaVersion = schemaVersion
    self.protocolVersion = protocolVersion
    self.privateStateRoot = privateStateRoot
    self.sharedDirectories = sharedDirectories
    self.guestProfile = guestProfile
    self.networkModes = networkModes
    self.capacity = capacity
    self.vmId = vmId
    self.lease = lease
    self.helperRequirement = helperRequirement
    self.maximumRequestLifetimeMs = maximumRequestLifetimeMs
    self.maximumFutureSkewMs = maximumFutureSkewMs
    self.machineSaveScope = machineSaveScope
    self.execServerDial = execServerDial
    self.networkCard = networkCard
    self.names = names
  }

  enum CodingKeys: String, CodingKey {
    case schemaVersion
    case protocolVersion
    case privateStateRoot
    case sharedDirectories
    case guestProfile
    case networkModes
    case capacity
    case vmId
    case lease
    case helperRequirement
    case maximumRequestLifetimeMs
    case maximumFutureSkewMs
    case machineSaveScope
    case execServerDial
    case networkCard
    case names
  }

  public func encode(to encoder: any Encoder) throws {
    var container = encoder.container(keyedBy: CodingKeys.self)
    try container.encode(schemaVersion, forKey: .schemaVersion)
    try container.encode(protocolVersion, forKey: .protocolVersion)
    try container.encode(privateStateRoot, forKey: .privateStateRoot)
    try container.encodeIfPresent(sharedDirectories, forKey: .sharedDirectories)
    try container.encode(guestProfile, forKey: .guestProfile)
    try container.encode(networkModes, forKey: .networkModes)
    try container.encode(capacity, forKey: .capacity)
    try container.encode(vmId, forKey: .vmId)
    try container.encode(lease, forKey: .lease)
    try container.encode(helperRequirement, forKey: .helperRequirement)
    try container.encode(maximumRequestLifetimeMs, forKey: .maximumRequestLifetimeMs)
    try container.encode(maximumFutureSkewMs, forKey: .maximumFutureSkewMs)
    try container.encodeIfPresent(machineSaveScope, forKey: .machineSaveScope)
    try container.encodeIfPresent(execServerDial, forKey: .execServerDial)
    try container.encodeIfPresent(networkCard, forKey: .networkCard)
    try container.encodeIfPresent(names, forKey: .names)
  }

  public func validate() throws -> VisorValidatedStartupConfiguration {
    guard schemaVersion == "visor-apple-broker-startup.v1" else {
      throw VisorBrokerStartupError.invalidSchema
    }
    guard protocolVersion == visorAppleBrokerProtocolVersion else {
      throw VisorBrokerStartupError.invalidProtocolVersion
    }
    guard visorVmIdIsValid(vmId) else {
      throw VisorBrokerStartupError.invalidVmId
    }
    guard
      let leaseState = VisorLeaseState(
        leaseId: lease.leaseId,
        epoch: lease.epoch,
        encodedKey: lease.key,
        expiresAtEpochMs: lease.expiresAtEpochMs
      )
    else {
      throw VisorBrokerStartupError.invalidLease
    }
    guard
      capacity.cpuCount > 0,
      capacity.memoryBytes > 0,
      capacity.writableDiskBytes > 0,
      capacity.maximumFrameBytes >= 1_024,
      capacity.maximumFrameBytes <= visorBrokerHardMaximumFrameBytes,
      capacity.maximumInFlightOperations > 0,
      capacity.maximumRetainedNonces > 0,
      maximumRequestLifetimeMs > 0,
      maximumFutureSkewMs >= 0,
      capacity.hostMemoryBudgetBytes.map({ $0 > 0 && capacity.memoryBytes <= $0 }) ?? true,
      capacity.defaultPlaceCpuCount.map({ $0 > 0 }) ?? true,
      capacity.defaultPlaceMemoryBytes.map({ $0 > 0 }) ?? true
    else {
      throw VisorBrokerStartupError.invalidCapacity
    }
    guard
      networkModes.contains(VisorNetworkMode.none),
      Set(networkModes).count == networkModes.count
    else {
      throw VisorBrokerStartupError.invalidNetworkMode
    }
    let shares = sharedDirectories ?? []
    guard shares.count <= 1024, Set(shares.map(\.name)).count == shares.count,
      Set(shares.map(\.hostPath)).count == shares.count
    else { throw VisorBrokerStartupError.invalidSharedDirectory }
    for share in shares { try share.validate() }
    guard
      machineSaveScope.map({ scope in
        scope.count == 16
          && scope.allSatisfy { ("a"..."f").contains(String($0)) || ("0"..."9").contains(String($0)) }
      }) ?? true
    else { throw VisorBrokerStartupError.invalidKernelCommandLine }
    let stateRoot = try Self.validateStateRoot(privateStateRoot)
    guard execServerDial.map({ $0.validated() }) ?? true else {
      throw VisorBrokerStartupError.invalidStateRoot
    }
    guard networkCard.map({ $0.validated() }) ?? true else {
      throw VisorBrokerStartupError.invalidNetworkMode
    }
    guard names.map({ $0.validated() }) ?? true else {
      throw VisorBrokerStartupError.invalidKernelCommandLine
    }
    let validatedProfile = try Self.validateGuestProfile(
      guestProfile,
      memo: VisorDigestMemo(privateStateRoot: stateRoot)
    )
    let baseDiskSize = try Self.fileSize(at: validatedProfile.baseDisk)
    guard capacity.writableDiskBytes >= baseDiskSize else {
      throw VisorBrokerStartupError.invalidCapacity
    }
    let brokerConfiguration: VisorBrokerConfiguration
    do {
      brokerConfiguration = try VisorBrokerConfiguration(
        vmId: vmId,
        lease: leaseState,
        helperRequirement: helperRequirement,
        maximumInFlightOperations: capacity.maximumInFlightOperations,
        maximumRetainedNonces: capacity.maximumRetainedNonces,
        maximumRequestLifetimeMs: maximumRequestLifetimeMs,
        maximumFutureSkewMs: maximumFutureSkewMs
      )
    } catch {
      throw VisorBrokerStartupError.invalidBrokerConfiguration
    }
    return VisorValidatedStartupConfiguration(
      privateStateRoot: stateRoot,
      sharedDirectories: shares,
      guestProfile: validatedProfile,
      networkModes: Set(networkModes),
      capacity: capacity,
      brokerConfiguration: brokerConfiguration,
      machineSaveScope: machineSaveScope,
      execServerDial: execServerDial,
      networkCard: networkCard,
      names: names ?? .visor
    )
  }

  private static func validateGuestProfile(
    _ profile: VisorGuestProfile,
    memo: VisorDigestMemo
  ) throws -> VisorValidatedGuestProfile {
    let baseDisk = try validateArtifact(profile.baseDisk, memo: memo)
    let platform: VisorValidatedGuestPlatform
    switch profile.kind {
    case .linux:
      guard let kernelBinding = profile.kernel, let commandLine = profile.kernelCommandLine else {
        throw VisorBrokerStartupError.invalidGuestProfile
      }
      guard
        !commandLine.isEmpty,
        commandLine.utf8.count <= 4_096,
        !commandLine.unicodeScalars.contains(where: { $0.value < 0x20 })
      else {
        throw VisorBrokerStartupError.invalidKernelCommandLine
      }
      platform = .linux(
        kernel: try validateArtifact(kernelBinding, memo: memo),
        initialRamdisk: try profile.initialRamdisk.map { try validateArtifact($0, memo: memo) },
        kernelCommandLine: commandLine
      )
    case .macos:
      guard let auxiliaryStorage = profile.auxiliaryStorage, let hardwareModel = profile.hardwareModel
      else {
        throw VisorBrokerStartupError.invalidGuestProfile
      }
      platform = .macos(
        auxiliaryStorage: try validateArtifact(auxiliaryStorage, memo: memo),
        hardwareModel: try validateArtifact(hardwareModel, memo: memo)
      )
    }
    let attachedDisk = try profile.attachedDisk.map { try validateArtifact($0, memo: memo) }
    return VisorValidatedGuestProfile(
      kind: profile.kind,
      platform: platform,
      baseDisk: baseDisk,
      baseDiskDigest: profile.baseDisk.sha256Digest,
      attachedDisk: attachedDisk
    )
  }

  static func isCanonicalAbsolutePath(_ path: String) -> Bool {
    guard path.hasPrefix("/"), path.count > 1, !path.utf8.contains(0), !path.hasSuffix("/")
    else {
      return false
    }
    let components = path.split(separator: "/", omittingEmptySubsequences: false).dropFirst()
    return components.allSatisfy { component in
      !component.isEmpty && component != "." && component != ".."
    }
  }

  private static func validateStateRoot(_ path: String) throws -> URL {
    guard isCanonicalAbsolutePath(path) else {
      throw VisorBrokerStartupError.invalidStateRoot
    }
    let candidate = URL(fileURLWithPath: path, isDirectory: true)
    do {
      try FileManager.default.createDirectory(
        at: candidate,
        withIntermediateDirectories: true,
        attributes: [.posixPermissions: 0o700]
      )
      let values = try candidate.resourceValues(forKeys: [
        .isDirectoryKey,
        .isSymbolicLinkKey,
      ])
      let attributes = try FileManager.default.attributesOfItem(atPath: candidate.path)
      let permissions = (attributes[.posixPermissions] as? NSNumber)?.intValue ?? -1
      guard
        values.isDirectory == true,
        values.isSymbolicLink != true,
        permissions >= 0,
        permissions & 0o077 == 0
      else {
        throw VisorBrokerStartupError.invalidStateRoot
      }
    } catch let error as VisorBrokerStartupError {
      throw error
    } catch {
      throw VisorBrokerStartupError.invalidStateRoot
    }
    return candidate
  }

  private static func validateArtifact(
    _ artifact: VisorArtifactBinding,
    memo: VisorDigestMemo
  ) throws -> URL {
    guard
      isVisorSha256Digest(artifact.sha256Digest),
      isCanonicalAbsolutePath(artifact.path)
    else {
      throw VisorBrokerStartupError.invalidArtifactBinding
    }
    let candidate = URL(fileURLWithPath: artifact.path, isDirectory: false)
    do {
      let values = try candidate.resourceValues(forKeys: [
        .isRegularFileKey,
        .isSymbolicLinkKey,
      ])
      guard values.isRegularFile == true, values.isSymbolicLink != true else {
        throw VisorBrokerStartupError.invalidArtifactBinding
      }
      guard try memo.digest(of: candidate) == artifact.sha256Digest else {
        throw VisorBrokerStartupError.artifactDigestMismatch
      }
    } catch let error as VisorBrokerStartupError {
      throw error
    } catch {
      throw VisorBrokerStartupError.invalidArtifactBinding
    }
    return candidate
  }

  private static func fileSize(at url: URL) throws -> UInt64 {
    let values = try url.resourceValues(forKeys: [.fileSizeKey])
    guard let size = values.fileSize, size >= 0 else {
      throw VisorBrokerStartupError.invalidArtifactBinding
    }
    return UInt64(size)
  }
}

public struct VisorValidatedStartupConfiguration: Sendable {
  public let privateStateRoot: URL
  public let sharedDirectories: [VisorSharedDirectory]
  public let guestProfile: VisorValidatedGuestProfile
  public let networkModes: Set<VisorNetworkMode>
  public let capacity: VisorBrokerCapacity
  public let brokerConfiguration: VisorBrokerConfiguration
  public let machineSaveScope: String?
  public let execServerDial: VisorExecServerDial?
  public let networkCard: VisorNetworkCard?
  public let names: VisorAppleNames
}

public func isVisorSha256Digest(_ value: String) -> Bool {
  guard value.hasPrefix("sha256:"), value.count == 71 else { return false }
  return value.dropFirst(7).allSatisfy { character in
    character.isNumber || ("a"..."f").contains(String(character))
  }
}
