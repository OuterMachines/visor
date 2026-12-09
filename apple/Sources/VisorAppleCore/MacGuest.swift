import Foundation
import Virtualization

public let visorMacBootScopeFileName = "scope"
public let visorMacBootDialFileName = "dial"
public let visorMacAuxiliaryStorageFileName = "aux.img"
public let visorMacHardwareModelFileName = "hardware-model.bin"
public let visorMacMachineIdentifierFileName = "machine-identifier.bin"
public let visorMacBaseDiskFileName = "base.img"

public enum VisorMacGuestError: Error, Sendable, Equatable {
  case hardwareModelUnsupported
  case machineIdentifierInvalid
}

public func visorMacHardwareModel(at url: URL) throws -> VZMacHardwareModel {
  guard
    let model = VZMacHardwareModel(dataRepresentation: try Data(contentsOf: url)),
    model.isSupported
  else {
    throw VisorMacGuestError.hardwareModelUnsupported
  }
  return model
}

public func visorMacMachineIdentifier(base64Encoded value: String) throws
  -> VZMacMachineIdentifier
{
  guard
    let data = Data(base64Encoded: value),
    let identifier = VZMacMachineIdentifier(dataRepresentation: data)
  else {
    throw VisorMacGuestError.machineIdentifierInvalid
  }
  return identifier
}

public func visorApplyMacPlatform(
  to configuration: VZVirtualMachineConfiguration,
  hardwareModel: VZMacHardwareModel,
  machineIdentifier: VZMacMachineIdentifier,
  auxiliaryStorage: VZMacAuxiliaryStorage
) {
  let platform = VZMacPlatformConfiguration()
  platform.hardwareModel = hardwareModel
  platform.machineIdentifier = machineIdentifier
  platform.auxiliaryStorage = auxiliaryStorage
  configuration.platform = platform
  configuration.bootLoader = VZMacOSBootLoader()
  let graphics = VZMacGraphicsDeviceConfiguration()
  graphics.displays = [
    VZMacGraphicsDisplayConfiguration(widthInPixels: 1920, heightInPixels: 1080, pixelsPerInch: 144)
  ]
  configuration.graphicsDevices = [graphics]
  configuration.keyboards = [VZMacKeyboardConfiguration()]
  configuration.pointingDevices = [VZMacTrackpadConfiguration()]
}

public func visorMacBootShareDevice(
  directory: URL,
  scope: String,
  dialPort: UInt32? = nil,
  tag: String,
  kernelArgumentPrefix: String
) throws -> VZVirtioFileSystemDeviceConfiguration {
  try FileManager.default.createDirectory(
    at: directory,
    withIntermediateDirectories: true,
    attributes: [.posixPermissions: 0o700]
  )
  let dialFile = directory.appendingPathComponent(visorMacBootDialFileName)
  if let dialPort {
    try Data("\(kernelArgumentPrefix).dial=\(dialPort)\n".utf8).write(to: dialFile, options: [.atomic])
  } else if FileManager.default.fileExists(atPath: dialFile.path) {
    try FileManager.default.removeItem(at: dialFile)
  }
  try Data(scope.utf8).write(
    to: directory.appendingPathComponent(visorMacBootScopeFileName),
    options: [.atomic]
  )
  let device = VZVirtioFileSystemDeviceConfiguration(tag: tag)
  device.share = VZSingleDirectoryShare(directory: VZSharedDirectory(url: directory, readOnly: true))
  return device
}
