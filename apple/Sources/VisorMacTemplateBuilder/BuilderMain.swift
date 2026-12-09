import Darwin
import Foundation
import VisorAppleCore
@preconcurrency import Virtualization

struct BuilderFailure: Error, CustomStringConvertible {
  let description: String
}

func report(_ fields: [String: Any]) {
  guard
    let data = try? JSONSerialization.data(withJSONObject: fields, options: [.sortedKeys]),
    let line = String(data: data, encoding: .utf8)
  else { return }
  print(line)
  fflush(stdout)
}

func option(_ name: String, in arguments: [String]) throws -> String {
  guard let index = arguments.firstIndex(of: "--\(name)"), index + 1 < arguments.count else {
    throw BuilderFailure(description: "--\(name) is required")
  }
  return arguments[index + 1]
}

func optionalOption(_ name: String, in arguments: [String]) throws -> String? {
  guard let index = arguments.firstIndex(of: "--\(name)") else {
    return nil
  }
  guard index + 1 < arguments.count else {
    throw BuilderFailure(description: "--\(name) requires a value")
  }
  return arguments[index + 1]
}

func intOption(_ name: String, in arguments: [String]) throws -> Int {
  guard let value = Int(try option(name, in: arguments)), value > 0 else {
    throw BuilderFailure(description: "--\(name) must be a positive whole number")
  }
  return value
}

private func randomPassword() -> String {
  let alphabet = Array("ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789")
  return String((0..<32).map { _ in alphabet[Int.random(in: 0..<alphabet.count)] })
}

@MainActor
struct MacTemplate {
  let root: URL
  let names: VisorMacGuestNames

  var disk: URL { root.appendingPathComponent(visorMacBaseDiskFileName) }
  var auxiliaryStorage: URL {
    root.appendingPathComponent(visorMacAuxiliaryStorageFileName)
  }
  var hardwareModel: URL {
    root.appendingPathComponent(visorMacHardwareModelFileName)
  }
  var machineIdentifier: URL {
    root.appendingPathComponent(visorMacMachineIdentifierFileName)
  }

  func configuration(
    cpuCount: Int,
    memoryBytes: UInt64,
    auxiliary: VZMacAuxiliaryStorage,
    bootScope: String?,
    identifier: VZMacMachineIdentifier? = nil,
    networked: Bool = false,
    attachedDisk: URL? = nil,
    dialPort: UInt32? = nil
  ) throws -> VZVirtualMachineConfiguration {
    let configuration = VZVirtualMachineConfiguration()
    let identifierData = try Data(contentsOf: machineIdentifier)
    guard
      let savedIdentifier = identifier
        ?? VZMacMachineIdentifier(dataRepresentation: identifierData)
    else {
      throw BuilderFailure(description: "The template's machine identifier is not readable")
    }
    visorApplyMacPlatform(
      to: configuration,
      hardwareModel: try visorMacHardwareModel(at: hardwareModel),
      machineIdentifier: savedIdentifier,
      auxiliaryStorage: auxiliary
    )
    configuration.cpuCount = cpuCount
    configuration.memorySize = memoryBytes
    configuration.storageDevices =
      [
        VZVirtioBlockDeviceConfiguration(
          attachment: try VZDiskImageStorageDeviceAttachment(
            url: disk,
            readOnly: false,
            cachingMode: .cached,
            synchronizationMode: .fsync
          ))
      ]
      + (try attachedDisk.map {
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
    configuration.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]
    configuration.socketDevices = [VZVirtioSocketDeviceConfiguration()]
    if networked {
      let network = VZVirtioNetworkDeviceConfiguration()
      network.attachment = VZNATNetworkDeviceAttachment()
      configuration.networkDevices = [network]
    }
    if let bootScope {
      configuration.directorySharingDevices = [
        try visorMacBootShareDevice(
          directory: root.appendingPathComponent("boot", isDirectory: true),
          scope: bootScope,
          dialPort: dialPort,
          tag: names.bootShareTag,
          kernelArgumentPrefix: names.kernelArgumentPrefix
        )
      ]
    }
    try configuration.validate()
    return configuration
  }
}

private final class RestoreImageBox: @unchecked Sendable {
  let image: VZMacOSRestoreImage
  init(_ image: VZMacOSRestoreImage) { self.image = image }
}

@MainActor
func loadRestoreImage(_ url: URL) async throws -> VZMacOSRestoreImage {
  let box: RestoreImageBox = try await withCheckedThrowingContinuation { continuation in
    VZMacOSRestoreImage.load(from: url) { result in
      continuation.resume(with: result.map { RestoreImageBox($0) })
    }
  }
  return box.image
}

@MainActor
private func install(arguments: [String]) async throws {
  try await installGuest(
    template: MacTemplate(
      root: URL(fileURLWithPath: try option("root", in: arguments)),
      names: try guestNames(in: arguments)),
    ipsw: URL(fileURLWithPath: try option("ipsw", in: arguments)),
    diskBytes: try intOption("disk-bytes", in: arguments),
    cpuCount: try intOption("cpu", in: arguments),
    memoryBytes: UInt64(try intOption("memory-bytes", in: arguments))
  )
}

@MainActor
func installGuest(
  template: MacTemplate,
  ipsw: URL,
  diskBytes: Int,
  cpuCount requestedCPUCount: Int,
  memoryBytes requestedMemoryBytes: UInt64
) async throws {
  let image = try await loadRestoreImage(ipsw)
  guard let requirements = image.mostFeaturefulSupportedConfiguration else {
    throw BuilderFailure(description: "This Mac cannot run the restore image's macOS")
  }
  let cpuCount = max(requirements.minimumSupportedCPUCount, requestedCPUCount)
  let memoryBytes = max(requirements.minimumSupportedMemorySize, requestedMemoryBytes)
  try FileManager.default.createDirectory(
    at: template.root, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
  try requirements.hardwareModel.dataRepresentation.write(to: template.hardwareModel)
  try VZMacMachineIdentifier().dataRepresentation.write(to: template.machineIdentifier)
  let auxiliary = try VZMacAuxiliaryStorage(
    creatingStorageAt: template.auxiliaryStorage,
    hardwareModel: requirements.hardwareModel,
    options: []
  )
  guard FileManager.default.createFile(atPath: template.disk.path, contents: nil) else {
    throw BuilderFailure(description: "The base disk could not be created")
  }
  let handle = try FileHandle(forWritingTo: template.disk)
  try handle.truncate(atOffset: UInt64(diskBytes))
  try handle.close()
  let configuration = try template.configuration(
    cpuCount: cpuCount, memoryBytes: memoryBytes, auxiliary: auxiliary, bootScope: nil)
  let machine = VZVirtualMachine(configuration: configuration)
  let installer = VZMacOSInstaller(virtualMachine: machine, restoringFromImageAt: ipsw)
  report([
    "event": "install_started", "build": image.buildVersion,
    "version": image.operatingSystemVersion.majorVersion,
  ])
  let progress = Task { @MainActor in
    while !Task.isCancelled {
      report(["event": "install_progress", "fraction": installer.progress.fractionCompleted])
      try await Task.sleep(nanoseconds: 5_000_000_000)
    }
  }
  defer { progress.cancel() }
  try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
    installer.install { continuation.resume(with: $0) }
  }
  report(["event": "install_finished", "build": image.buildVersion])
}

@MainActor
func stop(_ machine: VZVirtualMachine) async throws {
  guard machine.canStop else { return }
  try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
    machine.stop { error in
      if let error { continuation.resume(throwing: error) } else { continuation.resume() }
    }
  }
}

@MainActor
private func firstBoot(arguments: [String]) async throws {
  try await bootOnce(
    template: MacTemplate(
      root: URL(fileURLWithPath: try option("root", in: arguments)),
      names: try guestNames(in: arguments)),
    cpuCount: try intOption("cpu", in: arguments),
    memoryBytes: UInt64(try intOption("memory-bytes", in: arguments)),
    seconds: try intOption("seconds", in: arguments)
  )
}

@MainActor
func bootOnce(
  template: MacTemplate,
  cpuCount: Int,
  memoryBytes: UInt64,
  seconds: Int
) async throws {
  let configuration = try template.configuration(
    cpuCount: cpuCount,
    memoryBytes: memoryBytes,
    auxiliary: VZMacAuxiliaryStorage(url: template.auxiliaryStorage),
    bootScope: nil
  )
  let machine = VZVirtualMachine(configuration: configuration)
  try await machine.start()
  report(["event": "first_boot_started"])
  try await Task.sleep(nanoseconds: UInt64(seconds) * 1_000_000_000)
  try await stop(machine)
  report(["event": "first_boot_stopped"])
}

private func patch(arguments: [String]) throws {
  try patchGuestDisk(
    root: URL(fileURLWithPath: try option("root", in: arguments)),
    names: try guestNames(in: arguments),
    port: try intOption("exec-port", in: arguments),
    maximumFrameBytes: try intOption("max-frame-bytes", in: arguments),
    release: VisorMacGuestRelease(
      version: try option("guest-version", in: arguments),
      build: try option("guest-build", in: arguments)
    )
  )
}

func patchGuestDisk(
  root: URL,
  names: VisorMacGuestNames,
  port: Int,
  maximumFrameBytes: Int,
  release: VisorMacGuestRelease
) throws {
  let image = VisorMacDiskImage(
    diskPath: root.appendingPathComponent(visorMacBaseDiskFileName).path)
  _ = try image.attach()
  defer { image.detach() }
  let (device, mountPoint) = try image.mountDataVolume()
  defer { _ = try? image.run("/usr/sbin/diskutil", ["unmount", device]) }
  let patcher = VisorMacOfflinePatcher(mountPoint: mountPoint, names: names)
  let user = VisorMacGuestUser(
    username: "aster",
    realName: "Aster",
    password: randomPassword(),
    uid: "501",
    gid: "20"
  )
  try patcher.patchGuest(user: user, release: release)
  try patcher.installExecServer(
    VisorMacExecServerInstall(
      port: port,
      maximumFrameBytes: maximumFrameBytes,
      guestUser: user.username,
      guestUID: user.uid,
      guestGID: user.gid
    ))
  guard let runner = Bundle.main.executableURL else {
    throw BuilderFailure(description: "The builder cannot find its own executable")
  }
  try patcher.installDesktopRunner(executable: runner)
  try patcher.grantPrivacyServices(
    ["kTCCServiceSystemPolicyAllFiles"],
    to: [names.agentPath, "/bin/sh"])
  try patcher.grantPrivacyServices(
    [
      "kTCCServiceSystemPolicyAllFiles", "kTCCServiceScreenCapture",
      "kTCCServiceAccessibility", "kTCCServicePostEvent",
    ],
    to: [names.desktopRunnerPath])
  report(["event": "patched", "mountPoint": mountPoint.path])
}

@MainActor
private func boot(arguments: [String]) async throws {
  let template = MacTemplate(
    root: URL(fileURLWithPath: try option("root", in: arguments)),
    names: try guestNames(in: arguments))
  let port = UInt32(try intOption("exec-port", in: arguments))
  let stopFile = try option("stop-file", in: arguments)
  let freshIdentifier = arguments.contains("--fresh-machine-identifier")
    ? VZMacMachineIdentifier() : nil
  let configuration = try template.configuration(
    cpuCount: try intOption("cpu", in: arguments),
    memoryBytes: UInt64(try intOption("memory-bytes", in: arguments)),
    auxiliary: VZMacAuxiliaryStorage(url: template.auxiliaryStorage),
    bootScope: try option("scope", in: arguments),
    identifier: freshIdentifier,
    attachedDisk: URL(fileURLWithPath: try option("attached-disk", in: arguments)),
    dialPort: port
  )
  let machine = VZVirtualMachine(configuration: configuration)
  let watch = MacTemplateGuestDialWatch()
  watch.attach(to: machine)
  let startedAt = Date()
  try await machine.start()
  report(["event": "boot_started", "freshIdentifier": freshIdentifier != nil])
  let deadline = Date().addingTimeInterval(Double(try intOption("boot-seconds", in: arguments)))
  while !watch.dialed {
    guard machine.state == .running else {
      throw BuilderFailure(description: "The guest stopped before its exec server dialed")
    }
    if Date() >= deadline {
      try await stop(machine)
      throw BuilderFailure(description: "The guest's exec server did not dial its host in time")
    }
    try await Task.sleep(nanoseconds: 500_000_000)
  }
  report(["event": "exec_server_dialed", "seconds": Date().timeIntervalSince(startedAt)])
  let holdUntil = Date().addingTimeInterval(Double(try intOption("hold-seconds", in: arguments)))
  while Date() < holdUntil, machine.state == .running,
    !FileManager.default.fileExists(atPath: stopFile)
  {
    try await Task.sleep(nanoseconds: 500_000_000)
  }
  let stoppedOnItsOwn = machine.state != .running
  try await stop(machine)
  report(["event": "boot_stopped", "stoppedOnItsOwn": stoppedOnItsOwn])
}

@main
struct VisorMacTemplateBuilderMain {
  @MainActor
  static func main() async {
    let arguments = Array(CommandLine.arguments.dropFirst())
    do {
      switch arguments.first {
      case "install": try await install(arguments: arguments)
      case "first-boot": try await firstBoot(arguments: arguments)
      case "patch": try patch(arguments: arguments)
      case "boot": try await boot(arguments: arguments)
      case "build": try await buildTemplate(arguments: arguments)
      case _ where isDesktopRunnerCommand(arguments): try serveDesktopRunner()
      default:
        throw BuilderFailure(description: "usage: build|install|first-boot|patch|boot|desktop-runner")
      }
    } catch let needs as BuilderNeedsDisk {
      report([
        "event": "needs_disk",
        "requiredBytes": needs.requiredBytes,
        "availableBytes": needs.availableBytes,
      ])
      exit(3)
    } catch {
      report(["event": "failed", "message": String(describing: error)])
      exit(1)
    }
  }
}
