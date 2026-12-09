import CryptoKit
import Darwin
import Foundation
import Virtualization

public struct VisorNetworkCard: Codable, Sendable {
  public let egressFile: String

  public init(egressFile: String) {
    self.egressFile = egressFile
  }

  func validated() -> Bool {
    egressFile.hasPrefix("/") && egressFile.utf8.count <= 4_096 && !egressFile.contains("\0")
  }
}

let visorNetworkProgramName = "visor-network"
private let networkCardSubnet = "192.168.127.0/24"
private let networkCardGatewayAddress = "192.168.127.1"
private let networkCardGatewayMACAddress = "5a:94:ef:e4:0c:dd"
let visorNetworkCardMACAddress = "5a:94:ef:e4:0c:ee"
private let networkCardReadyAttempts = 100
private let networkCardSendBufferBytes: Int32 = 1 << 20
private let networkCardReceiveBufferBytes: Int32 = 4 << 20

private final class VisorNetworkProcesses: @unchecked Sendable {
  static let shared = VisorNetworkProcesses()
  private let lock = NSLock()
  private var running: [String: Process] = [:]

  func replace(_ key: String, with process: Process?) {
    lock.lock()
    let previous = running[key]
    running[key] = process
    lock.unlock()
    if let previous, previous.isRunning {
      previous.terminate()
      previous.waitUntilExit()
    }
  }
}

private func networkCardRefusal(_ message: String) -> VisorControllerError {
  .refused(.networkModeUnavailable, message, false)
}

private func networkCardSocketDirectory() throws -> URL {
  let directory = URL(fileURLWithPath: "/private/tmp/visor-network-\(getuid())", isDirectory: true)
  if mkdir(directory.path, 0o700) != 0 && errno != EEXIST {
    throw networkCardRefusal("The VM's network card has no folder for its sockets.")
  }
  var status = stat()
  guard
    lstat(directory.path, &status) == 0,
    status.st_mode & S_IFMT == S_IFDIR,
    status.st_uid == getuid(),
    status.st_mode & 0o077 == 0
  else {
    throw networkCardRefusal(
      "The folder for the VM's network card sockets is not this account's own private folder.")
  }
  return directory
}

private func unixAddress(_ path: String) -> sockaddr_un {
  var address = sockaddr_un()
  address.sun_family = sa_family_t(AF_UNIX)
  withUnsafeMutableBytes(of: &address.sun_path) { target in
    Array(path.utf8CString).withUnsafeBytes { source in
      target.copyMemory(from: UnsafeRawBufferPointer(rebasing: source.prefix(target.count)))
    }
  }
  return address
}

private func networkCardDescriptor(local: String, gateway: String) throws -> Int32 {
  let descriptor = socket(AF_UNIX, SOCK_DGRAM, 0)
  guard descriptor >= 0 else {
    throw networkCardRefusal("The VM's network card could not open its socket.")
  }
  unlink(local)
  var mine = unixAddress(local)
  var theirs = unixAddress(gateway)
  let bound = withUnsafePointer(to: &mine) {
    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
      bind(descriptor, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
    }
  }
  let connected =
    bound == 0
    ? withUnsafePointer(to: &theirs) {
      $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
        connect(descriptor, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
      }
    } : -1
  var send = networkCardSendBufferBytes
  var receive = networkCardReceiveBufferBytes
  let greeting = Array("VFKT".utf8)
  guard
    connected == 0,
    setsockopt(descriptor, SOL_SOCKET, SO_SNDBUF, &send, socklen_t(MemoryLayout<Int32>.size)) == 0,
    setsockopt(descriptor, SOL_SOCKET, SO_RCVBUF, &receive, socklen_t(MemoryLayout<Int32>.size)) == 0,
    write(descriptor, greeting, greeting.count) == greeting.count
  else {
    close(descriptor)
    throw networkCardRefusal("The VM's network card could not reach visor's network for the VM.")
  }
  return descriptor
}

private func networkCardLogTail(_ log: URL) -> String {
  guard let data = try? Data(contentsOf: log) else { return "" }
  let text = String(decoding: data.suffix(400), as: UTF8.self)
    .trimmingCharacters(in: .whitespacesAndNewlines)
  return text.isEmpty ? "" : ": \(text)"
}

func visorNetworkCardDevice(
  card: VisorNetworkCard,
  placeRoot: URL,
  refusalHeader: String,
  refusalSubject: String
) throws -> VZVirtioNetworkDeviceConfiguration {
  guard let macAddress = VZMACAddress(string: visorNetworkCardMACAddress) else {
    throw networkCardRefusal("The VM's network card has no address.")
  }
  guard
    let helper = Bundle.main.executableURL?.resolvingSymlinksInPath().deletingLastPathComponent()
  else {
    throw networkCardRefusal("The Apple Virtualization helper cannot find its own folder.")
  }
  let program = helper.appendingPathComponent(visorNetworkProgramName)
  guard FileManager.default.isExecutableFile(atPath: program.path) else {
    throw networkCardRefusal(
      "This Apple Virtualization release has no \(visorNetworkProgramName) beside its helper.")
  }
  let folder = placeRoot.appendingPathComponent("network", isDirectory: true)
  try FileManager.default.createDirectory(
    at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
  let key = SHA256.hash(data: Data(placeRoot.path.utf8)).prefix(8)
    .map { String(format: "%02x", $0) }.joined()
  let sockets = try networkCardSocketDirectory()
  let gatewaySocket = sockets.appendingPathComponent("\(key).sock").path
  let machineSocket = sockets.appendingPathComponent("\(key)-vm.sock").path
  let ready = folder.appendingPathComponent("ready")
  let log = folder.appendingPathComponent("network.log")
  let configuration = folder.appendingPathComponent("network.json")
  let settings: [String: Any] = [
    "subnet": networkCardSubnet,
    "gateway_ip": networkCardGatewayAddress,
    "gateway_mac": networkCardGatewayMACAddress,
    "listen": ["vfkit": "unixgram://\(gatewaySocket)"],
    "egress_file": card.egressFile,
    "names": folder.appendingPathComponent("names").path,
    "ready_file": ready.path,
    "refusal_header": refusalHeader,
    "refusal_subject": refusalSubject,
  ]
  try JSONSerialization.data(withJSONObject: settings, options: [.sortedKeys])
    .write(to: configuration, options: .atomic)
  VisorNetworkProcesses.shared.replace(placeRoot.path, with: nil)
  try? FileManager.default.removeItem(at: ready)
  if !FileManager.default.fileExists(atPath: log.path) {
    FileManager.default.createFile(
      atPath: log.path, contents: nil, attributes: [.posixPermissions: 0o600])
  }
  let output = try FileHandle(forWritingTo: log)
  _ = try? output.seekToEnd()
  let process = Process()
  process.executableURL = program
  process.arguments = ["-config", configuration.path]
  process.standardInput = FileHandle.nullDevice
  process.standardOutput = output
  process.standardError = output
  do {
    try process.run()
  } catch {
    throw networkCardRefusal("visor's network for the VM could not be started: \(error.localizedDescription)")
  }
  VisorNetworkProcesses.shared.replace(placeRoot.path, with: process)
  var attempts = 0
  while !FileManager.default.fileExists(atPath: ready.path) {
    guard process.isRunning, attempts < networkCardReadyAttempts else {
      VisorNetworkProcesses.shared.replace(placeRoot.path, with: nil)
      throw networkCardRefusal(
        "visor's network for the VM did not start\(networkCardLogTail(log))")
    }
    attempts += 1
    usleep(50_000)
  }
  let descriptor = try networkCardDescriptor(local: machineSocket, gateway: gatewaySocket)
  let device = VZVirtioNetworkDeviceConfiguration()
  device.macAddress = macAddress
  device.attachment = VZFileHandleNetworkDeviceAttachment(
    fileHandle: FileHandle(fileDescriptor: descriptor, closeOnDealloc: true))
  return device
}
