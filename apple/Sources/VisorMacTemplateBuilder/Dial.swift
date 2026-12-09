import Darwin
import Foundation
import VisorAppleCore
@preconcurrency import Virtualization

let macTemplateExecFrameMaximumBytes = 1_048_576

struct MacTemplateDialInput: Decodable {
  let dial: VisorExecServerDial
  let relaySocketPath: String
}

struct MacTemplateFence {
  let leaseId: String
  let epoch: Int
}

private func readStdinLine(deadline: Date) throws -> Data {
  var line: [UInt8] = []
  while true {
    let remaining = deadline.timeIntervalSinceNow
    guard remaining > 0 else {
      throw BuilderFailure(description: "The host did not answer the template build in time")
    }
    var descriptors = [pollfd(fd: STDIN_FILENO, events: Int16(POLLIN), revents: 0)]
    let ready = Darwin.poll(&descriptors, 1, Int32(min(remaining * 1000 + 1, Double(Int32.max))))
    if ready < 0 {
      if errno == EINTR { continue }
      throw BuilderFailure(description: "The template build could not read from the host")
    }
    if ready == 0 { continue }
    var byte: UInt8 = 0
    let read = Darwin.read(STDIN_FILENO, &byte, 1)
    if read < 0 {
      if errno == EINTR || errno == EAGAIN { continue }
      throw BuilderFailure(description: "The template build could not read from the host")
    }
    if read == 0 {
      throw BuilderFailure(description: "The host stopped talking to the template build")
    }
    if byte == UInt8(ascii: "\n") { return Data(line) }
    guard line.count < macTemplateExecFrameMaximumBytes else {
      throw BuilderFailure(description: "The host sent the template build a line that is too long")
    }
    line.append(byte)
  }
}

private func nextStdinLine(within seconds: Double) async throws -> Data {
  let deadline = Date().addingTimeInterval(seconds)
  return try await Task.detached(priority: .userInitiated) {
    try readStdinLine(deadline: deadline)
  }.value
}

func readDialInput() async throws -> MacTemplateDialInput {
  let line = try await nextStdinLine(within: 60)
  guard let input = try? JSONDecoder().decode(MacTemplateDialInput.self, from: line) else {
    throw BuilderFailure(description: "The host did not give the template build a way for its VM to reach it")
  }
  return input
}

func awaitFence(within seconds: Double) async throws -> MacTemplateFence {
  let line = try await nextStdinLine(within: seconds)
  guard let fields = try JSONSerialization.jsonObject(with: line) as? [String: Any] else {
    throw BuilderFailure(description: "The host answered the template build with something it cannot read")
  }
  if let failed = fields["failed"] as? String {
    throw BuilderFailure(description: failed)
  }
  guard
    let frame = fields["fence"] as? [String: Any],
    let leaseId = frame["leaseId"] as? String,
    let epoch = frame["epoch"] as? Int
  else {
    throw BuilderFailure(description: "The host answered the template build with something it cannot read")
  }
  return MacTemplateFence(leaseId: leaseId, epoch: epoch)
}

private func connectRelay(_ path: String) throws -> Int32 {
  let descriptor = socket(AF_UNIX, SOCK_STREAM, 0)
  guard descriptor >= 0 else {
    throw BuilderFailure(description: "The template build could not make a socket to the host")
  }
  var one: Int32 = 1
  setsockopt(descriptor, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
  _ = fcntl(descriptor, F_SETFD, FD_CLOEXEC)
  var address = sockaddr_un()
  address.sun_family = sa_family_t(AF_UNIX)
  let bytes = Array(path.utf8)
  guard bytes.count < MemoryLayout.size(ofValue: address.sun_path) else {
    close(descriptor)
    throw BuilderFailure(description: "The host's socket for the template build has too long a path")
  }
  withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: bytes) }
  let connected = withUnsafePointer(to: &address) {
    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
      connect(descriptor, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
    }
  }
  guard connected == 0 else {
    close(descriptor)
    throw BuilderFailure(description: "The template build could not reach the host's socket for its VM")
  }
  return descriptor
}

private func waitReady(_ descriptor: Int32, events: Int16, deadline: Date) throws {
  while true {
    let remaining = deadline.timeIntervalSinceNow
    guard remaining > 0 else {
      throw BuilderFailure(description: "The guest's exec server did not answer in time")
    }
    var descriptors = [pollfd(fd: descriptor, events: events, revents: 0)]
    let ready = Darwin.poll(&descriptors, 1, Int32(min(remaining * 1000 + 1, Double(Int32.max))))
    if ready < 0 && errno == EINTR { continue }
    guard ready > 0, descriptors[0].revents & Int16(POLLERR | POLLNVAL) == 0 else {
      throw BuilderFailure(description: "The connection to the guest's exec server failed")
    }
    return
  }
}

private func writeFrame(_ descriptor: Int32, _ payload: Data, deadline: Date) throws {
  let length = UInt32(payload.count)
  let bytes =
    [
      UInt8((length >> 24) & 0xff), UInt8((length >> 16) & 0xff),
      UInt8((length >> 8) & 0xff), UInt8(length & 0xff),
    ] + [UInt8](payload)
  var offset = 0
  while offset < bytes.count {
    try waitReady(descriptor, events: Int16(POLLOUT), deadline: deadline)
    let written = bytes[offset...].withUnsafeBytes { write(descriptor, $0.baseAddress, $0.count) }
    if written < 0 && (errno == EINTR || errno == EAGAIN) { continue }
    guard written > 0 else {
      throw BuilderFailure(description: "The guest's exec server closed the connection")
    }
    offset += written
  }
}

private func readExactly(_ descriptor: Int32, count: Int, deadline: Date) throws -> [UInt8] {
  var result = [UInt8](repeating: 0, count: count)
  var offset = 0
  while offset < count {
    try waitReady(descriptor, events: Int16(POLLIN), deadline: deadline)
    let read = result.withUnsafeMutableBufferPointer {
      Darwin.read(descriptor, $0.baseAddress! + offset, count - offset)
    }
    if read < 0 && (errno == EINTR || errno == EAGAIN) { continue }
    guard read > 0 else {
      throw BuilderFailure(description: "The guest's exec server closed the connection")
    }
    offset += read
  }
  return result
}

private func readFrame(_ descriptor: Int32, deadline: Date) throws -> Data {
  let header = try readExactly(descriptor, count: 4, deadline: deadline)
  let length =
    (Int(header[0]) << 24) | (Int(header[1]) << 16) | (Int(header[2]) << 8) | Int(header[3])
  guard length > 0, length <= macTemplateExecFrameMaximumBytes else {
    throw BuilderFailure(description: "The guest's exec server sent a frame out of bounds")
  }
  return Data(try readExactly(descriptor, count: length, deadline: deadline))
}

func exchangeThroughRelay(
  _ relaySocketPath: String,
  frame: [String: Any],
  timeoutSeconds: Double
) async throws -> Data {
  let payload = try JSONSerialization.data(withJSONObject: frame, options: [.sortedKeys])
  return try await Task.detached(priority: .userInitiated) {
    let deadline = Date().addingTimeInterval(timeoutSeconds)
    let descriptor = try connectRelay(relaySocketPath)
    defer { close(descriptor) }
    try writeFrame(descriptor, payload, deadline: deadline)
    return try readFrame(descriptor, deadline: deadline)
  }.value
}

@MainActor
final class MacTemplateGuestDialWatch: NSObject, VZVirtioSocketListenerDelegate {
  private let listener = VZVirtioSocketListener()
  private(set) var dialed = false

  func attach(to virtualMachine: VZVirtualMachine) {
    guard let device = virtualMachine.socketDevices.first as? VZVirtioSocketDevice else { return }
    listener.delegate = self
    device.setSocketListener(listener, forPort: visorExecServerCredentialPort)
  }

  nonisolated func listener(
    _ listener: VZVirtioSocketListener,
    shouldAcceptNewConnection connection: VZVirtioSocketConnection,
    from socketDevice: VZVirtioSocketDevice
  ) -> Bool {
    MainActor.assumeIsolated { self.dialed = true }
    connection.close()
    return true
  }
}
