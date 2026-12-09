import Darwin
import Foundation
import Virtualization

public let visorExecServerDialMaximumHeld = 64
public let visorExecServerCredentialPort: UInt32 = 10_243
let visorExecServerDialBufferBytes: Int32 = 4 * 1024 * 1024
let visorExecServerDialRetrySeconds = 0.2

public struct VisorExecServerDial: Codable, Sendable {
  public let port: UInt32
  public let instanceId: String
  public let credential: String
  public let handoverSocketPath: String
  public let notifySocketPath: String

  public init(
    port: UInt32,
    instanceId: String,
    credential: String,
    handoverSocketPath: String,
    notifySocketPath: String
  ) {
    self.port = port
    self.instanceId = instanceId
    self.credential = credential
    self.handoverSocketPath = handoverSocketPath
    self.notifySocketPath = notifySocketPath
  }

  func validated() -> Bool {
    let fits = { (path: String) in
      VisorBrokerStartupConfiguration.isCanonicalAbsolutePath(path)
        && path.utf8.count <= 103
    }
    let token = { (value: String) in
      !value.isEmpty && value.utf8.count <= 256
        && value.unicodeScalars.allSatisfy {
          CharacterSet.alphanumerics.contains($0) || $0 == "_" || $0 == "-"
        }
    }
    return port > 0 && token(instanceId) && token(credential)
      && fits(handoverSocketPath) && fits(notifySocketPath)
  }
}

final class VisorExecServerDialConnection: @unchecked Sendable {
  let connection: VZVirtioSocketConnection

  init(_ connection: VZVirtioSocketConnection) {
    self.connection = connection
  }
}

@MainActor
public final class VisorExecServerDialListener: NSObject, VZVirtioSocketListenerDelegate,
  VZVirtualMachineDelegate
{
  private let port: UInt32
  private let instanceId: String
  private let handoverSocketPath: String
  private let notifySocketPath: String
  private var credentialLine: [UInt8]?
  private var held: [VZVirtioSocketConnection] = []
  private var inFlight: [Int32: (VZVirtioSocketConnection, DispatchSourceRead)] = [:]
  private var notify: Int32 = -1
  private var handed: UInt64 = 0
  private var retrying = false
  private var vmEnded = false
  private let listener = VZVirtioSocketListener()
  private let credentialListener = VZVirtioSocketListener()
  private weak var device: VZVirtioSocketDevice?

  public init(dial: VisorExecServerDial) {
    self.port = dial.port
    self.instanceId = dial.instanceId
    self.handoverSocketPath = dial.handoverSocketPath
    self.notifySocketPath = dial.notifySocketPath
    let line =
      "{\"instanceId\":\"\(dial.instanceId)\",\"credential\":\"\(dial.credential)\"}\n"
    self.credentialLine = Array(line.utf8)
    super.init()
    listener.delegate = self
    credentialListener.delegate = self
  }

  public func attach(to virtualMachine: VZVirtualMachine) {
    guard let device = virtualMachine.socketDevices.first as? VZVirtioSocketDevice else { return }
    device.setSocketListener(listener, forPort: port)
    if credentialLine != nil {
      device.setSocketListener(
        credentialListener, forPort: visorExecServerCredentialPort)
    }
    self.device = device
    virtualMachine.delegate = self
  }

  public nonisolated func guestDidStop(_ virtualMachine: VZVirtualMachine) {
    MainActor.assumeIsolated { self.endDial() }
  }

  public nonisolated func virtualMachine(_ virtualMachine: VZVirtualMachine, didStopWithError error: any Error) {
    MainActor.assumeIsolated { self.endDial() }
  }

  private func endDial() {
    guard !vmEnded else { return }
    vmEnded = true
    for connection in held { connection.close() }
    held.removeAll()
    if notify >= 0 {
      close(notify)
      notify = -1
    }
  }

  public nonisolated func listener(
    _ listener: VZVirtioSocketListener,
    shouldAcceptNewConnection connection: VZVirtioSocketConnection,
    from socketDevice: VZVirtioSocketDevice
  ) -> Bool {
    let box = VisorExecServerDialConnection(connection)
    let forCredential = box.connection.destinationPort == visorExecServerCredentialPort
    MainActor.assumeIsolated {
      if forCredential { self.handCredential(box.connection) } else { self.take(box.connection) }
    }
    return true
  }

  private func handCredential(_ connection: VZVirtioSocketConnection) {
    if var line = credentialLine {
      credentialLine = nil
      Self.writeAll(connection.fileDescriptor, &line)
      for index in line.indices { line[index] = 0 }
      device?.removeSocketListener(forPort: visorExecServerCredentialPort)
    }
    connection.close()
  }

  private func take(_ connection: VZVirtioSocketConnection) {
    guard !vmEnded, held.count + inFlight.count < visorExecServerDialMaximumHeld else {
      connection.close()
      return
    }
    held.append(connection)
    handOver()
  }

  private func handOver() {
    while !vmEnded, let connection = held.first {
      if notify < 0 { notify = Self.connectUnix(notifySocketPath) }
      guard notify >= 0 else { return retryLater() }
      let descriptor = connection.fileDescriptor
      var size = visorExecServerDialBufferBytes
      setsockopt(descriptor, SOL_SOCKET, SO_SNDBUF, &size, socklen_t(MemoryLayout<Int32>.size))
      setsockopt(descriptor, SOL_SOCKET, SO_RCVBUF, &size, socklen_t(MemoryLayout<Int32>.size))
      handed += 1
      let nonce = "\(instanceId)-\(handed)-\(UInt64.random(in: 1...UInt64.max))"
      let sink = Self.connectUnix(handoverSocketPath)
      guard sink >= 0 else { return retryLater() }
      let sent = Self.sendDescriptor(descriptor, over: sink, nonce: nonce)
      guard sent > 0 else {
        close(sink)
        return retryLater()
      }
      var line = Array("\(nonce)\n".utf8)
      guard Self.writeAll(notify, &line) else {
        close(sink)
        close(notify)
        notify = -1
        return retryLater()
      }
      held.removeFirst()
      keepUntilReceived(connection, sink: sink)
    }
  }

  private func keepUntilReceived(_ connection: VZVirtioSocketConnection, sink: Int32) {
    let flags = fcntl(sink, F_GETFL)
    _ = fcntl(sink, F_SETFL, flags | O_NONBLOCK)
    let source = DispatchSource.makeReadSource(fileDescriptor: sink, queue: .main)
    inFlight[sink] = (connection, source)
    source.setEventHandler { [weak self] in
      MainActor.assumeIsolated {
        var byte: UInt8 = 0
        let read = Darwin.read(sink, &byte, 1)
        if read < 0 && (errno == EAGAIN || errno == EINTR) { return }
        self?.received(sink)
      }
    }
    source.setCancelHandler { close(sink) }
    source.resume()
  }

  private func received(_ sink: Int32) {
    guard let (connection, source) = inFlight.removeValue(forKey: sink) else { return }
    source.cancel()
    connection.close()
    if !held.isEmpty { handOver() }
  }

  private func retryLater() {
    guard !retrying else { return }
    retrying = true
    DispatchQueue.main.asyncAfter(deadline: .now() + visorExecServerDialRetrySeconds) {
      [weak self] in
      MainActor.assumeIsolated {
        guard let self else { return }
        self.retrying = false
        self.handOver()
      }
    }
  }

  @discardableResult
  private static func writeAll(_ descriptor: Int32, _ bytes: inout [UInt8]) -> Bool {
    var offset = 0
    while offset < bytes.count {
      let written = bytes[offset...].withUnsafeBytes { write(descriptor, $0.baseAddress, $0.count) }
      if written < 0 && errno == EINTR { continue }
      if written <= 0 { return false }
      offset += written
    }
    return true
  }

  private static func connectUnix(_ path: String) -> Int32 {
    let descriptor = socket(AF_UNIX, SOCK_STREAM, 0)
    guard descriptor >= 0 else { return -1 }
    var one: Int32 = 1
    setsockopt(descriptor, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
    _ = fcntl(descriptor, F_SETFD, FD_CLOEXEC)
    var address = sockaddr_un()
    address.sun_family = sa_family_t(AF_UNIX)
    let bytes = Array(path.utf8)
    guard bytes.count < MemoryLayout.size(ofValue: address.sun_path) else {
      close(descriptor)
      return -1
    }
    withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: bytes) }
    let connected = withUnsafePointer(to: &address) {
      $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
        connect(descriptor, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
      }
    }
    guard connected == 0 else {
      close(descriptor)
      return -1
    }
    return descriptor
  }

  private static func sendDescriptor(_ descriptor: Int32, over socketDescriptor: Int32, nonce: String)
    -> Int
  {
    var data = Array(nonce.utf8)
    let space = MemoryLayout<cmsghdr>.size + MemoryLayout<Int32>.size
    let control = UnsafeMutableRawPointer.allocate(byteCount: space + 8, alignment: 8)
    defer { control.deallocate() }
    memset(control, 0, space + 8)
    let header = control.assumingMemoryBound(to: cmsghdr.self)
    header.pointee.cmsg_len = socklen_t(space)
    header.pointee.cmsg_level = SOL_SOCKET
    header.pointee.cmsg_type = SCM_RIGHTS
    (control + MemoryLayout<cmsghdr>.size).storeBytes(of: descriptor, as: Int32.self)
    return data.withUnsafeMutableBytes { buffer -> Int in
      var vector = iovec(iov_base: buffer.baseAddress, iov_len: buffer.count)
      return withUnsafeMutablePointer(to: &vector) { vectorPointer -> Int in
        var message = msghdr(
          msg_name: nil, msg_namelen: 0, msg_iov: vectorPointer, msg_iovlen: 1,
          msg_control: control, msg_controllen: socklen_t(space), msg_flags: 0)
        return sendmsg(socketDescriptor, &message, 0)
      }
    }
  }
}
