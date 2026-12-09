import Darwin
import Foundation

public enum VisorBrokerControlError: Error, Sendable {
  case folderNotOwnerOnly
  case pathTaken
  case pathTooLong
  case socketFailed
}

public let visorBrokerControlWindowSeconds: UInt64 = 15 * 60
public let visorBrokerControlFirstConnectionSeconds: UInt64 = 60

public final class VisorBrokerControlListener: @unchecked Sendable {
  private let descriptor: Int32
  private let path: String

  public init(path: String) throws {
    let folder = (path as NSString).deletingLastPathComponent
    var folderInfo = stat()
    guard lstat(folder, &folderInfo) == 0,
      (folderInfo.st_mode & S_IFMT) == S_IFDIR,
      folderInfo.st_uid == getuid(),
      (folderInfo.st_mode & 0o077) == 0
    else { throw VisorBrokerControlError.folderNotOwnerOnly }
    var existing = stat()
    if lstat(path, &existing) == 0 {
      guard (existing.st_mode & S_IFMT) == S_IFSOCK, existing.st_uid == getuid() else {
        throw VisorBrokerControlError.pathTaken
      }
      unlink(path)
    }
    var address = sockaddr_un()
    address.sun_family = sa_family_t(AF_UNIX)
    let bytes = Array(path.utf8)
    guard bytes.count < MemoryLayout.size(ofValue: address.sun_path) else {
      throw VisorBrokerControlError.pathTooLong
    }
    withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: bytes) }
    let descriptor = socket(AF_UNIX, SOCK_STREAM, 0)
    guard descriptor >= 0 else { throw VisorBrokerControlError.socketFailed }
    _ = fcntl(descriptor, F_SETFD, FD_CLOEXEC)
    let bound = withUnsafePointer(to: &address) {
      $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
        bind(descriptor, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
      }
    }
    guard bound == 0, chmod(path, 0o600) == 0, listen(descriptor, 4) == 0 else {
      close(descriptor)
      unlink(path)
      throw VisorBrokerControlError.socketFailed
    }
    self.descriptor = descriptor
    self.path = path
  }

  public func accept(timeoutMs: Int32) -> Int32? {
    var ready = pollfd(fd: descriptor, events: Int16(POLLIN), revents: 0)
    guard poll(&ready, 1, timeoutMs) > 0 else { return nil }
    let connection = Darwin.accept(descriptor, nil, nil)
    guard connection >= 0 else { return nil }
    var peerUser: uid_t = 0
    var peerGroup: gid_t = 0
    guard getpeereid(connection, &peerUser, &peerGroup) == 0, peerUser == getuid() else {
      close(connection)
      return nil
    }
    var one: Int32 = 1
    setsockopt(connection, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
    _ = fcntl(connection, F_SETFD, FD_CLOEXEC)
    return connection
  }

  public func remove() {
    close(descriptor)
    unlink(path)
  }
}
