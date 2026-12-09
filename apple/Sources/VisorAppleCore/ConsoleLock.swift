import Darwin
import Foundation
import IOKit
import Security
import Virtualization

private let visorErrorChainLimit = 16

func visorRestoreRefusedWhileLocked(_ error: any Error) -> Bool {
  let nsError = error as NSError
  if visorErrorChain(nsError).contains(where: visorKeybagRefusal) {
    return true
  }
  return nsError.domain == VZErrorDomain && nsError.code == VZError.Code.restore.rawValue
    && visorConsoleSessionLocked()
}

private func visorKeybagRefusal(_ error: NSError) -> Bool {
  (error.domain == NSOSStatusErrorDomain && error.code == Int(errSecInteractionNotAllowed))
    || error.code == Int(kIOReturnNotPermitted)
}

private func visorErrorChain(_ error: NSError) -> [NSError] {
  var found = [error]
  var pending = error.underlyingErrors.map { $0 as NSError }
  while !pending.isEmpty, found.count < visorErrorChainLimit {
    let next = pending.removeFirst()
    found.append(next)
    pending.append(contentsOf: next.underlyingErrors.map { $0 as NSError })
  }
  return found
}

func visorConsoleSessionLocked() -> Bool {
  let root = IORegistryGetRootEntry(kIOMainPortDefault)
  defer { IOObjectRelease(root) }
  guard
    let sessions = IORegistryEntryCreateCFProperty(
      root, "IOConsoleUsers" as CFString, kCFAllocatorDefault, 0
    )?.takeRetainedValue() as? [[String: Any]]
  else { return false }
  let own = sessions.filter {
    ($0["kCGSSessionUserIDKey"] as? NSNumber)?.uint32Value == getuid()
  }
  return !own.contains {
    ($0["kCGSSessionOnConsoleKey"] as? Bool) == true
      && ($0["CGSSessionScreenIsLocked"] as? Bool) != true
  }
}
