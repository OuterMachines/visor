import Foundation

private let guestNamesOption = "guest-names"
private let desktopRunnerSuffix = "-runner"

struct VisorMacGuestNames: Decodable, Equatable {
  let kernelArgumentPrefix: String
  let bootShareTag: String
  let programFolder: String
  let stateFolder: String
  let attachedRoot: String
  let attachedVolumeName: String
  let attachedAgentPath: String
  let ownedMarker: String
  let agentLabel: String
  let agentLog: String
  let desktopRunnerName: String
  let attachedDiskMissingMessage: String

  static let visor = VisorMacGuestNames(
    kernelArgumentPrefix: "visor",
    bootShareTag: "visor-boot",
    programFolder: "/usr/local/libexec/visor",
    stateFolder: "/private/var/lib/visor",
    attachedRoot: "/usr/local/lib/visor/attached",
    attachedVolumeName: "VisorAttached",
    attachedAgentPath: "agent/visor-agent",
    ownedMarker: "/private/var/db/.visor-guest-owned",
    agentLabel: "visor.agent",
    agentLog: "/private/var/log/visor-agent.log",
    desktopRunnerName: "visor-desktop-runner",
    attachedDiskMissingMessage:
      "visor: this VM has no read-only attached disk, so its agent cannot start"
  )

  var bootFolder: String { "/private/var/run/\(bootShareTag)" }
  var attachedFolder: String { (attachedRoot as NSString).deletingLastPathComponent }
  var agentPath: String { "\(attachedRoot)/\(attachedAgentPath)" }
  var agentLauncher: String { "\(programFolder)/start-exec-server" }
  var agentStatePath: String { "\(stateFolder)/exec-fence.json" }
  var agentDaemon: String { "/Library/LaunchDaemons/\(agentLabel).plist" }
  var desktopRunnerPath: String { "\(programFolder)/\(desktopRunnerName)" }

  func validated() -> Bool {
    Self.matches(kernelArgumentPrefix, "^[a-z][a-z0-9_-]{0,31}$")
      && Self.matches(bootShareTag, "^[a-z0-9][a-z0-9._-]{0,31}$")
      && [programFolder, stateFolder, attachedRoot, ownedMarker, agentLog].allSatisfy(
        Self.isAbsoluteGuestPath)
      && attachedFolder != "/"
      && Self.isRelativeGuestPath(attachedAgentPath)
      && Self.matches(attachedVolumeName, "^[A-Za-z0-9][A-Za-z0-9_-]{0,26}$")
      && Self.matches(agentLabel, "^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
      && Self.matches(desktopRunnerName, "^[a-z0-9][a-z0-9._-]{0,56}-runner$")
      && Self.matches(attachedDiskMissingMessage, "^[A-Za-z0-9][A-Za-z0-9 .,:;'()-]{0,199}$")
  }

  private static func isAbsoluteGuestPath(_ value: String) -> Bool {
    value.hasPrefix("/") && isRelativeGuestPath(String(value.dropFirst()))
  }

  private static func isRelativeGuestPath(_ value: String) -> Bool {
    let parts = value.split(separator: "/", omittingEmptySubsequences: false)
    return (1...16).contains(parts.count)
      && parts.allSatisfy { part in
        part != "." && part != ".." && matches(String(part), "^[A-Za-z0-9._-]{1,64}$")
      }
  }

  private static func matches(_ value: String, _ pattern: String) -> Bool {
    value.range(of: pattern, options: .regularExpression) == value.startIndex..<value.endIndex
  }
}

func guestNames(in arguments: [String]) throws -> VisorMacGuestNames {
  guard let index = arguments.firstIndex(of: "--\(guestNamesOption)") else { return .visor }
  guard
    index + 1 < arguments.count,
    let names = try? JSONDecoder().decode(
      VisorMacGuestNames.self, from: Data(arguments[index + 1].utf8)),
    names.validated()
  else {
    throw BuilderFailure(
      description: "--\(guestNamesOption) must be the guest's names as JSON, each one valid")
  }
  return names
}

func desktopRunnerSocketStem(runnerName: String) -> String {
  runnerName.hasSuffix(desktopRunnerSuffix)
    ? String(runnerName.dropLast(desktopRunnerSuffix.count)) : runnerName
}
