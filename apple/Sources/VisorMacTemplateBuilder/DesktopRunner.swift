import Darwin
import Foundation

private let desktopRunnerSocketFolder = "/private/tmp"
private let desktopRunnerCommand = "desktop-runner"
private let desktopRunnerRequestLimit = 65_536
private let screenCaptureApprovedUntil: TimeInterval = 4_891_363_200
private let screenCapturePrivacyHintSeconds = 2_592_000

private struct DesktopRunnerRequest: Decodable {
  let argv: [String]
}

private struct DesktopRunnerReply: Encodable {
  var pid: Int32?
  var error: String?
}

private enum SpawnOutcome {
  case started(pid_t)
  case refused(String)
}

private func spawn(_ arguments: [String], waitForExit: Bool) -> SpawnOutcome {
  var actions: posix_spawn_file_actions_t?
  posix_spawn_file_actions_init(&actions)
  defer { posix_spawn_file_actions_destroy(&actions) }
  posix_spawn_file_actions_addopen(&actions, 0, "/dev/null", O_RDONLY, 0)
  posix_spawn_file_actions_addopen(&actions, 1, "/dev/null", O_WRONLY, 0)
  posix_spawn_file_actions_addopen(&actions, 2, "/dev/null", O_WRONLY, 0)
  var attributes: posix_spawnattr_t?
  posix_spawnattr_init(&attributes)
  defer { posix_spawnattr_destroy(&attributes) }
  posix_spawnattr_setflags(&attributes, Int16(POSIX_SPAWN_SETSID))
  let strings = arguments.map { strdup($0) }
  defer { strings.forEach { free($0) } }
  var vector = strings + [nil]
  var pid: pid_t = 0
  let spawned = posix_spawn(&pid, arguments[0], &actions, &attributes, &vector, environ)
  guard spawned == 0 else {
    return .refused("\(arguments[0]) could not be started: \(String(cString: strerror(spawned)))")
  }
  if waitForExit {
    var status: Int32 = 0
    waitpid(pid, &status, 0)
  } else {
    let started = pid
    Thread.detachNewThread {
      var status: Int32 = 0
      waitpid(started, &status, 0)
    }
  }
  return .started(pid)
}

private func approveScreenCapture(runnerPath: String) {
  let containers = FileManager.default.homeDirectoryForCurrentUser
    .appendingPathComponent("Library/Group Containers/group.com.apple.replayd")
  let approvals = containers.appendingPathComponent("ScreenCaptureApprovals.plist")
  let existing =
    (try? Data(contentsOf: approvals)).flatMap {
      try? PropertyListSerialization.propertyList(from: $0, format: nil) as? [String: Any]
    } ?? [:]
  let until = Date(timeIntervalSince1970: screenCaptureApprovedUntil)
  if let entry = existing[runnerPath] as? [String: Any],
    let alerted = entry["kScreenCaptureApprovalLastAlerted"] as? Date, alerted >= until
  {
    return
  }
  var updated = existing
  updated[runnerPath] = [
    "kScreenCaptureAlertableUsageCount": 1,
    "kScreenCaptureApprovalLastAlerted": until,
    "kScreenCaptureApprovalLastUsed": Date(),
    "kScreenCapturePrivacyHintDate": until,
    "kScreenCapturePrivacyHintPolicy": screenCapturePrivacyHintSeconds,
  ] as [String: Any]
  guard
    (try? FileManager.default.createDirectory(
      at: containers, withIntermediateDirectories: true)) != nil,
    let data = try? PropertyListSerialization.data(
      fromPropertyList: updated, format: .binary, options: 0),
    (try? data.write(to: approvals, options: .atomic)) != nil
  else { return }
  _ = spawn(["/usr/bin/killall", "replayd"], waitForExit: true)
}

private func reply(_ client: Int32, _ answer: DesktopRunnerReply) {
  guard var data = try? JSONEncoder().encode(answer) else { return }
  data.append(0x0a)
  _ = data.withUnsafeBytes { write(client, $0.baseAddress, $0.count) }
}

private func readRequest(_ client: Int32) -> DesktopRunnerRequest? {
  var received = Data()
  var buffer = [UInt8](repeating: 0, count: 4096)
  while received.count < desktopRunnerRequestLimit, !received.contains(0x0a) {
    let count = read(client, &buffer, buffer.count)
    guard count > 0 else { break }
    received.append(contentsOf: buffer[0..<count])
  }
  guard let end = received.firstIndex(of: 0x0a) else { return nil }
  return try? JSONDecoder().decode(DesktopRunnerRequest.self, from: received[..<end])
}

private func handle(_ client: Int32) {
  defer { close(client) }
  guard let request = readRequest(client), let program = request.argv.first,
    program.hasPrefix("/")
  else {
    reply(client, DesktopRunnerReply(error: "A request names an absolute program and its arguments."))
    return
  }
  switch spawn(request.argv, waitForExit: false) {
  case .started(let pid): reply(client, DesktopRunnerReply(pid: pid))
  case .refused(let message): reply(client, DesktopRunnerReply(error: message))
  }
}

func serveDesktopRunner() throws -> Never {
  signal(SIGPIPE, SIG_IGN)
  guard let runner = Bundle.main.executableURL else {
    throw VisorMacPatchError.unexpected("The desktop runner cannot find its own executable")
  }
  approveScreenCapture(runnerPath: runner.path)
  let stem = desktopRunnerSocketStem(runnerName: runner.lastPathComponent)
  let socketPath = "\(desktopRunnerSocketFolder)/\(stem)-\(getuid()).sock"
  unlink(socketPath)
  let listener = socket(AF_UNIX, SOCK_STREAM, 0)
  guard listener >= 0 else {
    throw VisorMacPatchError.unexpected("The desktop runner could not open a socket")
  }
  var address = sockaddr_un()
  address.sun_family = sa_family_t(AF_UNIX)
  let path = Array(socketPath.utf8CString)
  withUnsafeMutableBytes(of: &address.sun_path) { target in
    path.withUnsafeBytes { source in
      target.copyMemory(from: UnsafeRawBufferPointer(rebasing: source.prefix(target.count)))
    }
  }
  let bound = withUnsafePointer(to: &address) {
    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
      bind(listener, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
    }
  }
  guard bound == 0, chmod(socketPath, 0o600) == 0,
    listen(listener, 16) == 0
  else {
    throw VisorMacPatchError.unexpected(
      "The desktop runner could not listen on \(socketPath)")
  }
  while true {
    let client = accept(listener, nil, nil)
    guard client >= 0 else { continue }
    Thread.detachNewThread { handle(client) }
  }
}

func isDesktopRunnerCommand(_ arguments: [String]) -> Bool {
  arguments.first == desktopRunnerCommand
}
