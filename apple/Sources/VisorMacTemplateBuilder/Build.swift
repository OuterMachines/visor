import Darwin
import Foundation
import VisorAppleCore
@preconcurrency import Virtualization

private let guestDiskNeedsBytes: Int64 = 40_000_000_000
private let firstBootSeconds = 240
private let firstBootRounds = 3
private let settleReachableSeconds = 300.0
private let settleStopSeconds = 180.0
private let downloadReportSeconds = 2.0
private let downloadStallSeconds = 120.0
private let downloadLimitSeconds = 604_800.0
private let downloadAttempts = 5
private let downloadRetryNanoseconds: UInt64 = 5_000_000_000
private let parentWatchSeconds = 2.0
private let restoreImageFolder = "restore-image"
private let buildFolderRestoreImages = "ipsw"
nonisolated(unsafe) private var parentWatch: DispatchSourceTimer?
private let appleRestoreImageCatalog =
  "https://mesu.apple.com/assets/macos/com_apple_macOSIPSW/com_apple_macOSIPSW.xml"
private let guestToolsLimitSeconds = 3_600.0
private let guestToolsPollNanoseconds: UInt64 = 5_000_000_000
private let guestToolsScriptName = "guest-tools.sh"
private let guestToolsInstalled = "installed"
private let guestToolsStepPrefix = "step "

private func guestToolsCopy(_ names: VisorMacGuestNames) -> String {
  "\(names.stateFolder)/\(guestToolsScriptName)"
}

private func guestToolsStatusFile(_ names: VisorMacGuestNames) -> String {
  "\(names.stateFolder)/guest-tools.status"
}

private func guestToolsStart(_ names: VisorMacGuestNames) -> String {
  """
  /bin/cp \(names.bootFolder)/\(guestToolsScriptName) \(guestToolsCopy(names)) || exit 1
  /bin/sh \(guestToolsCopy(names)) \(guestToolsStatusFile(names)) > /dev/null 2>&1 < /dev/null &
  """
}

struct BuilderNeedsDisk: Error {
  let requiredBytes: Int64
  let availableBytes: Int64
}

private struct BuildState: Codable {
  var version: String
  var build: String
  var url: String
  var step: String
}

private func stateFile(_ root: URL) -> URL {
  root.appendingPathComponent("build-state.json")
}

private func loadState(_ root: URL) -> BuildState? {
  guard let data = try? Data(contentsOf: stateFile(root)) else { return nil }
  return try? JSONDecoder().decode(BuildState.self, from: data)
}

private func save(_ state: BuildState, _ root: URL) throws {
  try JSONEncoder().encode(state).write(to: stateFile(root), options: [.atomic])
}

private func availableBytes(at url: URL) throws -> Int64 {
  let values = try url.resourceValues(forKeys: [
    .volumeAvailableCapacityForImportantUsageKey, .volumeAvailableCapacityKey,
  ])
  let important = values.volumeAvailableCapacityForImportantUsage ?? 0
  let plain = Int64(values.volumeAvailableCapacity ?? 0)
  guard important > 0 || plain > 0 else {
    throw BuilderFailure(description: "This Mac's free disk space could not be read")
  }
  return max(important, plain)
}

private func requireDisk(_ requiredBytes: Int64, at url: URL) throws {
  let available = try availableBytes(at: url)
  if available < requiredBytes {
    throw BuilderNeedsDisk(requiredBytes: requiredBytes, availableBytes: available)
  }
}

private func versionString(_ version: OperatingSystemVersion) -> String {
  version.patchVersion == 0
    ? "\(version.majorVersion).\(version.minorVersion)"
    : "\(version.majorVersion).\(version.minorVersion).\(version.patchVersion)"
}

private final class RestoreImageResult: @unchecked Sendable {
  let image: VZMacOSRestoreImage
  init(_ image: VZMacOSRestoreImage) { self.image = image }
}

@MainActor
private func latestRestoreImage() async throws -> VZMacOSRestoreImage {
  let result: RestoreImageResult = try await withCheckedThrowingContinuation { continuation in
    VZMacOSRestoreImage.fetchLatestSupported { outcome in
      continuation.resume(with: outcome.map { RestoreImageResult($0) })
    }
  }
  return result.image
}

private func contentLength(of url: URL) async throws -> Int64 {
  var request = URLRequest(url: url)
  request.httpMethod = "HEAD"
  let (_, response) = try await URLSession.shared.data(for: request)
  if let http = response as? HTTPURLResponse, [403, 404, 410].contains(http.statusCode) {
    throw RestoreImageGone(status: http.statusCode)
  }
  guard
    let http = response as? HTTPURLResponse,
    (200..<300).contains(http.statusCode),
    http.expectedContentLength > 0
  else {
    throw BuilderFailure(description: "Apple's server did not give the restore image's size")
  }
  return http.expectedContentLength
}

private func fileSize(_ url: URL) -> Int64 {
  ((try? FileManager.default.attributesOfItem(atPath: url.path))?[.size] as? NSNumber)?
    .int64Value ?? 0
}

private func runTool(_ executable: String, _ arguments: [String]) throws -> String {
  let process = Process()
  process.executableURL = URL(fileURLWithPath: executable)
  process.arguments = arguments
  let output = Pipe()
  process.standardOutput = output
  process.standardError = output
  try process.run()
  let bytes = try output.fileHandleForReading.readToEnd() ?? Data()
  process.waitUntilExit()
  let text = String(decoding: bytes, as: UTF8.self)
  guard process.terminationStatus == 0 else {
    throw BuilderFailure(description: "\(executable) failed: \(text)")
  }
  return text
}

private func catalogSHA1(for url: String, in value: Any) -> String? {
  if let dictionary = value as? [String: Any] {
    if dictionary["FirmwareURL"] as? String == url,
      let digest = dictionary["FirmwareSHA1"] as? String
    {
      return digest
    }
    for child in dictionary.values {
      if let found = catalogSHA1(for: url, in: child) { return found }
    }
  } else if let array = value as? [Any] {
    for child in array {
      if let found = catalogSHA1(for: url, in: child) { return found }
    }
  }
  return nil
}

private func expectedSHA1(for url: String) async -> String? {
  guard
    let catalog = URL(string: appleRestoreImageCatalog),
    let (data, _) = try? await URLSession.shared.data(from: catalog),
    let plist = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil)
  else { return nil }
  return catalogSHA1(for: url, in: plist)
}

private func matchesCatalog(_ file: URL, url: String) async throws -> Bool {
  report(["event": "step", "step": "verify"])
  guard let expected = await expectedSHA1(for: url) else {
    report(["event": "hash_unavailable"])
    return true
  }
  let output = try runTool("/usr/bin/shasum", ["-a", "1", file.path])
  return output.split(separator: " ").first.map(String.init) == expected.lowercased()
}

private func verifyDownload(_ file: URL, url: String) async throws {
  guard try await matchesCatalog(file, url: url) else {
    try? FileManager.default.removeItem(at: file)
    throw BuilderFailure(
      description: "The downloaded restore image does not match Apple's catalog")
  }
}

private func keptRestoreImageMatches(_ file: URL, url: String) async throws -> Bool {
  guard FileManager.default.fileExists(atPath: file.path) else { return false }
  guard try await matchesCatalog(file, url: url) else {
    report(["event": "kept_image_mismatch"])
    try FileManager.default.removeItem(at: file)
    return false
  }
  report(["event": "kept_image_used", "bytes": fileSize(file)])
  return true
}

private func adoptBuildFolderRestoreImage(from root: URL, to file: URL) throws {
  let held = root.appendingPathComponent(buildFolderRestoreImages, isDirectory: true)
  for name in [file.lastPathComponent, file.appendingPathExtension("partial").lastPathComponent] {
    let source = held.appendingPathComponent(name)
    let target = file.deletingLastPathComponent().appendingPathComponent(name)
    if FileManager.default.fileExists(atPath: source.path),
      !FileManager.default.fileExists(atPath: target.path)
    {
      try FileManager.default.moveItem(at: source, to: target)
    }
  }
}

private func removeOtherRestoreImages(keeping file: URL) throws {
  let folder = file.deletingLastPathComponent()
  for name in try FileManager.default.contentsOfDirectory(atPath: folder.path)
  where name != file.lastPathComponent {
    try FileManager.default.removeItem(at: folder.appendingPathComponent(name))
    report(["event": "restore_image_removed", "name": name])
  }
}

private struct RestoreImageGone: Error {
  let status: Int
}

private final class RestoreImageTransfer: NSObject, URLSessionDataDelegate, @unchecked Sendable {
  private let output: FileHandle
  private let expected: Int64
  private var received: Int64
  private var lastReport = Date.distantPast
  private var failure: Error?
  var finished: CheckedContinuation<Void, Error>?

  init(output: FileHandle, received: Int64, expected: Int64) {
    self.output = output
    self.received = received
    self.expected = expected
  }

  func urlSession(
    _ session: URLSession,
    dataTask: URLSessionDataTask,
    didReceive response: URLResponse,
    completionHandler: @escaping @Sendable (URLSession.ResponseDisposition) -> Void
  ) {
    let status = (response as? HTTPURLResponse)?.statusCode ?? 0
    switch status {
    case 206:
      completionHandler(.allow)
    case 200:
      do {
        try output.truncate(atOffset: 0)
        received = 0
        completionHandler(.allow)
      } catch {
        failure = error
        completionHandler(.cancel)
      }
    case 403, 404, 410:
      failure = RestoreImageGone(status: status)
      completionHandler(.cancel)
    default:
      failure = BuilderFailure(description: "Apple's server answered \(status)")
      completionHandler(.cancel)
    }
  }

  func urlSession(
    _ session: URLSession,
    dataTask: URLSessionDataTask,
    didReceive data: Data
  ) {
    do {
      try output.write(contentsOf: data)
    } catch {
      failure = error
      dataTask.cancel()
      return
    }
    received += Int64(data.count)
    let now = Date()
    if now.timeIntervalSince(lastReport) >= downloadReportSeconds {
      lastReport = now
      report(["event": "download", "receivedBytes": received, "expectedBytes": expected])
    }
  }

  func urlSession(
    _ session: URLSession,
    task: URLSessionTask,
    didCompleteWithError error: Error?
  ) {
    if let cause = failure ?? error {
      finished?.resume(throwing: cause)
    } else {
      finished?.resume()
    }
    finished = nil
  }
}

private func transferRestoreImage(from url: URL, to partial: URL, expected: Int64) async throws {
  if !FileManager.default.fileExists(atPath: partial.path) {
    FileManager.default.createFile(atPath: partial.path, contents: nil)
  }
  let output = try FileHandle(forWritingTo: partial)
  defer { try? output.close() }
  let configuration = URLSessionConfiguration.ephemeral
  configuration.urlCache = nil
  configuration.timeoutIntervalForRequest = downloadStallSeconds
  configuration.timeoutIntervalForResource = downloadLimitSeconds
  var stalled = 0
  while fileSize(partial) < expected {
    let before = fileSize(partial)
    try output.seek(toOffset: UInt64(before))
    var request = URLRequest(url: url)
    if before > 0 {
      request.setValue("bytes=\(before)-", forHTTPHeaderField: "Range")
    }
    let transfer = RestoreImageTransfer(output: output, received: before, expected: expected)
    let session = URLSession(configuration: configuration, delegate: transfer, delegateQueue: nil)
    do {
      try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
        transfer.finished = continuation
        session.dataTask(with: request).resume()
      }
      session.finishTasksAndInvalidate()
    } catch let gone as RestoreImageGone {
      session.invalidateAndCancel()
      throw gone
    } catch {
      session.invalidateAndCancel()
      stalled = fileSize(partial) > before ? 0 : stalled + 1
      if stalled >= downloadAttempts {
        throw BuilderFailure(
          description: "The restore image could not be downloaded: \(error.localizedDescription)")
      }
      try await Task.sleep(nanoseconds: downloadRetryNanoseconds)
    }
  }
}

private func downloadRestoreImage(_ state: BuildState, to file: URL) async throws {
  guard let url = URL(string: state.url) else {
    throw BuilderFailure(description: "The restore image's address is not valid")
  }
  let directory = file.deletingLastPathComponent()
  try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
  let partial = file.appendingPathExtension("partial")
  let expected = try await contentLength(of: url)
  if fileSize(partial) > expected {
    try FileManager.default.removeItem(at: partial)
  }
  try requireDisk(expected - fileSize(partial) + guestDiskNeedsBytes, at: directory)
  report(["event": "step", "step": "download"])
  try await transferRestoreImage(from: url, to: partial, expected: expected)
  try await verifyDownload(partial, url: state.url)
  try FileManager.default.moveItem(at: partial, to: file)
}

private func replaceWithClone(from source: URL, to target: URL) throws {
  try? FileManager.default.removeItem(at: target)
  try FileManager.default.copyItem(at: source, to: target)
}

@MainActor
private func guestHasFinishedFirstBoot(_ template: MacTemplate) throws -> Bool {
  let image = VisorMacDiskImage(diskPath: template.disk.path)
  _ = try image.attach()
  defer { image.detach() }
  let (device, mountPoint) = try image.mountDataVolume()
  defer { _ = try? image.run("/usr/sbin/diskutil", ["unmount", device]) }
  return FileManager.default.fileExists(
    atPath: mountPoint.appendingPathComponent(
      "Library/Application Support/com.apple.TCC/TCC.db"
    ).path)
}

private struct SettleGuest {
  let relaySocketPath: String
  let fence: MacTemplateFence
}

@MainActor
private func runInGuest(
  _ guest: SettleGuest,
  commandId: String,
  script: String
) async throws -> String {
  let response = try await exchangeThroughRelay(
    guest.relaySocketPath,
    frame: [
      "protocol": "visor.exec.v1", "commandId": commandId, "leaseId": guest.fence.leaseId,
      "epoch": guest.fence.epoch, "argv": ["/bin/sh", "-c", script], "timeoutMs": 30_000,
      "maxOutputBytes": 4_096,
    ],
    timeoutSeconds: 60
  )
  guard
    let fields = try JSONSerialization.jsonObject(with: response) as? [String: Any],
    fields["disposition"] as? String == "completed",
    fields["exitCode"] as? Int == 0,
    let encoded = fields["stdout"] as? String,
    let stdout = Data(base64Encoded: encoded)
  else {
    throw BuilderFailure(description: "The guest's exec server refused a command")
  }
  return String(decoding: stdout, as: UTF8.self)
}

@MainActor
private func installGuestTools(
  _ machine: VZVirtualMachine,
  guest: SettleGuest,
  names: VisorMacGuestNames
) async throws {
  _ = try await runInGuest(
    guest, commandId: "guest-tools-start", script: guestToolsStart(names))
  let deadline = Date().addingTimeInterval(guestToolsLimitSeconds)
  var round = 0
  var lastStep = ""
  while Date() < deadline {
    guard machine.state == .running else {
      throw BuilderFailure(description: "The guest stopped while it installed its tools")
    }
    try await Task.sleep(nanoseconds: guestToolsPollNanoseconds)
    round += 1
    let answer = try? await runInGuest(
      guest,
      commandId: "guest-tools-\(round)",
      script: "/usr/bin/tail -n 1 \(guestToolsStatusFile(names)) 2>/dev/null || true"
    )
    let status = (answer ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
    if status == guestToolsInstalled { return }
    if status.hasPrefix(guestToolsStepPrefix) {
      if status != lastStep {
        lastStep = status
        report(["event": "step", "step": String(status.dropFirst(guestToolsStepPrefix.count))])
      }
    } else if !status.isEmpty {
      throw BuilderFailure(description: status)
    }
  }
  throw BuilderFailure(description: "The VM's tools did not finish installing within an hour")
}

@MainActor
private func admitSettle(_ machine: VZVirtualMachine, dial: MacTemplateDialInput) async throws
  -> SettleGuest
{
  let fence = try await awaitFence(within: settleReachableSeconds)
  guard machine.state == .running else {
    throw BuilderFailure(description: "The guest stopped before its exec server answered")
  }
  let admitted = try await exchangeThroughRelay(
    dial.relaySocketPath,
    frame: [
      "protocol": "visor.command.v1", "commandId": "settle-admit", "action": "admit",
      "leaseId": fence.leaseId, "epoch": fence.epoch,
      "hostTimeUnixMs": Int(Date().timeIntervalSince1970 * 1000),
    ],
    timeoutSeconds: 60
  )
  guard
    let fields = try JSONSerialization.jsonObject(with: admitted) as? [String: Any],
    fields["disposition"] as? String == "accepted"
  else {
    throw BuilderFailure(description: "The guest's exec server did not admit the template build")
  }
  return SettleGuest(relaySocketPath: dial.relaySocketPath, fence: fence)
}

@MainActor
private func settle(
  _ template: MacTemplate,
  cpuCount: Int,
  memoryBytes: UInt64,
  guestTools: URL,
  attachedDisk: URL
) async throws {
  if !FileManager.default.fileExists(atPath: template.machineIdentifier.path) {
    try VZMacMachineIdentifier().dataRepresentation.write(to: template.machineIdentifier)
  }
  let dial = try await readDialInput()
  let configuration = try template.configuration(
    cpuCount: cpuCount,
    memoryBytes: memoryBytes,
    auxiliary: VZMacAuxiliaryStorage(url: template.auxiliaryStorage),
    bootScope: "g1-template",
    networked: true,
    attachedDisk: attachedDisk,
    dialPort: dial.dial.port
  )
  try replaceWithClone(
    from: guestTools,
    to: template.root
      .appendingPathComponent("boot", isDirectory: true)
      .appendingPathComponent(guestToolsScriptName)
  )
  let machine = VZVirtualMachine(configuration: configuration)
  let listener = VisorExecServerDialListener(dial: dial.dial)
  listener.attach(to: machine)
  try await machine.start()
  report(["event": "guest_dialing"])
  do {
    let guest = try await admitSettle(machine, dial: dial)
    try await installGuestTools(machine, guest: guest, names: template.names)
    _ = try await runInGuest(
      guest,
      commandId: "settle-shutdown",
      script:
        "rm -f \(guestToolsStatusFile(template.names)) \(guestToolsCopy(template.names)); (sleep 1; /sbin/shutdown -h now) >/dev/null 2>&1 &"
    )
  } catch {
    try? await stop(machine)
    throw error
  }
  let stopDeadline = Date().addingTimeInterval(settleStopSeconds)
  while machine.state == .running, Date() < stopDeadline {
    try await Task.sleep(nanoseconds: 500_000_000)
  }
  guard machine.state != .running else {
    try await stop(machine)
    throw BuilderFailure(description: "The guest did not shut down after settling")
  }
  withExtendedLifetime(listener) {}
}

private func endWhenParentEnds() {
  let parent = getppid()
  let timer = DispatchSource.makeTimerSource(queue: .global())
  timer.schedule(deadline: .now() + parentWatchSeconds, repeating: parentWatchSeconds)
  timer.setEventHandler {
    if getppid() != parent { exit(EXIT_FAILURE) }
  }
  timer.resume()
  parentWatch = timer
}

@MainActor
func buildTemplate(arguments: [String]) async throws {
  endWhenParentEnds()
  let root = URL(fileURLWithPath: try option("root", in: arguments), isDirectory: true)
  let cpuCount = try intOption("cpu", in: arguments)
  let memoryBytes = UInt64(try intOption("memory-bytes", in: arguments))
  let diskBytes = try intOption("disk-bytes", in: arguments)
  let attachedDisk = URL(fileURLWithPath: try option("attached-disk", in: arguments))
  let port = try intOption("exec-port", in: arguments)
  let frameBytes = try intOption("max-frame-bytes", in: arguments)
  let guestTools = URL(fileURLWithPath: try option("guest-tools-script", in: arguments))
  let providedIpsw = try optionalOption("ipsw", in: arguments).map { URL(fileURLWithPath: $0) }
  let names = try guestNames(in: arguments)
  try FileManager.default.createDirectory(
    at: root, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
  let template = MacTemplate(root: root, names: names)
  var state: BuildState
  if let saved = loadState(root) {
    if let providedIpsw, saved.url != providedIpsw.absoluteString {
      throw BuilderFailure(
        description:
          "An unfinished macOS image build from \(saved.url) is in \(root.path); remove it to build from \(providedIpsw.path)."
      )
    }
    state = saved
  } else if let providedIpsw {
    report(["event": "step", "step": "find_image"])
    let image = try await loadRestoreImage(providedIpsw)
    guard image.mostFeaturefulSupportedConfiguration != nil else {
      throw BuilderFailure(description: "This Mac cannot run the restore image's macOS")
    }
    state = BuildState(
      version: versionString(image.operatingSystemVersion),
      build: image.buildVersion,
      url: providedIpsw.absoluteString,
      step: "install"
    )
    try save(state, root)
  } else {
    report(["event": "step", "step": "find_image"])
    let image = try await latestRestoreImage()
    state = BuildState(
      version: versionString(image.operatingSystemVersion),
      build: image.buildVersion,
      url: image.url.absoluteString,
      step: "download"
    )
    try save(state, root)
  }
  report(["event": "image", "version": state.version, "build": state.build])
  let restoreImages = root.deletingLastPathComponent()
    .appendingPathComponent(restoreImageFolder, isDirectory: true)
  try FileManager.default.createDirectory(
    at: restoreImages, withIntermediateDirectories: true,
    attributes: [.posixPermissions: 0o700])
  let savedLocalIpsw = URL(string: state.url).flatMap { $0.isFileURL ? $0 : nil }
  let localIpsw = providedIpsw ?? savedLocalIpsw
  let ipsw = localIpsw ?? restoreImages.appendingPathComponent("\(state.build).ipsw")
  if localIpsw == nil {
    try adoptBuildFolderRestoreImage(from: root, to: ipsw)
  }
  let firstBootDisk = root.appendingPathComponent("first-boot-base.img")
  let firstBootAuxiliary = root.appendingPathComponent("first-boot-aux.img")
  if state.step == "download" {
    if localIpsw == nil {
      if !(try await keptRestoreImageMatches(ipsw, url: state.url)) {
        do {
          try await downloadRestoreImage(state, to: ipsw)
        } catch let gone as RestoreImageGone {
          try FileManager.default.removeItem(at: stateFile(root))
          try? FileManager.default.removeItem(at: ipsw.appendingPathExtension("partial"))
          throw BuilderFailure(
            description:
              "Apple no longer offers macOS \(state.version) (\(gone.status)). Try again to use the newest one."
          )
        }
      }
      try removeOtherRestoreImages(keeping: ipsw)
    }
    state.step = "install"
    try save(state, root)
  }
  if state.step == "install" {
    try requireDisk(guestDiskNeedsBytes, at: root)
    report(["event": "step", "step": "install"])
    for file in [template.disk, template.auxiliaryStorage] {
      try? FileManager.default.removeItem(at: file)
    }
    try await installGuest(
      template: template,
      ipsw: ipsw,
      diskBytes: diskBytes,
      cpuCount: cpuCount,
      memoryBytes: memoryBytes
    )
    state.step = "first_boot"
    try save(state, root)
  }
  if state.step == "first_boot" {
    report(["event": "step", "step": "first_boot"])
    var finished = false
    for _ in 0..<firstBootRounds where !finished {
      try await bootOnce(
        template: template,
        cpuCount: cpuCount,
        memoryBytes: memoryBytes,
        seconds: firstBootSeconds
      )
      finished = try guestHasFinishedFirstBoot(template)
    }
    guard finished else {
      throw BuilderFailure(description: "macOS did not finish its first boot in time")
    }
    try replaceWithClone(from: template.disk, to: firstBootDisk)
    try replaceWithClone(from: template.auxiliaryStorage, to: firstBootAuxiliary)
    state.step = "patch"
    try save(state, root)
  }
  if state.step == "patch" {
    report(["event": "step", "step": "patch"])
    try replaceWithClone(from: firstBootDisk, to: template.disk)
    try replaceWithClone(from: firstBootAuxiliary, to: template.auxiliaryStorage)
    try patchGuestDisk(
      root: root,
      names: names,
      port: port,
      maximumFrameBytes: frameBytes,
      release: VisorMacGuestRelease(version: state.version, build: state.build)
    )
    state.step = "settle"
    try save(state, root)
  }
  if state.step == "settle" {
    report(["event": "step", "step": "settle"])
    do {
      try await settle(
        template,
        cpuCount: cpuCount,
        memoryBytes: memoryBytes,
        guestTools: guestTools,
        attachedDisk: attachedDisk
      )
    } catch {
      state.step = "patch"
      try save(state, root)
      throw error
    }
    state.step = "built"
    try save(state, root)
  }
  report(["event": "built", "version": state.version, "build": state.build])
}
