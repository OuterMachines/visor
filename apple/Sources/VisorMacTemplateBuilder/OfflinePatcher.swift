import CryptoKit
import Darwin
import Foundation

struct VisorMacGuestUser {
  let username: String
  let realName: String
  let password: String
  let uid: String
  let gid: String

  var homeDirectory: String { "Users/\(username)" }
}

struct VisorMacGuestRelease {
  let version: String
  let build: String

  func versionStamp() throws -> Int {
    let parts = version.split(separator: ".").map { Int($0) }
    guard (2...3).contains(parts.count), let major = parts[0], let minor = parts[1],
      let patch = parts.count == 3 ? parts[2] : 0
    else {
      throw VisorMacPatchError.unexpected(
        "The guest version \(version) is not major.minor or major.minor.patch")
    }
    return major << 24 | minor << 16 | patch << 8
  }

  func buildStamp() throws -> Int {
    guard
      let match = build.wholeMatch(of: /([0-9]+)([A-Z])([0-9]+)([a-z]?)/),
      let major = Int(match.1),
      let train = match.2.first?.asciiValue,
      let number = Int(match.3)
    else {
      throw VisorMacPatchError.unexpected(
        "The guest build \(build) is not a macOS build number")
    }
    let suffix = match.4.first?.asciiValue.map { Int($0) - 96 } ?? 0
    return major << 21 | (Int(train) - 65) << 16 | number << 5 | suffix
  }
}

private let visorMacSetupAssistantPanes = [
  "Accessibility",
  "ActivationLock",
  "AppStore",
  "AppearanceSetup",
  "ApplePaySetup",
  "AvatarSetup",
  "CloudSetup",
  "Intelligence",
  "LockdownMode",
  "Privacy",
  "ScreenTime",
  "SiriSetup",
  "SyncSetup",
  "SyncSetup2",
  "TermsOfAddress",
  "TouchIDSetup",
  "TrueToneSetup",
  "WalletSetup",
  "iCloudLoginForStorageServices",
]

enum VisorMacPatchError: Error, CustomStringConvertible {
  case commandFailed(String, String)
  case unexpected(String)

  var description: String {
    switch self {
    case .commandFailed(let command, let output): "\(command) failed: \(output)"
    case .unexpected(let message): message
    }
  }
}

struct VisorMacExecServerInstall {
  let port: Int
  let maximumFrameBytes: Int
  let guestUser: String
  let guestUID: String
  let guestGID: String
}

final class VisorMacDiskImage {
  let diskPath: String
  private(set) var wholeDisk: String?

  init(diskPath: String) {
    self.diskPath = diskPath
  }

  @discardableResult
  func run(_ executable: String, _ arguments: [String]) throws -> String {
    let process = Process()
    process.executableURL = URL(fileURLWithPath: executable)
    process.arguments = arguments
    let output = Pipe()
    process.standardOutput = output
    process.standardError = output
    try process.run()
    let combined = try output.fileHandleForReading.readToEnd() ?? Data()
    process.waitUntilExit()
    let text = String(decoding: combined, as: UTF8.self)
    guard process.terminationStatus == 0 else {
      throw VisorMacPatchError.commandFailed(
        "\(executable) \(arguments.joined(separator: " "))", text)
    }
    return text
  }

  func runPlist(_ executable: String, _ arguments: [String]) throws -> [String: Any] {
    guard
      let plist = try PropertyListSerialization.propertyList(
        from: Data(try run(executable, arguments).utf8), options: [], format: nil)
        as? [String: Any]
    else {
      throw VisorMacPatchError.unexpected(
        "\(executable) did not return a property list")
    }
    return plist
  }

  func attach() throws -> String {
    let output = try run("/usr/bin/hdiutil", ["attach", "-readwrite", "-nomount", diskPath])
    for line in output.split(separator: "\n") {
      let fields = line.split(whereSeparator: { $0 == " " || $0 == "\t" })
      if fields.count >= 2, fields[1] == "GUID_partition_scheme" {
        let disk = fields[0].replacingOccurrences(of: "/dev/", with: "")
        wholeDisk = disk
        return disk
      }
    }
    throw VisorMacPatchError.unexpected(
      "hdiutil attach did not name the attached disk")
  }

  func detach() {
    guard let wholeDisk else { return }
    let device = "/dev/\(wholeDisk)"
    for _ in 0..<3 {
      if (try? run("/usr/bin/hdiutil", ["detach", device])) != nil {
        self.wholeDisk = nil
        return
      }
      Thread.sleep(forTimeInterval: 0.5)
    }
    _ = try? run("/usr/bin/hdiutil", ["detach", "-force", device])
    self.wholeDisk = nil
  }

  func mountDataVolume() throws -> (device: String, mountPoint: URL) {
    guard let wholeDisk else {
      throw VisorMacPatchError.unexpected("The disk image is not attached")
    }
    let main = try runPlist("/usr/sbin/diskutil", ["info", "-plist", "\(wholeDisk)s2"])
    guard let container = main["APFSContainerReference"] as? String else {
      throw VisorMacPatchError.unexpected(
        "\(wholeDisk)s2 is not an APFS physical store")
    }
    let listing = try runPlist("/usr/sbin/diskutil", ["apfs", "list", "-plist", container])
    let volumes = (listing["Containers"] as? [[String: Any]] ?? [])
      .flatMap { $0["Volumes"] as? [[String: Any]] ?? [] }
    guard
      let device = volumes.first(where: {
        ($0["Roles"] as? [String] ?? []).contains("Data")
      })?["DeviceIdentifier"] as? String
    else {
      throw VisorMacPatchError.unexpected("The guest disk has no APFS Data volume")
    }
    try run("/usr/sbin/diskutil", ["mount", device])
    let info = try runPlist("/usr/sbin/diskutil", ["info", "-plist", device])
    guard let mountPoint = info["MountPoint"] as? String, !mountPoint.isEmpty else {
      throw VisorMacPatchError.unexpected("The guest Data volume did not mount")
    }
    return (device, URL(fileURLWithPath: mountPoint, isDirectory: true))
  }
}

struct VisorMacOfflinePatcher {
  private let fileManager = FileManager.default
  let mountPoint: URL
  let names: VisorMacGuestNames

  private func path(_ relative: String) -> URL {
    relative.split(separator: "/").reduce(mountPoint) { url, component in
      url.appendingPathComponent(String(component))
    }
  }

  func patchGuest(
    user: VisorMacGuestUser,
    release: VisorMacGuestRelease
  ) throws {
    try ensureDirectoryExecutable(path("private/var/db/dslocal/nodes/Default"))
    try ensureDirectoryExecutable(path("private/var/db/dslocal/nodes/Default/users"))
    let uuid = try createOrUpdateUser(user)
    try addUserToGroups(user, uuid: uuid)
    try createHomeAndPreferences(user)
    try markSetupAssistantComplete(user, release: release)
    try configureAutologin(user)
    try configurePowerAndLock()
  }

  private func adoptRootOwnedFile(as target: URL) throws {
    try createDirectory(target.deletingLastPathComponent(), mode: 0o755)
    let donors = ["private/etc/csh.logout", "private/etc/csh.login", "private/etc/csh.cshrc"]
    guard let donor = donors.map(path).first(where: { fileManager.fileExists(atPath: $0.path) })
    else {
      throw VisorMacPatchError.unexpected(
        "The guest has no root-owned file left to become its LaunchDaemon")
    }
    try fileManager.moveItem(at: donor, to: target)
  }

  func installExecServer(_ install: VisorMacExecServerInstall) throws {
    try createDirectory(path("usr/local/sbin"), mode: 0o755)
    try createDirectory(path(String(names.programFolder.dropFirst())), mode: 0o755)
    try createDirectory(path(String(names.attachedRoot.dropFirst())), mode: 0o755)
    try createDirectory(path(String(names.stateFolder.dropFirst())), mode: 0o700)
    try createDirectory(path("workspace"), mode: 0o755)
    let launcher = [
      "#!/bin/sh",
      "export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
      "export LANG=en_US.UTF-8",
      "export HOME=/var/root",
      "boot=\(names.bootFolder)",
      "attached=\(names.attachedRoot)",
      "server=\(names.agentPath)",
      "mkdir -p \(names.stateFolder) \"$boot\" \"$attached\"",
      "chmod 0700 \(names.stateFolder)",
      "if [ ! -e \(names.ownedMarker) ]; then",
      "  chown root:wheel \(names.agentLauncher) /private/etc/synthetic.conf /private/etc/fstab /private/etc/kcpassword /private/var/db/.AppleSetupDone \(names.stateFolder)",
      "  chown -R root:wheel \(names.programFolder) /usr/local/sbin \(names.attachedFolder) /Library/LaunchDaemons",
      "  chown -R \(install.guestUID):\(install.guestGID) /Users/\(install.guestUser) 2>/dev/null",
      "  touch \(names.ownedMarker)",
      "fi",
      "[ -e /workspace ] || /System/Library/Filesystems/apfs.fs/Contents/Resources/apfs.util -t 2>/dev/null || true",
      "attempt=0",
      "until [ -r \"$boot/scope\" ]; do",
      "  if [ \"$(stat -f %d \"$boot\")\" = \"$(stat -f %d \"$boot/..\")\" ]; then /sbin/mount_virtiofs \(names.bootShareTag) \"$boot\" || true; fi",
      "  attempt=$((attempt + 1))",
      "  [ \"$attempt\" -lt 60 ] || { echo \"\(names.bootShareTag) share is not readable\" >&2; exit 1; }",
      "  [ -r \"$boot/scope\" ] || sleep 1",
      "done",
      "scope=$(cat \"$boot/scope\")",
      "attempt=0",
      "until [ -x \"$server\" ]; do",
      "  attempt=$((attempt + 1))",
      "  [ \"$attempt\" -le 120 ] || { echo \"\(names.attachedDiskMissingMessage)\" >&2; exit 1; }",
      "  /sbin/umount \"/Volumes/\(names.attachedVolumeName)\" 2>/dev/null",
      "  for disk in /dev/disk[0-9]*s2; do /sbin/mount -t hfs -r -o nobrowse,nodev \"$disk\" \"$attached\" 2>/dev/null && break; done",
      "  [ -x \"$server\" ] && break",
      "  /sbin/umount \"$attached\" 2>/dev/null",
      "  sleep 0.5",
      "done",
      "exec \"$server\" --cid 4294967295 --port \(install.port) --state-path \(names.agentStatePath) --max-frame-bytes \(install.maximumFrameBytes) --fence-scope \"$scope\" --attached-root \"$attached\"",
      "",
    ].joined(separator: "\n")
    try writeData(
      Data(launcher.utf8),
      to: path(String(names.agentLauncher.dropFirst())),
      mode: 0o755
    )
    let daemon: [String: Any] = [
      "Label": names.agentLabel,
      "ProgramArguments": [names.agentLauncher],
      "RunAtLoad": true,
      "KeepAlive": true,
      "ThrottleInterval": 2,
      "StandardErrorPath": names.agentLog,
      "StandardOutPath": names.agentLog,
    ]
    let daemonURL = path(String(names.agentDaemon.dropFirst()))
    try adoptRootOwnedFile(as: daemonURL)
    try writePlist(daemon, to: daemonURL, mode: 0o644, preserveExisting: true, format: .xml)
    try writeData(
      Data("workspace\tSystem/Volumes/Data/workspace\n".utf8),
      to: path("private/etc/synthetic.conf"),
      mode: 0o644
    )
    try writeData(
      Data("LABEL=\(names.attachedVolumeName) none hfs ro,noauto\n".utf8),
      to: path("private/etc/fstab"),
      mode: 0o644
    )
  }

  func installDesktopRunner(executable: URL) throws {
    try createDirectory(path(String(names.programFolder.dropFirst())), mode: 0o755)
    try writeData(
      try Data(contentsOf: executable),
      to: path(String(names.desktopRunnerPath.dropFirst())),
      mode: 0o755
    )
  }

  func grantPrivacyServices(_ services: [String], to clients: [String]) throws {
    let database = path("Library/Application Support/com.apple.TCC/TCC.db")
    guard fileManager.fileExists(atPath: database.path) else {
      throw VisorMacPatchError.unexpected(
        "The guest has no privacy database yet; its first boot did not finish")
    }
    let inserts = services.flatMap { service in
      clients.map { client in
        "insert or replace into access (service,client,client_type,auth_value,auth_reason,auth_version,csreq,policy_id,indirect_object_identifier_type,indirect_object_identifier,indirect_object_code_identity,flags,last_modified,pid,pid_version,boot_uuid,last_reminded) values ('\(service)','\(client)',1,2,4,1,NULL,NULL,0,'UNUSED',NULL,0,strftime('%s','now'),NULL,NULL,'UNUSED',0);"
      }
    }
    let process = Process()
    process.executableURL = URL(fileURLWithPath: "/usr/bin/sqlite3")
    process.arguments = [database.path, inserts.joined()]
    let errors = Pipe()
    process.standardError = errors
    try process.run()
    let detail = try errors.fileHandleForReading.readToEnd() ?? Data()
    process.waitUntilExit()
    guard process.terminationStatus == 0 else {
      throw VisorMacPatchError.commandFailed(
        "sqlite3 TCC.db", String(decoding: detail, as: UTF8.self))
    }
  }

  private func createOrUpdateUser(_ user: VisorMacGuestUser) throws -> String {
    let usersDirectory = path("private/var/db/dslocal/nodes/Default/users")
    let plistURL = usersDirectory.appendingPathComponent("\(user.username).plist")
    let exists = fileManager.fileExists(atPath: plistURL.path)
    var record: [String: Any]
    let uuid: String
    if exists {
      record = try readPlist(plistURL)
      uuid = (record["generateduid"] as? [String])?.first ?? UUID().uuidString.uppercased()
    } else {
      try ensureUIDAvailable(user.uid, usersDirectory: usersDirectory)
      uuid = UUID().uuidString.uppercased()
      record = [
        "_writers_UserCertificate": [user.username],
        "_writers_hint": [user.username],
        "_writers_jpegphoto": [user.username],
        "_writers_passwd": [user.username],
        "_writers_picture": [user.username],
        "_writers_realname": [user.username],
        "record_daemon_version": ["9040000"],
        "unlockOptions": ["0"],
      ]
    }
    record["ShadowHashData"] = [try shadowHashData(for: user.password)]
    record["authentication_authority"] = [";ShadowHash;HASHLIST:<SALTED-SHA512-PBKDF2>"]
    record["generateduid"] = [uuid]
    record["gid"] = [user.gid]
    record["home"] = ["/\(user.homeDirectory)"]
    record["name"] = [user.username]
    record["passwd"] = ["********"]
    record["realname"] = [user.realName]
    record["shell"] = ["/bin/zsh"]
    record["uid"] = [user.uid]
    try writePlist(record, to: plistURL, mode: 0o600, preserveExisting: exists)
    return uuid
  }

  private func ensureUIDAvailable(_ uid: String, usersDirectory: URL) throws {
    guard let enumerator = fileManager.enumerator(at: usersDirectory, includingPropertiesForKeys: nil)
    else {
      throw VisorMacPatchError.unexpected("The guest's user records cannot be listed")
    }
    for case let url as URL in enumerator where url.pathExtension == "plist" {
      if let record = try? readPlist(url), (record["uid"] as? [String])?.first == uid {
        throw VisorMacPatchError.unexpected(
          "uid \(uid) is taken by \(url.lastPathComponent)")
      }
    }
  }

  private func addUserToGroups(_ user: VisorMacGuestUser, uuid: String) throws {
    let groups = path("private/var/db/dslocal/nodes/Default/groups")
    for name in ["admin", "staff"] {
      let plistURL = groups.appendingPathComponent("\(name).plist")
      guard fileManager.fileExists(atPath: plistURL.path) else { continue }
      var group = try readPlist(plistURL)
      var users = group["users"] as? [String] ?? []
      if !users.contains(user.username) { users.append(user.username) }
      group["users"] = users
      var members = group["groupmembers"] as? [String] ?? []
      if !members.contains(uuid) { members.append(uuid) }
      group["groupmembers"] = members
      try writePlist(
        group, to: plistURL, mode: permissions(of: plistURL) ?? 0o644, preserveExisting: true)
    }
  }

  private func createHomeAndPreferences(_ user: VisorMacGuestUser) throws {
    let home = path(user.homeDirectory)
    for relative in ["Library/Preferences", "Library/Preferences/ByHost", "Desktop", "Documents", "Downloads"] {
      try createDirectory(home.appendingPathComponent(relative), mode: 0o755)
    }
    try setPermissions(home, 0o755)
    try writeData(
      Data(String(format: "0x%X:0x0:0x0\n", Int(user.uid) ?? 501).utf8),
      to: home.appendingPathComponent(".CFUserTextEncoding"),
      mode: 0o644
    )
    let globals = home.appendingPathComponent("Library/Preferences/.GlobalPreferences.plist")
    var globalPreferences = try readPlistIfPresent(globals)
    globalPreferences["AppleKeyboardUIMode"] = 3
    try writePlist(globalPreferences, to: globals)
    let screensaverURL = home.appendingPathComponent("Library/Preferences/com.apple.screensaver.plist")
    var screensaver = try readPlistIfPresent(screensaverURL)
    screensaver["askForPassword"] = 0
    screensaver["askForPasswordDelay"] = 0
    screensaver["idleTime"] = 0
    try writePlist(screensaver, to: screensaverURL)
  }

  private func markSetupAssistantComplete(
    _ user: VisorMacGuestUser,
    release: VisorMacGuestRelease
  ) throws {
    let marker = path("private/var/db/.AppleSetupDone")
    try createDirectory(marker.deletingLastPathComponent(), mode: 0o755)
    if !fileManager.fileExists(atPath: marker.path) {
      fileManager.createFile(atPath: marker.path, contents: Data())
    }
    try setPermissions(marker, 0o644)
    var preferences: [String: Any] = ["GestureMovieSeen": "none"]
    for pane in visorMacSetupAssistantPanes {
      preferences["DidSee\(pane)"] = true
    }
    for product in ["Cloud", "Diagnostics", "Siri", "Sync"] {
      preferences["LastSeen\(product)ProductVersion"] = release.version
    }
    try writePlist(
      preferences,
      to: path(user.homeDirectory).appendingPathComponent(
        "Library/Preferences/com.apple.SetupAssistant.plist")
    )
    try writePlist(
      [
        "BuildVersionStampAsNumber": try release.buildStamp(),
        "BuildVersionStampAsString": release.build,
        "SystemVersionStampAsNumber": try release.versionStamp(),
        "SystemVersionStampAsString": release.version,
      ],
      to: path(user.homeDirectory).appendingPathComponent(
        "Library/Preferences/loginwindow.plist"),
      mode: 0o600
    )
    let systemPreferences = path("Library/Preferences/com.apple.SetupAssistant.plist")
    try writePlist(
      preferences,
      to: systemPreferences,
      preserveExisting: fileManager.fileExists(atPath: systemPreferences.path)
    )
  }

  private func configureAutologin(_ user: VisorMacGuestUser) throws {
    let loginwindowURL = path("Library/Preferences/com.apple.loginwindow.plist")
    var loginwindow = try readPlistIfPresent(loginwindowURL)
    var accountInfo = loginwindow["AccountInfo"] as? [String: Any] ?? [:]
    accountInfo.removeValue(forKey: "FirstLogins")
    accountInfo["MaximumUsers"] = max(accountInfo["MaximumUsers"] as? Int ?? 1, 1)
    accountInfo["OnConsole"] = accountInfo["OnConsole"] as? [String: Any] ?? [:]
    loginwindow["AccountInfo"] = accountInfo
    loginwindow["autoLoginUser"] = user.username
    loginwindow["GuestEnabled"] = false
    loginwindow["lastUser"] = "loggedIn"
    loginwindow["lastUserName"] = user.username
    loginwindow["RecentUsers"] = [user.username]
    loginwindow["SHOWFULLNAME"] = false
    try writePlist(
      loginwindow,
      to: loginwindowURL,
      preserveExisting: fileManager.fileExists(atPath: loginwindowURL.path)
    )
    let kcpassword = path("private/etc/kcpassword")
    try writeData(
      kcpasswordData(for: user.password),
      to: kcpassword,
      mode: 0o600,
      preserveExisting: fileManager.fileExists(atPath: kcpassword.path)
    )
  }

  private func configurePowerAndLock() throws {
    let globalsURL = path("Library/Preferences/.GlobalPreferences.plist")
    var globals = try readPlistIfPresent(globalsURL)
    globals["com.apple.autologout.AutoLogOutDelay"] = 0
    try writePlist(
      globals,
      to: globalsURL,
      preserveExisting: fileManager.fileExists(atPath: globalsURL.path)
    )
    let power: [String: Any] = [
      "AC Power": [
        "Automatic Restart On Power Loss": true,
        "DarkWakeBackgroundTasks": 0,
        "Disk Sleep Timer": 0,
        "Display Sleep Timer": 0,
        "System Sleep Timer": 0,
      ],
      "SystemPowerSettings": ["Update DarkWakeBG Setting": true],
    ]
    let powerURL = path("Library/Preferences/com.apple.PowerManagement.plist")
    try writePlist(
      power,
      to: powerURL,
      preserveExisting: fileManager.fileExists(atPath: powerURL.path)
    )
  }

  private func shadowHashData(for password: String) throws -> Data {
    let salt = Data((0..<32).map { _ in UInt8.random(in: UInt8.min...UInt8.max) })
    let iterations = 50_000
    let entropy = pbkdf2SHA512(
      password: Data(password.utf8), salt: salt, iterations: iterations, keyLength: 128)
    let shadow: [String: Any] = [
      "SALTED-SHA512-PBKDF2": ["entropy": entropy, "iterations": iterations, "salt": salt]
    ]
    return try PropertyListSerialization.data(fromPropertyList: shadow, format: .binary, options: 0)
  }

  private func pbkdf2SHA512(password: Data, salt: Data, iterations: Int, keyLength: Int) -> Data {
    let key = SymmetricKey(data: password)
    var derived = Data()
    let blocks = Int((Double(keyLength) / 64).rounded(.up))
    for block in 1...blocks {
      var blockSalt = salt
      blockSalt.append(contentsOf: [
        UInt8((block >> 24) & 0xff), UInt8((block >> 16) & 0xff), UInt8((block >> 8) & 0xff),
        UInt8(block & 0xff),
      ])
      var round = Data(HMAC<SHA512>.authenticationCode(for: blockSalt, using: key))
      var result = round
      if iterations > 1 {
        for _ in 2...iterations {
          round = Data(HMAC<SHA512>.authenticationCode(for: round, using: key))
          for index in 0..<result.count { result[index] ^= round[index] }
        }
      }
      derived.append(result)
    }
    return derived.prefix(keyLength)
  }

  private func kcpasswordData(for password: String) -> Data {
    let key: [UInt8] = [0x7d, 0x89, 0x52, 0x23, 0xd2, 0xbc, 0xdd, 0xea, 0xa3, 0xb9, 0x1f]
    var plaintext = Array(password.utf8)
    plaintext.append(contentsOf: Array(repeating: 0, count: 12 - (plaintext.count % 12)))
    return Data(plaintext.enumerated().map { $0.element ^ key[$0.offset % key.count] })
  }

  private func readPlistIfPresent(_ url: URL) throws -> [String: Any] {
    fileManager.fileExists(atPath: url.path) ? try readPlist(url) : [:]
  }

  private func readPlist(_ url: URL) throws -> [String: Any] {
    guard
      let plist = try PropertyListSerialization.propertyList(
        from: try Data(contentsOf: url), options: [], format: nil) as? [String: Any]
    else {
      throw VisorMacPatchError.unexpected("\(url.path) is not a dictionary plist")
    }
    return plist
  }

  private func writePlist(
    _ plist: [String: Any],
    to url: URL,
    mode: Int = 0o644,
    preserveExisting: Bool = false,
    format: PropertyListSerialization.PropertyListFormat = .binary
  ) throws {
    try writeData(
      try PropertyListSerialization.data(fromPropertyList: plist, format: format, options: 0),
      to: url,
      mode: mode,
      preserveExisting: preserveExisting
    )
  }

  private func writeData(
    _ data: Data, to url: URL, mode: Int, preserveExisting: Bool = false
  ) throws {
    try createDirectory(url.deletingLastPathComponent(), mode: nil)
    let exists = fileManager.fileExists(atPath: url.path)
    if exists { try setPermissions(url, mode | 0o200) }
    if preserveExisting && exists {
      let handle = try FileHandle(forWritingTo: url)
      defer { try? handle.close() }
      try handle.truncate(atOffset: 0)
      try handle.write(contentsOf: data)
    } else {
      try data.write(to: url)
    }
    try setPermissions(url, mode)
  }

  private func createDirectory(_ url: URL, mode: Int?) throws {
    let existed = fileManager.fileExists(atPath: url.path)
    try fileManager.createDirectory(at: url, withIntermediateDirectories: true)
    if let mode, !existed { try setPermissions(url, mode) }
  }

  private func ensureDirectoryExecutable(_ url: URL) throws {
    guard fileManager.fileExists(atPath: url.path) else { return }
    try setPermissions(url, (permissions(of: url) ?? 0o700) | 0o100)
  }

  private func setPermissions(_ url: URL, _ mode: Int) throws {
    try fileManager.setAttributes(
      [.posixPermissions: NSNumber(value: mode)], ofItemAtPath: url.path)
  }

  private func permissions(of url: URL) -> Int? {
    (try? fileManager.attributesOfItem(atPath: url.path))?[.posixPermissions] as? Int
  }
}
