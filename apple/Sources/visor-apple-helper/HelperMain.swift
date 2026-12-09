import VisorAppleCore
import Darwin
import Foundation

private enum VisorBrokerProcessFailure: String, Error {
  case startupFrameMissing = "startup_frame_missing"
  case startupFrameInvalid = "startup_frame_invalid"
  case startupConfigurationRefused = "startup_configuration_refused"
  case reattachRefused = "reattach_refused"
  case protocolVersionMismatch = "protocol_version_mismatch"
  case requestFrameInvalid = "request_frame_invalid"
  case transportReadFailed = "transport_read_failed"
  case transportWriteFailed = "transport_write_failed"
  case controlSocketRefused = "control_socket_refused"
}

@MainActor
private final class VisorBrokerSession {
  private var framing: VisorBrokerFraming?
  private var broker: VisorBroker?
  private var controller: VisorMachineController?

  var started: Bool { broker != nil }
  var runsMachine: Bool { controller?.runsMachine ?? false }

  func serve(input: FileHandle, output: FileHandle) async throws {
    let bootstrapFraming = try VisorBrokerFraming(
      maximumFrameBytes: visorBrokerHardMaximumFrameBytes
    )
    guard let startupPayload = try bootstrapFraming.readFrame(from: input) else {
      throw VisorBrokerProcessFailure.startupFrameMissing
    }
    if let framing, let broker {
      let reattach = try? bootstrapFraming.decodeStrict(
        VisorBrokerReattach.self,
        from: startupPayload
      )
      guard let reattach, await broker.admitReattach(reattach, payload: startupPayload) else {
        try? bootstrapFraming.writeFrame(
          VisorBrokerOutputFrame.transportFailed(
            VisorBrokerProcessFailure.reattachRefused.rawValue
          ),
          to: output
        )
        throw VisorBrokerProcessFailure.reattachRefused
      }
      try framing.writeFrame(VisorBrokerOutputFrame.startupAccepted(), to: output)
      try await serveRequests(framing: framing, broker: broker, input: input, output: output)
      return
    }
    if let mismatch = VisorBrokerOutputFrame.startupProtocolVersionMismatch(
      startupPayload: startupPayload
    ) {
      try? bootstrapFraming.writeFrame(mismatch, to: output)
      throw VisorBrokerProcessFailure.protocolVersionMismatch
    }
    let startup: VisorBrokerStartupConfiguration
    do {
      startup = try bootstrapFraming.decodeStrict(
        VisorBrokerStartupConfiguration.self,
        from: startupPayload
      )
    } catch {
      try? bootstrapFraming.writeFrame(
        VisorBrokerOutputFrame.transportFailed(
          VisorBrokerProcessFailure.startupFrameInvalid.rawValue
        ),
        to: output
      )
      throw VisorBrokerProcessFailure.startupFrameInvalid
    }
    let validated: VisorValidatedStartupConfiguration
    do {
      validated = try startup.validate()
    } catch {
      let reason = (error as? VisorBrokerStartupError).map { "startup_\(String(describing: $0))" }
        ?? VisorBrokerProcessFailure.startupConfigurationRefused.rawValue
      try? bootstrapFraming.writeFrame(
        VisorBrokerOutputFrame.transportFailed(reason),
        to: output
      )
      throw VisorBrokerProcessFailure.startupConfigurationRefused
    }
    let framing = try VisorBrokerFraming(
      maximumFrameBytes: validated.capacity.maximumFrameBytes
    )
    let controller = VisorMachineController(configuration: validated)
    let executor = VisorFrameworkExecutor(controller: controller)
    let broker = VisorBroker(
      configuration: validated.brokerConfiguration,
      executor: executor
    )
    self.framing = framing
    self.broker = broker
    self.controller = controller
    try framing.writeFrame(VisorBrokerOutputFrame.startupAccepted(), to: output)
    try await serveRequests(framing: framing, broker: broker, input: input, output: output)
  }

  private func serveRequests(
    framing: VisorBrokerFraming,
    broker: VisorBroker,
    input: FileHandle,
    output: FileHandle
  ) async throws {
    while let requestPayload = try await Task.detached(operation: {
      try framing.readFrame(from: input)
    }).value {
      let request: VisorBrokerRequest
      do {
        request = try framing.decodeStrict(
          VisorBrokerRequest.self,
          from: requestPayload
        )
      } catch {
        try? framing.writeFrame(
          VisorBrokerOutputFrame.transportFailed(
            VisorBrokerProcessFailure.requestFrameInvalid.rawValue
          ),
          to: output
        )
        throw VisorBrokerProcessFailure.requestFrameInvalid
      }
      let response = await broker.handle(request, payload: requestPayload)
      do {
        try framing.writeFrame(
          VisorBrokerOutputFrame.brokerResponse(response),
          to: output
        )
      } catch {
        throw VisorBrokerProcessFailure.transportWriteFailed
      }
    }
  }
}

@main
struct VisorBrokerMain {
  @MainActor
  static func main() async {
    signal(SIGPIPE, SIG_IGN)
    let arguments = CommandLine.arguments
    if arguments.count == 3, arguments[1] == "--control" {
      leaveLauncher(path: arguments[2])
    }
    if arguments.count == 3, arguments[1] == "--serve-control" {
      await serveControl(path: arguments[2])
    }
    let session = VisorBrokerSession()
    do {
      try await session.serve(input: FileHandle.standardInput, output: FileHandle.standardOutput)
    } catch {
      exitFailing(error)
    }
  }

  private static func leaveLauncher(path: String) -> Never {
    guard let executable = Bundle.main.executablePath else {
      writeSanitizedFailure(VisorBrokerProcessFailure.controlSocketRefused.rawValue)
      Darwin.exit(64)
    }
    var attributes: posix_spawnattr_t?
    var actions: posix_spawn_file_actions_t?
    posix_spawnattr_init(&attributes)
    posix_spawn_file_actions_init(&actions)
    posix_spawnattr_setflags(&attributes, Int16(POSIX_SPAWN_SETSID | POSIX_SPAWN_CLOEXEC_DEFAULT))
    posix_spawn_file_actions_addopen(&actions, 0, "/dev/null", O_RDONLY, 0)
    posix_spawn_file_actions_addopen(&actions, 1, "/dev/null", O_WRONLY, 0)
    posix_spawn_file_actions_addopen(&actions, 2, "/dev/null", O_WRONLY, 0)
    let words = [executable, "--serve-control", path].map { strdup($0) }
    var processId: pid_t = 0
    let spawned = posix_spawn(&processId, executable, &actions, &attributes, words + [nil], environ)
    guard spawned == 0 else {
      writeSanitizedFailure(VisorBrokerProcessFailure.controlSocketRefused.rawValue)
      Darwin.exit(64)
    }
    Darwin.exit(0)
  }

  @MainActor
  private static func serveControl(path: String) async -> Never {
    let listener: VisorBrokerControlListener
    do {
      listener = try VisorBrokerControlListener(path: path)
    } catch {
      writeSanitizedFailure(VisorBrokerProcessFailure.controlSocketRefused.rawValue)
      Darwin.exit(64)
    }
    let session = VisorBrokerSession()
    var alone = DispatchTime.now()
    while true {
      let accepted = await Task.detached(operation: { listener.accept(timeoutMs: 1_000) }).value
      if let connection = accepted {
        let handle = FileHandle(fileDescriptor: connection, closeOnDealloc: true)
        do {
          try await session.serve(input: handle, output: handle)
        } catch {
          if !session.started {
            listener.remove()
            exitFailing(error)
          }
        }
        try? handle.close()
        alone = DispatchTime.now()
      }
      guard session.started else {
        if seconds(since: alone) >= visorBrokerControlFirstConnectionSeconds {
          listener.remove()
          Darwin.exit(64)
        }
        continue
      }
      if !session.runsMachine || seconds(since: alone) >= visorBrokerControlWindowSeconds {
        listener.remove()
        Darwin.exit(0)
      }
    }
  }

  private static func seconds(since start: DispatchTime) -> UInt64 {
    (DispatchTime.now().uptimeNanoseconds - start.uptimeNanoseconds) / 1_000_000_000
  }

  private static func exitFailing(_ error: any Error) -> Never {
    if let failure = error as? VisorBrokerProcessFailure {
      writeSanitizedFailure(failure.rawValue)
    } else if let framingError = error as? VisorBrokerFramingError {
      let failure: VisorBrokerProcessFailure =
        switch framingError {
        case .writeFailure, .encodeFailure:
          .transportWriteFailed
        default:
          .transportReadFailed
        }
      writeSanitizedFailure(failure.rawValue)
    } else {
      writeSanitizedFailure(VisorBrokerProcessFailure.transportReadFailed.rawValue)
    }
    Darwin.exit(64)
  }

  private static func writeSanitizedFailure(_ code: String) {
    let line = Data("visor-apple-helper:\(code)\n".utf8)
    try? FileHandle.standardError.write(contentsOf: line)
  }
}
