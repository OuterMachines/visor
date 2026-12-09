import Foundation

public enum VisorBrokerFramingError: Error, Sendable, Equatable {
  case truncatedHeader
  case emptyFrame
  case oversizedFrame
  case truncatedPayload
  case encodeFailure
  case writeFailure
  case decodeFailure
}

public struct VisorBrokerFraming: Sendable {
  public let maximumFrameBytes: Int

  public init(maximumFrameBytes: Int) throws {
    guard
      maximumFrameBytes >= 1_024,
      maximumFrameBytes <= visorBrokerHardMaximumFrameBytes
    else {
      throw VisorBrokerFramingError.oversizedFrame
    }
    self.maximumFrameBytes = maximumFrameBytes
  }

  public func readFrame(from handle: FileHandle) throws -> Data? {
    guard let header = try readExactly(4, from: handle) else { return nil }
    guard header.count == 4 else {
      throw VisorBrokerFramingError.truncatedHeader
    }
    let length = header.reduce(UInt32(0)) { partial, byte in
      (partial << 8) | UInt32(byte)
    }
    guard length > 0 else {
      throw VisorBrokerFramingError.emptyFrame
    }
    guard length <= UInt32(maximumFrameBytes) else {
      throw VisorBrokerFramingError.oversizedFrame
    }
    guard let payload = try readExactly(Int(length), from: handle) else {
      throw VisorBrokerFramingError.truncatedPayload
    }
    guard payload.count == Int(length) else {
      throw VisorBrokerFramingError.truncatedPayload
    }
    return payload
  }

  public func writeFrame<T: Encodable>(_ value: T, to handle: FileHandle) throws {
    let payload: Data
    do {
      let encoder = JSONEncoder()
      encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
      payload = try encoder.encode(value)
    } catch {
      throw VisorBrokerFramingError.encodeFailure
    }
    guard !payload.isEmpty else {
      throw VisorBrokerFramingError.emptyFrame
    }
    guard payload.count <= maximumFrameBytes else {
      throw VisorBrokerFramingError.oversizedFrame
    }
    var length = UInt32(payload.count).bigEndian
    let header = withUnsafeBytes(of: &length) { Data($0) }
    do {
      try handle.write(contentsOf: header)
      try handle.write(contentsOf: payload)
    } catch {
      throw VisorBrokerFramingError.writeFailure
    }
  }

  public func decodeStrict<T: Codable>(_ type: T.Type, from payload: Data) throws -> T {
    do {
      let decoder = JSONDecoder()
      let value = try decoder.decode(type, from: payload)
      let encoder = JSONEncoder()
      encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
      let canonical = try encoder.encode(value)
      let suppliedObject = try JSONSerialization.jsonObject(with: payload)
      let canonicalObject = try JSONSerialization.jsonObject(with: canonical)
      guard JSONSerialization.isValidJSONObject(suppliedObject) else {
        throw VisorBrokerFramingError.decodeFailure
      }
      guard (suppliedObject as AnyObject).isEqual(canonicalObject) else {
        throw VisorBrokerFramingError.decodeFailure
      }
      return value
    } catch let error as VisorBrokerFramingError {
      throw error
    } catch {
      throw VisorBrokerFramingError.decodeFailure
    }
  }

  private func readExactly(_ count: Int, from handle: FileHandle) throws -> Data? {
    var result = Data()
    while result.count < count {
      guard let chunk = try handle.read(upToCount: count - result.count) else {
        return result.isEmpty ? nil : result
      }
      if chunk.isEmpty {
        return result.isEmpty ? nil : result
      }
      result.append(chunk)
    }
    return result
  }
}
