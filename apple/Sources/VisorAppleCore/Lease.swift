import CryptoKit
import Foundation

public let visorLeaseKeyBytes = 32
public let visorLeaseTextLimit = 512

public struct VisorLeaseState: Sendable {
  public let leaseId: String
  public let epoch: Int
  public let key: SymmetricKey
  public let expiresAtEpochMs: Int64

  public init(leaseId: String, epoch: Int, key: SymmetricKey, expiresAtEpochMs: Int64) {
    self.leaseId = leaseId
    self.epoch = epoch
    self.key = key
    self.expiresAtEpochMs = expiresAtEpochMs
  }

  public init?(leaseId: String, epoch: Int, encodedKey: String, expiresAtEpochMs: Int64) {
    guard
      visorLeaseIdIsValid(leaseId),
      epoch >= 1,
      expiresAtEpochMs >= 0,
      let key = visorLeaseKey(encodedKey)
    else { return nil }
    self.init(leaseId: leaseId, epoch: epoch, key: key, expiresAtEpochMs: expiresAtEpochMs)
  }

  public func transferred(to nextKey: SymmetricKey, expiresAtEpochMs: Int64) -> VisorLeaseState {
    VisorLeaseState(
      leaseId: leaseId, epoch: epoch + 1, key: nextKey, expiresAtEpochMs: expiresAtEpochMs)
  }

  public func renewed(until expiresAtEpochMs: Int64) -> VisorLeaseState {
    VisorLeaseState(leaseId: leaseId, epoch: epoch, key: key, expiresAtEpochMs: expiresAtEpochMs)
  }

  public func admitsAfterExpiry(_ operation: VisorBrokerOperationKind) -> Bool {
    operation == .release || operation == .recover
  }

  public func admits(payload: Data, mac: String?) -> Bool {
    guard
      let mac,
      let code = visorBase64URLDecode(mac),
      code.count == SHA256.byteCount,
      let canonical = visorCanonicalPayloadWithoutMac(payload)
    else { return false }
    return HMAC<SHA256>.isValidAuthenticationCode(code, authenticating: canonical, using: key)
  }
}

public func visorVmIdIsValid(_ value: String) -> Bool {
  !value.isEmpty
    && value.count <= visorLeaseTextLimit
    && value.trimmingCharacters(in: .whitespacesAndNewlines) == value
}

public func visorLeaseIdIsValid(_ value: String) -> Bool {
  !value.isEmpty && value.count <= visorLeaseTextLimit
}

public func visorLeaseKey(_ encoded: String) -> SymmetricKey? {
  guard
    encoded.utf8.count == 43,
    let bytes = visorBase64URLDecode(encoded),
    bytes.count == visorLeaseKeyBytes
  else { return nil }
  return SymmetricKey(data: bytes)
}

public func visorBase64URLEncode(_ data: Data) -> String {
  data.base64EncodedString()
    .replacingOccurrences(of: "+", with: "-")
    .replacingOccurrences(of: "/", with: "_")
    .replacingOccurrences(of: "=", with: "")
}

public func visorBase64URLDecode(_ text: String) -> Data? {
  let alphabet = Set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".utf8)
  guard !text.isEmpty, text.utf8.allSatisfy({ alphabet.contains($0) }), text.utf8.count % 4 != 1
  else { return nil }
  var standard = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
  standard += String(repeating: "=", count: (4 - standard.utf8.count % 4) % 4)
  guard let data = Data(base64Encoded: standard), visorBase64URLEncode(data) == text else {
    return nil
  }
  return data
}

public func visorCanonicalPayloadWithoutMac(_ payload: Data) -> Data? {
  guard
    var object = (try? JSONSerialization.jsonObject(with: payload, options: [])) as? [String: Any]
  else { return nil }
  object.removeValue(forKey: "mac")
  return visorCanonicalJson(object)
}

public func visorCanonicalJson(_ value: Any) -> Data? {
  var output = ""
  guard appendCanonical(value, to: &output) else { return nil }
  return Data(output.utf8)
}

private func appendCanonical(_ value: Any, to output: inout String) -> Bool {
  switch value {
  case is NSNull:
    output += "null"
    return true
  case let text as String:
    appendCanonicalString(text, to: &output)
    return true
  case let number as NSNumber:
    return appendCanonicalNumber(number, to: &output)
  case let array as [Any]:
    output += "["
    for (index, element) in array.enumerated() {
      if index > 0 { output += "," }
      guard appendCanonical(element, to: &output) else { return false }
    }
    output += "]"
    return true
  case let object as [String: Any]:
    output += "{"
    let keys = object.keys.sorted { $0.utf16.lexicographicallyPrecedes($1.utf16) }
    for (index, key) in keys.enumerated() {
      if index > 0 { output += "," }
      appendCanonicalString(key, to: &output)
      output += ":"
      guard let member = object[key], appendCanonical(member, to: &output) else { return false }
    }
    output += "}"
    return true
  default:
    return false
  }
}

private func appendCanonicalNumber(_ number: NSNumber, to output: inout String) -> Bool {
  if CFGetTypeID(number) == CFBooleanGetTypeID() {
    output += number.boolValue ? "true" : "false"
    return true
  }
  if let decimal = number as? NSDecimalNumber {
    let text = decimal.stringValue
    guard let integer = Int64(text) else { return false }
    output += String(integer)
    return true
  }
  if CFNumberIsFloatType(number as CFNumber) {
    let double = number.doubleValue
    guard
      double.isFinite,
      double.rounded(.towardZero) == double,
      double >= -9_223_372_036_854_775_808.0,
      double < 9_223_372_036_854_775_808.0
    else { return false }
    output += String(Int64(double))
    return true
  }
  if String(cString: number.objCType) == "Q", number.uint64Value > UInt64(Int64.max) {
    return false
  }
  output += String(number.int64Value)
  return true
}

private func appendCanonicalString(_ text: String, to output: inout String) {
  output += "\""
  for scalar in text.unicodeScalars {
    switch scalar.value {
    case 0x22: output += "\\\""
    case 0x5C: output += "\\\\"
    case 0x08: output += "\\b"
    case 0x0C: output += "\\f"
    case 0x0A: output += "\\n"
    case 0x0D: output += "\\r"
    case 0x09: output += "\\t"
    case 0x00...0x1F: output += String(format: "\\u%04x", scalar.value)
    default: output.unicodeScalars.append(scalar)
    }
  }
  output += "\""
}
