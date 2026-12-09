import Foundation

private let visorErrorDetailLimit = 512
private let visorErrorTextLimit = 160
private let visorUnderlyingErrorLimit = 4
private let visorPathEnds: Set<Character> = ["”", "\"", "'", ")", "]", ",", ";", "\n"]
private let visorPathStarts: Set<Character> = [" ", "“", "\"", "'", "(", "[", "=", ":"]

func visorErrorDetail(
  _ context: String,
  _ error: any Error,
  privateStateRoot: URL
) -> String {
  let nsError = error as NSError
  let explanation = [
    visorOwnDescription(nsError),
    nsError.localizedFailureReason,
    nsError.localizedRecoverySuggestion,
  ]
  .compactMap { $0 }
  .map {
    visorClipped(visorSentence($0), to: visorErrorTextLimit)
  }
  .reduce(into: [String]()) { kept, part in
    if !part.isEmpty && !kept.contains(where: { $0.contains(part) }) { kept.append(part) }
  }
  .joined(separator: " ")
  let codes = ([nsError] + visorUnderlyingErrors(of: nsError)).enumerated().map {
    index, error in
    let code = "\(error.domain) \(error.code)"
    guard index > 0, let description = visorOwnDescription(error) else { return code }
    return "\(code) “\(visorClipped(description, to: visorErrorTextLimit))”"
  }
  let opening = visorRedactedHostPaths(
    explanation.isEmpty ? "\(context)." : "\(context): \(explanation)",
    keeping: privateStateRoot
  )
  let tag = visorClipped(
    visorRedactedHostPaths(
      "[\(codes.joined(separator: " < "))]", keeping: privateStateRoot),
    to: visorErrorDetailLimit / 2
  )
  return visorClipped(
    opening,
    to: visorErrorDetailLimit - tag.utf16.count - 1
  ) + " " + tag
}

private func visorUnderlyingErrors(of error: NSError) -> [NSError] {
  var found: [NSError] = []
  var pending = error.underlyingErrors.map { $0 as NSError }
  while !pending.isEmpty, found.count < visorUnderlyingErrorLimit {
    let next = pending.removeFirst()
    found.append(next)
    pending.append(contentsOf: next.underlyingErrors.map { $0 as NSError })
  }
  return found
}

private func visorOwnDescription(_ error: NSError) -> String? {
  let description = error.localizedDescription
  guard !description.isEmpty, !description.contains("\(error.domain) error \(error.code)")
  else { return nil }
  return description
}

private func visorSentence(_ text: String) -> String {
  let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
  guard let last = trimmed.last else { return trimmed }
  return ".!?".contains(last) ? trimmed : trimmed + "."
}

private func visorClipped(_ text: String, to limit: Int) -> String {
  guard text.utf16.count > limit else { return text }
  var kept = ""
  var used = 1
  for character in text {
    let width = String(character).utf16.count
    guard used + width <= limit else { break }
    kept.append(character)
    used += width
  }
  return kept + "…"
}

private func visorRedactedHostPaths(_ text: String, keeping root: URL) -> String {
  let forms = Set(
    [
      root.path,
      root.standardizedFileURL.path,
      root.resolvingSymlinksInPath().path,
      root.absoluteString,
      root.resolvingSymlinksInPath().absoluteString,
    ].map { $0.hasSuffix("/") ? String($0.dropLast()) : $0 }
  )
  .filter { $0.count > 1 }
  .sorted { $0.count > $1.count }
  let kept = forms.reduce(text) { value, form in
    value.replacingOccurrences(of: form, with: "<VM folder>")
  }
  var redacted = ""
  var previous: Character? = nil
  var inPath = false
  for character in kept {
    if inPath {
      if visorPathEnds.contains(character) {
        inPath = false
        redacted.append(character)
      }
    } else if character == "/" && (previous.map(visorPathStarts.contains) ?? true) {
      inPath = true
      redacted.append("<host path>")
    } else {
      redacted.append(character)
    }
    previous = character
  }
  return redacted
}
