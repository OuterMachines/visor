export function responseContainsCredential(input: {
  readonly body: Uint8Array
  readonly headers: Readonly<Record<string, string>>
  readonly credentials: ReadonlyArray<string>
}): boolean {
  const body = Buffer.from(input.body)
  const headers = Object.entries(input.headers).flat()
  return input.credentials.some((value) => {
    if (value.length === 0) return false
    return (
      body.includes(Buffer.from(value)) ||
      headers.some((header) => header.includes(value))
    )
  })
}

export function reflectionScanner(secrets: ReadonlyArray<string>) {
  const needles = secrets
    .filter((secret) => secret.length > 0)
    .map((secret) => Buffer.from(secret, "utf8"))
  const overlap = Math.max(0, ...needles.map((needle) => needle.length))
  let tail = Buffer.alloc(0)
  return (chunk: Buffer) => {
    if (needles.length === 0) return false
    const window = Buffer.concat([tail, chunk])
    if (needles.some((needle) => window.includes(needle))) return true
    tail = window.subarray(Math.max(0, window.length - overlap + 1))
    return false
  }
}
