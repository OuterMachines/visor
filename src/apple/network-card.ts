import { createHash } from "node:crypto"
import { Effect, FileSystem, Path } from "effect"

export const APPLE_NETWORK_CARD_PROGRAM = "visor-network"
const NETWORK_CARD_FOLDER = "network-cards"

export type AppleNetworkCard = {
  readonly egressFile: string
}

export const appleNetworkCardFor = (input: {
  readonly helperPath: string
  readonly privateStateRoot: string
  readonly vmId: string
}) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const program = path.join(
      path.dirname(input.helperPath),
      APPLE_NETWORK_CARD_PROGRAM,
    )
    if (!(yield* fs.exists(program))) return undefined
    const folder = path.join(input.privateStateRoot, NETWORK_CARD_FOLDER)
    yield* fs.makeDirectory(folder, { recursive: true, mode: 0o700 })
    const card: AppleNetworkCard = {
      egressFile: path.join(
        folder,
        `${createHash("sha256").update(input.vmId).digest("hex").slice(0, 32)}.egress`,
      ),
    }
    return card
  }).pipe(Effect.orElseSucceed((): AppleNetworkCard | undefined => undefined))
