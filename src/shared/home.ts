import * as Os from "node:os"
import { Effect, Path } from "effect"

export const resolveVisorHome = (home?: string) =>
  Effect.gen(function* () {
    const path = yield* Path.Path
    if (home !== undefined && home.length > 0) return path.resolve(home)
    const configured = process.env.VISOR_HOME
    if (configured !== undefined && configured.length > 0)
      return path.resolve(configured)
    if (process.platform === "darwin")
      return path.join(Os.homedir(), "Library", "Application Support", "visor")
    const data = process.env.XDG_DATA_HOME
    return path.join(
      data !== undefined && data.length > 0
        ? data
        : path.join(Os.homedir(), ".local", "share"),
      "visor",
    )
  })

export const SERVE_SOCKET = "visor.sock"
export const SERVE_PID_FILE = "serve.pid"
export const SERVE_LOG_FILE = "serve.log"
