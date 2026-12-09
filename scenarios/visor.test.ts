import { afterAll, describe, it } from "@effect/vitest"
import { Effect } from "effect"
import { folders } from "#visor/scenarios/folders"
import { hostCheck, imageBuild } from "#visor/scenarios/host"
import { imageImport } from "#visor/scenarios/images"
import { network, secrets } from "#visor/scenarios/network"
import { leases, saveRestoreFork } from "#visor/scenarios/saves"
import { promiseClient, serveSocket } from "#visor/scenarios/serve"
import { snapshots } from "#visor/scenarios/snapshots"
import { finishRun, journey } from "#visor/scenarios/support"
import { execShellCpPort, vmLifecycle } from "#visor/scenarios/vms"

const MINUTES = 60_000

describe("visor", () => {
  afterAll(() => Effect.runPromise(finishRun), 5 * MINUTES)

  it.live(
    "host-check",
    () => journey("host-check", "L1", hostCheck),
    2 * MINUTES,
  )
  it.live(
    "vm-lifecycle",
    () => journey("vm-lifecycle", "L1", vmLifecycle),
    25 * MINUTES,
  )
  it.live(
    "exec-shell-cp-port",
    () => journey("exec-shell-cp-port", "L1", execShellCpPort),
    25 * MINUTES,
  )
  it.live("folders", () => journey("folders", "L1", folders), 25 * MINUTES)
  it.live(
    "save-restore-fork",
    () => journey("save-restore-fork", "L1", saveRestoreFork),
    25 * MINUTES,
  )
  it.live("leases", () => journey("leases", "L1", leases), 25 * MINUTES)
  it.live(
    "snapshots",
    () => journey("snapshots", "L2", snapshots),
    25 * MINUTES,
  )
  it.live("network", () => journey("network", "L1", network), 25 * MINUTES)
  it.live("secrets", () => journey("secrets", "L1", secrets), 25 * MINUTES)
  it.live(
    "serve-socket",
    () => journey("serve-socket", "L1", serveSocket),
    25 * MINUTES,
  )
  it.live(
    "promise-client",
    () => journey("promise-client", "L1", promiseClient),
    25 * MINUTES,
  )
  it.live(
    "image-import",
    () => journey("image-import", "L2", imageImport),
    25 * MINUTES,
  )
  it.live(
    "image-build",
    () => journey("image-build", "L2", imageBuild),
    25 * MINUTES,
  )
})
