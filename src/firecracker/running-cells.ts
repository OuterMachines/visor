import { Effect, FileSystem, Path } from "effect"

export const FIRECRACKER_CELLS_RUNNING_CODE = "cells_running"

const populated = (events: string) =>
  events.split("\n").some((line) => line.trim() === "populated 1")

export const countFirecrackerCells = (
  cgroupRoot: string,
  everyCellRead: boolean,
) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    if (!(yield* fs.exists(cgroupRoot))) return 0
    const names = yield* fs.readDirectory(cgroupRoot)
    const running = yield* Effect.forEach(names, (name) => {
      const cellPopulated = Effect.gen(function* () {
        const cell = path.join(cgroupRoot, name)
        if ((yield* fs.stat(cell)).type !== "Directory") return false
        const events = path.join(cell, "cgroup.events")
        if (!everyCellRead && !(yield* fs.exists(events))) return false
        return populated(yield* fs.readFileString(events))
      })
      return everyCellRead
        ? cellPopulated
        : cellPopulated.pipe(Effect.orElseSucceed(() => false))
    })
    return running.filter(Boolean).length
  })

export const countRunningFirecrackerCells = (cgroupRoot: string) =>
  countFirecrackerCells(cgroupRoot, false)

const CGROUP_MOUNT = "/sys/fs/cgroup"
const PROCESS_ROOT = "/proc"

const cellOfProcess = (cgroups: string, cellsPath: string) =>
  cgroups
    .split("\n")
    .filter((line) => line.startsWith("0::"))
    .map((line) => line.slice("0::".length))
    .filter((group) => group.startsWith(`${cellsPath}/`))
    .map((group) => group.slice(cellsPath.length + 1).split("/")[0] ?? "")
    .find((cell) => cell.length > 0)

export const countFirecrackerCellsWithProcesses = (cgroupRoot: string) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem
    const path = yield* Path.Path
    const cellsPath = `/${path.relative(CGROUP_MOUNT, cgroupRoot)}`
    const processes = (yield* fs.readDirectory(PROCESS_ROOT)).filter((name) =>
      /^\d+$/u.test(name),
    )
    const cells = yield* Effect.forEach(processes, (pid) =>
      fs.readFileString(path.join(PROCESS_ROOT, pid, "cgroup")).pipe(
        Effect.map((cgroups) => cellOfProcess(cgroups, cellsPath)),
        Effect.orElseSucceed(() => undefined),
      ),
    )
    return new Set(cells.filter((cell) => cell !== undefined)).size
  })

const runningWords = (count: number) =>
  count === 1
    ? "1 Firecracker VM is running on this computer"
    : `${count} Firecracker VMs are running on this computer`

export const firecrackerRunningRefusal = (count: number) =>
  `${runningWords(count)}, so its root helper is not replaced now.`
