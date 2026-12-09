# AGENTS.md

This file guides coding agents working on visor, and agents that drive it.

## What visor is

visor boots, snapshots, saves, forks, runs commands in and networks Linux and
macOS VMs on an Apple-silicon Mac (Apple Virtualization) and Linux VMs on a
Linux host with KVM (Firecracker). One API is offered three ways: the Effect
library (`@outermachines/visor/api/visor`), the `visor` CLI, and `visor serve`,
HTTP and JSON on the unix socket `$VISOR_HOME/visor.sock`, which the promise
client (`@outermachines/visor`) speaks. `README.md` describes the API, the
network modes, secret swapping, leases and the security model.

This repository is a snapshot of `packages/visor` in the Outer repository,
where visor is developed. A change made here is applied there and comes out in
the next snapshot.

## Layout

```
src/api/          the public library: types and schemas, the Visor service, state, backends
src/client/       the promise client of visor serve
src/cli/          the visor CLI and visor serve (entry src/cli/main.ts)
src/agent/        the client of the guest agent: wire protocol, fence, exec, processes, copies, ports
src/apple/        the Apple Virtualization host side
src/firecracker/  the Firecracker host side
src/swap/         the secret swap engine, per-VM certificate authority, HTTPS inspection
src/network/      where the network card program lives and its config
src/disk/         read-only disk images and host capacity
src/shared/       errors, framing, socket loop, hashing, crypto, process helpers
guest/            Go: the guest agent (cmd/visor-agent)
network/          Go: the VM network card
firecracker/      Go: the root broker
apple/            Swift: the Apple helper and the macOS template builder
images/           image recipes
scenarios/        end-to-end journeys driving the built visor CLI
scripts/          visor's own build and check scripts
```

## Rules

- No code comments of any kind: no line, block or doc comments and no
  commented-out code. Say it with names, types and structure.
- No relative imports. Inside visor import only `#visor/...` (which maps to
  `./src/*.ts`), `effect`, `@effect/platform-bun`, `node:*`, `bun`, and npm
  packages `package.json` declares. `bun run check:boundary` enforces it.
- Use Effect for schemas, validation, errors, the filesystem, paths, processes
  and workflows. Errors are `VisorError` with a `code`, a `message` and
  `retryable`.
- Start processes through Effect's `ChildProcessSpawner`, always with an
  explicit environment and `extendEnv: false`.
- Tests are end-to-end only, in `scenarios/`: each drives the built `visor`
  command against real VMs with a temporary `VISOR_HOME`, in small named
  scenarios with explicit checkpoints and bounded waits, and asserts what a
  caller can see (a file in the guest, a process's output, a refusal). Never add
  unit tests, mocks or tests of source text.
- Never weaken a fence, a lease check, a network refusal or a swap refusal to
  make something pass.
- Go modules sit under `github.com/outermachines/visor`; no `replace` points
  outside this folder.

## Commands

- `bun install` - install the dependencies
- `bun run typecheck` - typecheck the library and the scripts
- `bun run build` - emit `dist/` with declarations
- `bun run check:boundary` - prove nothing reaches outside this folder
- `bun run build:network` - build the network card for macOS arm64 and Linux
  arm64 and x64 into `.build/`
- `bun run build:agent` - build the guest agent for Linux arm64 and x64 and
  macOS arm64 into `.build/agent/`, used while `guest/` is unchanged, so a host
  without Go runs VMs
- `bun run build:firecracker` - build the agent, the network card, the root
  broker and its worker for this Linux host
- `bun run build:firecracker-broker --architecture <arm64|x64> --output
  <file>` - build the root broker for Linux
- `bun run build:apple` - build the Apple helper and the macOS template builder
  (macOS only), then `bun run sign:apple` to sign them ad hoc
- `go build ./...` in `guest/` with `GOOS=linux CGO_ENABLED=0` - build the
  guest agent
- `bun run scenarios` - run the end-to-end scenarios on this host (a Mac or a
  KVM Linux host; hosted CI runners cannot run VMs)
- `bun run preflight [-- --scenarios]` - check the boundary, typecheck, build,
  build the guest agent, the network card and the root broker, and the Apple
  helper (signed ad hoc) on a Mac or the Firecracker release on Linux, then run
  the scenarios;
  on Linux run `sudo visor host install --user "$(id -u)"` from this build
  before `--scenarios`. The kernel step builds in Docker as `linux/arm64`: on
  an x86_64 host without arm64 emulation, or with no Docker, build the kernel
  on a host that can and copy its `.build/kernel/<target>` folder here first;
  a kernel at its pinned sha256 is taken as it is

## Driving visor

- Give every run its own `VISOR_HOME` (a short path: a socket path must fit
  104 bytes on macOS) and remove its VMs with `visor vm rm` when done.
- `visor host check --json` says whether the host can run VMs and what is
  missing.
- Every command takes a VM's id or name and prints the API's answer with
  `--json`. A VM has no network unless it is created with
  `--network proxy=<address>` or `--network swap`.
- Hand a guest a secret only as a swap placeholder from `visor secret add`;
  never put a real key in an environment variable, a file or a command line in
  the guest.
