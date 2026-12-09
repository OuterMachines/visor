# visor

Fresh, isolated Linux and macOS VMs on hardware you own. visor boots,
snapshots, saves, forks, runs commands in and networks VMs on an Apple-silicon
Mac (Apple Virtualization) and on a Linux host with KVM (Firecracker), through
one API: a TypeScript library, a `visor` command, and `visor serve`, an HTTP
and JSON socket any language can speak.

It is for people building agent systems who want a new machine per task on a
Mac on their desk or a Linux box with KVM. It is a daemon and a CLI you run
yourself, not a hosted sandbox service.

- **One API on a Mac and on Linux.** Apple Virtualization on Apple silicon,
  Firecracker on Linux with KVM.
- **Save once, start many.** A VM's memory is saved and several VMs restore
  from that one save; each restore gets a new fence, the host's clock and 64
  bytes of fresh entropy, so no two share random state.
- **Cheap disks.** Each VM boots from a copy-on-write clone of its image (an
  APFS clone on a Mac, a reflink or a sparse copy on Linux), and setup
  snapshots skip setup on later boots.
- **Folders in and out while it runs.** Host folders shared into a running VM,
  plus tar copies in and out.
- **No network unless you give one.** By default a VM has no network card. The
  usual way out is a proxy you name, even for programs that ignore proxy
  variables.
- **Secrets the agent never holds.** In swap mode the guest gets a placeholder,
  and visor puts the real key in only on requests to its site, so saves and
  forks hold no secrets.
- **Images free of vendor code.** The guest agent arrives on a read-only disk,
  so an image holds no visor code.
- **A fenced agent.** Every request to the guest carries a lease and epoch; a
  controller that lost the VM is refused.

## Install

visor ships on npm as `@outermachines/visor`, a package per platform with the
`visor` command.

```sh
npm install -g @outermachines/visor
visor host check
```

The `visor` binary finds its image recipes, the guest agent, the Apple helper
and the macOS template builder in `VISOR_ASSETS` when it is set, else in
`../share/visor` or `share/visor` beside the binary, else in the package
folder. A prebuilt agent at `agent/visor-agent-<os>-<arch>` there is used as it
is, and so is one `bun run build:agent` left in `.build/agent` while `guest/`
is unchanged; without either visor builds the agent from `guest/` with Go.

On an Apple-silicon Mac nothing runs as root. On Linux, one command puts in
visor's root broker as the systemd unit `visor-broker.service` and names the
user who may use it:

```sh
sudo visor host install --user "$(id -u)"
```

The broker keeps its own names (`/opt/visor`, `/etc/visor`, `/var/lib/visor`,
and a `visor-` prefix for its cgroups, network namespaces and jails), so it
runs beside any other Firecracker install on the host.

## Quickstart

```sh
visor image build ubuntu-24.04
visor vm create ubuntu-24.04 --name dev --cpus 4 --memory 8G --network swap
visor secret add dev api.github.com --from-env GITHUB_TOKEN
visor exec dev -- uname -a
visor cp ./src dev:/workspace/src
visor shell dev
visor vm save dev --name dev-ready
visor vm fork dev-ready 3
visor vm rm dev
```

The first command that needs it starts `visor serve` for your user. It holds
the lease of every VM the CLI makes, so a VM lives until `visor vm rm`, or
until its `--ttl` runs out when you give one, and the daemon stops every VM it
holds when it exits; `kill $(cat "$VISOR_HOME/serve.pid")` stops it, and its
log is `$VISOR_HOME/serve.log`. Every command takes a VM's id (`vm_…`) or its
name, and `--json` prints the API's answer. `visor exec` and `visor shell` exit
with the guest's exit code, or 128 and the signal's number; a refused request
exits 1 and a mistyped command 2.

`visor exec` streams stdin, so a program in the guest can serve a protocol over
it, such as an MCP server:

```sh
claude mcp add vm-terminals -- visor exec dev -- terminals mcp
```

## From TypeScript

The package's main export is a client of plain promises that talks to
`visor serve` over its socket, starting it when it is not running:

```ts
import { Visor } from "@outermachines/visor"

const visor = await Visor.connect()
const vm = await visor.vms.create({
  image: "ubuntu-24.04",
  network: { mode: "swap" },
})
const { placeholder } = await vm.secrets.add({
  site: "api.github.com",
  value: token,
  paths: ["/repos"],
  methods: ["GET", "POST"],
})
await vm.exec(["gh", "repo", "view"], { env: { GH_TOKEN: placeholder } })
await vm.delete()
```

A VM also has `spawn` (its output as an async iterable, with `write`,
`closeStdin`, `resize`, `signal` and an `exit` promise), `cp.in` and `cp.out`,
`secrets`, `folders`, `save`, `fork`, `network`, `pause`, `resume` and `stats`.
A failure rejects with a `VisorError` whose `code` says what went wrong.
`@outermachines/visor/api/visor` is the same API in Effect, running in your
own process with no daemon: `makeVisor({ home, hypervisor })` gives a `Visor`
whose every operation is an `Effect` that fails with `VisorError`.

## API v0

The library, `visor serve` (`POST /v0/<group>/<operation>` on
`$VISOR_HOME/visor.sock`) and the CLI offer the same operations.

| Operation | What it does |
| --- | --- |
| `host check` | Says whether this host can run VMs, what it can run and what is missing |
| `host install` | Puts in the root broker on Linux, for one user |
| `image build`, `image import`, `image list`, `image rm` | Builds a base image from a recipe in `images/` or imports one from an OCI image, a Dockerfile or an ext4 disk; lists them with their source and id; removes them |
| `vm create` | Boots a VM from an image or a snapshot with CPUs, memory, disk, network, folders and extra read-only disks; returns the VM and its lease |
| `vm list`, `vm show`, `vm stats` | Lists VMs; shows one; samples its CPU, memory, disk and network |
| `vm save`, `vm restore`, `vm fork` | Saves memory and disk; starts one or N VMs from a save, each with a new fence and fresh entropy |
| `vm pause`, `vm resume`, `vm network`, `vm rm` | Quiesces the guest and wakes it; changes its network while it runs; ends it |
| `save list`, `save rm` | Lists saves; removes one |
| `lease renew`, `lease transfer` | Extends a lease; hands the VM to another holder at a higher epoch |
| `secret add`, `secret rm`, `secret ls` | Gives a swap-mode VM a placeholder for a secret kept for one site, its paths and its methods; lists sites and scopes, never values |
| `folder add`, `folder rm`, `folder sync`, `folder ls` | Puts a host folder into a running VM; copies a folder disk's changes back |
| `snapshot begin`, `snapshot commit`, `snapshot abort`, `snapshot ls`, `snapshot rm` | Runs setup once and keeps the disk as a snapshot; lists and removes them |
| `spare keep`, `spare claim` | Keeps booted spares warm and claims one |
| `exec` | Runs a command to completion, with stdin streamed |
| `spawn`, `attach`, `signal` | Starts a process and streams its output, reconnects to it, signals it |
| `shell` | Opens a terminal in the guest (CLI and `exec -t`) |
| `cp`, `survey` | Copies files into and out of the guest by tar; lists what changed |
| `port` | Reaches a port inside the guest from the host |

## Network modes

| Mode | What the guest sees | For |
| --- | --- | --- |
| `none` (default) | No network card | Work that needs no network |
| `proxy=<address>` | DHCP and DNS from visor's network card; every name resolves to an address in 198.18.0.0/15; every TCP connection leaves as an HTTP `CONNECT name:port` to your proxy; UDP reaches only that DNS | Every task VM, including browsers and programs that ignore proxy variables |
| `swap[=<upstream>]` | The same card, aimed at visor's own swapping proxy, which passes traffic on directly or through your upstream proxy | Agents that call APIs with keys they must never hold |
| `nat` | A direct uplink to the public internet only, with private ranges, CGNAT, link-local and cloud metadata, loopback, multicast and IPv6 ULA blocked | Setup snapshots only, never with `vm save` |

A VM restored from a save still reaches the names it looked up, and
`vm network` changes the proxy address while the VM runs.

Who decides where a VM may connect:

- **`proxy=<address>`**: your proxy decides. visor's card hands it every
  connection and refuses nothing itself.
- **`swap` with an upstream**: the upstream decides. visor's swapping proxy
  passes every connection to it, and refuses only what breaks a secret's scope.
- **`swap` with no upstream**: visor's swapping proxy dials the destination
  itself, so it refuses, with `403` and an `X-Visor-Refusal` reason, any
  address that is not public: loopback, the private ranges, CGNAT
  (100.64.0.0/10), link-local (cloud metadata at 169.254.169.254 among them),
  IPv6 ULA, link-local and loopback, multicast, unspecified, and every address
  of this host. It checks the address it actually connected to, so a name that
  resolves, or later resolves again, to such an address is refused too.

A proxy address may carry a user and password (`http://user:password@host:port`).
visor keeps them in memory only: every answer, `--json` output, VM record and
save shows `user:***@host:port`. Give them without putting them on the command
line with `--network-from-env <VARIABLE>`, which reads the network
(`proxy=...` or `swap=...`) from that variable on `vm create`, `vm network`,
`vm restore`, `vm fork` and `snapshot begin`. A restore or fork in the process
that saved the VM reuses the network it had; one from another process, or after
`visor serve` restarts, needs the network given again, as in
`visor vm restore <save> --network-from-env VISOR_NETWORK`.

## Secret swapping

`secret add` keeps a secret for one site and returns a placeholder
(`visorsecret` and 32 hex digits, or a prefix of your choice). You hand the
guest the placeholder as you would the key, such as in an environment
variable. visor's swapping proxy puts the real value in only on the way out to
that site.

- **Where it swaps.** In request headers, including inside a Basic credential
  (`curl -u user:$TOKEN`), and nowhere else.
- **Scope.** One site, over HTTPS only, and if you say so, path prefixes and
  HTTP methods.
- **Refusals.** A request that carries a placeholder to any other host, in its
  hostname, path, query, headers or body, is refused before the name is
  resolved, and so is one outside the secret's paths or methods. While a
  placeholder exists, a body over 64 MiB is refused, since it cannot be
  searched.
- **No way around it.** visor inspects a VM's connections only once it holds a
  placeholder. When one is made, every connection it was not inspecting ends:
  tunnels, open WebSockets and bodies still arriving.
- **Trust.** visor makes a certificate authority for each swap-mode VM and
  points every `exec` and `spawn` at it through `SSL_CERT_FILE`,
  `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`, `GIT_SSL_CAINFO` and
  `NODE_EXTRA_CA_CERTS`.
- **Where the value lives.** In visor's memory for as long as the lease, never
  on disk and never in the guest. A memory save or a snapshot holds only
  placeholders. A fork copies the table as it stood when the save was made,
  values included, under its own lease, so it works at once and never holds a
  secret added after the save; visor keeps that copy in the memory of the
  process that saved, until `save rm`. A VM restored from a save, or forked from
  a save another process made, has its placeholders but not their values:
  `secret add --placeholder <the old one>` binds the same placeholder again, so
  a config file that holds it keeps working. A placeholder given to
  `secret add` must be one visor would make: the prefix and 32 lowercase hex
  digits.

Limits: a program that pins its certificates, or reads none of those five
variables, gets no swap, and a placeholder it sends goes nowhere. Programs
that speak something other than HTTPS to the secret's site get no swap.

## Leases and fencing

`vm create`, `vm restore` and `vm fork` return the VM and a lease: an id, an
epoch and a token of 32 random bytes. Every later call carries it.
`lease transfer` raises the epoch and returns a new token, and so does every
restore and fork, so an old holder is refused by the Apple helper, the
Firecracker broker and the guest agent alike. On a Mac the token is the key
that signs each request to the helper, which refuses a request older than 30
seconds, more than 5 seconds in the future, or seen before. A lease may carry
an expiry, which `lease renew` extends. When it passes, visor stops the VM;
until then the holder of the expired lease may still `vm rm` it.

## Images

`visor image build ubuntu-24.04` builds the Linux base image from its recipe in
`images/`. Every input is pinned by digest: the builder container, the Ubuntu
archive as it stood at a fixed snapshot, and a lock of every package with its
SHA-256. The build runs without network, and the image is known by the digest
it came out with. On a Mac the image boots Ubuntu's own kernel; on Firecracker,
visor's own kernel (`bun run build:kernel`, see `kernel/README.md`; it builds
in a `linux/arm64` container, so an x86_64 Linux host needs arm64 emulation,
or a kernel built elsewhere copied in). Either way its first process is
`/sbin/visor-init`, visor's static init, which mounts the system folders,
brings up the network, finds the agent disk by its label `visor-agent` and
runs the agent.

`visor image build macos [--ipsw <file>]` builds a macOS base image on an
Apple-silicon Mac. Without `--ipsw` it downloads the latest macOS restore image
Apple offers for this Mac, checks its SHA-1 against Apple's catalog, keeps it
in `$VISOR_HOME/cache/macos/restore-image` for reuse, installs macOS into a
64 GiB disk, runs first boot, patches it offline so the guest mounts visor's
read-only agent disk (`VisorAttached`) and dials in over vsock, and settles it
before sealing. An interrupted build resumes from its last step on the next
`visor image build macos`. A macOS VM boots with 4 CPUs and 4 GiB memory by
default, shares folders live over virtiofs, supports `exec`, `spawn`, `shell`
(`/bin/zsh -l`), `cp`, `survey`, `port`, `pause`/`resume`, and `proxy`/`swap`
networking with secret swapping. Following Apple Virtualization's limits, a Mac
runs at most two macOS VMs at once (across every app), and macOS VMs do not
support `vm save`, `vm restore`, `vm fork`, `snapshot` or `spare`.

`visor image import <source> [--name <n>]` makes an image from:

- `oci:<registry>/<repository>@sha256:<digest>` (or `:<tag>`), pulled for this
  host's architecture into `$VISOR_HOME/cache/oci`;
- `dockerfile:<context folder>[#<Dockerfile>]`, built with Docker;
- `ext4:<disk file>`, an ext4 root disk of your own.

visor turns the image's layers into an ext4 root disk labelled `visor-root`,
adds `/sbin/visor-init` and the image's config at `/etc/visor/image.json`, and
boots it on visor's own kernel. Before it keeps the image it boots it once:
an image whose VM does not reach the agent within 30 seconds, or stops before
it does, is refused with the console's last lines as soon as either happens,
and nothing is kept. `image list` shows each image's
source and id, the digest of its root disk, source, kernel and init together.
Commands in an imported image run with its `Env`, `WorkingDir` and `User`,
and a bare program name is found on its `PATH`, as `docker run` does; a
command's own `--cwd` and `-e` win.

On Firecracker the root broker keeps each imported root disk under
`/var/lib/visor/state/images`, one folder per namespace, reading it from your
file as your user. It checks the disk's digest when it starts and before every
VM it clones from it, and boots it with visor's kernel and
`init=/sbin/visor-init`, the address coming from `ip=`. Saves, forks and
snapshots work from an imported image as from a built one, and `image rm`
refuses while a VM, save or snapshot uses it. On Linux an `ext4:` disk gets
`/sbin/visor-init` with the host's `debugfs` when it has one, and a
`dockerfile:` source needs a Docker the user can reach. There, where the
image's `/etc/resolv.conf` is missing, holds no `nameserver`, is a link that
leads nowhere (systemd's stub, say) or is not a regular file (a FIFO, a device
or a folder, which visor-init never reads from), visor-init writes one from the
kernel's `ip=` answer; it replaces the link rather than writing through it.

visor reads an image's layers as untrusted input and refuses one past its
limits, naming the limit (`resource_exhausted`): 8 GiB for one blob as
declared and as received, 32 GiB for all layers' declared sizes together
(checked before any layer is downloaded), 32 GiB for all layers unpacked,
2,000,000 tar entries, 256 layers, 64 KiB of extended attributes on one file,
1 MiB for one tar extended header, 4 MiB for a manifest or index, 16 MiB for a
config, 64 KiB for a registry's token answer, and 64 GiB for the root disk
(made or given as `ext4:`). Registry answers are read as a stream and stopped
at the limit. As containerd does, a tar's global extended headers are not
applied to the entries after them, and whiteouts hide only what lower layers
hold.

The guest agent is a static Go binary on a read-only disk visor builds and
attaches to every VM, so the image holds no visor code. Extra read-only disks
of your own attach the same way.

## Security model

- **Owner-only state.** `VISOR_HOME` (else `~/Library/Application
  Support/visor` on macOS, `${XDG_DATA_HOME:-~/.local/share}/visor` on Linux)
  is mode 0700, lease files 0600. `visor serve`'s socket is 0600 inside that
  folder, so only its owner reaches it.
- **No root on a Mac.** The Apple helper runs as you, signed with the
  virtualization entitlement.
- **One root broker on Linux,** for the user `host install` names. It runs
  each VM under Firecracker's jailer in its own cgroup and network namespace.
- **No network by default,** and `nat` only while a setup snapshot is built.
- **Fenced at every layer.** A stale lease is refused by the helper or broker
  and by the guest agent.
- **The guest is not trusted.** It sees placeholders, never secret values, and
  reaches the network only through visor's card.
- **Folders stay folders.** On a Mac a folder is a virtio file-system share:
  the guest's kernel resolves every link in it, so a link the guest makes to a
  host path leads nowhere outside the VM. On Firecracker `folder sync` and
  `cp` out unpack the guest's files into an empty folder first, then move them
  in without following any link already in the host folder; an entry that
  would land through a link or a file there is refused and named, and the rest
  is copied. A link the guest made comes back as a link, never followed.

## Platforms

| Host | Hypervisor | Guests |
| --- | --- | --- |
| macOS 14 or newer on Apple silicon | Apple Virtualization | Linux arm64, macOS arm64 |
| Linux arm64 or x64 with KVM and cgroup v2 | Firecracker | Linux of the host's architecture |

## Working on visor

visor is developed in the Outer repository, at `packages/visor`; this
repository is a snapshot of that folder. A pull request here is applied there
and comes out in the next snapshot. `AGENTS.md` holds the rules and commands.

## License

Apache-2.0. `NOTICE` credits the code visor adapts from Lume, Cua's network
gateway and gvisor-tap-vsock.
