# visor's kernels

visor builds its own Linux guest kernels from one kernel.org longterm release:
one for Apple Virtualization on an Apple-silicon Mac, and one per architecture
for Firecracker. Everything a guest needs is built in; there are no modules, so
an image needs nothing from `/lib/modules` to boot, mount its folders or run
Docker.

| Target               | Format                      | Config                       |
| -------------------- | --------------------------- | ---------------------------- |
| `apple-arm64`        | uncompressed arm64 `Image`  | `config-apple-arm64`         |
| `firecracker-arm64`  | uncompressed arm64 `Image`  | `config-firecracker-arm64`   |
| `firecracker-x86_64` | ELF `vmlinux`               | `config-firecracker-x86_64`  |

## The release

`pins.json` pins linux 6.1.194 from the 6.1 longterm series by URL on
cdn.kernel.org, sha256 and size. 6.1 is the newest longterm series Firecracker
tests guests on: its v1.13 CI publishes guest kernels for 5.10 and 6.1 only
(visor's Firecracker places booted that CI's `vmlinux-6.1.141` until now). The
same release serves the Mac, so one source tree and one set of fragments make
all three kernels.

The sha256 comes from kernel.org's `sha256sums.asc` for `v6.x`, whose clear
signature was checked with `gpgv` inside the builder image (`--network none`)
against the kernel.org checksum autosigner key,
`B8868C80BA62A1FFFAF5FDA9632D3A06589DA6B1`, fetched from kernel.org's own
Web Key Directory on cdn.kernel.org. `pins.json` records where each came from.

The builder is visor's pinned `ubuntu@sha256:008173c2…` image (the one the
ubuntu-24.04 recipe uses), run as `linux/arm64`. Its tools (`pins.json`
`builder.packages`) come from the same Ubuntu snapshot as that recipe: visor
fetches the snapshot's indexes and the `.deb` closure by sha256 into a cache,
then apt installs them from that folder inside the container, checking the
snapshot's `InRelease` against Ubuntu's archive keyring. x86_64 is
cross-compiled with `gcc-x86-64-linux-gnu`. After those fetches nothing in the
build reaches the network: every container runs with `--network none`.

## How each config was made

Each `config-*` is a full `.config`, made inside the builder from the pinned
source by `scripts/build-kernel.ts --refresh-config`:

1. `make ARCH=<arch> defconfig` (`x86_64_defconfig` for x86_64).
2. Every `=m` turned to "is not set", so only defconfig's built-ins stay.
3. `scripts/kconfig/merge_config.sh` with `kernel/configs/kvm_guest.config`
   and the target's fragments from `fragments/`, then the `=m` step again.
4. `make olddefconfig`, then every line of every fragment is checked against
   the result; a value Kconfig did not keep stops the refresh.

| Fragment                   | Holds                                                     | Targets              |
| -------------------------- | --------------------------------------------------------- | -------------------- |
| `guest.config`             | no modules, `-visor`, `/proc/config.gz`, virtio, vsock, ext4, overlayfs, fuse, tmpfs, devtmpfs, cgroup v2 controllers, namespaces, seccomp, nftables, iptables, bridge, veth, tun, sysrq | all |
| `docker.config`            | the options Docker's `contrib/check-config.sh` lists as generally necessary and as optional for cgroups, iptables, IPVS, ext4, overlay and ipvlan/macvlan networks and their encryption, and ftp/tftp NAT; not SELinux, AppArmor, btrfs, zfs, devicemapper or `RT_GROUP_SCHED` | all |
| `apple-arm64.config`       | PCI host, virtio-pci, virtiofs                            | `apple-arm64`        |
| `firecracker.config`       | virtio-mmio with command-line devices, 8250 serial console | both Firecracker     |
| `firecracker-arm64.config` | serial from the device tree, PL031 clock                  | `firecracker-arm64`  |
| `firecracker-x86_64.config`| ACPI, PVH boot, i8042 (Firecracker's reboot)              | `firecracker-x86_64` |

`BPF_JIT` is absent: in 6.1 it needs modules. BPF programs, cgroup device
filters and seccomp run on the interpreter.

## Building

```sh
bun run --cwd packages/visor build:kernel                       # all three
bun run --cwd packages/visor build:kernel -- --target apple-arm64
bun run --cwd packages/visor build:kernel -- --output <folder>
bun run --cwd packages/visor build:kernel -- --refresh-digests  # pin new outputs
```

The tarball is fetched once into `.build/kernel/cache/sha256-<digest>/` and a
download that does not match the pin is refused and not kept. The toolchain's
`.deb`s are cached in `.build/kernel/toolchain/`. A build copies the committed
config, runs `make olddefconfig` and stops if that changed anything, so the
committed file is exactly what is built. Each kernel lands in
`.build/kernel/<target>/<sha256>.Image` or `<sha256>.vmlinux`, with
`<sha256>.json` (and `manifest.json`, the newest) naming the tarball's URL and
digest, the config's digest, the builder image, the Ubuntu snapshot, the
digest of the toolchain's lock, the output's digest and size, the release
string and the build's time.

Builds are byte-reproducible. Every build sets `SOURCE_DATE_EPOCH` and
`KBUILD_BUILD_TIMESTAMP` from the release date (the tarball's `Makefile`
modification time), `KBUILD_BUILD_USER` and `KBUILD_BUILD_HOST` to `visor`,
`KBUILD_BUILD_VERSION` to 1 and `LOCALVERSION` to nothing, maps the source
folder out of every path with `-ffile-prefix-map`, and runs under `umask 022`;
the configs set no randomized structure layout and no module signing. The
manifest records these under `reproducible`.

`pins.json` `outputs` pins each target's kernel by sha256 and size. A build
whose kernel differs from its pin is refused and nothing is kept, and a target
already built with its pinned digest is not built again. visor checks the pin
again when it boots a kernel. After a deliberate change to an input (the
tarball, a config, the builder or its toolchain), build with
`--refresh-digests` to pin the new kernels, then build again without it to
prove the second build matches.

The builder runs as `linux/arm64`, and there is one builder. An Apple-silicon
Mac (Docker Desktop's engine is arm64) or an arm64 Linux host runs it
natively. An x86_64 Linux host runs it only with arm64 emulation registered
with `binfmt_misc` (`qemu-user-static`), and then slowly. Where Docker is
unreachable or cannot run `linux/arm64`, `build:kernel` stops before fetching
anything and says so. A kernel built elsewhere serves instead: copy that
host's `.build/kernel/<target>` folder (`manifest.json` and the
`<sha256>.Image` or `<sha256>.vmlinux` it names) into this host's
`.build/kernel/<target>`. A kernel whose manifest and file match `pins.json`
is taken as already built, here and in `bun run preflight`.

Two `build:kernel` runs may share one output folder at once, as the release
build does for Firecracker's two architectures: the tarball download and the
toolchain fetch happen under `shared-inputs.lock` (it holds the owner's pid; a
lock whose process is gone is taken over), each download goes to a partial
file of its own and is stopped past the pinned size, each build works in a
folder of its own, and each manifest is renamed into place whole.

## Refreshing

To move to a newer 6.1 release (or another longterm series):

1. Fetch `https://cdn.kernel.org/pub/linux/kernel/v6.x/sha256sums.asc` and the
   autosigner key from kernel.org's Web Key Directory, and run
   `gpgv --keyring <key> sha256sums.asc` in the builder image with
   `--network none`; it must say "Good signature" from
   `B8868C80BA62A1FFFAF5FDA9632D3A06589DA6B1`.
2. Put the new version, URL, sha256 and size into `pins.json` with where they
   were checked.
3. Run `build:kernel -- --refresh-config` and read the diff of each
   `config-*`; a fragment option the new release dropped or renamed stops the
   refresh and is named.
4. Build all three with `--refresh-digests`, build them again without it
   into another `--output` folder (it must match), and boot them (`visor`'s
   scenarios on a Mac and on a KVM Linux host).

A change to a fragment needs only step 3 and 4.
