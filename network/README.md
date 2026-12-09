# VM network (`visor-network`)

The network behind a VM's network card. It is a user-mode network on the host,
for one VM, that opens every connection the guest makes as an HTTP `CONNECT`
through a proxy (visor's swapping proxy, or a proxy the caller names), so
programs that ignore proxy variables (browsers, native apps,
`curl --noproxy '*'`) reach the web under the same rules as the VM's commands.

It is adapted from Cua's network gateway (cua-netgw), which is built on
gvisor-tap-vsock: `NOTICE` says which files and how, and `LICENSES` holds
their licenses.

## What the guest sees

- DHCP and DNS at the gateway address. The guest needs no setting of its own.
- DNS answers every name with an address of its own range (`198.18.0.0/15` by
  default) and appends the pair to the `names` file, so a VM restored from saved
  memory, onto a new process, still reaches the names it looked up. IPv6 and
  other record types get no answer, and names without a dot, `.local`,
  `localhost` and reverse zones it did not hand out get NXDOMAIN.
- Each TCP connection is opened as `CONNECT <name>:<port>` to the proxy,
  or `CONNECT <address>:<port>` for a connection made to an address outside the
  range, with the credential in the egress file. The guest's connection is
  accepted only once the proxy answers 200, and is reset otherwise. A refusal's
  reason is read from one header, `refusal_header` in the configuration.
- UDP reaches only the resolver, whatever address it is sent to. Nothing else
  leaves.

## Running it

`visor-network -config <file>` takes a JSON configuration:

- `subnet`, `gateway_ip`, `gateway_mac`: the VM's network. `guest_ip` and
  `guest_mac` together pin the guest's address.
- `listen`: `vfkit` (`unixgram://<path>`, Apple Virtualization's file-handle
  network device, after a `VFKT` greeting), `tap` (a Linux tap device by name,
  opened in this process's own network namespace) or `tap_socket` (a Unix socket
  path where root hands over an open tap device: the process takes one
  descriptor, from a sender whose uid is 0, of a tap device without packet
  information, answers `ok`, and stops listening).
- `egress_file`: holds the proxy's address with its credential. It is read
  again whenever it changes, so whoever owns the credential can replace it while
  the VM runs; while it is missing, every connection is refused.
- `refusal_header`: the header in which the proxy gives a refusal's reason,
  `X-Visor-Refusal` (visor's swapping proxy's) when absent.
- `refusal_subject`: who the log says answered a refused connection, `the
  proxy` when absent (lowercase letters and spaces, at most 64).
- `names`, `name_range`, `ready_file`, `log_level`, `dial_timeout_seconds`.

It writes its process id to `ready_file` once it listens, serves one VM, and
exits when that VM's device disconnects or the process that started it ends.

`bun run --cwd packages/visor build:network` builds it for darwin-arm64,
linux-arm64 and linux-x64 into `packages/visor/.build/`, with the Go toolchain
`src/network/program.ts` pins.
`build:apple` places the darwin build beside visor's Apple helper in
`.build/apple/release/`, where the helper looks for it; Outer's Apple
Virtualization packs carry it beside their helper too, and each Firecracker
release folder carries its Linux build as `network`.
