import { FIRECRACKER_HOST_ENVIRONMENT } from "#visor/firecracker/host-process"
import { Effect, Option, Ref, Schema, Stream } from "effect"
import { FileSystem } from "effect/FileSystem"
import { Path } from "effect/Path"
import type { Scope } from "effect/Scope"
import {
  FIRECRACKER_NETWORK_CARD,
  FIRECRACKER_SETUP_UPLINK,
  firecrackerSetupUplinkPair,
} from "#visor/firecracker/egress-route"
import {
  LinuxHostProcessError,
  type LinuxHostKernelApi,
  type LinuxHostSpawnRequest,
} from "#visor/firecracker/linux-host-adapter"

const REMEMBERED_CONSOLES = 256
const ownedPath = Schema.String.check(
  Schema.isPattern(/^\/(?:[A-Za-z0-9_.-]+\/)*[A-Za-z0-9_.-]+$/u),
  Schema.makeFilter((value) =>
    value.split("/").some((segment) => segment === ".." || segment === ".")
      ? "Owned paths cannot traverse directories."
      : undefined,
  ),
)

export const LinuxHostKernelConfigSchema = Schema.Struct({
  cgroupRoot: ownedPath,
  logRoot: ownedPath,
  namespacePrefix: Schema.String.check(
    Schema.isPattern(/^[A-Za-z0-9_-]{1,24}$/u),
  ),
  deadlineMs: Schema.Int.check(
    Schema.isBetween({ minimum: 1_000, maximum: 60_000 }),
  ),
  setupUplink: Schema.Struct({
    hostInterfacePrefix: Schema.String.check(
      Schema.isPattern(/^[a-z][a-z0-9]{1,7}$/u),
    ),
    namespaceTable: Schema.String.check(
      Schema.isPattern(/^[a-z][a-z0-9_]{1,31}$/u),
    ),
    hostTablePrefix: Schema.String.check(
      Schema.isPattern(/^[a-z][a-z0-9_]{1,23}$/u),
    ),
    ruleCommentPrefix: Schema.String.check(
      Schema.isPattern(/^[a-z][a-z0-9-]{1,23}$/u),
    ),
    addressBlock: Schema.Int.check(
      Schema.isBetween({ minimum: 16, maximum: 224 }),
    ),
  }),
})

type LinuxHostKernelConfig = Schema.Schema.Type<
  typeof LinuxHostKernelConfigSchema
>

const kernelFailure = (operation: string, message: string) =>
  new LinuxHostProcessError({
    code: "spawn_failed",
    operation,
    message,
  })

export const makeLinuxHostKernel = (
  configuration: LinuxHostKernelConfig,
): Effect.Effect<
  LinuxHostKernelApi,
  LinuxHostProcessError,
  FileSystem | Path | Scope
> =>
  Effect.gen(function* () {
    const config = yield* Schema.decodeUnknownEffect(
      LinuxHostKernelConfigSchema,
    )(configuration).pipe(
      Effect.mapError(() =>
        kernelFailure(
          "configuration",
          "Linux kernel configuration was refused.",
        ),
      ),
    )
    const fileSystem = yield* FileSystem
    const path = yield* Path
    const scope = yield* Effect.scope
    const counter = yield* Ref.make(0)
    const consoles = yield* Ref.make(new Map<string, string>())
    const io = <A, E, R>(operation: string, action: Effect.Effect<A, E, R>) =>
      action.pipe(
        Effect.mapError(() =>
          kernelFailure(operation, "Linux host operation failed."),
        ),
      )
    const requireHost = Effect.suspend(() =>
      process.platform === "linux" && process.getuid?.() === 0
        ? Effect.void
        : Effect.fail(
            new LinuxHostProcessError({
              code: "permission_denied",
              operation: "linux_host",
              message:
                "The kernel service requires an admitted privileged Linux host.",
            }),
          ),
    )
    const withinRoot = (target: string) =>
      target.startsWith(`${config.cgroupRoot}/`) &&
      !target.split("/").some((segment) => segment === ".." || segment === ".")
    const deadline = <A, E, R>(
      operation: string,
      action: Effect.Effect<A, E, R>,
    ) =>
      action.pipe(
        Effect.timeoutOrElse({
          duration: config.deadlineMs,
          orElse: () =>
            Effect.fail(
              kernelFailure(
                operation,
                "Linux host operation exceeded its deadline.",
              ),
            ),
        }),
      )
    const utility = (
      operation: string,
      executable: string,
      argv: ReadonlyArray<string>,
      input?: string,
    ) =>
      Effect.acquireUseRelease(
        Effect.try({
          try: () =>
            Bun.spawn({
              cmd: [executable, ...argv],
              stdin:
                input === undefined
                  ? "ignore"
                  : new TextEncoder().encode(input),
              stdout: "pipe",
              stderr: "ignore",
              env: { ...FIRECRACKER_HOST_ENVIRONMENT },
            }),
          catch: () =>
            kernelFailure(operation, "Linux utility could not start."),
        }),
        (child) =>
          io(
            operation,
            Effect.tryPromise(() =>
              Promise.all([new Response(child.stdout).text(), child.exited]),
            ),
          ).pipe(
            Effect.flatMap(([output, code]) =>
              code === 0 && output.length <= 1_048_576
                ? Effect.succeed(output)
                : Effect.fail(
                    kernelFailure(
                      operation,
                      "Linux utility refused the operation.",
                    ),
                  ),
            ),
            (action) => deadline(operation, action),
          ),
        (child) =>
          Effect.sync(() => {
            if (child.exitCode === null) child.kill()
          }).pipe(
            Effect.andThen(Effect.tryPromise(() => child.exited)),
            Effect.ignore,
          ),
      )
    const childCgroups = (
      directory: string,
    ): Effect.Effect<ReadonlyArray<string>, LinuxHostProcessError> =>
      Effect.gen(function* () {
        const names = yield* io(
          "read_cgroup_children",
          fileSystem.readDirectory(directory),
        )
        const children: Array<string> = []
        for (const name of names) {
          const child = path.join(directory, name)
          const information = yield* io("stat_cgroup", fileSystem.stat(child))
          if (information.type === "Directory") children.push(child)
        }
        return children
      })
    const groupPids = (
      directory: string,
    ): Effect.Effect<ReadonlyArray<number>, LinuxHostProcessError> =>
      Effect.gen(function* () {
        const contents = yield* io(
          "read_cgroup_processes",
          fileSystem.readFileString(path.join(directory, "cgroup.procs")),
        )
        const pids = contents.split(/\s+/u).filter(Boolean).map(Number)
        for (const child of yield* childCgroups(directory))
          pids.push(...(yield* groupPids(child)))
        return pids
      })
    const processIdentity = (pid: number) =>
      Effect.gen(function* () {
        const root = `/proc/${pid}`
        const present = yield* io("process_present", fileSystem.exists(root))
        if (!present) return null
        const status = yield* io(
          "process_status",
          fileSystem.readFileString(path.join(root, "status")),
        )
        const command = yield* io(
          "process_name",
          fileSystem.readFileString(path.join(root, "comm")),
        )
        const stat = yield* io(
          "process_identity",
          fileSystem.readFileString(path.join(root, "stat")),
        )
        const group = yield* io(
          "process_cgroup",
          fileSystem.readFileString(path.join(root, "cgroup")),
        )
        return {
          pid,
          status,
          command: command.trim(),
          startTime: stat.slice(stat.lastIndexOf(")") + 2).split(" ")[19],
          group,
        }
      })
    const awaitReady = (
      request: LinuxHostSpawnRequest,
      launcherExit: Ref.Ref<number | null>,
    ) =>
      deadline(
        "process_readiness",
        Effect.gen(function* () {
          for (;;) {
            const code = yield* Ref.get(launcherExit)
            if (code !== null && code !== 0)
              return yield* Effect.fail(
                kernelFailure(
                  "process_readiness",
                  "The launcher failed before readiness.",
                ),
              )
            if (
              yield* io(
                "socket_ready",
                fileSystem.exists(request.readiness.socketPath),
              )
            ) {
              for (const pid of yield* groupPids(request.cgroupPath)) {
                const identity = yield* processIdentity(pid)
                if (
                  identity === null ||
                  identity.command !== request.readiness.processName
                )
                  continue
                const uid = identity.status.match(
                  /^Uid:\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)$/mu,
                )
                const gid = identity.status.match(
                  /^Gid:\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)$/mu,
                )
                const expectedGroup = request.cgroupPath.slice(
                  "/sys/fs/cgroup".length,
                )
                const actualGroup = identity.group.trim().replace(/^0::/u, "")
                if (
                  uid === null ||
                  gid === null ||
                  uid
                    .slice(1)
                    .some((value) => Number(value) !== request.readiness.uid) ||
                  gid
                    .slice(1)
                    .some((value) => Number(value) !== request.readiness.gid) ||
                  !(
                    actualGroup === expectedGroup ||
                    actualGroup.startsWith(`${expectedGroup}/`)
                  )
                ) {
                  return yield* Effect.fail(
                    kernelFailure(
                      "process_confinement",
                      "The actual child did not retain its declared identity and cgroup.",
                    ),
                  )
                }
                return identity
              }
            }
            yield* Effect.sleep(20)
          }
        }),
      )
    const spawnInCgroup: LinuxHostKernelApi["spawnInCgroup"] = (request) =>
      Effect.gen(function* () {
        yield* requireHost
        if (
          !withinRoot(request.cgroupPath) ||
          !path.isAbsolute(request.executable) ||
          request.readiness.uid === 0 ||
          request.readiness.gid === 0
        )
          return yield* Effect.fail(
            kernelFailure(
              "spawn_contract",
              "Process launch escaped its declared host custody.",
            ),
          )
        const canonicalCgroup = yield* io(
          "canonical_cgroup",
          fileSystem.realPath(request.cgroupPath),
        )
        if (canonicalCgroup !== request.cgroupPath)
          return yield* Effect.fail(
            kernelFailure(
              "spawn_contract",
              "Process cgroup must resolve to its owned path.",
            ),
          )
        yield* io(
          "create_logs",
          fileSystem.makeDirectory(config.logRoot, {
            recursive: true,
            mode: 0o700,
          }),
        )
        const sequence = yield* Ref.updateAndGet(counter, (value) => value + 1)
        const log = path.join(config.logRoot, `${request.role}-${sequence}`)
        yield* Ref.update(consoles, (current) => {
          const next = new Map(current).set(request.cgroupPath, `${log}.stdout`)
          for (const cgroupPath of next.keys()) {
            if (next.size <= REMEMBERED_CONSOLES) break
            next.delete(cgroupPath)
          }
          return next
        })
        const child = yield* Effect.try({
          try: () =>
            Bun.spawn({
              cmd: [request.executable, ...request.argv],
              cgroup: request.cgroupPath,
              stdin: "ignore",
              stdout: "pipe",
              stderr: "pipe",
              env: { ...FIRECRACKER_HOST_ENVIRONMENT },
            }),
          catch: () =>
            kernelFailure(
              "atomic_cgroup_spawn",
              "The child could not be born in its declared cgroup.",
            ),
        })
        const launcherExit = yield* Ref.make<number | null>(null)
        yield* Effect.forkIn(
          Effect.tryPromise(() => child.exited).pipe(
            Effect.matchEffect({
              onFailure: () => Ref.set(launcherExit, -1),
              onSuccess: (code) => Ref.set(launcherExit, code),
            }),
          ),
          scope,
        )
        for (const [stream, suffix] of [
          [child.stdout, "stdout"],
          [child.stderr, "stderr"],
        ] as const) {
          yield* Effect.forkIn(
            Stream.fromReadableStream({
              evaluate: () => stream,
              onError: () =>
                kernelFailure("process_log", "Process output stream failed."),
            }).pipe(Stream.run(fileSystem.sink(`${log}.${suffix}`))),
            scope,
          )
        }
        const identity = yield* awaitReady(request, launcherExit).pipe(
          Effect.onError(() =>
            io(
              "failed_launch_fence",
              fileSystem.writeFileString(
                path.join(request.cgroupPath, "cgroup.kill"),
                "1",
              ),
            ).pipe(
              Effect.andThen(Effect.tryPromise(() => child.exited)),
              Effect.ignore,
            ),
          ),
        )
        const exited = Effect.gen(function* () {
          for (;;) {
            const current = yield* processIdentity(identity.pid)
            if (current === null || current.startTime !== identity.startTime)
              return (yield* Ref.get(launcherExit)) ?? 0
            yield* Effect.sleep(20)
          }
        })
        return { pid: identity.pid, exited }
      })
    const removeCgroup: LinuxHostKernelApi["removeCgroup"] = (directory) =>
      Effect.gen(function* () {
        yield* requireHost
        if (!withinRoot(directory))
          return yield* Effect.fail(
            kernelFailure(
              "remove_cgroup",
              "Cgroup removal escaped its owned root.",
            ),
          )
        for (const child of yield* childCgroups(directory))
          yield* removeCgroup(child)
        return yield* utility("remove_cgroup", "/usr/bin/rmdir", [directory])
      })
    const ownedNamespace = (operation: string, networkNamespace: string) =>
      Effect.gen(function* () {
        const name = path.basename(networkNamespace)
        if (
          !name.startsWith(config.namespacePrefix) ||
          !/^[A-Za-z0-9_-]{1,128}$/u.test(name) ||
          !["/var/run/netns", "/run/netns"].includes(
            path.dirname(networkNamespace),
          )
        )
          return yield* Effect.fail(
            kernelFailure(
              operation,
              "The operation escaped its owned network namespace.",
            ),
          )
        return name
      })
    const preparedInterfaces = yield* Ref.make(new Map<string, number>())
    const prepareGuestInterface: LinuxHostKernelApi["prepareGuestInterface"] = (
      networkNamespace,
      uid,
    ) =>
      Effect.gen(function* () {
        yield* requireHost
        const name = yield* ownedNamespace("guest_interface", networkNamespace)
        if (!Number.isInteger(uid) || uid <= 0 || uid > 4_294_967_295)
          return yield* Effect.fail(
            kernelFailure(
              "guest_interface",
              "Guest interface escaped owned namespace or UID.",
            ),
          )
        const existing = (yield* Ref.get(preparedInterfaces)).get(name)
        if (existing !== undefined)
          return existing === uid
            ? undefined
            : yield* Effect.fail(
                kernelFailure(
                  "guest_interface",
                  "Guest interface UID changed.",
                ),
              )
        const ip = (arguments_: ReadonlyArray<string>) =>
          utility("guest_interface", "/usr/sbin/ip", [
            "netns",
            "exec",
            name,
            "/usr/sbin/ip",
            ...arguments_,
          ])
        yield* ip([
          "tuntap",
          "add",
          "dev",
          "tap0",
          "mode",
          "tap",
          "user",
          String(uid),
        ])
        yield* Effect.gen(function* () {
          yield* ip([
            "link",
            "set",
            "dev",
            "tap0",
            "address",
            "02:FC:00:00:00:06",
          ])
          yield* ip(["address", "add", "169.254.0.22/30", "dev", "tap0"])
          yield* ip(["link", "set", "dev", "tap0", "up"])
          yield* ip(["link", "set", "dev", "lo", "up"])
          yield* Ref.update(preparedInterfaces, (current) =>
            new Map(current).set(name, uid),
          )
        }).pipe(
          Effect.onError(() =>
            ip(["link", "delete", "dev", "tap0"]).pipe(Effect.ignore),
          ),
        )
        return yield* Effect.void
      })
    const attachNetworkCard: LinuxHostKernelApi["attachNetworkCard"] = (
      networkNamespace,
    ) =>
      Effect.gen(function* () {
        yield* requireHost
        const name = yield* ownedNamespace("network_card", networkNamespace)
        const card = FIRECRACKER_NETWORK_CARD
        const ip = (arguments_: ReadonlyArray<string>) =>
          utility("network_card", "/usr/sbin/ip", ["-n", name, ...arguments_])
        const links = yield* ip(["-j", "link", "show"]).pipe(
          Effect.flatMap((output) =>
            Schema.decodeUnknownEffect(
              Schema.fromJsonString(
                Schema.Array(Schema.Struct({ ifname: Schema.String })),
              ),
            )(output).pipe(
              Effect.mapError(() =>
                kernelFailure(
                  "network_card",
                  "A Linux utility answered with an unreadable listing.",
                ),
              ),
            ),
          ),
          Effect.map((listed) => new Set(listed.map((link) => link.ifname))),
        )
        if (links.has(card.bridge) && links.has(card.device))
          return yield* Effect.void
        if (!links.has(card.guestDevice) || links.has(card.bridge))
          return yield* Effect.fail(
            kernelFailure(
              "network_card",
              "The VM's network namespace is not as the broker left it.",
            ),
          )
        return yield* Effect.gen(function* () {
          yield* ip(["address", "flush", "dev", card.guestDevice])
          yield* ip([
            "link",
            "set",
            "dev",
            card.guestDevice,
            "address",
            card.guestDeviceMac,
          ])
          yield* ip(["link", "add", card.bridge, "type", "bridge"])
          yield* ip([
            "link",
            "set",
            "dev",
            card.bridge,
            "address",
            card.bridgeMac,
          ])
          yield* ip(["link", "set", "dev", card.bridge, "addrgenmode", "none"])
          yield* ip(["tuntap", "add", "dev", card.device, "mode", "tap"])
          yield* ip([
            "link",
            "set",
            "dev",
            card.device,
            "address",
            card.deviceMac,
          ])
          yield* ip(["link", "set", "dev", card.device, "addrgenmode", "none"])
          yield* ip([
            "link",
            "set",
            "dev",
            card.guestDevice,
            "master",
            card.bridge,
          ])
          yield* ip(["link", "set", "dev", card.device, "master", card.bridge])
          yield* ip(["link", "set", "dev", card.device, "up"])
          yield* ip(["link", "set", "dev", card.bridge, "up"])
        }).pipe(
          Effect.onError(() =>
            ip(["link", "delete", "dev", card.device]).pipe(
              Effect.ignore,
              Effect.andThen(
                ip(["link", "delete", "dev", card.bridge]).pipe(Effect.ignore),
              ),
            ),
          ),
        )
      })
    const uplink = { ...FIRECRACKER_SETUP_UPLINK, ...config.setupUplink }
    const iptables = (argv: ReadonlyArray<string>) =>
      utility("setup_uplink", "/usr/sbin/iptables", ["-w", "5", ...argv])
    const nftables = (namespace: string | null, ruleset: string) =>
      namespace === null
        ? utility("setup_uplink", "/usr/sbin/nft", ["-f", "-"], ruleset)
        : utility(
            "setup_uplink",
            "/usr/sbin/ip",
            ["netns", "exec", namespace, "/usr/sbin/nft", "-f", "-"],
            ruleset,
          )
    const listed = <A, I>(
      schema: Schema.Codec<A, I>,
      executable: string,
      argv: ReadonlyArray<string>,
    ) =>
      utility("setup_uplink", executable, argv).pipe(
        Effect.flatMap((output) =>
          Schema.decodeUnknownEffect(Schema.fromJsonString(schema))(
            output,
          ).pipe(
            Effect.mapError(() =>
              kernelFailure(
                "setup_uplink",
                "A Linux utility answered with an unreadable listing.",
              ),
            ),
          ),
        ),
      )
    const hostAddresses = listed(
      Schema.Array(
        Schema.Struct({
          addr_info: Schema.Array(Schema.Struct({ local: Schema.String })),
        }),
      ),
      "/usr/sbin/ip",
      ["-j", "-4", "address", "show"],
    ).pipe(
      Effect.map((links) =>
        links.flatMap((link) => link.addr_info.map((entry) => entry.local)),
      ),
    )
    const slotOf = (name: string, prefix: string) =>
      name.startsWith(prefix) && /^\d{1,5}$/u.test(name.slice(prefix.length))
        ? Number(name.slice(prefix.length))
        : null
    const detachSetupUplinks: LinuxHostKernelApi["detachSetupUplinks"] = (
      slotIndex,
    ) =>
      Effect.gen(function* () {
        yield* requireHost
        const ours = (slot: number | null) =>
          slot !== null && (slotIndex === null || slot === slotIndex)
        const links = yield* listed(
          Schema.Array(Schema.Struct({ ifname: Schema.String })),
          "/usr/sbin/ip",
          ["-j", "link", "show"],
        )
        for (const link of links)
          if (ours(slotOf(link.ifname, uplink.hostInterfacePrefix)))
            yield* utility("setup_uplink", "/usr/sbin/ip", [
              "link",
              "delete",
              "dev",
              link.ifname,
            ])
        const tables = yield* listed(
          Schema.Struct({
            nftables: Schema.Array(
              Schema.Union([
                Schema.Struct({
                  table: Schema.Struct({
                    family: Schema.String,
                    name: Schema.String,
                  }),
                }),
                Schema.Struct({ metainfo: Schema.Unknown }),
              ]),
            ),
          }),
          "/usr/sbin/nft",
          ["-j", "list", "tables"],
        )
        for (const entry of tables.nftables)
          if (
            "table" in entry &&
            entry.table.family === "ip" &&
            ours(slotOf(entry.table.name, uplink.hostTablePrefix))
          )
            yield* utility("setup_uplink", "/usr/sbin/nft", [
              "delete",
              "table",
              "ip",
              entry.table.name,
            ])
        const rules = yield* iptables(["-S", "FORWARD"])
        for (const rule of rules.split("\n")) {
          const words = rule.split(" ")
          const comment = words[words.indexOf("--comment") + 1] ?? ""
          if (
            words[0] === "-A" &&
            words.includes("--comment") &&
            ours(slotOf(comment, uplink.ruleCommentPrefix))
          )
            yield* iptables(["-D", ...words.slice(1)])
        }
      })
    const attachSetupUplink: LinuxHostKernelApi["attachSetupUplink"] = (
      networkNamespace,
      slotIndex,
    ) =>
      Effect.gen(function* () {
        yield* requireHost
        const name = yield* ownedNamespace("setup_uplink", networkNamespace)
        if (!Number.isInteger(slotIndex) || slotIndex < 1 || slotIndex > 32_767)
          return yield* Effect.fail(
            kernelFailure("setup_uplink", "The setup uplink slot was refused."),
          )
        const pair = firecrackerSetupUplinkPair(
          slotIndex,
          config.setupUplink.addressBlock,
        )
        const device = `${uplink.hostInterfacePrefix}${String(slotIndex)}`
        const comment = `${uplink.ruleCommentPrefix}${String(slotIndex)}`
        const table = `${uplink.hostTablePrefix}${String(slotIndex)}`
        const local = yield* hostAddresses
        if (
          local.includes(pair.hostAddress) ||
          local.includes(pair.namespaceAddress)
        )
          return yield* Effect.fail(
            kernelFailure(
              "setup_uplink",
              "The setup uplink's link addresses are already in use on this host.",
            ),
          )
        const denied = [
          ...uplink.deniedIpv4,
          ...local.map((address) => `${address}/32`),
        ]
        const link = uplink.namespaceInterface
        const ip = (command: string) =>
          utility("setup_uplink", "/usr/sbin/ip", command.split(" "))
        const accepted = [
          `FORWARD -i ${device}`,
          `FORWARD -o ${device} -m conntrack --ctstate RELATED,ESTABLISHED`,
        ].map((rule) => `${rule} -m comment --comment ${comment} -j ACCEPT`)
        return yield* Effect.gen(function* () {
          yield* nftables(
            name,
            `table inet ${uplink.namespaceTable} {
	set denied {
		type ipv4_addr
		flags interval
		auto-merge
		elements = { ${denied.join(", ")} }
	}
	chain forward {
		type filter hook forward priority filter; policy drop;
		iifname "${link}" oifname "tap0" ct state established,related accept
		iifname "tap0" oifname "${link}" ip daddr @denied drop
		iifname "tap0" oifname "${link}" meta nfproto ipv4 accept
	}
	chain input {
		type filter hook input priority filter; policy drop;
		iifname "lo" accept
	}
	chain output {
		type filter hook output priority filter; policy drop;
		oifname "lo" accept
	}
	chain postrouting {
		type nat hook postrouting priority srcnat; policy accept;
		oifname "${link}" masquerade
	}
}
`,
          )
          for (const command of [
            `netns exec ${name} /usr/sbin/sysctl -qw net.ipv4.ip_forward=1`,
            `link add name ${device} type veth peer name ${link} netns ${name}`,
            `address add ${pair.hostAddress}/${String(pair.prefixLength)} dev ${device}`,
            `link set dev ${device} up`,
            `-n ${name} address add ${pair.namespaceAddress}/${String(pair.prefixLength)} dev ${link}`,
            `-n ${name} link set dev ${link} up`,
            `-n ${name} route add default via ${pair.hostAddress} dev ${link}`,
          ])
            yield* ip(command)
          yield* nftables(
            null,
            `table ip ${table} {
	chain postrouting {
		type nat hook postrouting priority srcnat; policy accept;
		ip saddr ${pair.namespaceAddress} oifname != "${device}" masquerade
	}
	chain prerouting {
		type filter hook prerouting priority raw; policy accept;
		iifname "${device}" fib daddr type local drop
	}
}
`,
          )
          for (const rule of accepted)
            yield* iptables(["-I", ...rule.split(" ")])
          yield* io(
            "setup_uplink",
            fileSystem.writeFileString("/proc/sys/net/ipv4/ip_forward", "1"),
          )
          yield* ip(
            `netns exec ${name} /usr/sbin/nft list table inet ${uplink.namespaceTable}`,
          )
          yield* utility("setup_uplink", "/usr/sbin/nft", [
            "list",
            "table",
            "ip",
            table,
          ])
          for (const rule of accepted)
            yield* iptables(["-C", ...rule.split(" ")])
        }).pipe(
          Effect.onError(() =>
            detachSetupUplinks(slotIndex).pipe(Effect.ignore),
          ),
        )
      })
    const namespace = (operation: "add" | "del", name: string) =>
      Effect.gen(function* () {
        yield* requireHost
        if (
          !name.startsWith(config.namespacePrefix) ||
          !/^[A-Za-z0-9_-]{1,128}$/u.test(name)
        )
          return yield* Effect.fail(
            kernelFailure(
              "network_namespace",
              "Network namespace identity escaped its owned prefix.",
            ),
          )
        yield* utility("network_namespace", "/usr/sbin/ip", [
          "netns",
          operation,
          name,
        ])
        if (operation === "del")
          yield* Ref.update(preparedInterfaces, (current) => {
            const next = new Map(current)
            next.delete(name)
            return next
          })
        return yield* Effect.void
      })
    return {
      attachSetupUplink,
      detachSetupUplinks,
      prepareGuestInterface,
      attachNetworkCard,
      spawnInCgroup,
      removeCgroup,
      consoleOf: (cgroupPath) =>
        Ref.get(consoles).pipe(
          Effect.map((current) =>
            Option.fromNullishOr(current.get(cgroupPath)),
          ),
        ),
      createNetworkNamespace: (name) => namespace("add", name),
      removeNetworkNamespace: (name) => namespace("del", name),
    }
  })
