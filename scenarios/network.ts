import { lookup } from "node:dns/promises"
import * as Net from "node:net"
import * as Os from "node:os"
import { Effect, FileSystem, Schema } from "effect"
import {
  connectProxy,
  type ConnectProxy,
  type SiteRequest,
  standInSite,
} from "#visor/scenarios/stand-ins"
import {
  answer,
  byHypervisor,
  createVm,
  expectThat,
  failed,
  guestPrints,
  imageReady,
  inGuest,
  LeasedSchema,
  OTHER_SITE_HOST,
  refused,
  type Scenario,
  SITE_HOST,
  succeeded,
  visor,
  VmSchema,
} from "#visor/scenarios/support"

const PLAIN_HOST = "plain.visor.test"
const UNROUTED_ADDRESS = "192.0.2.1"
const CURL_COULD_NOT_CONNECT = 7
const SECRET = `scenario-secret-${crypto.randomUUID()}`
const PROXY_PASSWORD = `scenario-pass-${crypto.randomUUID().slice(0, 8)}`

const SecretListSchema = Schema.Array(
  Schema.Struct({
    placeholder: Schema.String,
    site: Schema.String,
    paths: Schema.Array(Schema.String),
    methods: Schema.Array(Schema.String),
    bound: Schema.Boolean,
  }),
)

const reachPlain = (scenario: Scenario, vm: string) =>
  inGuest(
    scenario,
    vm,
    `curl --noproxy '*' -sS --max-time 15 http://${PLAIN_HOST}/hello`,
    { seconds: 40 },
  )

const reachedThrough = (
  scenario: Scenario,
  vm: string,
  proxy: ConnectProxy,
  label: string,
) =>
  Effect.gen(function* () {
    const before = proxy.connects().length
    const ran = yield* reachPlain(scenario, vm)
    yield* expectThat(
      ran.code === 0 &&
        ran.stdout === `proxied by ${label} to ${PLAIN_HOST}:80/hello\n`,
      `curl --noproxy '*' in ${vm} exited ${String(ran.code)}: ${ran.stdout}${ran.stderr}`,
    )
    yield* expectThat(
      proxy.connects().slice(before).includes(`${PLAIN_HOST}:80`),
      `proxy ${label} logged ${JSON.stringify(proxy.connects())}`,
    )
  })

export const network = (scenario: Scenario) =>
  Effect.scoped(
    Effect.gen(function* () {
      yield* imageReady(scenario)
      yield* scenario.checkpoint(
        "none-has-no-route-out",
        Effect.gen(function* () {
          const made = yield* createVm(scenario, "closed")
          yield* expectThat(
            made.vm.network.mode === "none",
            `vm create without --network answered ${made.vm.network.mode}`,
          )
          const out = yield* reachPlain(scenario, "closed")
          const bare = yield* inGuest(
            scenario,
            "closed",
            `curl -sS --max-time 5 http://${UNROUTED_ADDRESS}/`,
            { seconds: 30 },
          )
          yield* expectThat(
            out.code !== 0 && bare.code !== 0,
            `curl left a VM on network none: ${out.stdout}${bare.stdout}`,
          )
          const cards = yield* guestPrints(
            scenario,
            "closed",
            "ls /sys/class/net",
          )
          yield* scenario.emit("guest_cards", { cards: cards.trim() })
        }),
      )
      const first = yield* connectProxy({ label: "first" })
      const second = yield* connectProxy({ label: "second" })
      yield* scenario.checkpoint(
        "proxy-takes-every-connection",
        Effect.gen(function* () {
          const made = yield* createVm(scenario, "proxied", [
            "--network",
            `proxy=${first.address}`,
          ])
          yield* expectThat(
            made.vm.network.mode === "proxy",
            `vm create --network proxy answered ${made.vm.network.mode}`,
          )
          yield* reachedThrough(scenario, "proxied", first, "first")
        }),
      )
      yield* scenario.checkpoint(
        "network-changes-while-running",
        Effect.gen(function* () {
          const moved = yield* answer(
            scenario,
            ["vm", "network", "proxied", `proxy=${second.address}`],
            VmSchema,
          )
          yield* expectThat(
            moved.network.mode === "proxy",
            `vm network answered ${moved.network.mode}`,
          )
          yield* reachedThrough(scenario, "proxied", second, "second")
          const closed = yield* answer(
            scenario,
            ["vm", "network", "proxied", "none"],
            VmSchema,
          )
          yield* expectThat(
            closed.network.mode === "none",
            `vm network none answered ${closed.network.mode}`,
          )
          const counted = first.connects().length + second.connects().length
          const out = yield* reachPlain(scenario, "proxied")
          yield* expectThat(
            out.code !== 0 &&
              first.connects().length + second.connects().length === counted,
            `after vm network none, curl exited ${String(out.code)} and the proxies logged ${JSON.stringify([...first.connects(), ...second.connects()])}`,
          )
        }),
      )
      yield* byHypervisor(scenario, "vm-started-on-none-given-a-network", {
        apple: refused(
          scenario,
          ["vm", "network", "closed", `proxy=${first.address}`],
          { exit: 1, code: "validation_failed" },
        ).pipe(Effect.asVoid),
        firecracker: Effect.gen(function* () {
          const opened = yield* answer(
            scenario,
            ["vm", "network", "closed", `proxy=${first.address}`],
            VmSchema,
          )
          yield* expectThat(
            opened.network.mode === "proxy",
            `vm network on a VM started on none answered ${opened.network.mode}`,
          )
          yield* reachedThrough(scenario, "closed", first, "first")
        }),
      })
      const host = yield* hostListener
      yield* scenario.checkpoint(
        "swap-without-upstream-refuses-this-host",
        Effect.gen(function* () {
          yield* createVm(scenario, "direct", ["--network", "swap"])
          const tried = yield* inGuest(
            scenario,
            "direct",
            `curl -sS --max-time 15 http://${host.address}:${String(host.port)}/`,
            { seconds: 40 },
          )
          yield* expectThat(
            tried.code !== 0 && host.arrivals() === 0,
            `curl from a swap VM to this host's own ${host.address}:${String(host.port)} exited ${String(tried.code)} and the host saw ${String(host.arrivals())} connections: ${tried.stdout}${tried.stderr}`,
          )
        }),
      )
      yield* scenario.checkpoint(
        "swap-refuses-a-name-of-this-host",
        Effect.gen(function* () {
          const named = shorthandName(host.address)
          yield* expectThat(
            !Net.isIP(named) &&
              (yield* Effect.promise(() =>
                lookup(named, { all: true }).then(
                  (found) =>
                    found.length > 0 &&
                    found.every((entry) => entry.address === host.address),
                  () => false,
                ),
              )),
            `${named} does not resolve to ${host.address} on this host`,
          )
          const resolved = yield* guestPrints(
            scenario,
            "direct",
            `getent ahostsv4 ${named}. | head -n 1`,
            { seconds: 30 },
          )
          yield* expectThat(
            resolved.startsWith("198.18.") || resolved.startsWith("198.19."),
            `the swap VM resolved ${named}. to ${resolved.trim()}, not to one of visor's names`,
          )
          const closedPort = yield* unusedPort(host.address)
          const attempt = (port: number) =>
            inGuest(
              scenario,
              "direct",
              `curl -sS --max-time 15 -o /dev/null -w '%{http_code}' http://${named}.:${String(port)}/`,
              { seconds: 40 },
            )
          const open = yield* attempt(host.port)
          const closed = yield* attempt(closedPort)
          yield* scenario.emit("name_refusals", {
            open: `${String(open.code)} ${open.stdout}`,
            closed: `${String(closed.code)} ${closed.stdout}`,
          })
          yield* expectThat(
            open.code === CURL_COULD_NOT_CONNECT && host.arrivals() === 0,
            `curl from a swap VM to ${named}, a name for this host's ${host.address}, exited ${String(open.code)} and the host saw ${String(host.arrivals())} connections: ${open.stdout}${open.stderr}`,
          )
          yield* expectThat(
            closed.code === open.code && closed.stdout === open.stdout,
            `the refusal told an open port from a closed one: open exited ${String(open.code)} with ${open.stdout}, closed exited ${String(closed.code)} with ${closed.stdout}`,
          )
        }),
      )
      yield* scenario.checkpoint(
        "placeholder-of-another-shape-refused",
        Effect.gen(function* () {
          const ran = yield* visor(
            scenario,
            [
              "secret",
              "add",
              "direct",
              SITE_HOST,
              "--placeholder",
              "not-a-placeholder",
            ],
            { stdin: "value\n" },
          )
          yield* expectThat(
            ran.code === 1 && ran.stderr.includes("(validation_failed)"),
            `secret add --placeholder not-a-placeholder exited ${String(ran.code)}: ${ran.stderr.trim()}`,
          )
          const listed = yield* answer(
            scenario,
            ["secret", "ls", "direct"],
            SecretListSchema,
          )
          yield* expectThat(
            listed.length === 0,
            `secret ls after the refused add answered ${JSON.stringify(listed)}`,
          )
        }),
      )
    }),
  )

const shorthandName = (address: string) => {
  const [a = 0, b = 0, c = 0, d = 0] = address.split(".").map(Number)
  return `${String(a)}.${String(b)}.${String(c * 256 + d)}`
}

const unusedPort = (address: string) =>
  Effect.callback<number, ReturnType<typeof failed>>((resume) => {
    const probe = Net.createServer()
    probe.once("error", (cause) =>
      resume(Effect.fail(failed(`probing a port: ${cause.message}`))),
    )
    probe.listen(0, address, () => {
      const bound = probe.address()
      probe.close(() =>
        resume(
          Effect.succeed(
            typeof bound === "object" && bound !== null ? bound.port : 0,
          ),
        ),
      )
    })
  })

const hostListener = Effect.gen(function* () {
  const address = Object.values(Os.networkInterfaces())
    .flatMap((entries) => entries ?? [])
    .find((entry) => entry.family === "IPv4" && !entry.internal)?.address
  if (address === undefined)
    return yield* Effect.fail(
      failed("this host has no IPv4 address besides loopback to listen on"),
    )
  let arrivals = 0
  const server = yield* Effect.acquireRelease(
    Effect.callback<Net.Server, ReturnType<typeof failed>>((resume) => {
      const listening = Net.createServer((socket) => {
        arrivals += 1
        socket.destroy()
      })
      listening.once("error", (cause) =>
        resume(
          Effect.fail(failed(`listening on ${address}: ${cause.message}`)),
        ),
      )
      listening.listen(0, address, () => resume(Effect.succeed(listening)))
    }),
    (listening) => Effect.sync(() => listening.close()),
  )
  const bound = server.address()
  return {
    address,
    port: typeof bound === "object" && bound !== null ? bound.port : 0,
    arrivals: () => arrivals,
  }
})

const fromSite = (
  requests: ReadonlyArray<SiteRequest>,
  host: string,
  path: string,
) =>
  requests.filter((request) => request.host === host && request.path === path)

const withRealSecret = (requests: ReadonlyArray<SiteRequest>) =>
  requests.filter((request) => request.authorization === `Bearer ${SECRET}`)

const callSite = (
  scenario: Scenario,
  vm: string,
  placeholder: string,
  request: string,
) =>
  inGuest(
    scenario,
    vm,
    `curl -sS --max-time 15 -o /dev/null -w '%{http_code}' ${request}`,
    { seconds: 40, env: { TOKEN: placeholder } },
  )

const bearer = `-H "Authorization: Bearer $TOKEN"`

export const secrets = (scenario: Scenario) =>
  Effect.scoped(
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem
      yield* imageReady(scenario)
      const site = yield* standInSite(scenario)
      const upstream = yield* connectProxy({
        label: "upstream",
        tunnels: new Map([
          [SITE_HOST, site.port],
          [OTHER_SITE_HOST, site.port],
        ]),
      })
      const placeholder = yield* scenario.checkpoint(
        "placeholder-added",
        Effect.gen(function* () {
          const made = yield* createVm(scenario, "swapping", [
            "--network",
            `swap=${upstream.url.replace("http://", `http://visor:${PROXY_PASSWORD}@`)}`,
          ])
          yield* expectThat(
            made.vm.network.mode === "swap",
            `vm create --network swap answered ${made.vm.network.mode}`,
          )
          const shown = yield* succeeded(scenario, ["vm", "show", "swapping"])
          const recorded = yield* fs
            .readFileString(`${scenario.run.home}/state/vms/${made.vm.id}.json`)
            .pipe(Effect.mapError((cause) => failed(cause.message)))
          yield* expectThat(
            shown.stdout.includes("visor:***@") &&
              !shown.stdout.includes(PROXY_PASSWORD) &&
              !recorded.includes(PROXY_PASSWORD),
            `vm show printed ${shown.stdout.trim()}, and the VM's record holds the upstream's password: ${String(recorded.includes(PROXY_PASSWORD))}`,
          )
          const added = yield* answer(
            scenario,
            [
              "secret",
              "add",
              "swapping",
              SITE_HOST,
              "--path",
              "/api",
              "--method",
              "GET",
            ],
            Schema.Struct({ placeholder: Schema.String }),
            { stdin: `${SECRET}\n` },
          )
          yield* expectThat(
            added.placeholder.length > 0 && !added.placeholder.includes(SECRET),
            "secret add answered no placeholder",
          )
          const listed = yield* succeeded(scenario, [
            "secret",
            "ls",
            "swapping",
            "--json",
          ])
          const decoded = yield* Schema.decodeUnknownEffect(
            Schema.fromJsonString(SecretListSchema),
          )(listed.stdout).pipe(
            Effect.mapError((cause) => failed(cause.message)),
          )
          const [entry] = decoded
          yield* expectThat(
            decoded.length === 1 &&
              entry !== undefined &&
              entry.placeholder === added.placeholder &&
              entry.site === SITE_HOST &&
              entry.paths.join() === "/api" &&
              entry.methods.join() === "GET" &&
              entry.bound &&
              !listed.stdout.includes(SECRET),
            `secret ls answered ${listed.stdout}`,
          )
          const words = yield* succeeded(scenario, ["secret", "ls", "swapping"])
          yield* expectThat(
            !words.stdout.includes(SECRET),
            "secret ls printed the secret's value",
          )
          return added.placeholder
        }),
      )
      yield* scenario.checkpoint(
        "site-receives-the-value",
        Effect.gen(function* () {
          const ran = yield* inGuest(
            scenario,
            "swapping",
            `printenv TOKEN; curl -sS --max-time 15 ${bearer} https://${SITE_HOST}/api/check`,
            { seconds: 40, env: { TOKEN: placeholder } },
          )
          yield* expectThat(
            ran.code === 0 &&
              ran.stdout.startsWith(`${placeholder}\n`) &&
              !ran.stdout.includes(SECRET) &&
              ran.stdout.includes('"path":"/api/check"'),
            `the guest's request exited ${String(ran.code)}: ${ran.stdout}${ran.stderr}`,
          )
          yield* expectThat(
            withRealSecret(fromSite(site.requests(), SITE_HOST, "/api/check"))
              .length === 1,
            `the stand-in site saw ${JSON.stringify(site.requests().map((request) => [request.host, request.path, request.authorization === `Bearer ${SECRET}`]))}`,
          )
          yield* expectThat(
            upstream.connects().includes(`${SITE_HOST}:443`),
            `the upstream proxy logged ${JSON.stringify(upstream.connects())}`,
          )
        }),
      )
      yield* scenario.checkpoint(
        "value-only-for-its-site-path-and-method",
        Effect.gen(function* () {
          const wrongPath = yield* callSite(
            scenario,
            "swapping",
            placeholder,
            `${bearer} https://${SITE_HOST}/other`,
          )
          const wrongMethod = yield* callSite(
            scenario,
            "swapping",
            placeholder,
            `-X POST ${bearer} https://${SITE_HOST}/api/check`,
          )
          const otherHost = yield* callSite(
            scenario,
            "swapping",
            placeholder,
            `${bearer} https://${OTHER_SITE_HOST}/api/check`,
          )
          const plain = yield* callSite(
            scenario,
            "swapping",
            placeholder,
            `https://${OTHER_SITE_HOST}/open`,
          )
          yield* scenario.emit("answers", {
            wrongPath: wrongPath.stdout,
            wrongMethod: wrongMethod.stdout,
            otherHost: otherHost.stdout,
            plain: plain.stdout,
          })
          const seen = site.requests()
          yield* expectThat(
            withRealSecret(seen).length === 1,
            `the real value left for more than GET /api on ${SITE_HOST}: ${JSON.stringify(withRealSecret(seen).map((request) => [request.method, request.host, request.path]))}`,
          )
          yield* expectThat(
            fromSite(seen, OTHER_SITE_HOST, "/api/check").length === 0 &&
              otherHost.stdout !== "200",
            `a placeholder sent to ${OTHER_SITE_HOST} was not refused: ${otherHost.stdout}`,
          )
          yield* expectThat(
            plain.stdout === "200" &&
              fromSite(seen, OTHER_SITE_HOST, "/open").length === 1,
            `${OTHER_SITE_HOST} was not reachable without a placeholder: ${plain.stdout}${plain.stderr}`,
          )
        }),
      )
      yield* scenario.checkpoint(
        "restored-placeholder-dead-until-bound",
        Effect.gen(function* () {
          yield* answer(
            scenario,
            ["vm", "save", "swapping", "--name", "swap-save"],
            Schema.Struct({ id: Schema.String }),
            { seconds: 180 },
          )
          const kept = yield* fs
            .readDirectory(`${scenario.run.home}/state/saves`)
            .pipe(Effect.mapError((cause) => failed(cause.message)))
          for (const name of kept) {
            const text = yield* fs
              .readFileString(`${scenario.run.home}/state/saves/${name}`)
              .pipe(Effect.mapError((cause) => failed(cause.message)))
            yield* expectThat(
              !text.includes(SECRET) && !text.includes(PROXY_PASSWORD),
              `the save's record ${name} holds the secret's value or the upstream's password`,
            )
          }
          yield* answer(
            scenario,
            ["vm", "restore", "swap-save", "--name", "restored"],
            LeasedSchema,
            { seconds: 180 },
          )
          const listed = yield* answer(
            scenario,
            ["secret", "ls", "restored"],
            SecretListSchema,
          )
          const [unbound] = listed
          yield* expectThat(
            listed.length === 1 &&
              unbound !== undefined &&
              unbound.placeholder === placeholder &&
              !unbound.bound,
            `secret ls on the restored VM answered ${JSON.stringify(listed)}`,
          )
          const before = withRealSecret(site.requests()).length
          const dead = yield* callSite(
            scenario,
            "restored",
            placeholder,
            `${bearer} https://${SITE_HOST}/api/check`,
          )
          yield* expectThat(
            withRealSecret(site.requests()).length === before,
            `the unbound placeholder still carried the value (answer ${dead.stdout})`,
          )
          yield* succeeded(
            scenario,
            [
              "secret",
              "add",
              "restored",
              SITE_HOST,
              "--placeholder",
              placeholder,
              "--path",
              "/api",
              "--method",
              "GET",
            ],
            { stdin: `${SECRET}\n` },
          )
          const bound = yield* answer(
            scenario,
            ["secret", "ls", "restored"],
            SecretListSchema,
          )
          yield* expectThat(
            bound.length === 1 && bound.every((entry) => entry.bound),
            `secret ls after secret add --placeholder answered ${JSON.stringify(bound)}`,
          )
          const alive = yield* callSite(
            scenario,
            "restored",
            placeholder,
            `${bearer} https://${SITE_HOST}/api/check`,
          )
          yield* expectThat(
            alive.stdout === "200" &&
              withRealSecret(site.requests()).length === before + 1,
            `the bound placeholder answered ${alive.stdout}${alive.stderr}`,
          )
          yield* succeeded(scenario, ["vm", "rm", "restored"])
          yield* succeeded(scenario, ["save", "rm", "swap-save"])
        }),
      )
      yield* scenario.checkpoint(
        "secret-removed",
        Effect.gen(function* () {
          yield* succeeded(scenario, ["secret", "rm", "swapping", placeholder])
          const listed = yield* answer(
            scenario,
            ["secret", "ls", "swapping"],
            SecretListSchema,
          )
          yield* expectThat(
            listed.length === 0,
            `secret ls after secret rm answered ${JSON.stringify(listed)}`,
          )
          const before = withRealSecret(site.requests()).length
          yield* callSite(
            scenario,
            "swapping",
            placeholder,
            `${bearer} https://${SITE_HOST}/api/check`,
          )
          yield* expectThat(
            withRealSecret(site.requests()).length === before,
            "a removed placeholder still carried the value",
          )
        }),
      )
    }),
  )
