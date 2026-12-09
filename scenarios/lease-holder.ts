import { BunRuntime, BunServices } from "@effect/platform-bun"
import { Effect } from "effect"
import type { Lease } from "#visor/api/schema"
import { makeVisor } from "#visor/api/visor"
import type { VisorError } from "#visor/shared/errors"

type Line = Readonly<Record<string, string | number | boolean>>

const print = (line: Line) =>
  Effect.sync(() => {
    process.stdout.write(`${JSON.stringify(line)}\n`)
  })

const outcome = <A>(
  step: string,
  effect: Effect.Effect<A, VisorError>,
  described: (value: A) => Line,
) =>
  effect.pipe(
    Effect.result,
    Effect.flatMap((result) =>
      print(
        result._tag === "Success"
          ? { step, ok: true, ...described(result.success) }
          : { step, ok: false, code: result.failure.code },
      ),
    ),
  )

const program = Effect.gen(function* () {
  const home = process.argv[2] ?? ""
  if (home === "")
    yield* Effect.die("Name the VISOR_HOME the lease holder opens.")
  const visor = yield* makeVisor({ home })
  const made = yield* visor.vm.create({
    name: "lease-held",
    network: { mode: "none" },
  })
  yield* print({ step: "create", ok: true, epoch: made.lease.epoch })
  const vm = made.vm.id
  const first: Lease = made.lease
  const echo = (lease: Lease) =>
    visor.exec(vm, lease, { argv: ["/bin/echo", "held"] })
  const exited = (result: { readonly exitCode: number | null }) => ({
    exitCode: result.exitCode ?? -1,
  })
  yield* outcome("exec-first", echo(first), exited)
  const next = yield* visor.lease.transfer(vm, first)
  yield* print({ step: "transfer", ok: true, epoch: next.epoch })
  yield* outcome("exec-old", echo(first), exited)
  yield* outcome("transfer-old", visor.lease.transfer(vm, first), (lease) => ({
    epoch: lease.epoch,
  }))
  yield* outcome("delete-old", visor.vm.delete(vm, first), () => ({}))
  yield* outcome("exec-new", echo(next), exited)
  yield* outcome("delete-new", visor.vm.delete(vm, next), () => ({}))
}).pipe(Effect.scoped, Effect.provide(BunServices.layer))

BunRuntime.runMain(program)
