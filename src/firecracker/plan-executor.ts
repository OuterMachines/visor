import { Duration, Effect, Schema } from "effect"
import type {
  FirecrackerBootPlan,
  FirecrackerRestorePlan,
} from "#visor/firecracker/boot-plan"
import {
  FirecrackerHostBroker,
  requireFirecrackerVmmSuccess,
  type FirecrackerCellTarget,
  type FirecrackerHostBrokerApi,
  type FirecrackerHostBrokerError,
  type FirecrackerJsonValue,
  type FirecrackerVmmCall,
} from "#visor/firecracker/host-broker"
import type { FirecrackerRateLimiterPatchSchema } from "#visor/firecracker/boot-compatibility"

const FirecrackerPlanKindSchema = Schema.Literals(["boot", "restore"])

type FirecrackerPlanKind = Schema.Schema.Type<typeof FirecrackerPlanKindSchema>

export class FirecrackerPlanExecutionError extends Schema.TaggedError<FirecrackerPlanExecutionError>()(
  "FirecrackerPlanExecutionError",
  {
    code: Schema.Literals(["api_failed", "disk_failed", "deadline_exceeded"]),
    plan: FirecrackerPlanKindSchema,
    step: Schema.String,
    message: Schema.String,
  },
) {}

type RateLimiterPatch = Schema.Schema.Type<
  typeof FirecrackerRateLimiterPatchSchema
>

type TokenBucket = NonNullable<RateLimiterPatch["bandwidth"]>

const tokenBucketBody = (bucket: TokenBucket | null): FirecrackerJsonValue =>
  bucket === null
    ? null
    : {
        size: bucket.size,
        refill_time: bucket.refillTimeMs,
        one_time_burst: bucket.oneTimeBurst,
      }

const rateLimiterPatchCall = (patch: RateLimiterPatch): FirecrackerVmmCall => {
  const limiter: FirecrackerJsonValue = {
    bandwidth: tokenBucketBody(patch.bandwidth),
    ops: tokenBucketBody(patch.ops),
  }
  return patch.device === "drive"
    ? {
        method: "PATCH",
        path: `/drives/${patch.deviceId}`,
        body: { drive_id: patch.deviceId, rate_limiter: limiter },
      }
    : {
        method: "PATCH",
        path: `/network-interfaces/${patch.deviceId}`,
        body: {
          iface_id: patch.deviceId,
          rx_rate_limiter: limiter,
          tx_rate_limiter: limiter,
        },
      }
}

const brokerErrorCode = (
  error: FirecrackerHostBrokerError,
): FirecrackerPlanExecutionError["code"] => {
  switch (error.code) {
    case "disk_operation_failed":
      return "disk_failed"
    case "deadline_exceeded":
      return "deadline_exceeded"
    default:
      return "api_failed"
  }
}

const executionError = (
  plan: FirecrackerPlanKind,
  step: string,
  code: FirecrackerPlanExecutionError["code"],
  message: string,
) => new FirecrackerPlanExecutionError({ code, plan, step, message })

const fromBrokerError =
  (plan: FirecrackerPlanKind, step: string) =>
  (error: FirecrackerHostBrokerError) =>
    executionError(plan, step, brokerErrorCode(error), error.message)

interface StepRunner {
  readonly api: (
    step: string,
    call: FirecrackerVmmCall,
  ) => Effect.Effect<void, FirecrackerPlanExecutionError>
  readonly apiWithDeadline: (
    step: string,
    call: FirecrackerVmmCall,
    deadlineMs: number,
    onDeadline: FirecrackerPlanExecutionError["code"],
  ) => Effect.Effect<void, FirecrackerPlanExecutionError>
}

const makeStepRunner = (
  broker: FirecrackerHostBrokerApi,
  plan: FirecrackerPlanKind,
  target: FirecrackerCellTarget,
): StepRunner => {
  const api: StepRunner["api"] = (step, call) =>
    broker.vmm.call(target, call).pipe(
      Effect.flatMap((response) =>
        requireFirecrackerVmmSuccess(step, response),
      ),
      Effect.asVoid,
      Effect.mapError(fromBrokerError(plan, step)),
    )
  const apiWithDeadline: StepRunner["apiWithDeadline"] = (
    step,
    call,
    deadlineMs,
    onDeadline,
  ) =>
    api(step, call).pipe(
      Effect.timeout(Duration.millis(deadlineMs)),
      Effect.catchTag("TimeoutError", () =>
        Effect.fail(
          executionError(
            plan,
            step,
            onDeadline,
            `Firecracker did not complete ${step} within ${deadlineMs}ms.`,
          ),
        ),
      ),
    )
  return { api, apiWithDeadline }
}

interface FirecrackerBootExecution {
  readonly plan: FirecrackerBootPlan
  readonly target: FirecrackerCellTarget
}

export const executeFirecrackerBootPlan = (
  execution: FirecrackerBootExecution,
): Effect.Effect<void, FirecrackerPlanExecutionError, FirecrackerHostBroker> =>
  Effect.gen(function* () {
    const broker = yield* FirecrackerHostBroker
    const runner = makeStepRunner(broker, "boot", execution.target)
    for (const step of execution.plan.steps) {
      switch (step.step) {
        case "configure_machine":
        case "configure_boot_source":
        case "attach_private_task_disk":
        case "attach_agent_disk":
        case "attach_network_interface":
        case "configure_vsock":
          yield* runner.api(step.step, {
            method: step.api.method,
            path: step.api.path,
            body: step.body,
          })
          break
        case "attach_folder_slots":
          for (const drive of step.drives)
            yield* runner.api(step.step, {
              method: drive.api.method,
              path: drive.api.path,
              body: drive.body,
            })
          break
        case "apply_rate_limiters":
          for (const patch of step.patches) {
            yield* runner.api(step.step, rateLimiterPatchCall(patch))
          }
          break
        case "start_instance":
          yield* runner.apiWithDeadline(
            step.step,
            {
              method: step.api.method,
              path: step.api.path,
              body: step.body,
            },
            step.deadlineMs,
            "deadline_exceeded",
          )
          break
      }
    }
  })

export const executeFirecrackerRestorePlan = (execution: {
  readonly plan: FirecrackerRestorePlan
  readonly target: FirecrackerCellTarget
}): Effect.Effect<void, FirecrackerPlanExecutionError, FirecrackerHostBroker> =>
  Effect.gen(function* () {
    const broker = yield* FirecrackerHostBroker
    const runner = makeStepRunner(broker, "restore", execution.target)
    const plan = execution.plan
    yield* runner.apiWithDeadline(
      "load_snapshot",
      {
        method: plan.load.api.method,
        path: plan.load.api.path,
        body: plan.load.body,
      },
      plan.load.deadlineMs,
      "deadline_exceeded",
    )
    for (const patch of plan.rateLimiterPatches)
      yield* runner.api("apply_rate_limiters", rateLimiterPatchCall(patch))
  })
