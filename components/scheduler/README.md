# components/scheduler/ — bounded no-heap fair scheduler policy model

**Status:** runnable native Blood **library/policy prototype** for a future BloodOS scheduler
owner. It is **not** a kernel scheduler, preemption mechanism, enforcement boundary, or
booted-OS result. It selects among a fixed set of runnable task records, accounts weighted CPU
time in logical ticks, blocks/wakes wait keys, rejects stale generation handles, cancels tasks,
and applies bounded anti-starvation controls. It contains no heap, `std` service, libc/FFI,
syscall, wall clock, RNG, or writable static data.

**Ownership:** this lane owns `components/scheduler/` only. It does not edit `coordination/`,
`architecture/`, `research/`, `boot/`, `toolchain/`, or other `components/` lanes; no commits,
system changes, or delegation were performed. The durable handoff is [`HANDOFF.md`](HANDOFF.md)
and lane rules are in [`AGENTS.md`](AGENTS.md).

## Research baseline: Linux CFS/EEVDF and project evidence

The baseline is the current Linux fair scheduler documentation and source, used as design input
rather than an ABI or compatibility contract:

- **CFS model** ([kernel docs, CFS Scheduler](https://docs.kernel.org/scheduler/sched-design-CFS.html),
  docs version 7.4.0, fetched 2026-12-26): an "ideal multi-tasking CPU" is approximated with
  per-task `vruntime` normalized by weight; selection picks the smallest `vruntime` from a
  time-ordered rbtree. `min_vruntime` is a monotonic runqueue value tracking the smallest
  `vruntime`, used to place newly activated tasks instead of resetting them to zero. The tick
  path accounts CPU usage and can preempt when another task becomes sufficiently ahead.
- **EEVDF direction** ([kernel docs, EEVDF Scheduler](https://docs.kernel.org/scheduler/sched-eevdf.html),
  docs version 7.4.0, fetched 2026-12-26): the 1995 EEVDF algorithm began replacing CFS in Linux
  6.6. It uses lag relative to fair share (positive lag owes CPU, negative lag exceeded it),
  selects eligible `lag >= 0` tasks by earliest virtual deadline, and decays lag in virtual
  runtime so a task cannot exploit brief sleeps to reset negative lag; tasks can preempt on an
  earlier deadline and request slices via `sched_setattr()`. In `kernel/sched/fair.c` at
  torvalds/linux commit `a79543c10b2022bbe6bc557a4c2f945f3b959e9e` (fetched 2026-12-26), the
  default requested base slice is `700000` ns, scaled by `1 + ilog(ncpus)`.
- **Nice weights** ([Scheduler Nice Design](https://docs.kernel.org/scheduler/sched-nice-design.html),
  docs version 7.4.0, fetched 2026-12-26): nice is multiplicative/exponential rather than
  coupled to HZ timeslices, giving nice +19 about 1.5% CPU relative to nice 0 and consistent
  relative splits across absolute nice levels. `sched_prio_to_weight[40]` in
  `kernel/sched/core.c` at the pinned commit supplies the exact table replicated here (for
  example nice -20 = 88761, nice 0 = 1024, nice 10 = 110, nice 19 = 15).

Relevant project evidence (pointers, not repeated live metrics):

- [`architecture/GATES.md`](../../architecture/GATES.md) G2/MGE-4 records that there is no
  Blood scheduler/user-mode/context-switch integration yet; boot evidence is a freestanding
  probe only. This lane does not advance or claim those gates.
- [`research/systems/primary-literature.md`](../../research/systems/primary-literature.md) P6/P8
  separates scheduler mechanism from policy and shows IPC/upcall/address-space switching and
  policy verification are first-order kernel surfaces.
- [`research/blood/REPORT.md`](../../research/blood/REPORT.md) documents the direct-x64
  standalone subset: no heap/`Vec`, no writable `.data`/`.bss`, no libc, and bounded stack
  memory. [`components/memory/`](../memory/README.md) and
  [`components/elf/`](../elf/README.md) establish the fixed-array, caller-owned, no-heap
  component pattern.
- [`components/sessions/`](../sessions/README.md) establishes generation-tagged handles for
  stale display/capability rejection; this lane applies the same non-aliasing principle to task
  slots. `std/rt/det.blood` in the pinned Blood source is a deterministic testing scheduler;
  it is not the kernel fair-scheduling policy modeled here.
- [`architecture/EXPERIMENTS.md`](../../architecture/EXPERIMENTS.md) §0 rules 5–6 motivate
  logical clocks, deterministic model tests/fault injection, and cheapest-first verification.

## Root causes and tradeoffs

| Problem / root cause | Affected and conditions | Why it occurs / mechanism | Original assumption and validity | Layer / choice and evidence |
|---|---|---|---|---|
| No fair runnable-task selection exists in BloodOS components; round-robin/static order ignores CPU entitlement | Scheduler owner, tasks with different nice/weight, and latency-sensitive sleepers | No weighted accounting, no selection invariant, no preemption | Assumed fairness could be deferred to a future kernel; invalid for a complete desktop/server scheduler | Policy layer: weighted `vruntime` in fixed-point units, lowest-vruntime selection with FIFO order/slot tie-break; tests in `scheduler_tests.blood` |
| New or woken tasks starting at zero can monopolize CPU (unbounded sleeper credit) | Long-sleeping/interactive tasks and CPU-bound peers | `vruntime = 0` on creation/wake hands out historical CPU credit | Assumed a simple reset is fair; invalid because sleep duration is not CPU service | `min_vruntime` floor for spawn; wake raises to `min_vruntime - wakeup_credit * VR_SCALE` (bounded by config) and never lowers existing vruntime; tests for new-task placement and bounded credit |
| A CPU-bound task can run forever without a timer/preemption policy; low-weight tasks can wait too long | Any task with a full CPU-bound loop, low nice tasks under load, timer-driven runqueues | Selection only changes at scheduling points; weighted vruntime can still delay a low-weight task | Assumed caller timer ticks and slice expiry would be wired later; invalid until explicit slice/aging controls exist | Finite `base_slice` preempts on `tick`; `starvation_threshold` overrides vruntime at pick time for a Runnable task whose waiting ticks reach the threshold; tests prove preemption and threshold override |
| Reused task slots alias stale handles (ABA) after cancel/exit | Callers retaining `TaskId` across task termination/reuse, cancellation races | Dense slot indices alone cannot distinguish old and new task instances | Assumed caller would never reuse stale IDs; invalid as a general model API | `(slot, generation)` handles; generation increments on recycle; every mutating/query API validates occupancy + generation and returns `StaleHandle`/`.None`; tests cover running/blocked cancel and slot reuse |
| Dynamic allocation/`std` use would make scheduler policy unavailable in freestanding or standalone contexts | Future kernel/guest integration, standalone demo, deterministic validation | Heap types/`std` services, libc, and writable globals pull in foreign runtime or mutable ambient state | Assumed host Blood runtime was available; invalid for the standalone/freestanding boundary | Fixed `[TaskSlot; 16]` state value with no heap/`std`/writable static; logical ticks only; tests and demo use no `std`/`Vec`; compiler-free static check plus host standalone direct-x64 build/run |
| Policy model is not enforcement: no context switch, preemption trap, SMP balancing, cgroups, or isolation | Kernel/init/user-mode owners, real workloads, security/equivalence claims | Missing kernel mechanisms and integration contract | Assumed a model could stand in for a scheduler; invalid | Explicit integration contract below; no kernel/boot/security/equivalence claim; handoff lists owner gaps |

### Alternatives considered and rejected or deferred

| Alternative | Tradeoff | Decision |
|---|---|---|
| Pure round-robin / equal slices | Simple, but ignores nice/weights and has no starvation or sleeper accounting | Rejected; implemented weighted vruntime + FIFO order tie-break |
| Full EEVDF lag/virtual deadlines and lag decay | Better latency/slice expressiveness, but more state/arithmetic, lag sign/decay semantics, and device-time slicing; needs its own proof/tests | Deferred; current model is CFS-inspired weighted vruntime with bounded wakeup credit, explicitly not Linux EEVDF |
| Unbounded sleeper credit or resetting vruntime on wake | Rewards sleepers arbitrarily and lets sleep/wake games starve CPU-bound peers | Rejected; wake floor bounded by `wakeup_credit`, existing higher vruntime preserved |
| Heap/rbtree runqueue | O(log n) selection, but heap runtime/foreign dependencies and nondeterministic allocator pressure | Rejected; fixed-capacity linear scan `O(max_tasks)` with compiled cap 16 (bounded, deterministic, no heap) |
| No aging override | Strict vruntime order, but a low-weight task can wait long under heavy load | Rejected; threshold override documented as temporary fairness deviation, checked only at pick points |
| Wall-clock timers / host preemption in model | Closer to real time, but makes tests flaky and imports host behavior | Rejected per §0 rule 5; logical tick input; caller supplies real timer conversion |
| Per-CPU/group/SMP/cgroup fair scheduling | Required for full kernel parity eventually, but outside a single bounded policy model | Deferred; single-runqueue policy only |

## Model semantics

### Fixed capacity and deterministic configuration

`Scheduler.new(Config)` validates `max_tasks` in `1..=MAX_TASKS` (`MAX_TASKS = 16`), nonzero
`base_slice` and `starvation_threshold`, and `wakeup_credit <= U64_MAX / VR_SCALE`. The state is
one caller-owned `Scheduler` value with a fixed slot table; there is no global singleton.
`nice_weight(nice)` accepts `-20..=19` using Linux's exact 40-entry weight table. Unknown or
stale handles are rejected; mutating failures are atomic (no clock, slot, counter, or virtual
runtime change).

### Lifecycle and selection

Every occupied slot is `Runnable`, `Running`, or `Blocked { wait_key }`. `spawn(nice)` allocates
the lowest free slot, increments its generation (starts at 1), and starts at `min_vruntime`.
`pick_next()` requires no Running task (`Busy` otherwise), chooses one Runnable task, marks it
Running, resets `slice_remaining = base_slice`, and resets its waiting ticks. Ordinary selection
picks lowest `vruntime`, then lowest FIFO `order`, then lowest slot. Any Runnable task with
`wait_ticks >= starvation_threshold` is considered first; among those, largest `wait_ticks`, then
lowest `vruntime`, FIFO `order`, slot. `current()` returns the Running handle; a second pick is
an explicit `Busy` refusal instead of silently switching.

`tick(delta)` advances the logical clock by `delta` ticks. With a Running task it charges
`delta * NICE0_WEIGHT * VR_SCALE / weight` weighted virtual units (fixed-point scale
`VR_SCALE = 1024`, so a nice-0 tick charges 1024 units), increments `executed_ticks`, and
decrements the slice. If `delta >= slice_remaining`, the task becomes Runnable and current is
cleared (`SliceExpired`); otherwise it stays Running (`Charged`). Runnable non-running tasks
accumulate saturating `wait_ticks`. With no Running task, the clock advances and returns
`Idle`. Checked clock/accounting overflow fails before mutation.

`yield_current()` clears current, resets the slice, keeps `vruntime` (no free CPU credit), and
moves the task behind peers via a new FIFO order. `exit_current()` retires the Running slot.
`cancel(id)` retires any live Runnable/Running/Blocked task immediately; if it is current,
current is cleared. Neither cancel nor exit leaves the handle valid: later queries return
`.None` and mutations fail `StaleHandle` until a new spawn recycles the slot with a new
generation.

### Blocking, wakeup, and starvation controls

`block_current(wait_key)` requires Running, sets `Blocked { wait_key }`, clears current, and
records the blocked FIFO order. `wake_one(wait_key)` wakes the oldest blocked waiter (lowest
blocked order, then slot); `wake_all(wait_key)` wakes all in that order and returns the count.
Wakeup raises a task's `vruntime` to at least:

```text
floor = max(0, min_vruntime - min(wakeup_credit, config.wakeup_credit) * VR_SCALE)
new_vruntime = max(old_vruntime, floor)
```

The config bound is finite and validated, so sleeper credit cannot grow without bound and an
already overused task does not get its high vruntime reset downward. `min_vruntime` is a
monotonic floor refreshed from occupied Runnable/Running tasks after tick/block/cancel/exit;
Blocked tasks do not hold the floor down. A finite `base_slice` bounds uninterrupted CPU use
per selection, and the Runnable waiting-time threshold provides a deterministic anti-starvation
override at the next pick. Neither control is an asynchronous preemption timer or a real-time
priority guarantee; the caller must invoke `tick`/`pick_next` at timer/scheduling boundaries.

## API surface (namespace `scheduler`)

| API | Purpose |
|---|---|
| `Scheduler.new(Config)` | Construct bounded state; validates config |
| `Config`, `TaskId`, `TaskState`, `TaskInfo`, `TickResult`, `SchedulerError`, `Violation` | Public value/error/invariant types |
| `Scheduler.spawn(nice) -> TaskId` | Allocate lowest free slot with fresh generation |
| `Scheduler.pick_next() -> Option<TaskId>` | Select/mark Running; `Busy` if already running |
| `Scheduler.tick(delta) -> TickResult` | Account/advance/preempt/idle with checked overflow |
| `Scheduler.yield_current()`, `block_current(key)`, `exit_current()` | Running-task lifecycle transitions |
| `Scheduler.wake_one(key)`, `wake_all(key)` | Deterministic wakeup with bounded credit |
| `Scheduler.cancel(id)` | Immediate cancellation and handle retirement |
| `Scheduler.task(id)`, `task_state(id)`, `is_live(id)` | Read-only handle snapshot/validity |
| `Scheduler.current`, `now`, `min_vruntime`, `config` | Read-only state |
| `Scheduler.active_count`, `runnable_count`, `blocked_count`, `waiter_count(key)` | Counts |
| `Scheduler.first_violation`, `audit_ok` | Structural invariant audit |
| `nice_weight(nice)`, `MAX_TASKS`, `NICE_MIN/MAX`, `NICE0_WEIGHT`, `VR_SCALE` | Weight/constant surface |

## Explicit integration contract (future kernel/runqueue owner)

This lane defines only policy state and tests. A future owner may integrate it only with the
following explicit contract; this lane does **not** claim that integration exists:

1. **Single-runqueue ownership.** The caller owns exactly one `Scheduler` value per runqueue and
   serializes all calls with its own lock/interrupt-masking/disabling discipline. This model has
   no atomics, spinlocks, per-CPU state, SMP migration, or concurrent-entry safety.
2. **Event mapping and context switch.** The caller maps: task creation -> `spawn`; timer/CPU
   accounting -> `tick(delta)` with its own tick-to-logical-unit conversion; context-switch
   request -> `pick_next`; cooperative yield -> `yield_current`; blocking wait -> `block_current`;
   wait-event wakeup -> `wake_one`/`wake_all`; task completion -> `exit_current`; forced
   termination -> `cancel`. A `Charged` result keeps the current task; `Idle`, `SliceExpired`,
   block/yield/exit/cancel require the caller to perform its own context save/restore and
   dispatch. The model performs no register/stack/memory switch or timer programming.
3. **Handle-to-context mapping.** `TaskId` is a `(slot, generation)` policy token, not a pointer
   or unforgeable capability. The caller must keep its own task/context table keyed by the
   handle or verify the handle via `task` before acting; never dereference stale handles. On
   `StaleHandle`/`.None` the caller must treat the task as gone. Handle generation wrapping is
   refused with `CounterOverflow` when a slot reaches `u64::MAX`; the caller must handle slot
   retirement.
4. **Wait keys are caller-owned names.** `wait_key` is an opaque `u64` chosen by the caller's
   wait/event table. This model implements no wait queues, futexes, condition variables,
   priority inheritance, deadlock detection, or rendezvous semantics; the caller must generate
   wakeups and ensure keys are not confused across events.
5. **Time and slice ownership.** `tick` accepts logical scheduler ticks, not nanoseconds; the
   caller converts its timer quantum and decides whether `base_slice`/`wakeup_credit`/
   `starvation_threshold` policy matches its latency goals. No real-time, deadline, or hard
   starvation bound is promised; worst-case scheduling latency includes external tick delivery,
   lock/IRQ latency, and up to `base_slice` ticks while a task is Running.
6. **Bounds and failure handling.** Capacity is compiled at `MAX_TASKS = 16`; the caller must
   handle `CapacityExhausted`, `InvalidNice`, `InvalidConfig`, `Busy`, `NoRunningTask`,
   `StaleHandle`, `ClockOverflow`, `AccountingOverflow`, and `CounterOverflow` explicitly. The
   model never silently drops a task or retries; mutating failures are atomic. Increasing the cap
   changes the struct layout/size and is not a stable ABI.
7. **Non-enforcement boundary.** This model does not enforce CPU isolation, priorities against
   untrusted callers, memory protection, syscall ABI, scheduling classes, cgroups/groups, SMP
   load balancing, preemption traps, or security. Host VM tests and the standalone demo are
   policy-model evidence only; booted-kernel/user-mode/hardware/equivalence claims require the
   owning kernel and verification lanes.

## Build, tests, and demo

The lane test harness is pure Blood (`caps: []`) with no third-party code; the pinned Blood
v0.0.23 compiler is a host build tool under `.bloodos/toolchains/`. `test.sh` validates private
scratch/toolchain overrides inside `.bloodos/` (never `.bloodos/private`, symlinks, traversal,
or external caches), executes shell-only static checks (the former Python static checker was
retired 2026-12-27), stages the lane sources under private
`.bloodos/tmp` scratch with an empty scratch `.git` boundary marker so the compiler's checkout
check sees the cache as outside the staged checkout, then runs `blood check`, `blood lint`,
`blood test --engine vm`, and the standalone direct-x64 build/run with stripped `PATH` (no
Clang, static ELF64, no dynamic section, no writable `LOAD`, no libc strings). The serial heavy
run passed and its sanitized host-only log is
[`evidence/test-run.txt`](evidence/test-run.txt). Invoke the suite through the mandatory gate
from the checkout root:

```sh
python3 -B coordination/scripts/heavy_job.py preflight
python3 -B coordination/scripts/heavy_job.py run -- ./components/scheduler/test.sh
```

The former Python lightweight static checker was retired on 2026-12-27;
`test.sh` now performs shell-only required-file/caps/no-Python checks before the
pinned Blood compiler steps.

Tests in [`scheduler_tests.blood`](scheduler_tests.blood) cover config/nice validation,
deterministic capacity exhaustion, lifecycle transitions and typed errors, equal-nice round
robin, weighted nice sharing (nice 0 vs 10 over 1000 one-tick slices), new-task `min_vruntime`
placement, slice preemption, yield FIFO tie-breaking, blocking/wakeup FIFO and `wake_all`,
bounded wakeup credit from `min_vruntime`, preservation of higher existing vruntime, starvation
threshold override, atomic clock/accounting overflow, stale handles across slot reuse/cancel,
and seeded deterministic randomized invariant stress. [`demo.blood`](demo.blood) is the
no-`std` standalone smoke path with exit 0 only when its scenario and audit hold; it avoids
`Option`/derived equality in the standalone path and reports policy model evidence only.

## Limits / next work

- Single-runqueue cooperative/preemptive-at-tick policy only; no kernel integration, booted
  guest, hardware, SMP, load balancing, cgroups/autogroups, real-time/deadline classes, timer
  interrupt handling, or context-switch mechanism.
- Not Linux EEVDF: no lag/virtual-deadline state, requested-slice `sched_setattr` semantics,
  lag decay, or `setup_entity` placement; weighting table and CFS/EEVDF observations are
  research baseline inputs, not compatibility claims.
- No wait queues/timeouts, priority inheritance, deadlock reporting, randomized scheduling
  tests beyond deterministic LCG stress, or performance measurement; `O(max_tasks)` scan and
  logical ticks are deliberate verifiability tradeoffs.
- No enforcement/security/isolation/compatibility/equivalence/all-Blood result. Host VM tests
  and standalone demo are policy-model evidence only; independent verification and coordination
  indexing belong to their owners.
