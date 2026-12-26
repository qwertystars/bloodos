# components/scheduler/ agent rules

Read this, [`README.md`](README.md), and [`HANDOFF.md`](HANDOFF.md) before editing. The root
[`AGENTS.md`](../../AGENTS.md) mandatory gate and scratch rules still apply.

## Ownership and scope

- Own only `components/scheduler/` (source, tests, demo, docs, harness, evidence). Do not edit
  `coordination/`, `architecture/`, `research/`, `boot/`, `toolchain/`, other `components/`
  lanes, or the shared `.bloodos/toolchains/bloodos-toolchain/cache`; no system packages,
  commits, git metadata changes, or delegation without explicit instruction.
- This is a **bounded no-heap scheduler policy model**, not kernel enforcement, preemption,
  context switching, SMP scheduling, security isolation, or booted-OS evidence. Keep actual,
  proposed, host-only, and integration scopes distinct. Do not add architecture/boot/ABI
  commitments here; the future kernel/runqueue owner owns integration.

## Guest purity and no hidden fallback

- `scheduler.blood` is the guest-compatible core. Keep it free of `std` services, heap/`Vec`/
  `Box`/`String`, libc/FFI/C/assembly, host syscalls, wall clocks, RNGs, or writable static
  data. Stay in the pinned direct-x64 standalone subset: integers, fixed arrays, structs,
  enums, slices/methods, loops, `fails`/`try`, matching existing lanes.
- Keep state in one caller-owned `Scheduler` value with fixed `[TaskSlot; 16]` storage and
  compile-time `MAX_TASKS = 16`; caller config `max_tasks` must stay in `1..=MAX_TASKS` and
  every finite bound must be validated. Do not add hidden globals, heap fallback, host
  allocation, or a writable static singleton. `demo.blood` must stay no-`std`/no-heap; tests in
  `scheduler_tests.blood` are host-process VM tests and must not be required by the core.

## Invariants to preserve

- **Atomic failures:** validate config, nice range, capacity, live handle, order-counter
  capacity, and clock/accounting arithmetic before mutation. Mutating failures leave clock,
  slots, counters, current, and vruntime unchanged. All counters are checked; overflow fails
  typed (`ClockOverflow`, `AccountingOverflow`, `CounterOverflow`), never wraps.
- **Handles:** task handles are `(slot, generation)` tokens; generation starts at 1 and
  increments on slot recycle. Occupied+generation must match for every query/mutation; free or
  mismatched handles fail `StaleHandle`/`.None`. `u64::MAX` slot generation refuses recycle.
  Cancellation and exit retire a handle immediately and clear `current` if Running; a later
  spawn may reuse the slot only with a new generation. Never weaken stale-handle checks.
- **Lifecycle/selection:** `pick_next` fails `Busy` while a task is Running, returns `.None`
  when none Runnable, marks the chosen task Running, resets its slice, and clears waiting
  ticks. Ordinary order is lowest weighted `vruntime`, then FIFO `order`, then slot. A Runnable
  task at `wait_ticks >= starvation_threshold` overrides ordinary order (largest wait, then
  vruntime/order/slot). `yield_current`/`block_current`/`exit_current` require Running and fail
  `NoRunningTask` otherwise. `block_current` moves to Blocked, clears slice/current, and
  refreshes `min_vruntime`; `yield_current` updates FIFO order without granting free vruntime.
- **Fair accounting:** `vruntime` is fixed-point virtual units (`VR_SCALE = 1024` per nice-0
  tick); charge is `delta * NICE0_WEIGHT * VR_SCALE / weight` with checked multiply/divide
  overflow. Weight uses Linux's exact 40-entry nice table for `-20..=19`; nice-0 weight 1024.
  New tasks start at `min_vruntime`; `min_vruntime` is monotonic over active (Runnable/Running)
  tasks. `base_slice` must be nonzero and preempts on `tick` when `delta >= slice_remaining`;
  Running tasks never carry a nonzero waiting count or zero/excess slice. Preserve tests for
  equal-nice fairness, weighted nice share, and slice preemption.
- **Blocking/wakeup/starvation:** wake keys are opaque caller-owned waiter names; `wake_one`
  wakes oldest blocked order then slot, `wake_all` wakes all in that order and returns the
  count. Wakeup vruntime is `max(old, max(0, min_vruntime - wakeup_credit * VR_SCALE))`;
  credit is bounded by validated config and never lowers an existing higher vruntime. Preserve
  the threshold aging override, bounded credit, `wake_all` order, and preemption tests; do not
  claim asynchronous preemption, real-time bounds, wait queues, or priority inheritance.
- **Audit and tests:** keep `first_violation`/`audit_ok` checking capacity, generation/order
  non-zero, weight/nice, slice invariants, running waiting count, and current uniqueness/state.
  Tests are deterministic logical-clock cases plus seeded LCG stress with structural audit and
  stale-handle isolation. Do not weaken/remove tests or rely on wall time/threads to pass.

## Build, scratch, and verification order (§0 rule 6)

- Use repository-local scratch/caches only: `.bloodos/tmp/bloodos-scheduler-lane-<pid>` and
  `.bloodos/cache/...`, honoring/validating `BLOODOS_WORKSPACE_ROOT` (this checkout or isolated
  checkout under `.bloodos/`, never private/symlink/traversal/external); validate
  `BLOODOS_TOOLCHAIN`, `BLOODOS_SCHEDULER_WORK`, `BLOODOS_SCHEDULER_CACHE`; set `TMPDIR`/`TMP`/
  `TEMP` under `.bloodos`; never point `BLOOD_CACHE_DIR` at the shared toolchain cache. Clean
  scratch after runs and leave no `__pycache__`, binaries, or build outputs in this lane.
- Direct `blood` commands must source `<checkout>/.bloodos/toolchains/bloodos-toolchain/env.sh`
  or set `BLOODOS_TOOLCHAIN`, `BLOOD_CACHE_DIR`, and `TMPDIR` under `.bloodos/`.
- Cheapest first, stop at first failure:
  1. `python3 -B scripts/static_check.py` (no compiler; lane files, caps, delimiters,
     forbidden core tokens, guide size, clean tree);
  2. `./components/scheduler/test.sh` (static check, staged private scratch with an empty
     scratch `.git` boundary marker so the compiler checkout check treats the cache as
     external, `blood check .`, `blood lint .`, `blood test --engine vm .`, standalone
     direct-x64 build/run with stripped `PATH` and static/no-dynamic/no-writable-LOAD/no-libc
     checks).
- Compiler/heavy/live work runs only through `heavy_job.py` after a fresh
  `python3 -B coordination/scripts/heavy_job.py preflight` and
  `python3 -B coordination/scripts/heavy_job.py run -- ./components/scheduler/test.sh`; never
  bypass or nest scopes, and record sanitized evidence under `components/scheduler/evidence/`.
  Never point `BLOOD_CACHE_DIR` at the shared toolchain cache or use external caches; keep
  staged source copies under `.bloodos/tmp` and clean them on exit. Static source checks are
  not a Blood type/compile pass. Update `README.md`, `HANDOFF.md`, and this file when APIs,
  tests, or dependencies change. Keep the standalone demo free of `Option`/derived equality
  provider symbols (use pattern matching/field comparisons) so the stripped-PATH direct-x64
  build stays static/no-provider-linked.
- Keep `blood-lint.json` allowances scoped: `large_copy_struct` for the embedded fixed slot
  table value API and `unwired_export` for a library API exercised by tests/demo; do not widen
  allowances or add `#[allow]` workarounds without a new scoped reason. No new third-party
  dependencies; pinned Blood is a host build tool (MIT, see `toolchain/LICENSE.blood`).
