# verification/scheduler/ — independent bounded fairness and starvation tests

**Status:** Blood tests compiled and passed **5/5** in the host Blood VM through
the historical serialized coordinator gate; frozen sanitized log in
[`evidence/test-run.log`](evidence/test-run.log) (exit 0, `blood check` ok,
`blood test --list` listed 5, `blood test --engine vm` passed 5). No
counterexamples were observed. Scope remains deterministic logical-clock model
tests only; no kernel/preemption, latency, QEMU/guest, or hardware claim. The
lane's active harness is shell + Blood-native and does not invoke Python; the
coordinator gate/harness migration is outside this lane.

This lane tests `components/scheduler/` through its public API, independent of
`components/scheduler/scheduler_tests.blood`. It owns `verification/scheduler/`
only and leaves the component, coordination registers, and shared toolchain
cache untouched.

## Derived testable properties and assumptions

Logical model assumptions: `tick(delta)` advances only logical ticks; the caller
serializes calls and invokes `tick` then `pick_next` at timer/scheduling
boundaries. `S = base_slice`, `T = starvation_threshold`, `C = wakeup_credit`,
`N = max_tasks`, and `wait_ticks` accumulates on each tick for Runnable
non-running tasks. Selection sees starvation only at `pick_next`.

- **P1 — bounded wakeup credit:** a task blocked on key `k` and woken when
  `min_vruntime = m` gets
  `max(old_vruntime, max(0, m - C * VR_SCALE))`. Block duration beyond `m`
  grants no extra credit; old higher `vruntime` is never lowered. With equal
  nice, `C == 0` leaves the incumbent ahead on the tie, and the woken task's
  advantage over a peer at `m` is at most `C` one-tick slices. Wait-key wakeup
  is blocked FIFO order (block order, then slot), and `wake_all` returns the
  exact remaining count. Test 1 covers long sleep (60 ticks vs credit 3),
  higher-vruntime preservation, zero credit, and FIFO/wake_all order.
- **P2 — cancellation reuse and non-aliasing:** cancel/exit retires the handle
  immediately; the next spawn in that slot strictly increments generation, and
  every old handle fails queries or mutations with `.None`/`StaleHandle`. Cancel
  preserves the monotonic `min_vruntime` floor, so a reused task receives no
  free CPU credit. A new Runnable task in a recycled slot is not visible to old
  wait keys; wake only targets `Blocked` state. Test 2 runs 64 recycles across
  Running/Blocked/Runnable cancellation, checks no free credit, and checks
  blocked-waiter cancellation followed by slot reuse.
- **P3 — bounded starvation under prolonged skew:** if a continuously Runnable
  task's `wait_ticks >= T`, it enters the starved set and is selected before any
  Runnable task with `wait_ticks < T`; among starved tasks, largest wait wins,
  then vruntime, FIFO order, slot. With full-slice ticks `delta = S`, wait at a
  pick boundary is a multiple of `S`, so the first qualifying boundary is
  `ceil(T/S)*S <= T + S - 1`. Test 3 pits nice -20 against nice 19 (weight
  ratio about 5917:1) with `S = 8`, `T = 35` for 300 slices: the low-weight task
  runs at least 45 times, every low run is at most 5 hog slices apart, the
  longest hog streak is at most 5 slices, and observed `wait_ticks <= 42`.
  This is pick-bound starvation control, not asynchronous preemption.
- **P4 — finite bounds and reachable counter limits:** all configurable bounds
  validate (`max_tasks` in `1..=16`, nonzero `base_slice`/
  `starvation_threshold`, `wakeup_credit <= u64::MAX / VR_SCALE`). Accessible
  overflows are pre-mutation and typed: `wait_ticks` saturates at `u64::MAX`,
  `ClockOverflow` leaves all state unchanged, `AccountingOverflow` leaves
  current/clock/slices/wait/min_vruntime unchanged, and maximal valid
  `wakeup_credit` multiplies/subtracts near `u64::MAX` to the exact floor
  (1012 in Test 4). Repeated slot recycles in Test 2 exercise monotonic
  generation/order progression and audit validity. **Residual dynamic gap:**
  generation/order exhaustion at `u64::MAX` is not reachable in bounded tests
  because those fields are private and would require `2^64` mutations; its
  pre-mutation checks are static-review only until an owner test seam or proof
  exists.
- **P5 — runnable progress:** with `N` continuously Runnable tasks and full-slice
  ticks, no task can run more than `ceil(T/S)` consecutive slices while another
  task stays Runnable. After crossing threshold, at most `N-1` other starved
  tasks can run one slice each before it, giving a conservative wait bound
  `ceil(T/S)*S + (N-1)*S` (and slice-gap bound
  `ceil(T/S) + N - 1`). Test 5 runs four mixed-weight tasks (`S = 2`, `T = 7`)
  for 400 slices: each executes at least 70 slices, the longest streak is at
  most 4, every slice gap is at most 7, and observed wait is at most 14. The
  high-weight task still receives more CPU than a low-weight peer.

## Files

- `tests/conformance_tests.blood` — namespace `scheduler.verify`, five tests
  matching P1–P5.
- `test.sh` — gated-lane harness; validates checkout-local `.bloodos`
  scratch/cache/toolchain overrides, hashes sources, scans for forbidden foreign
  libc/asm/ffi tokens, stages actual scheduler source plus conformance tests in
  private scratch, and runs `blood check`, `blood test --list`, and
  `blood test --engine vm`. Scratch and private cache are removed on exit.
- `evidence/test-run.log` — sanitized owning-command log from the gated run.
- `evidence/README.md` — evidence capture summary and scope.

## Running

The lane harness [`test.sh`](test.sh) itself is shell + Blood-native and invokes
no Python. The historical heavy-job gate command used for the recorded run was a
Python coordinator script outside this lane and is retired from active lane docs
under the Python-retirement requirement; its frozen command/output provenance is
kept in [`evidence/README.md`](evidence/README.md) and
[`evidence/test-run.log`](evidence/test-run.log).

Once the coordinator gate has a Blood-native replacement, heavy test execution
must still go through that mandated gate. From the checkout root after that gate is
available:

```sh
./verification/scheduler/test.sh
```

The harness prints relative source hashes and removes private scratch on exit.
No compiler/VM/QEMU/heavy-job invocation was performed by the Python-retirement
documentation edit.

## Scope and non-claims

Deterministic host Blood VM logical-clock model tests only. They are not kernel
enforcement, preemption/interrupt timer behavior, context switching, SMP load
balancing, priority inheritance, cgroups, real-time/deadline bounds, hardware
timing, QEMU/guest boot, or all-Blood release evidence. The scheduler remains a
single-runqueue bounded 16-slot policy model; caller tick delivery and lock/IRQ
latency remain outside its guarantees.
