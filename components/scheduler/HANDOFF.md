# components/scheduler/ — durable handoff (2026-12-26)

## Current status (serial heavy run passed)

This lane created a bounded, no-heap native Blood scheduler **policy model** and source-level
tests/demo under `components/scheduler/` only. The serial compiler/heavy phase was run through
the default mandatory gate with fresh preflight and passed:
[`evidence/test-run.txt`](evidence/test-run.txt) records the sanitized host-only log (path
prefixes normalized; no host username/paths or private scratch). No git writes, commits,
system changes, delegation, or edits outside this lane were made. Other lanes' work was not
touched.

## Files owned/created

| Path | Role |
|---|---|
| `scheduler.blood` | Pure Blood no-`std`/no-heap core: fixed 16-slot state value, weighted vruntime accounting, selection/slice preemption, blocking/wakeup bounded credit, generation handles/cancel/exit, starvation override, audit |
| `scheduler_tests.blood` | Deterministic Blood VM tests (12 cases: config/nice/capacity, lifecycle/errors, round-robin/weighted fairness, new-task min_vruntime, slice preempt, yield FIFO, blocking/wake_all, bounded wake credit, preservation of higher vruntime, aging override, overflow atomicity, stale handles/cancel, LCG invariant stress) |
| `demo.blood` | No-`std`/no-heap standalone direct-x64 smoke scenario; uses pattern matching/field comparisons instead of `Option`/derived equality providers; exit 0 only if scenario + audit hold |
| `package.blood` | Pure package `scheduler`, entry `scheduler.demo.main`, `caps: []` |
| `blood-lint.json` | Scoped `large_copy_struct` (embedded slot table value API) and `unwired_export` (library API exercised by tests/demo) |
| `test.sh` | Private `.bloodos` scratch/cache validation; shell static check -> staged private scratch -> `blood check` -> `blood lint` -> `blood test --engine vm` -> stripped-PATH standalone x64 build/run + binary checks |
| retired `scripts/static_check.py` | Read-only lightweight lane checker removed 2026-12-27 under Python retirement; shell checks remain in `test.sh` |
| `evidence/test-run.txt` | Sanitized output of the successful serial heavy run |
| `README.md` | Linux CFS/EEVDF + nice-weight research baseline, project evidence pointers, root causes/tradeoffs, semantics/API, explicit integration contract, non-claims/limits |
| `AGENTS.md` | Lane ownership, purity/invariants, verification order, scratch/evidence rules |
| `HANDOFF.md` | This handoff |

## Design summary

- Baseline research: kernel docs CFS/EEVDF/nice-design (docs 7.4.0, fetched 2026-12-26) and
  torvalds/linux commit `a79543c10b2022bbe6bc557a4c2f945f3b959e9e`
  (`sched_prio_to_weight[40]`, default base slice 700000 ns scaled by `1+ilog(ncpus)`). We
  replicate the exact nice weight table for `-20..=19`, use weighted fixed-point vruntime
  (`VR_SCALE=1024`), monotonic `min_vruntime` for new-task placement, finite slice preemption,
  bounded wakeup credit floor `max(0, min_vruntime - wakeup_credit*VR_SCALE)` preserving
  higher old vruntime, and a waiting-tick starvation override at pick time. This is not Linux
  EEVDF (no lag/virtual-deadline/decay) and not a kernel/enforcement claim.
- Project evidence pointers are in `README.md` (architecture/GATES.md G2/MGE-4, research/systems
  P6/P8, research/blood standalone constraints, components/memory/elf/sessions patterns,
  architecture/EXPERIMENTS.md §0 rules 5–6).
- Handles are `(slot, generation)` tokens; generation increments on recycle; `u64::MAX` reuse
  refuses `CounterOverflow`; cancel/exit retire immediately; stale handle operations fail
  `StaleHandle` or `.None`. Mutating failures are pre-validated and atomic (clock/accounting/
  counter overflow typed).
- Integration contract is explicit in `README.md` §"Explicit integration contract": serialized
  single-runqueue owner locking/IRQ discipline, caller event->API mapping and context switch,
  caller handle-to-context table, caller-owned wait keys/events, logical tick conversion,
  explicit typed error handling, compiled 16-slot cap, and non-enforcement boundary. No kernel
  integration or booted-OS evidence exists.

## Serial verification performed and fixes made

Commands (from checkout root; fresh preflight before each serial rerun):

```sh
python3 -B coordination/scripts/heavy_job.py preflight
python3 -B coordination/scripts/heavy_job.py run -- ./components/scheduler/test.sh
```

The serial run exercised: static check, `blood check`, `blood lint`, `blood test --engine vm`,
standalone direct-x64 build with stripped `PATH`, binary inspection (static ELF64, no dynamic
section, no writable `LOAD`, no libc strings), and demo run. All passed; see
[`evidence/test-run.txt`](evidence/test-run.txt).

Issues found and corrected in this lane during the serial phase:

1. The pinned compiler rejects `BLOOD_CACHE_DIR` inside its detected checkout. `test.sh` now
   stages the lane sources under private `.bloodos/tmp` scratch with an empty scratch `.git`
   boundary marker while the cache stays under checkout `.bloodos/cache` (outside the staged
   checkout). No host/git metadata or external cache is touched.
2. The bounded-wakeup test initially called `pick_next` again while the task was already
   Running; corrected the loop to tick first and repick only between slices. Split bounded
   credit and preservation-of-higher-vruntime into two explicit test cases.
3. The standalone demo's `Option`/derived-equality comparisons required a std provider symbol
   in the direct-x64 standalone path; rewrote demo comparisons to pattern matching/field
   comparisons (and core cancel current check to field compare), after which the standalone
   static build/run passed.

## Remaining boundaries

- No kernel timer/context-switch/preemption trap, SMP load balancing, cgroups/groups, RT/deadline
  classes, wait queues/timeouts, priority inheritance, or EEVDF lag/deadline/decay support.
- Coordination status/repositories/root-cause indexing is owned by the central coordination
  writer, not this lane; no independent verification or coordination edit was made. No
  enforcement, booted-OS, security, equivalence, compatibility, or performance claim.
- Scratch is clean: no generated binaries, `__pycache__`, or `.bloodos` artifacts added.
