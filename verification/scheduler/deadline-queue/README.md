# verification/scheduler/deadline-queue — isolated clock/deadline FIFO comparison

Self-contained, public-safe, isolated comparison prototype for the completed
`team-clock`, `team-clock-review`, and `team-clock-fix` handoffs against the
actual scheduler sources and FIFO order allocation invariants. Tracked
`components/scheduler/` is read-only and unchanged: the published production
scheduler remains the pre-clock baseline pinned in `pins.json`.

## Status and evidence boundary

- **Lightweight host static/Python-model verification: PASS** (`evidence/results.json`,
  `evidence/lightweight.txt`; snapshot check in `prototype/verify_snapshot.py`).
- **No Blood compiler, type checker, lint, VM, native build, standalone build,
  QEMU/guest, heavy scope, or release result was produced here.** The three
  native Blood regressions added by `team-clock-fix` are present as
  **uncompiled static inputs only** (`inputs/fixed/clock_tests.blood`).
- **Near-`u64::MAX` FIFO order exhaustion is injected private-state,
  model-only evidence.** It is not reachable through the public API in a
  bounded test and is not covered by a compiled Blood test.
- No kernel/clock-source, timer IRQ, preemption trap, security, performance,
  compatibility, booted-OS, or release claim is made. This is logical policy
  model verification only.

## Packaged inputs and clean snapshot

`inputs/frozen/` and `inputs/fixed/` are verbatim snapshots of the two staged
handoff source sets (`clock.blood`, `scheduler.blood`, `clock_tests.blood`).
Original hashes are pinned in `snapshot/MANIFEST.sha256`, `pins.json`, and
`prototype/verify_snapshot.py`:

| Input | SHA-256 |
|---|---|
| `frozen/clock.blood` | `ea2a4678…f41e85` (identical to `fixed/clock.blood`) |
| `frozen/scheduler.blood` | `0812d76e…d6112c` (pre-fix broad tick prevalidation) |
| `fixed/scheduler.blood` | `81b6c3ad…6c79` (integrated tick-order fix) |
| `frozen/clock_tests.blood` | `0fc380ad…9151d` (7 native tests) |
| `fixed/clock_tests.blood` | `567c5de8…92e8` (appends 3 native regressions) |

`prototype/verify_snapshot.py` verifies exact manifest coverage, original input
hashes, pins consistency, unchanged tracked `components/scheduler/` baseline
hashes, absence of generated artifacts, and privacy (no owner home path,
username, ignored scratch root, external scratch marker, or private key).
`snapshot/MANIFEST.sha256` and `pins.json` are generated only by
`prototype/make_snapshot.py`; `evidence/` is generated only by
`prototype/checks.py`. Neither is hand-edited.

## Review findings against actual scheduler and FIFO invariants

1. **`team-clock` (frozen staged integration):** clock and scheduler staged
   together; `clock.blood` is unchanged by review/fix. The frozen `tick`
   prevalidates order capacity with `clock.DeadlineQueue.due_count`, which
   counts every due deadline, including generic deadlines that allocate no
   scheduler FIFO order. Under the audited invariant (only `Blocked` slots hold
   live deadlines, and each attached due deadline wakes exactly one slot), an
   injected state with `next_order = u64::MAX` and one due **generic** deadline
   falsely fails `tick(0)` with `CounterOverflow` atomically, while
   `expire_next_deadline` succeeds on the same state. This is the earliest
   failure preserved by the regression.
2. **`team-clock-review` (isolated fix):** the fix replaces only the `tick`
   prevalidation count with `due_wake_count(s, next_ns)` over live deadlines
   attached to `Blocked` slots. The prototype confirms the fixed scheduler
   equals the frozen scheduler after removing exactly the new
   `due_wake_count` helper and substituting the original tick prevalidation
   block; `clock.blood` is byte-identical. No new behavioral defect was found.
3. **`team-clock-fix` (staged integration):** `scheduler.blood` is byte-identical
   to the review fix; `clock_tests.blood` only appends three native regressions
   (`mixed generic and attached due deadlines…`, `scheduler deadline capacity
   exhaustion…`, `scheduler tick failure with mixed due deadlines…`) and no
   private-state access. These native tests remain **uncompiled**; model-level
   coverage is the evidence published here.

### FIFO order allocation audit (static source + model)

| Transition | Scheduler FIFO orders allocated | Prevalidation before mutation |
|---|---:|---|
| `spawn`, `yield_current`, `block_current`, `block_current_until` | 1 | `order_can_advance(s, 1)` |
| `wake_one` | 1 | `order_can_advance(s, 1)` before deadline release/wake |
| `wake_all` | count | `order_can_advance(s, count)` before all checks/wakes |
| `expire_next_deadline` | 1 iff attached `Blocked` owner | owner check then `order_can_advance(s, 1)` |
| `tick` (`expire_due_internal`) | number of due attached `Blocked` deadlines | `order_can_advance(s, due_wakes)` before accounting/clock mutation |
| `cancel`, `exit_current`, `cancel_deadline` | 0 | no order allocation |
| queue `schedule` | queue order only, prevalidated `order_can_advance(q, 1)` | queue state only |
| queue `pop_due`, `cancel`, `due_count` | 0 | never mutate queue order |

The source audit confirms exactly five direct scheduler order increments
(`spawn`, `yield_current`, `block_current`, `block_current_until`, `wake_slot`)
and one queue order increment (`DeadlineQueue.schedule`). The fixed tick
prevalidates before task accounting/clock mutation; forced failures leave the
full scheduler plus queue snapshot unchanged.

## Prototype and checks

- `prototype/reference_model.py`: clean-room independent reference model written
  from the public contract/FIFO invariant. Mutating methods commit only after
  success, making contract atomicity intrinsic.
- `prototype/source_model.py`: source-derived direct transliteration of the
  frozen and fixed staged Blood sources (`tick_mode="frozen"|"fixed"`).
- `prototype/checks.py`: source/patch/token/native-test static checks, FIFO
  transition audit, snapshot/privacy verification, minimal false
  `CounterOverflow` reproduction, mixed true exhaustion, exact boundary,
  generic-due + attached-future, queue-capacity atomic retry, mixed tick
  failure retry, tick order-delta samples, and deterministic random fixed/source
  vs independent reference differential (50 seeds × 160 steps). It writes
  `evidence/results.json` and `evidence/lightweight.txt`.
- `prototype/make_snapshot.py`, `prototype/verify_snapshot.py`: snapshot/pins
  generation and tamper/original-hash/privacy/clean-tree verification.

## Reproduce from checkout root

```sh
python3 -B verification/scheduler/deadline-queue/prototype/verify_snapshot.py
python3 -B verification/scheduler/deadline-queue/prototype/checks.py
```

Expected: snapshot verifies all 11 pinned files and checks report PASS
202 checks / 0 failures. Both commands are deterministic and offline; rerunning
`prototype/checks.py` regenerates only the two evidence files from the owned
command.

## Deferred work (not performed here)

Tracked `components/scheduler/` was not altered; promoting the staged clock and
reviewed tick-order fix, regenerating the lane manifest/evidence at its owner,
and compiling/running the native Blood tests remains deferred to the scheduler
owner in an authorized serialized heavy slot through
`coordination/scripts/heavy_job.py` preflight/run. The first gated failure must
stop promotion. No gate was weakened or bypassed.

Residual invariant limitation (unchanged from review): invalid hand-injected
duplicate deadline attachment is outside the public API and not checked by
`first_violation`; no public operation can create it.
