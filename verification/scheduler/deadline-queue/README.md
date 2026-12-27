# verification/scheduler/deadline-queue — isolated clock/deadline FIFO comparison

Self-contained, public-safe, isolated comparison prototype for the completed
`team-clock`, `team-clock-review`, and `team-clock-fix` handoffs against the
actual scheduler sources and FIFO order allocation invariants. Tracked
`components/scheduler/` is read-only and unchanged: the published production
scheduler remains the pre-clock baseline pinned in `pins.json`.

The package additionally carries portable cache-directory guards derived from
the pinned Blood 0.0.23 compiler cache-selection source and permanent
lightweight regressions, plus sanitized runtime run1/run2 evidence binding.

## Status and evidence boundary

- **Lightweight host static/Python-model verification: PASS** (`evidence/results.json`,
  `evidence/lightweight.txt`; snapshot check in `prototype/verify_snapshot.py`):
  `202 checks / 0 failures`.
- **Permanent portable-guard/inert-mock regressions: PASS 9 tests**
  (`tests/test_cache_guards.py`, `evidence/integration.json`,
  `evidence/integration.txt`), including 15 fail-closed mutated identity controls.
- **Sanitized warm runtime evidence bound**: run2 host-process warm gated run
  imported from the separate runtime lane into `evidence/runtime-run2/` with
  exact tested source/runner binding in `evidence/runtime-binding.json`; earliest
  run1 failure preserved in `evidence/runtime-run1/`. The hardened binding
  verifier recomputes the tested stage manifest from `stage_files`, pins exact
  stage/package/run/runner file sets, checks all seven integrated guard hashes,
  checks exact run1/run2 semantic logs and standalone identity, and pins the
  binding classification/distinction fields: **`333 checks / 0 failures`**.
  All **95** mutated identity controls fail closed (the prior verifier caught
  35 core controls and missed 60 binding gaps). This package performed no
  compiler, VM, native, or heavy-scope run itself.
- **No Blood compiler, type checker, lint, VM, native build, standalone build,
  QEMU/guest, heavy scope, or release result was produced by this integration
  pass.** The three native Blood regressions added by `team-clock-fix` remain
  **uncompiled static inputs here** (`inputs/fixed/clock_tests.blood`); run2 compiled
  and passed them in the separate warm runtime lane.
- **Near-`u64::MAX` FIFO order exhaustion is injected private-state,
  model-only evidence.** It is not reachable through the public API in a
  bounded test and is not covered by a compiled Blood test.
- No kernel/clock-source, timer IRQ, preemption trap, security, performance,
  compatibility, booted-OS, or release claim is made. This is logical policy
  model, host shell/inert-mock, and imported warm host-process evidence only.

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
`prototype/make_snapshot.py`; `evidence/results.json` and
`evidence/lightweight.txt` only by `prototype/checks.py`;
`evidence/runtime-run*/`, `evidence/runtime-runner/`, and
`evidence/runtime-binding.json` only by `scripts/import_runtime_evidence.py`;
`evidence/integration.*` only by `scripts/verify_integration.py`. None is
hand-edited.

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
   source/model failure preserved by the regression.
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
   private-state access. These native tests remain **uncompiled in this
   package**; model-level coverage is the evidence published here.
4. **Publish-review binding hardening (static/inert-mock):** independent review
   reproduced 95 mutated identity controls: the prior verifier caught all 35
   core controls and missed 60 binding/identity controls (recomputed stage
   manifest, 4 unpinned stage files, exact package manifest file list, 3
   unchecked integrated guard hashes, run1/run2 semantic log fields, standalone
   ELF identity, and binding classification/distinction fields). The integrated
   verifier closes all 60 (95/95 fail closed; clean `333 checks / 0 failures`)
   and the permanent regression adds 15 representative fail-closed controls.
   This is a verifier coverage gap, not a run2 evidence defect; preserved run1
   and run2 evidence bytes and the earlier 35 core controls are unchanged.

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

## Derived compiler cache invariants and portable guards

Pinned Blood 0.0.23 cache selection (`compiler/drive_core/paths.blood`,
`compiler/dev/worker.blood`, `compiler/host/cache_paths.blood`,
`compiler/host/confined_fs.blood`) establishes:

- **Ownership:** the resolved cache root and every existing cache
  subdirectory must be real directories owned by effective UID, opened without
  following symlinks.
- **Modes:** no group/other write bits (`mode & 022 == 0`) and read-write
  selection requires write+search access. Private worker/store directories use
  `0700`; lane scratch enforces the stricter exact `0700` on the root and all
  eleven subdirectories so a permissive umask cannot create a `0775`
  intermediate.
- **Paths/containment:** cache override paths are absolute without dot
  segments, control bytes, or padding; missing roots are accepted only when
  the nearest existing ancestor is owned and usable; rejection prints
  `blood: ignoring ...; using ...` (or disable/prune warning) and exits
  success while falling back to a hardcoded external temporary cache.

`scripts/cache_guard.sh` provides portable pre/post-invocation checks for
private dirs, canonical lane containment, full scratch-tree `0700` ownership,
compiler-compatible mode checks, forbidden prefixes, and fallback warnings.
`scripts/prepare_scratch.sh` prepares the fixed leaf under an explicit lane
with `umask 077`, explicit `chmod 700`, symlink-safe leaf replacement, and full
tree validation. `scripts/mock_blood.sh` is an inert local emulation of pinned
compiler cache selection: it never compiles, builds, executes a compiler, or
writes a fallback path.

### Earliest runtime failure preserved and classified

- **Run1 (earliest gated runtime failure):** under umask 002, nested
  `mkdir -p -m 0700` left the intermediate scratch cache directory at `0775`.
  The pinned compiler rejected it (`writable by group or others; remove write
  permission with chmod go-w`) and fell back externally while all Blood steps
  exited 0. Classified as a **harness scratch-isolation defect**, not a Blood
  source defect. Preserved sanitized in `evidence/runtime-run1/`; corrected by
  the runtime lane's `umask 077`/`chmod 700` prepare and fallback rejection in
  run2. The review lane's later hardening fixes remain distinct static-only
  changes, now generalized by the portable guards above.
- **Frozen scheduler model failure:** false `CounterOverflow` on a generic due
  deadline at injected `next_order = u64::MAX`; classified as over-broad FIFO
  order prevalidation (`due_count`) and preserved in `evidence/results.json`.

## Runtime run2 evidence binding and distinctions

`evidence/runtime-binding.json` binds the sanitized run2 evidence to:

- **Tested sources:** staged manifest `09e7cdfe…ccbf` with all 12 stage file
  hashes (`inputs/fixed/{clock,scheduler,clock_tests}.blood`, pinned production
  baseline files, and staged harness files). Run2 `pkg-sha256.txt` and
  `run.txt` match those hashes.
- **Tested runner/prepare:** corrected runtime runner `0feb7b05…80594` and
  prepare `2d9412e7…8d68b`; the preserved pre-correction runner
  `92e78a3f…8df0f` emitted the run1 fallback. Run2 logs embed the stage
  manifest/source hashes but not script hashes; runner binding rests on the
  runtime lane's preserved scripts and handoff.
- **Later guard changes (not run2-tested):** the review lane's staged runner
  `1f1acdd1…4f7a7`, prepare `ee94fbe8…102ec`, and guard/mock sources, plus this
  package's integrated portable guards and permanent regressions, are
  static/inert-mock checks only; they were not compiled or executed in run2.
- **Run2 outcome:** warm host-process VM 22/22 native tests passed (12
  scheduler + 10 clock identities exact/unique), `check` ok, lint exit 0 with
  one non-blocking `unmarked_copy` advice, standalone static ELF64 demo exit 0
  with SHA-256 `762f714c…c368`, no dynamic section, no writable LOAD, no foreign
  libc strings. Run2 run.txt/status/evidence sanitized copies are under
  `evidence/runtime-run2/`.
- **Model-only exhaustion:** near-`u64::MAX` `next_order` injection remains
  private-state host Python model-only; compiled run2 covers only reachable
  deadline-queue capacity exhaustion, mixed deadlines, and atomic tick retry.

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
  generation and tamper/original-hash/privacy/clean-tree verification, covering
  inputs, prototype, scripts, tests, sanitized runtime evidence, and the
  binding ledger.
- `scripts/cache_guard.sh`, `scripts/prepare_scratch.sh`,
  `scripts/mock_blood.sh`: portable guards/preparation/inert compiler mock.
- `scripts/import_runtime_evidence.py`: owner that imports sanitized evidence
  with explicit source paths/token replacements and writes the binding ledger.
- `scripts/verify_runtime_evidence.py`: permanent verifier for tested source
  (stage manifest recomputed from `stage_files`), exact stage/package/run/runner
  file sets, all seven integrated guard hashes, exact run1/run2 semantic logs
  and standalone identity, binding classification/distinction fields, earliest
  failures, later guards, and model-only exhaustion distinctions.
- `tests/test_cache_guards.py`: permanent regressions (9 tests, including
  inert-mock `0775` reproduction, `0755` compiler acceptance vs `0700` scratch
  policy, `umask 002`/`000` trees, symlink/missing/wrong-owner/forbidden-prefix
  controls, fallback variants, run2 binding audit,
  `test_mutated_identity_controls_fail_closed` with 15 mutated binding controls,
  and privacy/syntax/snapshot checks).

## Reproduce from checkout root

```sh
python3 -B verification/scheduler/deadline-queue/prototype/verify_snapshot.py
python3 -B verification/scheduler/deadline-queue/prototype/checks.py
python3 -B verification/scheduler/deadline-queue/scripts/verify_runtime_evidence.py
python3 -B -m unittest discover -s verification/scheduler/deadline-queue/tests -v
python3 -B verification/scheduler/deadline-queue/scripts/verify_integration.py
```

Expected: snapshot verifies all pinned files; model checks report PASS `202
checks / 0 failures`; runtime binding verifier PASS `333 checks / 0 failures`;
guard regressions PASS 9 tests (including the 15 mutated identity controls);
integration evidence PASS. All commands are deterministic and offline;
rerunning `checks.py` or `verify_integration.py` regenerates only their owned
evidence files. `make_snapshot.py` regenerates manifest/pins;
`import_runtime_evidence.py` regenerates sanitized evidence and binding from
explicit source paths provided by the integration lane.

## Deferred work (not performed here)

Tracked `components/scheduler/` was not altered; promoting the staged clock and
reviewed tick-order fix, regenerating the lane manifest/evidence at its owner,
and compiling/running the native Blood tests remains deferred to the scheduler
owner in an authorized serialized heavy slot through
`coordination/scripts/heavy_job.py` preflight/run. The first gated failure must
stop promotion. Any later portable guard change would require its own authorized
gated validation before replacing the tested runtime runner; no gate was
weakened or bypassed here.

Residual invariant limitation (unchanged from review): invalid hand-injected
duplicate deadline attachment is outside the public API and not checked by
`first_violation`; no public operation can create it.
