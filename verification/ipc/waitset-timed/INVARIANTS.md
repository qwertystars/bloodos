# Derived timer and token cancellation invariants

Scope: portable `verification/ipc/waitset-timed` publication candidate; host-static invariants over
[`source/waitset_deadlines.blood`](source/waitset_deadlines.blood) against
published corrected scheduler `81b6c3ad…`, clock `ea2a4678…`, and IPC
`a36f1a1c…`. Historically machine-checked by the now-retired Python
`scripts/check_invariants.py` ([`evidence/invariants.json`](evidence/invariants.json),
32 checks) and host-model traces in
[`evidence/traces_summary.json`](evidence/traces_summary.json). Those Python
checks are retired (2026-12-27); evidence is preserved unchanged and active
shell preflight covers pins/stage/provenance checks only (reduced coverage).

## 1. Ownership split and API boundary

- **Adapter owns** one wait-key obligation for one live `(owner TaskId, actor
  ipc.TaskId)` pair; generation-qualified passive `ipc.WaitToken`s while
  `token_live`; and only the observation copy of the attached
  `clock.DeadlineId`/absolute `deadline_ns`.
- **Scheduler owns** the attached deadline while the owner is actually
  `Blocked { wait_key }`: `block_current_until(wait_key, deadline_ns)` arms it
  atomically with the block; `wake_one`, task `cancel`/`exit_current`, and
  `tick` expiry retire it atomically. The adapter never calls generic service
  deadline APIs `schedule_deadline`, `schedule_after`, `cancel_deadline`, or
  `expire_next_deadline` and never touches private scheduler state.
- **Realm owns** endpoints/handles/messages/wait-token state; readiness is
  advisory, token cancellation is token-state only, and no message is consumed.

## 2. Timer cancellation invariants

1. **Single attached timer.** `arm` prevalidates owner liveness/Running state,
   non-empty entries, `timeout_ns` overflow, and `waiter_count(wait_key) == 0`
   before token creation; it calls `block_current_until` exactly once and
   records `has_deadline/deadline/deadline_ns` only after `task_deadline(owner)`
   returns `.Some`; an unexpected `.None` undoes the block and rolls back tokens.
2. **Observation-only timer record.** `clear_deadline` resets only the adapter's
   observation fields; neither it nor `observe_timeout` or stale cleanup ever
   calls scheduler deadline cancellation. `observe_timeout` is true only when
   the recorded handle is no longer live (`Scheduler.deadline(handle) == None`)
   and `now_ns >= deadline_ns`, after owner liveness is checked.
3. **Exactly-once retirement.** Notify-owned wake (`wake_one` returning the
   owner) clears the adapter observation and records `Woken`; scheduler has
   already removed the attached deadline. Tick expiry retires the scheduler
   deadline first, wakes the owner once, and leaves adapter state `Blocked`
   until observed; `notify` observing expiry records `TimedOut` without waking
   or mutating tokens. A later tick can never find a notify-retired deadline.
4. **Cancel never steals competitor wake.** `cancel` wakes only when the live
   owner is actually `Blocked { wait_key }`; blocked cancel via `wake_one`
   retires the attached timer and reports `woke=true`. An expired/cancelled
   owner or key competitor is not woken; expired cancel reports `woke=false`
   and leaves competitor blocked/timer untouched.
5. **Failed wake retains timer obligation.** Failed notify/cancel wake
   (`WrongOwner`, `WakeupLost`, terminal `CounterOverflow`) calls
   `release_blocked_tokens` and never clears the attached-deadline record or
   resets `Idle` while the owner remains blocked on the key.
6. **Timeout resolution cleans timer.** `resolve` transitions `Blocked` to
   `TimedOut` only when `owner_blocked_on_key` is false and `observe_timeout`
   is true; while running, timeout resolution releases tokens, clears flags and
   deadline observation, enters `Idle`, and returns `Resolution.Timeout`.
7. **Failed arm is atomic for timers.** Realm `WaitLimit`/stale handle, deadline
   `CapacityExhausted`, `DeadlineOverflow`, duplicate key, or `block_current_until`
   failure leaves no new attached deadline, owner still Running, and observation
   cleared.

## 3. IPC token cancellation invariants

1. **Token creation only from live wait.** `token_live` becomes true only from
   an `r.wait(...)` `.Waiting { token }` result; `.Ready` stops token creation
   and cancels earlier tokens before any block/timer.
2. **Cancellation path.** Every live token release goes through `cancel_token`
   (`Realm.cancel_wait(actor, token)`, failures caught locally), then clears
   `token_live`; flag-only passes never leave a live token uncancelled.
3. **Armed init/clear refusal.** `init` and `clear` reject with `Busy` before
   mutation when any `token_live` or `has_deadline` remains.
4. **Failed arm rollback.** Failed `r.wait` or failed block/overflow path calls
   `rollback_arm`, cancelling all live tokens, clearing flags and deadline
   observation, and restoring `Idle`; no realm waiter created by the failed arm
   remains.
5. **Woken tokens retained until resolve.** Successful notify wake marks
   `Woken` while tokens stay live (no premature cancellation); `resolve`
   rechecks entries and releases all tokens on both normal and timeout paths
   before entering `Idle`. `cancel` releases all live tokens and returns the
   cancelled token count.
6. **Failed wake token conservation.** `release_blocked_tokens` cancels live
   tokens, marks entries `cancelled`, and retains `Blocked`; a retry can wake the
   owner (`WokenCancelled`) after the older competitor leaves, preserving reused
   waiter generations belonging to other actors.
7. **Stale cleanup isolation.** Stale owner cleanup cancels only this adapter's
   tokens, clears flags/observation, and never calls scheduler
   cancel/wake or touches a reused task/deadline slot.

## 4. Gate contract and evidence-binding invariants

- **Imported run2 logs accepted unchanged except sanitized attribution.**
  The shell `scripts/gate_contract.sh` (replacing retired
  `gate_contract.py`) validates historical
  `evidence/gated/run2/` `check.log` (`ok: check` only), exact published
  `clock.MonotonicClock` advice line, exact 8 native `test-list.log` lines
  with one `query-v2` line and one summary, exact `test-vm.log` summary, and
  `binary.txt` static ELF64 identity (`e558d1e3…`, exact basename
  `waitset-deadlines-demo`, no `INTERP`/`DYNAMIC`, no dynamic section, no
  writable `LOAD`) without rewriting any historical log. All run2 files are
  byte-identical to frozen runtime evidence except `run.txt` (and
  `run1/run.txt`), whose lane/isolation lines use documented
  `<runtime-lane>`/`<ready-lane>` placeholders while preserving failure text,
  summaries, hashes, and manifest line.
- **Future gated contract.** `scripts/run_gated.sh` invokes shell-native
  `scripts/gate_contract.sh` for contract kinds check, lint, test-list, test-vm,
  binary, and pkg-sha256 (reduced-coverage replacement for retired
  `gate_contract.py`); it runs `readelf -lW` and
  `sha256sum -c MANIFEST.sha256`, whose exact eight `name: OK` lines (including
  `blood-lint.json`) are required. Historical run2 `contract-check.log` remains
  the preserved exact four-line pre-strengthening record; future runs emit six
  lines.
- **Mutation controls (historical).** 49/49 controls in
  [`evidence/negative_controls.txt`](evidence/negative_controls.txt) cover 15
  original contract/privacy/stage cases, six accepted baselines, and 28
  gate/demo/native mutation/identity cases; the retired `tests/test_ready.py`
  carried the same strengthened-contract, duplicate/extra catch,
  exact-basename, and run-gated assertions (18 unit tests PASS historically).
  All 73 original binding-review controls are mapped in
  [`CONTROL-MAPPING.md`](CONTROL-MAPPING.md). These Python controls/tests were
  retired on 2026-12-27 and are not active commands.
- **Full-package privacy (historical).** The retired Python `scripts/verify.py`
  invoked `timed_common.full_package_privacy_findings` across the whole package;
  only nine exact historical files may retain scratch/internal-lane tokens
  (baseline fixture/README, baseline failure outputs, preserved
  publication-staging failure, preserved runtime-lane input verification),
  while host paths/usernames/keys/checkout paths remain rejected everywhere.
  Relocated mixing fixture copies the published 13-test log. Current shell
  preflight checks reduced host/scratch patterns in `pins.json` and `stage/`.
- **Reproduction count reconciliation.** Frozen reproduction evidence
  (`tests/test_ready.py` 18 test methods; `evidence/unit_tests.log` `Ran 18
  tests`) supersedes the earlier prose `17`; the frozen lane is unmodified.
  Dated superseded-count notes for preserved `input_verification.txt` and
  `earliest_failures.txt` are in `evidence/README.md`.
- **Preserved failures/provenance.** Runtime run1/wrapper self-errors,
  packaging earliest failure, baseline failures, run2 logs except sanitized
  `run.txt` placeholders, and stage/source/pin bytes remain unchanged; no
  Blood source correction is claimed.

## 5. Boundaries and evidence

- Nine host-model scenarios over published corrected scheduler source/reference
  models plus boot IPC model are byte-identical across both scheduler backends;
  eight bind exact native test identities, one (`terminal_scheduler_order_exhaustion_model_only`)
  is explicitly private-state injected model-only and never reset in a native gate.
- Static invariant checks: [`evidence/invariants.json`](evidence/invariants.json)
  (32/32 checks). Traces: [`evidence/traces_summary.json`](evidence/traces_summary.json).
- Negative controls: [`evidence/negative_controls.txt`](evidence/negative_controls.txt)
  (49/49). Unit tests: [`evidence/unit_tests.log`](evidence/unit_tests.log)
  (18/18). Relocation: [`evidence/relocation.txt`](evidence/relocation.txt).
  Control mapping: [`CONTROL-MAPPING.md`](CONTROL-MAPPING.md) (73/73).
