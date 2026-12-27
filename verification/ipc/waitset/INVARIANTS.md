# Derived invariants — verification/ipc/waitset

Independent warm-only publication of the corrected waitset candidate. Original
frozen-ready bytes are preserved in `evidence/pre_correction/`; earliest gated
failures from `team-waitset-runtime` run1–run6 and the independent reproduction
checker-order failure repro1 are preserved under `evidence/`.

## 1. Exact dependency invariant

- The standalone package has exactly one `Package` declaration:
  `name: "waitset"`, `src: "."`, `entry: "waitset.demo.main"`, `caps: []`,
  `ffi: Ffi { symbols: [] }`.
- Complete compile dependencies are exactly two published tracked files:
  `components/scheduler/scheduler.blood` -> staged `scheduler.blood`
  (`4b8a60e0…`) and `components/ipc/ipc.blood` -> staged `ipc.blood`
  (`a36f1a1c…`), byte-identical.
- Published guest shims (`scheduler_guest.blood`, `ipc_guest.blood`) and
  component `package.blood` files are not dependencies and must not be staged.
  `boot/task-guest-v1/tools/blood_model.py` (`5694aa08…`) is a read-only host
  reference input, not a compile dependency.
- Stage entries are exactly: source/config `waitset.blood`,
  `waitset_tests.blood`, `demo.blood`, `package.blood`, `blood-lint.json`,
  `scheduler.blood`, `ipc.blood`, plus `MANIFEST.sha256`, `stage.json`.
- Namespaces are exactly `waitset`, `waitset.tests`, `waitset.demo`,
  `scheduler`, `ipc` (lint config has none). Core has no `std`, `Vec`/`Box`/
  `String`, `use`, `extern`, FFI/syscalls/libc, attributes, or foreign
  component references, and never touches private scheduler `next_order`.

## 2. Test discovery and checker-order invariant

- Static discovery scan finds exactly **13** declarations, unique, in exact
  expected order, all in `waitset_tests.blood`; other files declare zero tests.
- Exact 13 identities (declaration order; `blood test --list` emits sorted
  order):
  1. `bounded config, entry capacity, snapshots, clear and init`
  2. `readiness-before-block picks lowest ready index and cancels earlier tokens`
  3. `blocked wait uses serialized notify and deterministic resolve winner`
  4. `explicit cancellation cancels tokens wakes owner and prevents dispatch`
  5. `revocation wakes blocked owner and deterministically reports cancellation or ready winner`
  6. `rollback on waitset and realm waiter capacity exhaustion and revoked handle`
  7. `task cancellation and slot reuse reject stale waitset and clean tokens`
  8. `stale notify after external wake and key reuse preserves other waiter`
  9. `arm rejects duplicate wait key while another task is blocked`
  10. `armed init rejects busy and preserves token ownership`
  11. `failed notify WrongOwner keeps blocked obligation and retries after wait-slot reuse`
  12. `failed cancel under waiter exhaustion reclaims slot and retry wakes owner`
  13. `stale token after endpoint close and waiter slot reuse preserves new waiter`
- Gated `blood test --list` must list exactly these 13 names and report
  `listed=13 picked=13 executed=0 passed=0 failed=0 skipped=0 refused=0`.
- Gated `blood test --engine vm` must report
  `listed=0 picked=13 executed=13 passed=13 failed=0 skipped=0 refused=0`.
  VM tests are distinct from the standalone direct-x64 demo build/run.
- **Checker-order regression (historical):** the retired `scripts/check_gated.py`
  and `tests/test_ready.py` compared exact test identity sets plus uniqueness,
  so sorted `blood test --list` output and declaration order are both accepted
  while missing, extra, duplicate, or summary-mismatched entries are rejected.
  The earlier order-sensitive checker failure is preserved in
  `evidence/gated/repro1/`; the Python regression test is retired (2026-12-27),
  while the shell-native `run_gated.sh` retains the exact 13-identity-set check.
- Required regression tokens (`token_of`, `WrongOwner`, `WaitLimit`,
  `Waiting`, `close_endpoint`, `WokenCancelled`, etc.) remain staged.

## 3. Wake obligation invariant

- **Token ownership:** while `token_live`, the wait set owns its `ipc.WaitToken`
  for `w.actor`; it must cancel through `ipc.Realm.cancel_wait` before clearing
  the reference. Armed `init` fails `Busy` before overwriting token references;
  `arm` rollback cancels every token it created.
- **Wait-key uniqueness:** `arm` rejects any `wait_key` with
  `scheduler.waiter_count(key) != 0` as `WrongOwner` before registering tokens
  or blocking.
- **Wake validity:** `notify`/`cancel` wake only when live owner is
  `TaskState.Blocked { wait_key }` and successful wake returns the owner.
  Wake/observation failure while blocked calls `release_blocked_tokens`, which
  cancels live tokens, marks entries `cancelled`, and **never** sets state
  `Idle`; `Blocked` and the wake obligation remain. `Idle` is entered only after
  successful wake/release or stale/unblocked `cleanup_stale`.
- **Recoverable `WrongOwner` vs terminal exhaustion:** `WrongOwner` keeps owner
  `Blocked`, releases tokens, and retry after competitor removal wakes owner
  while preserving reused slots/generations. At `next_order == U64_MAX`,
  terminal `SchedulerError.CounterOverflow` allows no public-API repair; wait
  set conserves tokens and truthfully retains `Blocked` + wake obligation.
  Synthetic `next_order` restoration is a non-public fixture only; gates never
  reset private scheduler state.

## 4. Corrected call-site, lint, and standalone invariants

- `try <call>` wraps exactly one failure type. Direct `try` on multi-failure
  callees (`run`, `arm`, `notify`, `resolve`, `cancel`) is rejected by
  `audit_multi_failure_try`; call sites use `try { ...? } catch { ... }`.
  Tests name the expected error variant and use `_ => ?` so unexpected
  failures are not swallowed. A unit test and a verify_ready negative control
  hold the frozen-ready direct-`try` form.
- `blood-lint.json` allows only `large_copy_struct` and `unwired_export`
  (matching published scheduler/IPC library allowances; no new/blanket rule
  disabling). `silent_catch`, `unused_fails`, and `unused_local` are not
  allowed and must be fixed at source. `Waitset.resolve` no longer names
  unraised `scheduler.SchedulerError`; unused test locals are `_actor_b`.
- Standalone direct-x64 contract: `pub fn main() -> u8` has no `fails` row;
  its exhaustive catch names every variant of the three declared failure
  enums and returns `1u8`; no catch-all drops failures. `demo.blood` compares
  `scheduler.TaskId` field-wise via `same_task` instead of `==`, avoiding the
  standalone `std.Eq_for_u64` provider-symbol requirement.
- Gated demo criteria: stripped `PATH`, `BLOOD_DEV_STRICT=1`,
  `BLOOD_DEV_BACKEND=x64`, `BLOOD_DEV_STANDALONE=1`; static ELF64 executable,
  no dynamic section, no writable `LOAD` segment, demo exit 0.

## 5. Clean-stage verification, binding, and limits

The retired Python `scripts/verify_ready.py` runner formerly reran pins, stage
verification, identity/invariant audit, source-linked traces, earliest-failure
preservation, fix regressions, oracle, local unit tests, negative controls,
gated-evidence binding, privacy scan, and clean-copy portability. Those Python
tools/tests were removed on 2026-12-27; historical evidence outputs remain
unchanged. Current shell checks (`scripts/check_pins.sh`,
`scripts/check_stage.sh`, and `scripts/run_gated.sh` criteria) retain pins,
stage/manifest/byte, test-identity, and core gated-log checks only (reduced
coverage).

Host-only limits: evidence is warm-only host Blood VM/native and standalone
direct-x64 demo scope; not QEMU/guest, booted OS, kernel enforcement, real
concurrency/locking, hardware, security, performance, cold-build, or release
evidence.
