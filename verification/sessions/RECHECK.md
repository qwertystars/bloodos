# Recheck of fixed `components/sessions/`

Scope: independent re-verification of the fixed `components/sessions/` against the
two findings in the preserved historical report [`REPORT.md`](REPORT.md) and the
new requirements. Only `verification/sessions/` files were added/changed by this
lane; `components/sessions/` was not edited. No commits, host changes, package
installs, or delegation were performed. All builds/tests ran in a private scratch
copy under `~/.cache/tmp/opencode/` using cached Blood v0.0.23 read-only.

**Evidence boundary:** this remains verification of a user-space policy **model
prototype**. It is not kernel/compositor/uid/LSM/cgroup/socket/secret enforcement
and not a booted or all-Blood OS result; the non-claims and residual limits in
[`REPORT.md`](REPORT.md) remain in force except where the two specific findings are
now model-checked as fixed below.

## Preservation and adaptation

- Original [`REPORT.md`](REPORT.md), [`run.sh`](run.sh), original tests under
  [`tests/`](tests/), and original logs under [`evidence/`](evidence/) were left
  byte-for-byte unchanged. This is checked by
  [`evidence-recheck/original-evidence-unchanged.log`](evidence-recheck/original-evidence-unchanged.log)
  (empty diff) and recorded in
  [`evidence-recheck/summary.txt`](evidence-recheck/summary.txt).
- The original historical counterexample tests
  [`tests/counterexample_tests.blood`](tests/counterexample_tests.blood) are run
  unchanged and are now required to **pass**.
- The original historical observation characterization
  [`tests/observation_tests.blood`](tests/observation_tests.blood) is preserved;
  re-running it now **fails as expected** because it asserted the old defective
  state (`audit()` length 2). Log:
  [`evidence-recheck/historical-observation-recheck.log`](evidence-recheck/historical-observation-recheck.log).
- Adapted harness for the new fallible `Realm.tick()`/`Realm.advance()` API:
  [`run_recheck.sh`](run_recheck.sh), adapted green tests in
  [`tests_recheck/adversarial_recheck_tests.blood`](tests_recheck/adversarial_recheck_tests.blood),
  and new requirement tests in
  [`tests_recheck/recheck_requirements_tests.blood`](tests_recheck/recheck_requirements_tests.blood).
  Original `run.sh` and boundary-clock test are preserved as historical artifacts
  for the old API and are not used for this recheck.
- Current input/compiler hashes are in
  [`evidence-recheck/inputs-sha256.log`](evidence-recheck/inputs-sha256.log);
  adapted test/script hashes in
  [`evidence-recheck/recheck-test-hashes.log`](evidence-recheck/recheck-test-hashes.log);
  test inventory in [`evidence-recheck/tests-inventory.log`](evidence-recheck/tests-inventory.log).

Reproduce:

```sh
./verification/sessions/run_recheck.sh
```

## Recheck results

| Check | Observed result | New evidence |
|---|---|---|
| Current component `check .` | `ok: check` | [`baseline-check.log`](evidence-recheck/baseline-check.log) |
| Current component `lint .` | `0 lint findings` | [`baseline-lint.log`](evidence-recheck/baseline-lint.log) |
| Current component native tests | 18 executed, 18 passed | [`baseline-test-native.log`](evidence-recheck/baseline-test-native.log) |
| Current component VM tests | 18 executed, 18 passed | [`baseline-test-vm.log`](evidence-recheck/baseline-test-vm.log) |
| Current component randomized seeds `0:64` | 64/64 cases pass | [`baseline-random.log`](evidence-recheck/baseline-random.log) |
| Current component demo build + run | build ok, process exit 0 | [`baseline-demo-build.log`](evidence-recheck/baseline-demo-build.log), [`baseline-demo-run.log`](evidence-recheck/baseline-demo-run.log) |
| **Historical counterexamples unchanged** | **2/2 pass native and 2/2 pass VM** | [`historical-counterexample-native.log`](evidence-recheck/historical-counterexample-native.log), [`historical-counterexample-vm.log`](evidence-recheck/historical-counterexample-vm.log) |
| Historical observation characterization | expected fail: `0 != 2` (old buggy audit state gone) | [`historical-observation-recheck.log`](evidence-recheck/historical-observation-recheck.log) |
| Adapted adversarial recheck suite | **16/16 pass native and 16/16 pass VM** | [`adversarial-recheck-native.log`](evidence-recheck/adversarial-recheck-native.log), [`adversarial-recheck-vm.log`](evidence-recheck/adversarial-recheck-vm.log) |
| Adapted randomized seeds `0:64` | 2 randomized properties × 64 seeds pass | [`adversarial-recheck-random.log`](evidence-recheck/adversarial-recheck-random.log) |
| Component source unchanged by recheck | all seven component input hashes `OK` | [`inputs-unchanged.log`](evidence-recheck/inputs-unchanged.log) |
| Original evidence/tests/report preserved | byte-identical before/after | [`original-evidence-unchanged.log`](evidence-recheck/original-evidence-unchanged.log) |

## Finding 1 recheck — failed display start invalidation and stale descendants

The prior finding was that an injected display-start failure marked a session
`Failed(.DisplayStartFailed)` without revoking pre-existing capabilities, leaving
`CapabilityDeadHolder`/`CapabilityDeadIssuer` audit violations and a usable
descendant capability until explicit cleanup.

Current implementation observations:

- `Realm.open_display` fault path calls `mark_session_failed` before returning
  `Failure.DisplayStartFailed` ([`sessions.blood`](../../components/sessions/sessions.blood)
  lines 537–550). `mark_session_failed` calls `revoke_session_capabilities` before
  setting `SessionState.Failed` (lines 1301–1310).
- Capability lineage authorization now checks live holder/issuer at every lineage
  step via `require_live_session` in `validate_cap_lineage`
  ([`sessions.blood`](../../components/sessions/sessions.blood) lines 1241–1259),
  and root grants require the display owner to still match the root issuer in
  `authorize_cap` (lines 1261–1276).

Independent checks:

- Historical [`tests/counterexample_tests.blood`](tests/counterexample_tests.blood)
  unchanged: both tests pass native and VM (audit empty, caps revoked, failed-start
  use denied).
- [`recheck failed display start denies deep descendants and preserves unrelated grants`](tests_recheck/recheck_requirements_tests.blood#L188)
  checks root → child → grandchild invalidation, `SessionFailed`/`Revoked` denial,
  audit clean, and preservation of unrelated grants on both main and another
  private display.
- [`recheck stale display reuse denies old descendant caps and preserves unrelated branches`](tests_recheck/recheck_requirements_tests.blood#L274)
  checks old descendant caps stay revoked, old display handles become
  `StaleDisplay`, fresh generation grants work, and unrelated main/private grants
  remain usable.
- [`recheck teardown failure denies deep descendants and preserves unrelated displays`](tests_recheck/recheck_requirements_tests.blood#L351)
  checks the analogous teardown-failure path with held display/memory accounting,
  deep descendants denied, unrelated grants/displays preserved, and cleanup retry.
- The randomized recheck property
  [`recheck randomized start and teardown faults preserve liveness oracle and audit`](tests_recheck/adversarial_recheck_tests.blood#L740)
  injects both startup and teardown faults across 220 seeded steps and compares
  every `check`/`use_capability` decision against the independent liveness-aware
  oracle with `audit()` empty after every step.

Result: **verified fixed in the model** for both deep descendants and preservation
of unrelated grants, on native, VM, and seeds `0:64`.

## Finding 2 recheck — typed overflow and mutation-free rejection

The prior limit was that `Realm.tick()`/`Realm.advance()` accepted unfallible `u64`
increments and trapped `integer_overflow` at `u64::MAX`, including an obsolete
probe expecting the trap.

Current implementation observations:

- `Realm.tick` checks `clock == u64::MAX` and fails `Failure.ClockOverflow` before
  increment; `Realm.advance` checks `ticks > u64::MAX - clock` and fails
  `Failure.ClockOverflow` before mutation
  ([`sessions.blood`](../../components/sessions/sessions.blood) lines 344–360).
- `checked_expiry` validates TTL bounds and checks `clock > u64::MAX - ttl_ticks`,
  failing `Failure.ExpiryOverflow` before returning an expiry
  ([`sessions.blood`](../../components/sessions/sessions.blood) lines 1219–1227),
  and `grant`/`delegate` compute expiry before allocating records or consuming
  `next_cap` IDs.

Independent checks:

- [`recheck tick and advance typed overflow rejects without mutating state`](tests_recheck/recheck_requirements_tests.blood#L31)
  checks `ClockOverflow` at near-boundary `advance`, `tick` at `u64::MAX`, and
  `advance(1)` at `u64::MAX`; snapshots of clock, capability records, session,
  display handle/status, active quota, and memory are unchanged; `advance(0)` at
  `u64::MAX` remains a valid no-op; expired caps stay expired; audit stays empty.
- [`recheck expiry overflow fails typed without consuming ids or mutating grants`](tests_recheck/recheck_requirements_tests.blood#L98)
  checks `ExpiryOverflow` on both `grant` and `delegate` before ID allocation or
  cap record insertion; failed attempts do not consume capability ID 2; the next
  valid delegation receives exactly ID 2; quota/records/session snapshots are
  unchanged; at `u64::MAX`, expired records remain present, new grants fail
  `ExpiryOverflow`, and no ID 3 is consumed. Invalid rights/TTL remain distinct
  typed failures.

Result: **verified fixed in the model**; overflow is typed and rejected before
mutation, with no trap and no ID/quota consumption.

## Residual limits and non-claims

The recheck closes the two model findings above; it does not change the model's
scope. Still absent per [`REPORT.md`](REPORT.md): real OS/kernel/compositor/
process/uid/LSM/cgroup/socket/secret enforcement, unforgeable tokens and
authentication, real threads/in-flight revocation cancellation, durable audit
logs/tamper evidence, persistence/recovery, session generation/schema identity,
consent flows, untrusted-input labels, and real T3OS display/MCP/VNC/Tailscale/
filesystem/network functionality. `audit()` remains a structural invariant checker
with no corruption-injection hook. Native tests/demo still use the cached
toolchain and host libc per `research/blood/REPORT.md` §4.

## New evidence index

- [`run_recheck.sh`](run_recheck.sh)
- [`tests_recheck/adversarial_recheck_tests.blood`](tests_recheck/adversarial_recheck_tests.blood)
- [`tests_recheck/recheck_requirements_tests.blood`](tests_recheck/recheck_requirements_tests.blood)
- [`evidence-recheck/summary.txt`](evidence-recheck/summary.txt),
  [`evidence-recheck/inputs-sha256.log`](evidence-recheck/inputs-sha256.log),
  [`evidence-recheck/recheck-test-hashes.log`](evidence-recheck/recheck-test-hashes.log),
  [`evidence-recheck/tests-inventory.log`](evidence-recheck/tests-inventory.log),
  [`evidence-recheck/original-evidence-unchanged.log`](evidence-recheck/original-evidence-unchanged.log),
  and all baseline/historical/adversarial logs in
  [`evidence-recheck/`](evidence-recheck/).
