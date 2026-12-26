# D2 recheck verdict: `components/recovery/` explicit recovery marker gating

**Date:** 2026-12-26
**Scope owner:** `verification/recovery/` only. `components/recovery/` was inspected and
executed from private scratch copies; no component edits, commits, system changes, coordination
edits, or delegation occurred.

**Verdict:** **D2 is fixed and closed.** The updated component derives replay eligibility from
the same `effective_decision` used by `recover`: active explicit recovery returns
`Conflict { ExplicitRecovery }`, while older recovery markers superseded by newer terminal or
non-terminal records remain usable according to documented selection semantics. Both unchanged
independent probes now pass, and the adversarial suite passes `15/15`.

**Evidence:** [`evidence/d2-recheck-test-run.log`](evidence/d2-recheck-test-run.log)
(component/probe/historical hashes, baseline component run `15/15`, independent adversarial
suite `15/15`, demo exit `0`, unchanged D1 probe `1/1`, unchanged D2 probe `4/4`, public surface
scan).

## Updated component inputs

| Artifact | SHA-256 |
|---|---|
| `components/recovery/recovery.blood` | `82e8b1563df991658c912a1641da99f57bc7522b5f1c2affb051ba91d3338fce` |
| `components/recovery/recovery_tests.blood` | `ce60ae90f42a40a809ff2e83e715afe53d254fb0cff4f7e7acdc9f08c0006a6e` |
| `components/recovery/README.md` | `90d3b2e0c2cfff9fd928d3653ead63ab17208547802bbe463268f0f5cd5b72f8` |
| `components/recovery/evidence/test-run.log` | `e65813257c186b7c65fddb7d2fb13251cfc9c0bc38657df819623945c559af1e` |
| `components/recovery/evidence/independent-probe.log` | `fd243757f20ceb77456b437f51794cbd224a42953eb2c9957288b4c4382510b4` |
| `components/recovery/evidence/d2-probe.log` | `f6865d781d712f181898254c7a1f7c3b17b095c8d25d7522b6d4baaeb1b95f97` |

`check_replay` now branches on `effective_decision(view)` rather than scanning records
independently of recovery: `RecoveryRequired { ExplicitRecovery }` maps to
`ReplayConflict.ExplicitRecovery`; `EmptyStore` maps to `Fresh`; `NoCommittedRecord` uses
in-progress record checks; corrupt/ambiguous states fail with `CorruptStore`; clean/fallback
terminal selections use record checks; `DamagedSlotIgnored` selections fail closed with
`CorruptStore`.

## Preserved historical artifacts (unchanged)

| Historical artifact | SHA-256 |
|---|---|
| [`REPORT.md`](REPORT.md) | `6aef439036f695407ab7d769ff2b09c93632a215248b19791cd97f8232b634ba` |
| [`RECHECK.md`](RECHECK.md) | `95c86eb3fad80eb20cf93e17dfbdd6e41293968e30aa5b5132b7049c7d221788` |
| [`evidence/test-run.log`](evidence/test-run.log) | `f14df15f58375aeac4f275cc5ac6b1c2b53e5d810d1606285e3d9d08b9861ca1` |
| [`evidence/recheck-test-run.log`](evidence/recheck-test-run.log) | `0a42331616b6e02737605f9fb6aaa5fb3ff6a98ab116de514e3480d3402c0c5e` |
| [`probes/check_replay_ambiguous_conformance.blood`](probes/check_replay_ambiguous_conformance.blood) | `e2653b7ddae5a4249dc9cbfaa623d274cb8a605dfcd3a6e45fd7118d4349d6da` |
| [`probes/explicit_recovery_conformance.blood`](probes/explicit_recovery_conformance.blood) | `ba8502e4b9e36641f94805be9144e42eba039442e514d6a2af810e509deb37a5` |

The earlier reports and logs remain the historical record where D1/D2 were open. The two probe
files are byte-identical to those used in prior rechecks.

## D2 recheck results

### Required unchanged probes

- D1 probe [`check_replay_ambiguous_conformance.blood`](probes/check_replay_ambiguous_conformance.blood)
  unchanged (`e2653b7d...`): `1/1` pass, `d1_conformance_probe_exit=0`.
- D2 probe [`explicit_recovery_conformance.blood`](probes/explicit_recovery_conformance.blood)
  unchanged (`ba8502e4...`): `4/4` pass, `d2_conformance_probe_exit=0` (previously `1 passed /
  3 failed` at the D2-open recheck).
- Harness [`test.sh`](test.sh) now requires **both** probes to pass (the D2 expected-failure
  branch was removed) and records all preserved historical hashes.

### Active explicit recovery marker (both slot orders)

Verified with actual serialized frames in [`tests/adversarial_tests.blood`](tests/adversarial_tests.blood),
test `independent D2 recheck: active explicit recovery marker blocks fresh and older replay in both orders`:

- Sole `Recovery` marker + empty slot: `recover` returns `ExplicitRecovery`; `check_replay`
  returns `Conflict { ExplicitRecovery }` in either slot order for fresh, older-terminal replay,
  and the marker's own continuation candidate.
- Newest `Recovery` marker over an older `Committed` or `Prepared` record: `recover` returns
  `ExplicitRecovery`; replay returns `Conflict { ExplicitRecovery }` in both slot orders for
  fresh operations, older-terminal replay, and marker continuation attempts.
- Typed candidate validation errors still win over the store decision
  (`RecordError.InvalidSequence` in both slot orders).
- Equal-sequence marker/terminal pair remains `AmbiguousSequence` for recovery and
  `Conflict { CorruptStore }` for replay in both slot orders, rather than being mislabeled
  explicit-recovery.
- Malformed companion plus sole marker remains fail-closed (`ExplicitRecovery` in both slot
  orders).

### Superseded recovery marker (both slot orders)

Verified in test `independent D2 recheck: superseded recovery marker with newer terminal/nonterminal in both orders`:

- Older marker + newer `Committed` or `RolledBack` terminal: `recover` cleanly boots the newer
  terminal from either slot; `check_replay` returns `Fresh` for a new transaction and
  `Replay { newer terminal }` for its matching replay.
- Older marker + every newer non-terminal status (`Prepared`, `Staged`, `Activating`, verified
  `Ready`, `Failed`, all with distinct sequence): `recover` returns `NoCommittedRecord` in both
  slot orders; `check_replay` allows `Fresh` for a new transaction and `Fresh` for a matching
  continuation of the **newer** transaction, while preserving typed
  `TransactionIdentityMismatch` and `IdempotencyReused` conflicts in both slot orders.

### I3-aware observations / limits (not D2 blockers)

- **Malformed companion conflict precedence:** a sole valid `Recovery` marker plus a malformed
  slot returns `Conflict { ExplicitRecovery }` from `check_replay` (because the shared effective
  recovery decision runs first), not `CorruptStore`. Both paths still fail closed; the component
  README's "any malformed slot → `CorruptStore`" row could note this precedence explicitly.
- **Superseded transaction ordering is still outside the model:** for a superseded older marker
  paired with a newer non-terminal record, a candidate reusing the old marker's own transaction
  identity also returns `Fresh` through the generic non-terminal replay path. The component
  models per-record identity/idempotency conflicts, not journal sequence ownership or rejecting
  continuation of a superseded transaction; that remains part of the unmodeled I3
  journal/transaction-ordering surface.
- **Unchanged model/device limits:** deterministic host Blood VM/native byte-model evidence
  only; not durable storage/filesystem/journal, flush ordering, QEMU/guest boot, hardware
  power-cut, or G4. FNV-1a remains non-cryptographic; full I3 operations, migration receipts/
  checkpoints, durable journaling, service/session handoff, and structured recovery guidance
  remain unimplemented.

## Reproduction

```sh
./verification/recovery/test.sh \
  > verification/recovery/evidence/d2-recheck-test-run.log 2>&1
```

The harness uses cached Blood v0.0.23 with a private cache/scratch directory under
`~/.cache/tmp/opencode/bloodos-recovery-verify/run/`, removes scratch on exit, and leaves
historical verification artifacts and component files untouched.
