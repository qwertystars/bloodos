# Recheck: `components/recovery/` against I3 after D1 fix

**Scope owner:** `verification/recovery/` only. `components/recovery/` was read and executed from
private scratch copies, not edited. No commits, system changes, coordination edits, or delegation
were performed.

**Evidence:** [`evidence/recheck-test-run.log`](evidence/recheck-test-run.log) records the pinned
compiler, source/test/probe hashes, preserved historical artifact hashes, baseline component
harness, independent adversarial suite, demo runs, D1 conformance probe (must pass), D2 explicit
recovery conformance probe (expected fail), and public surface scan.

**Outcome:** **D1 is fixed and confirmed closed** against updated `components/recovery/`
(`recovery.blood` SHA-256 `19350b0b...`, `recovery_tests.blood` `86472c5b...`). The unchanged
historical D1 probe now passes 1/1, and the independent suite's D1 assertions were replaced with
intended fail-closed behavior and pass 14/14. Full recheck found one remaining fail-closed gap,
**D2**, for explicit `TxStatus.Recovery` markers versus fresh/replay operations; its regression
guard for an older superseded marker passes.

## Preserved historical evidence

The initial verification snapshot was not overwritten and its hashes are reproduced in
`evidence/recheck-test-run.log`:

| Historical artifact | SHA-256 |
|---|---|
| [`REPORT.md`](REPORT.md) | `6aef439036f695407ab7d769ff2b09c93632a215248b19791cd97f8232b634ba` |
| [`evidence/test-run.log`](evidence/test-run.log) | `f14df15f58375aeac4f275cc5ac6b1c2b53e5d810d1606285e3d9d08b9861ca1` |
| [`probes/check_replay_ambiguous_conformance.blood`](probes/check_replay_ambiguous_conformance.blood) | `e2653b7ddae5a4249dc9cbfaa623d274cb8a605dfcd3a6e45fd7118d4349d6da` |

`REPORT.md` and `evidence/test-run.log` remain the historical record in which D1 was open. This
file is the current recheck status. The D1 probe is byte-identical to the one used in the initial
run and in the component lane's `evidence/independent-probe.log`; its stale "currently fails"
comment is preserved as history rather than editing the probe away from the cross-lane hash.

Updated component inputs observed by this recheck:

| Updated component artifact | SHA-256 |
|---|---|
| `components/recovery/recovery.blood` | `19350b0b90dbf6b1cd171e51df89ee7cc01d1675133019675bae5119947e37f2` |
| `components/recovery/recovery_tests.blood` | `86472c5b2742561266e8505e74e13e8f78409313d71de8f3eab5bca3428b152e` |
| `components/recovery/README.md` | `12ba9c7dbc3522652aff7604254c7d48f5c7968fe8a3479fac234ae1c480d3b4` |
| `components/recovery/evidence/test-run.log` | `399234d1431c3a78b55a9599beff16ae1407afbfcda011b58eb820d2e152dc2c` |
| `components/recovery/evidence/independent-probe.log` | `fb6fafb5a98112480be366ea3294033fba65d0b960ec19721144e8957b259ce8` |

## D1 recheck — closed

Updated `recovery.blood` now shares `StoreClass`/`classify_store` between `recover` and
`check_replay`: equal-sequence duplicate or divergent stores are classified
`AmbiguousSequence`, and `check_replay` returns `Conflict { CorruptStore }` for that class before
any `Fresh`/`Replay` decision, while candidate validation errors still propagate first.

Independent confirmation in [`evidence/recheck-test-run.log`](evidence/recheck-test-run.log):

- the unchanged historical D1 probe `probes/check_replay_ambiguous_conformance.blood` passes
  `1/1` (`d1_conformance_probe_exit=0`; it failed with `expected_failure_probe_exit=1` in the
  historical `evidence/test-run.log`);
- the replacement intended-behavior test `independent recheck: check_replay fails closed on
  equal-sequence ambiguous stores` in [`tests/adversarial_tests.blood`](tests/adversarial_tests.blood)
  passes for divergent and identical equal-sequence `Committed` records in both slot orders,
  matching candidates, duplicate non-terminal records, duplicate `Recovery` records, and
  terminal/non-terminal equal-sequence pairs, all returning `Conflict { CorruptStore }`;
- valid empty/empty first-install store still returns `Fresh`, and typed candidate validation
  errors still win over store conflict;
- malformed companion slots still conflict for replay in both slot orders;
- baseline component suite passes `12/12`, independent suite passes `14/14` (including the new
  D2 characterization and older-marker regression guard), and both demos exit `0`.

## D2 — explicit recovery marker bypassed by fresh/replay operations

**Status: confirmed open defect** in the updated component. Evidence:
[`probes/explicit_recovery_conformance.blood`](probes/explicit_recovery_conformance.blood)
(3 intended-conformance failures, 1 regression-guard pass:
`d2_explicit_recovery_probe_exit=1`), and
`independent characterization: explicit recovery markers vs fresh and replay operations (defect D2)`
in [`tests/adversarial_tests.blood`](tests/adversarial_tests.blood).

`recover` refuses a store whose sole or newest valid record has status `Recovery` with
`RecoveryRequired { ExplicitRecovery }`. However, `check_replay` gates only malformed stores,
`Corrupt`, and `AmbiguousSequence`; both `SingleValid` and `TwoValid` flow to `replay_against`,
which never treats explicit `Recovery` status as a blocked store. Observed against actual
serialized frames:

| Store | `recover` outcome | `check_replay` candidate | Observed result |
|---|---|---|---|
| Single `Recovery` marker + empty slot | `RecoveryRequired { ExplicitRecovery }` | unrelated fresh `Committed` | `Fresh` (both slot orders) |
| Single `Recovery` marker + empty slot | `RecoveryRequired { ExplicitRecovery }` | same-transaction `Committed` continuation | `Fresh` |
| Older `Committed` seq 1 + newer `Recovery` seq 2 | `RecoveryRequired { ExplicitRecovery }` | unrelated fresh `Committed` | `Fresh` (both slot orders) |
| Older `Committed` seq 1 + newer `Recovery` seq 2 | `RecoveryRequired { ExplicitRecovery }` | replay of older `Committed` seq 1 | `Replay { record: older Committed }` (both slot orders) |
| Older `Recovery` seq 1 + newer `Committed` seq 2 | `BootSelected` newer `Committed` clean | unrelated fresh / replay newer | `Fresh` / `Replay { newer }` (correct regression guard) |

This lets normal fresh operations, and even a replay of the older terminal record that
`recover` does not select, succeed on a store that recovery refuses with an explicit recovery
marker. The updated shared classification fixed malformed/ambiguous store gating (D1), but
explicit recovery status is still absent from replay gating. Closing D2 should make
`check_replay` block stores whose recovery decision is `ExplicitRecovery` (using an existing or
dedicated typed `ReplayConflict`) while keeping the older-marker-superseded-by-newer-terminal case
usable, as guarded by the fourth D2 probe test.

## Harness and probe updates

- [`tests/adversarial_tests.blood`](tests/adversarial_tests.blood): replaced the D1 defect
  characterization with intended fail-closed assertions; added D2 characterization and the
  older-superseded-marker regression guard. Existing interrupted-transition, rollback,
  rollback/re-upgrade, replay-identity, malformed-frame, pairing/schema, and non-prefix write
  tests were retained and rerun (`14/14` pass).
- [`test.sh`](test.sh): now requires the unchanged D1 conformance probe to pass; runs the new D2
  probe separately and fails loudly if D2 unexpectedly starts passing (so the report/probe must be
  updated); records component/probe/historical hashes; keeps private scratch/cache cleanup.
- [`probes/check_replay_ambiguous_conformance.blood`](probes/check_replay_ambiguous_conformance.blood):
  unchanged historical D1 probe.
- [`probes/explicit_recovery_conformance.blood`](probes/explicit_recovery_conformance.blood):
  new D2 intended-conformance probe with the older-markers regression guard.
- Historical `REPORT.md`, `evidence/test-run.log`, and `probes/check_replay_ambiguous_conformance.blood`
  were not modified; the new run is captured in
  [`evidence/recheck-test-run.log`](evidence/recheck-test-run.log).

## Reproduction

```sh
./verification/recovery/test.sh \
  > verification/recovery/evidence/recheck-test-run.log 2>&1
```

`test.sh` continues to use the cached Blood v0.0.23 compiler with private cache/scratch under
`~/.cache/tmp/opencode/bloodos-recovery-verify/run/`, removes scratch on exit, and does not
touch the shared toolchain cache or component files.

## Limits carried forward

The model/device boundaries from [`REPORT.md`](REPORT.md) are unchanged: deterministic host Blood
VM/native tests over serialized bytes, not durable storage/filesystem/journal, `fsync`/ordering,
QEMU/guest boot, hardware power-cut, or G4 evidence. FNV-1a is non-cryptographic. Full I3
operations, migration receipts/checkpoints, durable journaling, schema migration invariants,
service/session handoff, runtime provenance, and structured recovery guidance remain
unimplemented; D2 is a model-level replay gating defect, not a guest/security result.
