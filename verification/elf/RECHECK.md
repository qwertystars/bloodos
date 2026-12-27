# Independent recheck of updated `components/elf/`

> **Python retirement note (2026-12-27):** the former Python validator/placement
> oracles and Python tooling tests were removed from the public tree under the
> Python-retirement requirement. Frozen historical reports/evidence logs remain;
> [`run_recheck.sh`](run_recheck.sh) now verifies pinned Blood conformance-source
> hashes, runs the Blood suites, does not rerun the retired Python orchestration
> harness, and reports reduced coverage.

Scope: independent recheck of the updated validator and placement code in
[`components/elf/`](../../components/elf/README.md) against the historical
verification findings in [`REPORT.md`](REPORT.md) and
[`PLACEMENT-REPORT.md`](PLACEMENT-REPORT.md). All new repository writes are under
`verification/elf/`; historical evidence logs were preserved byte-for-byte (hash-checked
in the frozen [`evidence/recheck-inputs-unchanged.log`](evidence/recheck-inputs-unchanged.log)),
while Python tools/tests were later removed and docs updated with Python-retirement
notes.
Builds/tests ran in private scratch under `~/.cache/tmp/opencode/`, removed on exit,
using the cached Blood v0.0.23 compiler read-only. No package code, extracted binaries,
maintainer scripts, host changes, commits/Git writes, or delegation were used.

**Evidence boundary:** static ELF load-plan validation and placement-policy decisions
over host-process Blood VM tests plus the host-run standalone demo only. No mapping,
relocation, loader, guest, runtime, isolation, compatibility, security, or performance
claim is added.

## Verdict

**All nine historical forged-plan counterexamples and both forged-metadata
observations are now fixed; valid placement and validator behavior is preserved.**

- Updated placement refuses all **9** historical forged-plan counterexamples as
  `InvalidPlan` (`9/9` tests now pass against the updated component).
- Both historical metadata observations (`osabi=255`, absent-interpreter nonzero
  metadata) are now refused as `InvalidPlan`; the old 2 observation tests fail as
  expected because they asserted the old acceptance behavior. New metadata invariant
  tests (including valid interpreter/OSABI boundary controls) pass **3/3**.
- The independent bounded exhaustive placement oracle plus adversarial controls pass
  **73/73** Blood VM test blocks (**1,501** bounded cases, 19 real pinned plans, forged
  local controls, ordered/unordered overlapping reservations, alignment, budgets,
  atomicity).
- The historical full placement green suite is **75** blocks, reconciled as
  **73 valid blocks pass + 2 old metadata-observation blocks now expected-red** (see
  below).
- The independent Blood validator oracle suite still passes **32/32** blocks against
  updated `elf.blood`; the former Python validator oracle/fixture/generated check is
  retired (historical log preserved), reducing current independent-oracle coverage.
- Updated component `test.sh` reproduces in scratch: extractor verification/tests,
  `blood check`/`lint`, **14/14 VM tests** (10 existing + 4 new placement-invariant
  regression tests), standalone direct-x64 build with stripped `PATH`, and host demo
  exit 0.
- The isolated `elf-model` orchestration suite passes (`overall=pass`, source
  unchanged, scratch removed).

## Reconciliation of 73 vs 75 blocks

Both counts are correct descriptions of different subsets of the same historical suite:

| Suite composition | Picked | Passed | Failed | Explanation |
|---|---:|---:|---:|---|
| Historical placement valid suite: `generated` (68 blocks) + `adversarial` (5 blocks) | 73 | 73 | 0 | Valid bounded exhaustive oracle + adversarial/atomicity/policy blocks. Matches `components/elf/evidence/placement-regressions.txt` (“73”). |
| Historical full green suite: same 73 + `placement_observations.blood` (2 blocks) | 75 | 73 | 2 | The 2 observation blocks asserted forged metadata was *accepted*. Updated placement now rejects them, so those 2 blocks fail as expected. This is the “75” from the earlier verification run before the fix. |

Evidence: [`recheck-valid73-vm.log`](evidence/recheck-valid73-vm.log),
[`recheck-full75-vm.log`](evidence/recheck-full75-vm.log),
[`recheck-observations-vm.log`](evidence/recheck-observations-vm.log). The updated
metadata replacement tests are in [`tests/placement_recheck_metadata_tests.blood`](tests/placement_recheck_metadata_tests.blood)
and pass **3/3**; the other 70 valid blocks are the unchanged generated/adversarial files.
No test was removed or weakened to obtain the count.

## Historical failures rechecked against updated code

| Historical finding | Updated result | Evidence |
|---|---|---|
| 9 forged-plan defects: page-rounded overlap incl RW+RX, non-exec/BSS/zero/outside entries, interpreter-without-entry, stale entry/has_entry mismatch, nonzero unused slots, forged metadata | All 9 now return `InvalidPlan`; 9/9 historical expected-red counterexamples pass | [`recheck-counterexamples-vm.log`](evidence/recheck-counterexamples-vm.log) |
| 2 forged metadata observations (`osabi=255`; absent interpreter nonzero metadata) | Both now return `InvalidPlan`; new tests cover absent offset/len, length <2 / >255, past-file, offset overflow, exact boundary, valid length 2/255, GNU OSABI, shared helpers | [`recheck-metadata-vm.log`](evidence/recheck-metadata-vm.log), [`recheck-observations-vm.log`](evidence/recheck-observations-vm.log) |
| Valid placement exhaustive oracle and adversarial controls | 1,501 bounded cases + 5 adversarial blocks pass 73/73; real pinned plans unchanged | [`recheck-valid73-vm.log`](evidence/recheck-valid73-vm.log) |
| Validator oracle behavior after shared helpers/refactor | Independent 32-block Blood validator suite passed 32/32; historical Python oracle/fixture check and Python tests passed before retirement (frozen logs) | [`recheck-validator32-vm.log`](evidence/recheck-validator32-vm.log), [`recheck-validator-oracle-check.log`](evidence/recheck-validator-oracle-check.log), [`recheck-python-tests.log`](evidence/recheck-python-tests.log) |
| Updated component baseline | `test.sh` passes 14/14 VM tests, lint clean, standalone static demo exit 0 | [`recheck-baseline-test-run.log`](evidence/recheck-baseline-test-run.log) |

Code review of updated [`placement.blood`](../../components/elf/placement.blood) and
shared helpers in [`elf.blood`](../../components/elf/elf.blood) confirms the fixes:
pairwise page-rounded interval overlap, `has_entry == (entry != 0)`, ET_EXEC/PIE entry
required and entry inside an executable file-backed segment, zeroed unused slots,
OSABI check, and interpreter metadata consistency (`present=false` requires zero
offset/length; `present=true` requires length 2..255 and path bytes within `file_len`).
The valid-plan placement search, budgets, reservations and ET_DYN bias selection were
not changed in ways that break the independent oracle.

## Empty-slice vs concurrent-edit diagnosis

Available evidence supports the **empty-slice standalone-helper diagnosis** for the
historical isolated `elf-model` failure and does **not** support a concurrent protected-
source edit as the cause for `elf-model`:

- Historical `opt-in-diagnostics.json` / log for `elf-model`: fixture checks, extractor
  tests, `blood check`/`lint`, and all 10 VM tests passed; the failure occurred at the
  standalone direct-x64 build step with `native link failed ... could not start clang`.
  Its `source_integrity.unchanged=true` with identical before/after source SHA-256
  (`956dc360...`); no source-tree mutation is recorded for `elf-model`.
- In the same historical snapshot, `verification-compatibility` and `inventory-tests`
  are the suites marked `source_tree_modified` / `unchanged=false` with differing
  before/after hashes. Their concurrent-edit diagnosis is specific to those suites, not
  `elf-model`.
- Reproduced mechanism in private scratch without editing the component: an empty
  reservation slice literal (`[]`) in a scratch copy of the demo fails with
  `standalone x64: requires provider symbol __blood_buf_empty` under
  `BLOOD_DEV_STRICT=1` and falls back to the native Clang link path under stripped
  `PATH` (`could not start clang`). The current demo uses a nonempty out-of-window
  reservation slice and builds a static demo successfully with `PATH=/usr/bin:/bin`,
  `BLOOD_DEV_STRICT=1`, and a fresh cache, exiting 0.
- Historical isolated orchestration `orchestrate.py run --suite elf-model` passed
  `overall=pass`, `summary pass=1 failure=0`, source unchanged, scratch removed; the
  Python orchestration harness is retired/not rerun (frozen evidence retained).

Evidence: [`recheck-empty-slice-current.log`](evidence/recheck-empty-slice-current.log),
[`recheck-empty-slice-mutant.log`](evidence/recheck-empty-slice-mutant.log),
[`recheck-isolated-elf-model.log`](evidence/recheck-isolated-elf-model.log),
[`recheck-isolated-elf-model.json`](evidence/recheck-isolated-elf-model.json); historical
inputs [`coordination/evidence/orchestration/opt-in-diagnostics.json`](../../coordination/evidence/orchestration/opt-in-diagnostics.json)
and `coordination/evidence/orchestration/historical-opt-in-diagnostics.log`.

## Reproduction

```sh
./verification/elf/run_recheck.sh
```

The script snapshots and verifies `components/elf/`, compatibility pins, current
`verification/elf/` files, and recheck inputs; checks pinned hashes of the committed
Blood conformance sources; runs the updated component `test.sh` in scratch; runs the
9 counterexamples, 73 valid placement blocks, full 75-block historical suite, old 2
observations, 3 new metadata tests, and 32 validator blocks in isolated Blood VM
scratch; reproduces current vs empty-slice standalone behavior in scratch; preserves
the frozen historical `elf-model` suite evidence without invoking the retired Python
orchestration harness; and proves inputs/verification files unchanged. The independent
Python oracle/placement/fixture/self-check tests are retired (reduced coverage).
Summary and logs:

- [`evidence/recheck-summary.txt`](evidence/recheck-summary.txt)
- [`evidence/recheck-inputs-sha256.log`](evidence/recheck-inputs-sha256.log),
  [`evidence/recheck-inputs-unchanged.log`](evidence/recheck-inputs-unchanged.log)
- `recheck-baseline-test-run.log`, `recheck-counterexamples-vm.log`,
  `recheck-valid73-vm.log`, `recheck-full75-vm.log`, `recheck-observations-vm.log`,
  `recheck-metadata-vm.log`, `recheck-validator32-vm.log`,
  `recheck-validator-oracle-check.log`, `recheck-python-tests.log`,
  `recheck-placement-tool-check.log`, `recheck-empty-slice-current.log`,
  `recheck-empty-slice-mutant.log`, `recheck-isolated-elf-model.log/json`.

## Limitations

- This is a recheck of static validator/placement policy and harness behavior under
  host Blood VM and host-run standalone demo only; it does not execute Ubuntu packages,
  map memory, load ELF images, or establish booted-guest/loader/runtime/security/
  compatibility claims.
- The one-time isolated orchestration run uses the current coordinator configuration
  and scratch tooling; it confirms the current harness path, while the historical
  failure mechanism is reproduced directly with the scratch empty-slice mutant.
- Historical `REPORT.md`, `PLACEMENT-REPORT.md`, and evidence logs retain the findings
  with Python-retirement notes/link updates; retired Python tests/tools were removed
  from the public tree, while committed Blood conformance files and frozen evidence
  remain. The new verdict is recorded here and in frozen `evidence/recheck-*` logs.
