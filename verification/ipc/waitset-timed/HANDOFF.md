# HANDOFF — verification/ipc/waitset-timed publication candidate (2026-12-27)

## State

Isolated portable publication candidate staged at
`verification/ipc/waitset-timed/` from the completed frozen ready lane
(source/stage/pins/invariants) and frozen runtime lane `run2` warm-only
evidence, reconciled with the strengthened gate verifier, independent binding
review, and frozen reproduction evidence. Owned only
`verification/ipc/waitset-timed/` plus ignored checkout scratch; **no Git
write, commit, push, or tracked staging**, no
compiler/build/scope/QEMU/worktree/external scratch/delegation.
**No independent reproduction claim:** imported run2 is same-lane warm-only
host evidence from the completed runtime lane.

Status: staged for separate independent review; publisher must decide tracked
publication only after that review.

## Bound evidence and artifacts

- Sources: `waitset_deadlines.blood` `7ce84f91…`, `waitset_deadlines_tests.blood`
  `66329882…`, `demo.blood` `35c9b21c…`, `package.blood` `978ca805…`,
  `blood-lint.json` `03cca215…`.
- Clean stage: 8 files / 10 entries, manifest
  `c2a62047ff3399e987dff0f79c6fd38ec8edf7e23c2aaa5a528f918055570a04`.
- Imported run2: check ok; lint single published `clock.MonotonicClock`
  `lint[unmarked_copy]` advisory (non-blocking; config allow only
  `large_copy_struct`/`unwired_export`); exact 8 native test identities and 8/8
  VM tests; standalone static direct-x64 demo exit 0, no dynamic section/
  writable `LOAD`, SHA-256 `e558d1e3bdad8cf56e4634b65bac57b99a716b3e1261309cdc12623189264d1d`;
  scratch cleaned.
- Dependency derivation (`scripts/derive_commit_dependencies.py`,
  `evidence/dependency_commits.json`): tested hashes match published `383c135`
  scheduler `81b6c3ad…`/clock `ea2a4678…`/IPC `a36f1a1c…`; published `905bbda`
  stage carries old scheduler `4b8a60e0…`, no clock, same IPC.
- Publication binding: `evidence/publication_binding.json`,
  `evidence/vm_identities.{json,txt}`, `evidence/dependency_hashes.json`,
  `evidence/lint_advisory.json`, `evidence/demo_limits.json`,
  `evidence/publication_limits.json`.
- Negative controls: 49 contract/privacy/stage/gate-verifier cases
  (`evidence/negative_controls.txt`) plus 13 mixed-run/drift publication cases
  (`evidence/publication_negative_controls.txt`), all rejected/refused as
  expected. 18 unit tests PASS (`evidence/unit_tests.log`). All 73 original
  binding-review controls are individually mapped in `CONTROL-MAPPING.md`.
- Historical lightweight verification: retired Python `scripts/verify.py`
  passed including clean relocation to `<root>/verification/ipc/waitset-timed/`
  (`evidence/relocation.txt`) and full-package privacy scan clean
  (`evidence/candidate_privacy.txt`) with precise historical exceptions.
- **Python retirement (2026-12-27, complete):** active lane Python
  scripts/tests and the three frozen historical `vendor/*.py` reference models
  were removed; copies are preserved under
  `.bloodos/work/python-retired/frozen/verification/ipc/waitset-timed/vendor/`
  and Git history. Historical `pins.json`/baseline fixture/stage provenance and
  historical logs retain pre-retirement hashes unchanged and were not rewritten.
  Shell replacements: `scripts/static_preflight.sh` (warns on missing
  dated-retired historical Python pins while verifying all remaining pinned
  files), `scripts/gate_contract.sh`, and `scripts/run_gated.sh` (no Python
  invoked). Baseline/corrected identity and contract audits,
  invariant/model/trace reviews, publication check, negative controls, unit
  tests, relocation/privacy scan, and `verify.py` are retired with historical
  evidence retained unchanged (reduced coverage).

## Earliest failures preserved and classified

1. Runtime wrapper self-errors before candidate acceptance
   (`evidence/wrapper_self_error.txt`, `evidence/gated/run1/`): `env.sh` unset
   helper and scratch containment omission, then wrapper helper typo after
   `check` PASS and `lint` exit 0. Classified harness self-errors, not Blood
   source.
2. Runtime run1 candidate gate-expectation mismatch: `blood lint` exit 0 with
   single published `clock.MonotonicClock` advice; frozen handoff expected
   `ok: 0 lint findings`. Classified gate-expectation mismatch corroborated by
   published `verification/scheduler/deadline-queue/evidence/runtime-run2/lint.log`,
   not a Blood source defect; corrected in `scripts/gate_contract.py` with
   regression, no lint config weakening. Logs preserved unedited; no status.txt
   fabricated for run1.
3. Publication staging earliest failure (`evidence/earliest_packaging_failure.txt`):
   nested portable candidate failed lightweight verification because
   `timed_common.py`/`check_contract.py`/`review_timed_model.py` assumed
   `LANE.parents[2]` = checkout root, resolving into the checkout ignored
   scratch parent at candidate depth (plus a hardcoded work-lane path in
   `run_gated.sh`). Cause: packaging path-depth assumption, not Blood source.
   Corrected to upward `PROJECT.md` root discovery, portable `run_gated.sh`
   lane containment for `verification/ipc/waitset-timed`, privacy-token-safe
   scripts, and rerun lightweight checks PASS. The preserved failure record
   retains historical internal tokens as an exact privacy exception.

## Post-publication reconciliation (2026-12-27)

- Integrated the strengthened gate verifier from independent binding review
  (now shell `scripts/gate_contract.sh`, replacing retired
  `gate_contract.py`): it pins demo binary SHA-256 `e558d1e3…` and
  basename `waitset-deadlines-demo`, rejects `INTERP`/`DYNAMIC` headers and
  writable `LOAD` (wrapped/wide `readelf`), requires exact native test-list
  format with one query and one summary line, exact check/test-VM summaries,
  and exact `MANIFEST.sha256` check output for all eight stage files including
  `blood-lint.json`.
- `scripts/run_gated.sh` now invokes the strengthened contract for check, lint,
  test-list, test-vm, binary, and pkg-sha256; uses `readelf -lW` and
  `sha256sum -c MANIFEST.sha256`; future gated runs emit six exact
  `CONTRACT_PASS` lines. Historical imported `evidence/gated/run2/` files are
  preserved byte-identical except sanitized `run.txt` (and `run1/run.txt`),
  which replaces internal lane names with documented
  `<runtime-lane>`/`<ready-lane>` placeholders while preserving failure text,
  summaries, hashes, and manifest line; the pre-strengthening four-line
  `contract-check.log` is exact. `scripts/check_publication.py` verifies that
  exact preserved record, sanitized `run.txt` attribution, and run2 logs with
  the strengthened verifier.
- Reconciled the audit blockers and patch: duplicate/unexpected demo catch
  variants rejected; exact binary basename check (suffix spoof rejected);
  relocated mixing fixture copies the published 13-test log; full-package
  privacy scan rejects scratch/lane tokens except nine exact historical files;
  audit mutation/regression controls added (including wildcard, missing
  try/run, native rename, missing/duplicate native, wide writable LOAD).
- Added permanent mutation regressions in `scripts/negative_controls.py`
  (49/49 controls PASS: 15 original contract/privacy/stage cases, six accepted
  run2/manifest baselines, and 28 gate/demo/native mutation/identity cases)
  and `tests/test_ready.py` (18/18 unit tests PASS). The audit's 73-control
  baseline is mapped one-for-one in `CONTROL-MAPPING.md`; remaining gaps were
  reproduced and are covered by permanent controls or the audit comparison.
- Corrected the frozen reproduction lane's 17/18 prose discrepancy from
  evidence: reproduction `tests/test_ready.py` has **18 test methods** and
  `evidence/unit_tests.log` records `Ran 18 tests`; the superseded `17` prose
  is not repeated, and the frozen reproduction lane was not modified. This
  package's own unit test count is also 18 (distinct suite).
- Added dated superseded-count notes and the complete evidence inventory to
  `evidence/README.md`; preserved historical `input_verification.txt` and
  `earliest_failures.txt` bytes remain unchanged and are explicitly marked
  superseded by current owner evidence.
- Verified lightweight mutation and clean relocation tests PASS
  (`scripts/verify.py`, `evidence/lightweight.txt`, `evidence/relocation.txt`);
  stage/source/pins/historical failure/evidence bytes preserved and
  regenerated only via owning scripts.

## Publisher checklist / open items

- Re-run lightweight shell verification from the final destination
  (`scripts/static_preflight.sh`, which verifies pins, stage/manifest/bytes,
  test declaration count, and `next_order` absence with reduced coverage; warns
  on missing dated-retired historical Python pins/vendor inputs while verifying
  all remaining pinned files). Historical publication check,
  full-package privacy/relocation, and mapping checks are retired Python steps;
  consult preserved evidence and perform scoped review.
- Separate independent review is pending before any Git staging/commit/push.
- Adopt the documented lint advisory expectation (published non-blocking
  `clock.MonotonicClock` advice) rather than the frozen ready `ok: 0 lint
  findings` expectation.
- No independent reproduction: if a fresh independent warm gated rerun is
  required, run `<package>/scripts/run_gated.sh <run-id>` only inside an
  authorized serialized heavy-job scope obtained through the coordination-owned
  mandatory gate; stop at first failure, preserve/classify cause, fix owning
  source/packaging, never weaken gates or reset private scheduler `next_order`.
  The runner invokes no Python (shell-native reduced-coverage preflight/contract).
- Non-claims: warm-only host check/lint/VM/native/standalone demo evidence only;
  no QEMU/guest/booted-OS/cold/kernel enforcement/real concurrency/security/
  performance/hardware/compatibility/release claim. Ignored checkout scratch
  is never published.
