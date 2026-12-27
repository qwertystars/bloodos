# STATUS — verification/ipc/waitset-timed publication candidate (2026-12-27)

State: **isolated portable publication candidate staged for separate
independent review; strengthened gate verifier reconciled; imported warm-only
runtime run2 evidence bound; lightweight mutation and relocation verification
PASS; no independent reproduction claim; no Git write, commit, push, or
tracked staging.**

- **Origin:** completed frozen ready lane
  (source/stage/pins/invariants/traces), frozen runtime lane `run2` warm-only
  gated evidence, independent binding/provenance review, and resume audit
  reconciliation. Owned only `verification/ipc/waitset-timed/` plus ignored
  checkout scratch; existing checkout used; no
  compiler/build/scope/QEMU/worktree/Git write/external scratch/delegation.
- **Imported run2 evidence (distinct classes):** check `ok: check`; scoped lint
  exit 0 with single published non-blocking `clock.MonotonicClock:
  lint[unmarked_copy]` advisory (`blood-lint.json` allows only
  `large_copy_struct`/`unwired_export`; no `affine`/`unmarked_copy` allowed);
  exact 8 unique native identities; 8/8 VM tests; standalone static ELF64
  direct-x64 demo exit 0, sha256 `e558d1e3…`, no dynamic section/writable
  `LOAD`; scratch cleaned. Not an independent reproduction.
- **Dependency derivation:** read-only commit blobs verify tested hashes match
  published `383c135` scheduler/clock/IPC; `905bbda` stage scheduler differs
  (`4b8a60e0…`), clock absent, IPC matches. See
  `evidence/dependency_commits.json` and `evidence/dependency_hashes.json`.
- **Model-only limit:** terminal scheduler `CounterOverflow` near `u64::MAX`
  remains private-state injection model-only; native stage/tests have no
  `next_order`; native terminal timeout exhaustion covers reachable cleanup/
  repeat-wake rejection.
- **Packaging correction:** staging earliest failure preserved
  (`evidence/earliest_packaging_failure.txt`): fixed-depth root assumption
  resolved into checkout ignored scratch parent from nested candidate.
  Classified packaging cause (not Blood source); corrected upward `PROJECT.md`
  root discovery in candidate scripts and portable `run_gated.sh` lane
  containment; rerun lightweight checks PASS including clean relocation and
  full-package privacy scan.
- **Strengthened gate verifier:** shell `scripts/gate_contract.sh` (replacing
  retired `gate_contract.py`) pins demo binary SHA-256/exact basename, rejects
  `INTERP`/`DYNAMIC`/writable `LOAD`, requires exact native test-list
  format/query/summary, exact check/test-VM summaries, and exact 8-file
  `MANIFEST.sha256` check output; `scripts/run_gated.sh` uses it for
  check/lint/test-list/test-vm/binary/pkg-sha256 and
  `sha256sum -c MANIFEST.sha256`. Historical run2 files are byte-identical
  except sanitized `run.txt` lane placeholders; the retired Python
  `check_publication.py` historically validated the preserved four-line
  contract record, sanitized `run.txt` attribution, and run2 logs with the
  strengthened verifier.
- **Audit reconciliation:** duplicate/unexpected demo catch variants rejected;
  exact binary basename check; relocated mixing fixture copies published
  13-test log; full-package privacy enforces scratch/internal-lane patterns
  with nine exact historical exceptions; `CONTROL-MAPPING.md` maps all 73
  original binding controls; dated superseded counts and full evidence
  inventory in `evidence/README.md`.
- **Controls (historical, outputs retained):** 13 mixed-run/drift publication
  negative controls rejected (run1 contract mixing, zero-finding lint,
  905bbda/13-VM lists, old manifest, pkg hash mixing,
  source/staged/dependency/manifest/pin/published drift); 49
  contract/privacy/stage/gate-verifier controls and 18 unit tests PASS.
- **Python retirement (2026-12-27, complete):** all active lane Python
  scripts/tests and the three frozen historical `vendor/*.py` reference models
  were removed; copies are preserved under ignored
  `.bloodos/work/python-retired/frozen/verification/ipc/waitset-timed/vendor/`
  and Git history, and no `.py` remains in the lane. Historical `pins.json`,
  baseline fixture, stage provenance, and historical logs retain pre-retirement
  hashes unchanged. Active shell replacements (`scripts/static_preflight.sh`,
  `scripts/gate_contract.sh`, shell-only `scripts/run_gated.sh`) retain
  pins/stage/log-contract checks (reduced coverage; missing dated-retired
  historical Python pins are warnings while remaining pinned files are
  verified); retired identity/contract/invariant/trace/publication/
  negative-control/unit/relocation/privacy coverage has historical evidence
  retained unchanged.
- **Provenance correction:** frozen reproduction prose `17` is superseded by
  evidence (`tests/test_ready.py` 18 test methods, `evidence/unit_tests.log`
  `Ran 18 tests`); frozen lane unmodified. Historical failures/evidence bytes
  preserved; `input_verification.txt` and `earliest_failures.txt` stale counts
  are dated superseded in `evidence/README.md`; raw log token replacements
  documented there.
- **Preserved earliest failures:** runtime wrapper self-errors and run1 lint
  expectation mismatch (classified gate-expectation against published
  corrected clock advice, fixed in the gate contract checker (now shell
  `gate_contract.sh`); no source/lint weakening).

## Non-claims

Warm-only host-process evidence and host-static/model/portable packaging
verification only. No QEMU/guest, booted-OS, cold build, kernel enforcement,
real concurrency/preemption, driver/event-producer integration, hardware,
security, performance, compatibility, or release claim. Ignored checkout
scratch is never published. Heavy slot from runtime lane remains released; no
new gated run.
