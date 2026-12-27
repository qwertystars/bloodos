# verification/ipc/waitset-timed candidate evidence index

Host-static/lightweight publication candidate evidence derived from the
completed frozen ready and runtime lanes (`run2`), reconciled with the
independent binding review and resume audit. No independent reproduction is
claimed; run2 is same-lane warm-only host evidence. No
compiler/build/VM/native/QEMU was executed in the publication-staging lane.

**Python retirement (2026-12-27, complete):** all active lane Python
scripts/tests that generated or validated this evidence and the three frozen
historical `vendor/*.py` reference models were removed and preserved in ignored
local scratch (`.bloodos/work/python-retired/frozen/verification/ipc/waitset-timed/vendor/`)
and Git history; all files under `evidence/` are retained unchanged and
historical manifests/logs retain pre-retirement hashes unchanged. Historical
references to removed `.py` scripts describe how evidence was produced, not
active commands. Current shell checks are `scripts/static_preflight.sh`
(warns on missing dated-retired historical Python pins while verifying all
remaining pinned files), `scripts/gate_contract.sh`, and the shell-only
`scripts/run_gated.sh` (reduced coverage: pins, stage/manifest/bytes,
`next_order` absence, and gated log contracts; model/oracle/identity/invariant/
publication/negative-control/unit/relocation/privacy tools are retired).

## Sanitization and privacy

- Imported gated run logs use `<lane>`, `<runtime-lane>`, and `<ready-lane>`
  placeholders; no host home/account path, username, host checkout path,
  private key, symlink, binary, or bytecode remains in this package.
- The now-retired Python `scripts/timed_common.py` kept strict stage privacy
  and its `full_package_privacy_findings` scanned the **whole package** for
  host paths, usernames, private keys, checkout paths, scratch prefixes, and
  internal lane tokens, writing `candidate_privacy.txt`. Generated scripts,
  tests, docs, and output records were clean; current shell preflight checks
  reduced patterns in `pins.json` and `stage/`.
- Exact historical internal-token exceptions (only scratch/internal-lane
  tokens are exempt; host paths/usernames/keys/checkout paths remain rejected):
  1. `baseline/README.md` (preserved baseline fixture provenance)
  2. `baseline/review-corrected-pins.json` (preserved classified stale-pin
     baseline fixture)
  3. `evidence/baseline_failures.json` (owner-regenerated baseline failure
     classification from preserved fixture)
  4. `evidence/baseline_failures.log` (owner-regenerated baseline log)
  5. `evidence/baseline_failures.txt` (owner-regenerated baseline output)
  6. `evidence/identities_baseline.json` (owner-regenerated baseline findings)
  7. `evidence/identities_baseline.log` (owner-regenerated baseline log)
  8. `evidence/earliest_packaging_failure.txt` (preserved publication-staging
     earliest failure)
  9. `evidence/input_verification.txt` (preserved historical runtime-lane
     input verification)
- Baseline fixtures under `baseline/` and their owner-generated baseline
  failure/identity outputs intentionally retain internal work-lane path
  strings to reproduce the classified stale-pin failure; they are not
  published source pins and contain no host/account path. The historical
  publication-staging failure and runtime-lane input-verification records are
  also preserved byte-for-byte.

## Imported warm-only run2 binding

`gated/run2/`: `check.log` (`ok: check`), `lint.log` (single published
`clock.MonotonicClock: advice lint[unmarked_copy]` advisory), `test-list.log`
(exact 8 native identities), `test-vm.log` (`picked=8 executed=8 passed=8`),
`build.log`/`binary.txt` (static ELF64, no dynamic section, no writable LOAD,
SHA-256 `e558d1e3bdad8cf56e4634b65bac57b99a716b3e1261309cdc12623189264d1d`),
`demo-run.log` (`demo_exit=0`), `contract-check.log`, `pkg-sha256.txt`,
`run.txt` (tested manifest `c2a62047…`), `status.txt` (PASS). Bound by
`publication_binding.json`, `vm_identities.{json,txt}`,
`dependency_hashes.json`, `dependency_commits.json`, `lint_advisory.json`,
`demo_limits.json`, `publication_limits.json`.

Sanitized `run.txt` attribution: every imported file under `gated/run2/`
matches frozen runtime evidence byte-for-byte **except `run.txt`** (and
`gated/run1/run.txt`), whose `lane=`/`isolation=` lines replace internal lane
names with documented `<runtime-lane>`/`<ready-lane>` placeholders while
preserving fixed failure text, summaries, hashes, and the manifest line.
`contract-check.log` is the pre-strengthening four-line record, `binary.txt`
uses wrapped `readelf -l`, and `pkg-sha256.txt` uses digest/name lines for the
seven `.blood` files. The now-retired Python `scripts/check_publication.py`
historically verified that exact preserved contract record, sanitized `run.txt`
attribution, and run2 check/lint/test-list/test-vm/binary logs with the
strengthened gate verifier. Future gated runs via `scripts/run_gated.sh` use
shell `scripts/gate_contract.sh`, `readelf -lW`,
`sha256sum -c MANIFEST.sha256`, and emit six `CONTRACT_PASS` lines including
binary and pkg-sha256.

## Binding reconciliation and corrected reproduction test count

Independent binding review of the frozen reproduction lane corrected a
documentation count from evidence: reproduction `tests/test_ready.py` contains
**18 test methods** and `evidence/unit_tests.log` records `Ran 18 tests`
(portability log also records 18); the earlier handoff/status prose `17` is
superseded and not repeated. No frozen reproduction file was modified. This
package's own suite is also 18 unit tests and has 49 negative controls
(`evidence/negative_controls.txt`: 15 original contract/privacy/stage cases,
six accepted run2/manifest baselines, and 28 gate/demo/native
mutation/identity cases); both were generated by the now-retired Python
`scripts/verify.py` and retained unchanged. `CONTROL-MAPPING.md` maps all 73
original binding-review controls one-for-one.

## Dated superseded counts (2026-12-27)

These preserved historical files are **not rewritten**; their older counts are
superseded by current owner-generated evidence:

- `input_verification.txt` (preserved frozen ready/runtime-lane input record)
  states a frozen ready-lane source label, `cancellation_invariants=32/32`,
  and `lightweight=23/23 PASS`. Superseded by current package
  `evidence/lightweight.txt`/`ready.json` (**19 checks**), `unit_tests.log`
  (**18 tests**), current source/stage/pins identities, and the whole-package
  privacy/relocation checks. The preserved file is listed above as an exact
  historical privacy exception.
- `earliest_failures.txt` (preserved runtime-lane failure classification)
  records `unit tests 11/11 OK; lightweight verification 23/23 PASS`.
  Superseded by current package `unit_tests.log` (**18 tests**) and
  `lightweight.txt` (**19 checks**); failure text and provenance remain
  unchanged.

## Preserved earliest failures

- `earliest_failures.txt`, `wrapper_self_error.txt`, `gated/run1/` — runtime
  wrapper self-errors and run1 lint expectation mismatch, classified as harness/
  gate-expectation (not Blood source); no run1 `status.txt` fabricated.
- `earliest_packaging_failure.txt`/`.rc` — publication-staging earliest failure:
  fixed-depth root lookup resolved nested candidate into the checkout ignored
  scratch parent; classified packaging cause, corrected with upward
  `PROJECT.md` root discovery and portable gated-runner containment, then
  rerun lightweight checks PASS.
- `baseline_failures.{json,txt,log}`, `identities_baseline.{json,log}` —
  preserved stale-pin and typing-failure baseline classification.

## Evidence inventory

- Imported historical/runtime and failure records:
  `gated/run1/{check.log,contract-check.log,lint.log,run.txt,static-preflight.log}`,
  `gated/run2/{binary.txt,build.log,check.log,contract-check.log,demo-run.log,lint.log,pkg-sha256.txt,run.txt,static-preflight.log,status.txt,test-list.log,test-vm.log}`,
  `wrapper_self_error.txt`, `earliest_failures.txt`, `input_verification.txt`,
  `preflight.txt`, `heavy-slot-release.txt`, `verify_after_lint_contract.txt`,
  `earliest_packaging_failure.txt`, `earliest_packaging_failure.rc`.
- Preserved baseline fixture and owner-regenerated baseline outputs:
  `../baseline/{README.md,review-corrected-pins.json,published-905bbda-waitset-demo.blood}`,
  `baseline_failures.{json,txt,log}`, `identities_baseline.{json,log}`.
- Historical owner-generated verification outputs (generated by now-retired
  Python `scripts/verify.py` and component scripts; retained unchanged; not
  hand-edited):
  `contract_corrected.{json,log}`, `identities_corrected.{json,log}`,
  `pins_check.log`, `stage_verify.log`, `invariants.{json,txt,log}`,
  `review_traces.log`, `traces_summary.json`,
  `traces/{blocked_cancel,expired_cancel_competitor,expiry_before_notify_wins,failed_arm_rollback,notify_before_expiry_wins,recoverable_wrong_owner,stale_timeout_slot_reuse,terminal_scheduler_order_exhaustion_model_only,terminal_timeout_cleanup}.json`,
  `negative_controls.{txt,log}`, `publication_negative_controls.txt`,
  `publication_binding.json`, `publication.log`, `publication_limits.json`,
  `lint_advisory.json`, `demo_limits.json`, `dependency_hashes.json`,
  `dependency_commits.{json,log}`, `vm_identities.{json,txt}`,
  `test_identities.{json,txt}`, `unit_tests.log`, `candidate_privacy.txt`,
  `stage_privacy.txt`, `relocation.txt`, `lightweight.txt`, `ready.json`.
- This index: `README.md`.

Run from the package directory with `TMPDIR`/cache pinned under checkout
scratch; historical failure logs and preserved fixtures are preserved, not
rewritten.
