# bounded-storage verification handoff

## Status

Current corrected package runtime status: **UNRUN** (not reattempted after the
second-attempt differential test correction). Two authorized host-first gated
attempts are preserved immutably as **FAIL**:
`evidence/historical/gated-attempt-1-lint-fail/` (`published_host-check` PASS,
then strict `published_host-lint` FAIL on `unused_local` at
`interleaving_published_host_fixtures.blood:322`, stopping before VM/native) and
`evidence/historical/gated-attempt-2-quota-vm-fail/` (`published_host` and
`ready` check/lint/VM/native PASS, `quota_release` check/lint PASS, then
`quota_release-vm` FAIL 42/44 with two differential test assertion failures
before `quota_release-native`). Static/model verification, clean staging, owner
mirror regeneration, immutable archive checks, and lightweight/mocked
regressions are complete. Live `evidence/gated/` and
`evidence/gated-results.txt` were removed only after verified archiving for a
clean next attempt.

## Archived first FAIL and fixture correction

- Immutable archive (owner `scripts/archive_first_failure.py --check`;
  refuses overwrite): exact `gated/results.json`, `gated/published_host-check.log`,
  `gated/published_host-lint.log`, `gated-results.txt`, and `MANIFEST.json`.
- Tested input identity (historical): compiler sha256
  `94a976eface5c6d2aa6e47e67791e0efbd041c6cc01b56c430428855e3d654`, pins
  `f336cd1d9fb3943f22bc2fd2c9d59f64991793479fc0ca072d26c18ad1d88cff`,
  snapshot `924665c24cf52cc21929fe8c1e5cb7e6492848bb4a301f240c0312ec393c6cd0`,
  stage `5f9f8c924560f3af33c9247edaddb349df62177a0370ae46079ba48d092e7fc5`,
  canonical 48-input digest
  `241d7446ee8e5618b8a54e6da9c8e1d503463adc311223d4b2dfb727419f0bc9`.
- Cause/reservation semantics: `create_session` increments `next_session`
  even when the returned handle is discarded; the calls must remain to preserve
  asserted IDs (`h2=5`, `s9=9`, `s10=10`). Renamed intentional discarded
  bindings only (`_c0`; ready/quota `_h`, `_gh`, `_c0`, `_gc`) in delta fixture
  owners; regenerated frozen mirrors with `scripts/sync_frozen_fixtures.py`;
  strict lint allowances unchanged (`unused_local` still disallowed). Actual
  compiler-lint evidence is limited to the preserved archived
  `gated/published_host-lint.log` (one warning, exit 1); cross-variant findings
  are static scanner output and no post-fix compiler/lint run is claimed here.
- Regression: `tests/test_fixture_owner_regressions.py` (18 checks) plus
  lightweight static unused-local/ID-reservation/mirror/archive guards;
  archive checks enforce canonical MANIFEST bytes, exactly one preserved
  warning, and canonical dynamic host-identity privacy including split-literal
  detection.

## Archived second FAIL and differential test correction

- Immutable archive (owner `scripts/archive_attempt2_failure.py --check`;
  refuses overwrite): exact 13 files (`gated/results.json`, all 11 gated logs,
  `gated-results.txt`) plus `MANIFEST.json` under
  `evidence/historical/gated-attempt-2-quota-vm-fail/`.
- Tested input identity (historical): compiler sha256
  `94a976eface5c6d2aa6e47e67791e0efbd041c6cc01b56c430428855e3d654`, pins
  `ffa009ef3712f2b7f8c649303b76b20573b36d65e075c21c8d46664a0df1e9af`,
  snapshot `a75ed1e8a097888ad89621bb204bf6122bd5fd4886fa25cc2e8ef60e1af23060`,
  stage `59801fd851626db0c0c158728d6b54f4500bb6151ad66386b8780335cbdb7a9e`,
  canonical 48-input digest
  `32429100964b830392b49c15a2b021cc47c0660f0488aaa96c2c8e33fc27fbfc`.
- Run scope: `published_host` 30/30 and `ready` 37/37 passed check/lint/VM/
  native; `quota_release` check/lint passed; `quota_release-vm` exited 1 with
  `listed=0 picked=44 executed=44 passed=42 failed=2 skipped=0 refused=0`;
  `quota_release-native` was not run (stopped at first failure).
- Failing tests and justified corrections (test assertions only; no policy,
  source, or lint-allowance changes):
  - `differential revoked capability churn preserves bounded history and fails
    typed` (`assertion_failed: 1 != 0`): the test asserted host
    `active_capabilities() == 0` after granting live `host25`; the host
    correctly has 1 live capability. Corrected to explicit host 1 / guest 0
    counts and added a live actor `use_capability(a, host25, View)` check;
    retained all revocation evidence.
  - `differential teardown failure stays atomic under reclamation pressure`
    (`assertion_failed`): the test asserted `use_capability` by the Failed
    `victim` returns `Revoked`; the shared policy correctly fails
    `SessionFailed` on actor liveness before capability checks, while the live
    `watcher` actor still returns `Revoked`. Corrected the Failed-actor
    expectations to `SessionFailed` and added live actor
    `revoke`/`check` `AlreadyRevoked`/`Revoked` evidence; retained all
    teardown/held-display/memory/retry assertions.
- Regenerated via owners: `make_transcript_expectations.py` (frozen lifetime
  transcripts synced from owner-generated oracle output), `make_snapshot.py`
  (80 files, sha256
  `625188a075aa8b64685be6e9309aacd5447b8c18e727b07c2cdb25cfdee0de93`),
  `make_pins.py` (sha256
  `451fe994c45e180fa3370f05641cfc99d274f37fd1c1e93de2fbbf8e6f7686d1`),
  `verify_lightweight.py` (stage sha256
  `ab9c3a00e007b03296d124be6d6612be09f0532c33545d47a2e696f185efccb7`,
  ALL CHECKS PASSED; mocked 199; portability 19; complete 20; private 15;
  fixture 18). Corrected package remains **UNRUN**/not reattempted; live
  `evidence/gated/` is absent.

## Exact gated host command (not run)

From checkout root in an authorized serial heavy slot only:

```sh
python3 -B coordination/scripts/heavy_job.py preflight
python3 -B coordination/scripts/heavy_job.py run -- \
  python3 -B verification/sessions/bounded-storage/scripts/run_gated.py
```

Then validate the fresh result and bounded logs:

```sh
python3 -B verification/sessions/bounded-storage/scripts/validate_results.py \
  --results verification/sessions/bounded-storage/evidence/gated/results.json
```

Expected gated outcomes: `published_host` 30, `ready` 37, `quota_release` 44
tests; host `check`/`lint`/VM/native pass with `failed=0 skipped=0 refused=0`;
logs bounded to <= 65536 bytes with hashes matching result records. Any
compile/type/lint/test failure stops at first failure and remains a blocker;
the archived first attempt stopped at strict `published_host-lint` and the
archived second attempt stopped at `quota_release-vm` differential test
assertions; both corrections are staged for this clean next attempt (not run
here). No QEMU/guest phase is part of this handoff.

Pre-handoff lightweight/mocked regression check (no real compiler execution;
mock scratch is checkout-local and removed; gate-like HOME basename `home` is
supported and real host path/username negative controls remain refused):

```sh
mkdir -p "$PWD/.bloodos/tmp/gate-home/home"
HOME="$PWD/.bloodos/tmp/gate-home/home" \
  python3 -B verification/sessions/bounded-storage/scripts/verify_lightweight.py
python3 -B verification/sessions/bounded-storage/scripts/sync_frozen_fixtures.py --check
python3 -B verification/sessions/bounded-storage/scripts/archive_first_failure.py --check
python3 -B verification/sessions/bounded-storage/scripts/archive_attempt2_failure.py --check
python3 -B verification/sessions/bounded-storage/tests/test_mocked_gated.py
python3 -B verification/sessions/bounded-storage/tests/test_portability_regressions.py
python3 -B verification/sessions/bounded-storage/tests/test_complete_binding_regressions.py
python3 -B verification/sessions/bounded-storage/tests/test_private_cache_regressions.py
python3 -B verification/sessions/bounded-storage/tests/test_fixture_owner_regressions.py
```

Expected outputs: lightweight `ALL CHECKS PASSED`; mocked 199; portability 19;
complete 20; private 15; fixture 18.

Integrated invariants verified by these lightweight/mocked suites: complete
111-identity, provenance, and pinned-oracle result binding; pre-run/post-run
gated contract mutation refusal; caller-owned 0700 non-symlink contained
per-job `XDG_CACHE_HOME` binding with no explicit cache env overrides or unused
`scratch/cache`; per-command and post-command private-dir revalidation
(including late-command `xdg`/`.bloodos/tmp` mutation refusal); compiler
external-cache fallback refusal; ID-reserving underscore fixture bindings and
exact ID assertions; no unused non-underscore delta fixture locals; strict
lint allowances unchanged; frozen mirrors regenerated from delta owners; and
immutable first- and second-FAIL archives verified with exact historical tested
identities. Corrected package remains **UNRUN** (not reattempted); live
`evidence/gated/` is absent for the clean next attempt.

## Non-claims

Lightweight Python/static/model/owner-regression checks only. The archived
first gated attempt is historical FAIL evidence (host `check` PASS, `lint`
FAIL before VM/native; its preserved lint log's single warning is the only
actual compiler-lint evidence), and the archived second gated attempt is
historical FAIL evidence (published_host/ready pass, quota_release check/lint
pass, quota_release-vm 42/44 with two differential test assertion failures,
quota_release-native not run). Neither is a runtime PASS or corrected-package
rerun; no post-fix compiler/VM/native test, build, QEMU/guest boot, booted-OS,
enforcement, security, performance, durability, or release claim.
