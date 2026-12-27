# bounded-storage verification handoff

## Status

Current package runtime status: **attempt 3 warm host-process PASS** (validated
isolated exact-copy gated run with warm pinned Blood 0.0.23; all 12
`check`/`lint`/VM/native commands exit 0; `published_host` 30/30, `ready`
37/37, `quota_release` 44/44). Its exact result, 12 bounded logs, and summary
are integrated under
`evidence/validated/attempt-3-warm-host-pass-snapshot-625188a0/` while tested
snapshot identity
`625188a075aa8b64685be6e9309aacd5447b8c18e727b07c2cdb25cfdee0de93`
stays intact. Two earlier authorized gated attempts remain preserved immutably
as **FAIL**: `evidence/historical/gated-attempt-1-lint-fail/`
(`published_host-check` PASS, then strict `published_host-lint` FAIL on
`unused_local` at `interleaving_published_host_fixtures.blood:322`, stopping
before VM/native) and `evidence/historical/gated-attempt-2-quota-vm-fail/`
(`published_host` and `ready` check/lint/VM/native PASS, `quota_release`
check/lint PASS, then `quota_release-vm` FAIL 42/44 with two differential test
assertion failures before `quota_release-native`). Static/model verification,
clean staging, owner mirror regeneration, immutable archive checks,
lightweight/mocked regressions, and attempt-3 validation are complete. Live
`evidence/gated/` and `evidence/gated-results.txt` remain absent.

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
  strict lint allowances unchanged (`unused_local` still disallowed). The
  archived first-attempt `gated/published_host-lint.log` is the preserved
  failure evidence (one warning, exit 1); post-fix strict lint passes are
  preserved in attempt-3 `published_host-lint`, `ready-lint`, and
  `quota_release-lint` logs (`ok: 0 lint findings`, exit 0). Cross-variant
  findings in that archive are static scanner output.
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
  fixture 18). Corrected package remains **UNRUN**/not reattempted at that
  stage; subsequent attempt 3 warm host-process PASS is validated below.

## Validated attempt 3 warm host-process PASS (published `aac0801` identity)

- Exact validated evidence:
  `evidence/validated/attempt-3-warm-host-pass-snapshot-625188a0/`
  (`evidence/gated/results.json`, all 12 bounded logs, `gated-results.txt`).
  Result sha256
  `bdb4715a38e0e4e3b24b29baa72ddfa181d546d7035edf298f1f632d21e181e4`;
  summary sha256
  `b69b895c1b029728f22a519154f93a72d38e40be32ee5194f904e3cdfe461274`.
- Tested identity: compiler sha256
  `94a976eface5c6d2aa6e47e67791e0efbd041c6cc01b56c430428855e3d654` (warm
  pinned Blood 0.0.23), pins
  `451fe994c45e180fa3370f05641cfc99d274f37fd1c1e93de2fbbf8e6f7686d1`,
  snapshot `625188a075aa8b64685be6e9309aacd5447b8c18e727b07c2cdb25cfdee0de93`,
  stage `ab9c3a00e007b03296d124be6d6612be09f0532c33545d47a2e696f185efccb7`;
  48 pinned inputs/provenance/oracle bindings match; exact 111 identities
  (`a2df3ec25dd98b012abe4e898e42329d8bcf1276c393846b812bebb940caa67b`,
  30/37/44 discovery).
- Run scope: warm host-process Blood `check`/`lint`/VM/native only, all 12
  commands exit 0 with `failed=0 skipped=0 refused=0`, logs bounded/untruncated
  and hashes/headers bound to compiler/stage; `validate_results.py --results
  .../evidence/gated/results.json` reports ACCEPT fresh PASS.
- Preservation: snapshot-covered package files and tested snapshot identity are
  unchanged; attempt-1 and attempt-2 archives remain intact and owner-checked;
  live `evidence/gated/` is absent. This is warm host-process evidence only: no
  QEMU/guest boot, cold-toolchain, hardware, booted-OS, enforcement, security,
  performance, durability, or release claim.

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
identities. Attempt 3 warm host-process PASS is validated and retained under
versioned evidence with tested snapshot identity intact; live `evidence/gated/`
is absent.

## Non-claims

Lightweight Python/static/model/owner-regression checks plus the preserved warm
host-process attempt-3 Blood 0.0.23 `check`/`lint`/VM/native logs. The archived
first gated attempt is historical FAIL evidence (host `check` PASS, `lint`
FAIL before VM/native), and the archived second gated attempt is historical
FAIL evidence (published_host/ready pass, quota_release check/lint pass,
quota_release-vm 42/44 with two differential test assertion failures,
quota_release-native not run). Attempt-3 is warm host-process PASS only, not
QEMU/guest boot, cold-toolchain, hardware, booted-OS, enforcement, security,
performance, durability, or release evidence.
