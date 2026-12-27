# bounded-storage verification handoff

## Status

Current corrected package runtime status: **UNRUN** (not reattempted). The
first authorized host-first gated attempt is preserved immutably as **FAIL**
at `evidence/historical/gated-attempt-1-lint-fail/`: `published_host-check`
PASS, then strict `published_host-lint` FAIL on `unused_local` at
`interleaving_published_host_fixtures.blood:322` (`c0` never read), stopping
before VM/native. Static/model verification, clean staging, owner mirror
regeneration, immutable archive checks, and lightweight/mocked regressions are
complete. Live `evidence/gated/` and `evidence/gated-results.txt` were removed
only after verified archiving for a clean next attempt.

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
- Regression: `tests/test_fixture_owner_regressions.py` (17 checks) plus
  lightweight static unused-local/ID-reservation/mirror/archive guards;
  archive checks enforce canonical MANIFEST bytes, exactly one preserved
  warning, and canonical dynamic host-identity privacy including split-literal
  detection.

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
the archived first attempt stopped at strict `published_host-lint` and its
correction is staged for this clean next attempt (not run here). No QEMU/guest
phase is part of this handoff.

Pre-handoff lightweight/mocked regression check (no real compiler execution;
mock scratch is checkout-local and removed; gate-like HOME basename `home` is
supported and real host path/username negative controls remain refused):

```sh
mkdir -p "$PWD/.bloodos/tmp/gate-home/home"
HOME="$PWD/.bloodos/tmp/gate-home/home" \
  python3 -B verification/sessions/bounded-storage/scripts/verify_lightweight.py
python3 -B verification/sessions/bounded-storage/scripts/sync_frozen_fixtures.py --check
python3 -B verification/sessions/bounded-storage/scripts/archive_first_failure.py --check
python3 -B verification/sessions/bounded-storage/tests/test_mocked_gated.py
python3 -B verification/sessions/bounded-storage/tests/test_portability_regressions.py
python3 -B verification/sessions/bounded-storage/tests/test_complete_binding_regressions.py
python3 -B verification/sessions/bounded-storage/tests/test_private_cache_regressions.py
python3 -B verification/sessions/bounded-storage/tests/test_fixture_owner_regressions.py
```

Expected outputs: lightweight `ALL CHECKS PASSED`; mocked 199; portability 19;
complete 20; private 15; fixture 17.

Integrated invariants verified by these lightweight/mocked suites: complete
111-identity, provenance, and pinned-oracle result binding; pre-run/post-run
gated contract mutation refusal; caller-owned 0700 non-symlink contained
per-job `XDG_CACHE_HOME` binding with no explicit cache env overrides or unused
`scratch/cache`; per-command and post-command private-dir revalidation
(including late-command `xdg`/`.bloodos/tmp` mutation refusal); compiler
external-cache fallback refusal; ID-reserving underscore fixture bindings and
exact ID assertions; no unused non-underscore delta fixture locals; strict
lint allowances unchanged; frozen mirrors regenerated from delta owners; and
immutable first-FAIL archive verified with exact historical tested identity.
Corrected package remains **UNRUN** (not reattempted); live `evidence/gated/`
is absent for the clean next attempt.

## Non-claims

Lightweight Python/static/model/owner-regression checks only. The archived
first gated attempt is historical FAIL evidence (host `check` PASS, `lint`
FAIL before VM/native; its preserved lint log's single warning is the only
actual compiler-lint evidence), not a runtime PASS or corrected-package rerun;
no VM/native test, build, QEMU/guest boot, booted-OS, enforcement, security,
performance, durability, or release claim.
