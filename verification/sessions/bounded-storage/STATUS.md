# verification/sessions/bounded-storage STATUS

State: integrated self-contained opt-in comparison; **attempt 3 warm
host-process runtime status PASS** (validated isolated gated result integrated
under `evidence/validated/attempt-3-warm-host-pass-snapshot-625188a0/`) after
two archived gated attempts **FAIL**. Warm host-process Blood 0.0.23
`check`/`lint`/VM/native results only; no build/QEMU/guest boot/cold-toolchain/
hardware/booted-OS/enforcement/security/performance/durability or release
claim. The archived first attempt records `published_host-check` PASS and
`published_host-lint` FAIL (strict lint before VM/native); the archived second
attempt records `published_host` and `ready` check/lint/VM/native PASS,
`quota_release` check/lint PASS, then `quota_release-vm` FAIL 42/44 with two
differential test assertion failures before `quota_release-native`. Attempt 3
ran all 12 commands PASS in an isolated exact copy with warm pinned Blood
0.0.23 (`published_host` 30/30, `ready` 37/37, `quota_release` 44/44); tested
snapshot identity `625188a0…` is kept intact and live `evidence/gated/` remains
absent.

## Completed

- Migrated the reviewed portable package into tracked
  `verification/sessions/bounded-storage/` with no sibling scratch-lane reads;
  published baseline remains tracked `components/sessions/`.
- Preserved three isolated variants (`published_host=30`, `ready=37`,
  `quota_release=44`) and distinct incompatible `ready` vs `quota_release`
  policy expectations, DT-1..DT-6 and IC-1..IC-8 classifications, and the
  isolated quota-owner assertion overlay.
- Generated clean snapshot identity, pins, transcript/state expectations,
  clean staging, and static/model evidence using owning package scripts.
- Verified malformed/stale/compiler-mismatch/cross-variant evidence refusal,
  bounded log handling/capture, snapshot tamper refusal, and no private scratch
  or host-path dependencies.
- Fixed review findings from the portable runner: gated log lookup now binds
  to the package evidence directory, gated scratch lives under checkout
  `.bloodos/tmp/` and is removed on exit, and execution is explicitly opt-in
  with `runtime_status: "unrun"`.
- Independently reproduced and fixed public-audit findings in the owning
  package (`scripts/compare_lib.py`, `scripts/run_gated.py`,
  `scripts/validate_results.py`): validator now requires resolved evidence base
  inside this lane, current pinned compiler identity, fresh clean snapshot,
  staged bytes/discovery, and strict cross-policy staged token/fixture checks;
  count parsing trusts only exactly one stdout `ok` summary before the stderr
  marker; timeout logs carry a deterministic truncation marker; gated commands
  run from verified scratch copies with all cache env keys stripped, scratch
  mutation checks, symlinked-evidence refusal, and post-run parent stage/input/
  compiler rechecks; result log headers must be the exact six deterministic
  lines. The `validate_results.py` CLI now also refuses stale snapshot/stage/
  discovery and cross-policy staged state before accepting a result.
- Retained synthetic mocked-command/failure regressions in
  `tests/test_mocked_gated.py` covering 30/37/44 discovery/counts, exact argv/
  cwd/db/env isolation, strict policy separation, parent isolation, timeout
  truncation, compiler identity, stderr-only fake summaries, cross-policy
  staged injection, and warm-only execution safeguards (no real compiler, VM/
  native, build, QEMU, scope, or external scratch). Regenerated
  `snapshot/MANIFEST.sha256` via owning `scripts/make_snapshot.py`.
- Reproduced and integrated the postpublish portability/audit corrections:
  complete exact 111 test-identity pinning (`test_identities_sha256` and exact
  discovery set equality), closed `evidence/gated/` entry allowlist, log header
  elapsed binding to recorded `elapsed_s`, symlinked result/base refusal,
  filtered inherited compiler/loader/BLOODOS/PYTHON env plus pinned child `PWD`,
  account-database host-identity privacy accepted under gate-like/synthetic HOME
  with real host path/username negative controls still refused, and owner
  executable-bit self-check. Added permanent mutation regressions in
  `tests/test_portability_regressions.py`; regenerated snapshot, pins, stage,
  evidence, and lightweight output only via owning scripts.
- Merged the reviewed complete-binding and private-XDG/cache corrections:
  `validate_results_document` now binds pins schema, 111-identity digest,
  expected tests, policy mode, provenance hashes, and frozen/owner-generated
  oracle output hashes; `run_gated.py` captures pre-run contract hashes and
  refuses mid-run contract or manifest mutation, binds every child cache to
  caller-owned 0700 non-symlink contained per-job dirs (`XDG_CACHE_HOME` under
  `scratch/xdg`), refuses explicit cache env overrides, revalidates private
  bindings before each command, and rejects compiler external-cache fallback.
  Added permanent mutation regressions in
  `tests/test_complete_binding_regressions.py` and
  `tests/test_private_cache_regressions.py`; regenerated snapshot, pins, stage,
  and evidence only via owning scripts. Runtime remains **UNRUN**.
- Integrated the reviewed post-command private-binding correction:
  `run_gated.py` now revalidates `validate_cache_binding` after the command
  loops before result acceptance, emits `cache binding refused after gated
  commands`, and marks the result `FAIL`; `tests/test_private_cache_regressions.py`
  adds `mutate_xdg_last`/`mutate_base_last` late-command mutation regressions
  (private suite 13 -> 15 checks). Regenerated `snapshot/MANIFEST.sha256` via
  owning `scripts/make_snapshot.py` (76 files, sha256
  `924665c24cf52cc21929fe8c1e5cb7e6492848bb4a301f240c0312ec393c6cd0`) and
  reran lightweight/mocked suites (lightweight ALL CHECKS PASSED; mocked 199;
  portability 19; complete 20; private 15). Runtime remains **UNRUN**;
  `evidence/gated/` is absent.
- Preserved the first gated attempt's exact FAIL and tested input identity in
  immutable `evidence/historical/gated-attempt-1-lint-fail/` via
  `scripts/archive_first_failure.py` (refuses overwrite; MANIFEST binds
  compiler, pins/comparison/outcomes/transcript/state/snapshot/stage contract
  hashes and canonical 48-input digest
  `241d7446ee8e5618b8a54e6da9c8e1d503463adc311223d4b2dfb727419f0bc9`):
  `published_host-check` exited 0, then strict `published_host-lint` exited 1
  on `interleaving_published_host_fixtures.blood:322:5 lint[unused_local]`
  (`c0` never read) before VM/native. Statically reproduced lint cause (all
  nine bare unused bindings across staged variants: published `c0`; ready/quota
  `h`, `gh`, `c0`, `gc`). Actual compiler-lint evidence is limited to the
  preserved archived `gated/published_host-lint.log` (exactly one warning,
  exit 1); the nine-binding cross-variant list is static scanner output and no
  post-fix compiler/lint run is claimed for the current corrected package.
  Confirmed `create_session` increments `next_session`
  and reserves IDs, so calls must remain; renamed only those intentional
  discard bindings to `_`-prefixed names in authoritative `inputs/deltas/`
  fixture owners, regenerated frozen mirrors via
  `scripts/sync_frozen_fixtures.py` (no hand-edited frozen files), and kept
  strict lint allowances unchanged (`unused_local` not allowed). Added
  `tests/test_fixture_owner_regressions.py` (17 checks) plus lightweight
  static unused-local/ID-reservation/mirror/archive guards; archive checks
  enforce canonical MANIFEST bytes, exactly one preserved warning, and
  canonical dynamic host-identity privacy including split-literal detection; regenerated
  snapshot (79 files, sha256
  `a75ed1e8a097888ad89621bb204bf6122bd5fd4886fa25cc2e8ef60e1af23060`),
  pins (sha256
  `ffa009ef3712f2b7f8c649303b76b20573b36d65e075c21c8d46664a0df1e9af`),
  stage (sha256
  `59801fd851626db0c0c158728d6b54f4500bb6151ad66386b8780335cbdb7a9e`),
  and lightweight evidence (ALL CHECKS PASSED; mocked 199; portability 19;
  complete 20; private 15; fixture 17). Removed live `evidence/gated/` and
  `evidence/gated-results.txt` only after archive verification for a clean
  next attempt; corrected package runtime remains **UNRUN**/not reattempted.
- Preserved the second gated attempt's exact FAIL and tested input identity in
  immutable `evidence/historical/gated-attempt-2-quota-vm-fail/` via
  `scripts/archive_attempt2_failure.py` (refuses overwrite; MANIFEST binds
  compiler, pins/comparison/outcomes/transcript/state/snapshot/stage contract
  hashes and canonical 48-input digest
  `32429100964b830392b49c15a2b021cc47c0660f0488aaa96c2c8e33fc27fbfc`):
  `published_host` 30/30 and `ready` 37/37 passed check/lint/VM/native;
  `quota_release` check/lint passed; `quota_release-vm` exited 1 with
  `listed=0 picked=44 executed=44 passed=42 failed=2 skipped=0 refused=0`;
  `quota_release-native` was not run. Independently verified the two failing
  tests against source, specification, oracle, and rights invariants:
  `differential revoked capability churn preserves bounded history and fails
  typed` asserted host `active_capabilities() == 0` after granting live
  `host25` (host correctly has 1 live capability); `differential teardown
  failure stays atomic under reclamation pressure` asserted `use_capability`
  by the Failed `victim` returns `Revoked` (policy correctly fails
  `SessionFailed` on actor liveness before capability checks; live `watcher`
  still returns `Revoked`). Corrected only those test assertions to explicit
  host 1 / guest 0 counts and `SessionFailed` for the Failed actor while
  retaining live actor `Revoked`/`AlreadyRevoked` evidence; no policy/source or
  lint-allowance changes. Synced frozen lifetime transcripts from owner-generated
  oracle output, regenerated transcript expectations, snapshot (80 files,
  sha256 `625188a075aa8b64685be6e9309aacd5447b8c18e727b07c2cdb25cfdee0de93`),
  pins (sha256
  `451fe994c45e180fa3370f05641cfc99d274f37fd1c1e93de2fbbf8e6f7686d1`),
  stage (sha256
  `ab9c3a00e007b03296d124be6d6612be09f0532c33545d47a2e696f185efccb7`),
  and lightweight evidence (ALL CHECKS PASSED; mocked 199; portability 19;
  complete 20; private 15; fixture 18). Removed live `evidence/gated/` and
  `evidence/gated-results.txt` only after archive verification; corrected
  package runtime remains **UNRUN**/not reattempted.
- Independently verified and integrated attempt 3 warm host-process PASS from an
  isolated exact copy of the snapshot `625188a075aa8b64685be6e9309aacd5447b8c18e727b07c2cdb25cfdee0de93`
  / stage `ab9c3a00e007b03296d124be6d6612be09f0532c33545d47a2e696f185efccb7`
  package against published `aac0801`: all 12 `check`/`lint`/VM/native logs
  match recorded sizes/hashes/headers with warm pinned compiler sha256
  `94a976eface5c6d2aa6e47ecc67791e0efbd041c6cc01b56c430428855e3d654`; actual
  discovery is 111 identities with digest
  `a2df3ec25dd98b012abe4e898e42329d8bcf1276c393846b812bebb940caa67b`
  (30/37/44); 48 pinned inputs/provenance/oracle/compiler bindings match.
  Integrated exact result, 12 logs, and summary via owner-validated versioned
  evidence at
  `evidence/validated/attempt-3-warm-host-pass-snapshot-625188a0/`
  (`results.json` sha256
  `bdb4715a38e0e4e3b24b29baa72ddfa181d546d7035edf298f1f632d21e181e4`,
  `gated-results.txt` sha256
  `b69b895c1b029728f22a519154f93a72d38e40be32ee5194f904e3cdfe461274`);
  `validate_results.py --results .../evidence/gated/results.json` ACCEPT fresh
  PASS. Snapshot-covered package identity is unchanged; prior attempt-1 and
  attempt-2 archives remain preserved and owner-checked; privacy scan clean;
  live `evidence/gated/` remains absent.

## Evidence

- `evidence/historical/gated-attempt-1-lint-fail/` — immutable archived exact
  first gated attempt FAIL (`gated/results.json`, check/lint logs,
  `gated-results.txt`, `MANIFEST.json`) with tested input identity and cause.
- `evidence/historical/gated-attempt-2-quota-vm-fail/` — immutable archived
  exact second gated attempt FAIL (`gated/results.json`, all 11 gated logs,
  `gated-results.txt`, `MANIFEST.json`) with tested input identity, failing
  tests, and cause.
- `evidence/validated/attempt-3-warm-host-pass-snapshot-625188a0/` — validated
  exact warm host-process attempt 3 PASS (`evidence/gated/results.json`, all
  12 bounded command logs, `gated-results.txt`), tested snapshot identity
  `625188a0…` and owner `validate_results.py` ACCEPT.
- `evidence/lightweight-verify.txt` — all lightweight checks.
- `evidence/{snapshot-verification,staging,fixture-discovery,test-audit,classification,ic-verification,oracle-check,transcript-comparison,state-transcript-comparison,result-refusal,log-bounds}.txt|json`.
- `snapshot/MANIFEST.sha256`, `pins.json`, `stage/MANIFEST.sha256`.
- `tests/test_mocked_gated.py` (synthetic mocked controls only; no gated
  runtime evidence).
- `tests/test_portability_regressions.py` (permanent isolated mutation and
  negative privacy/layout controls only; no gated runtime evidence).
- `tests/test_complete_binding_regressions.py` (permanent isolated complete
  111-identity, provenance/oracle pins, and gated contract-mutation controls
  only; no gated runtime evidence).
- `tests/test_private_cache_regressions.py` (permanent isolated private
  XDG/cache, fallback, per-command and post-command guard, and base/helper
  controls only; no gated runtime evidence).
- `tests/test_fixture_owner_regressions.py` (static ID-reservation/strict-lint,
  frozen-mirror owner, and immutable first-/second-FAIL archive controls only;
  no compiler execution or runtime evidence).

## Future gated rerun handoff

```sh
python3 -B coordination/scripts/heavy_job.py preflight
python3 -B coordination/scripts/heavy_job.py run -- \
  python3 -B verification/sessions/bounded-storage/scripts/run_gated.py
```

Attempt 3 warm host-process PASS is validated and retained under versioned
evidence above; live `evidence/gated/` remains absent and the tested snapshot
identity is unchanged. Any future rerun requires a fresh authorized serial
heavy slot and leaves these historical/validated artifacts untouched. Validate
attempt 3 with:

```sh
python3 -B verification/sessions/bounded-storage/scripts/validate_results.py \
  --results verification/sessions/bounded-storage/evidence/validated/attempt-3-warm-host-pass-snapshot-625188a0/evidence/gated/results.json
```
