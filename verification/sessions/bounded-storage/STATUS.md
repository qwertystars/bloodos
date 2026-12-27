# verification/sessions/bounded-storage STATUS

State: integrated self-contained opt-in comparison; **runtime status UNRUN**.
Static/model and refusal verification only. No Blood compile/check/lint,
VM/native test, build, QEMU/guest boot, heavy scope, or release claim exists.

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

## Evidence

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

## Deferred (exact gated handoff)

```sh
python3 -B coordination/scripts/heavy_job.py preflight
python3 -B coordination/scripts/heavy_job.py run -- \
  python3 -B verification/sessions/bounded-storage/scripts/run_gated.py
```

Runtime/compile/VM/native results under `evidence/gated/` are absent and
remain **UNRUN** until an authorized serial heavy slot executes this command.
