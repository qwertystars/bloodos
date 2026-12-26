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

## Evidence

- `evidence/lightweight-verify.txt` — all lightweight checks.
- `evidence/{snapshot-verification,staging,fixture-discovery,test-audit,classification,ic-verification,oracle-check,transcript-comparison,state-transcript-comparison,result-refusal,log-bounds}.txt|json`.
- `snapshot/MANIFEST.sha256`, `pins.json`, `stage/MANIFEST.sha256`.
- `tests/test_mocked_gated.py` (synthetic mocked controls only; no gated
  runtime evidence).
- `tests/test_portability_regressions.py` (permanent isolated mutation and
  negative privacy/layout controls only; no gated runtime evidence).

## Deferred (exact gated handoff)

```sh
python3 -B coordination/scripts/heavy_job.py preflight
python3 -B coordination/scripts/heavy_job.py run -- \
  python3 -B verification/sessions/bounded-storage/scripts/run_gated.py
```

Runtime/compile/VM/native results under `evidence/gated/` are absent and
remain **UNRUN** until an authorized serial heavy slot executes this command.
