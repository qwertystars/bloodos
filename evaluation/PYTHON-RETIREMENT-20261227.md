# Evaluation Python retirement (2026-12-27)

Scope: `evaluation/` only; no commits/Git writes, compiler/preflight/scopes/QEMU,
new Python, delegation, or edits to other lanes. Policy: **Python files must be in
Blood or no file**.

## Preserved retired copies

All 22 removed tracked Python files were copied first (with original relative paths
and modes) to `.bloodos/work/python-retired/evaluation/` (ignored, never committed),
with `.bloodos/work/python-retired/evaluation/RETIRED.sha256` verified against every
copy before deletion.

Removed from `evaluation/`:

- `evaluation/bloodos_eval/__init__.py`
- `evaluation/bloodos_eval/__main__.py`
- `evaluation/bloodos_eval/adapters.py`
- `evaluation/bloodos_eval/agent_tasks.py`
- `evaluation/bloodos_eval/blood_smoke.py`
- `evaluation/bloodos_eval/cli.py`
- `evaluation/bloodos_eval/compare.py`
- `evaluation/bloodos_eval/harness.py`
- `evaluation/bloodos_eval/holdout.py`
- `evaluation/bloodos_eval/hostinfo.py`
- `evaluation/bloodos_eval/matrix.py`
- `evaluation/bloodos_eval/mock_agent.py`
- `evaluation/bloodos_eval/publicize.py`
- `evaluation/bloodos_eval/qemu_boot.py`
- `evaluation/bloodos_eval/report.py`
- `evaluation/bloodos_eval/runner.py`
- `evaluation/bloodos_eval/sandbox.py`
- `evaluation/bloodos_eval/util.py`
- `evaluation/bloodos_eval/workload_child.py`
- `evaluation/bloodos_eval/workload_impl.py`
- `evaluation/bloodos_eval/workloads.py`
- `evaluation/tests/test_framework.py`

The empty `evaluation/bloodos_eval/` and `evaluation/tests/` directories were
removed. Remaining `.py` files under `evaluation/` on disk: **0**. The Git index
still records the 22 paths as tracked until an authorized commit is made.

## Preserved non-Python content

`evaluation/results/` (including frozen `FROZEN_MANIFEST.json`,
`FROZEN_MANIFEST.sha256`, historical reports, raw artifacts, plans, schemas,
config, and `historical/legacy-v1-manifest.json`) was not modified. Frozen
`evaluation/results/README.md` and `PUBLICATION_SANITIZATION.md` still mention
retired Python modules and are intentionally preserved unchanged. The dated
`RECONCILIATION-20261226.md` is likewise preserved as historical record.

## Active verification and migration status

- Added shell-only `evaluation/verify.sh` (no writes, no Python): checks that no
  active `.py`/`.pyc` files or `__pycache__` directories exist under `evaluation/`,
  checks `FROZEN_MANIFEST.sha256`, and verifies all 559 manifest-listed frozen file
  hashes.
- Updated `evaluation/README.md`, `evaluation/AGENTS.md`, `evaluation/DESIGN.md`,
  `evaluation/ADAPTERS.md`, `evaluation/V2_HANDOFF.md`, and
  `evaluation/V3_HANDOFF.md` so no active command invokes Python, removed-module
  references are marked retired, and relative links remain valid.
- All executable evaluation campaign operations (probe, plan, run, compare,
  qemu-boot, validate, blood-smoke, human-packet/ingest, publicize) are blocked
  pending a Blood implementation or explicitly approved non-Python replacement.
- Cross-lane historical references outside this lane (for example
  `verification/orchestration/REPORT.md` and frozen verification evidence) still
  name the removed Python files; they were not edited here and remain for their
  owning lanes.
