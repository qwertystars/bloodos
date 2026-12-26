# Evaluation workspace/pin/output reconciliation (2026-12-26)

Scope: evaluation-owned reconciliation only; historical `evaluation/results/` and
legacy-v1 artifacts were not modified. No Git writes, builds, QEMU, or systemd runs.

## Resolved and frozen

- `BLOODOS_WORKSPACE_ROOT` now denotes the checkout root or an isolated copied
  checkout under the resolved checkout anchor's `.bloodos` tree (never `.bloodos`
  itself, private, outside, or unrelated). `workspace_env` emits the checkout root.
- Isolated copied `boot/test.sh` env (`blood_smoke._v2_copied_boot_test_env`) uses
  the copied checkout root, sets `BLOODOS_BOOT_WORK` to
  `<copied-root>/.bloodos/tmp/boot-work`, and stages `BLOODOS_PATCHED_TOOLCHAIN`
  under `<copied-root>/.bloodos/toolchains/bloodos-toolchain/`.
- Toolchain-owner path tightening is complete. Active pins now match current scripts:
  `V2_BOOT_TEST_SH_SHA256 = d927192713d1bf6e3f256141415802a8bce38f25ced438003eafed782c296dbd`
  (`boot/test.sh`) and
  `V2_PROVISION_SCRIPT_EVIDENCE_SHA256 = 899e469592d2f2765794480f9f37fe8f06829635b87a8375a21447ec0c61b3d1`
  (`toolchain/scripts/provision_patched_toolchain.sh`). Historical frozen evidence
  keeps its older anchors unchanged; the path-only provision revision
  `1390cca37dc15391…` is historical.
- Evaluation containment mirrors the updated script anchor resolver (outermost
  checkout with `.bloodos`): isolated copy roots and the parent checkout's local
  `.bloodos/toolchains/bloodos-toolchain` resolve; `.bloodos` itself, private,
  symlink, outside, and unrelated roots fail closed.
- `evaluation-v2-current-source` output is resolved to safe repo-local evaluation
  scratch: `{repo}/.bloodos/tmp/evaluation/evaluation-v2-current-source`.
  `cli._inside_eval` and the v2 output guard already accept approved scratch;
  `publicize_evidence_dir` is aligned to that existing approved-scratch boundary only
  (still rejecting `coordination/evidence` and outside paths; no widening beyond
  evaluation/ or repo-local evaluation scratch).

## Exact config change required for orchestration owner (not edited here)

In `coordination/orchestration.json`, suite `evaluation-v2-current-source`:
replace both occurrences of
`{root}/coordination/evidence/orchestration/evaluation-v2-current-source` with
`{repo}/.bloodos/tmp/evaluation/evaluation-v2-current-source`:
1. `env.BLOODOS_EVAL_OUT`
2. the `--out` value in step `v2-current-source-evaluation`
The destination is inside the isolated suite copy's evaluation scratch and is
removed with suite cleanup; if persistent evidence is required, orchestration must
copy it to an owned output location before cleanup.

## Verification (lightweight synthetic path checks, scratch under `.bloodos/tmp`)

- Passed: `WorkspaceScratchTests` including copied-root env propagation, unrelated
  root refusal, and synthetic safe scratch output accepted while
  `coordination/evidence` output is refused; pin/layout helper test (verifies both
  current script pins); tooling registry refusal test.
- Passed: Python compile checks and `bash -n` for localized scripts.
- Frozen `evaluation/results/FROZEN_MANIFEST.json` + `.sha256`: 559 files verified
  unchanged. Scratch cleaned; no `__pycache__`.
