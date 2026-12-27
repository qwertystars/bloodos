# v3 tracked-source evaluation handoff (distinct from archived v2)

This document is evaluation-owned. No historical frozen evidence is modified. The v3
mode is additive and explicitly scoped; it does not replace or relabel v2 or legacy-v1.

## Entry point and scope (retired Python CLI; migration pending)

The retired Python `blood-smoke --v3-current-source-check` entry point was removed
from `evaluation/` (exact copies preserved outside Git under
`.bloodos/work/python-retired/evaluation/`). It is not an active command; this scope
and gate contract remains the migration target for the Blood evaluation harness.

The mode had to run as the verified child of `coordination/scripts/heavy_job.py run --`
after preflight; outside the verified `bloodos-heavy-<uid>.scope` it failed closed
with `current_source_v3_gate_required` and never launched a nested scope. It never
cold-provisions; it uses the warm provisioned toolchain only. Labels:
`evidence_scope=current-source-v3-tracked-integration-check-not-os-or-v2-proof`,
`current_source_version=v3`, `source_origin=tracked_v3_source`,
`os_boot_measured=false`, `os_image_booted=false`, `host_process_baseline=false`,
`comparative_claim_allowed=false`.

## Tracked source and exact pins

Current tracked source is v3; v3 mode reads tracked `boot/` + `toolchain/` +
`components/memory/memory.blood` closure (not the archived v2 snapshot). Pinned
closure tree SHA-256: `e7ba82c1daf2abffce2e0919d3ffc535c023033926035abc2673bcd81069e1b4`.
This includes the tracked static-correction addendum (`qemu_status.py`,
`qemu_status_regression.py`, updated `check_emitted_wx.py`/spec); prior self-run
acceptance evidence under `boot/evidence/v3-acceptance/` remains preserved and is not
a live rerun.
Key pins:
- `boot/test.sh`: `70dcd9f53b467179e51875d44bc136769932f2a6c51dd41d316bbdec67bf6f6e`
- `boot/expected-sha256sums.v3` / `boot/out/v3/SHA256SUMS`:
  `321f39c9804e4aa9f41e1f9ce32a5cfac2c793468242b38b2f8d936f58355790`
- `boot/out/v3/boot-image.elf`: `bd5be4d7888dc06d13a9ee994e9e6b7d8874f5bdc48e47e38d82fcaf73190988`
- `boot/out/v3/kernel-payload.elf`: `67550f54014bd9b912189f5d5e02e71f7fc4b770f88b7f0af40bbd8917ba99a6`
- memory mirror `8ec4dc1f…`, patch `c2db3cd7…`, provision script `899e4695…`,
  warm toolchain compiler/std-store pins inherited from v2 (unchanged).
- Excluded v2/legacy targets are pinned as excluded only; rebuilt artifacts must not
  equal `809ddf3f…`/`fa6144fd…` or legacy-v1 `7d0b9297…`/`56c97a2e…`.

## Exact controls and signal safety

The copied v3 `boot/test.sh` must exit 0 and match exact 88 PASS / 0 FAIL summary
plus all required markers (including QEMU subprocess status regression), exact QEMU
status tokens (`exit:<N>`, `timeout`; signals never alias exits), and exactly 30 fixed
probe lines (`synthetic guest hardening control <FAULT|WX> (exit N)` expected exits
from tracked `boot/hardening-fixtures`). Prior acceptance log's 87-check count predates
the static correction pass; next gated run is expected to report 88.
Independent evaluation re-checks sandboxed QEMU positive `-m 64/96/128M` → 85,
negative-41 → 83, overflow → 3, skip-call → 1, hang bounded timeout, raw ELF64 → 1
+ PVH diagnostic, and the 30 fixed synthetic probe images. Signal-safe host-process
classification treats negative return codes as signal numbers (never QEMU exit
0..255); independent signal calibration expects `-15`, host standalone negative
expects positive 41, offline early-map/hardening-fixture checks require 15 cases /
exact fixture validation, and qemu_status regression requires exit/signal/timeout
distinct tokens. Prior independent GDB replay is not rerun here.

## Copy closure and output

Copied closure: `boot/kernel`, `boot/tests/{negative,overflow,hardening}`,
`boot/hardening-{fixtures,specs}`, `toolchain/{boot_emit,patches,scripts}`,
`components/memory`, `boot/test.sh`, `boot/expected-sha256sums.v3`,
`boot/MEMORY-HANDOFF.md`, `boot/README.md`, `boot/V3-INTEGRATION-HANDOFF.md`,
`toolchain/{README,PROVENANCE}.md`; plus warm toolchain copied into copied
`.bloodos/toolchains/bloodos-toolchain/freestanding-toolchain/`. Tracked source,
tracked v3 reference artifacts, and external toolchain inputs must be unchanged
before/after.

Output destination must stay inside `evaluation/` or approved repo-local evaluation
scratch; for orchestration use `{repo}/.bloodos/tmp/evaluation/evaluation-v3-current-source`
for both `BLOODOS_EVAL_OUT` and `--out` (never `{root}/coordination/evidence/...`).

## Heavy evidence produced

`evaluation/results/blood-current-source-v3-check/` was generated as a single
serial verified heavy-job child after preflight, after archived-v2 in the sole heavy
slot: `current_source_v3_pass` (heavy gate verified, nested scope launched=false,
warm compiler only/cold provisioning false, tracked v3 closure `e7ba82c1…` (42
files) unchanged before/after, tracked v3 reference artifacts unchanged, copied
`boot/test.sh` 88/88 controls with all 30 fixed probes and QEMU `exit:<N>`/timeout
tokens exact, 38 independent sandboxed QEMU outcomes (37 exact exits + bounded
timeout control), signal calibration `-15` distinct from positive exits, host
negative exit 41, offline fixture/early-map/qemu-status regressions pass, rebuilt
artifacts match v3 pins and not v2/legacy, scratch removed). Evidence is publicized
and separate from frozen historical results.

## Tests prepared (historical Python tests; retired, migration pending)

The historical Python test suite added lightweight synthetic tests for archived v2
manifest/restore, v3 source-tree pins/artifacts/structure, exact 88-control
parser/probe mismatches, signal-safe process classification, and fail-closed v3 gate
refusal. That test module was retired and removed from `evaluation/` with the Python
harness (preserved outside Git); migrated test coverage in Blood or approved
non-Python tooling is pending. No heavy builds/QEMU/provisioning were run by this
preparation; v3/v2 heavy runs remain assigned-only. Be aware the output destination
is ephemeral under suite scratch; if persistent evidence is required, orchestration
must copy it out before cleanup.
