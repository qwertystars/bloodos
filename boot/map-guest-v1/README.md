# map-guest-v1: opt-in early-map guest fixture overlay (reviewed runtime correction; archived gated evidence; artifacts unpublished)

This tracked, self-contained, public-safe overlay at `boot/map-guest-v1/` carries the
integrated early-map guest validation source, 21 generated case definitions/blobs, the
20-row QEMU fixture manifest plus one offline-only case, the fixture-capable Blood
emitter, and archived historical gated runtime evidence.

It is **opt-in and additive**: no tracked v3 or v2 source, artifact, pin manifest,
`boot/test.sh`, or `boot/out/**` path is modified. The overlay reads published tracked
inputs read-only and has no private sibling-lane dependency.

**Python retirement (2026-12-27):** all 15 active Python files in this overlay
(oracle, generators, stagers, validators, QEMU status wrapper/regression, tests,
manifests/evidence tools, and helpers) were removed under the all-Blood/no-Python
mandate and preserved under ignored scratch
`.bloodos/work/python-retired/boot-journal-map/boot/map-guest-v1/`. No active
command in this overlay invokes Python. Generated manifests, pins, provenance,
and archived evidence remain frozen historical metadata and were not hand-edited;
regeneration is blocked because the owning generator was Python and was removed
(see Blockers below).

## Status and non-claims

- **Archived gated own-check runtime evidence plus independent review.** Sanitized
  outputs from one fresh isolated gated warm reproduction are archived under
  `evidence/runtime/` as historical evidence: the heavy gate exited 0 with
  `gated_acceptance: 110 passed, 0 failed`, `check_evidence: PASS`, 43 exact QEMU
  10.2.1 statuses (3 live multiboot controls `exit:85` at 64M/96M/128M and 20
  fixtures x 64M/96M matching the manifest; zero `signal:`/`timeout`), and
  independent static/runtime artifact review reported `43 PASS, 0 FAIL`. The
  publication pass performed lightweight static/host-side checks only: no heavy
  rerun, Blood compile/build, image emit, QEMU, worktree, external scratch, or
  delegation. `evidence/runtime/input-sha256.txt` records the historical tested
  runtime inputs and `PROVENANCE.json` binds the archived evidence directory
  byte-for-byte; both are preserved unchanged as historical provenance.
- **Dated provenance (2026-12-27): gate/tooling pin separated from archived
  tested-input evidence.** Commit `83c2dc5` hardened
  `coordination/scripts/heavy_job.py` to current SHA-256
  `239ddf593ab035801ef5a55b38eaa0dc67d8bd9315127b19cadaee1565f78ecc`.
  The archived gated QEMU run was executed with the earlier gate SHA-256
  `12e3e17f7ede0911fa9383b73b9646cc19874f1a7bf116f1f19fc42e0cc97f9a`;
  all files under `evidence/runtime/` (including `input-sha256.txt` and
  `results.json`) are preserved byte-for-byte as historical evidence and were
  not rewritten. The frozen generated metadata (`PROVENANCE.json`, `pins.json`,
  `STAGE_MANIFEST.json`, `STAGE_SHA256SUMS`, `provenance/inputs.sha256`,
  `provenance/overlay-files.sha256`) records the prior pin separation and
  overlay files; after Python retirement those generated files still contain
  entries for removed Python files and are stale historical metadata.
- **Warm-only runner (now fails closed).** `scripts/gated_acceptance.sh` retains
  shell-only root/workspace containment checks and nested heavy-gate refusal,
  then fails closed with a blocker because its Python-based warm-cache,
  staging, oracle, fixture, image, QEMU-status, and evidence checks were
  retired and have no Blood replacements. It never invokes Python and performs
  no build/QEMU run in the current tree. The mandatory external heavy gate in
  `coordination/scripts/heavy_job.py` is Python outside this lane and is not
  invoked by active overlay commands.
- **No artifact namespace published.** No `boot/out/map-guest-v1/` directory or
  `boot/expected-sha256sums.map-guest-v1` file exists. Candidate artifact hashes in
  historical `evidence/runtime/results.json`/`artifact-sha256.txt` are
  informational only; a separate boot-owner publication decision remains pending.
- **Emulator and warm-only limits; no booted-OS or kernel claim.** QEMU 10.2.1/
  SeaBIOS and `isa-debug-exit` are test emulator controls with fixed synthetic
  present maps/blobs and a warm pinned toolchain; only the live multiboot control
  exercises QEMU's real memory map via `early.live_probe()`. This is not physical
  hardware, booted-OS/kernel, loader enforcement, security, performance, Ubuntu
  compatibility, or release evidence.
- **One advertised class is unreachable.** `EARLY_INFO_INVALID` (exit 181) has a
  marker arm but no producer branch in the published validator. Fixtures do not
  fabricate it; 15/16 reachable rejection classes are covered.
- **Offline-only case.** `info_above_window_but_mapped` has fixed info address
  `0x30000000` (768 MiB), beyond bounded `-m 64M/96M/128M` QEMU RAM. It stays in the
  21-case JSON/offline source+blob set and is deliberately absent from the 20-row
  `manifest.tsv`.

## Layout

| Path | Role |
|---|---|
| `kernel/{early,main,memory,package}.blood` | Additive freestanding guest package `boot.kernel`; `memory.blood` mirrors pinned `components/memory/memory.blood` byte-for-byte |
| `tests/early_map/{package,support,case_*.blood}` | Frozen generated 21-case Blood package depending on `../../kernel`; each case calls published `early.fixture_validate(...)` (guarded dedicated-bitmap wrapper over `validate_early_core`) before postchecks |
| `hardening-fixtures/early_map_cases.json` | Frozen 21-case JSON contract (21st flagged `qemu_fixture: false`) |
| `hardening-fixtures/early_guest/{21 .bin,manifest.tsv}` | Frozen generated fixed fixture blobs and 20-row QEMU manifest |
| `emitter/{main,package}.blood` | Version-separated fixture-capable Blood emitter (`--early-fixture BLOB`, fixed present-range page masking) |
| `workspace.blood` | Workspace membership grouping `kernel`, `emitter`, and `tests/early_map` at their common ancestor |
| `scripts/gated_acceptance.sh` | Shell-only containment/gate-marker checks followed by fail-closed blocker; no active Python invocation and no current heavy run |
| `evidence/runtime/` | Frozen archived sanitized gated own-check QEMU/emulator evidence, independent review report, exact tested input hashes, and binding/scope note (historical; not rewritten) |
| `evidence/static-checks.txt` | Frozen generated lightweight suite transcript from the retired Python suite (historical) |
| `PROVENANCE.json`, `STAGE_MANIFEST.json`, `STAGE_SHA256SUMS`, `pins.json`, `provenance/*.sha256` | Frozen generated metadata/provenance from the retired Python generator; stale w.r.t. removed Python files and not hand-edited |

Retired Python files (removed from the tracked tree, preserved under ignored
`.bloodos/work/python-retired/boot-journal-map/boot/map-guest-v1/`):
`oracle.py`, `scripts/{check_evidence,check_warm_cache,generate_manifests,overlay_common,qemu_status,qemu_status_regression,run_all,stage,verify_overlay}.py`,
`tests/hardening/{check_early_guest_image,early_guest_fixture_tests,generate_early_guest_tests}.py`,
and `tests/{test_oracle,test_staging}.py`.

## Version separation and manifests (frozen historical metadata)

- `pins.json` and `STAGE_MANIFEST.json` historically pinned preserved v3
  (`boot/expected-sha256sums.v3`, `boot/out/v3/**`, `boot/test.sh`,
  `boot/kernel/{main,memory,package}.blood`,
  `boot/hardening-fixtures/early_map_cases.json`, `toolchain/boot_emit/**`) and
  preserved v2 (`boot/expected-sha256sums`, `boot/out/**`) separately from the
  additive `boot/map-guest-v1/**` entries. The owning generator
  (`scripts/generate_manifests.py`) was Python and was removed, so these files
  are preserved unchanged; they still list removed Python files and retired
  command strings and are not regenerated.
- `provenance/overlay-files.sha256`, `provenance/inputs.sha256`, and
  `PROVENANCE.json` were generated by the retired Python generator; no hand
  edits were made. `PROVENANCE.json` binds `evidence/runtime/**` by SHA-256 and
  byte size and records the dated 2026-12-27 gate pin separation.
- Historical staged scratch used its own `MANIFEST.sha256` with 58 files;
  the Python stager is retired and no staged scratch is currently produced by
  active commands.

## Fixture, live control, and acceptance contract

The 20-row `manifest.tsv` is consumed by a future Blood gated runner: 5 accept
controls exit `97`; rejection classes exit
`161,163,165,167,169,171,173,175,177,179,183,185,187,189,191` (each distinct;
`181` intentionally not fabricated). The offline-only case stays in JSON,
sources, and blobs and is absent from QEMU statuses.

The real multiboot control emits the plain live image (no `--early-fixture`) and
requires QEMU exit `85` (`42 -> (42<<1)|1`) at `-m 64M/96M/128M`. Fixture images
run at `-m 64M/96M` with exact expected exits. These are historical contract
requirements; the current shell runner fails closed before build/QEMU.

All QEMU invocations historically went through the retired Python status
wrapper. The active tree has no QEMU-status wrapper; a Blood/shell replacement is
required before gated execution can resume.

## Lightweight commands (Python tooling retired)

There are no active Python lightweight commands. The former Python generator,
stager, verifier, oracle, static checks, unittests, and transcript writer were
removed and archived under ignored scratch. `scripts/gated_acceptance.sh` is the
only remaining active shell script and fails closed after shell-only checks; it
does not run Python, compile Blood, or invoke QEMU.

## Exact gated handoff (archived evidence above; current runner blocked)

The former Python self-gating command is retired and not provided as an active
command. Direct invocation of `scripts/gated_acceptance.sh` performs shell-only
containment/override checks and then fails closed (or refuses nested heavy-gate
markers with exit 77). The external mandatory heavy gate
(`coordination/scripts/heavy_job.py`) is Python owned outside this lane; a
Blood/shell replacement is a coordination-owner blocker.

The archived evidence above came from a fresh isolated gated pass of the exact
runtime sources and historical gate input recorded in
`evidence/runtime/input-sha256.txt`; this publication pass did not rerun the
heavy gate. A future boot-owner publication may add a separate
`boot/out/map-guest-v1/` namespace and `boot/expected-sha256sums.map-guest-v1`
only if preserved v3/v2 pins remain unchanged; this overlay does not write them.

## Blockers

- All 15 Python tools/generators/tests/validators were removed and archived
  under ignored
  `.bloodos/work/python-retired/boot-journal-map/boot/map-guest-v1/`; no Blood
  replacements exist. Gated execution, manifest regeneration, static/oracle
  checks, and QEMU status handling are blocked.
- Generated manifests/provenance/pins (`PROVENANCE.json`, `STAGE_MANIFEST.json`,
  `STAGE_SHA256SUMS`, `pins.json`, `provenance/*.sha256`) remain frozen
  historical metadata and are stale relative to the removed Python files and
  updated shell script; they were not hand-rewritten. Owner regeneration
  requires a Blood generator.
- Archived `evidence/runtime/**` and `evidence/static-checks.txt` remain
  historical evidence unchanged; they intentionally retain historical `.py`
  references, hashes, and Python command text.
- `pins.json` and `provenance/inputs.sha256` still pin external Python helpers
  and the external Python mandatory gate outside this lane; those files are not
  owned here and were not removed.
- Generated Blood sources (`tests/early_map/case_*.blood`) retain comments
  naming the retired Python generator; they are Blood source and were kept
  intact.
