# map-guest-v1: opt-in early-map guest fixture overlay (reviewed runtime correction; archived gated evidence; artifacts unpublished)

This tracked, self-contained, public-safe overlay at `boot/map-guest-v1/` carries the
integrated early-map guest validation source, 21 generated case definitions/blobs, the
20-row QEMU fixture manifest plus one offline-only case, the fixture-capable Blood
emitter, independent oracle, clean staging/verification tools, mutation/staging tests,
and a deferred heavy-gate acceptance runner.

It is **opt-in and additive**: no tracked v3 or v2 source, artifact, pin manifest,
`boot/test.sh`, or `boot/out/**` path is modified. The overlay reads published tracked
inputs read-only and stages its clean runtime tree into checkout `.bloodos` task scratch
only when explicitly invoked. It has no private sibling-lane dependency.

## Status and non-claims

- **Archived gated own-check runtime evidence plus independent review.** Sanitized
  outputs from one fresh isolated gated warm reproduction are archived under
  `evidence/runtime/` and bound by SHA-256/bytes in `PROVENANCE.json`: the heavy
  gate exited 0 with `gated_acceptance: 110 passed, 0 failed`, `check_evidence:
  PASS`, 43 exact QEMU 10.2.1 statuses (3 live multiboot controls `exit:85` at
  64M/96M/128M and 20 fixtures x 64M/96M matching the manifest; zero
  `signal:`/`timeout`), and independent static/runtime artifact review reported
  `43 PASS, 0 FAIL`. The publication pass performed lightweight static/host-side
  checks only: no heavy rerun, Blood compile/build, image emit, QEMU, worktree,
  external scratch, or delegation. `evidence/runtime/input-sha256.txt` records the
  historical tested runtime inputs; every non-metadata input except the
  separately pinned historical `coordination/scripts/heavy_job.py` gate/tooling
  input (see dated provenance below) matches this tree byte-for-byte, while
  generated `PROVENANCE.json`/`STAGE_MANIFEST.json`/`STAGE_SHA256SUMS` were
  regenerated after the run to record this evidence and label; their run-time
  hashes are preserved and checked.
- **Dated provenance (2026-12-27): gate/tooling pin separated from archived
  tested-input evidence.** Commit `83c2dc5` hardened
  `coordination/scripts/heavy_job.py` to current SHA-256
  `239ddf593ab035801ef5a55b38eaa0dc67d8bd9315127b19cadaee1565f78ecc`.
  The archived gated QEMU run was executed with the earlier gate SHA-256
  `12e3e17f7ede0911fa9383b73b9646cc19874f1a7bf116f1f19fc42e0cc97f9a`;
  all files under `evidence/runtime/` (including `input-sha256.txt` and
  `results.json`) are preserved byte-for-byte as historical evidence and are
  not rewritten. Current pins (`pins.json`, `provenance/inputs.sha256`,
  `scripts/overlay_common.py`) pin the current gate `239ddf...` and current
  gated runs check it; `scripts/verify_overlay.py` verifies the archived
  `12e3e17...` hash against its explicit historical pin rather than requiring
  current-file equality, while still requiring every other archived tested
  input to match current bytes. `PROVENANCE.json`/`pins.json` record this dated
  separation (`gate_pin_separation`) and all generated manifests were
  regenerated via `scripts/generate_manifests.py --write`; the archived
  `evidence/runtime/README.md` wording predates this correction and remains
  historical with the rest of `evidence/runtime/`. No QEMU/runtime rerun is
  claimed for this publication correction.
- **Warm-only runner.** `scripts/gated_acceptance.sh` runs read-only
  `scripts/check_warm_cache.py` before staging, logs, or work creation: pinned provision
  inputs and an existing verified warm freestanding cache must match the pinned stamp,
  compiler, and std-store hashes under an allowed root/parent `.bloodos` tree, or it
  fails closed with exit 2. Provisioning sees only an isolated runner-scratch symlink
  view of the verified cache, so it never cold-provisions or writes the parent
  toolchain. Root discovery requires `PROJECT.md` and a canonical explicit
  `BLOODOS_WORKSPACE_ROOT` equal to the script's isolated root in Python and shell
  (rejecting relative, symlinked, traversal, missing, non-canonical,
  trailing/duplicate-slash, and nested `.bloodos`/`private` paths plus workspace-root
  escapes); run scratch must be a task subdir under `ROOT/.bloodos/{tmp,work}` (never
  broad `.bloodos/work`, private, symlink, traversal, or external). Heavy gate markers
  without a verified fixed scope refuse nesting (exit 77) before any gate call. Empty
  untracked directories such as `tests/unit/` are ignored and retained; clean file-only
  checkouts exclude empty directories while matching overlay files, manifests, and
  staged trees. Failure logs and provision stderr are sanitized (`<overlay>`,
  `<checkout-scratch>`, `<checkout>`, `<toolchain>`, `<parent-checkout>`, `<home>`).
  Stop at the first failure with exit 1.
- **No artifact namespace published.** No `boot/out/map-guest-v1/` directory or
  `boot/expected-sha256sums.map-guest-v1` file exists. Candidate artifact hashes in
  `evidence/runtime/results.json`/`artifact-sha256.txt` are informational only; a
  separate boot-owner publication decision remains pending.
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
| `tests/early_map/{package,support,case_*.blood}` | Generated 21-case Blood package depending on `../../kernel`; each case calls published `early.fixture_validate(...)` (guarded dedicated-bitmap wrapper over `validate_early_core`) before postchecks |
| `hardening-fixtures/early_map_cases.json` | 21-case JSON contract (21st flagged `qemu_fixture: false`) |
| `hardening-fixtures/early_guest/{21 .bin,manifest.tsv}` | Generated fixed fixture blobs and 20-row QEMU manifest |
| `emitter/{main,package}.blood` | Version-separated fixture-capable Blood emitter (`--early-fixture BLOB`, fixed present-range page masking) |
| `tests/hardening/generate_early_guest_tests.py` | Owning generator for 21 case sources, 21 blobs, and 20-row manifest |
| `tests/hardening/early_guest_fixture_tests.py` | Static fixture/source/emitter/runner validator (21 cases, 20 QEMU fixtures) |
| `tests/hardening/check_early_guest_image.py` | Static ELF32 fixture-image segment/page-table checker |
| `oracle.py` | Independent negative oracle: parses actual blobs, models validation/allocator/present guards, rejects unguarded/absent raw reads, checks unique exits/manifest/sources/live control |
| `scripts/overlay_common.py` | Public-safe pins, checkout/overlay discovery, containment, scratch validation |
| `scripts/qemu_status.py` | Overlay-local signal-safe QEMU status wrapper (host INT/TERM/HUP kills child group and emits `signal:<N>`; `PR_SET_PDEATHSIG` prevents orphaned children) |
| `scripts/qemu_status_regression.py` | Overlay-local wrapper regression including host signals and wrapper SIGKILL |
| `scripts/generate_manifests.py` | Owning generator for `pins.json`, `STAGE_MANIFEST.json`, `STAGE_SHA256SUMS`, `PROVENANCE.json`, `provenance/*.sha256` |
| `workspace.blood` | Workspace membership grouping `kernel`, `emitter`, and `tests/early_map` at their common ancestor |
| `scripts/stage.py` | Clean staging of 58 runtime/source files from tracked/overlay inputs; exact tree, symlink/private refusal, deterministic staged manifest |
| `scripts/verify_overlay.py` | Lightweight self-check suite (public safety, pins, manifests, oracle, clean staging/removal, containment, signal-safe status regression) |
| `scripts/gated_acceptance.sh` | Deferred self-gating warm-only heavy acceptance runner (read-only warm precondition, nested-gate refusal, sanitized logs, v3/v2 read-only checks, static/oracle/staging, checks/builds/emits, QEMU controls) |
| `scripts/check_warm_cache.py` | Read-only warm freestanding cache/pinned-input precondition (no builds/writes; path-safe errors; fails closed exit 2) |
| `scripts/check_evidence.py` | Validates deferred gated-run status tokens/artifacts/inputs, overlay provenance closure, JSON/manifest contract, fixture artifacts/hashes/logs, stale-artifact reuse refusal, and writes own-check `results.json` |
| `tests/test_oracle.py`, `tests/test_staging.py` | Deterministic oracle/mutation/clean-staging/tamper/signal/manifest, workspace-root containment, and clean file-only/empty-dir parity unittests |
| `scripts/run_all.py`, `evidence/static-checks.txt` | Owning lightweight suite and its sanitized generated transcript |
| `evidence/runtime/` | Archived sanitized gated own-check QEMU/emulator evidence, independent review report, exact tested input hashes, and binding/scope note |

## Version separation and manifests

- `pins.json` and `STAGE_MANIFEST.json` pin preserved v3 (`boot/expected-sha256sums.v3`,
  `boot/out/v3/**`, `boot/test.sh`, `boot/kernel/{main,memory,package}.blood`,
  `boot/hardening-fixtures/early_map_cases.json`, `toolchain/boot_emit/**`) and preserved
  v2 (`boot/expected-sha256sums`, `boot/out/**`) separately from the new
  `boot/map-guest-v1/**` entries. `STAGE_MANIFEST.json` is generated by its owning tool,
  lists additive overlay entries only, and records archived gated own-check runtime
  evidence / artifacts unpublished.
- `provenance/overlay-files.sha256`, `provenance/inputs.sha256`, and `PROVENANCE.json`
  are generated by `scripts/generate_manifests.py`; no hand edits. `PROVENANCE.json`
  also binds `evidence/runtime/**` by SHA-256/byte size and records the dated
  2026-12-27 current-gate vs archived-tested-gate pin separation. The gated
  runner checks v3/v2 pins read-only and never writes `boot/out/v3`, `boot/out/`, or
  `boot/expected-sha256sums*`.
- Staged scratch gets its own `MANIFEST.sha256` with `owner=` source paths; the staged
  tree must contain exactly 58 files plus manifest/marker and no symlinks/extra files.

## Fixture, live control, and signal-safe acceptance contract

The 20-row `manifest.tsv` is consumed by the gated runner: 5 accept controls exit `97`;
rejection classes exit `161,163,165,167,169,171,173,175,177,179,183,185,187,189,191`
(each distinct; `181` intentionally not fabricated). The offline-only case stays in
JSON/sources/blobs and static/oracle checks but is absent from QEMU statuses.

The real multiboot control emits the plain live image (no `--early-fixture`) and
requires QEMU exit `85` (`42 -> (42<<1)|1`) at `-m 64M/96M/128M`. Fixture images run
at `-m 64M/96M` with exact expected exits.

All QEMU invocations go through overlay-local `scripts/qemu_status.py`, which emits
`exit:<N>`, `signal:<N>`, or `timeout`; `expect_status` matches only exact `exit:<N>`.
Host `INT/TERM/HUP` delivered to the wrapper kills its child process group and emits
`signal:<N>`; `PR_SET_PDEATHSIG` prevents orphaned children on wrapper SIGKILL. The
published tracked helper and its pins remain unchanged; the runner instead pins and
uses the overlay-local copy, runs `scripts/qemu_status_regression.py`, and traps
`INT/TERM/HUP` for cleanup with distinct signal exit codes, so a terminated process,
host signal, or timeout cannot alias a passing QEMU exit.

## Lightweight commands (publication pass; no heavy rerun)

From checkout root:

```sh
python3 -B boot/map-guest-v1/scripts/generate_manifests.py --write
python3 -B boot/map-guest-v1/scripts/stage.py --stage-dir .bloodos/work/team-map-final/stage
python3 -B boot/map-guest-v1/scripts/stage.py --stage-dir .bloodos/work/team-map-final/stage --clean
python3 -B boot/map-guest-v1/scripts/run_all.py
python3 -B -m unittest discover -s boot/map-guest-v1/tests -p 'test_*.py' -v
```

`scripts/run_all.py` writes `evidence/static-checks.txt` (sanitized by the owning
command) and runs manifest/generator/static/oracle/runner/overlay/staging/mutation/
signal-safe checks. All mutable scratch stays under checkout
`.bloodos/work/team-map-final/` and is removed.

## Exact gated handoff (archived evidence above; rerun only in an authorized serial slot)

Run only in an authorized serial heavy slot from checkout root:

```sh
python3 -B coordination/scripts/heavy_job.py preflight
python3 -B coordination/scripts/heavy_job.py run -- ./boot/map-guest-v1/scripts/gated_acceptance.sh
```

The runner self-gates (direct invocation re-execs through `heavy_job.py`; rejected
heavy markers without a verified fixed scope exit 77), requires a verified warm cache
read-only before creating scratch/logs/work, and writes scratch/artifacts/evidence only
under `.bloodos/work/team-map-final/run/` (`logs/qemu-status.txt`,
`logs/artifact-sha256.txt`, `logs/input-sha256.txt`, `logs/fixture-sha256.txt`,
`logs/provision.log`, `artifacts/boot-image.elf`, `artifacts/kernel-payload.elf`,
`artifacts/boot-emit`, `evidence/results.json`). Logs and failure/provision stderr are
sanitized (`<overlay>`, `<checkout-scratch>`, `<checkout>`, `<toolchain>`,
`<parent-checkout>`, `<home>`). Stop at the first failure and report the exact
log/blocker; do not weaken checks. `check_evidence.py` requires exact overlay provenance closure,
the 21-case/20-QEMU manifest contract and 15 rejection classes, strict exit-only
tokens, all 20 fixture payload/image/log/fixture-sha evidences, and refuses reused
preserved v2/v3 artifacts. Expected on success: 21 cases/20 QEMU fixtures + 1 offline-only,
live `exit:85` x3, 40 fixture statuses matching manifest, signal-safe regression PASS,
and `check_evidence: PASS`. Any gated run is own-check QEMU/emulator evidence only;
independent review is archived in `evidence/runtime/independent-review.txt`, while
artifact publication and booted-OS/hardware claims remain pending.

The archived evidence above came from a fresh isolated gated pass of these exact
runtime sources and the historical gate input recorded in
`evidence/runtime/input-sha256.txt`; this publication pass did not rerun the
heavy gate, and current gate pins are separated as documented in the dated
provenance note above. A future
boot-owner publication may add a separate
`boot/out/map-guest-v1/` namespace and `boot/expected-sha256sums.map-guest-v1` only if
preserved v3/v2 pins remain unchanged; this overlay does not write them.
