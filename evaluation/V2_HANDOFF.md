# v2 archived-source evaluation handoff and required owner profile refresh

This document is **evaluation-owned** documentation only. It does not modify
`coordination/` or any other lane. It lists the exact copy list, environment, heavy
gate, and pins required for v2 current-source evaluation.

## Evaluation entry points (retired Python CLI; migration pending)

The Python evaluation CLI modes below were retired and removed from `evaluation/`
(exact copies preserved outside Git under `.bloodos/work/python-retired/evaluation/`).
They are not active commands; these entry-point contracts remain migration targets for
the Blood evaluation harness.

- Historical legacy-v1 artifact-only QEMU evaluation (lightweight, default) was the
  retired Python `blood-smoke --artifact-only` mode. It used only
  `evaluation/historical/legacy-v1-manifest.json`; no Blood compiler or current-source
  rebuild; legacy evidence is preserved.
- v2 archived-source evaluation (heavy, explicit, fail-closed gate) was the retired
  Python `blood-smoke --current-source-check` mode. It had to run after default heavy
  gate preflight as the verified child of `bloodos-heavy-<uid>.scope`; if not, it
  wrote a `current_source_v2_gate_required` result and returned nonzero, **never
  launching a nested scope**. Tracked source is now v3, so v2 reads only the pinned
  archived v2 snapshot `boot/evidence/v2-source/SHA256SUMS` (SHA-256
  `bc5ec93e59e546adcf2ea72ace4c3cf00b262ef98757e2a07dfc8436468f642e`);
  it never reads tracked v3 source as v2. The v3 tracked-source mode is distinct:
  `--v3-current-source-check` (`V3_HANDOFF.md`).

## v2 pins and warm provisioned toolchain

- v2 artifact pins (`boot/expected-sha256sums` sha256 `101e3b3b…`):
  - `boot-image.elf`: `809ddf3f7e2dc13acb41e4512986f200c2268050e7662275bcabab2345994340`
  - `kernel-payload.elf`: `fa6144fd4a1ea88d5c0f8ccfc8e589a21ccce31b76d389273c83f5d0dc04dc5a`
- Current source/pin anchors observed during handoff:
  - `boot/test.sh`: `d927192713d1bf6e3f256141415802a8bce38f25ced438003eafed782c296dbd`
  - `boot/kernel/memory.blood` == `components/memory/memory.blood`:
    `8ec4dc1f604be66ed940e603aa453ed261751b9b42adafbef9d2ed28fc96e125`
  - `toolchain/patches/blood-freestanding.patch`:
    `c2db3cd77746466da1dc0cbc3ac61bc13a0b77f99e3a80c8f4c6eb1a73c3e8e0`
- Warm provisioned toolchain (already exists; **no cold provisioning by evaluation**):
  `<repo>/.bloodos/toolchains/bloodos-toolchain/freestanding-toolchain/c2db3cd77746466d-18d244b5a0ae0c4c/`
  - `blood` sha256 `5b1a8e55c8954fa9ff90a10a3bd6ab758d785235d8f31c34a4ea1b9e2cc98749`
  - `std-store/sysroot.k2` sha256 `d61d7221ffbdcd7d137019899f48aa71cc6eff8559faaeb5b0adb3a71d9216dc`
  - stamp pins patch/source tarball (`18d244b5…`)/seed archive (`22bc7b48…`)/
    seed compiler (`94a976ef…`)/compiler (`5b1a8e55…`).
  - External read-only inputs validated from `BLOODOS_TOOLCHAIN`: source tarball,
    seed archive/compiler, temp-deps clang/lld/ld.lld and pinned .debs.
- Reconciled provisioner pin: the localized path-only
  `toolchain/scripts/provision_patched_toolchain.sh` revision was
  `1390cca37dc153917307ff4600591386bd0be3ec9a7a142c3023d71139418144`, and the
  completed toolchain-owner path-control tightening revision is
  `899e469592d2f2765794480f9f37fe8f06829635b87a8375a21447ec0c61b3d1`.
  `V2_PROVISION_SCRIPT_EVIDENCE_SHA256` is now refreshed to `899e4695…` (matching
  the live script; historical old evidence anchor `3f7fb5fb…` and prior frozen
  evidence stay unchanged).

## Worker input copy closure (historical Python worker; retired, contract preserved for migration)

The retired Python evaluation worker copied only these relative paths from the
repository into an isolated scratch root and built/ran the copied `boot/test.sh`
there; the migrated Blood harness must preserve this closure:

- restored from pinned archived `boot/evidence/v2-source/` (manifest pin + all
  manifest file hashes verified; symlinks/traversal/mismatch fail closed):
  `boot/test.sh`, `boot/expected-sha256sums`, `boot/kernel/*`,
  `boot/tests/{negative,overflow}/*`, `toolchain/boot_emit/*`,
  `toolchain/patches/blood-freestanding.patch`,
  `toolchain/scripts/provision_patched_toolchain.sh`, v2 docs, and
  `components/memory/memory.blood` copied from archived `boot/kernel/memory.blood`
- current tracked v3 `boot/`/`toolchain/` files are never used as v2 source;
  archive manifest/hashes are checked unchanged before/after.
- warm provisioned toolchain copied into isolated scratch
  `.bloodos/toolchains/bloodos-toolchain/freestanding-toolchain/<key>/`
  under the copied checkout root
  (`BLOODOS_PATCHED_TOOLCHAIN` points at its parent directory)
- external read-only pins validated by hash before/after; isolated `HOME`,
  `TMPDIR`, and `BLOOD_CACHE_DIR` under scratch; copied `boot/out` is published only
  inside scratch, never repository `boot/out`.
- copied `boot/test.sh` receives `BLOODOS_WORKSPACE_ROOT=<isolated copied checkout
  root>` (never `.bloodos` or the outer repo), `BLOODOS_BOOT_WORK=<copied root>/
  .bloodos/tmp/boot-work`, and its isolated copied root contains fresh `.bloodos`
  dirs; `.bloodos/private` is never exposed.

The retired worker ran copied `boot/test.sh` with the verified heavy serial
environment so its `heavy_gate_verified()` skipped any nested heavy-job invocation.
It then independently ran sandboxed QEMU checks on the copied-built artifacts: positive at
`-m 64M/96M/128M` → 85, negative 41 → 83, overflow trap → 3, skip-call → 1, hang
bounded timeout, raw ELF64 rejection → 1 + PVH diagnostic. Legacy v1 artifacts,
pins as pass criteria, manifest, and emitter fallback are excluded and checked.

## Handoff evidence produced

Historical `evaluation/results/blood-current-source-v2-check/` remains frozen
(original 27-file source closure and 53/53 checks). New archived-source evidence is
separate at `evaluation/results/blood-current-source-v2-archived-check/`, generated
as a single serial verified heavy-job child after preflight in the sole heavy slot:
`current_source_v2_pass` (heavy gate verified, nested scope launched=false, warm
compiler copied/validated, pinned archive manifest `bc5ec93e…` and 21 files
verified unchanged, `current_tracked_source_used=false`, 53/53 boot/test.sh checks,
all parsed/independent QEMU exact, rebuilt artifacts match v2 pins `809ddf3f…`/
`fa6144fd…`, legacy substitution false, scratch removed). The restored pinned v2
`boot/test.sh` needed a one-line isolated-scratch compatibility shim for the new
pinned-compiler checkout cache guard (`unset BLOOD_CACHE_DIR; export
XDG_CACHE_HOME="$S/cache"`); archived bytes remain pinned and the shim hash/reason
are recorded in evidence. Two superseded failed-attempt evidence dirs are retained
separately from the pass dir. Historical frozen evidence was not modified.

## Required owner profile refresh (`coordination/`, owned by coordinator — NOT edited here)

1. **Lightweight `evaluation-tests` profile:** keep it artifact-only/lightweight;
   do not run the v2 heavy current-source evaluation inside the default
   `evaluation-unittest` step without a heavy gate. Copy list already includes
   `evaluation`, `boot`, `toolchain`; add `components/memory` (at least
   `components/memory/memory.blood`) to `copies` and `preserve_paths` if a test
   exercises v2 input-closure validation. Keep the explicit gate-refusal test
   lightweight.
2. **Separate v2 current-source heavy profile/suite** (preferred; do not overload
   `boot-milestone-current` blindly):
   - the retired Python evaluation CLI was the single heavy child for this mode
     (migration pending; not an active command): the historical `blood-smoke
     --current-source-check` mode ran under `heavy_job.py run -- ...` after
     `heavy_job.py preflight`; no second heavy_job wrap inside evaluation and no
     nested `systemd-run`.
   - copies / preserve paths must include `evaluation`, `boot`, `toolchain`,
     `components/memory`, and `coordination/scripts/heavy_job.py` if the isolated
     suite step invokes the gate itself (the evaluation CLI only verifies an
     already-verified scope).
   - stage or exposes a validated warm toolchain: set `BLOODOS_WORKSPACE_ROOT` to the
     checkout root or an isolated copied checkout under its `.bloodos` tree (never
     `.bloodos` itself or outside/private/unrelated) and `BLOODOS_TOOLCHAIN` to
     `<resolved checkout anchor>/.bloodos/toolchains/bloodos-toolchain` (warm
     `freestanding-toolchain/<key>/` plus source/seed/temp-deps). The parent checkout's
     local toolchain is valid for an isolated copy under its `.bloodos` tree; outside/
     private/symlink toolchains are rejected. Do not rely on isolated suite `$HOME` or
     host `/tmp`; `.bloodos/private` is never exposed.
   - preserve `BLOODOS_HEAVY_SERIAL=1` and all serial env from `heavy_job.py`
     (`MAKEFLAGS=-j1`, `MFLAGS=-j1`, `CMAKE_BUILD_PARALLEL_LEVEL=1`,
     `CARGO_BUILD_JOBS=1`, `GOMAXPROCS=1`, `BLOODOS_BUILD_JOBS=1`).
   - set timeout sufficient for warm compiler/run but bounded (measured warm
     isolated copied `boot/test.sh` run in the handoff evidence: **34.79s** with
     53/53 checks, plus ~1s sandboxed independent QEMU; recommend a bounded
     profile timeout >= 180s, while evaluation uses `--build-timeout-s` default
     180s; do not enable cold provisioning inside evaluation).
   - preserve generated artifacts (`evidence.json`, `report.md`, copied v2 built
     artifacts, isolated boot/test log, sandboxed QEMU logs) under the suite output
     directory; do not overwrite historical `evaluation/results/blood-*` anchors.
     Output must stay inside `evaluation/` or approved repo-local evaluation scratch:
     use `{repo}/.bloodos/tmp/evaluation/evaluation-v2-current-source` for both
     `BLOODOS_EVAL_OUT` and `--out` (never `{root}/coordination/evidence/...`).
3. **Pin refresh hook:** if `boot/test.sh`, `boot/expected-sha256sums`, patch, or
   provisioned toolchain pins change, update evaluation v2 constants and this
   handoff before claiming v2 current-source pass; do not substitute legacy v1 pins
   or historical artifacts.

## Source pin refresh dependencies (explicit)

Workspace migration to repo-local `.bloodos` changes scratch/toolchain resolution,
validated env propagation, and script anchors only; published v2/legacy artifact pins
are unchanged. `V2_BOOT_TEST_SH_SHA256` and `V2_PROVISION_SCRIPT_EVIDENCE_SHA256` are
refreshed to the completed localized/path-controlled `boot/test.sh` and
`provision_patched_toolchain.sh` hashes. If boot/toolchain sources,
`boot/test.sh`, patch/source tarball, warm compiler, or std-store pins change, refresh
all of: `V2_BOOT_IMAGE_SHA256`, `V2_KERNEL_PAYLOAD_SHA256`,
`V2_EXPECTED_SHA256SUMS_SHA256`, `V2_BOOT_TEST_SH_SHA256`, `V2_MEMORY_SOURCE_SHA256`,
`V2_PATCH_SHA256`, `V2_SOURCE_TARBALL_SHA256`, `V2_SEED_ARCHIVE_SHA256`,
`V2_SEED_COMPILER_SHA256`, `V2_COMPILER_SHA256`, `V2_STD_STORE_SHA256`,
`V2_PROVISIONED_KEY`, `V2_PROVISION_SCRIPT_EVIDENCE_SHA256`,
`V2_ARCHIVE_MANIFEST_SHA256`, plus this handoff's copy/env list. V3 tracked source
has its own pins in `V3_HANDOFF.md`. Do not rewrite frozen `evaluation/results/`; add
new dated heavy-gated evidence, sanitize via the migrated Blood sanitizer (the
retired Python `publicize.py` is not active), and extend freeze documentation.
