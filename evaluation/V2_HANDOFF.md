# v2 current-source evaluation handoff and required owner profile refresh

This document is **evaluation-owned** documentation only. It does not modify
`coordination/` or any other lane. It lists the exact copy list, environment, heavy
gate, and pins required for v2 current-source evaluation.

## Evaluation entry points

- Historical legacy-v1 artifact-only QEMU evaluation (lightweight, default):
  `PYTHONPATH=evaluation python3 -B -m bloodos_eval.cli blood-smoke --artifact-only --out DIR`
  Uses only `evaluation/historical/legacy-v1-manifest.json`; no Blood compiler or
  current-source rebuild; legacy evidence is preserved.
- v2 current-source evaluation (heavy, explicit, fail-closed gate):
  after `python3 -B coordination/scripts/heavy_job.py preflight`,
  `PYTHONPATH=evaluation python3 -B coordination/scripts/heavy_job.py run -- python3 -B -m bloodos_eval.cli blood-smoke --current-source-check --out DIR`
  The evaluation process must already be the verified child of the default
  `bloodos-heavy-<uid>.scope`. If not, it writes a `current_source_v2_gate_required`
  result and returns nonzero; it **never launches a nested scope**.

## v2 pins and warm provisioned toolchain

- v2 artifact pins (`boot/expected-sha256sums` sha256 `101e3b3b…`):
  - `boot-image.elf`: `809ddf3f7e2dc13acb41e4512986f200c2268050e7662275bcabab2345994340`
  - `kernel-payload.elf`: `fa6144fd4a1ea88d5c0f8ccfc8e589a21ccce31b76d389273c83f5d0dc04dc5a`
- Current source/pin anchors observed during handoff:
  - `boot/test.sh`: `e030b13972bdc3a989ba9eda973750328836f67136cad56db10258030a409264`
  - `boot/kernel/memory.blood` == `components/memory/memory.blood`:
    `8ec4dc1f604be66ed940e603aa453ed261751b9b42adafbef9d2ed28fc96e125`
  - `toolchain/patches/blood-freestanding.patch`:
    `c2db3cd77746466da1dc0cbc3ac61bc13a0b77f99e3a80c8f4c6eb1a73c3e8e0`
- Warm provisioned toolchain (already exists; **no cold provisioning by evaluation**):
  `~/.cache/tmp/opencode/bloodos-toolchain/freestanding-toolchain/c2db3cd77746466d-18d244b5a0ae0c4c/`
  - `blood` sha256 `5b1a8e55c8954fa9ff90a10a3bd6ab758d785235d8f31c34a4ea1b9e2cc98749`
  - `std-store/sysroot.k2` sha256 `d61d7221ffbdcd7d137019899f48aa71cc6eff8559faaeb5b0adb3a71d9216dc`
  - stamp pins patch/source tarball (`18d244b5…`)/seed archive (`22bc7b48…`)/
    seed compiler (`94a976ef…`)/compiler (`5b1a8e55…`).
  - External read-only inputs validated from `BLOODOS_TOOLCHAIN`: source tarball,
    seed archive/compiler, temp-deps clang/lld/ld.lld and pinned .debs.
- Provenance drift observed at handoff: live
  `toolchain/scripts/provision_patched_toolchain.sh` sha256
  `a586aeeb3b28970156639e7b68751e7d13ccf4eeba0aa0aa17a37ddc7fadf1a8` differs from
  `boot/evidence/v2-provenance.txt` value `3f7fb5fb…`; evaluation records this drift
  and validates the live script via warm cache/stamp and fixed pins. Owner should
  refresh the v2 provenance/evidence hash if the script change is intentional.

## Worker input copy closure (implemented)

An evaluation worker copies only these relative paths from the repository into an
isolated scratch root and builds/runs the copied `boot/test.sh` there:

- dirs: `boot/kernel`, `boot/tests/negative`, `boot/tests/overflow`,
  `toolchain/boot_emit`, `toolchain/patches`, `toolchain/scripts`,
  `components/memory`
- files: `boot/test.sh`, `boot/expected-sha256sums`, `boot/MEMORY-HANDOFF.md`,
  `boot/README.md`, `toolchain/README.md`, `toolchain/PROVENANCE.md`
- warm provisioned toolchain copied into scratch
  `toolchain/freestanding-toolchain/<key>/`
- external read-only pins validated by hash before/after; isolated `HOME`,
  `TMPDIR`, and `BLOOD_CACHE_DIR` under scratch; copied `boot/out` is published only
  inside scratch, never repository `boot/out`.

The worker runs copied `boot/test.sh` with the verified heavy serial environment so
its `heavy_gate_verified()` skips any nested heavy-job invocation. It then
independently runs sandboxed QEMU checks on the copied-built artifacts: positive at
`-m 64M/96M/128M` → 85, negative 41 → 83, overflow trap → 3, skip-call → 1, hang
bounded timeout, raw ELF64 rejection → 1 + PVH diagnostic. Legacy v1 artifacts,
pins as pass criteria, manifest, and emitter fallback are excluded and checked.

## Handoff evidence produced

`evaluation/results/blood-current-source-v2-check/` was generated as a single
serial verified heavy-job child after `heavy_job.py preflight` passed
(MemAvailable ~12.0 GiB). Result: `current_source_v2_pass` (heavy gate verified,
nested scope launched=false, warm compiler copied/validated, source closure
27 files unchanged, 53/53 boot/test.sh checks, all parsed QEMU outcomes exact,
all 8 independent sandboxed QEMU outcomes exact, rebuilt artifacts match v2 pins
`809ddf3f…`/`fa6144fd…`, legacy substitution checks false, scratch removed).
The v2 provenance script hash drift is recorded in evidence. Historical v1
evidence directories were not modified.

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
   - invoke the evaluation CLI itself as the single heavy child:
     `heavy_job.py run -- {python} -B -m bloodos_eval.cli blood-smoke --current-source-check --out <suite artifact dir>`
     after `heavy_job.py preflight`; no second heavy_job wrap inside evaluation and
     no nested `systemd-run`.
   - copies / preserve paths must include `evaluation`, `boot`, `toolchain`,
     `components/memory`, and `coordination/scripts/heavy_job.py` if the isolated
     suite step invokes the gate itself (the evaluation CLI only verifies an
     already-verified scope).
   - provide read-only warm toolchain inputs via environment (or copy frozen
     toolchain + pinned tarballs/seed/temp-deps into suite scratch):
     `BLOODOS_TOOLCHAIN` pointing to the shared toolchain root with warm
     `freestanding-toolchain/<key>/` and external source/seed/temp-deps; or stage a
     frozen copy and set `BLOODOS_TOOLCHAIN` to its parent. Do not rely on the
     isolated suite `HOME` having the shared `~/.cache/tmp/opencode` toolchain.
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
3. **Pin refresh hook:** if `boot/test.sh`, `boot/expected-sha256sums`, patch, or
   provisioned toolchain pins change, update evaluation v2 constants and this
   handoff before claiming v2 current-source pass; do not substitute legacy v1 pins
   or historical artifacts.
