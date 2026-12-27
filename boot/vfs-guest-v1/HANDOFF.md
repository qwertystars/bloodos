# Gated handoff — boot/vfs-guest-v1

> **Publication profile note (2026-12-27).** The tested overlay snapshot
> `90de2ea4…` remains the runtime-tested source snapshot; runtime-tested
> source/scripts/tests/fixtures/staging/prior-evidence files stay byte-identical.
> Publication-only updates are listed in `evidence/attempt4/TESTED-SNAPSHOT.json`: 
> docs `README.md`, `STATUS.md`, `HANDOFF.md`, generated `PROVENANCE.json`/
> `provenance/overlay-files.sha256` (overlay hashes refreshed for these docs).
> `PROVENANCE.json` status/runtime/labels/non_claims fields remain historical
> pre-attempt-4 snapshot fields (runtime-tested scripts/tests stay unchanged);
> they are superseded by this publication note and `evidence/attempt4/`. Actual
> attempt-4 own self-run PASS evidence (status 80) and the integrated byte-identical
> independent rerun are under `evidence/attempt4/`; independent review and tracked
> publication remain pending. No private sibling-lane scratch paths are retained.

> **Python retirement note (2026-12-27, complete).** All active tracked lane
> Python tooling (`scripts/*.py`, `tests/*.py`, and generated
> `staging/scripts/*.py` copies — 27 files) was removed and preserved
> byte-exact under `.bloodos/work/python-retired/vfs-lanes/`. The frozen pinned
> evidence verifier `evidence/attempt4/verify_public_evidence.py` was also
> removed on 2026-12-27 and preserved byte-exact under
> `.bloodos/work/python-retired/frozen/boot/vfs-guest-v1/evidence/attempt4/verify_public_evidence.py`
> plus Git history; no `.py` remains in the lane. Historical manifests and
> provenance retain pre-retirement hashes unchanged and were not rewritten.
> `scripts/run_gated.sh` and its staged copy are fail-closed retirement stubs
> invoking no interpreter, compiler, or QEMU. Blood
> sources/tests/fixtures/patches and historical evidence payloads are unchanged.
> All Python script/test/check/runner descriptions below are historical
> pre-retirement records; active verification is reduced to the stubs until
> Blood-native replacements exist.

## What exists now

- Portable opt-in overlay at `boot/vfs-guest-v1/` against published
  `components/vfs/*` and preserved v3 artifacts/pins; no shared file, v3/v2/legacy
  pin, or `boot/test.sh` was edited. Candidate-only heavy-gate pin reconciled to
  published gate `83c2dc5` (`coordination/scripts/heavy_job.py` SHA-256
  `239ddf59…`); `SERIAL_ENV` (`BLOODOS_HEAVY_SERIAL=1`,
  `BLOODOS_BUILD_JOBS=1`) and `run_gated.sh` checks are compatible, and the gate
  strips only DBUS/SYSTEMD hints while the runner pins its own `.bloodos` env.
- Integrated reviewed reservation/loader-geometry source changes: bounded
  `ReservationLedger`/`ReservationError`/`validate_with_ledger` in adapted VFS and
  guest VFS source, corrected guest workspace `[0x02020000,0x02027000)` and derived
  metadata tail `[0x02014000,0x02015000)` with read-only handoff pair bootstrap at
  `0x02005098` (`HEADER_SLICE_BASE=0x02014000`, word offset `0x1800`), 67 unique
  `need()` controls, and `scripts/geometry.py` per-image ELF32/QEMU 10.2.1
  derivation. `source/guest/main.blood` reserves the metadata tail page before
  workspace validation, rejects collision/rollback cases, and its eight-entry
  `reserved_controls()` covers the full payload window `[0x00400000,0x00600000)`
  via two contiguous halves independent of image payload PT_LOAD tails (candidate
  source anchor updated to `d83f309c…`; frozen attempt-20 anchors unchanged).
  Reservation-ledger fixed-array/repeat lengths are written-out literal `8`
  (Blood grammar requires literal array lengths/repeat counts) with runtime
  `VFS_RESERVATION_CAPACITY=8u64` retained and static-audited equal.
- Clean 33-file `staging/` tree with `MANIFEST.sha256` owner/parity provenance;
  overlay host mirrors and staged copies are byte-identical to published owners.
- Sanitized frozen prior attempt-20 evidence in `evidence/prior-attempt-20/`
  unchanged (recorded own self-run raw figures: QEMU `exit:161` x3 -> status 80,
  stack bucket 8192, headroom 8176, available 16368, max frame 2256, stack upper
  7744, max copy loop 1024, static headroom 8624, zero decoded syscalls, zero
  direct bitmap writes, historical workspace `[0x02008000,0x0200f000)`). It is
  **prior-run evidence only**; candidate source anchors are distinct and
  historical results/geometry are **not transferred**; fresh reproduction and
  independent review are pending.
- Reconciled accounting enforced by fresh scripts: payload-entry usable `16360 B`
  (`RSP0` span `16368 B`), boot trampoline calls `main` directly (payload entry
  stub bypassed), static footprints `7752/7760 B`, derived static headroom
  (`8608 B` for the historical raw upper 7744 B; conservative floor `>=8176 B`),
  runtime bucket upper `8192 B` in `RSP0` coordinate / `8184 B` in payload-entry
  coordinate, explicit `16360 - 8192 = 8168 B` mixed-basis value reconciled by
  the `8 B` delta to conservative runtime headroom `8176 B`. Frozen prior copy
  record is `1024 B`; no prior payload ELF is shipped to re-derive a separate
  prior copy-maximum claim; candidate stack/copy maxima remain unbuilt/unknown.
- Per-image checker invariants: `geometry.py` derives each actual v3/guest ELF's
  bounds; `check_evidence.py` validates strict duplicate/malformed pins, required
  v3 pin keys, staged input pins including `scripts/geometry.py`, exact 12/13
  marker order including `inspect_generated`, guest/v3 metadata/workspace/guard
  exclusion, changed extent/truncation/malformed ELF/cross-image drift rejection,
  strict inspection JSON schema/hash/geometry validation, and QEMU
  64M/64M/96M/128M statuses. `inspect_generated.py` clears stale PASS output and
  writes atomically only on success.
- Warm-only refusal helper (`scripts/check_warm_cache.py`), copy/bitmap/guard
  disassembly + inspection checkers, portable evidence validator, negative
  mutation fixtures/tests, permanent geometry/merge regressions, and strict
  byte-identical tracked-emitter build/emit (no local raw-`0f05` scan relaxation;
  `emitter-source-sha256.txt` logged, relaxation patch forbidden, decoded and raw
  `0f05` checks independently verify payload). Frozen prior attempt-20 relaxation
  remains historical only.
- Integrated six readiness-review corrections plus independent audit fixes with
  permanent regressions (`tests/test_ready_resume_regressions.py`, 19 tests,
  including literal Blood array-length/repeat vs runtime-capacity and
  `Option`/`mut` convention checks, reservation post-collision snapshot ordering,
  and workspace-control/ledger capacity literal ties):
  shifted-`PT_LOAD` paddr/vaddr mismatch rejection; guest handoff validation
  against the six shared fixed v3 system ranges and each guest image's own
  payload PT_LOAD ranges (bootstrap pair and PT_STACK absent/present/guard
  validation; source controls fixed-six plus contiguous full-payload-window
  coverage); non-regular staging
  entry rejection; alias-free canary-measurable runtime stack status `74..80`
  (canary minimum `68`; guest failure codes `1..67` and boot safe-fault handler
  statuses `64..70,72,73` exclude `65..73`) with canary frame floor, derived
  static headroom (8608 B only for historical raw upper 7744 B; conservative
  floor `>=8176 B`), and exact coordinate/headroom arithmetic; strict canonical
  warm-cache path/symlink and `ld.lld` target checks; frozen prior-attempt-20
  directory-symlink/manifest hash/file hash/file-set/symlink/non-regular
  verification before provenance writes. Exact canonical `exit:NN`/version
  parsing rejects raw `exit:135` as ambiguous status 67, even/leading-zero/
  malformed tokens, signal/timeout, mismatch, extra keys, and QEMU version drift
  (`10.2.10`/`10.2.1.x` rejected); per-image metadata placement derives from the
  actual guest/v3 ELF images. Unsupported unshipped prior copy-maximum claims
  were removed from docs/comments; frozen prior `1024 B` record and
  candidate-UNKNOWN labels are preserved.
- Re-audit R1/R2/R3 reconciliation: `verify_overlay_provenance` re-verifies
  `provenance/inputs.sha256`, `pins.json`, and every live pinned input (including
  the published heavy gate); `results.json` records observed `heavy_gate_pin`
  (`path`, `sha256`, `pinned_sha256`, `matches_pinned_input`) and
  `pinned_live_inputs_verified`. Workspace fixtures add
  `guest_source_full_window_payload_gap` (`OverlapsReserved` for guest full-window
  controls; v3 exact-segment controls accept the same gap) and failure-path
  aliasing wording distinguishes v3 ranges from the guest full payload window.
  R3 scope is documented precisely: alias-free band `74..80` binds guest
  failure/return codes `1..67`, pinned emitter safe-fault statuses
  `64..70,72,73`, and canary minimum `68`, but does **not** dynamically parse
  `#UD` trap-stub `mov edi, imm32` immediates or the compiler `TRAPS` table;
  known pinned compiler trap statuses (`1..21,96,97,127`) and frozen prior payload
  traps (`1,4,9,224` -> `1,4,9,96`) are disjoint from `74..80`, and future
  compiler/payload changes must validate trap immediates against the alias band
  or record the pinned trap-code set (owner/evidence follow-up).
- Fixed gated first-failure regression: the inert runner test now explicitly
  replaces its subprocess environment so inherited parent `BLOODOS_*` gate
  variables cannot leak into stripped-env subprocess checks; real runner
  `BLOODOS_HEAVY_SERIAL`/`BLOODOS_BUILD_JOBS` enforcement is unchanged. A
  permanent environment-inheritance/replacement regression verifies both
  stripped-subprocess leakage refusal and default helper inheritance, and
  lightweight suites pass in normal and synthetic gate-variable parent
  environments.
- Historically regenerated fixtures/patch/negative fixtures/staging/provenance/
  static checks via the now-retired owning Python commands; both removed
  lightweight suites (`run_all.py`, `verify_lightweight.py`) passed before
  retirement; `static-checks.txt` is frozen pre-retirement evidence with
  normalized unittest timing; frozen attempt-20 files byte-unchanged. Gate
  identity/compatibility and live acceptance evidence are historical.

## Attempt-4 own self-run PASS recorded; gated rerun retired pending Blood replacement

The former deferred gated runner command block and the Python helpers it
invoked (`check_warm_cache.py`, `write_provenance.py`, `check_prior_evidence.py`,
`stage.py`, `run_all.py`, `check_disassembly.py`, `inspect_generated.py`,
`check_evidence.py`, plus external W^X/QEMU wrappers) were retired under the
no-Python-files rule. `scripts/run_gated.sh` now fails closed (exit 2) and
invokes no interpreter, compiler, or QEMU. The historical pre-retirement
order/controls inside that runner are:

1. `check_warm_cache.py --print-env` read-only first. Missing/corrupt/symlink or
   unpinned compile inputs/cache fail closed exit 2 **before** scratch/staging/log
   writes; no cold provisioning is invoked.
2. `write_provenance.py --check`, `check_prior_evidence.py`, symlink/containment
   checks on `.bloodos/work/vfs-guest-v1/run`.
3. Pins via `sha256sum -c source/published-vfs.sha256` and
   `source/v3-pins.sha256`; clean `stage.py --stage-dir` of 33 files; input hashes
   from staged byte-verified copies including `scripts/geometry.py`; lightweight
   `run_all.py`.
4. Host `check`/`lint`/`test --engine vm` against adapted in-place VFS with
   byte-identical published host tests; expect `passed=10 failed=0`.
5. Guest `check`/freestanding build (`guest.vfs.main`), strict byte-identical
   tracked-emitter build from a scratch copy (no local raw-`0f05` relaxation;
   `emitter-source-sha256.txt` records main/package hashes; strict raw scan stays
   enabled), emit image, `check_emitted_wx.py`, `check_disassembly.py` (decoded
   syscalls 0, raw non-instruction `0f05` offsets forbidden, frame <=4096, stack
   sum <=8192, copy loop <=4096, no whole-Vfs reachable copy,
   hazards/cyclic/indirect fail-closed), `inspect_generated.py`
   (per-image guest/v3 geometry, workspace/metadata/guard exclusion, copy/bitmap/
   header checks, reconciled static headroom; writes atomic
   `inspection-before-qemu.json`), then `inspect_generated=PASS` stage marker.
6. Pinned QEMU 10.2.1 `-m 64M`, `64M`, `96M`, `128M` via published
   `qemu_status.py`; require identical status in `74..80`, bucket <=8192,
   alias-free from guest failure codes `1..67` and boot safe-fault handler
   statuses `64..73`, no ambiguous raw `exit:135`/status 67, headroom >=8176.
   Attempt-4 own self-run measured status 80; historical attempt-20 is not
   transferred and any future build must remeasure under a fresh heavy slot.
7. `check_evidence.py` runs twice: `--pre-final` validates everything before the
   final marker exists and writes `results.json`; runner appends exact
   `check_evidence=PASS`; full default validation then requires the complete
   13-marker order (12 pre-final stages + final), phase-1 PASS log, exact
   pinned/source/provenance and host/W^X/build logs, strict emitter source-hash/
   no-relaxation/raw-zero checks, independent ELF disassembly and inspection
   recomputation, derived guest/v3 geometry bounds and metadata tail, shared
   fixed-six/payload-specific/full-window-source-control handoff validation,
   corrected stack
   arithmetic (`16360-8192=8168` explicit/reconciled to `8176`; static headroom
   derived from actual candidate upper with conservative floor), workspace/
   reservation exclusions, and QEMU statuses. Logs sanitized.

Expected scratch outputs under `.bloodos/work/vfs-guest-v1/run/`:
`artifacts/{guest-vfs-payload.elf,guest-vfs-image.elf,boot-emit,disassembly.json,
inspection-before-qemu.json}`, `evidence/{results.json,logs/*}`. Transient
stage/cache/tmp/db/build dirs are removed on exit. Stop at first failure and fix
only this overlay's source/scripts at the exact cause; do not weaken checks or
hand-edit generated evidence/artifacts. Any pass is own self-run evidence, not
independent review or booted-OS/kernel/persistence/security/hardware proof.

## Downstream owners (outside this lane)

- Boot/docs owners: index this additive opt-in overlay and keep v3/v2/legacy pins
  untouched; regenerate any orchestration profile from a clean public tree.
- Coordination owners: register only after review; no artifact namespace
  (`boot/out/vfs-guest-v1/`) or pin (`boot/expected-sha256sums.vfs-guest-v1`) is
  published here.
- VFS/boot/toolchain owners: review in-place API/ledger patch and candidate
  geometry; if a future candidate build fails the strict pinned emitter raw-`0f05`
  scan, decide between restructuring payload/compiler output or an explicit
  pinned-emitter contract change (no local relaxation is enabled in the overlay);
  open dynamic/indirect disassembly and general stack-safety items remain at their
  owner lanes.
- Kernel handoff/allocator owners: reserve/track the actual derived metadata tail
  page and corrected workspace `[0x02020000,0x02027000)` outside v3 handoff ranges
  in the real allocator/handoff before sharing.
