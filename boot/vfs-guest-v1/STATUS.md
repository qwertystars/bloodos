# STATUS — boot/vfs-guest-v1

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
> Python tooling (`scripts/*.py`, `tests/*.py`, generated
> `staging/scripts/*.py` — 27 files) was removed and preserved byte-exact under
> `.bloodos/work/python-retired/vfs-lanes/`. The frozen pinned evidence verifier
> `evidence/attempt4/verify_public_evidence.py` was also removed on 2026-12-27
> and preserved byte-exact under
> `.bloodos/work/python-retired/frozen/boot/vfs-guest-v1/evidence/attempt4/verify_public_evidence.py`
> plus Git history; no `.py` remains in the lane. Historical manifests and
> provenance retain pre-retirement hashes unchanged and were not rewritten.
> `scripts/run_gated.sh` and its staged copy are fail-closed retirement stubs
> that invoke no interpreter, compiler, or QEMU. Blood
> sources/tests/fixtures/patches and historical evidence payloads are unchanged.
> Historical `.py`/script/test references below describe pre-retirement work;
> active verification is reduced to the stubs until Blood-native replacements
> exist.

Updated: 2026-12-27 (Python tooling retired; publication profile: attempt-4 own
self-run PASS carried under evidence/attempt4 with integrated byte-identical
independent rerun; geometry/reservation integration, readiness/audit
corrections and strict emitter controls retained as historical evidence;
independent review and tracked publication pending)

Scope: isolated publication candidate for `boot/vfs-guest-v1`; overlay runtime
scratch is `.bloodos/work/vfs-guest-v1/`. This publication-profile pass did not
run a compiler/Blood check, build, emit, QEMU, heavy job/scope, external scratch,
Git write, worktree, or delegation; the attempt-4 own self-run and independent
rerun evidence are carried under `evidence/attempt4/`. Preserved v3/v2/legacy sources, artifacts, pins, and `boot/test.sh` are
read-only and byte-unchanged; frozen attempt-20 evidence is byte-unchanged.

## Completed

- [x] Retired all 27 active lane Python files (`scripts/*.py`, `tests/*.py`,
      generated `staging/scripts/*.py`) after byte-exact preservation under
      `.bloodos/work/python-retired/vfs-lanes/`, then retired the final frozen
      pinned `evidence/attempt4/verify_public_evidence.py` on 2026-12-27 after
      byte-exact preservation under
      `.bloodos/work/python-retired/frozen/boot/vfs-guest-v1/evidence/attempt4/`;
      no `.py` remains in the lane; historical manifests/provenance retain
      pre-retirement hashes unchanged; converted `scripts/run_gated.sh` and its
      staged copy to fail-closed shell stubs invoking no
      interpreter/compiler/QEMU; reduced verification coverage documented in
      README/HANDOFF.
- [x] Read `PROJECT.md`, required guides/orchestration §0, published VFS/v3
      contracts/pins, the portable integration handoff, and the completed reviewed
      geometry-fix handoff/patch/fixtures/tests.
- [x] Reconciled reviewed geometry-fix source changes with the portable overlay:
      integrated `ReservationLedger`/`ReservationError`/`validate_with_ledger` in
      `source/vfs.blood` + `source/guest/vfs.blood`, corrected guest workspace
      `[0x02020000,0x02027000)` / metadata tail `[0x02014000,0x02015000)` / bootstrap
      pair `0x02005098` / `HEADER_SLICE_BASE=0x02014000` (67 `need()` controls),
      added `scripts/geometry.py`, per-image ELF32/QEMU 10.2.1 metadata derivation,
      and fail-closed checker updates. Preserved portable provenance/warm/stack/
      direct-main/staging features and did not transfer historical runtime claims.
- [x] Preserved earliest conflicts/causes: stale `boot/MEMORY-HANDOFF.md:39`
      `0x02008000` v2 example, fixed runtime write chain
      `main` `fill_canary:1103`/`write_slice_header:1082`/`phase_workspace:1033`,
      review-corrected `inspect_generated.py:287` KeyError, and loader runtime
      defects D1–D4 (missing `geometry.sha`, missing filename-branch
      `metadata_tail_page`, unpinned `geometry.py`, absent inspection stage/output
      validation). Evidence retained in the integration lane.
- [x] Integrated reviewed checker/pose controls: strict duplicate/malformed pin
      parsing, required v3 pin keys, staged input pin presence/hash including
      `scripts/geometry.py`, exact 12/13-marker stage order with
      `inspect_generated`, changed extent/truncated/unaligned/malformed ELF
      rejection, cross-image geometry drift rejection, malformed/stale inspection
      output rejection, stale PASS clearing and atomic write, and QEMU
      64M/64M/96M/128M status validation.
- [x] Updated permanent negative controls in
      `tests/test_geometry_integration.py` (per-image bounds, filename 4089/4090
      boundary, changed extent/malformed ELF, missing/stale pins, stage markers,
      malformed inspection, earliest failures/frozen boundary) plus updated
      `tests/test_overlay.py`, `tests/test_merge_regressions.py`, and generated
      negative fixtures for new metadata/ledger/workspace invariants.
- [x] Preserved frozen `evidence/prior-attempt-20/` byte-unchanged (24 manifest
      files, MANIFEST digest `7d15a04b…`). Separated historical attempt-20 source
      anchors from candidate anchors in `overlay_common.py`,
      `check_prior_evidence.py`, and `write_provenance.py`; a modified candidate
      fails anchors/provenance closed and historical attempt-20 results/geometry
      are never transferred.
- [x] Regenerated all generated outputs via owning commands only:
      `gen_fixtures.py`, `make_patch.py`, `gen_negative_fixtures.py`, `stage.py`
      (33 staged files + manifest), `write_provenance.py --write`, `run_all.py`
      (`evidence/static-checks.txt`). No generated file was hand-edited.
- [x] Integrated six readiness-review corrections plus independent audit fixes
      with permanent regressions and owner regeneration: pre-QEMU `PT_LOAD`
      `p_paddr == p_vaddr` identity check; guest handoff validation against the
      six shared fixed v3 system ranges and the guest image's own payload
      PT_LOAD ranges with bootstrap-pair/PT_STACK checks (source controls
      fixed-six plus payload-window; payload tail never pinned to v3 kernel
      payload); staging rejection of FIFO/socket/device non-regular entries;
      alias-free canary-measurable runtime stack status `74..80` (canary minimum
      `68`; guest failure codes `1..67` and boot safe-fault handler statuses
      `64..70,72,73` exclude `65..73`) with exact coordinate/headroom
      arithmetic, canary frame floor, derived static headroom (8608 B only for
      historical raw upper 7744 B; conservative floor `>=8176 B`), and
      conservative static check without forcing the static upper bound into
      smaller measured buckets; strict canonical warm-cache path/symlink and
      `ld.lld` target checks; and frozen prior-attempt-20 directory-symlink,
      manifest hash, per-file hash, exact file-set, non-regular, and symlink
      verification before provenance write/check. Exact canonical `exit:NN`
      token parsing rejects raw `exit:135` as ambiguous status 67,
      even/leading-zero/ambiguous tokens, signals/timeouts, run mismatch, extra
      keys, and QEMU version drift (`10.2.10`/`10.2.1.x` rejected); per-image
      guest metadata placement remains derived from each actual ELF. Unsupported
      unshipped prior copy-maximum claims were removed from docs/comments;
      frozen prior `1024 B` record and candidate-UNKNOWN labels preserved.
- [x] Added/extended `tests/test_ready_resume_regressions.py` (19 tests;
      39 lightweight tests total)
      covering shifted paddr, tampered handoff/PT_STACK/bootstrap pair,
      payload-specific handoff/full-window controls, non-regular staging, all
      guest failure/safe-fault status aliases and canary bounds, derived
      inspection static headroom, exact exit/version tokens, image-specific
      metadata placement, strict emitter raw-scan invariants, live gate-pin/
      provenance drift binding, workspace fixture payload-gap alignment,
      subprocess environment inheritance/replacement, warm-cache path symlinks
      and wrong `ld.lld` target, frozen historical re-bless/directory-symlink/
      non-regular refusal, docs copy/status reconciliation, and inert runner
      refusals.
- [x] Reconciled gated first-failure test-environment bug: inert runner test
      subprocesses use explicit environment replacement so inherited parent
      `BLOODOS_*` gate variables cannot leak into stripped-env checks while real
      runner serial-scope enforcement remains unchanged; permanent environment
      inheritance/replacement regression added and lightweight verified under
      both normal and synthetic parent gate-variable environments. First
      failed-slot evidence preserved unchanged under
      `<lane-scratch>/first-failure/` and prior run scratch.
- [x] Re-audit R1/R2/R3: `verify_overlay_provenance` re-verifies overlay
      `inputs.sha256`/`pins.json`/every live pinned input and `results.json`
      records observed `heavy_gate_pin` + `pinned_live_inputs_verified`;
      workspace fixtures add `guest_source_full_window_payload_gap` and correct
      failure-path aliasing wording; R3 scope documented precisely (alias-free
      band binds guest need/return/catch codes `1..67`, pinned emitter safe-fault
      statuses `64..70,72,73`, canary minimum `68`; `#UD` trap-stub immediates/
      compiler `TRAPS` table are not dynamically parsed; known pinned compiler
      trap statuses `1..21,96,97,127` and prior payload traps `1,4,9,224` stay
      outside `74..80`; future compiler/payload changes require trap-code alias
      validation or recorded pinned trap set).
- [x] Reconciled candidate-only heavy-gate pin to published gate commit
      `83c2dc5` (`coordination/scripts/heavy_job.py` SHA-256 `239ddf59…`) via
      `overlay_common.py` owning pin and `write_provenance.py --write`; verified
      `SERIAL_ENV` (`BLOODOS_HEAVY_SERIAL=1`, `BLOODOS_BUILD_JOBS=1`) and
      DBUS/SYSTEMD/XDG env compatibility with `run_gated.sh` without running the
      gate or repinning shared/evolving files.
- [x] Corrected guest `reserved_controls()` to cover the full payload window
      `[0x00400000,0x00600000)` via two contiguous halves (candidate source anchor
      `d83f309c…`, frozen historical anchors/evidence unchanged); checker now
      requires full-window source-control coverage; per-image guest payload tail
      handoff ranges remain validated against each image's own PT_LOADs.
- [x] Removed local staged emitter raw-`0f05`-scan relaxation from the deferred
      runner and evidence gate: builds use byte-identical pinned tracked emitter
      source with strict scan enabled, log `emitter-source-sha256.txt`, forbid a
      relaxation patch, and require zero raw non-instruction `0f05` offsets.
      Frozen prior attempt-20 relaxation evidence remains historical only;
      if a future candidate build fails the strict scan, owner decision is
      documented (no weakening/local bypass enabled).
- [x] Diagnosed attempt-3 guest status 63 as the `phase_reservations` need-63
      ordering regression using the preserved attempt-3 run plus the independent
      `review-lane/shift-left` oracle (post-collision count was compared
      after rollback); captured `after_static_collision = ledger.count` before
      rollback while preserving both collision-count and rollback-mark assertions,
      added permanent ordering and workspace-control/ledger-capacity regressions,
      confirmed all 67 checks/phases via the oracle, regenerated via owners, and
      reran lightweight verification in normal and synthetic environments. No new
      heavy attempt/preflight, compiler, QEMU, Git write, or delegation; attempt-3
      failure evidence preserved unchanged.
- [x] Corrected Blood grammar-defective nonliteral reservation-ledger
      array-length/repeat expressions in `source/vfs.blood`,
      `source/guest/vfs.blood`, and `source/guest/main.blood` to written-out
      literal `8` while retaining runtime `VFS_RESERVATION_CAPACITY=8u64` and
      runtime bounds checks; added permanent literal-array/capacity, bare
      `Option` and `let mut` convention regressions in
      `tests/test_ready_resume_regressions.py` and `scripts/static_tests.py`;
      regenerated patch/anchors/fixtures/provenance/staging via owners (candidate
      source anchor `d83f309c…`; frozen attempt-20 evidence unchanged) and
      reran lightweight verification in normal and synthetic parent environments
      (`BLOODOS_HEAVY_SERIAL=1 BLOODOS_BUILD_JOBS=1`). Second failed gated
      attempt (`host_check` array-length syntax error) evidence remains
      preserved unchanged in scratch; no compiler/preflight/heavy retry here.
- [x] Ran live checkout lightweight owner regeneration/acceptance in normal and
      synthetic parent environments: `run_all.py` and `verify_lightweight.py`
      rc=0 (39/39 unit tests, static audit PASS, staging/provenance/fixture/
      patch checks PASS; deterministic `evidence/static-checks.txt` with
      normalized unittest timing); gate identity/compatibility and live/re-audit
      logs in `<lane-scratch>/evidence/`.

## Deferred / pending (not claimed)

- Attempt-4 own self-run gated PASS (warm-only heavy gate, 39/39 lightweight
  checks, guest status 80) is recorded under `evidence/attempt4/`; the
  independent rerun under the preserved audit bundle produced 32 byte-identical
  runtime files and is integrated with sanitized provenance. Independent review
  and tracked publication remain pending.
- Independent review, any artifact namespace publication, and a decision if a
  future candidate payload build is rejected by the strict pinned emitter
  raw-`0f05` scan (restructure payload/compiler output or explicitly revise the
  pinned emitter contract; no local relaxation is enabled) remain pending at
  owners.
- Attempt-4 own self-run ELF geometry and runtime stack status are recorded in
  `evidence/attempt4/` (`elf_low=0x100000`, `elf_high=0x2014000`, metadata tail
  `[0x02014000,0x02015000)`, guest status 80); these are own-run emulator/model
  observations with independent review pending, not a prediction for a new build.
- Kernel handoff/allocator integration must still reserve/track the actual metadata
  tail page and corrected workspace in the real allocator/handoff.
- No booted-OS, kernel/VFS enforcement, persistence, DAC/security, performance,
  hardware, or release claim is made; stack figures are recorded prior-run bounds
  plus checker invariants only, not general stack-safety proof.
