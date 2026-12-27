# boot/vfs-guest-v1: portable opt-in in-place VFS guest overlay over published VFS and v3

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
> Python tooling (`scripts/*.py`, `tests/*.py`, and the generated
> `staging/scripts/*.py` copies — 27 files) was removed under the
> no-Python-files rule and preserved byte-exact under
> `.bloodos/work/python-retired/vfs-lanes/`. The frozen pinned evidence
> verifier `evidence/attempt4/verify_public_evidence.py` was also removed on
> 2026-12-27 and preserved byte-exact under
> `.bloodos/work/python-retired/frozen/boot/vfs-guest-v1/evidence/attempt4/verify_public_evidence.py`
> plus Git history; no `.py` remains in the lane. Historical manifests and
> provenance (`evidence/attempt4/MANIFEST.sha256`, `PUBLICATION-ANCHORS.json`,
> `PROVENANCE.json`, `provenance/overlay-files.sha256`, and generated staging
> manifests) retain their pre-retirement hashes unchanged and were not
> rewritten. `scripts/run_gated.sh` and its staged copy are fail-closed
> retirement stubs that invoke no interpreter, compiler, or QEMU. Blood
> sources/tests/fixtures/patches and historical evidence payloads remain
> unchanged. All Python script/test/check/runner descriptions in this document
> are historical pre-retirement records; active lane verification is reduced to
> shell-only retirement stubs until Blood-native replacements exist.

This isolated publication candidate packages the tested overlay snapshot and integrates the isolated in-place VFS storage
adaptation, bounded reservation ledger, per-image loader/QEMU geometry derivation,
and guest scenario from the frozen **prior implementation run (attempt 20)** plus
the reviewed reservation/loader-geometry correction into a portable, opt-in package
against the published `components/vfs/` sources and preserved v3 boot artifacts. It
is **additive**: no tracked v3/v2/legacy artifact, pin, `boot/test.sh`,
`boot/README.md`, coordination register, or published component/toolchain source is
modified. It is not auto-applied.

## Status and non-claims (read carefully)

- **Historical prior implementation run recorded; fresh reproduction pending.** The
  frozen attempt-20 gated run (old workspace `[0x02008000,0x0200f000)`, build, host VM
  tests, emit, W^X, disassembly inspection, repeated QEMU 10.2.1 `exit:161` x3 -> guest
  status 80) is retained as **sanitized, genuine prior evidence** under
  `evidence/prior-attempt-20/`. It was an own self-run in a frozen heavy slot; it is
  **not** an independent review or reproduction, and its geometry/runtime results
  are **not transferred** to the modified candidate source.
- **Publication profile: attempt-4 own self-run evidence is carried under
  `evidence/attempt4/` with an integrated byte-identical independent rerun.**
  This publication pass did not run compiler/build/QEMU/heavy work; it records
  the actual own self-run gated PASS (own-run emulator/model evidence, independent
  review pending) and keeps the historical snapshot details below for provenance. Six
  readiness-review corrections plus independent audit fixes are integrated with
  permanent regressions (`tests/test_ready_resume_regressions.py`): PT_LOAD
  identity mapping; guest handoff validation against the six shared fixed v3
  system ranges and the guest image's own payload PT_LOAD segments (bootstrap
  pair/PT_STACK checks included; payload tail ranges are never pinned to the v3
  kernel payload); non-regular staging rejection; alias-free canary-measurable
  runtime status `74..80` (canary minimum `68`; guest failure codes `1..67` and
  safe-fault handler statuses `64..70,72,73` exclude `65..73`) with exact
  coordinate/headroom arithmetic without forcing static bounds into smaller
  measured buckets and derived static headroom (8608 B only when the actual raw
  upper is 7744 B; conservative headroom must remain >=8176 B); strict canonical
  warm-cache symlink/`ld.lld` target checks; and frozen prior-evidence
  directory-symlink/manifest/file-set/non-regular/symlink protection. Exact
  canonical `exit:NN` handling rejects raw `exit:135` as ambiguous status 67
  (handled absent-stack-guard #PF `0x43=67`, guest failure need code 67, or
  bucket-3 pass), even/leading-zero/malformed tokens, signals/timeouts,
  mismatches, extra keys, and QEMU version drift (`10.2.10`/`10.2.1.x`
  rejected); guest metadata placement stays derived per actual ELF image.
  Candidate-only gate pin is reconciled to published gate commit `83c2dc5`
  (`coordination/scripts/heavy_job.py` SHA-256 `239ddf59…`); guest
  `reserved_controls()` now reserves the full payload window via two static
  halves independent of image payload ranges; the deferred runner uses the
  strict tracked emitter raw-`0f05` scan with no local relaxation. The actual attempt-4 own self-run gated PASS and integrated byte-identical independent rerun are recorded under `evidence/attempt4/`; independent review and tracked publication remain **pending**.
- **No booted-OS/kernel/VFS claim.** This is an isolated guest-model experiment.
  It is not a Linux VFS, syscall/wire ABI, persistent filesystem, DAC/kernel
  enforcement, security proof, performance result, hardware result, or release
  artifact. The corrected guest workspace window lies outside the v3 handoff reserved
  ranges and derived QEMU metadata tail page; kernel/allocator integration must still
  reserve and track the metadata tail page and workspace before sharing.
- **Stack arithmetic is reconciled; prior recorded values stay historical.** The
  prior attempt-20 evidence records raw frames+edges `7744 B`
  (`max_reachable_frame=2256 B`, reported max copy loop `1024 B`), available
  `16368 B`, runtime bucket `8192 B`, headroom `8176 B`, and reported static
  headroom `8624 B`; those raw values are **recorded prior self-run figures only**,
  not re-measured here and not transferred to the candidate. Corrected accounting:
  payload-entry usable capacity is `16360 B` (`entry_rsp 0x02004FE8 - low
  0x02001000`), while `16368 B` is the `RSP0` span (`+8 B` entry-to-RSP0 slot).
  The emitted boot trampoline calls `main` directly at `RSP0`, bypassing the
  payload ELF entry stub (`xor ebp; and rsp,-16; call main`). Fixed root overhead
  is only `main`'s `push rbp` (`8 B` from entry RSP) plus the trampoline call return
  (`8 B` from `RSP0`): static footprint is `7752 B` from entry RSP (`7744 + 8`) or
  `7760 B` from `RSP0`/`STACK_TOP` (`7744 + 16`), so static headroom is `8608 B`
  (`16360 - 7752 = 16368 - 7760`); prior `8624 B` overstated it by `16 B`. Runtime
  bucket upper `8192 B` is in `RSP0` coordinate; its payload-entry coordinate is
  `8184 B`, so runtime headroom is `16360 - 8184 = 8176 B = 16368 - 8192 B`. The
  explicit subtraction `16360 - 8192 = 8168 B` mixes coordinates and is understated
  by the `8 B` delta; it is recorded and reconciled, never used as runtime headroom.
  The canary bucket is a `512 B` interval (`7681..8192 B` from `RSP0`), so runtime
  headroom `8176 B` is a conservative lower bound, not an exact measurement.
  Corrected static footprints `7752/7760 B` lie inside measured bucket bounds
  `7681..8192 B`; raw `7744 B` is also numerically inside that bucket but omits
  fixed overhead. Static headroom for an actual candidate is derived from its
  emitted disassembly upper bound (`16368 - (upper + 16)`; 8608 B only for the
  historical raw upper 7744 B) and must remain positive with conservative
  headroom >=8176 B. The frozen prior evidence records max reachable copy loop
  `1024 B`; the deferred per-iteration copy-loop accounting avoids prior
  `movzbl`/outer-constant inflation, but no prior payload ELF is shipped in this
  overlay, so a separate unshipped prior-artifact copy-maximum figure is not
  derivable from shipped overlay evidence and is not claimed here. The candidate has not been emitted
  or measured; no general stack-safety or copy-max claim is made beyond the
  frozen historical `1024 B` record.
- **Strict tracked emitter raw-scan is enforced; no local relaxation.** Prior
  attempt 20 historically applied a local raw-`0f05`-scan relaxation to a staged
  emitter copy (preserved only in frozen prior evidence). The candidate deferred
  runner builds a byte-identical copy of the pinned tracked emitter with the
  strict raw-`0f05` executable-segment scan enabled, logs source hashes
  (`emitter-source-sha256.txt`), forbids a relaxation patch, and still requires
  zero decoded syscalls plus zero raw non-instruction `0f05` offsets, W^X,
  copy/bitmap/guard/stack inspection. The frozen prior payload artifact has zero
  raw `0f05` hits; the candidate is unbuilt. If a future candidate payload build
  contains a raw non-instruction `0f05` byte pair in an executable segment, the
  strict emitter fails closed and an owner decision is required (restructure the
  payload/compiler output or change the pinned emitter contract explicitly; the
  overlay does not weaken the scan).
- **R3 scope — alias-free status band limits.** Accepted runtime status `74..80`
  is reconciled against all guest need/return/catch failure codes (`1..67`), the
  pinned emitter safe-fault PF/GP/NP/DF handler statuses (`64..70,72,73`), and the
  canary measurement minimum (`68`). `check_evidence.py` does **not** dynamically
  parse `#UD` trap-stub `mov edi, imm32` immediates from the emitted payload or
  the pinned compiler `TRAPS` table. Known pinned compiler trap codes (21 `TRAPS`
  rows mapped to `1..21`, special `0xe0`/`0xe1`, and unknown `0xffff`; 8-bit host
  statuses `1..21,96,97,127`) and frozen prior payload trap stubs
  (`1,4,9,224` -> statuses `1,4,9,96`) do not alias `74..80`, and the warm cache
  pins the compiler, so current risk is low. Future compiler/payload changes must
  validate trap-stub immediates against the alias band or record the pinned
  compiler trap-code set in evidence; this remains an owner/evidence follow-up,
  not a claimed parsed check.
- **Live evidence binding (R1) and fixture alignment (R2).**
  `verify_overlay_provenance` re-verifies `provenance/inputs.sha256` (including
  the live published heavy gate `239ddf59…`), `pins.json`, and every live pinned
  input; `results.json` records observed `heavy_gate_pin` (`path`, `sha256`,
  `pinned_sha256`, `matches_pinned_input`) and `pinned_live_inputs_verified`.
  Workspace fixtures include `guest_source_full_window_payload_gap`
  (`OverlapsReserved` under guest full-window controls while v3 exact-segment
  fixture controls accept that gap), and failure-path aliasing rules describe the
  v3-range versus guest-full-payload-window distinction.

## Actual per-image bounds, reservation, and checker invariants

- **Per-image ELF/QEMU geometry (`scripts/geometry.py`).** Derives each image's
  `elf_low`/`elf_high` from its own PT_LOAD `p_paddr`/effective `p_memsz` (QEMU
  `load_elf` zero-fill overlap truncation, fixed 32-byte ELF32 program-header stride)
  and models QEMU 10.2.1 `load_multiboot` plus the option-ROM tail copy:
  `metadata_start = elf_low + align_up(elf_high - elf_low, 4096)`; final page-aligned
  `FW_CFG_KERNEL_SIZE` footprint `[metadata_start, metadata_start + pages*4096)`.
  Pinned v3 boot image and frozen attempt-20 guest both currently derive
  `elf_low=0x00100000`, `elf_high=0x02014000`, `metadata_start=0x02014000`, exact
  filename-dependent tail page `[0x02014000,0x02015000)` for invocation filename
  lengths `<=4089` (`content_end=start+len+7`; length `4090` spills to two pages).
  The old `0x02008000` example in `boot/MEMORY-HANDOFF.md:39` is a stale v2 address,
  not live metadata placement. Candidate ELF geometry for the attempt-4 own self-run artifact is recorded in
  `evidence/attempt4/` (`image fb653ed2…`, metadata tail
  `[0x02014000,0x02015000)`); stale/missing geometry pins, changed extent,
  truncated/malformed ELF, or cross-image drift still fail closed.
- **Reservation ledger (`source/vfs.blood`, `source/guest/vfs.blood`).** Bounded
  `ReservationLedger` (capacity 8; fixed-array/repeat lengths use written-out
  literal `8` required by Blood grammar and static-audited equal to runtime
  `VFS_RESERVATION_CAPACITY=8u64`; `phase_reservations` snapshots the
  post-collision count before rollback so both collision-atomicity and
  rollback-restores-mark assertions are preserved), typed `ReservationError` (`InvalidRange`,
  `Overlap`, `Capacity`, `RollbackMismatch`), atomic `reserve`, transactional
  `rollback_to`, and `WorkspaceSpec.validate_with_ledger` (eight static controls
  first, then ledger collision). `source/guest/main.blood` reserves the derived
  metadata tail page before workspace validation, rejects the actual metadata alias
  and collision/rollback cases (need codes 61..67; total 1..67), and moves the
  workspace to `[0x02020000,0x02027000)` (PT_STACK entries 32..38), disjoint from
  derived metadata `[0x02014000,0x02015000)`, static reserved ranges, absent guards,
  and the slice-header bootstrap pair at `0x02005098` (`HEADER_SLICE_BASE=0x02014000`,
  word offset `0x1800`). Its eight-entry `reserved_controls()` holds the six fixed
  system ranges plus two contiguous halves covering the full payload window
  `[0x00400000,0x00600000)`, independent of image-specific payload PT_LOAD tails
  (those are validated per guest/allowed image against each ELF/handoff); the
  source-control coverage check fails closed if payload controls do not cover the
  whole window. Workspace header is `0x02020000`, cell base `0x02020100`.
- **Fixtures/checkers.** `fixtures/{layout,workspace-cases,failure-paths}.json` and
  `fixtures/MANIFEST.sha256` are generated from pinned v3 ELF geometry, with 32
  workspace cases plus metadata/ledger contracts. `scripts/check_evidence.py`,
  `inspect_generated.py`, `static_tests.py`, and `run_gated.sh` derive guest and v3
  geometry independently per actual image, validate exact metadata/workspace layout,
  require the pre-QEMU `inspect_generated=PASS` stage marker and valid
  `inspection-before-qemu.json` schema/hash/geometry, pin `scripts/geometry.py` in
  staged inputs and required v3 pins, and fail closed on malformed/duplicate pin
  lines or stale inspection output (cleared before inspection, written atomically).
  The gated runner runs pinned QEMU 10.2.1 at `-m 64M/64M/96M/128M`.

## Layout

| Path | Role |
|---|---|
| `source/vfs.blood` | Isolated adapted VFS: `mut v: Vfs` helpers, preserved published signatures/`Vfs.new`, borrowed `*_in_place` API, atomic `Vfs.init_in_place`, bounded `WorkspaceSpec.validate` plus `ReservationLedger`/`ReservationError`/`validate_with_ledger` |
| `source/guest/main.blood` | Freestanding guest scenario (67 unique `need()` controls) using corrected workspace `[0x02020000,0x02027000)`, derived metadata reservation `[0x02014000,0x02015000)`, full-payload-window static controls `[0x00400000,0x00600000)` in two halves, and read-only handoff pair bootstrap at `0x02005098`; canary/pass-bucket encoding retained |
| `source/guest/vfs.blood`, `source/guest/package.blood` | Guest slice-borrow VFS source with reservation ledger and pure package `guest.vfs` (`caps: []`) |
| `source/host/*` | Byte-identical published mirrors of `components/vfs/{vfs_tests.blood,package.blood,blood-lint.json}` |
| `fixtures/*` | Generated workspace/metadata/ledger negative/boundary cases, pinned v3 stack/guard/reserved layout, failure-order/atomicity contract, metadata manifest |
| `patches/vfs-inplace.patch` | Deterministic generated unified diff from pinned published `components/vfs/vfs.blood` to `source/vfs.blood` |
| `scripts/run_gated.sh` | Fail-closed retirement stub; invokes no interpreter, heavy gate, compiler, or QEMU |
| Retired Python tooling | Removed `scripts/*.py` (16), generated `staging/scripts/*.py` (7), and `tests/*.py` (4); preserved under `.bloodos/work/python-retired/vfs-lanes/`. Historical pre-retirement roles: geometry derivation, fixture/patch/negative-fixture generation, disassembly/inspection/evidence verification, warm-cache precondition, staging, provenance/prior-evidence helpers, lightweight runner/static audit, and regression/negative-fixture tests |
| `tests/negative-fixtures/*` | Frozen generated negative mutation fixtures (their Python validators/tests were retired) |
| `staging/` | Pre-retirement generated staging tree with `MANIFEST.sha256`; Blood sources/fixtures/patches remain intact, generated Python script copies retired, and `scripts/run_gated.sh` is a retirement stub. Manifest/provenance still record pre-retirement Python hashes pending a Blood generator |
| `evidence/prior-attempt-20/` | Sanitized frozen attempt-20 logs (20), `results.json`, `disassembly.json`, `inspection-before-qemu.json`, local relaxation patch, `MANIFEST.json` with prior-run/non-claim labels |
| `evidence/static-checks.txt` | Frozen sanitized pre-retirement lightweight transcript |
| `pins.json`, `PROVENANCE.json`, `provenance/` | Frozen pre-retirement generated provenance and preserved v3/v2/owner/input pins |
| Former `evidence/attempt4/verify_public_evidence.py` (retired 2026-12-27) | Removed under the no-Python-files rule and preserved under `.bloodos/work/python-retired/frozen/boot/vfs-guest-v1/evidence/attempt4/` plus Git history; historical `evidence/attempt4/MANIFEST.sha256` retains its pre-retirement hash; not an active command |

## Prior attempt-20 evidence retained (sanitized, not transferred)

`evidence/prior-attempt-20/MANIFEST.json` anchors:

- `check_evidence: PASS`; QEMU 10.2.1 `guest64a/guest64b/guest128 all exit:161`
  (guest status `80`, stack bucket `8192 B`, upper headroom `8176 B`);
- disassembly 95 functions / 81 reachable, `decoded_syscall_instructions=0`,
  max reachable frame `2256 B`, stack upper bound `7744 B`, max reachable copy
  loop `1024 B`, no reachable whole-Vfs copy; raw non-instruction `0f05` hits empty;
- pre-QEMU inspection `PASS`: 292 reachable copy loops max `1024 B`, workspace
  `[0x2008000,0x200f000)` (historical), cell `0x02008100`, header `0x2008000`,
  zero direct bitmap writes, no workspace overlap with actual v3 reserved ranges or
  absent guards, static stack headroom `8624 B`;
- host VM tests `passed=10 failed=0`; host check/lint/guest check/emit check PASS;
- artifact anchors: relaxed staged `boot-emit` `b8b3663b…`, payload
  `1792f288…`, image `72d0b67d…`, disassembly.json `575298a9…`.

Those are frozen prior-run raw figures **for the old source** (`source/guest/main.blood`
historical anchor `2717b5bd…`). They are preserved byte-unchanged and never
re-labelled or transferred to the integrated candidate (`source/guest/main.blood`
candidate anchor `d83f309c…`). The corrected/reconciled accounting enforced by the
fresh checker is `16360 B` usable, `7752/7760 B` static footprints, derived
static headroom (`8608 B` for the historical raw upper 7744 B; conservative floor
`>=8176 B`), explicit `16360 - 8192 = 8168` with `8 B` coordinate delta to
`8176 B` runtime headroom, canary-measurable alias-free status `74..80`, and the
per-image metadata/workspace/ledger invariants above. The historical prior copy
record remains `1024 B`; no prior payload ELF is shipped to re-derive a copy
maximum.

Sanitization replaced frozen scratch paths with `<frozen-lane-stage>` /
`<frozen-lane-scratch>` and home paths with `<home>`; hashes, statuses, and numeric
values are unchanged. Frozen prior-evidence source anchors were kept separately
from candidate source anchors in the historical pre-retirement `overlay_common.py`
(removed; archived under `.bloodos/work/python-retired/vfs-lanes/`); changing
candidate sources historically failed candidate anchors/provenance closed and
historical attempt-20 results cannot certify a modified guest. No active
provenance checker remains.

## Verification status (Python tooling retired; reduced coverage)

The former lightweight verification commands (`gen_fixtures.py`, `stage.py`,
`write_provenance.py`, `run_all.py`, `verify_lightweight.py` and the four
`tests/test_*.py` suites) were removed under the no-Python-files rule and are
preserved under `.bloodos/work/python-retired/vfs-lanes/`. They historically
checked provenance/pins/prior evidence/fixtures/patch/negative fixtures/tracked
staging/static contracts and recorded `evidence/static-checks.txt`; that
transcript is now frozen pre-retirement evidence and is not reproduced by any
active command.

No active lane shell/Blood verification command remains for this lane:
`scripts/run_gated.sh` and its staged copy fail closed with exit 2 and invoke no
interpreter, compiler, or QEMU. Reduced coverage: provenance/generator checks,
fixture regeneration, disassembly/inspection/evidence validation, warm-cache
preflight, staging regeneration, and all lightweight/gated regressions are not
currently runnable until Blood-native replacements exist. Do not treat the
frozen evidence or fail-closed stubs as a fresh pass.

## Retired deferred gated handoff (no active command)

The former deferred gated handoff required an authorized serial heavy slot and
ran `scripts/run_gated.sh`; that runner has been retired to a fail-closed stub
because its Python provenance/staging/geometry/disassembly/inspection/QEMU/
evidence helpers were removed. The historical pre-retirement runner required
the heavy serial env, ran `check_warm_cache.py` (read-only; fails closed exit 2
before staging/log writes if pinned inputs or the warm cache/stamp/compiler/
std-store are missing/invalid; never cold-provisions), verified provenance/prior
anchors/pins, staged the clean 33-file bundle, ran the lightweight suite, then
host check/lint/VM tests, guest check/build, strict byte-identical
tracked-emitter build/emit with no local raw-scan relaxation (source hashes
logged; raw non-instruction `0f05` forbidden), W^X, disassembly/copy/guard
check, pre-QEMU inspection (with `inspect_generated=PASS` marker and atomic
JSON), pinned QEMU 10.2.1 at `-m 64M/64M/96M/128M`, and `check_evidence.py` in
two phases (`--pre-final`, exact final `check_evidence=PASS` marker append, then
full default validation including phase-1 log). Expected historical success:
host VM `passed=10 failed=0`, guest status in `74..80` repeated across all four
runs (never ambiguous raw `exit:135`/status 67, guest failure-code aliases, or
safe-fault handler statuses `64..73`; prior status `80` is historical only),
exact `emitted_wx_static_ok` line, zero decoded syscalls, independently
recomputed disassembly/inspection (copy maximum and static headroom derived
from the actual emitted artifact/candidate upper), `check_evidence: PASS` with
reconciled stack fields, scratch results in
`.bloodos/work/vfs-guest-v1/run/evidence/results.json`. Any first failure stops
the run; do not weaken checks or hand-edit evidence. A fresh pass remains
own-run evidence until independently reviewed. No such pass can currently run
from this lane without a Blood-native replacement.

## Publication and owner follow-ups (outside this lane)

This overlay publishes no `boot/out/vfs-guest-v1/` artifact namespace and no
`boot/expected-sha256sums.vfs-guest-v1`. Boot/docs/coordination owners must index
this additive overlay and regenerate any dependent orchestration profile from a
clean public tree; a separate boot-owner change may publish artifacts only after a
fresh gated pass and independent review. VFS/boot/toolchain owners should decide on
the in-place API/ledger adaptation and strict freestanding disassembly/copy/stack
follow-ups (dynamic/indirect targets remain open at owner lanes). Decision still
needed if the strict pinned emitter raw-`0f05` scan rejects a future candidate
payload build: preserve the strict invariant by restructuring payload/compiler
output, or explicitly revise the pinned emitter contract; the overlay does not
re-enable local scan relaxation. Guest `reserved_controls()` now covers the full
payload window while each image's handoff payload tail remains per-image validated.
Kernel handoff/allocator integration must reserve and track the actual metadata
tail page and corrected workspace before sharing.
