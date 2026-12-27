# HANDOFF — resume-pipe-runtime

Date: 2026-12-27. Owned scope: `.bloodos/work/resume-pipe-runtime/` only.
Candidate `.bloodos/work/resume-pipe-ready/` was read-only and preserved (post-run
source/pin/snapshot/evidence hashes all verified). No Git writes, delegation,
cold/bootstrap/install steps, nested gates, or candidate edits. Sole serial heavy
slot used once; it has been released.

## Result: STOPPED AT EARLIEST FAILURE (heavy `blood check`)

**Status: NOT runtime-ready.** Preflight PASS; lightweight static checks PASS;
heavy run failed at `blood check .` with **14 definitions refused**. The run
stopped before `blood lint`, `blood test --engine vm .`, standalone build/run,
and guest-core binary checks, which remain UNKNOWN.

### Exact commands and outcomes

- Read-only lightweight checks (`evidence/lightweight_readonly.log`, rc=0):
  `preserve_review_inputs.py --check` PASS (baseline=1 audit=1 reviewed_inputs=9),
  `make_pins.py --check` PASS (reviewed=9 lane_sources=5 deps=1 snapshots=4),
  `sync_fixture.py --check` PASS (4), `stage.py --verify-only` PASS (6,
  manifest=f3985b0136fc), `static_check.py` PASS (tests=16 deps=1
  reviewed_pins=9 stage_entries=8), `bash -n test.sh` OK.
- Preflight (`evidence/preflight.log`, rc=0):
  `TMPDIR="$PWD/.bloodos/tmp" python3 -B coordination/scripts/heavy_job.py preflight`
  PASS (MemAvailable 11.36 GiB, admission 9 GiB, reserve 5 GiB, user systemd
  manager available).
- Single heavy run (`evidence/heavy_run.log`, rc=1):
  `TMPDIR="$PWD/.bloodos/tmp" python3 -B coordination/scripts/heavy_job.py run -- bash .bloodos/work/resume-pipe-ready/test.sh`
  - Candidate `test.sh` ran static check first: PASS (`tests=16`).
  - Warm pinned compiler reported `blood 0.0.23 (#304e45c1, store vintage
    #ce5d0f30)`.
  - `blood check .` refused 14 definitions (`demo.run` + 12 test definitions +
    `pipe.handle_referenced_by_live`), rc=1. `set -eu` stopped immediately; no
    lint/test/build/run executed.
  - I used candidate `test.sh` rather than the HANDOFF heredoc because its
    `verify.py` step rewrites files under candidate `evidence/`, which would
    violate "preserve candidate"; candidate HANDOFF/AGENTS explicitly documents
    `test.sh` as equivalent. Read-only lightweight checks were recorded in this
    runtime lane instead.

## Root causes

1. **Reviewed `pipe.blood` never compiled (`type_argument`).**
   New helper `handle_referenced_by_live` (`pipe.blood:204-207`) writes
   `let next = match find_any_handle(p, cur) { .Some(k) => p.handles[k].parent,
   .None => Option.None, }`. Blood 0.0.23 cannot infer the generic `Option`
   type at the bare `Option.None` arm:
   `blood check` at `pipe.blood:207:30` rejects `Option.None` with missing type
   argument/ambiguous type, suggesting call-site type args or value annotation.
   Minimal fix: annotate `let next: Option<ipc.HandleId> = match ...` (same
   expected-type pattern used in `components/scheduler/scheduler.blood`).
   This changes the reviewed `pipe.blood` pin `c7a3da7a...`; candidate's
   "pipe.blood unchanged from reviewed pin" claim cannot survive the fix and
   must be corrected/documented with regenerated pins/stage/evidence.
2. **Original reviewed tests/demo use wrong Blood `mut` call convention
   (`convention_mismatch`).**
   `Pipe.read(mut p: Pipe, actor, handle, mut out: [u8])` is correctly declared
   as a mutating output-array parameter, but all callers pass the array as a
   view. Blood requires `mut <arg>` at the call site (confirmed by
   `components/keyboard/keyboard_tests.blood` `feed_bytes(..., mut out)`).
   Compiler reports one first offender per definition (13 definitions: demo +
   12 tests); reading the sources shows **38 call sites total** needing `mut`
   in the fourth argument: **7 in `demo.blood`** and **31 in
   `pipe_tests.blood`** (including original eleven and two new read-using tests).
   This changes original eleven test blocks, so candidate's "byte-identical
   original eleven prefix" claim must be updated with a dated correction while
   preserving the historical baseline snapshot unchanged.

Static checks passed because they only enforce token/structure/pins, not Blood
call-mut conventions or generic enum inference. No semantic behavior failure is
indicated; source-only convention/type-inference fixes are isolated below.

## Isolated patch and regression (no heavy retry)

- Patched copies: `fix/files/pipe.blood`, `fix/files/demo.blood`,
  `fix/files/pipe_tests.blood`.
- Unified diff: `evidence/fix.patch` (1 line in `pipe.blood`, 7 in `demo.blood`,
  31 in `pipe_tests.blood`; no candidate file modified).
- Regression script: `fix/regression_check.py` -> `evidence/regression_check.txt`
  and `.json` **PASS**. It reproduces the candidate defects (ambiguous
  `Option.None`; 7+31 missing `mut` call sites), verifies the patched copies
  annotate the Option type, mark every `.read` output `mut`, preserve all 16
  test names, and keep candidate source pins unchanged.
- No heavy retry performed. Residual post-fix `blood check`/`lint`/VM/native/
  build/run and subsequent ELF checks are UNKNOWN until an authorized reviewer
  applies the patch in the owning/candidate lane, regenerates pins/stage/
  evidence and reruns the gate. (When applying, update candidate `pins.json`
  lane hashes, `stage/`, `evidence/`, and provenance text; do not rewrite the
  preserved baseline snapshot.)

## test.sh / toolchain / scratch / fail-fast / isolation

- **Fail-fast:** static check ran first and passed; `blood check .` failed and
  `set -eu` terminated before lint/VM/build/run. Heavy gate returned rc=1.
- **Warm-only toolchain:** uses repo-local
  `.bloodos/toolchains/bloodos-toolchain/env.sh` and `v0.0.23/blood`;
  prepends existing `temp-deps/root/usr/lib/llvm-21/bin` only. No cold
  provisioning, bootstrap extraction, network, or installs.
- **Private scratch/isolation:** staged candidate sources into mode-0700
  `.bloodos/tmp/bloodos-pipe-lane-$$/workspace` with scratch `.git` marker;
  DB/cache under `.bloodos/cache/bloodos-pipe-lane-$$`. No writes to real Git
  metadata, tracked files, or candidate lane.
- **Cleanup:** cleanup trap removed scratch/cache on failure; post-run checks
  found no `bloodos-pipe-lane-*` under `.bloodos/tmp` or `.bloodos/cache`, no
  candidate clutter/`__pycache__`, and transient
  `bloodos-heavy-<uid>.scope` is inactive (`evidence/cleanup_check.txt`).
  Candidate post-run pins/snapshots/evidence hashes all match
  (`evidence/post_run_preservation.log`).
- **Safety observation:** `test.sh` matches `components/ipc/test.sh` override
  shape; it validates paths are non-private/symlink/traversal under
  `.bloodos`, then `rm -rf "$WORK" "$CACHE"`. Defaults include `-$$` and are
  safe (our run used defaults); an explicit override pointing at a shared
  `.bloodos/tmp`/cache or another lane's directory could be removed by that
  cleanup, and a preset `BLOOD` env is not path-validated by `test.sh`. Not
  exercised in this run; owner may harden if desired.

## Evidence pointers

- `evidence/preflight.log`
- `evidence/heavy_run.log` (earliest failure, exact compiler diagnostics)
- `evidence/lightweight_readonly.log`
- `evidence/regression_check.txt`, `evidence/regression_check.json`
- `evidence/fix.patch`, `fix/files/`, `fix/regression_check.py`
- `evidence/post_run_preservation.log`
- `evidence/cleanup_check.txt`

## Non-claims

Host/static checks plus one partial warm heavy compiler check only; no passing
Blood check/lint/VM/native/standalone run, no kernel/syscall/signal/concurrency/
QEMU/boot/hardware/security/performance/release evidence. Candidate remains
unpromoted and unmodified.
