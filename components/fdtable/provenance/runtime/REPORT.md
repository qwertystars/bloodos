# resume-fd-ready independent heavy-slot review (2026-12-27)

Owned runtime scope: `.bloodos/work/resume-fd-runtime/` only. No candidate,
tracked file, Git metadata, or external scratch edited. `heavy_job.py` slot
confirmed idle before preflight/run and observed idle after the failed child.

## Verdict

**FAIL at first heavy compiler check; no retry performed.** Candidate unchanged
byte-for-byte before/after (`candidate-before.sha256` == `candidate-after.sha256`
== `candidate-after-correction.sha256`). Exact failure and isolated correction
are preserved here.

## Pre-run review (PASS)

- Reviewed `HANDOFF.md`, `README.md`, `FAILURES.md`, `AGENTS.md`, release
  criteria, `test.sh`, pins/stage scripts, and guard scripts.
- Pinned VFS SHA-256 matches live `components/vfs/vfs.blood`,
  `stage/vfs.blood`, and preserved reviewed input:
  `5705fffdab608e36726a835f4b7dc86cb84ba0bbeb7b5bb095031bfcce99d184`.
- Baseline manifests preserved: reviewed lane 38 entries, reviewed VFS inputs 4
  entries; stage 6 files verified (`manifest=6c876411fbb2`).
- Early regressions independently rerun in an isolated copy (not candidate):
  `review-verify.log` PASS 26/26 checks, including pins/stage/static/compile
  conventions/unused/demo/native trace (16 native tests + 10 demo = 223
  assertions), original 23 fixtures PASS, 7 ownership fixtures PASS, preserved
  earliest baseline 3 PASS/20 FAIL byte-identical, legacy model fails revoked
  shared target, 15-scenario oracle deterministic, 14 negative controls, shell
  syntax, unit tests, portable relocation to `components/fdtable` and a path
  with spaces, privacy/path scans, no clutter.
- `test.sh` safety: path checks reject symlink/traversal/private/external
  overrides; compiled scratch/cache live only in checkout `.bloodos/{tmp,cache}`
  and are trap-cleaned; staged copies use a private scratch `.git` marker and
  never touch repository Git metadata; stripped-PATH clang absence confirmed;
  cheap guards run before compiler. The five no-argument guard scripts rewrite
  in-lane `evidence/` files, but on passing guards output is byte-identical
  (observed candidate hash unchanged after the failed heavy run; the failed run
  still passed all lightweight guards before `blood check`). Review note:
  `test.sh` does not assert the expected 16 discovered VM tests, only the
  command exit status.

## Heavy run (single authorized attempt)

Commands from checkout root, exact artifacts in this directory:

1. `python3 -B coordination/scripts/heavy_job.py preflight` -> rc 0
   (`preflight.log`, MemAvailable 11.16 GiB).
2. `python3 -B coordination/scripts/heavy_job.py run -- bash .bloodos/work/resume-fd-ready/test.sh`
   -> rc 1 (`heavy-run.log`, `heavy-run.rc`).

All lightweight guards passed; then pinned Blood 0.0.23 `check .` returned
`error: 3 definition(s) refused`:

- `fdtable.blood:587` in `FdTable.dup2`: bare tail call `replace_target(...)`
  raises `FdError` + `vfs.VfsError` and needs explicit `?` propagation.
- `fdtable.blood:612` in `FdTable.dup3`: same bare tail call.
- `fdtable_tests.blood:8` in `base_vfs`: bare tail call `vfs.Vfs.new(...)`
  raises `vfs.VfsError` and needs explicit `?` propagation.

All three functions already declared their `fails { ... }` rows; pinned Blood
still requires explicit `expr?` on a failing tail call. This is a new F17-class
shift-left gap: `compile_conventions.py` checked `mut`/`try`/call shapes but did
not reject non-propagated tail calls to local failing functions.

## Isolated correction (no retry)

`isolated-correction/` is a copy of the candidate with exactly three `?`
additions in `fdtable.blood` and `fdtable_tests.blood`
(`correction-source.patch`, labels `a/`/`b/`). In that isolated copy only,
`pins.json` and `stage/` were regenerated and `scripts/verify.py` was run with
scratch under this runtime dir: `isolated-verify.log` PASS 26/26 checks (new
stage manifest `69a33fea8636`; preserved earliest failures/fixtures unchanged).
This is lightweight host-static/model verification only. **No second heavy
gate/compiler/lint/VM/build run was attempted**; post-fix compiler phases and
the remaining deferred checks stay UNKNOWN. Recommended follow-on: apply source
patch, regenerate pins/stage/evidence, add a tail-failure-propagation guard plus
negative control, then request a fresh authorized heavy slot.
