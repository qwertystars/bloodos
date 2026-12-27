# STATUS — team-fd-table

Updated: 2026-12-27. Status: **bounded Blood descriptor/OFD table source
implemented; earliest pre-correction failures preserved and classified;
corrected model passes 23/23 direct regressions, 12 oracle scenarios and
585-sequence bounded sweep; lightweight verification complete; Blood
compiler/VM/native deferred (UNKNOWN).**

- **Owned writes:** `.bloodos/work/team-fd-table/` only in existing checkout.
  Read-only inputs: published `components/vfs/` (`vfs.blood` SHA-256
  `5705fffd…`, plus package/README/AGENTS) and Linux man-pages 6.17/pinned
  kernel excerpts inspected read-only. No compiler/build, QEMU, heavy job/scope,
  devices, external scratch, Git writes, worktrees, or delegation used.
  `tmp/` pinned inside lane and cleaned after runs; no `__pycache__`/binaries.
- **Source:** `fdtable.blood` (pure Blood, fixed `[FdSlot; 16]`/
  `[OfdSlot; 16]` tables, public VFS handle ownership/open/close/info calls,
  generation-qualified `FdId`/`OfdId`, `U64_MAX`→`GenerationExhausted`,
  `dup`/`dup2`/`dup3`/`F_DUPFD`/`F_DUPFD_CLOEXEC`, per-fd `FD_CLOEXEC` with
  Linux `F_SETFD` mask, shared OFD refs/offset, `close` last-ref VFS release,
  `exec` CLOEXEC filter/release-once, `attach` duplicate rejection, structural
  audit). Uncompiled.
- **Earliest failures preserved:** `evidence/earliest_failures.txt` (23
  fixtures on pre-correction baseline model: 3 PASS / 20 FAIL);
  `evidence/pre_correction/fd_model_baseline.py` and
  `evidence/pre_correction/fdtable_baseline.blood`; classified F1–F11 in
  `FAILURES.md` with root cause/assumption/fix/regression evidence.
- **Correction rerun:** `evidence/fixtures.txt` 23 PASS / 0 FAIL;
  `evidence/source-correction.diff` command-generated; `evidence/oracle.json`
  PASS 12 scenarios/193 scenario assertions/585 sweep sequences/1672 steps/830
  expected errors/47326 total assertions; `evidence/lightweight.txt` generated
  by `scripts/verify_lightweight.py` (static check, pins, stage verify, baseline
  earliest-failures equality, fixture determinism, oracle determinism, source
  diff regeneration, 5 unittest contract tests, clean tree).
- **Direct regressions:** `fdtable_tests.blood` 12 uncompiled native tests;
  `fixtures/regressions.json` 23 Python direct fixtures; oracle scenario/sweep
  and `tests/test_oracle.py`; all mapped in `INVARIANTS.md`.
- **Pins/stage:** `pins.json` pins 4 read-only VFS inputs, 17 lane sources, 2
  preserved baseline files; `stage/` holds 5 lane Blood/config files + published
  `vfs.blood` byte-identical with manifest/stage.json.
- **Deferred:** Blood check/lint/VM tests/standalone demo compile/run deferred;
  no compiler invoked. Exact gated handoff commands in `HANDOFF.md`.
- **Non-claims:** host-static/model evidence only; not compiler/VM/native,
  kernel/syscall/ABI, file content/filesystem/devices, multi-process/fork,
  concurrency/thread/SMP, security, Ubuntu compatibility, performance, or
  booted-OS/release evidence.
