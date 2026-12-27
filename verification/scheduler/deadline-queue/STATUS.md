# verification/scheduler/deadline-queue STATUS

Date: 2026-12-27. State: **historical lightweight host static/Python-model and
inert-mock guard regressions PASS (9 tests), historical hardened runtime binding
verifier PASS `333 checks / 0 failures` with 95/95 mutated identity controls fail
closed, and sanitized warm runtime run2 evidence bound with exact sources/runner;
frozen scheduler failure and runtime run1 cache 0775 failure preserved and
classified; later guard changes and model-only exhaustion distinguished. Under
the Python-retirement requirement the former Python model/prototype/verifier/
importer/unittest owners were removed from the public tree; frozen evidence and
manifests remain, active shell-only checks are in `scripts/check_preserved.sh`,
and full model/binding/integration reproduction is reduced coverage pending
Blood-native replacements.**

## Completed

- [x] Reviewed `team-clock-runtime` and `team-clock-cache-review` against
      published `1478fe0`, pinned production `components/scheduler/` baseline,
      and pinned Blood 0.0.23 cache-selection sources.
- [x] Derived directory ownership/mode/containment/fallback invariants:
      owner-euid real directories opened no-follow, no group/other write
      (`mode & 022 == 0`), read-write needs write/search, path absolute without
      dot/control/padding, fallback warns and exits success; lane scratch uses
      stricter exact `0700` on the root plus eleven subdirectories.
- [x] Reproduced the run1 `0775` intermediate-cache rejection and external
      fallback with the inert local mock only; verified `0o755` compiler
      acceptance versus stricter `0700` scratch policy.
- [x] Integrated privacy-safe portable guards (`scripts/cache_guard.sh`,
      `scripts/prepare_scratch.sh`, `scripts/mock_blood.sh`) and historical
      regressions (former retired `tests/test_cache_guards.py`, initial 8 tests;
      now frozen 9 after binding hardening) with no gate weakening, no
      compiler/build/VM/QEMU/heavy scope/Git write in this lane. Active shell
      smoke checks are in `scripts/check_preserved.sh`.
- [x] Historically reviewed and integrated publish-review binding hardening in
      former `scripts/verify_runtime_evidence.py` (now retired/removed): it
      recomputed the stage manifest from the 12 `stage_files`, pinned exact
      stage/package/run/runner file sets, checked all 7 integrated guard
      hashes/bytes, checked exact run1/run2 semantic logs and standalone
      ELF/demo identity, and pinned binding classification/distinction fields.
      Closed all 60 binding controls missed by the prior verifier (95/95 mutated
      controls failed closed; clean `333 checks / 0 failures`); frozen logs
      retained. Full binding verification is reduced coverage until Blood-native
      replacement.
- [x] Imported sanitized run1/run2 evidence (`evidence/runtime-run1/`,
      `evidence/runtime-run2/`, `evidence/runtime-runner/`) and generated
      frozen `evidence/runtime-binding.json`: run2 bound to stage manifest
      `09e7cdfe…ccbf`, exact 12 stage source hashes, corrected runner
      `0feb7b05…80594`/prepare `2d9412e7…8d68b`; run1 pre-correction runner
      `92e78a3f…8df0f`; review staged later fixes `1f1acdd1…4f7a7`/
      `ee94fbe8…102ec` and integrated portable guards distinguished as
      static/inert-mock only, not compiled or run in run2. Frozen binding ledger
      retains historical hashes of retired Python paths; do not hand-edit.
- [x] Preserved and classified earliest failures:
  - frozen scheduler `tick` broad `due_count` false `CounterOverflow` on
    generic due deadline at injected `next_order = u64::MAX` (over-broad FIFO
    order prevalidation; model-only injected near-max; fixed `due_wake_count`).
  - runtime run1 nested `mkdir -m 0700` under umask 002 left intermediate cache
    `0775`; compiler rejected group/other write and fell back while steps
    exited 0 (harness scratch-isolation defect, not Blood source defect).
- [x] Historically regenerated owned outputs only through then-owning generators
      (now retired/removed): former `make_snapshot.py` (frozen manifest/pins, 50
      pinned files), former `checks.py` (frozen model evidence `202 checks / 0
      failures`), former `import_runtime_evidence.py` (frozen sanitized runtime
      evidence/binding; historical run1/run2/runner bytes preserved), former
      `verify_integration.py` (frozen integration summary), former
      `verify_runtime_evidence.py` (frozen hardened binding audit `333 checks / 0
      failures`). Frozen outputs are not hand-edited.
- [x] Historically reran clean lightweight checks (snapshot/privacy/pins, model
      checks, runtime binding verifier, 9 guard regressions, 95 mutated identity
      controls); frozen evidence retained. Current active shell-only check:
      `scripts/check_preserved.sh` (no active Python; reduced coverage for
      retired model/binding/integration suites).

## Evidence pointers

- `evidence/results.json`, `evidence/lightweight.txt`: model checks 202/0.
- `evidence/integration.json`, `evidence/integration.txt`: lightweight
  integration PASS with test list/hashes (9 guard regressions, binding verifier
  333/0).
- `evidence/runtime-binding.json`, `evidence/runtime-run2/` (14 files),
  `evidence/runtime-run1/` (14 files), `evidence/runtime-runner/` (3 files):
  sanitized imported evidence and exact provenance/runner/source binding;
  historical runtime evidence bytes preserved. Full 95-control before/after
  evidence and independent binding/earliest-failure checks are in the separate
  binding-fix lane evidence, not generated package evidence.
- `snapshot/MANIFEST.sha256`, `pins.json`: frozen 50-file manifest/pins
  generated historically by retired `prototype/make_snapshot.py`; manifest
  retains hashes of retired `.py` paths. Active shell check verifies remaining
  non-Python entries and guard smoke behavior.

## Scope distinctions

- **Compiled Blood VM (run2, separate warm runtime lane):** 22/22 native tests
  passed (12 scheduler + 10 clock, exact/unique identities), including
  reachable deadline-queue capacity exhaustion and atomic tick retry. Not
  kernel/guest evidence; not rerun in this integration lane.
- **Standalone direct-x64 (run2):** static ELF64 demo exit 0, SHA-256
  `762f714c…c368`, no dynamic section, no writable LOAD, no foreign libc
  strings. Distinguish from model/static results.
- **Model-only exhaustion:** near-`u64::MAX` `next_order` was private-state host
  Python injection (former Python model retired); not public-API reachable in
  bounded tests and absent from compiled native tests. `clock.MonotonicClock`
  lint advice is non-blocking.
- **Guard regressions:** historical host shell/Python inert-mock regressions
  proved `0775` rejection/fallback reproduction, fixed `0700` trees,
  pre-invocation controls, and later guard distinctions. Active shell smoke
  checks in `scripts/check_preserved.sh` cover the portable shell guards/mock/
  prepare-scratch subset; no real compiler invocation.

Non-claims: no kernel/clock-source/timer IRQ/preemption/security/performance/
compatibility/booted-OS/QEMU/hardware/release claim; no production scheduler
promotion; no cold build or heavy run in this integration pass.

Reproduce from checkout root (shell-only; former Python commands retired):

```sh
./verification/scheduler/deadline-queue/scripts/check_preserved.sh
```
