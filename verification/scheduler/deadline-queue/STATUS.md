# verification/scheduler/deadline-queue STATUS

Date: 2026-12-27. State: **lightweight host static/Python-model + permanent
inert-mock guard regressions PASS 9 tests; hardened runtime binding verifier
PASS `333 checks / 0 failures` and 95/95 mutated identity controls fail closed
(35 core caught + 60 previously missed binding gaps closed); sanitized warm
runtime run2 evidence bound with exact sources/runner; frozen scheduler failure
and runtime run1 cache 0775 failure preserved and classified; later guard
changes and model-only exhaustion explicitly distinguished.**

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
      `scripts/prepare_scratch.sh`, `scripts/mock_blood.sh`) and permanent
      regressions (`tests/test_cache_guards.py`, initial 8 tests; now 9 after
      binding hardening) with no gate
      weakening, no compiler/build/VM/QEMU/heavy scope/Git write in this lane.
- [x] Reviewed and integrated publish-review binding hardening in
      `scripts/verify_runtime_evidence.py`: recomputes the stage manifest from
      the 12 `stage_files`, pins exact stage/package/run/runner file sets,
      checks all 7 integrated guard hashes/bytes, checks exact run1/run2
      semantic logs and standalone ELF/demo identity, and pins binding
      classification/distinction fields. Closed all 60 binding controls missed
      by the prior verifier (95/95 mutated controls fail closed; clean `333
      checks / 0 failures`); added permanent
      `test_mutated_identity_controls_fail_closed` (15 controls; suite 9 tests).
- [x] Imported sanitized run1/run2 evidence (`evidence/runtime-run1/`,
      `evidence/runtime-run2/`, `evidence/runtime-runner/`) and generated
      `evidence/runtime-binding.json`: run2 bound to stage manifest
      `09e7cdfe…ccbf`, exact 12 stage source hashes, corrected runner
      `0feb7b05…80594`/prepare `2d9412e7…8d68b`; run1 pre-correction runner
      `92e78a3f…8df0f`; review staged later fixes `1f1acdd1…4f7a7`/
      `ee94fbe8…102ec` and integrated portable guards distinguished as
      static/inert-mock only, not compiled or run in run2.
- [x] Preserved and classified earliest failures:
  - frozen scheduler `tick` broad `due_count` false `CounterOverflow` on
    generic due deadline at injected `next_order = u64::MAX` (over-broad FIFO
    order prevalidation; model-only injected near-max; fixed `due_wake_count`).
  - runtime run1 nested `mkdir -m 0700` under umask 002 left intermediate cache
    `0775`; compiler rejected group/other write and fell back while steps
    exited 0 (harness scratch-isolation defect, not Blood source defect).
- [x] Regenerated owned outputs only through owners: `make_snapshot.py`
      (manifest/pins, 50 pinned files), `checks.py` (model evidence, still
      `202 checks / 0 failures` byte-identical), `import_runtime_evidence.py`
      with explicit runtime source paths and 6 token replacements (sanitized
      runtime evidence/binding; historical run1/run2/runner bytes preserved),
      `verify_integration.py` (integration summary), `verify_runtime_evidence.py`
      (hardened binding audit `333 checks / 0 failures`).
- [x] Reran clean lightweight checks: snapshot/privacy/pins, model checks,
      runtime binding verifier, 9 permanent guard regressions, and full 95
      mutated identity controls before (35 caught/60 missed) and after
      (95/95 caught) integration; integration summary PASS; no temp dirs,
      pycache, or generated clutter remain.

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
- `snapshot/MANIFEST.sha256`, `pins.json`: 50 pinned files generated by
  `prototype/make_snapshot.py`.

## Scope distinctions

- **Compiled Blood VM (run2, separate warm runtime lane):** 22/22 native tests
  passed (12 scheduler + 10 clock, exact/unique identities), including
  reachable deadline-queue capacity exhaustion and atomic tick retry. Not
  kernel/guest evidence; not rerun in this integration lane.
- **Standalone direct-x64 (run2):** static ELF64 demo exit 0, SHA-256
  `762f714c…c368`, no dynamic section, no writable LOAD, no foreign libc
  strings. Distinguish from model/static results.
- **Model-only exhaustion:** near-`u64::MAX` `next_order` is private-state host
  Python injection; not public-API reachable in bounded tests and absent from
  compiled native tests. `clock.MonotonicClock` lint advice is non-blocking.
- **Guard regressions:** host shell/Python inert-mock only; prove `0775`
  rejection/fallback reproduction, fixed `0700` trees, pre-invocation controls,
  and later guard distinctions. No real compiler invocation.

Non-claims: no kernel/clock-source/timer IRQ/preemption/security/performance/
compatibility/booted-OS/QEMU/hardware/release claim; no production scheduler
promotion; no cold build or heavy run in this integration pass.

Reproduce from checkout root:

```sh
python3 -B verification/scheduler/deadline-queue/prototype/verify_snapshot.py
python3 -B verification/scheduler/deadline-queue/prototype/checks.py
python3 -B verification/scheduler/deadline-queue/scripts/verify_runtime_evidence.py
python3 -B -m unittest discover -s verification/scheduler/deadline-queue/tests -v
python3 -B verification/scheduler/deadline-queue/scripts/verify_integration.py
```
