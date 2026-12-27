# verification/scheduler/deadline-queue — handoff

## Scope and outcome

Updated only `verification/scheduler/deadline-queue/` and the binding-fix work
lane. Tracked `components/scheduler/` and sibling runtime/review lanes were
read-only and unchanged. Lightweight host static/Python-model verification PASS:
`202 checks / 0 failures`; permanent portable-guard/inert-mock regressions PASS
(9 tests, including 15 mutated binding controls); hardened runtime binding
verifier PASS `333 checks / 0 failures` and all 95 mutated identity controls
fail closed (35 core caught + 60 previously missed binding gaps closed);
sanitized warm runtime run2 evidence imported and bound with historical bytes
preserved; no compiler/build/VM/QEMU/heavy scope/Git write in this integration
pass.

Evidence generated only by owning commands:
- `evidence/results.json`, `evidence/lightweight.txt` — `prototype/checks.py`.
- `snapshot/MANIFEST.sha256`, `pins.json` — `prototype/make_snapshot.py`
  (50 pinned files: inputs, prototype, scripts, tests, sanitized runtime
  evidence, binding ledger).
- `evidence/runtime-run1/`, `evidence/runtime-run2/`,
  `evidence/runtime-runner/`, `evidence/runtime-binding.json` —
  `scripts/import_runtime_evidence.py` with explicit source paths/token
  replacements.
- `evidence/integration.json`, `evidence/integration.txt` —
  `scripts/verify_integration.py`.

## Integrated content

- `scripts/cache_guard.sh`: portable ownership (`owner == euid`), no-symlink,
  exact `0700` private dirs, canonical lane containment, forbidden-prefix
  rejection, compiler-compatible `mode & 022 == 0` plus write/search check, and
  broad fallback/disable warning detection.
- `scripts/prepare_scratch.sh`: explicit lane/leaf canonicality, symlink-safe
  leaf replacement, `umask 077`, full scratch-tree `chmod 700`, post-prepare
  ownership/mode/symlink verification.
- `scripts/mock_blood.sh`: inert local emulation of pinned compiler cache
  selection; never compiles/builds/writes a fallback path.
- `scripts/import_runtime_evidence.py`: sanitizing importer/binding owner.
- `scripts/verify_runtime_evidence.py`: hardened permanent binding/cause/runner
  verifier; recomputes stage manifest from `stage_files`, pins exact
  stage/package/run/runner file sets, checks all 7 integrated guard hashes/bytes,
  checks exact run1/run2 semantic logs and standalone ELF/demo identity, and pins
  binding classification/distinction fields.
- `scripts/verify_integration.py`: runs and records lightweight integration.
- `tests/test_cache_guards.py`: permanent regressions (9 tests) covering
  inert-mock `0775` reproduction and `0755` compiler acceptance vs `0700` scratch
  policy, `umask 002`/`000`, symlink/missing/wrong-owner/forbidden-prefix
  pre-invocation controls, fallback log variants, run2 binding/earliest-failure
  audit, `test_mutated_identity_controls_fail_closed` (15 controls), and
  privacy/syntax/snapshot invariants.

## Findings preserved and classified

1. **Frozen scheduler model failure (earliest source failure):** frozen `tick`
   prevalidates with broad `DeadlineQueue.due_count`, so generic due deadlines
   can cause a false `CounterOverflow` near `u64::MAX` while explicit expiry
   succeeds. Classified as over-broad FIFO order prevalidation count; fixed in
   `inputs/fixed/scheduler.blood` via `due_wake_count` attached-Blocked-only
   prevalidation; clock unchanged; no new behavioral defect found. Near-max
   exhaustion remains injected model-only, not native/public-API reachable.
2. **Runtime run1 cache failure (earliest gated runtime failure):** under umask
   002, nested `mkdir -p -m 0700` left the intermediate scratch cache directory
   `0775`; pinned compiler rejected group/other write and fell back externally
   while Blood steps exited 0. Classified as harness scratch-isolation defect,
   not Blood source defect. Preserved sanitized in `evidence/runtime-run1/`;
   fixed by runtime run2 prepare/runner correction; reproduced with inert mock
   and permanently guarded here.
3. **Published verifier binding gaps (closed, not a run2 evidence defect):**
   independent publish review reproduced 95 mutated identity controls: 35 core
   controls caught, 60 binding/identity controls missed. The hardened verifier
   closes all 60 (95/95 caught) and the permanent regression locks 15
   fail-closed representatives. Run1/run2/runner bytes and the 35 original
   controls are unchanged; later guard changes remain distinct from run2.

## Run2 binding and distinctions

- **Tested sources:** published `1478fe0` fixed inputs over pinned production
  baseline, staged manifest `09e7cdfe1bb55bb161742d2b477e39323cec92491855f63757c881478658ccbf`
  with 12 stage file hashes; run2 `pkg-sha256.txt` and `run.txt` match.
- **Tested runner/prepare:** corrected runtime runner
  `0feb7b05bd9f7e76be9182b2088ac834b0b9824fb2163c0dcc0abc0385b80594`,
  prepare `2d9412e79712426e04fb988495a80f6ba0cd3335efc9fa63111b150faf58d68b`;
  run1 pre-correction runner
  `92e78a3f13f0df6a808f32aeb83c95be4c77cff45f91c8bf899f7727e598df0f`.
  Run2 logs record source/stage hashes but not script hashes; runner identity
  binding rests on preserved runtime lane scripts/handoff and is stated as such
  in `evidence/runtime-binding.json`. Sanitized snapshots are in
  `evidence/runtime-runner/`.
- **Later guard changes (not run2-tested):** review staged runner
  `1f1acdd1…4f7a7`, prepare `ee94fbe8…102ec`, guard/mock sources, and this
  package's integrated portable guards/regressions are static/inert-mock only;
  they were not compiled or executed in run2.
- **Run2 outcome:** exact 22 native identities (12 scheduler + 10 clock), VM
  22/22 passed 0 failed/skipped/refused; `check` ok; lint exit 0 with one
  non-blocking `unmarked_copy` advice; standalone static ELF64 demo exit 0,
  SHA-256 `762f714c8a05f8fce6c9de4b5dbe53259e92cb73a59840d528bc7ce5d264c368`,
  no dynamic section/writable LOAD/foreign libc strings. Sanitized copies in
  `evidence/runtime-run2/`.

## Reproduce

```sh
python3 -B verification/scheduler/deadline-queue/prototype/verify_snapshot.py
python3 -B verification/scheduler/deadline-queue/prototype/checks.py
python3 -B verification/scheduler/deadline-queue/scripts/verify_runtime_evidence.py
python3 -B -m unittest discover -s verification/scheduler/deadline-queue/tests -v
python3 -B verification/scheduler/deadline-queue/scripts/verify_integration.py
```

Owner regeneration: `prototype/make_snapshot.py`, `prototype/checks.py`,
`scripts/import_runtime_evidence.py` (explicit source paths and 6 ordered token
replacements), and `scripts/verify_integration.py`. Do not hand-edit generated
evidence, manifest, or pins. Expected clean results: model checks `202/0`,
runtime binding verifier `333/0`, guard regressions `9/9`, integration PASS.

## Owner next steps (deferred, not run)

1. Review and, if authorized, apply the generalized portable cache guards to
   the runtime runner lane; any runner replacement requires fresh preflight and
   serialized heavy gated validation (`coordination/scripts/heavy_job.py`),
   stopping at the first failure. Do not treat this lane's static/inert-mock
   guard tests as gated runtime evidence.
2. Scheduler owner reviews/promotes staged clock + reviewed tick-order fix into
   owning `components/scheduler/` only after authorization; preserve run2
   evidence distinction from later guard changes.
3. Regenerate owning lane manifests/evidence from its owning generators.

Non-claims: logical policy model, host shell/inert-mock, and imported warm
host-process VM/native/standalone evidence only; no compiler/build/QEMU/guest/
kernel/IRQ/preemption/hardware/security/performance/booted-OS/release claim;
residual invalid duplicate deadline attachment remains outside public API.
