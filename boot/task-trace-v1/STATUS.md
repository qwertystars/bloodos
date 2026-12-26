# STATUS — boot/task-trace-v1

Status: **integrated lightweight package PASS; runtime/publication pending**.
Owned scope: `boot/task-trace-v1/` plus checkout scratch
`.bloodos/work/team-trace-integration/`. No shared files, boot-level docs or
coordination registers, published task-guest/decoder bases, preserved
v3/v2/legacy pins/artifacts, or other lanes were edited. No compiler, emitter
build, Blood VM execution, QEMU, GDB, heavy scope, external scratch, Git writes,
delegation, or waits occurred.

## Completed

- [x] Read `PROJECT.md`, mandatory boot/coordination guides and orchestration
      §0 (`architecture/EXPERIMENTS.md` §0 / `architecture/INTERFACES.md` §0),
      and reconciled frozen `team-trace-public` against published
      `boot/task-guest-v1`, `toolchain/guest-decoder-v1`, and preserved pins.
- [x] Integrated the portable opt-in overlay at `boot/task-trace-v1/` with
      frozen overlay/reservation sources byte-identical and no runtime sibling
      `.bloodos/work` dependency.
- [x] Preserved pre-integration historical inputs byte-identically at
      `evidence/frozen-team-trace-public/` (README/STATUS/REPORT/pins/lightweight)
      with fixed hash anchors in `make_pins.py` and generated `PROVENANCE.json`.
- [x] Verified all 50 state-derived trace events and provenance mutations; both
      handoff reservations `[0x2008000,0x200c000)` scratch and
      `[0x200c000,0x200e000)` trace checked before first use, exact actual fixed
      handoff range order (bitmap -> scratch -> trace -> exception guard), and
      real-allocator collision/exhaustion/partial-rollback/exclusion behavior.
- [x] Verified GDB capture sequencing/bindings, stale trace rejection, artifact
      substitution refusal, warm-only missing/stale/tampered cache refusal before
      writes, clean 19-entry staging, strict provenance closure, and isolated
      clean-root negative fixtures (no sibling scratch tree).
- [x] Left static stack **UNKNOWN** (`full_stack_safety_pass=false`,
      `runtime_trace_resolves_static_unknown=false`) and explicit no runtime
      claim; baseline frozen observables remain raw QEMU `exit:179`/status
      `89`/guard `exit:135`; no overlay capture was executed here.
- [x] Integrated the independent audit hardening (comment/string-aware
      provenance, exact ABI/stack reservation pins, symlink containment,
      stale/invalid capture refusal, exact QEMU version matching, loopback-only
      port check, quoted GDB dump path) with 27 portable regression tests
      (`tests/test_trace_regressions.py`) covering all 28 audit cases together
      with the clean package suite.
- [x] Generated `pins.json`, `PROVENANCE.json`, clean `stage/`, and
      `evidence/lightweight.txt` using their owning commands.
- [x] Prepared exact deferred gated handoff (`runner/gated_run.sh`); not run.

## Evidence pointers

- `evidence/lightweight.txt` — generated lightweight transcript (pin/provenance,
  staging, source audit, reservation/order, preservation, oracle, warm preflight,
  runner refusal, all tests including integration negative fixtures).
- `PROVENANCE.json` — runtime-pending provenance closure with historical frozen
  input hashes, unchanged-source anchors, published base pins, and non-claims.
- `pins.json` — generated pins over published bases, preserved archives, frozen
  historical evidence, and lane files.
- `stage/`, `tests/`, `tools/`, `runner/gated_run.sh`, `README.md` — clean
  stage, validators, negative fixtures, deferred gated runner, and docs.

## Exact deferred gated handoff (NOT executed here)

Run in an authorized serial heavy slot from checkout root:

```sh
python3 -B coordination/scripts/heavy_job.py preflight
python3 -B coordination/scripts/heavy_job.py run -- \
  ./boot/task-trace-v1/runner/gated_run.sh <label>
```

The runner refuses direct invocation, runs read-only pins/provenance +
warm-only preflight before writes, stages the complete source overlay, builds
strict merged emitter/guest/guard/reservation payloads, requires honest
stackcheck exit 2 (`UNKNOWN`), checks fresh W^X/absent guards/trace RW+NX and
both reserved ranges, captures the 50-event trace via pinned QEMU 10.2.1
`-S`/GDB, compares against oracle `b619c2aa…`, and expects guest raw `exit:179`
(status 89), guard `exit:135`, reservation fixture raw `exit:201` (status 100).
Scratch/evidence are confined to `.bloodos/work/team-trace-integration/`; stop
at the first failure and do not weaken checks or hand-edit evidence. Predictions
are not evidence; record the actual gated transcript before any runtime claim.

## Publication dependencies (outside this lane; not performed here)

1. Boot index/docs owner: index `boot/task-trace-v1/` as an additive, opt-in,
   not-auto-applied overlay in `boot/README.md`/`boot/AGENTS.md`, keeping
   v3/v2/legacy pins/artifacts and task-guest/decoder bases unchanged.
2. Coordination one-writer owner: update registers/manifest as required and
   regenerate `coordination/evidence/orchestration/input-profiles.json` with its
   owning generator because the tracked tree changed.
3. Authorized fresh gated rerun plus independent review of this integrated
   package; current evidence is static/prepared-only. No runtime claim is made
   for capture, booted-OS, enforcement, security, stack safety, hardware, or
   release.
4. Artifact namespace decision: no `boot/out/task-trace-v1/` or
   `boot/expected-sha256sums.task-trace-v1` was published here; any future pin
   must stay separate from preserved pins and be generated by its owner.
5. Optional orchestration opt-in: if added, keep disabled by default, copy
   pinned inputs into isolated scratch, and route only the gated path through
   the heavy-job policy; never auto-apply to `boot/test.sh`.
6. Remaining owner gaps: dynamic `C3`/CFG return targets, supported ISA surface,
   boot-bridge decoder scope, pinned compiler-patch raw loop, conservative
   dynamic stack-pointer `UNKNOWN`, fixed scratch/trace reservation integration
   outside handoff, and any future merge of instrumentation into `boot/test.sh`.
   No broadcast/release claim is made from static or frozen self-run evidence.
