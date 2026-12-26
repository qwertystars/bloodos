# team-trace-public — self-contained task-guest trace/reservation overlay

Owned scope: `.bloodos/work/team-trace-public/` only. This source-only overlay is staged
from published `boot/task-guest-v1` and `toolchain/guest-decoder-v1` bases plus shared
published `components/{scheduler,ipc,memory}` and `toolchain/boot_emit/package.blood`,
overlaid with this lane's trace instrumentation and scratch+trace reservation delta. No
tracked file, preserved archive, or sibling lane was edited; no compiler, build, heavy
scope, QEMU, GDB, external scratch, delegation, Git write, or wait occurred here.

## Overlay delta

- `overlay/guest/source/guest/main.blood` — fixed state-derived 50-event instrumentation
  plus startup gate requiring exact handoff reserved entries for **both** scratch
  `[0x2008000,0x200c000)` and bounded trace records `[0x200c000,0x200e000)` before first
  scratch or trace use (failure guest status `101` / raw exit `203`).
- `overlay/guest/source/guest/trace.blood` — readback-hardened 50-record bounded trace.
- `overlay/toolchain/boot_emit/main.blood` — strict portable emitter preserving guards and
  PT_STACK RW+NX, adding scratch and trace ranges after bitmap and before exception guard.
- `overlay/trace_abi.json` — 50-event ABI plus both exact handoff reservations, disjoint
  ranges, status encodings, and capture invariants.
- `overlay/stack/v3-guest.json` — stack layout noting both handoff-reserved guest regions.
- `reservation/guest/{main,package}.blood` — real `memory.Allocator` fixture requiring both
  handoff entries and excluding both contiguous guest regions from allocation.
- `tools/` — independent state-provenance/ABI/reservation source audit, allocator model,
  preservation/artifact-substitution checks, pinned QEMU/GDB capture harness with stale
  artifact refusal and image hash binding, comparison/oracle, and read-only warm-only
  preflight that refuses missing/stale compiler/std-store without cold provisioning.
- `runner/gated_run.sh` — exact deferred gated build/capture/reservation runner.
- `make_pins.py`, `stage.py`, `pins.json`, `stage/` — pinned published bases + delta and
  clean 19-entry stage assembled from published task guest/decoder plus lane delta.
- `tests/` — clean staging, missing/substituted input, warm-only refusal, reservation,
  50-event provenance, GDB sequencing, stale trace, artifact substitution, stack UNKNOWN,
  and public-safety tests.

## Lightweight verification (run)

```sh
./.bloodos/work/team-trace-public/verify_lightweight.sh
```

Exercises clean staging from published task guest/decoder bases, pins refusal for missing
or substituted published inputs, warm-only missing-input refusal with no cold build, both
scratch+trace reservation pre-use checks, all 50 state-derived events, GDB capture
sequencing at the fixed out breakpoint `0x100320`, artifact substitution refusal, and stale
trace rejection. Static stack remains **UNKNOWN** (`full_stack_safety_pass=false`); the
frozen published baseline remains `raw_qemu_exit=179` / guest status `89` / guard `135`.

## Exact deferred gated runner (NOT executed here)

In an authorized serial heavy slot only:

```sh
python3 -B coordination/scripts/heavy_job.py preflight
python3 -B coordination/scripts/heavy_job.py run -- \
  ./.bloodos/work/team-trace-public/runner/gated_run.sh <label>
```

The runner refuses direct invocation, performs read-only pins + warm-only cache preflight
before any writes, stages the complete source overlay, builds the strict integrated
emitter/guest/guard/reservation payloads, requires honest stackcheck exit 2 (UNKNOWN), checks
fresh W^X/absent guards/trace RW+NX and both reserved ranges, captures the trace via pinned
QEMU 10.2.1 `-S`/GDB with stale-artifact refusal and fresh image hash binding, compares
50/50 against the frozen oracle, and expects guest raw `exit:179` (status 89), guard `135`,
and reservation fixture raw `201` (status 100).

## Non-claims

Instrumentation/fixture were not compiled or booted; capture was not run. No runtime,
booted-OS, kernel-enforcement, security, stack-safety, hardware, or release claim is made.
Static stack remains **UNKNOWN**.
