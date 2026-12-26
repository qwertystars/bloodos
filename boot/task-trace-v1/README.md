# boot/task-trace-v1: portable opt-in task-guest trace/reservation overlay

This tracked, self-contained, public-safe overlay integrates the frozen
pre-integration `team-trace-public` package as an **opt-in and additive**
overlay over published `boot/task-guest-v1` and
`toolchain/guest-decoder-v1`. It does not edit or auto-apply to `boot/test.sh`,
`boot/README.md`, coordination registers, published task-guest/decoder sources,
or any preserved v3/v2/legacy pin or artifact.

## Status and non-claims

- **Lightweight integration PASS; runtime/build/GDB capture not performed here.**
  `verify_lightweight.py` exercises only host-static staging, provenance,
  allocator/order, source-audit, oracle, capture-sequencing, warm-only refusal,
  preservation, and negative-fixture checks. No compiler, emitter build, Blood
  VM execution, QEMU, GDB, heavy scope, external scratch, Git write, delegation,
  or wait occurred in this integration pass.
- **No runtime claim.** The trace instrumentation, reservation fixture, and
  GDB capture harness were not compiled or executed here. The frozen published
  baseline evidence remains raw QEMU `exit:179` / guest status `89` / guard
  `exit:135`; these are baseline observables, not an execution of this overlay.
- **Static stack remains `UNKNOWN`.** `full_stack_safety_pass=false`,
  `runtime_trace_resolves_static_unknown=false`; a future runtime trace or
  canaries never resolve the conservative static stack unknown.
- **Frozen historical inputs preserved.** The pre-integration package's
  README/STATUS/REPORT/pins/lightweight transcript are retained byte-identically
  under `evidence/frozen-team-trace-public/`, and its fixed hashes are recorded
  in `PROVENANCE.json`; unchanged overlay/reservation sources are hash-anchored.
  No sibling `.bloodos/work` tree is read at runtime.

## Overlay delta

- `overlay/guest/source/guest/main.blood` — fixed state-derived 50-event
  instrumentation and startup gate requiring exact handoff reserved entries for
  both scratch `[0x2008000,0x200c000)` and bounded trace
  `[0x200c000,0x200e000)` before first use (failure guest status `101` / raw
  exit `203`).
- `overlay/guest/source/guest/trace.blood` — readback-hardened 50-record
  bounded trace.
- `overlay/toolchain/boot_emit/main.blood` — strict portable emitter preserving
  guards and PT_STACK RW+NX, adding scratch and trace handoff ranges after
  bitmap and before exception guard.
- `overlay/trace_abi.json`, `overlay/stack/v3-guest.json` — 50-event ABI, both
  exact handoff reservations, disjoint ranges, status encodings, capture
  invariants, and stack layout noting both handoff-reserved guest regions.
- `reservation/guest/{main,package}.blood` — real `memory.Allocator` fixture
  requiring both handoff entries and excluding both contiguous guest regions.
- `tools/` — independent state-provenance/ABI/reservation source audit,
  allocator model, preservation/artifact-substitution checks, pinned QEMU/GDB
  capture harness with stale-artifact refusal and image hash binding,
  comparison/oracle, and read-only warm-only preflight refusing missing/stale
  compiler/std-store without cold provisioning.
- `runner/gated_run.sh` — exact deferred gated build/capture/reservation runner;
  scratch/evidence stay only under checkout
  `.bloodos/work/team-trace-integration/`.

## Strict provenance and historical inputs

`make_pins.py` generates and checks `pins.json` and `PROVENANCE.json` together.
Fixed constants anchor published task-guest/decoder/support base hashes,
preserved v3/v2/legacy archives, unchanged frozen overlay/reservation sources,
preserved historical evidence copies, and all lane tools/tests/runner/docs
pieces. `PROVENANCE.json` labels runtime state `pending`,
`artifacts_published=false`, `artifact_namespace=null`,
`qemu_executed_here=false`, `gdb_executed_here=false`,
`compiler_or_emitter_built_here=false`, and records the complete frozen
team-trace-public input hash set as historical-only provenance.

## Layout

| Path | Role |
|---|---|
| `pins.json`, `PROVENANCE.json` | Generated pins and historical/runtime-pending provenance closure |
| `make_pins.py`, `stage.py` | Owning pin/provenance generator and clean 19-entry source-stage builder/verifier |
| `overlay/`, `reservation/` | Opt-in trace/reservation sources and ABI/stack metadata |
| `tools/` | Static audits, allocator model, capture harness, oracle, warm preflight, path containment |
| `tests/` | Static, staging, provenance, reservation, capture, GDB sequencing, warm-only, isolated-root, and 27 portable audit-regression fixtures |
| `runner/gated_run.sh` | Deferred gated runner (not run here) |
| `evidence/frozen-team-trace-public/` | Preserved historical inputs (README/STATUS/REPORT/pins/lightweight), hashes anchored |
| `evidence/lightweight.txt` | Generated lightweight verification transcript |
| `stage/` | Generated clean 19-entry stage (`stage.json`, `MANIFEST.sha256`, sources) |
| `verify_lightweight.py`, `verify_lightweight.sh` | Owning reproducible lightweight verifier |

## Reproduce lightweight verification (from checkout root)

```sh
./boot/task-trace-v1/verify_lightweight.sh
```

This runs pin/provenance checks, clean staging/verify, all 50 state-derived event
audit, actual reservation ordering and allocator model, preservation/stack
baseline, frozen oracle, read-only warm-only preflight, runner syntax/direct
refusal, and the unittest suite. It writes `evidence/lightweight.txt` and cleans
scratch.

## Exact deferred gated runner (NOT executed here)

In an authorized serial heavy slot only:

```sh
python3 -B coordination/scripts/heavy_job.py preflight
python3 -B coordination/scripts/heavy_job.py run -- \
  ./boot/task-trace-v1/runner/gated_run.sh <label>
```

The runner refuses direct invocation, performs read-only pins/provenance and
warm-only cache preflight before any writes, stages the complete source overlay,
builds the strict integrated emitter/guest/guard/reservation payloads, requires
honest stackcheck exit 2 (UNKNOWN), checks fresh W^X/absent guards/trace RW+NX
and both reserved ranges, captures the trace via pinned QEMU 10.2.1 `-S`/GDB
with stale-artifact refusal and fresh image hash binding, compares 50/50 against
the frozen oracle (`b619c2aa…`), and expects guest raw `exit:179` (status 89),
guard `135`, and reservation fixture raw `201` (status 100). Predictions only;
do not claim the command ran until a gated pass writes evidence.
