# boot/task-trace-v1: portable opt-in task-guest trace/reservation overlay

This tracked, self-contained, public-safe overlay integrates the frozen
pre-integration `team-trace-public` package as an **opt-in and additive**
overlay over published `boot/task-guest-v1` and
`toolchain/guest-decoder-v1`. It does not edit or auto-apply to `boot/test.sh`,
`boot/README.md`, coordination registers, published task-guest/decoder sources,
or any preserved v3/v2/legacy pin or artifact.

## Status and non-claims

- **Python verification tooling retired.** All lane Python tools, generators,
  tests, and generated `stage/` copies were removed under the no-Python-files
  rule and preserved under the task retirement archive.
  `verify_lightweight.sh` and `runner/gated_run.sh` remain as fail-closed
  retirement stubs that invoke no interpreter or external helper. Frozen
  pre-retirement evidence and provenance remain byte-identical under
  `evidence/`; a Blood replacement verifier and gated runner are pending.
- **Historical lightweight integration PASS plus archived sanitized independently
  reproduced warm QEMU/GDB runtime evidence and archive-gate hardening; no
  build/QEMU/GDB executed in that historical integration pass.** The removed
  host-static verifier exercised staging, provenance, allocator/order,
  source-audit, oracle, capture-sequencing, reproduced-evidence verification,
  warm-only refusal, preservation, and negative-fixture checks. That pass
  applied the reviewed corrections and archived the reproduction lane's warm
  evidence; it did not compile, build, execute Blood or QEMU/GDB, open a heavy
  scope, use external scratch, write Git state, or wait.
- **Archived warm evidence scope only.** `evidence/runtime/` contains sanitized
  outputs from one fresh isolated gated warm reproduction over published
  `af83079` plus the eight ordered reviewed corrections: raw QEMU `exit:179`
  (guest status `89`), 50/50 observed events (`49d4ffc5…` blob, `b619c2aa…`
  canonical events) equal to the frozen oracle, guard `exit:135` (status `67`),
  reservation fixture `exit:201` (status `100`), fresh image identity
  `67081612…` bound by capture/preserve logs, and empty QEMU stderr. This is
  work-own-check plus independent reproduction evidence, not independent review,
  booted-OS, kernel enforcement, security, hardware, cold-build, or release
  evidence. No artifact namespace is published.
- **Static stack remains `UNKNOWN`.** `full_stack_safety_pass=false`,
  `runtime_trace_resolves_static_unknown=false`; the reproduced stackcheck stays
  `UNKNOWN` (max depth 12,623 B, available 16,360 B, headroom 3,737 B, 7
  reachable unknowns). A runtime trace or canary never resolves the
  conservative static stack unknown.
- **Frozen historical inputs preserved.** The pre-integration package's
  README/STATUS/REPORT/pins/lightweight transcript remain byte-identical under
  `evidence/frozen-team-trace-public/`, with fixed historical hashes in
  `PROVENANCE.json`. Corrected frozen overlay/reservation sources retain their
  historical anchors and exact corrected digests. No sibling `.bloodos/work`
  tree is read at runtime.

## Overlay delta and reviewed corrections

- `overlay/guest/source/guest/main.blood` — fixed state-derived 50-event
  instrumentation, startup gate requiring exact handoff reserved entries for
  both scratch `[0x2008000,0x200c000)` and bounded trace
  `[0x200c000,0x200e000)` before first use (failure guest status `101` / raw
  exit `203`), and exact `scheduler_config`/`realm_config` helpers so large
  by-value config copies are not live in the phase caller's frame (restores
  honest static `UNKNOWN`).
- `overlay/guest/source/guest/trace.blood` — readback-hardened 50-record
  bounded trace.
- `overlay/toolchain/boot_emit/main.blood` — strict portable emitter preserving
  guards and PT_STACK RW+NX, adding scratch and trace handoff ranges after
  bitmap and before exception guard.
- `overlay/trace_abi.json`, `overlay/stack/v3-guest.json` — 50-event ABI, both
  exact handoff reservations, disjoint ranges, status encodings, capture
  invariants, and stack layout noting both handoff-reserved guest regions.
- `reservation/guest/{main,package}.blood` — real `memory.Allocator` fixture
  requiring both handoff entries and excluding both contiguous guest regions;
  the reviewed correction removes only the unreachable wildcard catch arm.
- Retired Python tooling — the former state-provenance/ABI/reservation source
  audit, helper-aware config checks, allocator model, preservation/
  artifact-substitution checks, pinned QEMU/GDB capture harness, comparison/
  oracle, read-only warm-only preflight, independent archived-evidence verifier,
  and clean 19-entry source-stage builder/verifier were removed and preserved
  under the task retirement archive. Their generated `stage/`
  tree was removed with them; frozen evidence remains under `evidence/`.
- `runner/gated_run.sh` — fail-closed retirement stub; it invokes no
  interpreter, heavy gate, compiler, QEMU, or GDB. The historical runner used
  scratch only under checkout `.bloodos/work/team-trace-integration/` and unset
  explicit `BLOOD_CACHE_DIR`/`BLOOD_PKG_CACHE`/`BLOOD_OBJ_CACHE` inside the
  checkout while keeping scratch `XDG_CACHE_HOME`. A Blood replacement runner
  is pending.

## Archived reproduced evidence

`evidence/runtime/` holds frozen sanitized independently reproduced warm
evidence bound by SHA-256 and byte size in the pre-retirement `pins.json` and
`PROVENANCE.json` (their retired Python generators are preserved under
the task retirement archive): capture JSON/GDB log/cmd/raw
exit/trace blob, fresh-preserve and QEMU status logs, stack JSON/stackcheck log,
source-audit/reservation-check logs, artifact and boot-emit hashes, independent
verification result, reviewed-corrections and mutation results, and preserved
earliest failure logs (`failures/`; two are deterministic path-sanitized copies
documented in the archived README). The historical independent-evidence check
derived observation, identity, exit, and `UNKNOWN` stack invariants without
importing the oracle model, `compare_oracle`, `trace_lib`, or lane source
audits; that verifier is now retired and preserved under
the task retirement archive.

## Strict provenance and historical inputs

The retired pin/provenance generator produced and checked `pins.json` and
`PROVENANCE.json` together; its source is preserved under
the task retirement archive and these generated files remain
frozen until a Blood replacement generator exists. Fixed constants anchor
published task-guest/decoder/support base hashes, preserved v3/v2/legacy
archives, unchanged frozen overlay/reservation sources, corrected source
digests, preserved historical evidence copies, every archived runtime evidence
file, and the historical lane tool/test/runner/doc pieces.
`PROVENANCE.json` records the archived warm reproduced evidence scope with
`artifacts_published=false`, `artifact_namespace=null`,
`qemu_executed_here=false`, `gdb_executed_here=false`,
`compiler_or_emitter_built_here=false`, `independent_review="pending"`, and
`static_stack_status="UNKNOWN"`.

## Layout

| Path | Role |
|---|---|
| `pins.json`, `PROVENANCE.json` | Frozen pre-retirement pins and provenance closure with reviewed corrections and archived runtime evidence |
| `overlay/`, `reservation/` | Opt-in trace/reservation Blood sources and ABI/stack metadata |
| `runner/gated_run.sh` | Fail-closed retirement stub for the removed deferred gated runner |
| `evidence/frozen-team-trace-public/` | Preserved historical inputs (README/STATUS/REPORT/pins/lightweight), hashes anchored |
| `evidence/runtime/` | Archived sanitized independently reproduced warm runtime evidence and preserved earliest failure logs, hashes anchored |
| `evidence/lightweight.txt` | Frozen pre-retirement lightweight verification transcript |
| `verify_lightweight.sh` | Fail-closed retirement stub for the removed lightweight verifier |

## Reproduce lightweight verification (from checkout root)

```sh
./boot/task-trace-v1/verify_lightweight.sh
```

The command exits 2 with a retirement diagnostic and invokes no interpreter,
compiler, QEMU, or GDB. The removed verifier previously ran pin/provenance
checks, clean staging/verify, all 50 state-derived event audit, actual
reservation ordering and allocator model, preservation/stack baseline, frozen
oracle, independent reproduced-evidence verification, read-only warm-only
preflight, runner syntax/direct refusal, and the unittest suite. Its source and
the generated stage are preserved under
the task retirement archive.

## Exact deferred gated runner (not run in this integration pass)

`./boot/task-trace-v1/runner/gated_run.sh <label>` is now a fail-closed
retirement stub and invokes no interpreter or heavy gate. The removed Python
runner previously refused direct invocation, performed read-only pins/provenance
and warm-only cache preflight before any writes, staged the complete source
overlay, built the strict integrated emitter/guest/guard/reservation payloads,
required honest stackcheck exit 2 (UNKNOWN), checked fresh W^X/absent
guards/trace RW+NX and both reserved ranges, captured the trace via pinned QEMU
10.2.1 `-S`/GDB with stale-artifact refusal and fresh image hash binding,
compared 50/50 against the frozen oracle (`b619c2aa…`), and expected guest raw
`exit:179` (status 89), guard `135`, and reservation fixture raw `201` (status
100). A future rerun remains deferred; archived reproduction evidence does not
become an independent review or release claim.
