# task-trace-v1 archived reproduced runtime evidence

Sanitized outputs from the independent warm reproduction of the reviewed
task-trace runtime corrections over published `boot/task-trace-v1` at `af83079`.
The reproduction applied the eight ordered corrections, regenerated pins,
provenance, and stage with the owning scripts, and ran one fresh isolated gated
warm QEMU 10.2.1/GDB reproduction (`repro1`). The integration pass that archived
these bytes did not compile, build, run Blood, QEMU, GDB, a heavy scope, a
worktree, external scratch, delegation, or Git writes.

## Scope and non-claims

- Warm pinned toolchain plus QEMU 10.2.1 emulator and GDB self-run reproduction
  only. The static stack remains **UNKNOWN** (`full_stack_safety_pass=false`,
  `runtime_trace_resolves_static_unknown=false`); no runtime trace resolves it.
- Not booted-OS, kernel enforcement, security, preemption, physical hardware,
  cold-provisioning, independent review, release, or publication evidence.
- No `boot/out/task-trace-v1/` artifact namespace or
  `boot/expected-sha256sums.task-trace-v1` pin file is published here.
- Actual files are bound by SHA-256 in `pins.json` and `PROVENANCE.json` via
  `make_pins.py`; no evidence bytes were hand-edited. The two runtime failure
  logs (`failures/attempt01-cache-env.log`, `failures/attempt03-unsafe-stack.log`)
  are deterministic path-sanitized copies: the isolated-checkout prefix was
  replaced with `<isolated-checkout>` before publication. All other files are
  byte-identical to the owning reproduction outputs.

## Preserved earliest failures, causes, and corrections

1. `failures/attempt01-cache-env.log`: the runner exported `BLOOD_CACHE_DIR`
   under checkout scratch; the pinned compiler refuses explicit cache dirs
   inside the checkout. Corrected owning source `runner/gated_run.sh` unsets
   `BLOOD_CACHE_DIR BLOOD_PKG_CACHE BLOOD_OBJ_CACHE` and keeps scratch
   `XDG_CACHE_HOME`.
2. `failures/attempt02-unreachable-catch.log`: the strict compiler rejected the
   unreachable wildcard catch arm in `reservation/guest/main.blood`. The owning
   fixture removes only that arm, preserving failure codes and reservation
   behavior.
3. `failures/attempt03-unsafe-stack.log`: direct by-value config reads in
   `run_scenario` made `overlay/guest/source/guest/main.blood` statically
   `UNSAFE` (max depth 21967 B > 16360 B, headroom -5607 B). Exact
   `scheduler_config`/`realm_config` helpers confine the copy, restoring honest
   `UNKNOWN` (max depth 12623 B, headroom 3737 B, 7 reachable unknowns), with
   helper-aware `tools/source_audit.py` provenance and corrected-digest pins.
4. `failures/attempt04-preserve-flag.log`: `preserve.py` copied an absent
   `full_stack_safety_pass` as `None`, failing the strict `is not False` gate.
   The owning fix normalizes only the reported flag to strict bool `false` and
   keeps the `UNKNOWN`/`is False` gate unchanged.
5. `failures/first-failure.txt` records the earliest failure
   (`attempt=1 runner_rc=2 stage=check-emit`).

The runtime capture's `pins_sha256` and `provenance-check.json` pin hash bind the
reviewed patch-stage package (`b6f4c1…`); the publisher integration extended
`make_pins.py`/`tests/test_integration.py`, added this evidence and verification
tool, then regenerated final `pins.json`, `PROVENANCE.json`, `stage/`, and
`evidence/lightweight.txt` with the owning generators.

`reviewed-corrections.json` and `helper-audit-mutations.json` preserve the
reproduction lane's correction and mutation verification results; their
`make_pins.py`/`tests/test_integration.py` hashes refer to the pre-extension
reviewed patch result, while the later publisher integration extended those two
owning files and regenerated pins/provenance/stage/evidence.

## Derived observation, identity, and exit invariants

`tools/verify_reproduced_evidence.py` independently checks raw evidence bytes
without importing the oracle model, `compare_oracle.py`, `trace_lib.py`, or lane
source audits:

- **Observation:** 8192-byte trace region `0x200c000..0x200e000`, finalized
  header, capacity/count 50, valid FNV-1a word checksums, records 1..50, zero
  reserved/padding words, and 50 decoded events equal to the source-derived
  sequence (canonical SHA-256 `b619c2aa…`, raw blob SHA-256 `49d4ffc5…`).
- **Identity:** fresh guest image SHA-256 `67081612…` bound by capture and fresh
  preserve logs and absent from frozen published images; fresh payloads/images
  and rebuilt boot-emit hashes match `logs/artifact-sha256.txt` and
  `logs/boot-emit-build-sha256.txt`; GDB RIP `0x100320`, RAX `89`, RDX `0x501`,
  RSP `0x2004ff0`; stack JSON input hash `9394aeb7…` and UNKNOWN stack bounds
  match `logs/stackcheck.log` and `logs/fresh-preserve.log`.
- **Exit:** raw QEMU `exit:179` encodes guest status `89` (never conflated);
  guard `exit:135` encodes `67`; reservation fixture `exit:201` encodes `100`;
  empty QEMU stderr; ABI pins also encode handoff failure `203 -> 101` and trace
  failure `129 -> 64`.

## Layout

- `capture/` — GDB command/log, raw exit token, 8192-byte trace dump, and
  capture JSON with identity binding and preservation checks.
- `logs/` — fresh-preserve, QEMU status, stackcheck, source-audit, reservation
  check, capture verify, and artifact/boot-emit hashes.
- `stack.json`, `independent-verify.json`, `reviewed-corrections.json`,
  `helper-audit-mutations.json`, `provenance-check.json`, `run-console.txt` —
  archived reproduction outputs and verifier results.
- `failures/` — preserved earliest failure logs and sanitized path copies.
