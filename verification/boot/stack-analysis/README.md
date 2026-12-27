# verification/boot/stack-analysis (public source-only candidate 1.3.4)

Portable, host-static, offline stack-safety checker lane (`stackcheck.py`
1.3.4) with deterministic owner-generated adversarial fixtures, verifier,
regression tests, exact scope records and public-safe evidence.

## Source-only fixture policy

The generated fixture ELFs, binary invalid inputs, and generated test layouts
under `fixtures/` are **not shipped** in this public source-only candidate
pending explicit binary-eligibility/review approval under repository policy;
the pinned `fixtures/manifest.json` is shipped by design. The complete fixture
suite is owned and generated deterministically by:

```sh
# From the root of a scratch copy of the checkout (not the tracked checkout):
python3 -B verification/boot/stack-analysis/fixtures/make_fixtures.py
```

The generator writes under its own lane's `fixtures/` directory (including a
regenerated `manifest.json`) and reproduces the pinned manifest bytes in
scratch. The pinned `fixtures/manifest.json` records all 97 fixture cases, 2
invalid inputs and 3 layouts (103 generated outputs including the regenerated
manifest) with hashes, sizes, layouts and expected status/exit outcomes.
In that scratch copy, verify the generated outputs and lane expectations with:

```sh
# From the scratch checkout root:
python3 -B verification/boot/stack-analysis/verify.py --root .
# Or the full lane regression suite:
python3 -B -m unittest discover -s verification/boot/stack-analysis/tests -v
```

Do not run the generator inside the tracked checkout: it would create
untracked binary/layout outputs in the lane tree. No fixture binary is
executed; generated ELFs are only parsed as bytes by the analyzer and objdump.
Shipping those fixture binaries requires owner/publisher binary review and is
recorded as an open blocker in `evidence/binary-eligibility-134.json`.

## Contents

- `stackcheck.py`, `verify.py`, `tests/test_stack_analysis.py` — checker,
  portable verifier and 20-test regression suite.
- `fixtures/make_fixtures.py` — deterministic fixture owner (stdlib-only,
  generates all 97 cases, 2 invalid inputs, 3 layouts and manifest).
- `fixtures/manifest.json` — pinned fixture identity/expectation manifest.
- `layouts/v3-guest.json`, `pins/public-artifacts.json` — layout and 16 public
  artifact pins.
- `evidence/fullsuite-134.log` — passed full 20-test suite log from the
  independent heavy-slot run (`Ran 20 tests in 158.730s`, `OK`); historical
  evidence reused, not rerun by this public candidate.
- `evidence/synthetic-tests-134.log`, `evidence/synthetic-fixtures-134.log`,
  `evidence/scope-unknowns-134.json`, `evidence/heavy-run-134-summary.json`,
  `evidence/adoption-consistency-134.json`,
  `evidence/binary-eligibility-134.json` — public-safe test/scope/provenance
  evidence.
- Historical baseline evidence files `evidence/results.json`,
  `evidence/tests.log`, `evidence/verify.log` preserved unchanged from the
  1.3.1 lane snapshot (not current 1.3.4 results; current exact scope is
  `evidence/scope-unknowns-134.json`).

## Exact scope UNKNOWN summary (reused tested expectations)

- `guest-tasks-payload`: `UNKNOWN` (`unresolved_reachable_stack_or_call_unknown`),
  allocation 12399 B, memory-reference 12391 B, 662 reachable entries / 659
  unique addresses, reason entries: 587 memory-reference, 39 context-limit,
  36 spilled-pointer; exact dual-reason sites `0x421435`, `0x4331d9`,
  `0x433511` (memory-reference + spilled-pointer); original sites preserved
  `0x4280b1`, `0x428255`, `0x430b77`.
- `v3-kernel-payload`: `UNKNOWN`, allocation/memory-reference 2551 B, 47
  entries / 47 unique addresses, reason entries: 22 context-limit,
  13 memory-reference, 12 spilled-pointer; original sites preserved
  `0x4080ad`, `0x4080b7`.
- `guest-guard-payload`: `PASS`, 151 B, 0 unknowns.
- Recorded runtime canary bucket `12289..12800 B` is measurement-only and never
  resolves static `UNKNOWN`; `full_stack_safety_pass` remains false.

## Scope and gaps

Host static/offline only; no compiler/build, QEMU, heavy rerun, booted-OS,
kernel enforcement, security, performance, hardware, or release claim. Open
gaps: binary fixture shipping eligibility review; residual unmodeled x86
transfers (x87, `cmpxchg8b/16b`, AVX-512 mask registers, implicit string
operations), red-zone across calls, and callee-saved ABI assumptions;
independent publication/adoption review pending. Public full suite was run in
the independent audit heavy slot against byte-identical tested lane/adoption
payload inputs and is not rerun here.
