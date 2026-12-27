# verification/boot/stack-analysis (public source-only candidate 1.3.4)

Portable, host-static, offline stack-safety checker lane (`stackcheck.py`
1.3.4) with deterministic owner-generated adversarial fixtures, verifier,
regression tests, exact scope records and public-safe evidence.

## Source-only fixture policy

The generated fixture ELFs and binary invalid-input files are **not shipped**
in this public candidate pending explicit binary-eligibility/review approval
under repository policy. The complete fixture suite is owned and generated
deterministically by:

```sh
python3 -B verification/boot/stack-analysis/fixtures/make_fixtures.py
```

The pinned `fixtures/manifest.json` records all 97 fixture cases, 2 invalid
inputs and 3 layouts (103 generated files) with hashes, sizes, layouts and
expected status/exit outcomes. Run the generator in a scratch copy; verify its
outputs against `fixtures/manifest.json` and the public controls. No fixture
binary is executed; generated ELFs are only parsed as bytes by the analyzer and
objdump. Shipping those fixture binaries requires owner/publisher binary
review and is recorded as an open blocker in `evidence/binary-eligibility-134.json`.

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
  1.3.1 lane snapshot.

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
