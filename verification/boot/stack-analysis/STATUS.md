# stack-analysis public candidate status (1.3.4, source-only)

Candidate: portable source-only adoption snapshot of the tested 1.3.4
`verification/boot/stack-analysis` lane. The complete fixture suite was owned
by the now-retired Python `fixtures/make_fixtures.py` (removed 2026-12-27;
copy archived under `.bloodos/work/python-retired/verification-misc/`);
generated fixture ELFs/binary invalid inputs are intentionally omitted from
this public copy pending binary eligibility/review approval. Active
regeneration/verification commands are unavailable (reduced coverage), while
the pinned manifest and historical evidence are preserved.

## Verification state

- Independent heavy-slot full suite evidence reused: `20/20` tests OK in
  `158.730s` (`evidence/fullsuite-134.log`), exit 0 recorded in
  `evidence/heavy-run-134-summary.json`, two complete public verifier runs,
  97/97 fixtures, 4/4 invalid fail-closed, 16/16 pins. Not rerun by this
  public candidate.
- Tested lane, adoption package payload and audit fullroot lane are
  byte-identical across all 114 files; public candidate source files match
  those tested identities (`evidence/adoption-consistency-134.json`).
- Synthetic/lane-integrity targeted evidence reused from 1.3.4 reconciliation:
  13/13 tests OK, 97/97 fixtures matched, 4/4 invalid fail-closed, generator
  determinism passed (`evidence/synthetic-tests-134.log`,
  `evidence/synthetic-fixtures-134.log`).
- Historical scratch-copy fixture generation reproduced the pinned manifest and
  generated outputs; the retired Python regression tests covered clean-checkout
  relocation, synthetic fixture expectations, and refusal controls without a
  public analysis rerun (`evidence/synthetic-fixtures-134.log`). Current active
  rerun coverage is reduced/unavailable after Python retirement.

## Exact scope UNKNOWN counts and gaps

| Artifact | Status | Alloc B | Memref B | Entries | Unique addrs | Reason entries |
|---|---|---:|---:|---:|---:|---|
| guest-tasks-payload | UNKNOWN | 12399 | 12391 | 662 | 659 | memref 587, context 39, spill 36 |
| v3-kernel-payload | UNKNOWN | 2551 | 2551 | 47 | 47 | context 22, memref 13, spill 12 |
| guest-guard-payload | PASS | 151 | 151 | 0 | 0 | none |

- Exact dual-reason sites: `0x421435`, `0x4331d9`, `0x433511` (each memory
  reference + spilled pointer).
- Preserved original UNKNOWN sites: guest-tasks `0x4280b1`, `0x428255`,
  `0x430b77`; v3-kernel `0x4080ad`, `0x4080b7`.
- Runtime canary `12289..12800 B` (guest status 89; QEMU exits 179/179/179 and
  guard 135) is measurement-only, separate from static bounds and never
  resolves static `UNKNOWN`; `full_stack_safety_pass=false`.

## Open gaps and blockers

1. Generated synthetic fixture ELFs are eligible as local deterministic test
   inputs under the owning generator, but public shipment of those binaries
   requires explicit owner/publisher eligibility review; none are shipped here.
2. Residual unmodeled x86 transfers (x87, `cmpxchg8b/16b`, AVX-512 mask
   registers, implicit string ops), red-zone across calls, and callee-saved ABI
   assumptions remain open.
3. Source-only publication is tracked at `verification/boot/stack-analysis`
   (commit 96a4191); independent publication/adoption review and broader
   boot-lane integration remain pending. No compiler/build, QEMU, heavy rerun,
   scope, Git write, delegation, security, performance, hardware, booted-OS,
   or release claim is made.
