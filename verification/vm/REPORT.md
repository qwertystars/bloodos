# Independent verification of `components/vm/` — source-only preparation

Status: **executed under the authorized serialized heavy-job campaign.** The
independent VM suite passed **46/46 tests**; historical Python oracle/static
self-checks passed before their retirement (2026-12-27), generated tests were
current, the optional baseline component harness passed **6/6 tests**, and
component/upstream inputs were unchanged. Sanitized evidence is recorded under
[`evidence/`](evidence/): `summary.txt`, `independent-check.log`,
`independent-vm.log`, `oracle-check.log`, `python-check.log`,
`baseline-test-run.log`, `inputs-sha256.log`, and `inputs-unchanged.log`. This
remains host-process mapping-plan model evidence only, not mapping/page-table,
QEMU/guest boot, loader conformance, Ubuntu compatibility, or security evidence.

**Python retirement note (2026-12-27):** `tools/vm_oracle.py` and
`tools/check_vm_oracle.py` were removed from the tracked tree (copies archived
under `.bloodos/work/python-retired/verification-misc/`). The checked-in
generated/adversarial Blood tests and historical evidence remain; the updated
`run.sh` stages/runs the Blood suites and records deferred reduced coverage for
oracle-generator currency and Python oracle/static semantics.

Scope: independent verification of [`components/vm/`](../../components/vm/README.md)
as a pure no-heap mapping-plan model consuming the real
[`components/elf`](../../components/elf/README.md) validator/placement contracts
and the real [`components/memory`](../../components/memory/README.md) allocator.
All new files are under `verification/vm/`; `components/vm/`, `components/elf/`,
`components/memory/`, `coordination/`, and Git metadata were not modified.

## Prepared artifacts

| Path | Role |
|---|---|
| Retired `tools/vm_oracle.py` | Historical independent Python model/generator of documented `MappingPlan.prepare`/`allocate` behavior, real-placement expectations, and deterministic Blood test generation; removed from tracked tree after Python retirement |
| Retired `tools/check_vm_oracle.py` | Historical Python self-checks for generated-source currency, oracle semantics, no-execution constraints, and absence of upstream mirrors; removed after Python retirement |
| [`tests/vm_oracle_generated_tests.blood`](tests/vm_oracle_generated_tests.blood) | Generated deterministic Blood VM tests (43 test blocks) over real staged `elf`, `placement`, `memory`, and `vm` sources |
| [`tests/vm_adversarial_tests.blood`](tests/vm_adversarial_tests.blood) | Hand-written independent tests taking synthetic ELF bytes through real `LoadPlan.validate` → `Placement.place` → `MappingPlan.prepare`, plus permission helper checks |
| [`run.sh`](run.sh) | Prepared reproducible harness; requires an already-verified heavy-job scope (does not invoke Python/coordination gate directly) and keeps all scratch/cache under checkout `.bloodos/` |

## Deterministic oracle coverage (prepared, unexecuted)

- **Rollback / memory contract (13 cases):** exact 5-frame allocation order,
  `AlreadyMapped` second-allocation refusal, `OutOfMemory` precheck without mutation,
  uninitialized allocator refusal, forged page sum/descending/W^X prechecks, partial
  allocation rollback after `0..4` frames with bitmap/counter/paddr restoration, and
  a 40-frame/two-word bitmap rollback with allocation across the word boundary.
- **Page permissions (10 cases):** effective R/RX/RW descriptors over a mixed
  executable image, exact ceiling admission, denial of write/execute/read/empty
  ceilings (`PermissionDenied`, never silently dropped), invalid policy flags
  (`InvalidPolicy`), forged W+X plan refusal (`WriteExecDenied`), BSS-only executable
  refusal even under placement `AllowBssOnlyExec` (`ExecutableNotFileBacked`), and
  out-of-window placement refusal.
- **Placement bias (14 cases):** ET_DYN positive aligned bias (page/2-page/2 MiB),
  reservation-skipped bias, nonzero span/entry mapping, ET_EXEC fixed zero bias,
  exact top-of-user-range placement, forged bias/zero-bias/link-time-entry/kind/
  map-end placements refused (`PlacementMismatch`), and the pinned real Ubuntu `dash`
  fixture validated and placed through the real interfaces.
- **Unaligned file/BSS (6 cases):** exact `zero_prefix`/`file_bytes`/`zero_suffix`
  accounting and page offsets for single-page BSS, BSS page spill, unaligned file
  crossing a page boundary, tail spill, mixed aligned/unaligned segments, and
  unaligned BSS-only RW with zero file bytes.
- **Guards (20 cases incl. narrow buffers):** zero/one/both guard regions, ordered
  before/after descriptors, exact total-16 boundary, 17-page and total-17 refusals,
  window confinement and underflow, reservation conflicts before/after guards,
  image reservation conflict, page budget, and atomic `GuardBufferTooSmall` /
  `OutputTooSmall` with sentinel output buffers.
- **Real interfaces:** generated and adversarial tests call real
  `elf.LoadPlan.validate`, `elf.placement.Placement.place`, `memory.Allocator`,
  and `vm.MappingPlan.prepare`/`.allocate`; `run.sh` stages and `cmp`s the owning
  sources byte-for-byte and does not stage component tests.

## Static review outcome

Source review of [`components/vm/vm.blood`](../../components/vm/vm.blood) against
`components/elf/placement.blood` and `components/memory/memory.blood` found no
mismatch in the requested areas: ET_DYN page vaddrs add the verified placement bias;
ET_EXEC uses fixed link addresses; requested ELF flags are checked against the
policy ceiling and never silently dropped; BSS-only executables are refused after
placement; unaligned prefix/file/suffix accounting sums to `PAGE_SIZE`; guard ranges
are bounded, aligned, window-confined, and reservation-checked; and allocation
prechecks plus rollback clear `paddr` and free every frame acquired by the call.
This is a source inspection only, not a test result.

## Authorized execution recorded

The recorded run used the default coordination heavy-job gate (owned outside
this lane; Python gate code is no longer invoked by this lane's script). Run
`./verification/vm/run.sh` only inside an already-verified heavy-job scope:

```sh
./verification/vm/run.sh
```

`run.sh` records sanitized hashes/logs under `verification/vm/evidence/` and
removes all `.bloodos` scratch on exit. Historical observed totals were **46/46**
independent VM tests (43 generated + 3 adversarial) and **6/6** baseline
`components/vm/test.sh` VM tests; historical oracle checks and input-unchanged
checks passed. The updated script runs the Blood suites with Python oracle
generator/self-checks deferred (reduced coverage) and keeps input-unchanged
checks. Scope remains host-process mapping-plan evidence only: no page-table
installation, payload copy, actual mapping, execution, QEMU boot, or Ubuntu
compatibility claim.
