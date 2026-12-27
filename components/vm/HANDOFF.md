# Handoff: components/vm mapping plan

## Dated correction (2026-12-27): Python static audit retired

The former `components/vm/scripts/static_contract_check.py` has been removed
from the public lane and preserved under
`.bloodos/work/python-retired/component-static/components/vm/scripts/static_contract_check.py`.
Active static source/interface auditing is now the Blood-native package under
`scripts/` (`package.blood`, `static_contract_check.blood`), staged and
built/run by `test.sh` with the pinned compiler. The recorded
`evidence/static-contract-check.txt` and `evidence/test-run.txt` command outputs
are historical frozen evidence and are unchanged; the prior heavy run below
predates this tooling-only change and was not rerun here.

## Current state

- Scope is the pure Blood **mapping-plan model** only; independent verification is
  pending. Host VM/standalone results are not actual mapping or booted-guest evidence.
- Implemented `components/vm/vm.blood`: pure Blood, no-heap, `caps: []` user virtual
  address space mapping plan consuming the real `components/elf` validator/placement
  interfaces and real `components/memory` `Allocator` contract.
- Implemented `components/vm/vm_tests.blood` (6 host-process Blood VM test blocks),
  `components/vm/demo.blood` (Clang-free standalone demo), `components/vm/package.blood`,
  `components/vm/blood-lint.json`, `components/vm/test.sh`, and the Blood-native
  static audit package under `scripts/` (`package.blood`,
  `static_contract_check.blood`).
- Added lane docs: `README.md`, `AGENTS.md`, `HANDOFF.md`, `evidence/README.md`.
- **Single-slot heavy run completed** through the default mandatory gate after preflight:
  `python3 -B coordination/scripts/heavy_job.py run -- ./components/vm/test.sh`.
  Result: static audit PASS; staged upstream sources byte-identical PASS; `blood check`
  PASS; `blood lint` PASS (only upstream `memory` advice diagnostics); **6/6 VM tests
  passed**; standalone direct-x64 build PASS; static binary, no dynamic section, no
  writable LOAD segment; host demo exit 0.
- Sanitized actual run output: `components/vm/evidence/test-run.txt`; static audit and
  SHA-256 pins: `components/vm/evidence/static-contract-check.txt`. Raw logs stayed only
  under `.bloodos/tmp` and were removed; no host paths or usernames are published.
- No Git writes, no delegation, no files outside `components/vm/` changed.

## Defects found and fixed during the single-slot run

1. **Compiler cache-override refusal:** pinned Blood v0.0.23 rejects an explicit
   `BLOOD_CACHE_DIR` located inside the enclosing git worktree (`WorkspaceStore.Error.
   CacheInsideCheckout`). `test.sh` now unsets explicit cache overrides and sets
   `XDG_CACHE_HOME` to private `.bloodos/cache` scratch; the default cache path outside
   the staged package root is accepted while all scratch remains under `.bloodos`.
2. **ET_DYN page vaddr bug:** prepared `MapPage.vaddr` descriptors used link-time
   addresses instead of `placement.bias + link_vaddr`; the real pinned `dash` test caught
   it. `write_pages` now adds the verified placement bias for output vaddrs while retaining
   link-time addresses for zero-fill/file-offset arithmetic; a regression assertion checks
   `pages[0].vaddr == mp.map_start`.

## Upstream inputs consumed (never edited/mirrored)

`test.sh` stages these exact owning-lane files into
`<checkout>/.bloodos/tmp/bloodos-vm-lane-<pid>/pkg/` and `cmp`s each against the source:

- `components/elf/elf.blood`
- `components/elf/placement.blood`
- `components/elf/fixtures/ubuntu_fixtures.blood`
- `components/memory/memory.blood`

No `elf.blood`/`placement.blood`/`memory.blood` copy exists in `components/vm/`. Current
SHA-256 pins are in `evidence/static-contract-check.txt`.

## Re-run command (serial, through the gate)

```sh
python3 -B coordination/scripts/heavy_job.py preflight
python3 -B coordination/scripts/heavy_job.py run -- ./components/vm/test.sh
```

`test.sh` builds and runs the Blood-native static audit first, stops on first
failure, and cleans its private `.bloodos/tmp` and `.bloodos/cache` scratch. If
the gate stops on pressure, report it and do not bypass.

## Owner gaps / follow-ups

- `coordination/` was not edited (other lane ownership). The coordination owner should
  decide whether to register a component-model entry and an orchestration suite for
  `components/vm/`; this lane makes no coordination claim.
- This lane does not implement actual page tables, payload copy, zero-fill writes,
  mapping installation, teardown/unmap rollback, stack layout, relocation, or guest
  execution. A future loader/page-table owner must consume the descriptors and enforce
  guards/W^X in hardware.
- `memory.BitmapStorage` writable backing and physical-aliasing validation remain boot/
  memory owner obligations; `MappingPlan.allocate` uses the raw `Allocator` state slice
  contract and documents that boundary.
- Licensing/provenance of the pinned Ubuntu fixture bytes remains with the `elf` lane;
  this lane stores no new fixture bytes or third-party source.
- Host VM/standalone evidence is not booted-guest, QEMU, loader, isolation,
  Ubuntu-compatibility, or security evidence.
