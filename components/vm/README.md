# components/vm/ — pure Blood no-heap user mapping plan

Status: pure Blood **mapping-plan model** (mapping-plan scope only; independent
verification is pending) verified in the single-slot host-process run; not
actual-mapping or booted-guest evidence. This lane implements a pure Blood,
no-heap user virtual address space mapping-plan component for a future confined loader.
It consumes the real [`components/elf/`](../elf/README.md) validator/placement contracts
and the real [`components/memory/`](../memory/README.md) physical-frame allocator
contract. It does not map page tables, copy payload bytes, zero physical pages, create a
stack, resolve symbols, execute code, boot a guest, or claim Ubuntu
compatibility/isolation/security.

## Ownership and files

This lane owns only `components/vm/`. It never edits `components/elf/`,
`components/memory/`, `coordination/`, `architecture/`, or other lanes; no packages are
installed and no commits are created.

| Path | Role |
|---|---|
| [`vm.blood`](vm.blood) | Pure Blood core: `MappingPlan.prepare`, `MappingPlan.allocate`, bounded page/guard descriptors, permissions, zero-fill and rollback logic |
| [`vm_tests.blood`](vm_tests.blood) | Blood VM-engine tests using real pinned Ubuntu ELF metadata, real placement policy, and real memory allocator, plus adversarial controls |
| [`demo.blood`](demo.blood) | No-`std`, no-heap standalone direct-x64 self-test (`vm.demo.main`) over the staged real interfaces |
| [`package.blood`](package.blood) | Standalone package `vm`, entry `vm.demo.main`, `caps: []` |
| [`blood-lint.json`](blood-lint.json) | Lane lint allowances (`large_copy_struct`, `unwired_export`) |
| [`test.sh`](test.sh) | Reproducible lane check: static audit, byte-verified upstream staging in `.bloodos` scratch, `blood check`/`lint`/VM tests, standalone Clang-free build/inspect |
| [`scripts/package.blood`](scripts/package.blood), [`scripts/static_contract_check.blood`](scripts/static_contract_check.blood) | Blood-native read-only static source/interface audit package and SHA-256 pin generator |
| [`AGENTS.md`](AGENTS.md) | Lane ownership, purity, invariant, verification and scratch rules |
| [`HANDOFF.md`](HANDOFF.md) | Single-slot compilation handoff, deferred checks, and owner gaps |
| [`evidence/README.md`](evidence/README.md) | Evidence scope labels and index |
| [`evidence/static-contract-check.txt`](evidence/static-contract-check.txt) | Generated static audit output (no compiler/test execution) |
| [`evidence/test-run.txt`](evidence/test-run.txt) | Sanitized output of the single-slot heavy-job run of `test.sh` (6/6 VM tests, standalone demo exit 0) |

## Consuming real existing interfaces (no replicas)

Blood packages have no cross-directory source imports here, so the lane deliberately
does **not** copy `elf.blood`, `placement.blood`, or `memory.blood` into its tree.
Instead:

- `vm.blood` is written against the exact public types/functions in the owning lanes:
  `elf.LoadPlan`, `elf.LoadSegment`, `elf.Interpreter`, `elf.PF_*`, `elf.PAGE_SIZE`,
  `elf.USER_ADDR_LIMIT`, shared validator helpers (`elf.page_down/up`,
  `elf.ranges_overlap`, `elf.segment_flags_supported`,
  `elf.segment_flags_write_exec`, `elf.entry_in_exec_file_segment`,
  `elf.LoadSegment.is_zero`, `elf.Interpreter.metadata_consistent`),
  `elf.placement.Placement`, `elf.placement.AddressWindow`,
  `elf.placement.Reservation`, `elf.placement.MAX_RESERVATIONS`,
  `memory.Allocator`, and `memory.PAGE_SIZE`.
- `test.sh` stages the **real owning files** (`elf.blood`, `placement.blood`,
  `fixtures/ubuntu_fixtures.blood`, `memory.blood`) beside `vm.blood` in private
  `.bloodos` scratch and `cmp`s them byte-for-byte against the owners before building.
- The Blood-native `scripts/` audit package (`package.blood`,
  `static_contract_check.blood`) verifies the referenced upstream symbols exist,
  verifies no upstream symbol is reimplemented in `vm.blood`, and verifies no lane-local
  `elf.blood`/`placement.blood`/`memory.blood` mirror exists.

Budget/placement policy remains owned by `elf.placement`; physical frame state remains
owned by `memory.Allocator`. This lane only adds the page-by-page mapping plan between
those decisions and a future page-table/loader consumer.

## API

Namespace `vm`:

- `MapPage { vaddr, paddr, permissions, file_offset, file_bytes, zero_prefix, zero_suffix }`
  - one page descriptor; `vaddr` and allocated `paddr` are page-aligned;
  - `file_bytes + zero_prefix + zero_suffix == PAGE_SIZE`;
  - `Permissions { read, write, execute }` is the effective post-policy permission.
- `GuardRegion { start, end, page_count }` — unmapped guard interval descriptor.
- `MappingPolicy { allowed_flags, max_pages, guard_before_pages, guard_after_pages }`.
- `MappingPlan { kind, bias, entry, has_entry, map_start, map_end, page_count, guard_count }`.
- `MappingPlan.prepare(plan, placement, file_len, window, policy, reservations, mut pages, mut guards) -> MappingPlan fails { VmError }`
  - revalidates plan/placement consistency and mapping invariants;
  - validates window/reservations and guard ranges/conflicts;
  - enforces effective permission ceiling and W^X;
  - writes up to `pages.len()` descriptors and `guards.len()` guard entries only after
    all checks pass, so refusals do not partially modify output buffers.
- `MappingPlan.allocate(plan, mut pages, mut alloc, mut state) -> () fails { VmError }`
  - validates plan and page descriptors (page spans, descending/forged entries, W^X,
    already-populated `paddr`, zero-fill sums) before mutation;
  - requires initialized `memory.Allocator` and sufficient `free_count()`, then allocates
    one physical frame per page through `alloc.allocate_frame(mut state)`;
  - rejects unaligned/zero returned frames as `BadFrame`;
  - on any failure after partial allocation, frees every frame allocated by this call
    via `alloc.free_frame(mut state, paddr)`, restores page `paddr` fields to zero, and
    returns the original error (or `RollbackFailed` if rollback itself cannot complete).
- Helpers: `MapPage.empty`, `MapPage.zero_bytes`, `MapPage.covers_page`,
  `GuardRegion.empty`, `Permissions.none`, `Permissions.from_flags`,
  `Permissions.is_write_exec`, `Permissions.is_wx_safe`.
- Constants: `MAX_GUARD_PAGES = 16`, `MAX_GUARD_REGIONS = 2`.

## Invariants implemented

1. **No heap / no services:** `caps: []`; no `std`, `Vec`/`Box`, libc, FFI, syscalls,
   writable static data, or host allocation. Caller provides all buffers:
   `pages: [MapPage]`, `guards: [GuardRegion]`, and memory `[u64]` bitmap `state`.
2. **Real placement consumption:** `prepare` checks the supplied `Placement` against the
   validated `LoadPlan`: kind, segment count, alignment, content/mapped bytes, file
   length, bias/span/entry equations, and page-aligned map span. Forged placements fail
   `PlacementMismatch`; forged/inconsistent plans fail `InvalidPlan`/`WriteExecDenied`.
3. **Page alignment:** every mapped page, guard boundary, `span`, and `paddr` is a
   `PAGE_SIZE` multiple; `elf.PAGE_SIZE` must equal `memory.PAGE_SIZE` (`PageSizeMismatch`).
4. **Effective permissions and W^X:** requested ELF flags must be supported and must be
   a subset of `MappingPolicy.allowed_flags` (`PermissionDenied` otherwise; never silently
   dropped). W+X is rejected as `WriteExecDenied`; final `Permissions` are stored per page
   and must satisfy `is_wx_safe()`. BSS-only executable segments are always refused
   (`ExecutableNotFileBacked`) even if the caller's placement policy opted into
   `AllowBssOnlyExec`.
5. **Zero fill:** every descriptor explicitly accounts for all bytes in its page.
   `zero_prefix` covers bytes before a non-page-aligned segment start, `file_bytes` is
   the file-backed slice at `file_offset`, and `zero_suffix` covers BSS, page-tail
   padding, and bytes past `p_memsz` within the mapped page. A page never relies on stale
   frame contents or on the file payload being short.
6. **Guard regions:** optional before/after unmapped guard intervals are bounded by
   `MAX_GUARD_PAGES` total, page-aligned, confined to the caller window, and checked
   against every caller reservation (`GuardOutOfWindow`, `GuardConflict`). Guard
   descriptors are planning data only; the consumer must leave them unmapped.
7. **Checked arithmetic and deterministic refusal order:** all additions,
   multiplications, page-count sums, guard spans, and range checks use checked helpers
   (`ArithmeticOverflow`). Failure order is: page-size match → policy syntax/guards →
   plan invariants/arithmetic → placement consistency → window/reservation syntax and
   image conflicts → permission ceiling/W^X → page budget/output capacity → guard
   capacity/range/conflicts → output writes.
8. **Atomic memory commit:** `allocate` validates all inputs and prechecks
   `free_count()` before any allocation; after allocation begins, any partial failure
   rolls back all frames acquired by the call. A stale/corrupted bitmap with fewer truly
   free frames than `free_count()` exercises mid-allocation rollback without hiding it;
   see the adversarial test.
9. **Practical error surface:** every refusal is a typed `VmError` variant; success
   writes each page's `paddr` exactly once and returns unit.

## Tests and evidence

`vm_tests.blood` contains six host-process Blood VM tests:

- real pinned Ubuntu `dash` metadata validated by `elf.LoadPlan.validate`, placed by
  `elf.placement.Placement.place`, prepared into a 35-page plan with a trailing guard,
  and allocated through `memory.Allocator` from `MmapEntry` entries;
- BSS/partial-page zero-fill descriptors and effective permissions, including an
  unaligned first page (`zero_prefix`/`file_bytes`/`zero_suffix`);
- permission-ceiling refusal, invalid policy flags, direct/forged W^X refusal,
  `ExecutableNotFileBacked` for opted-in BSS-only executable metadata;
- bounded/aligned guard regions, window bounds, guard/reservation conflicts, page
  budget, and atomic bounded output buffer refusals;
- forged placement/plan/overflow controls, and atomic rejection of forged page entries
  before allocator mutation;
- normal frame allocation, double-allocation refusal, out-of-memory precheck, and
  bitmap-boundary fault injection that triggers partial allocation followed by full
  rollback.

Current checked-in evidence:

- [`evidence/static-contract-check.txt`](evidence/static-contract-check.txt), historical
  frozen output generated by the retired Python static audit (preserved under
  `.bloodos/work/python-retired/component-static/`). The active Blood-native audit package
  (`scripts/package.blood`, `scripts/static_contract_check.blood`) is staged, built/run by
  `test.sh` with the pinned compiler before the lane checks, and prints the static
  source/interface audit and SHA-256 pins; it is not a lane compiler/native test.
- [`evidence/test-run.txt`](evidence/test-run.txt), sanitized output of the actual
  single-slot run through the mandatory gate:
  `python3 -B coordination/scripts/heavy_job.py run -- ./components/vm/test.sh`.
  Observed: static audit PASS, byte-identical upstream staging PASS, `blood check` PASS,
  `blood lint` PASS (only upstream `memory` advice diagnostics), **6/6 VM tests passed**,
  standalone direct-x64 build PASS, static binary with no dynamic section and no writable
  LOAD segment, host demo exit 0.

`test.sh` stages the real upstream sources into private `.bloodos` scratch, verifies
byte equality, unsets explicit cache overrides and points `XDG_CACHE_HOME` at private
`.bloodos/cache` scratch (the pinned compiler rejects an explicit `BLOOD_CACHE_DIR`
inside the enclosing git worktree), then runs `blood check`, `blood lint`,
`blood test --engine vm .`, and the Clang-free standalone build/run/inspection. The
single-slot run caught and fixed a real mapping defect: prepared page vaddrs now include
the placement bias for ET_DYN (`vm.blood` `write_pages`) rather than emitting link-time
vaddrs.

## Limits and non-claims

- **Planning only:** no page-table/PML4 entry synthesis, physical mapping, TLB/cache
  maintenance, payload copy, actual zero-fill writes, relocation, dynamic linking,
  interpreter loading, stack allocation, syscall, or execution. A consumer must still
  implement mapping and verify writes/permissions at its own boundary.
- **Memory contract boundary:** `memory.Allocator` remains the sole physical-frame
  allocator. Its dedicated page-backed bitmap storage, writable mapping, and physical
  aliasing validation requirements stay with the memory/boot contracts (see
  [`components/memory/README.md`](../memory/README.md)); this lane does not add hidden
  backing or claim those checks.
- **No durability/teardown:** the plan does not model mapping teardown/unmap rollback
  after a successful allocation, page sharing, copy-on-write, refcounts, swap, NUMA,
  huge pages, 5-level paging (the plan stays inside the 47-bit lower canonical limit from
  `elf.USER_ADDR_LIMIT`), or SMP synchronization.
- **Guard semantics:** guard regions are unmapped descriptors only; hardware protection
  occurs only when the future page-table owner leaves them absent.
- **Evidence scope:** static audit, host VM tests, and host-run standalone binary checks
  are not booted-guest, QEMU, loader, isolation, Ubuntu-compatibility, or security
  evidence. Host VM tests do not execute Ubuntu ELF payloads. The standalone demo is
  host-run core evidence, not a guest OS image.
- **Fixture scope:** tests reuse the bounded hash-pinned Ubuntu metadata fixture owned
  by `components/elf/fixtures/` (staged read-only into scratch); no new fixture source or
  Ubuntu payload is stored in this lane.
- **Coordination:** `coordination/` is not edited by this lane; registering a component
  model entry/orchestration suite remains a coordination owner action after this
  single-slot run.

## Dependencies, licenses, and removal

No new third-party source or package was added. The pinned Blood v0.0.23 host compiler
(MIT, see `toolchain/LICENSE.blood`) is used only as a host build/test tool by the
deferred `test.sh`; the Blood VM tests need no Clang, and the standalone demo is built
with a stripped `PATH` and inspected as a static binary. All scratch is under
`<checkout>/.bloodos/tmp/` and `<checkout>/.bloodos/cache/` and is cleaned by `test.sh`.
Preinstalled `file`/`readelf`/`ldd`/`strings` (binutils) are inspection-only. The project
license decision remains outside this lane.
