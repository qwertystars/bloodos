# components/vm/ agent rules

- **Ownership:** only edit `components/vm/` (source, tests, docs, scripts, evidence). Do
  not edit `components/elf/`, `components/memory/`, `components/*`, `coordination/`,
  `architecture/`, `boot/`, `toolchain/`, or root docs; no system packages, Git writes,
  or delegation without explicit instruction.
- **Guest purity / no heap:** `vm.blood` is the guest-compatible core. Keep it free of
  `std` services, heap/`Vec`/`Box`/`Map`/`Set`, libc/FFI, C/assembly source, linker
  scripts, host syscalls, and writable static data. Keep it in the pinned direct-x64
  standalone subset (integers, fixed arrays, slices, structs, enums, `fails`/`try`,
  loops, methods). `demo.blood` is standalone no-`std`; `vm_tests.blood` is host-process
  test source and must not be required by the guest core.
- **Consume real interfaces, never replicas:** `vm.blood` must use the real owning-lane
  contracts (`elf.LoadPlan`, shared `elf` validator helpers, `elf.placement.Placement`,
  `AddressWindow`, `Reservation`, `MAX_RESERVATIONS`, `memory.Allocator`,
  `memory.PAGE_SIZE`). Do **not** copy/mirror `elf.blood`, `placement.blood`, or
  `memory.blood` into this lane, and do not reimplement their validation/placement/
  allocator logic. `test.sh` stages the actual owning source files beside this package in
  private `.bloodos` scratch and verifies byte equality with `cmp`; the static audit
  checks interface symbols and absence of copies/reimplementations. Never edit the
  upstream owners to make this lane pass.
- **Mapping-plan invariants:** keep page and guard alignment at `PAGE_SIZE`; require
  `elf.PAGE_SIZE == memory.PAGE_SIZE`; revalidate both plan and placement consistency
  (including bias/span/entry/file/content/mapped/alignment equations and page-rounded
  segment non-overlap); refuse forged/inconsistent inputs with typed `VmError` variants.
  Keep `MappingPolicy.allowed_flags` as an explicit permission ceiling (denied requested
  bits fail `PermissionDenied`, never silently drop); enforce W^X on effective and
  forged page permissions (`WriteExecDenied`); always refuse BSS-only executable
  segments (`ExecutableNotFileBacked`) even if placement opted in. Keep `zero_prefix`,
  `file_bytes`, `zero_suffix` accounting exact (`sum == PAGE_SIZE`) for BSS, partial
  first/last pages, and page tails. Keep guard regions bounded by `MAX_GUARD_PAGES`,
  page-aligned, window-confined, and reservation-conflict checked. Keep all arithmetic
  checked and failure order deterministic; failed preparation must not partially write
  caller output buffers.
- **Memory contract and rollback:** allocate only through `memory.Allocator`
  (`is_initialized`, `free_count`, `allocate_frame`, `free_frame`) with caller-owned
  `[u64]` bitmap `state`; do not add hidden allocation, backing, or writable static
  state. Validate plan/page descriptors and precheck free frames before mutating; reject
  nonzero `paddr` (`AlreadyMapped`), invalid page sums/W^X, unaligned/zero frames
  (`BadFrame`), and insufficient frames (`OutOfMemory`). On any failure after partial
  allocation, roll back every frame allocated by that call and clear page `paddr` fields;
  never leave partial allocation behind. Preserve the adversarial bitmap-boundary fault
  rollback test and add regressions for semantic changes; do not weaken/remove tests to
  make a change pass.
- **Caller-owned bounded buffers:** page entries (`[MapPage]`), guard entries
  (`[GuardRegion]`), and memory bitmap (`[u64]`) are caller-provided slices. Never
  introduce an internal fixed-size cache that silently truncates a larger plan; refuse
  `OutputTooSmall`/`GuardBufferTooSmall` instead. Keep the `demo.blood` free of empty
  slice literals (`[]`) and runtime helper symbols so it builds Clang-free under a
  stripped `PATH`.
- **Scope honesty / non-claims:** this lane is a pure **mapping-plan model** only, not a
  mapper; independent verification is pending.
  Do not claim page-table installation, actual mapping, payload copy, zero-fill writes,
  relocation/linking/execution, stack setup, isolation, booted-guest, QEMU, loader
  conformance, Ubuntu compatibility, security, or performance results. Guard regions are
  descriptors only; `memory.BitmapStorage` writable/aliasing validation stays with the
  memory/boot contracts. Host VM tests and host-run standalone demo are not guest/OS
  evidence.
- **Verification order (§0 rule 6):** cheapest first, stop at first failure:
  1. `python3 -B coordination/scripts/heavy_job.py run -- ./components/vm/test.sh`
     (or `./components/vm/test.sh` only inside an already verified single-slot scope).
     `test.sh` first stages, builds, and runs the Blood-native static audit package
     (`scripts/package.blood`, `scripts/static_contract_check.blood`) with the pinned
     compiler (read-only source/interface audit + hashes; no lane compiler or VM test is
     invoked by the audit), then stages real upstream sources in private `.bloodos`
     scratch; unsets explicit `BLOOD_CACHE_DIR`/`BLOOD_PKG_CACHE`/`BLOOD_OBJ_CACHE` and
     sets `XDG_CACHE_HOME` under `.bloodos/cache` because the pinned compiler rejects an
     explicit cache override inside the enclosing git worktree; validates
     `BLOODOS_WORKSPACE_ROOT`/`BLOODOS_TOOLCHAIN`/`BLOODOS_VM_WORK`/`BLOODOS_VM_CACHE`
     containment; pins `TMPDIR`/cache under `.bloodos`; and cleans up. A pressure stop
     must be reported, never bypassed.
- **Evidence and handoff:** keep evidence under `components/vm/evidence/`; label static
  audit, host VM tests, and host-run standalone separately from booted-guest/loader/
  runtime results. Never fabricate evidence; record only command-produced output and
  update `HANDOFF.md` with exact commands/results. The `evidence/static-contract-check.txt`
  output is historical frozen evidence from the retired Python audit; the active audit is
  the Blood-native scripts package built/run by `test.sh`. `test-run.txt` is captured from
  the actual `test.sh` run and sanitized (checkout/scratch paths removed); raw logs stay
  only in `.bloodos` scratch and are cleaned.
- **Scratch and cleanup:** all temporary work belongs under `.bloodos/` (never outside
  the checkout or under `.bloodos/private`); leave no `__pycache__`, generated binaries,
  or build outputs in this lane. No Git writable operations and no delegation.
- **Dependencies/licenses:** no new third-party source or packages. The pinned Blood
  v0.0.23 compiler is a host build/test tool only (MIT, see `toolchain/LICENSE.blood`);
  preinstalled binutils are inspection-only; upstream fixture bytes remain governed by
  the elf lane's documented pins/licensing. Project license decision is outside this
  lane.
