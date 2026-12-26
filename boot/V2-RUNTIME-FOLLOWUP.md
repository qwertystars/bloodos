# Boot v2 remaining runtime and hardening issues (next iteration)

This file records findings from the independent static review
(`verification/boot/V2-STATIC-REVIEW.md`) that are intentionally left for a later runtime
iteration. The current static-hardening pass edits only `boot/` docs/tests and
`toolchain/` provisioning docs/script. It does **not** rebuild artifacts or run QEMU, and it
preserves `boot/out/*.elf`, `boot/expected-sha256sums`, `boot/out/legacy-v1/`,
`boot/evidence/legacy-v1/`, and all existing `boot/evidence/v2-*` evidence unchanged.

## Remaining hardening/runtime issues

1. **Boot/IDT identity page is still RWX (review finding 2).** `PD[0] = 0x83` maps
   `0x000000..0x1fffff` as a 2 MiB supervisor RWX page, covering setup, GDT, IDT, trampoline,
   and the `#UD` handler. The ELF `R E` flag is not a runtime page permission. Splitting this
   region into 4 KiB pages with RX boot code and read-only/NX GDT/IDT/handler is the next
   hardening change. Documentation now states the caveat explicitly.
2. **Guest raw-slice address validation trusts the QEMU multiboot loader (review finding 4).**
   `checked_range` bounds addresses below 1 GiB, but does not confirm present page-table
   entries or type-1 RAM before forming `std.PhysRegion` slices for multiboot info/map,
   cmdline, bootloader name, modules, or before scanning cstrings. Guard and payload-window
   holes are not checked. Next iteration: validate pointers/pages against a boot present-map
   or page-table walk plus map availability before raw slicing; or formally document the
   trusted-bootloader threat boundary.
3. **Memory-probe reservation coverage is partial (review finding 5).** Static handoff
   ranges are checked at their first and last pages only (payload `.text` spans multiple
   pages); `reserve_cstring` verifies one page after reservation even if the string crosses a
   page boundary; the non-type-1 map loop probes only the first frame of each entry.
   `MULTIBOOT_INFO_SIZE=116` extends beyond the classic 88-byte info block and relies on the
   same loader trust; `U64_MAX_MODS()` is dead for a 32-bit count. Next iteration: verify
   every page of every reserved range and exact string spans, check both entry ends, and
   narrow/document the multiboot info reservation.
4. **Emitter details (review finding 6).** The 16 MiB input cap is checked after
   `read_input` reads the whole file; a pre-read bounded/stat check is needed. The
   duplicate-page check in `page_tables` tests two bytes instead of an OR/nonzero qword
   though the parser currently makes it unreachable. The reserved range table silently
   truncates beyond 16 entries (currently unreachable), `input_path == output_path` is
   lexical only (symlink/alias not resolved), and OSABI/ABI version plus boot-bridge syscall
   scans are not validated. These are recorded rather than changed in the static-only pass.
5. **Guard page is not a handled trap (review finding 3).** Only vector 6 (`#UD`) is in
   the IDT; the absent stack guard page causes an unhandled `#PF`/double/triple fault, not
   an `isa-debug-exit` report. Documentation now states this correctly. A future iteration
   may add a `#PF` handler/diagnostic ABI if stack-overflow reporting is required.
6. **Runtime re-verification is deferred.** No provisioning-from-cold-scratch build,
   `boot/test.sh` execution, QEMU boot, or memory-probe rerun was performed in this static
   pass. The next heavy iteration (under the user-wide heavy-job gate) should:
   - cold-build the patched compiler/std-store from pinned inputs and verify fixed hashes;
   - run the self-gated `boot/test.sh` from an isolated copy, confirming all controls and
     staged publication checks still pass;
   - run QEMU 10.2.1 at `-m 64M/96M/128M` (exit 85), negative payload (83), overflow trap
     (3), `--skip-call` (1), `--hang` (124), raw ELF64 rejection (1), and the memory probe
     sequence (first free frame `0x102000`, bitmap mutation, reservation exclusions);
   - refresh provenance/evidence for the changed provisioning/test script while retaining
     the preserved v2 binaries and historical evidence for independent review.

## Static-hardening changes in this pass

- Finding 1: README/AGENTS now explicitly state legacy-v1 artifacts intentionally contain
  historical v1 `0f 05` startup/trap syscall tails and are not v2 purity failures; current v2
  guest artifacts remain syscall-clean.
- Finding 3: README/MEMORY-HANDOFF/AGENTS correct the guard-page claim to unhandled `#PF`
  (only `#UD` has an IDT gate).
- Finding 7: `toolchain/scripts/provision_patched_toolchain.sh` now verifies fixed hashes
  for patch, source tarball, seed archive, extracted seed compiler, temporary Clang/LLD
  binaries and `.deb` files, built compiler, and sealed `std-store/sysroot.k2`; cache reuse
  validates actual compiler and sysroot hashes, the cache key includes the seed compiler
  hash, and the legacy key is accepted only after the same full verification.
- Finding 8: `boot/test.sh` direct invocation re-execs through
  `coordination/scripts/heavy_job.py run --` and detects an already-verified scope
  (`BLOODOS_HEAVY_SERIAL=1`, `BLOODOS_BUILD_JOBS=1`, matching fixed scope cgroup and limits)
  to avoid nesting; the memory mirror is required and byte-checked; publication is staged,
  hash-verified, checked for copy/chmod/manifest/move failures, and reported as success only
  when all publication steps pass.
