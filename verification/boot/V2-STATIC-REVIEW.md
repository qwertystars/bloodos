# Static review of boot v2 and toolchain/ (gate recheck pending)

Scope: **static only** review of the latest `boot/` v2 milestone and `toolchain/`
emitter/patch/provisioning. No builds, provisioning, QEMU, heavy commands, tests, host
changes, Git writes, or delegation were performed. Writes are limited to new files under
`verification/boot/`; prior `verification/boot/REPORT.md` and `verification/boot/evidence/`
and all `boot/evidence/legacy-v1/`, `boot/out/legacy-v1/` files are preserved untouched.

## Outcome

The checked-in v2 artifacts are internally consistent with the v2 source, pinned hashes,
and stated layout. Static disassembly and binary parsing confirm: ELF32 multiboot1 image
with `flags=2` and valid checksum; setup preserves multiboot `EAX`/`EBX` into the handoff
page; GDT/IDT/long-mode setup and `#UD` handler are present as claimed; page-table
permissions match the payload/stack/handoff/bitmap NX/W^X claims (with the boot/IDT page
caveat below); payload is ELF64 static, freestanding (`ud2` stub/tail), has zero literal
`0f 05` bytes in executable segments, and the integer-overflow trap stub with code `1`
exists. Static provenance hashes match the pinned source tarball, patch, seed, compiled
compiler, and std-store evidence. Legacy v1 artifacts/evidence are preserved byte-for-byte
and match the prior verification hashes.

Static review also found concrete documentation, hardening, provenance, and test gaps
listed below. Runtime behavior (QEMU exits, memory probe results, deterministic rebuild,
provisioning from source) was **not** re-run in this pass and remains deferred.

## Independently confirmed statically

### Artifacts, hashes, and historical preservation

- Current artifacts match both `boot/out/SHA256SUMS` and
  [`boot/expected-sha256sums`](../../boot/expected-sha256sums):
  - `boot/out/boot-image.elf` SHA-256
    `809ddf3f7e2dc13acb41e4512986f200c2268050e7662275bcabab2345994340` (143,801 bytes)
  - `boot/out/kernel-payload.elf` SHA-256
    `fa6144fd4a1ea88d5c0f8ccfc8e589a21ccce31b76d389273c83f5d0dc04dc5a` (82,712 bytes)
- Legacy v1 preservation is intact:
  [`boot/out/legacy-v1/boot-image.elf`](../../boot/out/legacy-v1/boot-image.elf)
  (`7d0b9297…8453c`) and
  [`boot/out/legacy-v1/kernel-payload.elf`](../../boot/out/legacy-v1/kernel-payload.elf)
  (`56c97a2e…8a18ea`) match the v1 hashes recorded in the prior independent report and
  verify against `boot/out/legacy-v1/SHA256SUMS`.
- `boot/evidence/image-and-payload.txt`, `manual-qemu.txt`, and `test-run.txt` are
  byte-identical to their `boot/evidence/legacy-v1/` copies (hashes recorded in
  [`v2-static-provenance.log`](v2-evidence/v2-static-provenance.log)).
- Current v2 evidence record has 53 `PASS` / 0 `FAIL`
  ([`boot/evidence/v2-test-run.txt`](../../boot/evidence/v2-test-run.txt)); these runtime
  claims were not re-executed here.

### Pinned patch/provisioning provenance (hash/static audit)

- Patch `toolchain/patches/blood-freestanding.patch` SHA-256
  `c2db3cd77746466da1dc0cbc3ac61bc13a0b77f99e3a80c8f4c6eb1a73c3e8e0` matches
  [`boot/evidence/v2-provenance.txt`](../../boot/evidence/v2-provenance.txt), the stamp,
  and the cache key.
- Provision script SHA-256
  `3f7fb5fbb6079a96bbb6a8e2e624783fc0bb53185e49b314f4834f206f79556e` matches provenance.
- Source tarball SHA-256
  `18d244b5a0ae0c4ce81bee1432f41c2b8928bfb10f2713931ef7b0a049e77178`, seed archive
  `22bc7b4896607dfc0d69dab91db54416b94367b81646e77d12054f682866ec9a`, extracted seed
  compiler `94a976ef…d654`, provisioned compiler `5b1a8e55…8749`, and std-store
  `sysroot.k2` `d61d7221…16dc` all match the recorded provenance/stamp.
- The patch is a Blood-only unified diff (8 files, 16 hunks; adds `std/guest.blood`, no
  binary/foreign-source files). The added intrinsic bindings
  (`rt_slice_from_parts`, `rt_slice_mut_at`) correspond to existing snapshot intrinsics;
  `STANDALONE_START_BYTES=23` / `STANDALONE_TRAP_BYTES=41` match the emitter tail/padding
  expectations. Provenance and patch contents were not rebuilt/re-applied in this pass.
- Guest memory mirror is byte-identical to `components/memory/memory.blood` at pinned hash
  `8ec4dc1f604be66ed940e603aa453ed261751b9b42adafbef9d2ed28fc96e125`.

### Image structure, disassembly, and control flow

Evidence: [`v2-static-structure.log`](v2-evidence/v2-static-structure.log),
[`v2-disassembly.log`](v2-evidence/v2-disassembly.log),
[`v2-readelf-strings.log`](v2-evidence/v2-readelf-strings.log).

- ELF32 `ET_EXEC` `EM_386`, entry `0x100010`, 5 page-aligned non-overlapping `PT_LOAD`
  segments: boot `0x100000` (2 pages, `R E`), page tables `0x1000000` (5 pages, `RW`),
  stack/handoff/bitmap `0x2001000` (7 pages, `RW`), payload R `0x400000` (0x1208 bytes),
  payload RX `0x402000` (0x121b9 bytes). No dynamic section, relocations, or libc strings.
- Multiboot1 header is at file offset `0x1000`: magic `0x1badb002`, `flags=2` (memory
  info requested), checksum `0xe4524ffc`, sum zero.
- 87-byte setup at `0x100010` matches the emitter bytes and disassembles to: `cli`;
  `mov [0x2005000], eax` (multiboot magic); `mov [0x2005008], ebx` (info pointer) before
  any `EAX` clobber; `lgdt [0x1002f0]`; flat data segments `0x10`; `lidt [0x1003f0]`;
  `CR4 |= 0x220` (PAE|OSFXSR); `CR3=0x1000000`; `EFER |= 0x900` (LME|NXE);
  `CR0 |= 0x80010001` (PG|WP|PE); far jump `0x08:0x100300`.
- GDT at `0x100200` has null, 64-bit code (`0x9a/0xaf`), flat data (`0x92/0xcf`); GDT
  descriptor limit 23/base `0x100200`. IDTR limit 4095/base `0x101000`. Only IDT vector 6
  is populated: 64-bit interrupt gate `0x8e`, selector `0x0008`, IST 0, target `0x100380`;
  all other IDT entries are zero.
- 64-bit trampoline at `0x100300`: `cld`; `fninit`; `RSP=0x2004ff0`; `RAX=0x40b4b0`;
  `call rax`; `movzx eax,al`; `dx=0x501`; `out dx,eax`; `hlt`; `jmp $`. Payload entry
  stub at `0x402000` is `xor ebp,ebp; and rsp,-16; call rel32=0x94a5` targeting the same
  `0x40b4b0` main, followed by `ud2; hlt; jmp $` and 7 `int3` padding bytes. `0x40b4b0`
  calls the memory probe via prefilled GOT slot `0x401178→0x402150`, branches on its
  return, and otherwise executes the sum/mix path returning 42.
- Trap handler at `0x100380` is `mov eax,edi; mov dx,0x501; out dx,eax; hlt; jmp $`;
  `#UD` with compiler trap code `1` therefore produces QEMU exit `(1<<1)|1=3` as claimed
  in source/evidence. The payload contains freestanding trap stubs for codes `0x9`, `0x1`
  (integer overflow, `0x414130`), `0x4`, and `0xe0` (bounds, `0x414190`).
- Payload and image executable segments contain zero literal `0f 05` bytes; disassembly
  shows no syscall/sysenter/sysexit/sysret mnemonic (103 `ud2` occurrences). Payload
  `.text` is `0x402000..0x4141b9`; `.rodata`/`.got` is `0x400000..0x401208`, with GOT
  entries prefilled to absolute addresses and no relocations.

### Page-table permissions (matching the stated claims, with caveats below)

- `PML4[0]→0x1001003`, `PDPT[0]→0x1002003`. `PD[2]→PT_PAYLOAD 0x1004003`,
  `PD[8]=(0x1000083)|NX`, `PD[16]→PT_STACK 0x1003003`; all other PD entries are 2 MiB
  `0x83` identity pages.
- `PT_STACK[0]=0` (guard `0x2000000` not present); entries `[1..511]` map
  `0x2001000..0x201ff000` present+RW+supervisor+NX. This covers the 4-page stack
  `0x2001000..0x2004fff`, handoff page `0x2005000`, bitmap `0x2006000..0x2007fff`, and
  the rest of the 2 MiB window for QEMU multiboot metadata.
- `PT_PAYLOAD` maps the R segment pages `0x400000..0x401fff` present+NX+read-only, the RX
  segment pages `0x402000..0x414fff` present+read-only+executable, and leaves all other
  entries in `0x400000..0x5fffff` absent. Payload bytes are copied verbatim into the image
  with matching flags/addresses.

### Handoff/memory layout and reservations

- Handoff page static contents at `0x2005000`: version 1, magic `0x444f4c42` ("BLOD"),
  reserved count 7, bitmap base `0x2006000`, bitmap bytes `0x2000`, bitmap words 1024,
  window base `0`, window count 32768, slice header `{0x2006000, 1024}`. Runtime `EAX`/
  `EBX` fields are zero in the static image and are written by the setup.
- Static reserved table has exactly 7 ranges: boot `0x100000..0x102000`, page tables
  `0x1000000..0x1005000`, guard+stack `0x2000000..0x2005000`, handoff
  `0x2005000..0x2006000`, bitmap `0x2006000..0x2008000`, payload R
  `0x400000..0x401208`, payload RX `0x402000..0x4141b9`; slack is zero. These match
  `boot/kernel/main.blood` constants/offsets and `boot/MEMORY-HANDOFF.md`.
- Bitmap pages in the image are zeroed dedicated 2-page backing; stack pages are zeroed;
  guard page is absent from both image and page table. Static review of the mirrored
  allocator found validated window/storage/map bounds, atomic `reserve_range` checks,
  frame-state bit logic, and matching main-probe expected ranges/sequence. Runtime results
  (first free frame `0x102000`, map gap `0xa0000`, bitmap writes, allocations at 64/96/
  128 MiB) remain deferred.

## Static findings and risks before the next iteration

1. **Documentation contradiction on Linux-syscall-bearing artifacts (medium).**
   [`boot/README.md`](../../boot/README.md) says the only Linux-syscall-bearing artifact is
   a host-only negative-control build in private scratch. Preserved
   `boot/out/legacy-v1/{boot-image,kernel-payload}.elf` contain three literal `0f 05`
   bytes each (intentional v1 startup/trap tails; evidence in
   [`v2-syscall-and-legacy.log`](v2-evidence/v2-syscall-and-legacy.log)). Current v2
   artifacts are clean, but the legacy-v1 exception must be stated in README/AGENTS so
   historical artifacts are not mistaken for v2 purity failures.
2. **Boot/IDT page remains RWX in the page tables (medium hardening claim gap).**
   `PD[0]=0x83` maps `0..2 MiB` as supervisor RW+executable, covering boot code, GDT,
   IDT (`0x101000`), trampoline, and `#UD` handler; the ELF `R E` boot segment flag does
   not make it read-only at runtime. The verified W^X/NX refinements cover only payload,
   page-table, stack, handoff, and bitmap pages. State this explicitly or add finer 4 KiB
   boot-page mappings if bridge W^X is intended.
3. **Stack guard page is only a fault, not a handled overflow trap (medium wording).**
   `boot/MEMORY-HANDOFF.md` labels the absent guard page `absent (overflow traps)`, but
   the IDT has only vector 6 (`#UD`); vector 14 (`#PF`) is absent. A stack overflow hits
   an unhandled page fault and will double/triple fault rather than report through
   `isa-debug-exit`. Only compiler `ud2` traps are handled as claimed elsewhere.
4. **Guest address validation trusts `MAPPED_LIMIT` rather than mapped-present pages/RAM
   (medium).** `boot/kernel/main.blood` `checked_range` only checks `< 1 GiB`; raw
   `std.PhysRegion`/`phys_bytes_from_parts` slices for multiboot info/map/cmdline/
   bootloader/modules and `reserve_cstring` scans are formed from those pointers before
   confirming the pages are present/mapped or in usable RAM. The page tables contain holes
   (payload window outside segments, stack guard) and the loader is trusted QEMU. The
   handoff document's "bounded mapped addresses" is therefore stronger than the code;
   document the trusted-bootloader assumption or add page-table/availability checks before
   forming raw slices.
5. **Memory-probe verification/doc gaps (low/medium).**
   - `boot/kernel/main.blood` checks only the first and last page of each static
     reserved-table range (`frame_state(bitmap, start)` / `last_page`), not every page
     (payload `.text` spans 19 pages); the hardcoded expected ranges are page-checked, but
     the doc claim "Every reserved page is checked `Unavailable`" overstates multi-page
     payload/table coverage.
   - `reserve_cstring` checks only one page unavailable even if the string crosses a page
     boundary; the non-type-1 map loop probes only the first overlapping frame per entry.
   - `U64_MAX_MODS()` is dead for a 32-bit `mods_count` (cannot exceed the bound); table
     bounds rely on `checked_range`.
   - `MULTIBOOT_INFO_SIZE=116` extends beyond the classic 88-byte multiboot1 info layout
     (QEMU extended fields); it is checked only against `<1 GiB`, so the same mapped-page
     trust caveat applies.
6. **Emitter hardening/details (low/medium).**
   - Input size cap `MAX_PAYLOAD_BYTES` is checked inside `parse_payload` **after**
     `read_input` has already read the entire file into a `Vec`; a huge file can consume
     memory before rejection. The README's "bounded input" claim should be qualified or
     the read bounded before allocation.
   - `page_tables` duplicate-page check uses `pt.byte(at) != 0 && pt.byte(at+1) != 0`
     (`toolchain/boot_emit/main.blood:395`) rather than an OR/nonzero qword check. It
     misses existing entries whose second byte is zero (e.g., page `0x400000`); currently
     unreachable because parser requires page-aligned non-overlapping segments, but a
     latent defect if layout rules change.
   - `handoff_bytes` silently truncates the reserved table if it ever exceeds 16 entries
     (`main.blood:455`); current max is 9 (5 fixed + ≤4 payload), so unreachable today.
   - `input_path == output_path` is lexical only (aliases/symlinks not detected);
     executable syscall-opcode scan covers payload RX segments but not the boot bridge
     (current image is statically clean). Parser does not validate ELF OSABI/ABI version.
7. **Provisioning provenance verification is weaker than docs claim (medium).**
   [`toolchain/README.md`](../../toolchain/README.md) says the provisioner verifies the
   pinned tarball/seed. The script pins and verifies the source tarball hash, but it never
   verifies the seed archive hash or seed compiler hash against fixed constants;
   `PINNED_SEED_ARCHIVE_SHA` is only written to the stamp, and the cache key excludes the
   seed hash. It also validates patch/source/seed/compiler hashes on cache reuse but not
   `std-store/sysroot.k2` (existence only), while `v2-provenance.txt` records a sysroot
   hash. Current cache hashes match the evidence, but stale/tampered seed or std-store
   caches would not be rejected by the script; temp-deps Clang/LLD are existence-only.
8. **Heavy-job gate integration and publish error handling (process/low-medium).**
   `boot/test.sh` provisions/builds/QEMU directly and does not invoke
   `coordination/scripts/heavy_job.py`; README's `./boot/test.sh` command relies on an
   operator remembering the now-required `heavy_job.py preflight` / `run -- ...` wrapper
   from `boot/AGENTS.md`/`toolchain/AGENTS.md`. Also `boot/test.sh` uses `set -u` without
   `set -e`; the final publish block's `cp`/`chmod`/`sha256sum` are unchecked, so a publish
   failure could still reach `ok "published..."`/exit 0. The component memory byte-equality
   check is skipped if `components/memory/memory.blood` is absent rather than failing.
   `boot/README.md`/`toolchain/README.md` also still describe `toolchain/PROVENANCE.md` as
   "exact patch contents" while PROVENANCE summarizes and points at the patch file (minor).

## What this static pass proves and what remains runtime

**Static pass proves:** current v2 artifacts are the pinned bytes; the image header,
multiboot request/checksum, setup control flow, handoff writes, GDT/IDTR/IDT gate, trap
handler, trampoline call target, page tables/permissions, static reservation table,
memory mirror, payload freestanding stubs/zero-syscall invariant, and patch/provenance
hashes match the documented v2 design; legacy v1 files/evidence are preserved and
hash-consistent.

**Deferred runtime/heavy checks (not claimed as run):**
- Provision from pinned source tarball + patch in a fresh private scratch/cache and verify
  produced compiler/std-store hashes (existing cached compiler/std-store hashes match
  recorded provenance only).
- Full `boot/test.sh` (53 checks) under the user-wide `heavy_job.py` gate from an isolated
  copy, including deterministic emission, pinned artifact hashes, and all negative
  controls.
- QEMU 10.2.1 runs at `-m 64M/96M/128M` (exit 85), negative payload 83, overflow trap 3,
  `--skip-call` 1, `--hang` timeout 124, raw ELF64 exact exit 1, and trap/stub execution.
- Real QEMU multiboot map/cmdline/module reservation behavior, first-free-frame `0x102000`,
  bitmap mutation, allocation/free/alignment probe results, and absent-guard `#PF`
  behavior (unhandled as noted).
- Independent re-verification of `boot/evidence/v2-*` runtime records; no QEMU/build/test
  commands were executed here per static-only/gate-pending restriction.

## Evidence index

- [`v2-evidence/v2-static-structure.log`](v2-evidence/v2-static-structure.log) — ELF/header/
  program-header/page-table/handoff/reservation/payload byte-copy and trap-stub static
  parse.
- [`v2-evidence/v2-disassembly.log`](v2-evidence/v2-disassembly.log) — setup, trampoline,
  `#UD` handler, payload entry/main/trap stubs, syscall-mnemonic absence.
- [`v2-evidence/v2-readelf-strings.log`](v2-evidence/v2-readelf-strings.log) — `file`/
  `readelf`/strings/GOT inspection.
- [`v2-evidence/v2-static-provenance.log`](v2-evidence/v2-static-provenance.log) — hashes,
  pins, patch file list, cache stamp, memory mirror, legacy preservation, evidence counts.
- [`v2-evidence/v2-syscall-and-legacy.log`](v2-evidence/v2-syscall-and-legacy.log) — literal
  `0f 05` counts for v2 vs legacy-v1 artifacts and legacy hashes.
- Source references: [`boot/kernel/main.blood`](../../boot/kernel/main.blood),
  [`boot/kernel/memory.blood`](../../boot/kernel/memory.blood),
  [`boot/MEMORY-HANDOFF.md`](../../boot/MEMORY-HANDOFF.md),
  [`boot/test.sh`](../../boot/test.sh), [`boot/README.md`](../../boot/README.md),
  [`toolchain/boot_emit/main.blood`](../../toolchain/boot_emit/main.blood),
  [`toolchain/patches/blood-freestanding.patch`](../../toolchain/patches/blood-freestanding.patch),
  [`toolchain/scripts/provision_patched_toolchain.sh`](../../toolchain/scripts/provision_patched_toolchain.sh),
  [`toolchain/PROVENANCE.md`](../../toolchain/PROVENANCE.md),
  [`toolchain/README.md`](../../toolchain/README.md).
