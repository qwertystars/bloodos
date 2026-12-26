# Independent verification of `boot/` and `toolchain/` boot milestone

Scope: independent read-only verification of the boot milestone and its image emitter.
The only repository writes are in `verification/boot/`; all builds and tests ran in an
isolated scratch copy under `~/.cache/tmp/opencode/` with isolated `BLOOD_CACHE_DIR`
trees. No host packages were installed or changed, no commits were made, and no
delegation/subagents were used. Our verification did not write to the preserved shared
Blood cache (its workspace origins confirm our cache entries are in the isolated scratch
cache); concurrent writes from another lane's `bloodos-memory-lane/probe*` appeared in
the shared cache at 13:42–13:43 local and are not ours. The scratch directory was
removed after copying the logs below.

## Verification outcome

The milestone reproduces and works as a narrow QEMU smoke test: two independent
clean-cache builds from copied `boot/` + `toolchain/` sources produce byte-identical
artifacts that match the checked-in `boot/out/SHA256SUMS`; QEMU enters the Blood-emitted
image, switches to long mode, calls the compiled Blood `main` at `0x401020`, observes
`RAX=42` at the debug-exit `out`, and exits `85`. The negative controls behave as
claimed. The main findings before the next boot iteration are documentation/test gaps
(unreported compiler trap/abort Linux syscalls and lax negative-control assertions) and
unavoidable prototype-level boot/emitter safety assumptions, detailed below.

### 1. Isolated rebuild and reproducibility (confirmed)

- `blood check` passed for [`boot/kernel`](../../boot/kernel/main.blood),
  [`boot/tests/negative`](../../boot/tests/negative/main.blood), and
  [`toolchain/boot_emit`](../../toolchain/boot_emit/main.blood) (`ok: check`, exit 0 each).
- Two separate clean-cache builds from different scratch paths each passed the complete
  [`boot/test.sh`](../../boot/test.sh) suite 15/15 (`boot/test: 15 passed, 0 failed`),
  in 2.17 s and 2.80 s respectively, using the pinned Blood v0.0.23 compiler via
  `~/.cache/tmp/opencode/bloodos-toolchain/env.sh` and host QEMU 10.2.1.
  Evidence: [`rebuild-test.log`](evidence/rebuild-test.log),
  [`rebuild-test-2.log`](evidence/rebuild-test-2.log).
- The checked-in artifacts match both rebuilds byte-for-byte:
  - `boot-image.elf` SHA-256 `7d0b929708452763a9633f75fe48029721627c29780ed18889991143b698453c`
  - `kernel-payload.elf` SHA-256 `56c97a2eaeb48b2d3e894275c538a9907d215165ef52a03d75ed7e532c8a18ea`
  - Rebuilt host `boot-emit` is also identical across both builds
    (`9e3aaf5af047274deddb9ac234374c2e94f2c7213648048774a967b6b8b61105`).
  Evidence: [`artifact-hashes.log`](evidence/artifact-hashes.log),
  [`baseline.txt`](evidence/baseline.txt).
- Pinned toolchain archive hash matches its local `SHA256SUMS.txt`
  (`22bc7b48…ec9a`); extracted `blood`/`blood-dev` hashes match the archive members
  (`94a976ef…d654`, `ad40bb47…d583`). This confirms local archive/extraction
  consistency, not an independent upstream signature (the local checksum manifest is
  unsigned).
- Note for clean rebuilds: Blood refuses a `BLOOD_CACHE_DIR` writable by group/others
  (`cache path ... is not usable; ... chmod go-w`). Empty scratch caches must be mode
  `0700`; the test then populated 437 MB of cache and succeeded.

### 2. Artifact structure and purity (confirmed)

- `boot/out/boot-image.elf`: ELF32 `ET_EXEC`, `EM_386`, entry `0x100010`, 4 `PT_LOAD`
  segments, no section headers, no dynamic section, no relocations, no libc/ld-linux/
  glibc strings. Page-aligned file ranges are non-overlapping and image size equals the
  last segment end (29,497 bytes). Evidence:
  [`image-readelf.log`](evidence/image-readelf.log),
  [`image-structure.log`](evidence/image-structure.log).
- Multiboot1 header is at file offset `0x1000` inside the boot segment (within the
  multiboot 8 KiB scan window), magic `0x1badb002`, flags `0`, checksum `0xe4524ffe`
  (sum is zero mod 2^32).
- The 32-bit setup bytes at `0x100010..0x100053`, GDT at `0x100200` (null, 64-bit code
  `0x9a/0xaf`, flat data `0x92/0xcf`), LGDT descriptor at `0x1002f0` (limit 23, base
  `0x100200`), and 33-byte 64-bit trampoline at `0x100300..0x100321` match the bytes
  encoded in [`toolchain/boot_emit/main.blood`](../../toolchain/boot_emit/main.blood)
  exactly. Disassembly independently decodes `cli`, `lgdt`, PAE/CR3/LME/CR0 setup,
  far jump `0x08:0x100300`, `call rax` (`0x401020`), `movzx eax,al`, `out dx,eax`
  port `0x501`, `hlt`, `jmp $`. Evidence:
  [`disassembly.log`](evidence/disassembly.log).
- The page-table segment at `0x1000000` is exactly PML4[0]→`0x1001000`, PDPT[0]→
  `0x1002000`, and 512 present/RW 2 MiB identity-map PDEs; stack top `0x1003ff0` is in
  the final 4 KiB page after the three page-table pages.
- The payload is a stripped static ELF64 `ET_EXEC`, x86-64, entry `0x401000`, with two
  file-backed `PT_LOAD` segments (`0x400000` R: `.rodata`/`.got`, `0x401000` RX:
  `.text`), no dynamic section, no PT_INTERP, no relocations, and no libc strings.
  `.got[0]=0x401200` (`sum_to`) and `.got[1]=0x401310` (compiler trap helper) are
  pre-filled absolute addresses, so no relocation processing is needed in the guest.
  Both payload segments in the boot image are byte-for-byte copies of the payload's
  `PT_LOAD` bytes, with flags/sizes preserved.

### 3. Execution path and unused Linux syscall paths (confirmed)

- Manual QEMU controls: positive exit `85`; negative 41 payload exit `83`;
  `--skip-call` exit `1` with stderr empty; raw ELF64 payload rejected by QEMU
  (`Error loading uncompressed kernel without PVH ELF Note`) with exit `1`.
  Evidence: [`manual-qemu.log`](evidence/manual-qemu.log),
  [`qemu-raw-elf64.err`](evidence/qemu-raw-elf64.err),
  [`negative-controls.log`](evidence/negative-controls.log).
- QEMU `-d in_asm` trace shows guest execution only at: setup blocks
  `0x100010..0x10004c`, trampoline `0x100300`, compiled `main` `0x401020`, `sum_to`
  `0x401200` and its loop blocks, `main` continuation `0x40104f..0x401132`, and
  trampoline return/out blocks `0x100316`, `0x10031e`. No block exists at `0x401000`,
  `0x40100b`, `0x401013`, `0x401015`, `0x401310`, `0x401329`, or `0x401335`.
  Evidence: [`execution-path.log`](evidence/execution-path.log),
  [`qemu-inasm.log`](evidence/qemu-inasm.log).
- GDB via QEMU's gdbstub at the trampoline `out %eax,(%dx)` (`0x10031d`) independently
  confirms: `RIP=0x10031d`, `RAX=0x2a` (42), `RDX=0x501`, `RSP=0x1003ff0`,
  `CS=0x0008` 64-bit CPL0, `CR0=0x80000011 [PG ET PE]`, `CR3=0x1000000`,
  `CR4=0x20 [PAE]`, `EFER=0x500` (LME+LMA), GDT base `0x100200` limit `0x17`, IDT
  base `0`. Evidence: [`gdb-state.log`](evidence/gdb-state.log).
- **Unused Linux syscalls:** the payload text contains three `0f 05` (`syscall`)
  instructions:
  1. `0x401013`: compiler startup stub tail `movzbl %al,%edi; mov $0xe7,%eax; syscall`
     (`exit_group(42)`) — executed only by the *host* return test, evidenced by
     `strace` showing `exit_group(42)` on the host, never by the guest.
  2. `0x401329`: compiler trap helper `write(2, "blood trap: integer_overflow\n", 29)`
     (syscall 1).
  3. `0x401335`: trap helper `exit_group(101)` (syscall 231).
  The boot trampoline calls `main` directly at `0x401020`, so the startup stub return
  path is bypassed; the trap helper is reachable only through compiler overflow/panic
  branches (`0x401135`, `0x401144`, `0x401153`, `0x4011d5`, `0x4011e4`, `0x4012eb`,
  `0x4012fa`, all via GOT slot `0x400308`→`0x401310`) which are not taken on the positive
  path. Evidence: [`baseline.txt`](evidence/baseline.txt),
  [`negative-controls.log`](evidence/negative-controls.log),
  [`execution-path.log`](evidence/execution-path.log).
- `--skip-call` image contains trampoline `66 ba 01 05 31 c0 ef f4 eb fe` (no `call`),
  and its QEMU trace goes directly from setup to `0x100300`/`0x100307` and exits `1`,
  proving the `out` value is not hard-coded to `85`. Evidence:
  [`negative-controls.log`](evidence/negative-controls.log).

### 4. Negative and adversarial emitter controls (confirmed)

The baseline controls pass, and 24 additional independently crafted malformed/variant
inputs were all rejected with exit `1`, diagnostic, and no output file: empty/short/
non-ELF inputs, ELF32 class, big-endian, `ET_DYN`, AArch64, bad `phent`, 0/17 program
headers, past-EOF phdr table, zero `filesz`, `memsz != filesz`, segment past EOF,
vaddr below/at the boot window, segment spanning the page-table window, overlapping
`PT_LOAD` vaddrs, entry outside segments, wrong stub byte, call relative beyond the
1 MiB forward window, call target outside a segment, no `PT_LOAD`, and a 24-byte-entry
tail boundary case. CLI argument errors exit `2`; a >64-byte non-ELF input is rejected
at the magic check (`payload is not ELF`); valid input emits the exact expected hash.
Evidence: [`emitter-negatives.log`](evidence/emitter-negatives.log).

One behavioral nuance: if an output path already exists and the input is rejected, the
old output file is left untouched, not deleted. The test's "creates no image" assertion
only holds when the output path starts absent.

### 5. Host dependency tracing (confirmed)

- Payload build (`BLOOD_DEV_BACKEND=x64 BLOOD_DEV_STANDALONE=1`) performed only the
  `blood` executable `execve`; no Clang/LLD `execve` and no `libLLVM` open appeared in
  that build trace (the `blood` process itself loads host glibc; the emitted payload has
  no libc/dynamic section). Evidence:
  [`generate-trace.log`](evidence/generate-trace.log),
  [`strace-payload.log`](evidence/strace-payload.log).
- Host `boot.emit` build used Blood's normal host path: it opened host
  `libLLVM.so.22.1`, invoked `temp-deps/.../ld.lld` (which loaded
  `libLLVM.so.21.1`), and linked against host CRT/glibc (with `clang`/`lld` paths also
  probed). Thus the host emitter is not Blood-native/self-hosted; the guest payload and
  boot image are. Evidence: [`generate-trace.log`](evidence/generate-trace.log),
  [`strace-boot-emit-build.log`](evidence/strace-boot-emit-build.log).

## Findings and risks before the next boot iteration

These do not invalidate the narrow milestone, but should be fixed or explicitly tracked
before extending it.

1. **Documentation omission / honesty (medium):** `boot/README.md` and
   `toolchain/README.md` disclose only the startup stub's Linux `exit_group` tail.
   The payload also contains the compiler's trap/abort helper with Linux `write` and
   `exit_group` syscalls (`0x401310..0x401337`) reachable on checked-overflow paths.
   In the guest, `EFER.SCE` is not enabled (`EFER=0x500`) and no IDT is installed, so a
   trap/syscall would `#UD`/triple-fault instead of reporting. Update the docs to name
   both unreachable Linux-syscall paths and make the "no Linux syscall interface" wording
   precise: there is no guest syscall interface, but unreachable Linux-syscall machine
   code is present in the compiled payload.
2. **"Compiled Blood logic" scope nuance (low, wording):** the guest setup code, GDT/page
   tables, and trampoline are hand-encoded machine-code byte arrays inside the Blood
   emitter source, not code generated by a Blood compiler from Blood semantics. Only
   the payload's `main`/helpers are compiled Blood logic; the emitter is a Blood program
   that emits those bytes. The milestone contract is satisfied, but claims should not
   imply all guest machine code is compiler-generated.
3. **Guest boot safety assumptions (high for any kernel extension):**
   - No IDT/exception handler and no NMI handling; `cli` only masks maskable interrupts.
   - 1 GiB identity map has no `CR0.WP`, no `EFER.NXE`/NX bits, and maps page tables,
     stack, and payload all RWX; page tables are writable/executable from the guest.
   - Stack top `0x1003ff0` gives only `0xff0` bytes before the stack page; the next lower
     page is the page directory (`0x1002000`), so overflow corrupts page tables. There is
     no guard page or larger stack.
   - No `cld`/DF initialization before calling `main`, no x87/SSE/MXCSR state setup or
     `CR4.OSFXSR`, and no CPUID/feature check; the current compiler output happens not to
     depend on these, but the contract is implicit.
   - Multiboot `EAX` magic/`EBX` info pointer and memory map are ignored and clobbered;
     the multiboot header requests no info; this is not a kernel boot protocol.
   - Observation uses QEMU-specific `isa-debug-exit` port `0x501` and QEMU 10.2.1's
     multiboot loader; no serial/VGA/hardware output and no real-hardware claim.
4. **Emitter parser/assumptions and safety (medium):** source review and adversarial
   tests show validation happens before output and all tested malformed inputs are
   rejected, with no obvious out-of-bounds indexing under Blood bounds checks. Remaining
   assumptions/limitations:
   - The `main_addr == entry` check at `toolchain/boot_emit/main.blood` line 173 is
     unreachable/dead given `main_addr = entry + 11 + rel` with unsigned `rel` and
     `rel <= 0x100000`.
   - Stub validation checks only the first 7 opcode bytes plus the forward `rel32` and a
     minimum 24-byte file tail; it does not validate the tail bytes or require `main` to
     be in an executable/appropriate `PT_LOAD` segment.
   - Input ELF `p_paddr` is ignored (output paddr = vaddr); ELF version/OSABI/e_flags are
     not validated; arbitrary input `p_flags` are propagated (could emit W+X/wrong flags);
     overlapping input *file* ranges are not checked (only virtual overlap is).
   - Whole input is read into memory with no size cap; output is written in one direct
     `Fs.write` (not atomic/temp+rename); output equal to input is not rejected; a stale
     pre-existing output is not removed on validation failure.
   - Host emitter trusts host glibc/libLLVM/LLD from the temporary dependency root and
     accepts arbitrary input/output paths as a normal host tool; it is not a hardened
     security boundary.
5. **`boot/test.sh` coverage gaps (medium/low):**
   - Its 11-byte "non-ELF" input triggers only the `<64`-byte length check, not the ELF
     magic check; a >64-byte non-ELF case should be added.
   - `expect_nonzero_not` accepts any nonzero exit other than the forbidden value, so a
     QEMU timeout (`124`) or signal would count as a passing negative control (especially
     raw-ELF rejection). Pin exact expected exit codes (`1`) and optionally stderr text.
   - `boot/test.sh` regenerates `boot/out/SHA256SUMS` instead of comparing against a
     pinned expected hash, so artifact drift could pass if QEMU still exits `85`. Add a
     pinned-hash assertion (or compare to checked-in expected hashes).
   - No assertion pins QEMU version/loader behavior, multiboot header/checksum, GDT/page
     tables/trampoline bytes, payload segment byte-copy, or that no Linux syscall
     instructions execute in the guest path. These were independently verified here.
   - The script is not fully hermetic by itself: sourcing shared `env.sh` resets
     `BLOOD_CACHE_DIR` to the preserved cache, and it writes to `boot/out/`; use an
     isolated scratch copy plus `chmod 700` cache override as done for this verification.
     Minor: `set -u` without `set -e` can cascade failures (final fail count still catches).
6. **Documentation/evidence maintenance (low):** checked-in `boot/evidence/image-and-payload.txt`
   disassembly stops at `0x40123c`, omitting the trap helper at `0x401310`; consider
   including it or noting the truncation. Also note the payload retains source path
   strings (`main.blood:16`, etc.) used for trap diagnostics; no libc strings.

## What this milestone proves — and what it does not

**Proves:** with the pinned Blood v0.0.23 seed and the host-emitted multiboot wrapper,
Blood source in `boot/kernel/main.blood` compiles via the direct x64 standalone backend
to a static ELF64 payload whose compiled loop/arithmetic returns 42; the Blood-written
emitter deterministically wraps it in a valid static ELF32 multiboot image; QEMU enters
at `0x100010`, switches to 64-bit long mode with a 1 GiB identity map, calls the compiled
`main` at `0x401020`, and returns `(AL<<1)|1 = 85` via `isa-debug-exit`; changing Blood
source to 41 yields `83`; `--skip-call` yields `1`; malformed inputs are rejected; raw
ELF64 is not accepted directly by QEMU; artifacts are bit-reproducible across two clean
isolated rebuilds and match checked-in hashes.

**Does not prove:** that a BloodOS kernel/userland boots (there is no kernel, IDT,
syscall ABI, scheduler, memory manager, driver, filesystem, serial/display, init, or
userspace); that the guest is free of unreachable Linux-syscall/foreign-compiler-origin
machine bytes; that the toolchain is independent/self-hosted (official Blood seed, host
glibc, and host build via LLVM/Clang/LLD temp-deps remain); that hardware or non-QEMU
boot works; that the boot code is memory-safe/privilege-separated (RWX identity map, no
guard page, no exception handling); that the emitter is hardened against hostile inputs;
or any release-criteria/release-quality claim. See
[`coordination/release-criteria.json`](../../coordination/release-criteria.json) and
`coordination/` for the gates this milestone does not satisfy.

## Reproduction

```sh
source ~/.cache/tmp/opencode/bloodos-toolchain/env.sh
# Isolate sources and cache; Blood requires BLOOD_CACHE_DIR mode 0700.
S="$HOME/.cache/tmp/opencode/verify-boot-scratch"
rm -rf "$S" && mkdir -p "$S/work" "$S/cache" && chmod 700 "$S/cache"
cp -a boot toolchain "$S/"
export BLOOD_CACHE_DIR="$S/cache" BLOODOS_BOOT_WORK="$S/work"
export BLOODOS_TOOLCHAIN="$S/no-such-toolchain"   # keep test.sh from resetting cache
"$S/boot/test.sh"
# Manual controls / inspection (see evidence/ for exact outputs):
qemu-system-x86_64 -kernel "$S/work/boot-image.elf" -display none -serial none \
  -device isa-debug-exit,iobase=0x501,iosize=0x04 -no-reboot; echo $?
```

Raw evidence lives in:
[`baseline.txt`](evidence/baseline.txt),
[`artifact-hashes.log`](evidence/artifact-hashes.log),
[`rebuild-test.log`](evidence/rebuild-test.log),
[`rebuild-test-2.log`](evidence/rebuild-test-2.log),
[`image-readelf.log`](evidence/image-readelf.log),
[`image-structure.log`](evidence/image-structure.log),
[`disassembly.log`](evidence/disassembly.log),
[`manual-qemu.log`](evidence/manual-qemu.log),
[`qemu-raw-elf64.err`](evidence/qemu-raw-elf64.err),
[`execution-path.log`](evidence/execution-path.log),
[`qemu-inasm.log`](evidence/qemu-inasm.log),
[`gdb-state.log`](evidence/gdb-state.log),
[`gdb.cmd`](evidence/gdb.cmd),
[`emitter-negatives.log`](evidence/emitter-negatives.log),
[`negative-controls.log`](evidence/negative-controls.log),
[`host-payload-strace.log`](evidence/host-payload-strace.log),
[`generate-trace.log`](evidence/generate-trace.log),
[`strace-payload.log`](evidence/strace-payload.log), and
[`strace-boot-emit-build.log`](evidence/strace-boot-emit-build.log).
