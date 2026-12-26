# toolchain/ — Blood boot image emitter and freestanding compiler patch

`toolchain/` owns the Blood-written host emitter and the reproducible compiler/std patch
needed for guest-clean direct x64 payloads and boot memory slices.

## Exact paths

- `toolchain/boot_emit/main.blood` — Blood v2 emitter: hardened ELF64 parser, freestanding
  stub/trap validation, W^X/NX page tables, IDT `#UD` handler, stack guard page, dedicated
  bitmap backing pages, reserved-range handoff page, ELF32 writer.
- `toolchain/boot_emit/package.blood` — standalone Blood package `boot.emit`.
- `toolchain/patches/blood-freestanding.patch` — single patch against the pinned Blood
  source snapshot (`blood-main-full.tar.gz` SHA-256
  `18d244b5a0ae0c4ce81bee1432f41c2b8928bfb10f2713931ef7b0a049e77178`).
- `toolchain/scripts/provision_patched_toolchain.sh` — verifies the pinned tarball/seed,
  extracts into private scratch, applies the patch, builds `blood.drive.main`, seals the
  matching `std-store`, and stamps the cache with patch/source/seed/compiler hashes.
- `toolchain/PROVENANCE.md` — patch summary, fixed pins/cache validation, invocation,
  removal and dependency boundaries (full diff lives in `toolchain/patches/blood-freestanding.patch`).
- `toolchain/LICENSE.blood` — upstream Blood MIT license.

## Guest-clean emission

`BLOOD_DEV_BACKEND=x64 BLOOD_DEV_STANDALONE=freestanding` builds a static ELF64 whose
startup and trap stubs use no Linux syscall path (`0f 05` absent from executable segments):
startup tail `ud2; hlt; jmp $`, trap stub `mov edi, <stable trap code>; ud2; hlt; jmp $`.
`integer_overflow` encodes code 1; the boot IDT handler forwards `EDI` to `isa-debug-exit`,
so overflow is observable as exit 3. Older `BLOOD_DEV_STANDALONE=1` Linux standalone mode
is retained for host-only controls and existing tests.

The patch also adds `std/guest.blood`: `std.PhysRegion` plus intrinsic bindings
`std.phys_bytes_from_parts` and `std.phys_words_mut_at<T>`, gated by `std.Unsafe`. They are
direct intrinsic bindings because the direct standalone backend does not link precompiled
`std` wrapper function bodies into a user program. The standalone ELF emitter also supplies
the internal read-only 64-byte-aligned `__blood_buf_empty` sentinel, so no runtime prelude
import is needed.

## Emitter contract (v2)

Input is an ELF64 little-endian `ET_EXEC` x86-64 payload from the patched freestanding
backend: 1–4 non-overlapping `PT_LOAD` segments, `R` or `RX` flags only, `memsz == filesz`,
`paddr == vaddr`, 4 KiB alignment, within the `0x400000..0x600000` window, exact pinned
freestanding start stub and tail, executable aligned `main` at the call target after the
stub, and no `0f 05` in executable segments. Input cap is 16 MiB enforced after reading the input into memory (a pre-allocation read
bound remains a tracked hardening item); malformed or oversized inputs are rejected before
any output write; input == output is refused; output is written atomically; existing
outputs are preserved on rejected input.

Output is a deterministic ELF32 multiboot1 `ET_EXEC` with multiboot flags 2 (memory info),
boot segment `0x100000..0x102000` (IDT at `0x101000`), page tables
`0x1000000..0x1005000`, stack/handoff/bitmap segment `0x2001000..0x2008000`, guard page
`0x2000000` absent, handoff page `0x2005000`, bitmap pages `0x2006000..0x2008000`, and
payload segments copied verbatim. Full layout and handoff ABI are in
`boot/MEMORY-HANDOFF.md`.

## Host build dependencies and removal

- Host builds need the pinned v0.0.23 seed compiler (`$TOOL/v0.0.23/blood`, archive SHA-256
  `22bc7b48…ec9a`), temporary extracted Ubuntu Clang/LLD under
  `<checkout>/.bloodos/toolchains/bloodos-toolchain/temp-deps/root/`, and host glibc/libLLVM.
  Scripts resolve the checkout root dynamically; explicit `BLOODOS_WORKSPACE_ROOT` must
  be this checkout or an isolated checkout under `.bloodos/` (never private), and
  `BLOODOS_TOOLCHAIN`/`BLOODOS_PATCHED_TOOLCHAIN`/input overrides must resolve inside
  checkout `.bloodos/` without symlink, traversal, or external paths. They use
  `.bloodos/tmp`/`.bloodos/cache` per job with `TMPDIR`/`TMP`/`TEMP` set before work;
  direct `blood` commands must source `.bloodos/toolchains/bloodos-toolchain/env.sh` or
  set `BLOODOS_TOOLCHAIN`, `BLOOD_CACHE_DIR`, and `TMPDIR` under `.bloodos/`.
  Nothing is installed system-wide.
- Provisioning verifies fixed hashes for the patch, source tarball, seed archive/extracted
  compiler, temporary Clang/LLD binaries and debs, built compiler, and sealed
  `std-store/sysroot.k2` before cache reuse or build output commitment. Provisioning output
  lives under `$TOOL/freestanding-toolchain/<key>/`; the pinned source tarball is cached at
  `$TOOL/source/blood-main-full.tar.gz` (or overridden by `BLOOD_SOURCE_TARBALL`).
- The guest payload/image are self-contained static ELF files with no libc/dynamic section,
  no Clang/LLVM code, and no foreign boot code. Removal of host dependencies becomes
  possible once a self-hosted Blood compiler/emitter does not need the seed/temporary Clang.

## Commands

```sh
# Reprovision (reuses a fully hash-verified stamped cache; ~10.5 min serial when cold)
toolchain/scripts/provision_patched_toolchain.sh
eval "$(toolchain/scripts/provision_patched_toolchain.sh)"

# Supported acceptance entry point (self-gates through heavy_job.py without nesting)
cd <checkout>
./boot/test.sh
```

`boot/test.sh` pins QEMU 10.2.1, requires the byte-identical pinned
`components/memory/memory.blood` mirror, and checks the artifact hashes in
`boot/expected-sha256sums` before staged checked publication. Legacy `boot/out/legacy-v1/`
and `boot/evidence/legacy-v1/` artifacts intentionally contain v1 syscall tails and are
historical evidence only. See `boot/README.md`, `boot/V2-RUNTIME-FOLLOWUP.md`,
`toolchain/PROVENANCE.md`, and `toolchain/AGENTS.md` for remaining issues and ownership rules.
