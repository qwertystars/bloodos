# toolchain/ — Blood boot image emitter and freestanding compiler patch

`toolchain/` owns the Blood-written host emitter and the pinned compiler/std patch
needed for guest-clean direct x64 payloads and boot memory slices.

## Exact paths

- `toolchain/boot_emit/main.blood` — current v3 Blood emitter: hardened ELF64 parser,
  freestanding stub/trap validation, full supervisor no-W+X 2 MiB/4 KiB page tables,
  TSS64/IST1 IDT gates, `#PF`/`#NP`/`#GP`/`#DF` safe-fault handlers, fixture modes, and
  reserved-range handoff page.
- `toolchain/boot_emit/package.blood` — standalone Blood package `boot.emit`.
- `toolchain/patches/blood-freestanding.patch` — single patch against the pinned Blood
  source snapshot (`blood-main-full.tar.gz` SHA-256
  `18d244b5a0ae0c4ce81bee1432f41c2b8928bfb10f2713931ef7b0a049e77178`).
- `toolchain/scripts/provision_patched_toolchain.sh` — fixed-digest verifier and dormant
  cold-provisioning script: verifies pinned tarball/seed/patch/temporary Clang-LLD/debs and
  rehashes cache artifacts. Its cold extraction, patch application, build and sealing path
  currently exits 77 unconditionally after input checks; it cannot produce a new toolchain
  until a reviewed Blood-native gate replaces that block. Cache reuse rehashes actual
  compiler and `std-store/sysroot.k2` bytes against fixed pins; the current legacy cache
  key/stamp does not contain every verified digest.
- `toolchain/PROVENANCE.md` — patch summary, fixed pins/cache validation, invocation,
  removal and dependency boundaries (full diff lives in `toolchain/patches/blood-freestanding.patch`).
- `toolchain/LICENSE.blood` — upstream Blood MIT license.
- Preserved v2 emitter/scripts/patch source is frozen at `boot/evidence/v2-source/`;
  v2 artifacts/pins/evidence remain at `boot/out/` and `boot/expected-sha256sums`.
  See `boot/V3-INTEGRATION-HANDOFF.md`.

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

## Emitter contract (v3 candidate)

Input is an ELF64 little-endian `ET_EXEC` x86-64 payload from the patched freestanding
backend: 1–4 non-overlapping `PT_LOAD` segments, `R` or `RX` flags only, `memsz == filesz`,
`paddr == vaddr`, 4 KiB alignment, within the `0x400000..0x600000` window, exact pinned
freestanding start stub and tail, executable aligned `main` at the call target after the
stub, and no `0f 05` in executable segments. Input cap is 16 MiB enforced after reading the
input into memory (a pre-allocation read bound remains a tracked hardening item); malformed
or oversized inputs are rejected before any output write; input == output is refused; output
is written atomically; existing outputs are preserved on rejected input.

Output is a deterministic ELF32 multiboot1 `ET_EXEC` with multiboot flags 2 (memory info),
boot segment `0x100000..0x103000` (RX code page, RW+NX GDT/TSS page, R+NX IDT page), page
tables `0x1000000..0x1007000`, stack/handoff/bitmap segment `0x2001000..0x2008000`, normal
guard page `0x2000000` absent, handoff page `0x2005000`, bitmap pages
`0x2006000..0x2008000`, exception guard `0x200f000` absent, exception IST1 stack segment
`0x2010000..0x2014000`, and payload segments copied verbatim with exact R+NX/RX mappings.
Full layout, TSS/IDT gates, safe-fault ABI, and handoff ABI are in
`boot/MEMORY-HANDOFF.md` and `boot/hardening-specs/`. Fixture emitter modes `--fixture-df`
(clears present bit of IDT[11] so #NP delivery fails as #DF) and `--fixture-rsvd` (sets
reserved PTE bit 40 at 0x500000) generate fixed synthetic QEMU fault controls.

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
  set `BLOODOS_TOOLCHAIN` and `TMPDIR` under `.bloodos/` and avoid explicit
  `BLOOD_CACHE_DIR` inside the git worktree (the pinned compiler rejects it; use
  `XDG_CACHE_HOME` inside the allowed scratch or the checkout env). Nothing is installed
  system-wide.
- Provisioning verifies fixed digests for the patch, source tarball, seed archive/extracted
  compiler, temporary Clang/LLD binaries and debs before using a cache. Cache reuse
  separately rehashes the actual compiler and sysroot bytes against fixed pins; the current
  legacy cache key covers only patch/tarball prefixes and its legacy stamp omits the sysroot
  field (see [`toolchain/PROVENANCE.md`](PROVENANCE.md)). `ld.lld` must resolve to the
  pinned `lld` file. Cold cache misses and the dormant cold-build path are refused with exit
  77; built-output pins are historical, not a current build check. Provisioning output lives
  under `$TOOL/freestanding-toolchain/<key>/`; the source tarball defaults to
  `$TOOL/source/blood-main-full.tar.gz` (explicit `BLOOD_SOURCE_TARBALL` overrides it).
- Cold provisioning completion and duration are unproven: preserved
  [`verification/boot/compiler-memory/README.md`](../verification/boot/compiler-memory/README.md)
  records a timeout and stopped diagnostics with no cold compiler/std-store digest. Only the
  existing warm cache artifacts can be checked on invocation with
  `bash toolchain/scripts/check_provision_refusals.sh`; local run on 2026-12-28 reported
  `PASS: warm lookup, cold refusal, symlink refusal and linker identity`. This host-only
  check does not execute a compiler. Do not state a cold timing or claim reproducible
  cold builds.
- The guest payload/image are self-contained static ELF files with no libc/dynamic section,
  no Clang/LLVM code, and no foreign boot code. Removal of host dependencies becomes
  possible once a self-hosted Blood compiler/emitter does not need the seed/temporary Clang.

## Commands and current gate status

The public Python heavy-job gate was retired on 2026-12-27 and is absent; heavy execution
remains blocked/deferred until a reviewed Blood-native replacement is implemented and
independently verified. Do not invoke or advertise the retired Python gate, wrap it, repeat
retired commands, or bypass the block. Current `boot/test.sh` fails closed with exit 77
before scratch writes or external tool calls and is not a runnable acceptance path. The
preserved suite still pins QEMU 10.2.1, requires the byte-identical pinned
`components/memory/memory.blood` mirror, checks v3 artifact hashes in
`boot/expected-sha256sums.v3`, and is designed to publish only to `boot/out/v3/` when a
reviewed replacement gate re-enables it. Provisioning invocation and cache-key/stamp versus
actual digest-check details are documented in
[`toolchain/PROVENANCE.md`](PROVENANCE.md); cold provisioning completion/timing is unproven
and must not be claimed. Preserved `boot/out/` v2 artifacts/pins, `boot/evidence/v2-*`, and
`boot/evidence/v2-source/` remain unchanged. Legacy `boot/out/legacy-v1/` and
`boot/evidence/legacy-v1/` artifacts intentionally contain v1 syscall tails and are
historical evidence only. Prior independent v3 static/warm-runtime review is recorded at
[`verification/boot/v3/REPORT.md`](../verification/boot/v3/REPORT.md); it is historical
evidence (with retired Python checkers), not a rerun of the current shell-only suite. See
[`boot/README.md`](../boot/README.md), `boot/V3-INTEGRATION-HANDOFF.md` (preserved historical
handoff), `boot/V2-RUNTIME-FOLLOWUP.md`, [`toolchain/PROVENANCE.md`](PROVENANCE.md), and
[`toolchain/AGENTS.md`](AGENTS.md) for remaining issues and ownership rules.
