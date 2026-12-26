# ADR-0003: Compiler, freestanding runtime, and bootstrap boundary

- **Status:** Proposed provisionally for experiments; depends on gates G1/G8.
- **Related:** [ADR-0001](ADR-0001-architecture-shape.md), [ADR-0002](ADR-0002-boot-and-platform.md),
  [../EXPERIMENTS.md](../EXPERIMENTS.md) E01/E02/E04, [../GATES.md](../GATES.md) G1/G8.

## Context and evidence

[research/blood/REPORT.md](../../research/blood/REPORT.md) and `research/blood/evidence/` establish:

- The Blood compiler is self-hosted in source but cold start uses a pinned prebuilt v0.0.23 seed
  (release tag commit differs from inspected dev HEAD); normal native builds load LLVM through
  `libLLVM`, require Clang/LLD to link, and produce glibc-dependent PIE/dynamic outputs.
- Native runtime/std is libc-coupled: `std.rt.RtSys`/`std.os.Libc` references span hundreds of
  files; native `rt.ll` imports libc allocation/IO/signal/TLS functions.
- The only freestanding target is Wasm32 (`TargetOsKind.Unknown`), its runtime is 32-bit/
  Wasm-shaped, and no native bare-metal/kernel target exists.
- The Blood-native x64 direct backend exists and emits static raw-syscall ELF for a trivial entry,
  but rejects writable data/BSS, heap/`Vec`, LLVM type glue, general runtime imports, and kernel
  entry formats; heap programs fall back to a shipped GCC/LLD-built runtime `.so`.
- Blood is early pre-alpha: ownership rule 15 is unimplemented, `std.Unsafe`/FFI exist, crypto/TLS
  are unaudited, and memory safety is documented as depending on compiler/runtime/std/native code.
- The boot emitter is built with the normal host toolchain; only the guest payload uses the
  patched standalone/freestanding backend. Boot images are not proof of an all-Blood production
  build path. Preserved v2 provenance
  ([verification/boot/V2-STATIC-REVIEW.md](../../verification/boot/V2-STATIC-REVIEW.md),
  [boot/evidence/v2-provenance.txt](../../boot/evidence/v2-provenance.txt)) and frozen source
  snapshot [boot/evidence/v2-source/SHA256SUMS](../../boot/evidence/v2-source/SHA256SUMS) pin the
  Blood-only freestanding compiler/std patch/provisioning script/source/seed/patch/Clang/LLD/std-store
  hashes; host emitter/compiler build still uses host LLVM/LLD/libc/temp-deps. Current tracked
  source/artifacts are the additive v3 candidate
  ([boot/V3-INTEGRATION-HANDOFF.md](../../boot/V3-INTEGRATION-HANDOFF.md),
  [boot/expected-sha256sums.v3](../../boot/expected-sha256sums.v3),
  [verification/boot/v3/REPORT.md](../../verification/boot/v3/REPORT.md)) sharing unchanged support
  pins; v2/v3 guest payloads are ELF64 static freestanding (`ud2` trap stubs), zero literal `0f 05`,
  no dynamic section/libc strings; historical v1 separately contained trap-helper Linux syscalls.
  Local v0.0.23 checksum manifest is unsigned. V3 self-run acceptance is own checks only (87/0 +
  53/0) and predates static control corrections; independent static review recorded 95/0 and
  corrections were addressed; independent
  [verification/boot/v3/REPORT.md](../../verification/boot/v3/REPORT.md) now records static 95/0
  and gated warm runtime 88/0 `boot/test.sh` + 81/81 runtime/GDB checks on warm toolchain only,
  offline early-map 15/15 remains synthetic reference only. Cold provisioning from tarball+patch,
  booted-guest early-map rejection harness, kernel/booted-guest system, or self-host closure
  remains absent. Memory storage rechecks verify host storage/fixtures
  ([verification/memory/RECHECK.md](../../verification/memory/RECHECK.md),
  [RECHECK-UPDATE.md](../../verification/memory/RECHECK-UPDATE.md)); v2/v3 probes independently
  observe memory/handoff/bitmap/fault controls at probe-call granularity (warm-toolchain probe
  evidence, not cold provisioning).

Historical/literature evidence: trusting a self-hosting compiler without an audited/diverse
bootstrap does not establish trust (P4, P40; PP-12/PP-16); language safety shifts TCB to compiler/
unsafe/runtime, not eliminates it (P29/P32–P35).

## Decision (provisional)

1. **Build a native freestanding Blood target/profile** distinct from Wasm's `Unknown` OS tag,
   covering pointer width, calling convention, object/ELF emission, boot/kernel entry expectations,
   and tests. No reusing Wasm target identity for native.
2. **Generalize the freestanding runtime to 64-bit native** with a non-Wasm page source, zero-libc
   allocator/traps/`RtSys` backend, and a kernel/system runtime mode that never imports libc.
   Kernel/system runtime relies on explicit platform memory/event primitives, not host libc.
3. **Extend the Blood-native backend** (x64 first) for writable `.data`/`.bss`, relocations,
   constants/type glue, runtime imports within the approved runtime boundary, entry formats, and
   the language subset required by kernel/services/compiler. LLVM/LLVM-IR/Clang/LLD may remain a
   development-only fallback outside the guest/production claim, always labelled temporary.
4. **Create a thin, audited platform-intrinsic boundary** for operations Blood cannot express
   safely/high-level (e.g., privileged mode transitions, page-table/CR/IDT/MSR/I/O/DMA setup or
   equivalent). Every primitive has a declared contract, pre/postconditions, unsafe/FFI audit,
   tests, and is minimized; no C runtime/libc shims in base. Whether implemented as compiler
   intrinsics or a tiny Blood-generated stub is an experiment, not frozen ABI.
5. **Replace libc-coupled std for the base subset** with Blood OS syscall/service backends
   (memory, threads/TLS, files, clocks, processes, IPC); port/reimplement only the subset needed,
   tracking `std.os.Libc` references to closure. Compatibility domains do not justify libc in base.
6. **Make self-host closure explicit and reproducible.** Define bootstrap stages and trust:
   enumerate pinned seed, host tools, source archive, signatures/keys, and build cache inputs;
   generate trace showing no `libLLVM`/`clang`/`ld.lld`/dynamic libc in the production/guest path;
   run independent/diverse rebuild or equivalent trust-reduction experiment; record artifact
   hashes and removal criteria for temporary host/seed dependencies (existing `temp-deps`/seed/cache
   in research evidence are temporary until replaced).
7. **Gate security claims on language/compiler/unsafe evidence.** Do not call Blood memory-safe/
   secure for kernel purposes until ownership/unsafe/FFI/DMA boundary tests, compiler correctness
   checks, and crypto/TLS audit pass. Hardware domains remain primary isolation.

## Alternatives considered

| Alternative | Why not provisional choice |
|---|---|
| Continue LLVM/Clang + glibc indefinitely | Violates all-Blood base/independence goal, keeps foreign TCB/toolchain and host libc in guest; acceptable only as explicitly temporary dev fallback while native path is built |
| Write kernel/services in C or assembly with Blood elsewhere | Contradicts all-Blood goal except minimal audited platform intrinsics; imports foreign TCB/toolchain; not selected |
| Port compiler to another language/stack | Adds new foreign bootstrap/language and does not solve kernel/runtime target; not needed if native backend path works |
| Use Wasm as system target/unikernel runtime | Freestanding wasm works as a probe, but not a native desktop/server/hardware kernel path; may be an option for confined components later, not base |
| Rely on experimental external Z80/other port | Evidence is small appliance/emulator-specific with limits; not production breadth |
| **Native freestanding Blood runtime + extended native backend + minimal audited platform boundary** | **Selected provisional**; directly addresses root causes with incremental tests and no frozen ABI; demands substantial compiler work but aligns with all-Blood/self-host goal |
| Compiler intrinsics vs tiny generated stubs vs C shim | Intrinsics/generated stub allowed only if minimal/audited; C shim rejected for base because it imports foreign runtime/toolchain; choose by experiment |

## Falsifiable tests

- **E01:** native target is recognized and emits freestanding IR/ELF; emitted artifacts declare no
  libc or foreign runtime imports and no unsupported silent fallback. Falsified on unrecognized
  target, libc/LLVM symbol leak, or host-target fallback.
- **E02:** heap/globals/calls/type glue compile to static ELF with no libc/`libblood_rt_dev.so`/
  `DT_NEEDED`; runtime/allocator/trap tests run without libc. Falsified by heap fallback or foreign
  shared object.
- **E04:** build trace on a clean environment has no LLVM/Clang/LLD/libc dependency in
  guest/production path; Blood self-builds and reproduces (or divergence explained); bootstrap seed
  inventory and diverse rebuild result documented. Falsified by hidden foreign tool/runtime
  dependency, non-reproducible self-host, or undocumented seed trust.
- **Soundness/assurance:** ownership/unsafe/FFI test suite, manual/automated audit of platform
  primitives/DMA boundaries, compiler translation tests, and crypto/TLS audit; any known unsoundness
  accepted for non-safety-critical code tracked explicitly. No kernel security claim before pass.
- **Guest closure:** base image/build manifests and ELF audits show no foreign dynamic runtime,
  no unapproved object files/code; temporary dependencies have explicit removal criteria and
  evidence path in the central coordination register (owned by the coordination lane, not edited
  by the architecture lane).

## Consequences and reopen triggers

- **Costs:** large backend/std/self-host engineering before the kernel can be developed in the
  intended base language; bootstrap trust remains even after self-host because seed/firmware/hardware
  are external.
- **Reopen/stop if:** the native backend cannot cover kernel/compiler subset without a large
  unaudited foreign runtime; required low-level platform operations create an unsafe surface too
  large to audit; self-host cannot be made reproducible or trust-reduced; the compiler/runtime
  cannot uphold interface invariants. In that case record an explicit exception and narrow the
  all-Blood claim rather than silently importing foreign code.
