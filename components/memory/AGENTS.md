# components/memory/ agent rules

- **Ownership:** only edit `components/memory/` (source, tests, docs, evidence). Do not edit
  `boot/`, `toolchain/`, `components/sessions/`, `architecture/`, `coordination/`, or other
  lanes; do not install system packages, create commits, or delegate without explicit
  instruction.
- **Guest purity / no heap:** `memory.blood` is the guest-compatible core. It must remain
  free of `std` services, heap/`Vec`/`Box`, libc/FFI, C/assembly source, linker scripts,
  host syscalls, and writable static data. Keep it in the pinned direct-x64 standalone
  subset (integers, fixed arrays, slices, structs, enums, `fails`/`try`, loops, methods).
  `demo.blood` is a standalone no-`std` self-test; `memory_tests.blood` is host-process test
  source and must not be required by the guest core.
- **No hidden fallback:** keep the allocator caller-owned (window + `[u64]` bitmap). Do not
  replace it with host allocation, hidden globals, or an LLVM/dynamic-runtime fallback.
  Verify the direct standalone build with `PATH=/usr/bin:/bin` (no Clang) and inspect that
  the output has no dynamic section and no writable `LOAD` segment.
- **Multiboot semantics guards:** keep only type-1 entries available; keep whole-frame
  containment for available ranges; keep non-type-1/non-available entries reserved and
  winning over overlaps; treat unlisted gaps unavailable; reject `base + length` overflow,
  malformed/truncated entries, and invalid windows/alignments. Keep all mutating failures
  atomic and keep duplicate-reservation allocation/free guards intact. Add or update tests
  with any semantic change; do not weaken or remove tests to make a change pass.
- **Dedicated storage contract / handoff guards:** derive bitmap backing size from the
  window with checked helpers (`bitmap_words`/`bitmap_bytes`/`bitmap_pages`,
  `BitmapStorage.for_window`) or from the supplied slice length with
  `BitmapStorage.for_words`. Keep page-rounding/arithmetic overflow classified as
  `StorageOverflow` and malformed/zero/unaligned storage as `BadStorage`. Guest handoff
  must use a dedicated page-backed, non-stack workspace exposed as a slice; do not
  suggest or add a boot-stack `[u64; ...]` bitmap (both legacy v1 and proposed v2 stacks
  are too small for the bitmap workspace plus compiler frame; v2 reaches its guard page).
  A successful init clears the entire supplied slice, so the storage contract must
  reserve the entire backing including excess supplied words and page padding. Keep
  validation before writes and atomic rejection of undersized slices/backing
  (`BitmapTooSmall`/`StorageTooSmall`), malformed alignment/page size (`BadStorage`),
  wrapping/rounding overflow (`StorageOverflow`), and backing overlapping allocated frames
  (`AlreadyAllocated`). Add regressions exhausting all usable frames and proving every
  bitmap backing frame is excluded.
- **Boot caller validation:** `BitmapStorage` is metadata only. Document that the boot
  caller must validate actual writable mapping, slice length/word count, and physical
  aliasing of the `[u64]` view to the backing (reject read-only, partial, copied/stack, or
  wrongly aliased backing), plus handoff metadata consistency (`bitmap_base`/`bytes`/
  `words` vs window/storage helpers and reserved-range table bounds). Do not claim the
  component enforces these or guest integration.
- **Legacy v1 vs proposed v2 fixtures:** keep the retained legacy v1 QEMU evidence
  (`evidence/qemu-multiboot-map.txt`/`.gdb`) unchanged and clearly labeled legacy v1.
  Keep the proposed v2 layout test separate and source-derived/host-only; pass boot
  ranges/backing metadata as caller-provided data and do not hardcode boot layout
  addresses into `memory.blood`. No guest integration/v2 boot evidence claim.
- **Empty map semantics:** document and preserve fail-closed empty-map behavior
  (`map_length == 0` or zero-length entries initialize `.Ok` with `free_count() == 0`,
  unavailable frames, and allocation `OutOfMemory`). The boot handoff must refuse a map
  with no usable free frames, not treat `.Ok` as proof of usable memory.
- **Reserved-region handoff:** boot-owned memory (low-memory policy areas, kernel/boot
  segments, page tables/guard/stack/handoff, multiboot info/map/cmdline/bootloader
  name/modules, bitmap storage) must be reserved by the boot owner before allocation. Do
  not claim the component reads the guest's real multiboot map or is booted; that
  integration belongs to `boot/`. Re-capture `evidence/qemu-multiboot-map.txt` only when
  the legacy evidence is intentionally superseded, or add new evidence without altering
  the original v1 capture. Do not edit `verification/`; re-verification owns its own
  evidence.
- **Verification order:** use the preserved toolchain (`source
  <checkout>/.bloodos/toolchains/bloodos-toolchain/env.sh`) and private scratch under
  `<checkout>/.bloodos/tmp/bloodos-memory-lane-<pid>/` (never outside the repo or
  `.bloodos/private`) with per-job cache under
  `<checkout>/.bloodos/cache/` (honor `BLOODOS_WORKSPACE_ROOT` for this checkout or
  an isolated checkout under `.bloodos/`, and validate `BLOODOS_TOOLCHAIN`,
  `BLOODOS_MEMORY_WORK`, and `BLOODOS_MEMORY_CACHE` strictly inside checkout
  `.bloodos/`, never private/symlink/traversal/external); set `TMPDIR`/`TMP`/`TEMP`
  before work. Direct `blood` commands must source
  `<checkout>/.bloodos/toolchains/bloodos-toolchain/env.sh` or set
  `BLOODOS_TOOLCHAIN`, `BLOOD_CACHE_DIR`, and `TMPDIR` under `.bloodos/`. Run
  cheapest first and stop at the first failure:
  1. `blood check .` in `components/memory/`;
  2. `blood test --engine vm .` (or `./test.sh`, which runs both plus the standalone
     build/run/property checks);
  3. inspect the standalone binary (`file`, `readelf -d`, `readelf -l`, `ldd`, `strings`)
     and evidence logs.
- **Evidence and scopes:** keep evidence under `components/memory/evidence/`; label host VM
  and host-run standalone ELF evidence separately from booted-guest evidence. Do not paste
  global inventory counts or claim OS/kernel/equivalence/security results from these tests.
  Update `README.md`, evidence logs, and this file when APIs, tests, or dependencies change.
- **Scratch and cleanup:** keep build outputs/logs outside the repository, clean temporary
  scratch after runs, and leave no `__pycache__` or generated binaries in this lane.
- **Dependencies/licenses:** no new third-party code or dependencies. The pinned Blood
  v0.0.23 compiler under the preserved cache is a host build tool; QEMU is an external
  test/observation emulator only (GPLv2, not linked or distributed here). See
  `toolchain/LICENSE.blood` for Blood's MIT notice.
