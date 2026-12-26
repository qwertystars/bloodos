# components/memory/ — no-heap physical frame allocator

A pure Blood, no-heap physical-frame allocation component prepared for the next x86-64
guest milestone. It parses multiboot1 memory-map bytes, models reserved/unavailable frames,
reserves boot-owned ranges, and allocates/frees 4 KiB frames with alignment and duplicate
protection. The allocator core calls no host service, uses no libc/heap/`Vec`, and has no
writable static data; the caller supplies the frame window and a dedicated page-backed
`[u64]` bitmap workspace (see the storage contract below).

**Status and scope:** this is a component source prototype with host-process unit tests and
a host-run standalone direct-x64 self-test. It is **not** booted-guest evidence and this
lane makes **no guest integration claim**; boot/handoff consumption belongs to the boot
lane and is not established here. See [Handoff to boot owner](#handoff-to-boot-owner) and
[Host tests versus guest use](#host-tests-versus-guest-use).

## Ownership and paths

This lane owns only `components/memory/`. It does not modify `boot/`, `toolchain/`,
`architecture/`, `coordination/`, or other lanes. No system packages are installed and no
commits are created.

| Path | Role |
|---|---|
| [`memory.blood`](memory.blood) | Core allocator and multiboot memory-map parser (no `std`, no heap) |
| [`memory_tests.blood`](memory_tests.blood) | Host-process Blood tests (`blood test --engine vm .`) |
| [`demo.blood`](demo.blood) | No-`std`, no-heap standalone self-test entry `memory.demo.main` |
| [`package.blood`](package.blood) | Standalone package `memory`, `entry: memory.demo.main`, `caps: []` |
| [`test.sh`](test.sh) | Reproducible check + VM tests + standalone direct-x64 build/run |
| [`AGENTS.md`](AGENTS.md) | Lane ownership, guest-purity, verification and scratch rules |
| [`evidence/test-run.txt`](evidence/test-run.txt) | Observed output of `test.sh` |
| [`evidence/qemu-multiboot-map.txt`](evidence/qemu-multiboot-map.txt) | Retained legacy v1 QEMU boot-entry multiboot map and boot-image program headers (not v2) |
| [`evidence/qemu-multiboot-map.gdb`](evidence/qemu-multiboot-map.gdb) | GDB command file used for the capture |

Temporary work uses the preserved toolchain at
`<checkout>/.bloodos/toolchains/bloodos-toolchain/env.sh`, private scratch under
`<checkout>/.bloodos/tmp/` and per-job cache under `<checkout>/.bloodos/cache/`
(root resolved dynamically or via `BLOODOS_WORKSPACE_ROOT`, restricted to this
checkout or an isolated checkout under `.bloodos/`; `BLOODOS_TOOLCHAIN`,
`BLOODOS_MEMORY_WORK`, and `BLOODOS_MEMORY_CACHE` must resolve inside checkout
`.bloodos/`, never private/symlink/traversal/external); `test.sh` sets
`TMPDIR`/`TMP`/`TEMP` before work and removes its scratch on exit. Direct `blood`
commands must source `$REPO/.bloodos/toolchains/bloodos-toolchain/env.sh` or set
`BLOODOS_TOOLCHAIN`, `BLOOD_CACHE_DIR`, and `TMPDIR` under `$REPO/.bloodos/`.

## Build and tests

```sh
REPO="${BLOODOS_WORKSPACE_ROOT:-$(git rev-parse --show-toplevel)}"
. "$REPO/.bloodos/toolchains/bloodos-toolchain/env.sh"
cd "$REPO"
./components/memory/test.sh
```

`test.sh` runs, cheapest first and stopping on first failure:

1. `blood check .` in `components/memory/`;
2. `blood test --engine vm .` (pure package with `caps: []`; observed output in
   [`evidence/test-run.txt`](evidence/test-run.txt));
3. Standalone direct-x64 build with **no Clang on `PATH`**:
   ```sh
   PATH=/usr/bin:/bin BLOOD_DEV_BACKEND=x64 BLOOD_DEV_STANDALONE=1 \
     BLOOD_CACHE_DIR="$REPO/.bloodos/cache/memory-demo" "$BLOOD" build --dev memory.demo.main -o "$WORK/memory-demo-x64"
   ```
4. Runs the standalone self-test (exit `0` required) and checks `file`, `readelf -d`
   (no dynamic section), `readelf -l` (no writable `LOAD` segment), `ldd` (not dynamic),
   and no foreign libc strings in the binary.

Individual test groups in [`memory_tests.blood`](memory_tests.blood) cover fragmented maps,
fragmented allocation/exhaustion/free, alignment (including nonzero window base and a
2 MiB boundary), unaligned reservation rounding, atomic failed reservations, duplicate
reservation/map entries, double-free and free-of-reserved rejection, malformed/overflowing
maps and windows, bounds/overflow edge cases, bitmap word boundaries, entry-list
initialization, dedicated storage sizing/validation (including page-rounding overflow
classification), multi-page and excess-word backing excluded through exhaustion, empty-map
fail-closed semantics, the legacy observed v1 QEMU fixture, and a separate host-only
proposed v2 layout reservation test driven by caller-provided boot ranges. `test.sh` passes
all cases; `evidence/test-run.txt` is the recorded run.

## API and no-heap model

All types and functions are in namespace `memory`:

- Constants: `PAGE_SIZE` (4096), `FRAMES_PER_WORD` (32), `WORD_BYTES` (8),
  `MULTIBOOT_INFO_MMAP_FLAG` (`0x40`), `MMAP_TYPE_AVAILABLE` (`1`),
  `MMAP_MIN_ENTRY_SIZE` (`20`).
- Checked size helpers: `bitmap_words(frame_count)` (total), `bitmap_bytes(frame_count)`
  (checked, fails `StorageOverflow`), `bitmap_pages(frame_count)` (checked),
  `storage_bytes_for_words(words)` (checked).
- `BitmapStorage { base, bytes }`, `BitmapStorage.for_window(storage_base, frame_count)`
  (derive minimal page-rounded backing from the window), and
  `BitmapStorage.for_words(storage_base, words)` (derive backing covering an explicitly
  sized slice, including excess words).
- `MmapEntry { base, length, kind }`, `MmapEntry.checked_end()`, and
  `MmapCursor.start(length)` / `MmapCursor.next(bytes)` returning
  `MmapStep.Entry(e) | End | Malformed`.
- `Allocator.empty()`, `init_from_mmap(..., bytes, map_length)`,
  `init_from_entries(..., entries)`, plus storage-aware
  `init_from_mmap_with_storage(..., bytes, map_length, storage)` and
  `init_from_entries_with_storage(..., entries, storage)`.
- `validate_storage(storage)`, `reserve_storage_backing(storage)` (validate and reserve the
  entire page-backed workspace), `reserve_range(start, end)`,
  `allocate_frames(count, align)`, `allocate_frame()`, `free_frames(addr, count)`,
  `free_frame(addr)`, `frame_state(addr)`.
- Read-only accessors: `is_initialized()`, `base()`, `limit()`, `frame_count()`,
  `free_count()`, `allocated_count()`, `unavailable_count()`,
  `required_bitmap_words()`, `required_bitmap_bytes()`, `required_bitmap_pages()`.

**Dedicated non-stack storage contract:** the caller passes one mutable `[u64]` bitmap
slice to each operation. Each frame uses two bits: `0` unavailable/reserved, `1` free, `2`
allocated (32 frames per 64-bit word). No internal allocation is performed. For a guest
handoff the bitmap backing must be a dedicated, page-aligned physical region reserved away
from the boot stack/other live data; do **not** use a local `[u64; ...]` stack array. Both
the legacy v1 observed stack and the proposed v2 source layout have stacks too small for
the 8192-byte bitmap workspace plus compiler frame (see the legacy v1 and proposed v2
layout sections below). The boot caller must also validate the actual writable mapping and
aliasing of the backing; see [Boot caller validation](#boot-caller-validation-of-writable-backing-and-actual-aliasing).

- Derive the minimal backing size from the window with
  `BitmapStorage.for_window(base, frame_count)` or from the supplied slice length with
  `BitmapStorage.for_words(base, words)`. `base` and `bytes` in `BitmapStorage` must be
  page-aligned multiples (`BadStorage` otherwise), `bytes` must be non-zero, and
  `base + bytes` must not wrap (`StorageOverflow`).
- A successful initialization clears **every** word of the supplied bitmap slice,
  including excess words beyond `bitmap_words(frame_count)`. Therefore `storage.bytes` must
  cover all supplied words (`StorageTooSmall` if not), and the storage-aware APIs
  (`init_from_mmap_with_storage`/`init_from_entries_with_storage`) or
  `reserve_storage_backing` reserve every frame overlapping the **entire** backing
  `[storage.base, storage.base + storage.bytes)`, including excess words and page padding.
  This keeps all bitmap backing frames unavailable through exhaustion.
- Storage validation runs before any bitmap word is written; undersized slices fail
  `BitmapTooSmall`, undersized/inadequate backing fails `StorageTooSmall`, malformed
  alignment/page size/zero-word backing fails `BadStorage`, and arithmetic or
  page-rounding overflow fails `StorageOverflow` (for example
  `BitmapStorage.for_words(0, U64_MAX/8)` rounds `2^64 - 8` bytes up to `2^64`, so it is
  `StorageOverflow`, not `BadStorage`). Failed initialization leaves the allocator,
  counters, and every bitmap word unchanged.
- `reserve_storage_backing` reserves the full backing range; if it overlaps any already
  allocated frame it fails atomically with `AlreadyAllocated` without reserving later free
  frames or changing counters. Backing outside the managed window is still validated but
  needs no in-window reservation. The raw `init_from_mmap`/`init_from_entries` remain
  view-only APIs for tests/low-level callers and do not validate a physical backing
  descriptor; the guest handoff should use the storage-aware APIs.
- The storage descriptor is caller-supplied metadata: Blood has no slice-address identity
  here, so the caller must ensure the `[u64]` view really is the described dedicated
  backing and keep using that same backing for the allocator's lifetime.

### Boot caller validation of writable backing and actual aliasing

`BitmapStorage` is **metadata only**. The allocator cannot inspect a Blood slice's
address, page-table permissions, or physical translation, and cannot prove that the slice
aliases `[storage.base, storage.base + storage.bytes)`. Before trusting the allocator the
boot caller must:

- validate handoff metadata for consistency: page-aligned non-zero
  `bitmap_base`/`bitmap_bytes`, `bitmap_words == bitmap_words(window_count)`,
  `storage == BitmapStorage.for_window(bitmap_base, window_count)` (or
  `for_words(bitmap_base, bitmap_words)` for an explicitly larger backing), valid window
  base/count, and bounded/reserved-range-table entries; refuse any mismatch or overflow;
- establish and verify an actual **writable** mapping over exactly
  `[bitmap_base, bitmap_base + bitmap_bytes)`, then expose a `[u64]` slice whose byte
  length/word count matches `bitmap_bytes`/`bitmap_words` and whose writes really land in
  that physical backing (e.g. mapped RW pages plus a write/read marker or equivalent
  alias check). Reject read-only mappings, partial/unmapped regions, stack locals,
  copies/bounce buffers, and slices aliasing boot/stack/handoff/page-table/live data;
- reserve the full backing physical range and keep the same mapping/slice/descriptor for
  the allocator's lifetime. A wrong or read-only slice is not reliably detectable by
  `validate_storage`, can trap on writes, and can produce wrong `frame_state` answers
  (allocation fails closed only when counters and bitmap contents disagree).

These are boot-caller obligations; the component tests/code do not implement them and no
guest integration is claimed.

**Errors:** `MemoryError` covers uninitialized use, bad window/alignment/count, bitmap or
storage too small, malformed map/storage, map or storage range overflow, invalid/empty
requests, out-of-memory, already-allocated reservation overlap, not-allocated free, and
out-of-window access. All mutating failures are atomic: counters/bitmap are unchanged on a
refused allocation, reservation, free, or initialization.

## Multiboot memory-map semantics implemented

The raw parser treats the map as `multiboot_info.mmap_length` bytes at
`multiboot_info.mmap_addr`. Each entry is:

| Offset | Field | Rule |
|---|---|---|
| `+0` | `size: u32` | bytes after this field; must be `>= 20` |
| `+4` | `base: u64` | little-endian physical start |
| `+12` | `length: u64` | little-endian byte length |
| `+20` | `type: u32` | `1` = available RAM; all other values reserved/non-allocatable |

The cursor advances by `4 + size`, so larger future/extension entry records are skipped
correctly rather than assuming a fixed 24-byte stride. Truncated records, `size < 20`, a
cursor length larger than the supplied bytes, or leftover bytes shorter than an entry are
`.Malformed`; `init_from_mmap` refuses them. `base + length` overflow is refused as
`MapRangeOverflow` rather than wrapped. Successful initialization is deterministic and
idempotent for duplicate/overlapping map entries.

Conservatism rules:

- Only frames **fully contained** in a type-1 entry become free; partial edge frames never
  become free.
- Any non-type-1 entry (`2` reserved, `3` ACPI reclaimable, `4` NVS, `5` bad RAM, unknown)
  reserves every frame it overlaps and takes precedence over an overlapping type-1 entry.
  Type-3 reclaim is deliberately not automatic in this milestone.
- Address ranges absent from the map remain unavailable; e.g. QEMU omits the VGA/option
  ROM gap below 1 MiB, which must not be treated as free.
- Duplicate/overlapping type-1 entries never double-count free frames; overlapping
  non-available entries are idempotent.
- `reserve_range` rounds outward to every frame overlapping `[start, end)`, clips to the
  window, is idempotent on already-unavailable ranges, and fails atomically if any
  intersecting frame is currently allocated.
- `allocate_frames(count, align)` requires a power-of-two byte alignment `>= PAGE_SIZE`
  and aligns the **physical address**, not merely the frame index (important for nonzero
  window base). It searches from a cursor and never returns a frame twice until freed.
- `free_frames` requires page-aligned addresses inside the window and every frame currently
  allocated; double-free, freeing reserved/unavailable frames, and out-of-window/overflowing
  ranges fail without mutation.

### Empty map semantics (fail-closed)

An empty memory map (`map_length == 0`, even with a non-empty backing byte slice) or a map
containing only zero-length entries is structurally valid and `init_from_mmap`/
`init_from_entries` returns `.Ok`. All frames in the window remain unavailable:
`free_count() == 0`, `allocated_count() == 0`, `unavailable_count() == frame_count`, and
`frame_state` reports `Unavailable`. `allocate_frame`/`allocate_frames` return
`OutOfMemory`; `reserve_range` is a no-op; `free_frame` returns `NotAllocated`. Successful
initialization still clears the supplied bitmap slice under the storage contract.

The boot owner must treat an empty map (or any result with `free_count() == 0`) as a boot
refusal, not as usable memory: `.Ok` is only structural acceptance, not proof that any
frames are allocatable.

## Legacy v1 observed fixture (retained evidence)

The original QEMU capture remains **unchanged** in
[`evidence/qemu-multiboot-map.txt`](evidence/qemu-multiboot-map.txt) and
[`evidence/qemu-multiboot-map.gdb`](evidence/qemu-multiboot-map.gdb). It was captured at
the first multiboot entry instruction `0x100010` in the existing v1
`boot/out/boot-image.elf` (SHA-256
`7d0b929708452763a9633f75fe48029721627c29780ed18889991143b698453c`) under QEMU 10.2.1 by
breaking before any guest write. It is retained as legacy v1 evidence and is **not**
evidence for the proposed v2 layout.

Observed entry state: `EAX=0x2badb002`, `EBX=0x9500`. At `multiboot_info`:

- `flags=0x24f` (including bit 6, mmap, and bit 9, bootloader name);
- `mem_lower=0x27f` KiB, `mem_upper=0x1fb80` KiB;
- `mmap_length=0xa8` (168 bytes = seven 24-byte records), `mmap_addr=0x9000`;
- `cmdline=0x01004000` (the image path), `boot_loader_name=0x0100403a` (`"qemu"`);
- `mods_count=0`, `mods_addr=0x01004000` (QEMU still sets an address pointer).

Decoded QEMU memory map:

| # | Base | Length | End (exclusive) | Type | Meaning |
|---|---|---|---|---|---|
| 0 | `0x00000000` | `0x0009fc00` | `0x0009fc00` | 1 | available low RAM (639 KiB) |
| 1 | `0x0009fc00` | `0x00000400` | `0x000a0000` | 2 | reserved |
| 2 | `0x000f0000` | `0x00010000` | `0x00100000` | 2 | reserved |
| 3 | `0x00100000` | `0x07ee0000` | `0x07fe0000` | 1 | available high RAM |
| 4 | `0x07fe0000` | `0x00020000` | `0x08000000` | 2 | reserved top of 128 MiB |
| 5 | `0xfffc0000` | `0x00040000` | `0x100000000` | 2 | reserved near 4 GiB |
| 6 | `0xfd00000000` | `0x300000000` | `0x10000000000` | 2 | reserved high MMIO aperture |

The region `0x000a0000..0x000f0000` is absent from the map and therefore unavailable.

Legacy v1 boot-owned memory inside type-1 available RAM in this fixture:

| Region | Why |
|---|---|
| `0x00000000..0x00100000` (policy) | low 1 MiB: IVT/BDA/EBDA/VGA/option-ROM/BIOS areas, and QEMU places map/info pages at `0x9000`/`0x9500` inside the type-1 low entry |
| `0x00100000..0x00101000` | v1 loaded boot blob/setup/GDT/trampoline segment |
| `0x00400000..0x00402000` | v1 loaded Blood payload pages (`.rodata` `0x400000..0x400310`, `.text` `0x401000..0x401339`) |
| `0x01000000..0x01004000` | v1 PML4/PDPT/PD page tables and stack page |
| `0x01004000..0x01005000` | multiboot cmdline and bootloader-name page (and `mods_addr` pointer page) |
| `0x01800000..0x01802000` | legacy fixture's dedicated 2-page bitmap backing derived from `BitmapStorage.for_window(0x01800000, 32768)` (1024 words = 8192 bytes = 2 pages) |
| any modules/framebuffer/DMA/firmware | when present, reserve dynamically from multiboot info fields, not from hardcoded fixture addresses |

Legacy v1 stack note: the v1 artifact uses `STACK_TOP=0x1003ff0` with only 4080 bytes
below it before the page-directory page; a local `[u64; 1024]` array does not fit and
would overwrite page tables. The test named `legacy v1 QEMU fixture ...` exercises these
observed v1 ranges only. Different booted configurations must compute reservations from
the actual `EBX` metadata rather than copying this table into the allocator.

## Proposed v2 layout (source-only; not built or booted here)

The current `toolchain/boot_emit/main.blood` source snapshot plans a v2 layout, while
`boot/out/boot-image.elf` and the retained QEMU capture are still the legacy v1 artifact.
The v2 layout below is **source-derived and proposed**, not observed/booted evidence:

| Proposed v2 region | Range / note |
|---|---|
| boot segment (setup/IDT/etc.) | `0x00100000..0x00102000` (2 pages) |
| payload pages | runtime-provided by emitter payload segments (emitter window `0x00400000..0x00600000`; host fixture uses example `0x00400000..0x00402000`) |
| page tables | `0x01000000..0x01005000` (5 pages: PML4, PDPT, PD, PT_STACK, PT_PAYLOAD) |
| guard page | `0x02000000..0x02001000` (non-present in PT_STACK) |
| stack pages (4 pages) | `0x02001000..0x02005000`, `STACK_TOP=0x02004ff0` |
| handoff page | `0x02005000..0x02006000` (multiboot EAX/EBX, version/magic, reserved-range table) |
| dedicated bitmap backing | `0x02006000..0x02008000` (2 pages = 1024 words = 8192 bytes, matching `BitmapStorage.for_window(0x02006000, 32768)`) |
| stacked PT_LOAD segment | `0x02001000..0x02008000` (4 stack + handoff + 2 bitmap pages; guard is separate non-present page) |
| reserved ranges handed off | boot, page tables, guard+stack `0x02000000..0x02005000`, handoff page, bitmap backing, and runtime payload segments (plus low 1 MiB caller policy) |

The v2 stack provides 16368 bytes from `STACK_TOP=0x02004ff0` down to `0x02001000`; the
original standalone `[u64; 1024]` probe prologue needs `0x4070` = 16496 bytes, so it would
exceed the stack and reach the non-present guard page. Dedicated two-page backing is still
required; the stack-local array remains invalid.

The `proposed v2 boot layout ...` test in [`memory_tests.blood`](memory_tests.blood) is a
host-only fixture: the boot caller passes these ranges as data and the test reserves them
through the generic allocator API. `memory.blood` contains no v2/boot layout addresses.
Do not claim v2 artifact/booted-guest integration from this test; boot artifacts/docs remain
boot-lane work.

## Handoff to boot owner

`boot/` and `toolchain/` are outside this lane's ownership and were not edited. Required
handoff from the boot owner for the next x86-64 guest milestone:

1. At the multiboot entry point, preserve `EBX` before overwriting memory. Check the
   multiboot magic (`EAX == 0x2badb002`) and that `flags & 0x40` is set; refuse boot if no
   memory map is supplied.
2. Make the `mmap_length` bytes at `mmap_addr` available as a Blood `[u8]` slice (or copy
   them into reserved memory first). The current guest bridge has no general arbitrary
   physical-address load/slice primitive yet, so this bridge extension (or an audited
   boot-owned copy path) is required on the boot side.
3. Choose a page frame window (`base` aligned to 4096, `frame_count`) and a **dedicated
   non-stack page-backed bitmap workspace**. Derive its required size from the window
   (`BitmapStorage.for_window(storage_base, frame_count)`; for 128 MiB/32768 frames this is
   1024 words = 8192 bytes = two pages), or from the exact slice length with
   `BitmapStorage.for_words(storage_base, bitmap.len())` when excess words are supplied.
   The bitmap slice must be a view over exactly that reserved backing (legacy fixture
   example `0x01800000..0x01802000`; proposed v2 example `0x02006000..0x02008000`), not a
   boot-stack local array. The pinned direct-x64 backend currently rejects writable
   `.data`/`.bss`, so the boot bridge must expose the dedicated reserved pages as a
   writable slice (or the backend must later add writable BSS). A local `[u64; 1024]` does
   not fit either observed/proposed stack layout (see layout sections below).
4. Initialize with the storage-aware API, which validates sizes/alignment/overflow/map
   before writing any bitmap word and reserves the **entire** backing including excess
   supplied words and page padding. Then reserve **all** remaining boot-owned ranges before
   the first allocation:
   ```blood
   let alloc = memory.Allocator.empty()
   let frames = 0x8000u64 // 128 MiB window
   let storage = memory.BitmapStorage.for_window(0x01800000u64, frames)? // 2 pages
   // `bitmap` must be a writable [u64] view over that dedicated reserved backing and
   // must actually alias those physical pages (validate mapping/writable/len before use),
   // not a stack local or copy. In a boot function with fails { memory.MemoryError }:
   alloc.init_from_mmap_with_storage(mut bitmap, 0u64, frames, map_bytes, map_length, storage)?
   // Both storage pages are now reserved by the storage-aware initializer.
   alloc.reserve_range(mut bitmap, 0u64, 0x00100000u64)?
   alloc.reserve_range(mut bitmap, kernel_start, kernel_end)?
   alloc.reserve_range(mut bitmap, boot_tables_start, boot_tables_end)?
   alloc.reserve_range(mut bitmap, info_page_start, info_page_end)?
   // ... metadata, cmdline, bootloader name, modules ...
   if alloc.free_count() == 0u64 { /* refuse boot: empty/unusable map */ }
   let frame = alloc.allocate_frame(mut bitmap)?
   ```
   If initializing without the combined helper, call `alloc.reserve_storage_backing(mut
   bitmap, storage)?` before any allocation; it rejects backing overlapping allocated
   frames atomically. If the bitmap slice has excess words, size `BitmapStorage` with
   `BitmapStorage.for_words(storage_base, bitmap.len())` or an explicitly larger backing;
   `StorageTooSmall`/`BitmapTooSmall` reject undersized slice or backing before writes.
   Treat any `MemoryError` from initialization or reservation, or `free_count() == 0`
   (including an empty map), as a boot refusal; do not continue into frame allocation with
   a partially accepted map or a bitmap workspace that is not fully reserved.
5. Validate the writable backing and actual aliasing as described in
   [Boot caller validation](#boot-caller-validation-of-writable-backing-and-actual-aliasing),
   and reserve the boot-provided ranges (plus low-memory policy/modules/metadata computed
   from actual multiboot data) via `reserve_range` without relying on allocator-side
   layout constants. Keep the same `Allocator` value, bitmap slice, and dedicated backing
   for the allocator's lifetime. The allocator is single-owner/non-concurrent in this
   milestone; the guest must add synchronization before SMP or interrupt-shared use. It
   returns physical frame addresses only: the caller is responsible for mapping,
   zeroing/scrubbing frames where required, cache/TLB maintenance, and higher-level
   policies (zones, DMA, reclaim).

## Host tests versus guest use

- **Host-process tests:** `blood test --engine vm .` executes
  [`memory_tests.blood`](memory_tests.blood) in Blood's VM with `caps: []`. The standalone
  self-test [`demo.blood`](demo.blood) is compiled by the pinned Blood v0.0.23 direct x64
  standalone backend and run as a host Linux ELF64 process. `test.sh` verifies that build
  works with no Clang on `PATH`, the output is a static ELF64 executable with two read-only
  load segments (`.rodata`/`.text`, no `.data`), no dynamic section, and no libc strings,
  and that the process exits `0`. The local arrays in the host tests/demo are host test
  storage only; the guest handoff must use the dedicated non-stack storage contract above.
  These are host evidence for the pure allocator logic.
- **Guest use:** the core `memory.blood` is written in the same integer/fixed-array/slice
  subset proven buildable by the pinned direct-x64 backend; it has no host syscalls, heap,
  or libc. This lane did not boot `demo.blood` as BloodOS, did not consume the real
  multiboot map in guest, and does not claim guest integration. The proposed v2 layout
  test is a host-only data-driven reservation fixture, not a built/booted v2 artifact. Any
  actual guest execution requires the boot owner to wire the multiboot-map slice, expose
  and validate a writable dedicated bitmap backing that truly aliases the reserved pages,
  reserve all boot-provided ranges, and refuse errors/empty/no-usable maps. The standalone
  binary's Linux `exit_group` startup tail belongs to the compiler's host startup stub,
  not the allocator core; the guest bridge calls the compiled Blood `main` directly.

## Limits / next work

- No booted-guest evidence, no guest integration claim, and no real EBX/mmap consumption
  in guest here (boot-owner handoff above). Retained QEMU evidence is legacy v1 only;
  proposed v2 layout is source-only and unbuilt at this snapshot.
- No concurrency/SMP synchronization, interrupt masking, or multi-owner allocator locks.
- No frame zeroing/scrubbing, page-table mapping, cache/TLB management, NUMA/zone/DMA
  pools, or type-3 ACPI reclaim. Type 3/4/non-1 entries stay unavailable.
- Allocation scans the bitmap with a cursor; worst-case search is O(frames) per request
  (fast for sequential allocations, acceptable for the first milestone, not optimized for
  large sparse maps).
- No writable `.data`/`.bss` support in the pinned direct backend; bitmap storage is
  caller-provided dedicated backing (never a guest stack array; both legacy v1 and proposed
  v2 stacks are too small). No writable static state or global allocator singleton exists.
- `BitmapStorage` is metadata checked by contract; Blood cannot verify slice address,
  writability, page-table mapping, or physical aliasing. The boot caller must validate
  those (see [Boot caller validation](#boot-caller-validation-of-writable-backing-and-actual-aliasing))
  and keep the same exact backing/slice for an allocator's lifetime; a mismatched alternate
  bitmap is not generally detectable and can produce wrong `frame_state` answers
  (allocation fails closed when counters and bitmap disagree). Successful init clears
  every supplied word, so any excess words must be included in the reserved backing.
- Only little-endian x86-64 multiboot1 table parsing is modeled. Different QEMU machine
  types/firmware or physical hardware may report different map/reserved regions; recapture
  and update handoff reservations per configuration.
- `components/memory/` has no own project license file beyond the repository's existing
  licensing; no third-party code was added. The preserved Blood compiler is used as the
  pinned host build tool (see `toolchain/LICENSE.blood`), and QEMU was used only as an
  external observation/test emulator, not linked or redistributed.
