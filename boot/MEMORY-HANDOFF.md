# Boot memory handoff (v2)

This document fixes the interface between the Blood-written emitter
(`toolchain/boot_emit/main.blood`) and the freestanding kernel payload
(`boot/kernel/main.blood`) for the memory milestone. The guest runs on identity-mapped
physical addresses established by the bridge.

## Physical/virtual layout

| Range | Contents | Mapping |
|---|---|---|
| `0x00000000..0x00100000` | boot policy reservation (low 1 MiB) | identity, no allocator use |
| `0x00100000..0x00102000` | multiboot boot page(s), setup, GDT, trampoline, IDT (`0x101000`) | covered by 2 MiB identity `PD[0]` RWX (ELF `R E` flag does not make it read-only at runtime) |
| `0x00400000..0x00600000` | payload window (`PT_LOAD` segments copied verbatim) | 4 KiB W^X pages via `PT_PAYLOAD` |
| `0x01000000..0x01005000` | PML4, PDPT, PD, `PT_STACK`, `PT_PAYLOAD` | 4 KiB pages, NX (`PD[8]`) |
| `0x02000000..0x02001000` | stack guard page, **not present** | absent; overflow causes unhandled `#PF` (IDT only handles `#UD`), so it double/triple faults rather than reporting via `isa-debug-exit` |
| `0x02001000..0x02005000` | 4-page stack; initial `RSP = 0x02004ff0` | 4 KiB RW+NX |
| `0x02005000..0x02006000` | handoff page (runtime multiboot state + static layout) | 4 KiB RW+NX |
| `0x02006000..0x02008000` | dedicated non-stack bitmap backing (2 pages, 1024 `u64` words) | 4 KiB RW+NX |

`CR0.WP` is enabled after paging, page-table pages are NX, stack/handoff/bitmap are NX,
and payload pages use the compiler's read-only (`R`) or read-execute (`RX`) permissions.
The boot/IDT page remains under the 2 MiB RWX `PD[0]` identity mapping; splitting it into
4 KiB W^X pages is a documented next-iteration runtime hardening item.
`PD[16]` (`0x02000000..0x021fffff`) is a 4 KiB identity table RW+NX with entry 0 absent
(the guard); the rest of that 2 MiB window stays mapped so multiboot metadata QEMU places
just after the loaded image (for example cmdline at `0x02008000`) remains readable before
the allocator reserves it. The remaining 1 GiB identity map uses 2 MiB pages, except the
page-table 2 MiB window (`PD[8]`, NX) and the payload window (`PD[2]`, W^X).

## Handoff page (`0x02005000`)

All integers are little-endian. The 32-bit setup stores multiboot `EAX`/`EBX` before any
instruction clobbers them.

| Offset | Width | Field |
|---|---|---|
| `0x000` | u32 | multiboot `EAX` magic (must be `0x2badb002`, written at boot) |
| `0x004` | u32 | handoff format version (`1`) |
| `0x008` | u64 | multiboot `EBX` info pointer (low 32 bits written at boot) |
| `0x010` | u32 | handoff magic `0x444f4c42` ("BLOD") |
| `0x014` | u32 | reserved-entry count (currently 7 for the positive image) |
| `0x018` | u64 | bitmap base (`0x02006000`) |
| `0x020` | u64 | bitmap bytes (`0x2000`) |
| `0x028` | u64 | bitmap words (`1024`) |
| `0x030` | u64 | frame-window base (`0`) |
| `0x038` | u64 | frame-window frame count (`32768`, i.e. 128 MiB) |
| `0x040` | table | `count` pairs of `u64 start, end` (exclusive end), max 16 entries |
| `0x180` | u64 | mutable-slice header data pointer (`0x02006000`) |
| `0x188` | u64 | mutable-slice header length in `u64` words (`1024`) |

The static reserved table advertises the boot segment, page tables, guard+stack, handoff
page, bitmap pages, and every payload `PT_LOAD` segment from the validated input ELF64.
The runtime metadata pages (multiboot info, raw memory map, cmdline, bootloader name,
module descriptors/segments/strings) are reserved dynamically by the kernel from the actual
`EBX` contents, never from hardcoded fixture addresses.

## Guest allocator sequence

`boot/kernel/main.blood` uses the unmodified `components/memory` API (source mirrored as
`boot/kernel/memory.blood`; `boot/test.sh` verifies the pinned component hash and byte
equality):

1. Check the handoff header/version/magic and multiboot magic; require the multiboot
   memory-map flag (`flags & 0x40`) and addresses bounded below 1 GiB. The guest currently
   trusts QEMU's multiboot pointers and does not validate present page-table entries/RAM
   before forming raw slices; that is recorded as a next-iteration runtime issue.
2. Construct `[u8]` views with the audited `std.PhysRegion` wrapper and intrinsic bindings
   in `std/guest.blood` (the pinned backend cannot link precompiled `std` wrapper bodies
   into a standalone image, so these are direct intrinsic bindings gated by `std.Unsafe`).
3. Use the mutable `[u64]` view over the dedicated bitmap pages via the handoff slice
   header and `std.phys_words_mut_at<u64>` (a `rt_slice_mut_at` intrinsic lend). No local
   `[u64; 1024]` array is placed on the stack.
4. Validate `BitmapStorage.for_window(0x02006000, 32768)` matches the handoff descriptor
   (`base`, two pages, 1024 words), then initialize with
   `Allocator.init_from_mmap_with_storage` using the raw QEMU map. An init error or
   `free_count() == 0` is refused.
5. Before reservations, verify map semantics: real available RAM probes free, the absent
   `0xa0000..0xf0000` gap probes unavailable, and every non-type-1 map entry overlapping
   the window probes unavailable.
6. Reserve low 1 MiB policy, every handoff reserved range, and dynamic multiboot metadata
   (info block, mmap bytes, cmdline, bootloader name, module descriptors/module images/
   module strings). Hardcoded expected ranges and dynamic info/map ranges are checked
   page-by-page; static handoff ranges currently check their first and last page only
   (full multi-page coverage is a next-iteration runtime issue).
7. Exercise actual allocation: first free frame is `0x102000` (proves low RAM and boot
   ranges are excluded), second is contiguous, reserving an allocated frame fails
   atomically, free/reallocate works, 2 MiB-aligned 2-frame allocation returns `0x200000`,
   and the physical bitmap pages contain nonzero words after allocator writes.
8. Return `0` from the memory probe on success; `main` returns `42` (QEMU exit `85`).
   Any probe failure returns `100 + code` from `main`, distinct from the positive control.

## Varying RAM and evidence

`boot/test.sh` boots the same deterministic image with `-m 64M`, `-m 96M`, and `-m 128M`
and expects exit `85` each time. The 128 MiB allocator window is fixed at `0..128 MiB`;
RAM above the window or absent from QEMU's type-1 entries stays unavailable. V2 evidence
is recorded under `boot/evidence/v2-*`; legacy v1 material is preserved under
`boot/evidence/legacy-v1/` and `boot/out/legacy-v1/`. Remaining static/runtime hardening
items are tracked in `boot/V2-RUNTIME-FOLLOWUP.md`.
