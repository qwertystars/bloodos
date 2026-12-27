# Boot memory handoff (v3 hardening)

**Serial overlay retirement notice:** the Python-backed verification helpers
were removed from this `boot/serial-guest-v1/` overlay under the
no-Python-files rule, and `boot/test.sh` is a fail-closed retirement stub that
invokes no interpreter, compiler, QEMU, or external helper. References below to
`boot/test.sh` verification or boot controls describe the pre-retirement
baseline or historical overlay behavior; no active command in the overlay
invokes Python, and a Blood replacement gate is pending.

Historical v2 handoff documentation is preserved at
`boot/evidence/v2-source/boot/MEMORY-HANDOFF.md`; v2 artifacts/pins remain at
`boot/out/` and `boot/expected-sha256sums`.

This document fixes the interface between the Blood-written emitter
(`toolchain/boot_emit/main.blood`) and the freestanding kernel payload
(`boot/kernel/main.blood`) for the memory milestone. The guest runs on identity-mapped
physical addresses established by the bridge.

## Physical/virtual layout

| Range | Contents | Mapping |
|---|---|---|
| `0x00000000..0x00100000` | boot policy reservation (low 1 MiB) | identity, no allocator use |
| `0x00100000..0x00101000` | multiboot header, setup, trampoline, `#UD`/`#PF`/`#GP`/`#NP`/`#DF` handlers | 4 KiB RX (`PT_BOOT[0x100]`) |
| `0x00101000..0x00102000` | GDT, GDTR, IDTR, TSS64 | 4 KiB RW+NX (CPU accessed/busy descriptor writes) |
| `0x00102000..0x00103000` | IDT with IST1 gates (vectors 6,8,11,13,14) | 4 KiB R+NX |
| `0x00103000..0x00200000` | low data / low RAM identity | 4 KiB RW+NX |
| `0x00000000..0x00100000` | low 1 MiB loader metadata (read-only after paging) | 4 KiB R+NX |
| `0x00400000..0x00600000` | payload window (`PT_LOAD` segments copied verbatim) | 4 KiB W^X pages via `PT_PAYLOAD` |
| `0x01000000..0x01007000` | PML4, PDPT, PD, `PT_STACK`, `PT_PAYLOAD`, `PT_BOOT`, `PT_TABLES` | 4 KiB identity RW+NX (`PT_TABLES`) |
| `0x02000000..0x02001000` | normal stack guard page, **not present** | absent; handled `#PF` (P=0 guard) on IST1 reports exit 135 |
| `0x02001000..0x02005000` | 4-page stack; initial `RSP = 0x02004ff0` | 4 KiB RW+NX |
| `0x02005000..0x02006000` | handoff page (runtime multiboot state + static layout) | 4 KiB RW+NX |
| `0x02006000..0x02008000` | dedicated non-stack bitmap backing (2 pages, 1024 `u64` words) | 4 KiB RW+NX |
| `0x02008000..0x02009000` | existing-compiler serial mailbox/state page (`{0x2008040,1}` slice header) | 4 KiB RW+NX, reserved |
| `0x0200f000..0x02010000` | exception stack guard page, **not present** | absent; handled `#PF` guard reports exit 135 |
| `0x02010000..0x02014000` | 4-page IST1 exception stack; top `0x02013ff0` | 4 KiB RW+NX |
| rest of 1 GiB identity space | data pages outside 4 KiB refinements | 2 MiB RW+NX (`0x83|NX`) |

`CR0.WP`, `CR4.PAE`, and `EFER.NXE` are enabled. Every present leaf PTE and 2 MiB PDE
satisfies `!(RW && executable)`: only the boot RX page (`0x100000`) and payload RX pages
execute; all other mappings have NX=1. GDT/TSS and page-table pages are RW+NX because CPU
accessed/dirty/busy descriptor writes target those tables; IDT is R+NX; low 1 MiB is R+NX.
`ltr` executes before paging so the TSS busy-bit write occurs while descriptors are writable.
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
| `0x004` | u32 | handoff format version (`2`) |
| `0x008` | u64 | multiboot `EBX` info pointer (low 32 bits written at boot) |
| `0x010` | u32 | handoff magic `0x444f4c42` ("BLOD") |
| `0x014` | u32 | reserved-entry count (currently 8 for the positive image) |
| `0x018` | u64 | bitmap base (`0x02006000`) |
| `0x020` | u64 | bitmap bytes (`0x2000`) |
| `0x028` | u64 | bitmap words (`1024`) |
| `0x030` | u64 | frame-window base (`0`) |
| `0x038` | u64 | frame-window frame count (`32768`, i.e. 128 MiB) |
| `0x040` | table | `count` pairs of `u64 start, end` (exclusive end), max 16 entries |
| `0x180` | u64 | mutable-slice header data pointer (`0x02006000`) |
| `0x188` | u64 | mutable-slice header length in `u64` words (`1024`) |

The static reserved table advertises the 3-page boot segment, 7-page page tables, normal
guard+stack, handoff page, bitmap pages, serial mailbox `[0x2008000,0x2009000)`, exception guard+stack `[0x200f000,0x2014000)`, and
every payload `PT_LOAD` segment from the validated input ELF64.
The runtime metadata pages (multiboot info, raw memory map, cmdline, bootloader name,
module descriptors/segments/strings) are reserved dynamically by the kernel from the actual
`EBX` contents, never from hardcoded fixture addresses.

## Guest allocator sequence

`boot/kernel/main.blood` uses the unmodified `components/memory` API (source mirrored as
`boot/kernel/memory.blood`; `boot/test.sh` verifies the pinned component hash and byte
equality):

1. Check the handoff header/version(2)/magic and multiboot magic; require the multiboot
   memory-map flag (`flags & 0x40`). Walk the fixed page tables at every level to build a
   present-leaf permission view (`present_read`/`present_write`) requiring supervisor
   (U/S=0) entries and effective RW ANDed across PML4/PDPT/PD/leaf; check every 4 KiB page
   of every raw range before any `std.PhysRegion` slice, string scan, module access, or
   bitmap write. Absent guard/payload-hole pages reject safely with stable early error
   codes.
2. Construct `[u8]` views with the audited `std.PhysRegion` wrapper and intrinsic bindings
   in `std/guest.blood` (the pinned backend cannot link precompiled `std` wrapper bodies
   into a standalone image, so these are direct intrinsic bindings gated by `std.Unsafe`).
3. Validate bitmap pages present+writable, then use the mutable `[u64]` view over the
   dedicated bitmap pages via the handoff slice header and `std.phys_words_mut_at<u64>`
   (a `rt_slice_mut_at` intrinsic lend). No local `[u64; 1024]` array is placed on the stack.
4. Validate `BitmapStorage.for_window(0x02006000, 32768)` matches the handoff descriptor
   (`base`, two pages, 1024 words), then initialize with
   `Allocator.init_from_mmap_with_storage` using the raw QEMU map. An init error or
   `free_count() == 0` is refused.
5. Before reservations, verify map semantics: real available RAM probes free, the absent
   `0xa0000..0xf0000` gap probes unavailable, and every non-type-1 map entry overlapping
   the window probes unavailable with coverage clipped to the 0..128 MiB allocator window.
6. Reserve low 1 MiB policy, every handoff reserved range (including `[0x200f000,0x2014000)`
   exception guard+stack), and dynamic multiboot metadata (info block, mmap bytes, cmdline,
   bootloader name, module descriptors/images/strings). Every in-window page of every
   reserved range, string span, module span, and hardcoded expected range is verified
   `Unavailable`; present-readable metadata outside the allocator window has its
   reservation/coverage clipped to the window without out-of-window frame errors.
7. Exercise actual allocation: first free frame is `0x103000` (proves low RAM, the 3-page
   boot segment and boot ranges are excluded), second is contiguous, reserving an allocated frame fails
   atomically, free/reallocate works, 2 MiB-aligned 2-frame allocation returns `0x200000`,
   and the physical bitmap pages contain nonzero words after allocator writes.
8. Return `0` from the memory probe on success; `main` returns `42` (QEMU exit `85`).
   Any probe failure returns `100 + code` from `main`, distinct from the positive control.

## Varying RAM and evidence

`boot/test.sh` boots the same deterministic image with `-m 64M`, `-m 96M`, and `-m 128M`
and expects exit `85` each time. Synthetic fixed W^X/safe-fault probe fixtures run at
`-m 64M` with exits pinned in `boot/hardening-fixtures/fault_abi.json` (writes to RX/RO
pages -> 131, NX exec -> 133, absent payload hole -> 129, guards -> 135, #NP -> 141,
#GP -> 145, #DF -> 147, success -> 97). The 128 MiB allocator window is fixed at `0..128 MiB`;
RAM above the window or absent from QEMU's type-1 entries stays unavailable. V2 evidence
is recorded under `boot/evidence/v2-*` with frozen source at `boot/evidence/v2-source/`;
v3 self-run acceptance evidence is under `boot/evidence/v3-acceptance/`; legacy v1 material
is preserved under `boot/evidence/legacy-v1/` and `boot/out/legacy-v1/`. Historical v2
follow-up items remain at `boot/V2-RUNTIME-FOLLOWUP.md`; integration migration pins/paths
are in `boot/V3-INTEGRATION-HANDOFF.md`.
