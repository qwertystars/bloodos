# 03 — Early map and metadata validation (next iteration)

Goal (review findings 4/5): never form a raw `std.PhysRegion`, read a multiboot byte, or
scan a string unless every touched 4 KiB page is present/readable (and writable for writes),
with no unhandled `#PF`; validate structure, string spans, modules and reservation coverage
before allocations.

## Contract

1. **Present-map source:** add a fixed `PresentMap` view derived from the actual page
   tables (walk CR3/PML4/PDPT/PD/PT with NX/W/R bits) and a handoff-pinned root/limit.
   Validator API (pure Blood, no unsafe read until range checks pass):
   - `present_read(addr, len)` — range non-wrapping, `addr+len <= identity_limit (1 GiB)`;
     every 4 KiB page in `[floor(addr), ceil(addr+len))` is present at all paging levels
     and supervisor (U/S=0 at every level); guard pages (`0x2000000`, `0x200f000`) and
     payload holes absent. NX/executable state is not required for a data read.
   - `present_write(addr, len)` — same plus effective RW=1 ANDed across PML4/PDPT/PD/leaf
     (non-leaf table pointers must be present/RW) before forming writable slices.
   - All metadata slices are created only after true; a false returns a stable early error
     code and never executes a load.
2. **Check before read order:** handoff magic/version -> multiboot magic -> info block
   (fixed 116 bytes; `present_read` whole range) -> `flags & 0x40` -> mmap range
   (`present_read` whole `mmap_length`) -> parse/init allocator -> free_count>0 -> map
   semantics -> reservations (low 1 MiB, handoff ranges, dynamic info/mmap) -> metadata
   strings/modules (present check page-by-page before each chunk/byte) -> all reserved pages
   unavailable.
3. **Strings:** `reserve_cstring` scans only present-readable pages, crosses page boundaries
   only after validating next page, caps total NUL search at 4096 bytes, reserves exact
   `[addr, addr+n+1)` (all overlapped pages), and checks every page of that span is
   unavailable. No NUL or absent page before NUL is rejection, not #PF.
4. **Modules:** `mods_count` is 32-bit; compute `count*16` checked (no dead u64 helper);
   validate descriptor table whole range present-readable before slicing; each descriptor
   `start <= end <= identity_limit`; nonempty module image range whole present-read and
   reserved with all pages verified; module string via string contract.
5. **Reservation coverage:** every page of every handoff range (including multi-page
   payloads), low 1 MiB, info/map, string spans, module descriptor/image/string spans is
   checked unavailable (not just first/last or one page). Fixed expected ranges include
   exception guard+stack `[0x200f000,0x2014000)`.
6. **Map semantics:** before boot reservations, verify every non-type-1 map entry's
   overlapping frame range is unavailable (both first and last overlapping frame), available
   frame `0x200000` free, absent `0xa0000` gap unavailable; after init storage reserved.
   Keep `memory` API unchanged; only validator/reservation code in boot changes.
7. **Error reporting:** early validation returns stable semantic classes; fixture harness
   maps them to fixed debug-exit values; production `main` keeps distinct failure codes.

## Independent fixtures (`boot/hardening-fixtures/early_map_cases.json`)

Reference fixture tests live in `boot/tests/hardening/early_map_fixture_tests.py` and run
from `boot/test.sh` (offline, fixed bytes/present maps only). The guest QEMU fixture
harness remains a later heavy-slot control.

Fixed synthetic region base `0x2100000`, fixed fixture bytes/addresses, synthetic present
ranges declared per case (never QEMU's live map). Proposed fixture harness success value
`0x30` -> QEMU exit `97`; reject classes map to values `0x50..0x5f` (exits `161..191`), all
disjoint from other controls. Cases:

| Case | Fixture setup (fixed) | Expected |
|---|---|---|
| `valid_minimal` | info `0x2100000` flags `0x244` (mmap+cmdline+bootloader), map at `0x2101000` len 0x30, cmdline `0x2102000`, bootloader `0x2102040`, mods=0; present `0x2100000..0x2103000` | accept; success exit 97; reserved pages exact (3 metadata pages) |
| `missing_mmap_flag` | flags=0; present only info page `0x2100000..0x2101000` | reject `EARLY_NO_MMAP` |
| `info_crosses_absent` | info `0x2100fe0` len116; present ends `0x2101000` | reject `EARLY_INFO_UNMAPPED` before any load |
| `mmap_crosses_absent` | map `0x2101fe0` len0x40; present ends `0x2102000` | reject `EARLY_MMAP_UNMAPPED` |
| `mmap_limit_end` | map_addr `0x3ffffff0`, len 0x20 (past 1 GiB) | reject `EARLY_MMAP_LIMIT` |
| `mmap_malformed_entry` | first entry size=19 | reject `EARLY_MAP_MALFORMED` |
| `mmap_range_overflow` | entry base `0xfffffffffffff000`, len `0x2000` | reject `EARLY_MAP_OVERFLOW` |
| `zero_free_frames` | only type-2 reserved entry in window | reject `EARLY_NO_FREE_FRAMES` |
| `cstring_cross_page` | flags `0x244`; cmdline `0x2102ff8`, 16-byte string+NUL; present through `0x2104000` | accept; both pages reserved/unavailable |
| `cstring_no_nul_unmapped` | flags `0x44` (mmap+cmdline); valid map entries; cmdline `0x2103ff0`; page end reached, next page absent | reject `EARLY_STRING_UNMAPPED` no #PF |
| `modules_cross_page` | flags `0x24c` (mmap+mods+cmdline+bootloader); valid map; count=2 at `0x2104ff0`; descriptors span two present pages; module image at `0x2106000..0x2107000`, strings present; present `0x2100000..0x2108000` | accept; all descriptor/image/string/other metadata pages reserved |
| `module_bad_range` | flags `0x48`; valid map; present `0x2100000..0x2107000`; mod_start `0x2106000`, mod_end `0x2105000` | reject `EARLY_MODULE_RANGE` |
| `non_type1_hole` | map type1 0x100000..0x500000 plus type2 0x180000..0x280000 overlapping; free probe `0x300000`, gap `0xa0000`, hole probe `0x200000` | accept; every page of `0x180000..0x280000` unavailable; `0x300000` free |
| `partial_edges` | type1 base unaligned `0x3000800`, len `0x2400` (away from fixed boot ranges) | accept; only fully contained frame `0x3001000` free; partial edges `0x3000000`/`0x3002000` unavailable |
| `info_above_window_but_mapped` | info pointer `0x30000000` (present, outside 0..128 MiB allocator window), mmap at `0x2101000` present | accept read; mmap page reserved in window; reservation clipped with no out-of-window frames |

Fixture harness paths:
- **Pure/VM harness:** call the same Blood validator with fixed bytes and synthetic
  `PresentMap`; expected status table exactly above; no QEMU/live inputs.
- **QEMU fixture harness (optional stub):** image embeds fixed fixture blob at `0x2100000`
  and a fixed synthetic present-range descriptor; runs validator independent of live EBX;
  expected exits `97`/`161+` identical at `-m 64M` and `-m 96M`. This is distinct from the
  live boot control (exit 85).
