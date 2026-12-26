# 01 — Full W^X page permissions (v3 target)

Inputs reviewed: `toolchain/boot_emit/main.blood` page tables and
`verification/boot/V2-STATIC-REVIEW.md` findings 2/6. Goal: **every present mapping in the
entire 1 GiB identity space must satisfy `!(RW && executable)`**, not only the payload,
page tables, stack, handoff, bitmap and serial-mailbox windows.

## Target layout (fixed addresses)

Boot segment grows from 2 to 3 pages (`0x100000..0x102fff`):

| Page | Contents | Target PTE |
|---|---|---|
| `0x000000..0x0fffff` | low memory / loader metadata (read-only after paging) | present, R, supervisor, NX |
| `0x100000..0x100fff` | multiboot header, setup code, trampoline, fault handlers | present, R, supervisor, X (RX) |
| `0x101000..0x101fff` | GDT, GDTR, IDTR, TSS; CPU accessed/busy descriptor writes and `ltr` before paging | present, RW, supervisor, NX |
| `0x102000..0x102fff` | IDT (all gates, read-only data) | present, R, supervisor, NX |
| `0x103000..0x1fffff` | boot data / low RAM / free frames (identity data) | present, RW, supervisor, NX |
| `0x400000..0x401fff` | actual v3 positive payload `R` segment (`0x400000..0x4012ef`, 2 pages) | present, R, supervisor, NX |
| `0x402000..0x415fff` | actual v3 positive payload `RX` segment (`0x402000..0x415d08`, 0x14 pages) | present, R, supervisor, X |
| fixture sample pages | fixed synthetic fixture one-page `R` segment `0x400000..0x400100` and one-page `RX` segment `0x402000..0x402100` | `0x400000` R+NX; `0x402000` RX |
| payload window holes outside mapped segment pages (`0x400000..0x5fffff`) | absent | PTE = 0 |
| `0x1000000..0x1006fff` | PML4/PDPT/PD/PT_STACK/PT_PAYLOAD/PT_BOOT/PT_TABLES | present, RW, supervisor, NX (hardware A/D updates) |
| `0x1007000..0x11fffff` | rest of page-table 2 MiB window, identity data | present, RW, supervisor, NX |
| `0x2000000..0x2000fff` | normal stack guard | **absent** |
| `0x2001000..0x2004fff` | 4-page normal stack | present, RW, supervisor, NX |
| `0x2005000..0x2005fff` | handoff page | present, RW, supervisor, NX |
| `0x2006000..0x2007fff` | 2-page bitmap backing | present, RW, supervisor, NX |
| `0x2008000..0x2008fff` | reserved serial mailbox/state page (existing-compiler path) | present, RW, supervisor, NX |
| `0x2009000..0x200efff` | stack-window metadata/data pages | present, RW, supervisor, NX |
| `0x200f000..0x200ffff` | exception stack guard | **absent** |
| `0x2010000..0x2013fff` | 4-page exception IST1 stack | present, RW, supervisor, NX |
| `0x2014000..0x21fffff` | rest of stack 2 MiB window identity data | present, RW, supervisor, NX |
| all other 2 MiB identity PD entries | data/identity pages | `present|RW|PS|NX` (`0x83|NX`), never executable |

Page-table hierarchy:
- PML4[0] -> PDPT; PDPT[0] -> PD; non-leaf table pointer entries keep `R|W|P` so writable
  leaves remain writable (x86 ANDs RW bits across all levels). Non-leaf NX remains 0.
- PD[0] -> `PT_BOOT`, PD[2] -> `PT_PAYLOAD`, PD[8] -> `PT_TABLES`, PD[16] -> `PT_STACK`;
  every other PD entry is a 2 MiB data page with NX set.
- `PT_BOOT` maps all 512 4 KiB pages in `0..0x1fffff` using the table above.
- `PT_TABLES` maps `0x1000000..0x11fffff`: all pages RW+NX (hardware A/D writes and future mapping), never executable.
- `PT_PAYLOAD` maps only payload pages with exact R/NX or RX permissions; other entries 0.
- `PT_STACK` maps entries 1..511 RW+NX except entry 0 (normal guard) and entry 15
  (`0x200f000`, exception guard), both zero. Entries 16..19 are exception stack.
- `CR0.WP=1`, `CR4.PAE=1`, `EFER.NXE=1`; all mappings supervisor (U/S=0 at every
  paging level), non-leaf table pointers keep `RW=1, NX=0, PS=0`, and effective write
  permission is the AND of RW across PML4/PDPT/PD/leaf levels. NX is set on every
  non-executable mapping at the effective level; only boot RX and payload RX execute.
- Handoff reserved ranges add `[0x200f000,0x2014000)` for exception guard+stack; existing
  handoff ranges and `boot/MEMORY-HANDOFF.md` are updated with version bump if layout changes;
  the existing-compiler serial path adds `[0x2008000,0x2009000)` as a reserved RW mailbox page.

## Non-negotiable invariants

1. For every present leaf PTE and every 2 MiB PDE: `(flags & (PRESENT|RW)) == PRESENT|RW`
   must imply `(flags & NX) != 0` (no writable+executable mapping anywhere).
2. The only executable mappings are `0x100000` (boot RX page) and the exact payload RX
   segment pages. All other present pages have NX=1.
3. Page-table pages themselves are leaf-mapped RW+NX (writable, never executable) so
   hardware accessed/dirty writes and future mappings cannot fault.
4. Boot GDT/TSS page is mapped RW+NX after paging; `mov ds/es/ss`, `ltr` (busy bit) and
   any architectural accessed-bit writes target descriptor storage; `ltr` executes in the
   32-bit pre-paging setup and the page remains writable thereafter. IDT page is R+NX
   (hardware only reads IDT descriptors).
5. Guard pages `0x2000000` and `0x200f000` are absent (PTE=0), and `reserve_range` reserves
   their frames plus the exception stack before any allocation.
6. Low 1 MiB is present R+NX so early map/string validation can read loader metadata
   without ever making it writable or executable.

## Static regression (independent of live compiler/QEMU)

Use fixed `boot/hardening-fixtures/synthetic_payload.elf` and `boot/hardening-fixtures/wx_permissions.json`:
- parse emitted ELF32 image program headers/page tables at the fixed addresses above;
- assert every present entry is supervisor (U/S=0), non-leaf pointers are RW+NX=0/PS=0,
  effective RW (AND across PML4/PDPT/PD/leaf) never combines with effective execute, and
  every present leaf and huge 2 MiB PDE satisfies the no-W+X invariant;
- assert exact selected PTE values: PT_BOOT indices 0x000/0x100/0x101/0x102/0x103/0x1ff;
  PT_PAYLOAD 0x400000/0x402000 and an absent hole; PT_STACK indices 0/1/15/16/20; PD entries
  0/1/2/8/16/511; PT_TABLES indices 0/6/7 RW+NX; no data page is executable; reserved handoff range
  includes guard/exception stack;
- fail on any present entry with `RW=1 && NX=0`; require GDT/TSS and page-table pages to be
  `RW+NX` (writable, never executable; fail if RW missing, NX missing, or X set); require IDT
  page `R+NX` (fail if W=1 or X); require boot code page `RX` (fail if W=1 or NX=1); fail on
  guard present or on payload page permission drift;
- assert emitter `page_tables` duplicate-page check uses a full qword/nonzero check, not two
  bytes (static source/regression check);
- checker default non-fixture mode derives the handoff payload ranges from the emitted ELF32
  payload `PT_LOAD`s and validates the real v3 positive/fixture images; `--fixture-payload`
  additionally enforces fixed synthetic segment ranges/hole pages. Static fixture regression
  inputs remain only `boot/hardening-fixtures/synthetic_payload.elf` and
  `boot/hardening-fixtures/wx_permissions.json` (never live output hashes or QEMU memory map);
  the independent non-fixture run may inspect `boot/out/v3/boot-image.elf` explicitly.

QEMU access controls for this table are in `boot/hardening-specs/04-qemu-controls.md` (`WX-*`) and use the
safe-fault ABI in `boot/hardening-specs/02-exception-stack-safe-faults.md`.
