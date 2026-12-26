# 02 — Exception stack and safe faults (next iteration)

Goal: any supported guest fault must switch to a dedicated exception stack and report a
stable `isa-debug-exit` value instead of double/triple-faulting. Only compiler `ud2` traps
were handled in v2; stack overflow caused unhandled `#PF`.

## Layout and setup

- GDT entries: null (`0x00`), 64-bit code (`0x08`), data (`0x10`), 64-bit TSS (`0x18`,
  16-byte system descriptor, present, DPL0, type 0x9 available TSS, limit `0x67`).
  GDTR limit `0x27`; GDT base in boot data page (`0x101000` proposed). Load TSS selector
  `0x18` with `ltr` in 32-bit setup **before** enabling paging, so the hardware busy-bit
  write to GDT happens while memory is writable.
- TSS64 at fixed offset in `0x101000..0x101fff`: `RSP0=0x2004ff0`, `IST1=0x2013ff0`,
  other IST=0, `I/O map base=0x68` (no I/O bitmap). TSS total size 104 bytes.
- Exception stack: `0x2010000..0x2013fff` 4 pages RW+NX; guard `0x200f000..0x200ffff`
  absent; top `0x2013ff0`. Reserve `[0x200f000,0x2014000)` in handoff before allocations.
- IDT gates: 64-bit interrupt gates (`type 0x8E`, DPL0) with `IST=1` for vectors 6 (`#UD`),
  8 (`#DF`), 11 (`#NP`), 13 (`#GP`), 14 (`#PF`). All other gates are valid **not-present**
  interrupt gates (`selector 8`, `type 0x0E` P=0) so `INT n` raises `#NP` rather than `#GP`
  from a malformed all-zero descriptor; the `#DF` fixture omits only the present bit of
  IDT[11]. IDT page is R+NX; handlers live only in the boot RX page `0x100000..0x100fff`.
- GDT/TSS page `0x101000` is mapped RW+NX: CPU accessed-bit/busy-bit descriptor writes are
  allowed, and `ltr` executes before paging so TSS busy-bit update occurs while writable.
  Page-table pages are RW+NX for hardware A/D writes; only boot RX and payload RX execute.
- All handlers are leaf machine code in the emitter: no stack allocation, no writable
  static storage, no calls; interrupt gates clear IF. #UD keeps existing ABI: `EDI` carries
  compiler trap code (overflow=1 -> exit 3), handler forwards `EDI` to port `0x501`.

## Stable safe-fault ABI

The handler must read the CPU-pushed error code without relying on the interrupted stack,
then write one byte/word value to `isa-debug-exit` port `0x501` and halt. QEMU exit is
`(value << 1) | 1` (`boot/hardening-fixtures/fault_abi.json` is authoritative):

| Fault class | Detection | Debug-exit value | QEMU exit |
|---|---|---:|---:|
| compiler trap (`#UD`) | `EDI` trap code | existing `1..0xE1` | e.g. overflow `3` |
| `#PF` not-present | `P=0`, CR2 not guard range | `0x40` | `129` |
| `#PF` protection write | `P=1`, `W=1` | `0x41` | `131` |
| `#PF` protection execute | `P=1`, `I/D=1` | `0x42` | `133` |
| `#PF` guard-page (stack) | `P=0`, CR2 in `[0x2000000,0x2001000)` or `[0x200f000,0x2010000)` | `0x43` | `135` |
| `#PF` reserved-bit | `RSVD=1` (QEMU may report `P=0` for reserved PTE bits; fixture bit 40) | `0x44` | `137` |
| other `#PF` protection | `P=1`, no W/I/D/RSVD match | `0x45` | `139` |
| `#NP` | vector 11 handler; absent IDT gate for `INT n` raises `#NP` per Intel SDM | `0x46` | `141` |
| `#GP` | vector 13 handler; e.g. loading out-of-limit DS selector `0x28` (GDTR limit `0x27`) | `0x48` | `145` |
| `#DF` | vector 8 handler (IST1); delivery failure of contributory exception (`#NP` with IDT[11] absent) | `0x49` | `147` |

All values are chosen disjoint from current exits (`1,3,83,85,124`) and from early-map
fixture exits (`0x50+`). Handler order for `#PF`: read the error code and check `P=0` first
(before any `I/D` test); in the `P=0` path check `RSVD` bit 3 first (`0x44`; QEMU 10.2.1
reports reserved-bit PTE faults with `P=0`, `RSVD=1`), otherwise compare full 64-bit `CR2`
page (`shr rcx,12`, 64-bit compare against pages `0x2000` and `0x200f`) to distinguish
guard (`0x43`) from not-present (`0x40`); in the `P=1` path check `RSVD` bit 3 (`0x44`)
first, then `I/D` (`0x42`), `W/R` (`0x41`), then other protection (`0x45`). `P=0` must
precede `I/D`, and guard comparisons must not truncate `CR2` to 32 bits. `#UD` gate IST1
means compiler traps also work if normal RSP is unusable; existing trap codes must not
change.

## Required controls (concrete QEMU; see 04 for commands)

1. **Guard stack overflow (`P-OVF`)**: payload enters `main` with `RSP=0x2004fe8` (trampoline
   `call` return address on stack) and recurses/zeros local frames in 4 KiB steps until the
   write crosses into absent guard page `0x2000000..0x2000fff`; the first faulting write is
   at `CR2=0x2000fe8`, expected `#PF` P=0 guard -> exit **135**. GDB check: handler RSP in
   `0x2010000..0x2014000`, `CR2==0x2000fe8`, `RFLAGS.IF=0`, `TSS.IST1` is `0x2013ff0`.
2. **Exception guard (`P-EGUARD-READ`)**: read fixed `0x200f000` -> guard exit **135**.
3. **#NP (`P-NP`)**: execute `int 0x81` with vector 0x81 gate absent and within IDTR
   limit; an absent IDT gate for `INT n` raises #NP (not #GP), vector 11 handler exits
   **141** on IST1.
4. **#GP (`P-GP`)**: execute `mov ax,0x28; mov ds,ax` (out-of-limit DS selector, GDTR
   limit `0x27`; null SS at CPL0 is not a guaranteed #GP) -> #GP exit **145**; GDB/handler
   RSP on IST1.
5. **#DF (`P-DF`)**: fixture emitter clears the present bit of IDT[11] (leaving a valid
   not-present gate) while keeping IDT[8] IST1; payload runs `int 0x81` -> #NP; delivery of
   the contributory #NP then fails on the not-present IDT[11] gate, raising #DF -> exit
   **147**, never QEMU triple-fault exit 0. This distinguishes #NP (0x46), #GP (0x48), and
   #DF (0x49) with separate handlers/vectors. GDB check CR2 unchanged/stack IST1.
6. **#PF write `/ read-only` page**: covered by `WX-*` controls (exit 131).
7. **#PF execute `/ NX` page**: covered by `WX-*` controls (exit 133).
8. **Normal `#UD` overflow control** remains exit **3**; negative payload 41 remains 83;
   `#NP`/`#GP`/`#PF`/`#DF` gates must not consume compiler `EDI` on #UD path.
9. Handler return is never used: faults terminate via `isa-debug-exit`; only vectors
   outside 6/8/11/13/14 are absent, and no stack data is trusted from interrupted RSP.
