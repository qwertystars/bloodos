# 04 — Concrete static and QEMU control matrix

All commands are next-iteration acceptance controls; this static-only scratch work ran none
of them. Run under `heavy_job.py` gate, one QEMU at a time, timeout `8s` (`2s` for hang),
RAM capped ≤128M, `-display none -serial none -no-reboot`.

## Static (no QEMU)

```sh
python3 -B boot/hardening-fixtures/validate_fixtures.py
# emitter static check using fixed boot/hardening-fixtures/synthetic_payload.elf only:
# emitted ELF32 page-table parser asserts full no-W+X, exact PTE layout, guard absent,
# boot/IDT/page-table NX/R, payload W^X, handoff reserved ranges; no live payload/out hashes.
```

## QEMU common invocation

```sh
timeout 8 qemu-system-x86_64 -m 64M -kernel <fixture-image> \
  -display none -serial none \
  -device isa-debug-exit,iobase=0x501,iosize=0x04 -no-reboot
rc=$?   # expected exact code below
```

Each fixture image contains only its fixed fixture payload/code and fixed data addresses;
expected exits do not depend on QEMU map size.

## Full W^X permission controls (`WX-*`)

| Control | Fixed probe action | Expected fault | Exit |
|---|---|---|---:|
| `WX-BOOT-WRITE` | write byte at `0x100000` | #PF write protect | 131 |
| `WX-GDT-EXEC` | jump `0x101000` (RW+NX GDT/TSS page) | #PF NX exec | 133 |
| `WX-IDT-WRITE` | write byte at `0x102000` | #PF write protect | 131 |
| `WX-IDT-EXEC` | jump to `0x102000` | #PF NX exec | 133 |
| `WX-PT-EXEC` | jump `0x1000000` (RW+NX page table) | #PF NX exec | 133 |
| `WX-LOW-WRITE` | write byte at `0x9000` | #PF write protect | 131 |
| `WX-LOW-EXEC` | jump to `0x9000` | #PF NX exec | 133 |
| `WX-RODATA-WRITE` | write byte at `0x400000` | #PF write protect | 131 |
| `WX-RODATA-EXEC` | jump to `0x400000` | #PF NX exec | 133 |
| `WX-TEXT-WRITE` | write byte at `0x402000` | #PF write protect | 131 |
| `WX-STACK-WRITE` | write byte at `0x2001000` | allowed (no fault) | success probe 97 |
| `WX-STACK-EXEC` | jump to `0x2001000` | #PF NX exec | 133 |
| `WX-HANDOFF-EXEC` | jump to `0x2005000` | #PF NX exec | 133 |
| `WX-BITMAP-EXEC` | jump to `0x2006000` | #PF NX exec | 133 |
| `WX-EXCSTACK-EXEC` | jump to `0x2010000` | #PF NX exec | 133 |
| `WX-HIGH-DATA-EXEC` | jump to `0x300000` (2 MiB data page) | #PF NX exec | 133 |
| `WX-PAYLOAD-HOLE-READ` | read `0x500000` (PT_PAYLOAD absent hole) | #PF not-present | 129 |
| `WX-GUARD-NORMAL-READ` | read `0x2000000` | #PF guard | 135 |
| `WX-GUARD-EXC-READ` | read `0x200f000` | #PF guard | 135 |
| `WX-ALLOWED-SMOKE` | read `0x9000`, write `0x2001000`, read `0x101000`, read `0x400000`, execute normal boot/payload path | no fault, fixture success | 97 |

GDT/TSS page and page-table pages are intentionally RW+NX: TSS/GDT descriptor accessed/busy writes occur before/after paging and page tables need hardware A/D update; the control is no executable mapping (NX), not write-protect on those data tables. IDT remains R+NX.

Success probe value `0x30` -> QEMU exit `(0x30<<1)|1 = 97`; exits 129/131/133/135/145/147
mapped in `fault_abi.json`.

## Safe-fault controls (`FAULT-*`)

| Control | Fixed action | Expected class | Exit |
|---|---|---|---:|
| `FAULT-UD-OVERFLOW` | existing compiler overflow trap (`ud2`, EDI=1) | #UD compiler trap | 3 |
| `FAULT-UD-UNEXPECTED` | `ud2` with EDI=0x7f (fixture pin) | #UD existing handler | 255 (`(0x7f<<1)|1`) |
| `FAULT-PF-NOTPRESENT` | read fixed absent payload hole `0x500000` | #PF not-present | 129 |
| `FAULT-PF-WRITE` | write fixed RX `0x402000` | #PF write protect | 131 |
| `FAULT-PF-EXEC` | jump fixed NX `0x400000` | #PF exec | 133 |
| `FAULT-STACK-OVERFLOW` | recurse/push past normal stack into `0x2000000` guard; first write fault CR2=`0x2000fe8` | #PF guard, IST1 | 135 |
| `FAULT-EXC-GUARD` | read fixed exception guard `0x200f000` | #PF guard, IST1 | 135 |
| `FAULT-NP` | `int 0x81` with vector 0x81 gate absent | #NP IST1 | 141 |
| `FAULT-GP` | `mov ax,0x28; mov ds,ax` (out-of-limit DS selector; GDTR limit 0x27; null SS at CPL0 is not guaranteed #GP) | #GP IST1 | 145 |
| `FAULT-DF` | fixture emitter clears present bit of IDT[11] (valid not-present gate), keeps IDT[8] IST1; `int 0x81` -> #NP then delivery failure of contributory #NP -> #DF (distinct from #NP/#GP handlers) | #DF IST1 | 147 |
| `FAULT-RESERVED-PTE` | fixture emitter sets PTE bit 40 (above QEMU 10.2.1 CPU physical width) at 0x500000; read page; QEMU reports RSVD=1 with P=0 | #PF RSVD | 137 |

`FAULT-UD-UNEXPECTED` is optional; if included, pin EDI=0x7f and expected exit 255 (not
colliding with others); otherwise omit and leave #UD ABI to compiler trap codes.

## Early-map fixture controls (`MAP-*`)

Use `boot/hardening-fixtures/early_map_cases.json`: each case has fixed input bytes, fixed synthetic
present pages, fixed expected accept/reject class and debug-exit value. The offline
reference harness is `boot/tests/hardening/early_map_fixture_tests.py` (run from
`boot/test.sh`); guest QEMU fixtures run later at `-m 64M` and `-m 96M` with identical
expected exits (no live-input dependence). Cases: success `0x30` -> 97; rejects
`0x50..0x5f` -> 161,163,...191 as pinned in JSON. Positive live boot at
`-m 64M/96M/128M` remains exit 85 as a separate control, not a fixture input source.

## GDB assertions (optional evidence)

At handler entry (break fixed handler addresses):
- stack pointer is in `0x2010000..0x2013ff0` for all `#PF/#GP/#DF/#UD` controls;
- `CR2` equals fixed probe address for `#PF` (`0x2000fe8` for stack overflow, `0x200f000`
  for exception guard, `0x2000000` for normal-guard read); `CR0.WP=1`; `xCR0`/`EFER.NXE=1`;
- `TSS.IST1 == 0x2013ff0`; `RFLAGS.IF == 0`;
- `#DF` control never produces QEMU reset/triple fault (exact exit 147 via debug exit).
