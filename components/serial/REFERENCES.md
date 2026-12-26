# Serial lane primary references and inspected interfaces

## PC16550D primary device reference

**Texas Instruments PC16550D Universal Asynchronous Receiver-Transmitter with FIFOs, datasheet
SNLS378C (June 1995, revised May 2015).** Inspected copy fetched from the DigiKey-hosted TI PDF
mirror:

- URL: <https://media.digikey.com/pdf/Data%20Sheets/Texas%20Instruments%20PDFs/PC16550D.pdf>
- Fetched size: 1,113,261 bytes
- SHA-256: `dee039d0fc7d6e236e7864211bf7cd60fc7c904403c4ca4e5f53e291c07e00f9`
- Canonical product page: <https://www.ti.com/product/PC16550D>
- Inspected with `pdftotext -layout`; the PDF itself was kept out of the repository.

Datasheet sections and tables used to pin the driver model:

| Datasheet location | Facts used by `serial.blood` / `TestUart` |
|---|---|
| Table 1 "Summary of Registers"; Table 2 "Register Addresses" (section 8.6.1) | Offsets 0 RBR/THR (DLL when DLAB=1), 1 IER (DLM when DLAB=1), 2 IIR read / FCR write, 3 LCR, 4 MCR, 5 LSR, 6 MSR, 7 SCR; DLAB routing; FIFO-enabled bits in IIR |
| Table 3 "UART Reset Configuration" | IER=0x00, IIR=0x01, FCR=0x00, LCR=0x00, MCR=0x00, LSR=0x60 (THRE|TEMT) after master reset |
| Section 8.5.1 "Programmable Baud Generator"; Table 4 | Two 8-bit divisor latches form a 16-bit divisor; datasheet states divisor range 2..65535 and warns zero is not recommended; divisor is programmed verbatim, baud/crystal is not measured |
| Section 8.6.2 "Line Control Register" | Bits 0-1 word length (11 = 8 bits); bit 2 stop bits (0 = one); bits 3-5 parity (0 = none); bit 7 DLAB -> 8N1 = 0x03, DLAB = 0x80 |
| Section 8.6.3 "Line Status Register" | DR bit 0 cleared by RBR read; OE bit 1, PE bit 2, FE bit 3, BI bit 4 cleared by LSR read; THRE bit 5; TEMT bit 6 when THR+TSR empty; FIFO error bit 7 |
| Section 8.6.4 "FIFO Control Register" | FCR0 enables FIFOs; FCR1/FCR2 clear RX/TX FIFOs and self-clear; FCR6/FCR7 trigger level (11 = 14 bytes); 0xC7 = enable + clear both + trigger 14; FCR3 DMA mode 0 |
| Section 8.6.5 "Interrupt Identification Register"; Table 5 | IIR bit 0=1 no interrupt pending; bits 6/7 set when FIFO enabled; model returns 0x01 or 0xC1 |
| Section 8.6.6 "Interrupt Enable Register" | Bits 0-3 enable RX data/THRE/line-status/modem interrupts; 0x00 disables polling-mode interrupts |
| Section 8.6.7 "Modem Control Register" | DTR bit 0, RTS bit 1, OUT1 bit 2, OUT2 bit 3, loopback bit 4; bits 5-7 zero; 0x0B asserts DTR/RTS/OUT2 with loopback clear |
| Section 8.6.9 "Scratchpad Register" | Offset 7 is an 8-bit read/write scratch register with no UART control function; used for two-pattern presence probe |

Primary-reference caveats recorded in code/docs:

- The datasheet text says the baud generator divides by a divisor from 2 to 2^16-1 and "using a
  divisor of zero is not recommended". This lane rejects zero and accepts divisor 1 explicitly for
  the common QEMU/PC 115200-at-1.8432-MHz convention; it makes no accuracy or crystal claim.
- The datasheet defines LSR error bits as receive-line/FIFO status; a dry transmitter is governed
  by THRE (bit 5) and TEMT (bit 6). The driver therefore surfaces observed error bits without
  falsely blocking TX on a receive error. LSR `0x00` is explicitly legal while THR/TSR hold a
  character (THRE and TEMT both reset), so polled TX/RX/flush treat it as bounded-not-ready rather
  than absence; the all-ones `0xFF` floating-bus heuristic is documented as a heuristic in README.
- Table 3 gives reset LCR=0 (DLAB clear), so the initialization's first `IER=0` write assumes the
  reset state; firmware that can leave DLAB set must clear it before using this sequence.
- `SCR` is a PC16550D/16550 feature; a device whose scratchpad does not read back either probe
  pattern is reported `Unsupported`/`ScratchMismatch`, never silently treated as a verified 16550.
- The datasheet is a component specification, not a platform/BIOS guarantee: legacy COM bases,
  clock divisor, IRQ/routing and real-hardware behavior remain boot-owner/platform obligations.

## Inspected project boot/toolchain interfaces (not device primaries)

- `boot/kernel/main.blood`: freestanding guest `main`, `provide { std.Unsafe }`, handoff/multiboot
  validation and memory probe; no serial/VGA/driver code and no port-I/O service. The boot contract
  is documented in `boot/MEMORY-HANDOFF.md`.
- `toolchain/boot_emit/main.blood`: Blood-written host emitter; the 32-bit boot/64-bit trampoline/
  IDT bytes are hand-encoded in Blood source, including the existing `isa-debug-exit` `out dx, eax`
  instruction for test exits. It has no general serial driver or port-I/O API for the compiled
  guest payload.
- `toolchain/patches/blood-freestanding.patch` and `toolchain/README.md`: patch adds
  `BLOOD_DEV_STANDALONE=freestanding` startup/trap stubs, `std.PhysRegion` and intrinsic slice
  bindings; it contains no in/out port primitive. `research/blood/REPORT.md` records that the
  pinned language/toolchain has no inline assembly or port-I/O construct.
- `evaluation/bloodos_eval/qemu_boot.py` (`build_boot_fixture`): existing host-generated boot
  fixture writes COM1 init bytes `(LCR=0x80, DLL=1, DLM=0, LCR=0x03, DLM=0, FCR=0xC7, MCR=0x0B)`
  and emits serial markers; this is host fixture context, not a Blood guest driver or hardware pin.
- `boot/README.md` and `architecture/GATES.md`: current v2 boot milestone explicitly lists serial
  output/console/drivers as not implemented; this lane does not change that claim.

No foreign driver source was copied; the driver logic, tests and test transport are original Blood
code derived from the register specification above.
