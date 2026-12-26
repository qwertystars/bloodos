# components/serial/ — bounded no-heap early-boot 16550 serial driver logic

Status: pure Blood **model-only** **driver-logic prototype** with host/VM/standalone self-tests
and a deterministic test transport; no kernel or hardware integration. It models the PC16550D
register interface needed for polling transmit, receive, flush and readiness probing on a
legacy x86 port-space UART. It does **not** perform port I/O, does not bind to real hardware,
is not booted in QEMU/guest, and claims no baud accuracy, interrupt, FIFO, modem-line, PCI/USB,
real-hardware, kernel-integration or boot integration result. The guest-core handoff is an
explicit two-operation port-I/O boundary for the boot/toolchain owner (see below).

The pinned-compiler checks, VM tests and stripped-`PATH` standalone build/run were run in the
serialized heavy slot through `coordination/scripts/heavy_job.py`; the sanitized actual output is
[`evidence/test-run.txt`](evidence/test-run.txt). No foreign code, libc, FFI, C/assembly source,
`std` service, heap/`Vec`/`Box` or writable static data is in the core.

## Ownership and files

This lane owns only `components/serial/`. It does not edit `boot/`, `toolchain/`,
`architecture/`, `coordination/`, other components, or the shared toolchain cache. No packages
are installed and no commits are written.

| Path | Role |
|---|---|
| [`serial.blood`](serial.blood) | Pure Blood core: validated config, PC16550D constants, bounded `Driver` state machine, outcomes, readiness probe and atomic ASCII readiness renderer |
| [`test_transport.blood`](test_transport.blood) | Bounded deterministic `TestUart` fake with register model, seeded LSR/RBR responses, bus-fault modes and 128-entry access trace |
| [`serial_tests.blood`](serial_tests.blood) | Host-process Blood VM tests for sequencing, timeouts, absence, errors, protocol and rendering |
| [`demo.blood`](demo.blood) | No-`std`, no-heap standalone direct-x64 self-test entry `serial.demo.main` |
| [`package.blood`](package.blood) | Standalone package `serial`, `entry: serial.demo.main`, `caps: []` |
| [`blood-lint.json`](blood-lint.json) | Lane lint allowances for an unwired library prototype |
| [`test.sh`](test.sh) | Cheapest-first lane check: `blood check`, `lint`, VM tests, stripped-`PATH` standalone build/run and binary purity inspection |
| [`REFERENCES.md`](REFERENCES.md) | Pinned PC16550D primary datasheet, inspected sections, hash and boot-interface evidence pointers |
| [`AGENTS.md`](AGENTS.md) | Lane ownership, guest-purity, handoff, verification and non-claim rules |
| [`evidence/test-run.txt`](evidence/test-run.txt) | Sanitized output of the gated `test.sh` run (check, lint, 10 VM tests, static standalone build/run and binary checks) |

Scratch belongs only under `<checkout>/.bloodos/{tmp,cache,work}/`; `test.sh` resolves the checkout
root, validates `BLOODOS_WORKSPACE_ROOT`, `BLOODOS_TOOLCHAIN`, `BLOODOS_SERIAL_WORK` and
`BLOODOS_SERIAL_CACHE` inside `.bloodos` (never `.bloodos/private`, symlink, traversal or external
path), uses a private `--db`, sets `TMPDIR` before work, unsets inherited `BLOOD_CACHE_DIR`/
`BLOOD_PKG_CACHE`/`BLOOD_OBJ_CACHE` (the pinned compiler rejects an explicit cache inside the
enclosing checkout), points `XDG_CACHE_HOME` at the private `.bloodos` cache, and removes scratch
on exit.

## Model

`serial.Config.new(base, divisor, poll_budget)` validates:

- `base`: 8-byte aligned legacy x86 port block in `0x100..=0xfff8` (`base + 7 <= 0xffff`);
  `COM1_BASE = 0x3f8`, `COM2_BASE = 0x2f8`, `COM3_BASE = 0x3e8`, `COM4_BASE = 0x2e8`;
- `divisor`: nonzero 16-bit value (datasheet text specifies 2..65535; divisor 1 is accepted for
  the common QEMU/PC 115200-at-1.8432-MHz convention and is programmed verbatim);
- `poll_budget`: `1..=MAX_POLL_BUDGET` (`1_000_000`); zero is refused so no poll loop is unbounded.

`Config.com1()` is base `0x3f8`, divisor `1`, budget `100000`; `Config.com1_with` builds a bounded
COM1 config. `ConfigError` distinguishes `BadBase`, `BadDivisor`, `BadPollBudget`. A `Config` value
can only be constructed validated because its fields are private.

Requested failures are typed; the driver is a pure, bounded, caller-driven state machine
(`serial.Driver`, all fields private):

- `Driver.init(cfg)` produces the initialization/probe transaction.
- `Driver.tx(cfg, byte)` waits for `LSR.THRE` then requests a THR write; `Accepted` means the byte
  entered the holding register, not that it reached the wire.
- `Driver.rx(cfg)` waits for `LSR.DR`, then reads RBR; line/FIFO error bits are returned with the
  consumed byte as `ReadOutcome.LineError`.
- `Driver.flush(cfg)` waits for `LSR.TEMT` (THR and TSR both empty) within the same budget.

Protocol: `Driver.next()` returns `Action.Write { offset, value }`, `Action.Read { offset }` or
`Action.Done`. The caller performs the port access and must call `Driver.wrote()` or
`Driver.read(value)` with the matching observation before asking for the next action. Repeated
`next()` calls return the same outstanding request; wrong/out-of-order acknowledgements return
`false` without changing state. `Driver.outcome()` returns `Outcome.Pending`, `.Init(Readiness)`,
`.Tx(WriteOutcome)`, `.Rx(ReadOutcome)` or `.Flush(FlushOutcome)`. After `.Done`, `next()` stays
`.Done` and the outcome is unchanged.

### Initialization and probe register order

The successful sequence is nine writes and three reads, tested against an exact access trace:

| Step | Access | Offset | Value | PC16550D purpose |
|---|---|---|---|---|
| 0 | write | 1 (`IER`) | `0x00` | disable all UART interrupts for polling |
| 1 | write | 7 (`SCR`) | `0xA5` | scratchpad probe pattern 1 |
| 2 | read | 7 (`SCR`) | expect `0xA5` | present/non-16550/absence classification |
| 3 | write | 7 (`SCR`) | `0x5A` | scratchpad probe pattern 2 |
| 4 | read | 7 (`SCR`) | expect `0x5A` | second pattern avoids stuck-pattern false positives |
| 5 | write | 3 (`LCR`) | `0x80` | DLAB=1 to address divisor latches |
| 6 | write | 0 (`DLL`) | divisor low | baud divisor low byte |
| 7 | write | 1 (`DLM`) | divisor high | baud divisor high byte |
| 8 | write | 3 (`LCR`) | `0x03` | DLAB=0, 8 data bits, no parity, 1 stop bit |
| 9 | write | 2 (`FCR`) | `0xC7` | enable FIFOs, clear RX/TX FIFOs (self-clearing), trigger 14 |
| 10 | write | 4 (`MCR`) | `0x0B` | DTR, RTS, OUT2 asserted (loopback bit 4 clear) |
| 11+ | read | 5 (`LSR`) | bounded poll | require THRE+TEMT; classify absence/error/timeout |

### Absence, timeout and error behavior

- Scratchpad mismatch: a read of `0x00` or `0xFF` instead of the probe pattern is classified as
  `Absent` with `Presence.StuckLow`/`Presence.FloatingBus` and failure `StuckLow`/`FloatingBus`.
  Any other mismatch is `Unsupported` with `Presence.ScratchMismatch`/`Failure.ProbeMismatch`.
  The probe stops immediately (two writes, one read; later configuration writes are not issued).
- An `LSR` of `0x00` or `0xFF` after configuration is also classified `Absent` with the matching
  presence/failure, without accumulating fake line-error bits.
- Initialization polls `LSR` at most `poll_budget` times. Readiness requires both `THRE` (0x20)
  and `TEMT` (0x40). Exhausting the budget yields `Timeout` with `polls_used == poll_budget`.
- `LSR` error bits are `OE` 0x02, `PE` 0x04, `FE` 0x08, `BI` 0x10 and FIFO error flag 0x80.
  Errors observed during the probe are accumulated in `Readiness.error_status`; a transmitter-ready
  device with an observed error is `Degraded` (`ready == false`, `tx_capable == true`, `failure ==
  None`) rather than claimed clean ready. A timeout after an error still reports the accumulated
  error bits.
- TX and flush surface observed line/FIFO errors in `error_status` but are not blocked by a
  receive-path error when `THRE`/`TEMT` is healthy. RX returns a clean `Byte` or consumes RBR and
  returns `LineError { value, status, polls }` when DR is accompanied by error bits; no DR within
  budget is `Timeout`. An all-ones LSR (`0xFF`) in any polled operation is treated as a
  `FloatingBus` failure. An all-zero LSR (`0x00`) is only classified as an absent stuck-low bus
  during initialization (no THR write has occurred there, so reset THRE|TEMT must be visible);
  during TX/RX/flush it is legal while THR/TSR hold a character or no data is ready, so the
  operation polls to its budget and reports `Timeout` rather than falsely claiming absence.
- All counters and budgets are bounded (`polls <= poll_budget <= 1_000_000`); no operation waits,
  sleeps, allocates or loops unboundedly.

### Structured readiness output

`render_readiness(report, mut out)` writes one stable key=value line for humans and agents,
terminated by CRLF, no NUL:

```
BLOODOS_SERIAL v=1 state=ready presence=present failure=none ready=1 port=0x03f8 divisor=1 polls=1 budget=100000 init_writes=9 lsr=0x60 err=0x00\r\n
```

Fields are stable: schema `v=1`; `state` in `ready|degraded|absent|unsupported|timeout`; `presence`
in `unknown|present|floating_bus|stuck_low|scratch_mismatch`; `failure` in
`none|probe_mismatch|floating_bus|stuck_low|timeout`; `ready` is `1` only for clean `Ready`;
`port` is four lowercase hex digits; `divisor`, `polls`, `budget`, `init_writes` decimal; `lsr`
and `err` two lowercase hex digits. The required length is computed and checked before any write,
so `RenderError.BufferTooSmall` leaves the caller's buffer unchanged. Rendering is deterministic
and allocation-free.

## Test transport and tests

`TestUart` is a bounded deterministic fake, not a timing/hardware model:

- `TestUart.present(base)` models reset LSR `0x60`, DLAB routing, divisor latches, scratchpad,
  self-clearing FCR FIFO resets, IIR FIFO/no-interrupt bits and seeded LSR/RBR scripts (32 entries
  each, default LSR repeat `0x60`).
- `TestUart.floating(base)`, `.stuck_low(base)` and `.scratch_mismatch(base)` inject absent-bus and
  non-scratchpad failures; writes are ignored and traced.
- `TestUart.run(mut io, mut driver)` drives the core protocol until `.Done` and records up to 128
  accesses (offset, value, read/write, overflow flag) for sequence assertions. A failed
  acknowledgement sets `protocol_error` and stops.

`serial_tests.blood` covers validated config bounds; exact 12-access ready sequence and latch
contents; divisor split/port reporting; idempotent requests and wrong acknowledgements; floating,
stuck-low, scratch-mismatch and post-config `0x00`/`0xFF` absence; bounded readiness timeout, late
recovery before budget, degraded error reporting and budget 1; TX busy-then-ready, timeout,
absence, active-character LSR `0x00` exhausting to timeout and RX-error tolerance; RX byte, line/FIFO
error consumption, timeout, bounded stuck-low timeout and delayed error reporting; flush
active-character `0x00` drain/timeout/absence/error; exact readiness golden lines for ready, degraded,
absent and timeout; and atomic buffer-too-small refusal.

## Build and tests

```sh
REPO="${BLOODOS_WORKSPACE_ROOT:-$(git rev-parse --show-toplevel)}"
. "$REPO/.bloodos/toolchains/bloodos-toolchain/env.sh"
cd "$REPO"
./components/serial/test.sh
```

`test.sh` is the single lane verification entry and runs cheapest first, stopping at first
failure: `blood check .`, `blood lint .`, `blood test --engine vm .`, then a stripped-`PATH`
(bare `/usr/bin:/bin`, no Clang) standalone direct-x64 build with `BLOOD_DEV_BACKEND=x64
BLOOD_DEV_STANDALONE=1`, host demo run, and binary checks (static, no dynamic section, no writable
`LOAD`, no libc/ld-linux strings). Actual gated results are recorded in
[`evidence/test-run.txt`](evidence/test-run.txt). No QEMU or real-hardware test is part of this
lane.

## Minimal hardware binding handoff to the boot owner

The inspected boot/toolchain interface has no Blood port-I/O primitive today: the boot emitter
hand-encodes `in`/`out` bytes in `toolchain/boot_emit/main.blood`, `boot/kernel/main.blood` runs
freestanding Blood with no driver services, and the pinned compiler has no inline assembly or
port intrinsic (see [`REFERENCES.md`](REFERENCES.md) for the interface pointers). This component
therefore does not fake hardware access; it hands the boot owner the smallest possible binding:

1. Add **two** privileged x86 port operations, exposed to Blood as intrinsics or emitter-bound
   helpers (owned by `toolchain/`/`boot/`, not this lane):
   - `port_in_u8(port: u16) -> u8`: `mov dx, port; in al, dx` (8-bit port read);
   - `port_out_u8(port: u16, value: u8)`: `mov dx, port; mov al, value; out dx, al` (8-bit write).
   They must be real volatile I/O, not MMIO/memory loads, not optimized away or freely reordered,
   and valid only at ring 0. Prefer one reviewed compiler intrinsic/patch or a tiny checked
   emitter-provided stub; do not copy foreign driver code.
2. Add one tiny executor loop in the boot kernel (no driver policy in boot):
   ```blood
   // For one operation at a time (init/tx/rx/flush):
   let d = serial.Driver.init(cfg) // or tx(cfg, byte) / rx(cfg) / flush(cfg)
   let finished = false
   while !finished {
       match d.next() {
           .Done => finished = true,
           .Write { offset, value } =>
               { port_out_u8(cfg.base() + offset.to_u16(), value); let _ = d.wrote(); },
           .Read { offset } => {
               let v = port_in_u8(cfg.base() + offset.to_u16());
               let _ = d.read(v);
           },
       }
   }
   ```
   Check the boolean return of `wrote`/`read` in the real binding (the sample discards it only to
   show the call shape); on false, treat it as an internal protocol bug, not a UART failure.
3. Run `Driver.init(cfg)` once before TX/RX, require `Readiness.tx_capable()` (and inspect
   `ready`, `failure`, `line_status`, `error_status`), emit `render_readiness` bytes through the
   same TX path if self-reporting is desired, and optionally `Driver.flush(cfg)` before handing
   control to a debug-exit/power action. Use `Config.com1()` or a boot-supplied validated
   base/divisor/budget; never hardcode a baud claim. Keep interrupts disabled (`IER=0`) for this
   polling model; RX is polled, not interrupt- or buffer-driven.

Boot-owner obligations outside this lane: choose the actual UART base, validate or measure the
clock/divisor for real hardware, prove the two port operations compile into real `in`/`out`
instructions with no syscalls or foreign runtime, wire the executor into `boot/kernel/main.blood`,
add QEMU serial capture evidence, and later qualify real hardware. Until those steps and a booted
test exist, there is no booted serial, console, hardware or kernel claim.

## Limits and non-claims

- Logic only + deterministic test transport. No real port I/O, no QEMU boot, no physical UART, no
  firmware/ACPI/PCI enumeration, no IRQ/ISR, no interrupt-driven TX/RX, no FIFO trigger/timeout
  handling, no DMA, no modem-line/flow-control handling, no loopback diagnostic, no receiver
  buffer or error recovery beyond consuming one erroneous RBR byte, no baud accuracy or crystal
  assumption, no PIO timing/delay modeling.
- Absence detection trusts the PC16550D scratchpad (`SCR`) and floating/stuck LSR heuristics. An
  all-ones LSR (`0xFF`) in a polled operation is treated as a floating-bus fault; a theoretical
  real UART with every receive error/FIFO flag and DR set while its transmitter is idle can also
  read `0xFF`, so keep boot initialization ahead of TX/RX/flush and inspect IIR reserved bits in a
  future hardening pass if that edge matters. A device without a PC16550D-compatible scratchpad is
  explicitly reported `Unsupported`, not silently driven as a 16550.
- The initialization starts with an `IER=0` write assuming the PC16550D reset state has DLAB
  clear (LCR reset 0); firmware that may leave DLAB set must clear DLAB before using this
  sequence (or the boot owner must add a bounded initial `LCR=0x03` step and update the documented
  sequence/tests together).
- `WriteOutcome.Accepted` means THR accepted the byte after THRE; only `FlushOutcome.Drained`
  observes TEMT. `ReadOutcome.Byte`/`LineError` are single-polled bytes, not a receive stream.
- The test fake is a model, not an emulator or hardware surrogate; it does not prove timing,
  electrical, FIFO-depth, interrupt or real-device behavior.
- Host/VM/standalone self-tests are not booted-guest, OS, compatibility, security, performance or
  all-Blood evidence. No Ubuntu/T3OS comparison or release gate is claimed.

## Dependencies, licenses and removal

- Core (`serial.blood`), test transport (`test_transport.blood`) and `demo.blood` are pure Blood
  with `caps: []`, no `std`, heap, `Vec`/`Box`, libc, FFI, C/assembly source, linker script, host
  syscalls or writable static data; they stay in the pinned direct-x64 standalone subset.
- Pinned Blood v0.0.23 under `<checkout>.bloodos/toolchains/bloodos-toolchain/` is a host
  build/test tool only (MIT; see `toolchain/LICENSE.blood`). `test.sh` removes its private
  scratch/cache on exit. Removal path: once a self-hosted/native Blood compiler is used by the
  boot lane, replace the host compiler invocation and keep the pure Blood sources unchanged.
- No third-party source code or new licensed dependency was added; the PC16550D datasheet is
  referenced, not redistributed. Preinstalled `file`, `readelf`, `ldd`, `strings` in `test.sh` are
  inspection-only host tools, never linked into the guest/core.
