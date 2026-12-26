# verification/serial/ — independent PC16550D model tests for `components/serial/`

**Status: 9/9 independent VM tests passed in the sole authorized serialized
heavy-job slot**; sanitized output is in
[`evidence/test-run.log`](evidence/test-run.log). The initial gated run failed
one verification assertion because the independent test expected
`error_status=0xE4` instead of the masked error bits `0x84` for LSR `0xE4`
(`0x80|0x20|0x40|0x04`); that finding is preserved in
[`evidence/first-run-failure.log`](evidence/first-run-failure.log). Only the
verification test expectation and harness output sanitization were fixed; the
published component was not changed. Scope is deterministic host-process Blood
VM model evidence only — not port I/O, timing, QEMU, physical UART,
kernel/driver integration, booted-OS, or baud-accuracy evidence.

These tests independently check the published `components/serial/` API against
the pinned TI PC16550D register contract documented in
[`components/serial/REFERENCES.md`](../../components/serial/REFERENCES.md) and
the public invariants in
[`components/serial/README.md`](../../components/serial/README.md). The test
file uses only public `serial` types/functions and its own local register/port
model in the test file, not the component's `serial.TestUart` or
`serial_tests.blood`. Component sources are not copied, modified, or rebuilt
into this lane; the harness stages them into private `.bloodos` scratch.

## Files

- `tests/independent_tests.blood` — namespace `serial.verify`, nine independent
  tests:
  1. **Exact initialization order + DLAB + MCR:** local register model with real
     DLAB routing checks all 12 accesses in order: `IER=0`, SCR `0xA5`/read,
     SCR `0x5A`/read, `LCR=0x80` (DLAB), `DLL=0x34`, `DLM=0x12` for divisor
     `0x1234`, `LCR=0x03` (8N1, DLAB clear), `FCR=0xC7` with bits 1/2
     self-cleared to `0xC1`, `MCR=0x0B` (DTR/RTS/OUT2 set, OUT1/loopback clear),
     then bounded LSR read. Verifies THR was untouched and latches hold the
     split divisor.
  2. **DLAB clear after init:** post-init TX writes offset 0 to THR, not DLL;
     divisor latches, LCR and MCR remain intact.
  3. **Scratchpad mismatch stop:** complemented SCR read classifies
     `Unsupported`/`ScratchMismatch`/`ProbeMismatch` after two writes and one
     read, with no LCR/divisor/FCR/MCR configuration writes.
  4. **Bounded init timeout/error cases:** budget-exhaustion timeouts preserve
     accumulated PE/OE/BI/FIFO-error bits and report `polls == budget`; recovery
     before budget yields `Degraded` (not clean ready) with `tx_capable`;
     all-ones LSR is `FloatingBus`/`Absent` without accumulating fake error bits.
  5. **TX edge cases / partial write:** PE observed before THRE is surfaced,
     `Accepted` requires only THRE (TEMT may remain clear), THR is written once
     with the exact byte; legal active-character LSR `0x00` polls to a bounded
     `Timeout` without a THR write; `0xFF` is immediate `FloatingBus` with no
     write.
  6. **Flush edge cases:** waits for TEMT beyond THRE, drains with observed RX
     error bits surfaced, times out after accumulated errors without writing,
     and rejects floating-bus `0xFF` immediately.
  7. **RX edge cases:** clean byte and error byte both consume one RBR read;
     OE/PE/FE/FIFO line-error snapshots are returned with the consumed byte;
     delayed error before a later clean DR is retained in `error_status`; timeout
     and floating bus never read RBR.
  8. **Exact readiness format:** direct fixture rendering for all five states
     (`ready`, `degraded`, `absent`/floating, `absent`/stuck-low, `unsupported`,
     `timeout`) checks exact key order, lowercase padded hex ports and status
     bytes, decimal fields including maximum budget/divisor, `ready=0|1`, and
     CRLF termination, with exact byte lengths.
  9. **Atomic/partial-write refusal:** one-byte-short and one-byte buffers fail
     `RenderError.BufferTooSmall` leaving every sentinel byte unchanged; exact
     fit succeeds; a larger buffer leaves slack bytes untouched.
- `test.sh` — gated-lane harness; validates checkout-contained `.bloodos`
  scratch/toolchain overrides, hashes component + test inputs, runs a
  comment/string-stripped static boundary scan, stages the component plus
  independent test in private scratch, and runs `blood check`, `blood test
  --list`, and `blood test --engine vm`. Scratch/cache are removed on exit;
  inherited explicit Blood cache env vars are cleared and `XDG_CACHE_HOME`
  points inside private `.bloodos` cache.
- `evidence/test-run.log` — sanitized output of the passing gated run (check,
  9/9 independent VM tests, hashes, static boundary scan); relative paths only.
- `evidence/first-run-failure.log` — sanitized output of the first gated run,
  preserving the test-expectation failure (`132 != 228`).

## Running (only in an assigned serialized heavy-job slot)

From the checkout root:

```sh
python3 -B coordination/scripts/heavy_job.py preflight
python3 -B coordination/scripts/heavy_job.py run -- ./verification/serial/test.sh \
  > verification/serial/evidence/test-run.log 2>&1
```

The recorded run used only this gated path. No live serial port access, host
serial device, QEMU, or standalone/heavy test has been performed outside the
authorized slot.

## Boundaries and non-claims

- Independent tests are model checks against the published driver logic; they do
  not test real 16550 hardware, port instructions, interrupt behavior, timing,
  baud accuracy, FIFO depth, modem lines, or boot integration.
- Tests assert the documented public behavior and exact readiness schema, not a
  security, performance, Ubuntu/T3OS comparison, or release claim.
- The harness modifies only private `.bloodos` scratch/cache and writes evidence
  only when explicitly redirected by the authorized gated invocation; it never
  edits component sources or commits.
