# serial-guest-v1 publication evidence (public-safe subset)

Status: accepted artifacts and public verification inputs for namespace `serial-guest-v1`.
The raw acceptance run was self-run on 2026-12-27 in the frozen scratch publication tree with
the warm pinned Blood toolchain inside the mandatory heavy-job gate; it is **not** independent
review. This tracked directory carries the exact accepted artifacts, exact 146-byte COM1 capture,
both independently extracted mailbox arm disassemblies, and the verification/staging scripts;
raw build logs, host-local scratch paths and scratch-only trees are intentionally not copied.

## Frozen self-run acceptance facts

- Fresh isolated A/B staging builds (default preserved-v3 namespace) matched each other
  byte-for-byte and matched the published serial-guest-v1 artifacts
  (`boot-image.elf` `acfaaee8...`, `kernel-payload.elf` `193c2a4b...`); the preserved-v3 run
  refused the candidate only on the v3 namespace/pin mismatch.
- Fresh isolated C staging with `BLOODOS_BOOT_ARTIFACT_VERSION=serial-guest-v1` reached
  `boot/test: 91 passed, 0 failed`, including strict namespace/pin separation, preserved v3
  checks and staged publication.
- The 21 serial/QEMU controls passed: 4 positive/absence cases, 8 invalid IN/OUT port-window
  fatal cases (zero captured bytes each), unknown-request/rpc-limit/false-return/guest-ack/
  guest-budget fatal cases (zero captured bytes each), and 4 accepted COM1 IN/OUT boundary
  cases with exact capture.
- Exact 146-byte CRLF capture:
  `BLOODOS_SERIAL v=1 state=ready presence=present failure=none ready=1 port=0x03f8 divisor=1 polls=1 budget=100000 init_writes=9 lsr=0x60 err=0x00\r\n`
  (`com1-capture.log`).
- Independent static evidence checks confirmed the full 261-byte boot RPC template bytes,
  branch targets, single `in`/`out` opcode each, distinct Read/Write mailbox publication arms,
  and real published `components/serial/serial.blood` mirror binding; see
  `../scripts/verify_serial_v1_evidence.py` and `../scripts/check_source.py`.
- Preserved v3 pins/artifacts, preserved v2 pins/artifacts, and preserved legacy-v1
  manifest/artifacts were checked byte-exact and unchanged.

## Scope and remaining limits

QEMU 10.2.1 emulator, fixed synthetic/static controls and warm pinned compiler/std-store only:
no hardware UART, real timing/baud, IRQ/FIFO/DMA, booted OS, concurrency/preemption or cold
toolchain-rebuild claim. Guest-side invalid-port fatal is statically verified and unreachable
through fixed `Config.com1()`/validated driver offsets; no dynamic guest-side invalid-port
injection exists. No live 100000-poll slow/stuck UART timeout run was executed; exhaustion
controls cover both guest and emitter caps. See `../README.md` and `../PROVENANCE.json` for the
complete limits list.
