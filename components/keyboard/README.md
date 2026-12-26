# components/keyboard — uncompiled PC/AT Set 1 keyboard translator prototype

Status: **uncompiled prototype** — pure, bounded, no-heap Blood source for a
PC/AT translated Set 1 keyboard scancode state machine, with static source
review and host-process Python model tests only. No Blood compiler, build,
native Blood test execution, QEMU, booted-OS, real-hardware, i8042 driver,
interrupt, LED, or performance claim is made.

The module translates the default PC/AT translated Set 1 byte stream produced
by an 8042-compatible controller into key press/release events with modifier
state. It owns only the portable byte-stream policy: make/break decoding,
left/right modifier tracking, CapsLock/NumLock/ScrollLock make-only toggles,
`E0` extended sequences, fake-shift suppression, PrintScreen/Ctrl+Break/Pause
sequences, protocol-byte filtering, malformed-prefix recovery, bounded batch
output, and a deterministic US-layout ASCII helper. It performs no port I/O,
interrupt handling, keyboard command transmission, LED programming, typematic
repeat policy, layout/IME handling, or hardware binding.

## Published files

| Path | Role |
|---|---|
| [`keyboard.blood`](keyboard.blood) | Pure Blood core: `Translator`, `KeyCode`, `KeyEvent`, `Modifiers`, `StepStatus`, bounded `feed_bytes`, and `us_ascii` |
| [`keyboard_tests.blood`](keyboard_tests.blood) | 21 native Blood source tests (uncompiled/unrun here), including malformed recovery, split/retry/backpressure, and the direct `E0 FA` batch-accounting regression |
| [`demo.blood`](demo.blood) | No-heap standalone entry `keyboard.demo.main`, unbuilt here |
| [`package.blood`](package.blood) | Standalone pure package `keyboard`, `entry: keyboard.demo.main`, `caps: []`, no dependencies |
| [`REFERENCES.md`](REFERENCES.md) | Pinned public byte-table references, adopted rules, and non-claims |

Source identity:

- `package.blood` sha256 `f4f785b6812d55b71852ded8a5c50836b9ea6ef74069bf3b6dfb4072ebd1ac9d`
- `keyboard.blood` sha256 `01cc3c5e67c1ac24b0ba81df02351cd9bddff6855ae5e97c107f9ab2bff6a6d8`
- `keyboard_tests.blood` sha256 `ecb52dc42b9e70e7ff3d593f98e82ad24f593b6f6eb01e2d1f06cb43449f349d`
- `demo.blood` sha256 `8d1dea630684f2ce0b90a39822418c13710c45725534e7607f0fcc5159455576`

## Accounting and recovery rules

- Lifetime observability counters (`bytes_fed`, `events_emitted`,
  `malformed_count`, `ignored_count`, `unknown_count`) saturate at `u64::MAX`
  through guarded `sat_inc`; checked arithmetic remains enabled and no
  `@overflow(wrap)` is declared.
- Per-batch `malformed`, `ignored`, and `unknown` counts are classified per
  consumed byte directly from `StepStatus` and idle-recovery byte class,
  independent of the saturating lifetime counters, so batch events survive
  saturation across splits and retries.
- `E0`/`E1` malformed prefixes reset to Idle, count one malformed sequence, and
  reprocess the mismatching byte through idle handling. Protocol bytes
  `00 F1 FA FC FD FE FF EE` are ignored; `AA` remains LeftShift break and
  `83`/`84` remain Digit2/Digit3 breaks.
- `feed_bytes` checks output capacity before feeding each byte, reports exact
  `consumed`/`emitted` counts and `overflow`, and resumes from the remaining
  suffix. Zero capacity with nonempty input reports `overflow` without
  consuming; empty input is not overflow.

## Verification boundary and deferred work

Static source inspection, per-byte classification derivation, 21-test identity
checks, split/retry and post-saturation host-model regressions, and clean
portable-snapshot checks were performed in ignored lane-local scratch during
publication review. Those are host-process Python model/static results only,
not native Blood execution evidence. Blood `check`/`lint`/type/borrow/codegen,
VM test execution, freestanding demo build/run, QEMU, booted-OS, i8042 and
console-adapter integration, interrupt/LED/hardware behavior, typematic repeat
policy (including lock-key repeat), full layout/IME, performance, and release
claims remain deferred to authorized heavy and hardware slots. Saturated
lifetime-counter execution is not reachable through the public Blood API
without adding a private-state seeding hook; no test hook was added.

See [`REFERENCES.md`](REFERENCES.md) for primary documentation and non-claims.
