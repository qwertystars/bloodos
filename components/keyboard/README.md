# components/keyboard — PC/AT Set 1 keyboard translator prototype

Status: **warm-only verified prototype** — pure, bounded, no-heap Blood source
for a PC/AT translated Set 1 keyboard scancode state machine. Pinned Blood
`check`/`lint`, 21/21 host-process VM tests, and a stripped-`PATH` standalone
direct-x64 demo build/run passed in authorized warm-only heavy gates. Sanitized
command output is in [`evidence/test-run.txt`](evidence/test-run.txt) and
publication provenance in [`PROVENANCE.md`](PROVENANCE.md). No QEMU/guest boot,
booted-OS, i8042 driver, console-adapter, interrupt/LED/hardware, typematic
repeat policy, layout/IME, performance, security, or release claim is made.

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
| [`keyboard_tests.blood`](keyboard_tests.blood) | 21 native Blood tests, including malformed recovery, split/retry/backpressure, and the direct `E0 FA` batch-accounting regression |
| [`demo.blood`](demo.blood) | No-heap standalone entry `keyboard.demo.main` |
| [`package.blood`](package.blood) | Standalone pure package `keyboard`, `entry: keyboard.demo.main`, `caps: []`, no dependencies |
| [`blood-lint.json`](blood-lint.json) | Minimal lint allowance for `unwired_export` and `unused_local` |
| [`PROVENANCE.md`](PROVENANCE.md) | Verified identities, corrections, historical-failure classification, and non-claims |
| [`evidence/test-run.txt`](evidence/test-run.txt) | Sanitized command-produced gated check/lint/VM/standalone output |
| [`REFERENCES.md`](REFERENCES.md) | Pinned public byte-table references, adopted rules, and non-claims |

Source identity:

- `package.blood` sha256 `f4f785b6812d55b71852ded8a5c50836b9ea6ef74069bf3b6dfb4072ebd1ac9d`
- `keyboard.blood` sha256 `ae2ba5c152856fc8e356351b8374cda7902a784b0d90740deb117821f14ec5d6`
- `keyboard_tests.blood` sha256 `73b493c8249a7d8dd93aeaa1476696a115e1ba1dcdac76fe67c5a1e4ba2ae227`
- `demo.blood` sha256 `0f08c213e616dd1b0b1d59afa244fecf8ae0c435fb3ed3d9b9da52ac42084d16`
- `blood-lint.json` sha256 `4251ac839f98f855d6b66d64e37f674da2bb1cca5c24bba0705706bd2026e4ac`

## Corrections in this publication

Relative to `f74f5ac` (`package.blood` and the 21 native test names are
unchanged):

- `keyboard.blood`: 15 free-helper call sites corrected from dot syntax to
  free calls passing `mut t`; behavior and saturation accounting are unchanged.
- `keyboard_tests.blood`: one assertion in `backpressure retries non-event and
  malformed prefixes` corrected from `r.malformed == 0u64` to `1u64` to match
  E0/1E `MalformedRecovered` semantics; all 21 test names and bodies otherwise
  unchanged.
- `demo.blood`: the extended Up-break input now feeds `E0` before `C8`; bare
  `C8` is `Keypad8` break in translated Set 1, while `E0 C8` is `Up` break.
- `blood-lint.json`: minimal allowance for `unwired_export` and `unused_local`;
  no allowance was added for the non-blocking `unmarked_copy` advice.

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

`evidence/test-run.txt` records the warm-only gated result: pinned Blood
`check` passed, `lint` exited 0 with one non-blocking `advice lint[unmarked_copy]`
on `keyboard.Translator`, the exact 21 native test identities were listed and
21/21 VM tests passed with no failures/skips/refusals, and the standalone
`keyboard.demo.main` binary was a static stripped ELF64 with no dynamic
section, no writable `LOAD`, and no libc/ld-linux strings, exiting 0 with
SHA-256 `9e426e985e64ac0e452ad47147b02932a5ece62e20ee6c4cc402b87e08f34cb0`.
These are host-process/static results only, not booted-OS or hardware evidence.

Saturated lifetime-counter execution is not reachable through the public Blood
API without adding a private-state seeding hook; no test hook was added. The
split/retry and post-saturation invariants remain host-process Python
model/static evidence only (per-byte classes `none=2, protocol=8, normal=172,
unknown=74`, classification SHA-256
`2414b62f18ddfc87bdba6801662dbd2404cdb63c1df62f6c09218c9b8a2280cd`).

Deferred: QEMU/guest boot, i8042 port I/O or driver, console-adapter
integration, interrupts/LEDs/real hardware, typematic repeat policy (including
lock-key repeat), full layout/IME, performance, security, cold builds, and
release claims.

See [`PROVENANCE.md`](PROVENANCE.md) for the exact published identities,
verified evidence chain, corrected historical-failure classifications, and the
excluded disputed pre-correction snapshot. See [`REFERENCES.md`](REFERENCES.md)
for primary documentation and non-claims.
