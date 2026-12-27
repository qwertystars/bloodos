# components/keyboard references

Scope: pure Blood keyboard-translator prototype with warm-only host-process
verification recorded in [`PROVENANCE.md`](PROVENANCE.md) and
[`evidence/test-run.txt`](evidence/test-run.txt). These references document the
translated PC/AT Set 1 byte stream consumed from an 8042-compatible keyboard
controller; they are not evidence of a kernel driver, booted guest, QEMU run,
or physical hardware test.

## Primary hardware reference

- **IBM Personal Computer AT Technical Reference (1984)**, keyboard scan code
  Set 1 tables and 8042 keyboard-controller translation behavior. This is the
  underlying primary hardware documentation for make/break encoding, the `E0`
  extended prefix, the `E1` Pause sequence, and the translated Set 1 codes. It
  was not fetched or hashed offline; the pinned online tables below were used
  for exact byte values.

## Pinned online byte tables used

- **Andries Brouwer, "Keyboard scancodes"**, sections 1, 10.2, 10.3 and 10.6:
  - <https://www.win.tue.nl/~aeb/linux/kbd/scancodes-1.html>
  - <https://www.win.tue.nl/~aeb/linux/kbd/scancodes-10.html>
  - Accessed 2026-12-27.

Adopted rules from those sections:

- Ordinary make codes `01..58`; break is `make | 0x80` (section 1.4, 10.2).
- `E0` escaped make/break codes for keypad Enter, right Ctrl/Alt, grey
  navigation keys, keypad `/`, Windows/Menu keys, and power/sleep/wake keys
  (sections 1.5, 1.9, 10.6).
- Fake shifts `E0 2A`, `E0 AA`, `E0 36`, `E0 B6` are recognized and suppressed
  so they do not alter modifier state (section 1.6).
- PrintScreen is `E0 2A E0 37` on make and `E0 B7 E0 AA` on break when no
  modifier is held; the direct `E0 37`/`E0 B7` form is also accepted (section
  1.1).
- Pause is `E1 1D 45 E1 9D C5` on make with no break code; Ctrl+Break is
  `E0 46 E0 C6` (sections 1.1, 10.2). The translator exposes Ctrl+Break as a
  `Break` press/release pair and Pause as a single `Pause` press.
- Protocol/error bytes `00`, `F1`, `FA`, `FC`, `FD`, `FE`, `FF`, `EE` are
  ignored (section 1.2). `AA` is deliberately treated as LeftShift break after
  initialization, not as BAT OK; `83`/`84` remain Digit2/Digit3 breaks.
- Unknown ordinary or extended codes are ignored with `UnknownKey` or
  `MalformedRecovered` status; malformed prefixes reset to Idle and reprocess
  the mismatching byte so a stray prefix cannot swallow the next key.

## Non-claims

- Warm-only host-process Blood `check`/`lint`, 21-test VM execution, and
  standalone direct-x64 demo build/run evidence exists in
  [`evidence/test-run.txt`](evidence/test-run.txt); no QEMU, booted-OS, or
  physical hardware evidence is included.
- No i8042 port I/O, interrupt handling, command transmission, LED programming,
  typematic repeat policy, or keyboard-controller initialization is implemented.
- US ASCII translation is a deterministic helper for the standard US layout; it
  is not a full keyboard-layout/IME implementation.
