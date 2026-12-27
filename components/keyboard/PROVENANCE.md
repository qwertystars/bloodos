# components/keyboard provenance

Date: 2026-12-27. Scope: `components/keyboard/` only.

## Basis and verification chain

The original publication `f74f5ac72dacf1c81fb2d95017f9dccb58bfd84035ff02aebb8e4b6374847137`
contained the uncompiled four-file Blood snapshot. The five tested files here
were independently derived from that baseline, verified by the
`team-keyboard-runtime` warm-only gated run6, and independently reproduced by
the `team-keyboard-repro` warm-only gated run1. Both corrected stages are
byte-identical for all five files, and this publication copies those exact
bytes. No historical lane files or evidence were rewritten.

## Exact five tested files

| File | SHA-256 | Change from `f74f5ac` |
|---|---|---|
| `package.blood` | `f4f785b6812d55b71852ded8a5c50836b9ea6ef74069bf3b6dfb4072ebd1ac9d` | Unchanged |
| `keyboard.blood` | `ae2ba5c152856fc8e356351b8374cda7902a784b0d90740deb117821f14ec5d6` | 15 free-helper call sites converted from dot syntax to free calls with `mut t`; no semantic change |
| `keyboard_tests.blood` | `73b493c8249a7d8dd93aeaa1476696a115e1ba1dcdac76fe67c5a1e4ba2ae227` | Exactly one assertion changed: `r.malformed == 0u64` -> `1u64` in `backpressure retries non-event and malformed prefixes`; all 21 test names preserved |
| `demo.blood` | `0f08c213e616dd1b0b1d59afa244fecf8ae0c435fb3ed3d9b9da52ac42084d16` | Two lines added to feed `0xE0` before `0xC8` and require no event, making extended Up break `E0 C8` |
| `blood-lint.json` | `4251ac839f98f855d6b66d64e37f674da2bb1cca5c24bba0705706bd2026e4ac` | Minimal `{"allow": ["unwired_export", "unused_local"]}`; no `unmarked_copy` allowance |

Independent checks confirmed the corrected assertion's semantics for
`[0x00, 0x59, 0xE0, 0x1E, 0x1F]` with output capacity 1:
`consumed=4, emitted=1, overflow=true, malformed=1, ignored=1, unknown=1`,
with event `A` pressed. `0x00` is ignored protocol, `0x59` is unknown, `0xE0`
opens the extended prefix, and `0x1E` is not an extended action, so `recover`
increments `malformed` and reprocesses `0x1E` as idle `A` press; `0x1F` remains
for retry because capacity is exhausted. Independent traces also confirmed
bare `C8` is `Keypad8` break and `E0 C8` is `Up` break. The standalone demo
binary was independently built and run in both gated lanes with identical
SHA-256 `9e426e985e64ac0e452ad47147b02932a5ece62e20ee6c4cc402b87e08f34cb0`.

## Warm-only gated evidence

Sanitized command output is published in
[`evidence/test-run.txt`](evidence/test-run.txt); its provenance is described
in [`evidence/README.md`](evidence/README.md). Published evidence SHA-256 is
`1c8c6338ca52594badf5bf351053763d7f1be01ed08af3e1bc45383863b25f1d`. It records pinned Blood
`0.0.23` (`#304e45c1`, store vintage `#ce5d0f30`), `ok: check`, lint exit 0
with exactly one non-blocking `advice lint[unmarked_copy]` on
`keyboard.Translator` (and no `warning lint[`), exact 21/21 test-list
identities, VM summary `listed=0 picked=21 executed=21 passed=21 failed=0
skipped=0 refused=0`, and static stripped ELF64 standalone output with no
dynamic section, no writable `LOAD`, no libc/ld-linux strings, and exit 0.

The two gated lanes' sanitized outputs are identical after normalizing their
lane-local scratch paths. The exact 21 native test-list identities (sorted order) are:

1. `keyboard.tests.US ASCII translation honors shift, caps lock and num lock`
2. `keyboard.tests.backpressure capacity one retries exact remaining suffix`
3. `keyboard.tests.backpressure capacity zero and exact capacity`
4. `keyboard.tests.backpressure retries non-event and malformed prefixes`
5. `keyboard.tests.batch counters equal translator deltas across retries`
6. `keyboard.tests.batch counters include malformed reprocessed bytes`
7. `keyboard.tests.batch translation stops at caller output capacity`
8. `keyboard.tests.capacity one resumes with remaining extended break bytes`
9. `keyboard.tests.chunked retries conserve consumed bytes and batch counters`
10. `keyboard.tests.empty chunks preserve stream state and counters`
11. `keyboard.tests.empty input and exact output capacity conserve accounting`
12. `keyboard.tests.every single split boundary matches full stream`
13. `keyboard.tests.every three-way split matches full stream`
14. `keyboard.tests.extended sequences, fake shifts and print screen`
15. `keyboard.tests.malformed prefixes recover and reprocess the next byte`
16. `keyboard.tests.normal make and break translate with modifier snapshots`
17. `keyboard.tests.pause sequence consumes six bytes without toggling modifiers`
18. `keyboard.tests.protocol bytes are ignored while 0xAA remains left shift break`
19. `keyboard.tests.reset clears pending prefix, modifiers and counters`
20. `keyboard.tests.retry capacity one and two reproduce full stream`
21. `keyboard.tests.zero capacity and empty input preserve accounting`

Saturation and per-byte accounting invariants were independently derived from
the Blood source (`none=2, protocol=8, normal=172, unknown=74`, classification
SHA-256 `2414b62f18ddfc87bdba6801662dbd2404cdb63c1df62f6c09218c9b8a2280cd`) and
remain host-process Python-model/static evidence only. Lifetime counters are
private and cannot be seeded through the public Blood API; no test hook was
added.

## Earliest failures preserved and classified

Historical lanes preserve their earliest failures and were not modified by this
publication. The failure causes are classified as:

- Runtime run1: compiler rejected lane cache as inside the checkout because
  the harness scratch lacked an isolated `.git` boundary marker. Harness
  scratch-isolation defect; fixed with a private marker and regression.
- Runtime run2: six helpers declared as free `priv fn` were called with dot
  syntax. Isolated Blood source defect; 15 call sites corrected and regression
  added.
- Runtime run3: missing component `blood-lint.json` produced lint warnings on
  the public API and preserved test local `s1`. Packaging/config omission;
  minimal config added, runner rejects any `warning lint[`, regression added.
- Runtime run4: native test asserted `r.malformed == 0u64` for E0/1E but
  `MalformedRecovered` yields `malformed=1`. Test assertion defect; assertion
  corrected and regression added.
- Runtime run5: standalone demo failed with exit 11 because it fed bare `C8`
  expecting Up break; translated Set 1 requires `E0 C8`. Demo defect; `E0`
  prefix added and regression added.
- Reproduction lightweight-run1: a lane test expected a separate
  `export XDG_CACHE_HOME=...` line while the runner exported `HOME` and
  `XDG_CACHE_HOME` together. Lane test assertion mismatch; runner line split
  and existing regression passed.

### Disputed historical snapshot caveat

A claimed pre-correction run4 snapshot is internally inconsistent with its
recorded metadata (its current `keyboard_tests.blood` is the corrected
`73b493c8...` byte sequence while its metadata records the baseline
`ecb52dc4...`). Those files are uncertain, are **not attributed to run4**, and
are excluded from the evidence chain above; originals are preserved unchanged
for separate historical investigation. This boundary does not affect the
corrected run6/reproduction identities: both corrected stages and the published
files above independently match byte-for-byte, including the corrected test
assertion and all 21 identities.

## Non-claims

Warm-only host-process Blood check/lint, VM test execution, and standalone
direct-x64 demo build/run evidence only. No QEMU/guest boot, booted-OS, i8042
driver, console adapter, interrupt/LED/hardware, typematic policy, layout/IME,
performance, security, cold-build, or release claim is made.
