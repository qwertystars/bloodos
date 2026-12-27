# Guest decoder overlay (`guest-decoder-v1`)

Self-contained, opt-in, public-safe overlay for the integrated instruction-aware
Blood decoder, legacy-prefixed GOT guard, and frozen fixture sets. It is
additive only: tracked `toolchain/boot_emit/`, `boot/test.sh`, `evaluation/`,
published v3 artifacts/pins, preserved v2/legacy v1 artifacts, and unrelated
files are never modified by this package.

## Python retirement (2026-12-27)

Under the no-Python-files rule, all 17 active tracked Python files in this lane
were removed after byte-exact preservation under the ignored archival path
`.bloodos/work/python-retired/toolchain/` (not tracked, not active):

- the ten Python verification, strictness, discovery, overlay-apply,
  regeneration, and regression scripts from the former scripts directory;
- all five Python fixture generators from the former generator directory;
- the two evaluation Python overlay copies from the former evaluation-overlay
  directory.

No active command in this package invokes Python. `scripts/gated_repro.sh` and
`overlay/boot/test.sh` are fail-closed retirement stubs that invoke no
interpreter, compiler, QEMU, heavy gate, or helper. Frozen pre-retirement
evidence files remain unchanged under `evidence/`; the frozen patch series
under `patches/` remains unchanged as historical provenance and still embeds
the retired Python target diffs. No active command applies or regenerates
those patches. A Blood replacement verifier, overlay-apply path, fixture
generator, and gated runner are pending.

Owner-safe manifest/checksum edits are dated 2026-12-27 and recorded in
`manifest.json` `retirement`: retired overlay Python entries were removed from
`manifest.json`, `overlay.sha256`, and `target_root_relative_paths`; five
removed generator entries were removed from `fixtures/SHA256SUMS` (92 -> 87
files) and its pin and count refreshed; `fixtures/oracle/manifest.json` now
records the generator as historically retired; and the changed
`overlay/boot/test.sh` retirement stub pin was refreshed. Evidence logs were
not edited.

## Contents

- `overlay/` — three frozen Blood target files
  (`toolchain/boot_emit/{main,x86,x86_decode_tests}.blood`) and the fail-closed
  retirement stub `overlay/boot/test.sh` (not an active verification gate).
  `x86_decode_tests.blood` retains the tested startup-tail correction
  (`assert scan_tail.instructions == 3u64`, `ud2; hlt; jmp $` = 3
  instructions); its SHA-256 `7542b2cd…` and the emitter hash match the
  passing isolated runtime attempt4 staged sources. Retired evaluation Python
  overlay copies are preserved only under the archival path.
- `patches/` — frozen pre-retirement series `00`–`03` and deterministic
  combined `00-03-integrated.patch`, retained unchanged as historical
  provenance; the Python regeneration command is retired. They still target
  the pre-retirement boot/evaluation files and are not reproducible by an
  active command.
- `fixtures/` — 82 frozen cases in four sets: `candidate` (13, including
  frozen real guest-tasks payload), `review` (14), `oracle` (32), `got_prefix`
  (23), plus frozen `real/guest-guard-payload.elf`. The five Python generator
  scripts were retired; `fixtures/SHA256SUMS` pins the 87 remaining fixture and
  manifest files. `fixtures/oracle/manifest.json` records the retired
  generator historically.
- `manifest.json`, `overlay.sha256`, `patches/SHA256SUMS` — package pins updated
  with dated retirement edits for removed Python overlay entries, retired
  fixture generator entries, and the retirement-stub hash; frozen patches
  remain pin-identical.
- `scripts/gated_repro.sh` — fail-closed retirement stub (no active verifier,
  generator, or gated runner).

## Version separation

- `boot/expected-sha256sums.v3` + `boot/out/v3/*` are verified historically as
  the published v3 artifacts; `boot/expected-sha256sums` + `boot/out/*` are
  verified historically as distinct preserved v2 artifacts; `boot/out/legacy-v1/*`
  is verified historically as preserved v1 with its intentional historical
  `0f 05` tail. v2/v3 kernel payloads contain no raw literal `0f 05`; patches
  touch only the pre-retirement six active paths and no historical control
  file; `boot/test.sh` keeps v3-only publication/pinning markers and v2/v3
  paths distinct.
- The tracked `boot/serial-guest-v1/` publication and published v3 artifacts/pins
  remain untouched. `manifest.json` pins its clean baseline commit from the
  pre-retirement checkout (`0f5708c…`).

## Scratch and usage (retired)

No active verification, regeneration, staging, or apply command remains in this
package. The prior Python commands are retired and their preserved copies live
only under `.bloodos/work/python-retired/toolchain/`; they are not active and
must not be invoked as part of this package. Only the fail-closed shell entry
point remains:

```sh
# Exits 2 with a retirement diagnostic; invokes no interpreter or helper.
./toolchain/guest-decoder-v1/scripts/gated_repro.sh
```

The deferred gated runner is retired (see below). A Blood replacement is
required before any verification, staging, apply, regeneration, fixture
generation, or gated reproduction can run again.

## Deferred gated runner (retired, not runnable)

`scripts/gated_repro.sh` is a fail-closed retirement stub. It invokes no
interpreter, compiler, QEMU, heavy gate, or helper and exits 2. Historically it
was intended to refuse non-gated invocation before writes; verify package/root
pins, strictness, and Blood compiler test discovery; provision the pinned
patched compiler; run `blood check .`, real `test --list .` (canonical test
name and `listed=13 picked=13`), real `test --engine vm .` (exact `picked=13
executed=13 passed=13 failed=0 skipped=0 refused=0`), require a fresh
non-symlink emitter from staged sources, and run the 85/85 regression harness.
Those Python harnesses are retired and preserved under the archival path;
evidence under `evidence/gated-runs/` was never generated here. A Blood
replacement gated runner is an open owner dependency.

## Evidence and limits

Frozen pre-retirement lightweight evidence remains unchanged under `evidence/`
(produced by the now-retired Python commands; no hand-edited generated files):
pre-retirement release/clean-source verification, lightweight verification,
tamper-refusal, deterministic regeneration, staging/apply, discovery check,
historical controls, and gated fail-closed logs. Those logs predate the
2026-12-27 retirement; they are historical record, not a claim that any check
was re-run after Python removal. Source parity with the passing isolated
runtime attempt4 run remains recorded from its scratch source hashes (`main`
`2107671f…`, `x86` `1e481f0a…`, `x86_decode_tests` `7542b2cd…`,
`package.blood` `c1a1b4ac…`); this package does not re-run that
compiler/runtime suite and does not claim a compiler build, Blood test
execution, booted QEMU result, independent review, release readiness, or
closure of open blockers: dynamic `C3`/CFG return targets, unsupported ISA
surface, the fixed boot-bridge decoder boundary, and the pinned
compiler-patch raw-loop test remain owner-tracked gaps.
