# Guest decoder overlay (`guest-decoder-v1`)

Self-contained, opt-in, public-safe overlay for the integrated instruction-aware
Blood decoder, legacy-prefixed GOT guard, evaluation scanner, boot purity check,
and frozen fixture sets. It is additive only: tracked `toolchain/boot_emit/`,
`boot/test.sh`, `evaluation/`, published v3 artifacts/pins, preserved v2/legacy
v1 artifacts, and unrelated files are never modified unless an owner explicitly
runs `apply_overlay.py --apply` in an authorized isolated staging slot.

This integration pass provides lightweight static/packaging verification only.
No compiler build, Blood execution, QEMU run, heavy scope, tracked overwrite,
or release claim was performed here. The gated runner command is deferred to
the serial owner.

## Contents

- `overlay/` — six frozen target files (`toolchain/boot_emit/{main,x86,x86_decode_tests}.blood`,
  `boot/test.sh`, `evaluation/bloodos_eval/{blood_smoke.py,x86_code_purity.py}`).
  `x86_decode_tests.blood` includes the tested startup-tail correction
  (`assert scan_tail.instructions == 3u64`, `ud2; hlt; jmp $` = 3 instructions).
  Its SHA-256 `7542b2cd…` and the emitter/scanner hashes match the passing
  isolated runtime attempt4 staged sources exactly.
- `patches/` — frozen series `00`–`03` and deterministic combined
  `00-03-integrated.patch`. `scripts/make_patches.py` regenerates all series
  patches and the combined patch from clean baseline sources + overlay, using
  frozen `03` as the semantic split boundary.
- `fixtures/` — 82 frozen cases in four sets: `candidate` (13, including frozen
  real guest-tasks payload), `review` (14), `oracle` (32), `got_prefix` (23),
  plus frozen `real/guest-guard-payload.elf`; deterministic generators under
  `fixtures/generators/` and `fixtures/SHA256SUMS` pinning every fixture and
  generator file (92 files, unchanged from the release package).
- `manifest.json`, `overlay.sha256`, `patches/SHA256SUMS` — pinned clean baseline
  (`base_git_head` plus baseline-blob/sha256), overlay, patches, fixture sets,
  historical controls, and v1/v2/v3 published file pins.
- `scripts/` — verification, strictness, discovery, staging, regeneration, and
  deferred gated runner:
  - `verify_release.py` — independent verifier: package pins, strict contract/
    version separation, 82 fixture decisions (Blood source model vs independent
    Python scanner), 38 decoder assumptions, real/published payloads, boot-image
    windows vs bridge rejection, historical controls/suites, patch-series/
    combined reproducibility, combined-patch deterministic regeneration, and
    deterministic fixture regeneration.
  - `strict_check.py` — fail-closed guard/assertion/diagnostic/version check;
    rejects relaxed guards/assertions, raw byte scans returning, stale v1/v2
    contamination, historical-file patch targets, missing startup-tail
    correction, and attempt4 source-parity drift.
  - `discovery_check.py` — static model of the pinned Blood compiler rule: when
    `package.blood` omits `batches:`, canonical test paths (`*_tests.blood`, etc.)
    split into an inferred `[.Test, .Leaf]` batch; verifies
    `x86_decode_tests.blood` is excluded from production and owns exactly the 13
    frozen Blood test declarations.
  - `apply_overlay.py` — fail-closed check/apply/idempotent overlay application
    restricted to the checkout or non-private checkout `.bloodos`; refuses
    baseline mismatches, symlinks, traversal, external paths, and package-pin
    tamper.
  - `run_regressions.py` — strict built-emitter harness: fresh output directory
    only, exact accept/reject receipts; runs 82 fixtures + 3 real/published
    payloads (85 checks). A stale pre-fix emitter fails the 15 negative
    GOT-prefix fixtures.
  - `verify_lightweight.py` — clean tracked-source export (`git archive HEAD`
    under validated checkout scratch), full `verify_release.py`, overlay
    staging/idempotence, tamper refusal (including stale startup-tail count),
    deterministic two-run regeneration, discovery tamper refusal, stale-emitter
    refusal, and direct gated-runner fail-closed check.
  - `regenerate.py` — deterministic regeneration of fixtures, patch series +
    combined patch, manifest, and derived checksums from clean source root +
    overlay.
  - `gated_repro.sh` — deferred fail-closed serial runner (see below).
  - `package_lib.py` — fail-closed pins/checkout/validated scratch helpers.

## Version separation

- `boot/expected-sha256sums.v3` + `boot/out/v3/*` are verified as the published v3
  artifacts; `boot/expected-sha256sums` + `boot/out/*` are verified as distinct
  preserved v2 artifacts; `boot/out/legacy-v1/*` is verified as preserved v1 with
  its intentional historical `0f 05` tail. v2/v3 kernel payloads contain no raw
  literal `0f 05`; patches touch only the six active paths and no historical
  control file; `boot/test.sh` keeps v3-only publication/pinning markers and
  v2/v3 paths distinct.
- The tracked `boot/serial-guest-v1/` publication and published v3 artifacts/pins
  remain untouched. `manifest.json` pins its clean baseline commit from the
  current published checkout (`0f5708c…`).

## Scratch and usage

All scratch defaults to validated checkout `.bloodos/tmp/guest-decoder-v1/` and
is removed after each command. `BLOODOS_DECODER_SCRATCH` may override it only to
a path under checkout `.bloodos/{tmp,work}`, never `.bloodos/private`, external,
or through symlinks; invalid overrides fail closed.

```sh
# Independent verification against a clean published v3 source root
python3 -B toolchain/guest-decoder-v1/scripts/verify_release.py \
  --root <clean-published-v3-root> \
  --evidence-dir toolchain/guest-decoder-v1/evidence

# Lightweight clean staging, tamper refusal, deterministic regeneration, evidence
python3 -B toolchain/guest-decoder-v1/scripts/verify_lightweight.py

# Strict contract/version check and compiler test discovery preflight
python3 -B toolchain/guest-decoder-v1/scripts/strict_check.py --root <root> --require-clean
python3 -B toolchain/guest-decoder-v1/scripts/discovery_check.py \
  --root <root> --stage <staged-boot_emit>

# Read-only overlay check, then apply to an isolated clean source copy
python3 -B toolchain/guest-decoder-v1/scripts/apply_overlay.py --root <isolated-root>
python3 -B toolchain/guest-decoder-v1/scripts/apply_overlay.py --root <isolated-root> --apply

# Deterministic regeneration (only in a disposable copy; preserves frozen package)
python3 -B toolchain/guest-decoder-v1/scripts/regenerate.py --root <root>
```

## Deferred gated runner (not executed in this pass)

```sh
python3 -B coordination/scripts/heavy_job.py run -- \
  ./toolchain/guest-decoder-v1/scripts/gated_repro.sh
```

The runner refuses non-gated invocation before writes; verifies package/root pins,
strictness, and Blood compiler test discovery; provisions the pinned patched
compiler; runs `blood check .`, real `test --list .` (requires the canonical test
name and `listed=13 picked=13`), real `test --engine vm .` (requires
`picked=13 executed=13 passed=13 failed=0 skipped=0 refused=0`); requires a newly
created non-symlink emitter from staged sources (stale output refused, staged
source re-hashed after build); and runs `run_regressions.py` requiring exact
`85/85`. Evidence goes under `evidence/gated-runs/<run-id>/`; scratch stays under
checkout `.bloodos/tmp/guest-decoder-v1/gated-run` and is cleaned.

## Evidence and limits

Current lightweight evidence is generated under `evidence/` by the owning commands
(`verify_release.py`, `verify_lightweight.py`): no hand-edited generated files.
Source parity with the passing isolated runtime attempt4 run is verified from its
scratch source hashes (`main` `2107671f…`, `x86` `1e481f0a…`,
`x86_decode_tests` `7542b2cd…`, `package.blood` `c1a1b4ac…`); this package does not
re-run that compiler/runtime suite and does not claim a compiler build, Blood test
execution, booted QEMU result, independent review, release readiness, or closure
of open blockers: dynamic `C3`/CFG return targets, unsupported ISA surface, the
fixed boot-bridge decoder boundary, and the pinned compiler-patch raw-loop test
remain owner-tracked gaps.
