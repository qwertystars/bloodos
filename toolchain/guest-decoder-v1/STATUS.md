# guest-decoder-v1 STATUS

Checkpoint: 2026-12-27 (lightweight integration complete; gated publication pending)

Scope: `toolchain/guest-decoder-v1/` only, with lane scratch confined to
checkout `.bloodos/work/`. No compiler build, Blood execution,
QEMU, heavy job/scope, tracked overwrite, host config, Git write, external scratch,
delegation, or wait was used. Published v3 artifacts/pins, preserved v2/legacy-v1,
the tracked `boot/serial-guest-v1/` publication, and unrelated files are unchanged.

## Completed

- [x] Reviewed frozen release package against runtime handoff; identified that its
      overlay still carried the pre-fix startup-tail assertion `4u64`.
- [x] Applied the tested correction in overlay
      `toolchain/boot_emit/x86_decode_tests.blood` (`assert scan_tail.instructions ==
      3u64`, `ud2; hlt; jmp $` = 3 instructions) and verified exact source parity with
      passing isolated runtime attempt4 staged sources:
      `main.blood` `2107671f6c812759c9732350b4ce1addd911e2577b9c05b953485c4712724f99`,
      `x86.blood` `1e481f0aa5b49783d0bc6a1d9d3166cdb50f9e82a3f0a3d23a81cd85703ffec5`,
      `x86_decode_tests.blood` `7542b2cdd24cdd6a133b9bb34688ac00eb09a4c639cc29f88bfcf5ba424c3253`,
      `package.blood` `c1a1b4ac90d29437afdc8306886c7ed1c9e2cf4ac32ad4430e9f6a45ce319ec1`.
      Attempt4 staged pin: isolated runtime scratch evidence (not included in
      the tracked package and not re-run or claimed as this lane's execution);
      the exact overlay/support hashes are pinned in `manifest.json` and
      `scripts/strict_check.py`.
- [x] Integrated self-contained opt-in public-safe overlay package: six pinned
      overlay files, patch series `00`–`03` plus deterministic combined patch,
      82 frozen fixtures in four sets (candidate 13 incl. frozen real payload,
      review 14, oracle 32, got_prefix 23) plus frozen real guard payload,
      deterministic generators, and fixture checksums unchanged (`bb52c011…`).
- [x] Retained static compiler test discovery model (`x86_decode_tests.blood`
      owns 13 tests, inferred `[.Test, .Leaf]` batch) and strict contract checks
      including startup-tail correction and attempt4 source parity.
- [x] Retained tamper rejection: package/fixture/patch pins, baseline mismatch,
      relaxed guard/assertion/scan, stale startup-tail count, stale emitter,
      stale output dir, and discovery tamper refusal.
- [x] Retained historical version separation: distinct v3/v2/v1 pins/artifacts,
      v1 intentional `0f 05` tail, no raw literal syscall bytes in v2/v3 payloads,
      active-path-only patches with no historical-file targets.
- [x] Regenerated patches, manifest, and derived pins with owner commands
      (`scripts/regenerate.py` / `make_patches.py` / `make_package_manifest.py`);
      baseline commit regenerated to current published checkout
      `0f5708ccedf1df1ef0b8086aaade2e2afe3e27ebbbf41f419663259a33ae91e0`
      (includes preserved serial-guest-v1 publication).
- [x] Verified clean tracked-source export staging (`git archive HEAD`), clean
      overlay check/apply/idempotence, and clean evidence regeneration.

## Verified lightweight evidence

- `evidence/release-verify.{json,log}`: candidate 13/13, review 14/14,
  oracle 32/32, got_prefix 23/23, assumptions 38/38, actual payloads 4/4,
  boot images 2/2, historical controls 5/5, historical static runs rc=0,
  fixture regeneration byte-identical 93 files, combined patch deterministic,
  0 failures.
- `evidence/clean-source-verify.{json,log}`: same 0-failure summary on clean
  tracked `HEAD` export (`has_git=false`, `has_bloodos=false`).
- `evidence/lightweight-verify.{json,log}`: 8/8 sections PASS.
- `evidence/tamper-refusal.{json,log}`: 10/10 tamper rows PASS.
- `evidence/deterministic-regeneration.log`: two runs byte-identical.
- `evidence/staging-apply.log`, `evidence/discovery-check.{json,log}`,
  `evidence/clean-staging.log`, `evidence/gated-fail-closed.log`.

## Exact deferred gated runner command (not run here)

From checkout root, in an authorized serial heavy slot:

```sh
python3 -B coordination/scripts/heavy_job.py run -- \
  ./toolchain/guest-decoder-v1/scripts/gated_repro.sh
```

Expected: fail-closed scope/env/pin/strict/discovery preflight; pinned patched
compiler/std-store hash verification; Blood `check .`; real `test --list .`
(canonical test name, `listed=13 picked=13`); real `test --engine vm .` with exact
`picked=13 executed=13 passed=13 failed=0 skipped=0 refused=0`; fresh non-symlink
emitter build; `run_regressions.py` exact `85/85`; evidence under
`evidence/gated-runs/<run-id>/`, scratch cleaned.

## Publication dependencies (all open before release claim)

1. Authorized serial owner runs the deferred gated command above and captures
   passing evidence; any failure stops at cheapest check and is reported to the
   owning source lane without weakening pins, guards, assertions, or fixtures.
2. Independent review of overlay/patches/fixtures and gated evidence; this
   lane's lightweight self-check is not independent review.
3. Separate owner decision/publication for any actual tracked-target overlay
   application (`apply_overlay.py --apply` in an isolated authorized copy),
   boot acceptance, or v3 pin/artifact refresh; no such target edit occurred here.
4. Serial Git publication of the new tracked `toolchain/guest-decoder-v1/`
   directory and any coordination/profile/docs index updates remain with the
   serial publication owner; preserve `boot/serial-guest-v1/`, published v3 and
   preserved v2/legacy-v1 pins/artifacts unchanged.
5. Open owner blockers remain: dynamic `C3`/CFG return targets, unsupported ISA
   surface, fixed boot-bridge decoder boundary, pinned compiler patch raw-loop
   test, and any full-boot acceptance evidence.

## Non-claims

Lightweight host-side static/package verification only; no compiler build,
Blood test execution, emitter execution, guest boot, QEMU, independent review,
Ubuntu compatibility, security, performance, or release claim.
