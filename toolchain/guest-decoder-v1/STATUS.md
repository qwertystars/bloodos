# guest-decoder-v1 STATUS

Checkpoint: 2026-12-27 (Python retirement complete; historical lightweight
integration evidence retained; gated publication pending)

Scope: `toolchain/guest-decoder-v1/` only, with retired copies preserved under
`.bloodos/work/python-retired/toolchain/`. No compiler build, Blood execution,
QEMU, heavy job/scope, tracked overwrite, host config, Git write, external
scratch, delegation, or wait was used. Published v3 artifacts/pins, preserved
v2/legacy-v1, the tracked `boot/serial-guest-v1/` publication, and unrelated
files are unchanged.

## Dated retirement (2026-12-27)

- [x] Preserved byte-exact copies of all 17 active tracked Python files in this
      package under `.bloodos/work/python-retired/toolchain/` (ignored archival
      path, hash-verified before removal): the ten verification/strictness/
      discovery/apply/regeneration/regression Python scripts, five fixture
      generators, and two evaluation Python overlay copies (exact removed paths
      are recorded in `manifest.json` `retirement.removed_python_files`).
      Removed them from the active tracked tree; no active `.py` files remain
      in this package.
- [x] Converted `scripts/gated_repro.sh` and `overlay/boot/test.sh` to
      fail-closed retirement stubs that invoke no interpreter, compiler, QEMU,
      heavy gate, or Python-dependent helper. Active docs/commands no longer
      invoke Python; a Blood replacement verifier/gated runner is pending.
- [x] Owner-safe manifest/checksum edits (dated retirement recorded in
      `manifest.json` `retirement`): removed retired overlay Python entries
      from `manifest.json`/`overlay.sha256`/target paths; removed five Python
      generator entries from `fixtures/SHA256SUMS` (92 -> 87 files) and
      refreshed its pin/count; retired the `fixtures/oracle/manifest.json`
      generator entry and refreshed its pin; refreshed the
      `overlay/boot/test.sh` retirement-stub pin; removed the missing
      `verification/boot/v3/verify_static.py` historical-control Python pin.
- [x] Frozen `patches/` (series `00`–`03` + combined) and `evidence/` logs
      remain unchanged as pre-retirement provenance/history; patches still
      embed retired boot/evaluation Python target diffs, and evidence mentions
      retired Python tooling. No active command applies/regenerates patches or
      re-runs those checks. No falsified provenance or hand-edited evidence.

## Historical completed work (pre-retirement)

- [x] Reviewed frozen release package against runtime handoff; identified that
      its overlay still carried the pre-fix startup-tail assertion `4u64`.
- [x] Applied the tested correction in overlay
      `toolchain/boot_emit/x86_decode_tests.blood` (`assert
      scan_tail.instructions == 3u64`, `ud2; hlt; jmp $` = 3 instructions) and
      verified exact source parity with passing isolated runtime attempt4 staged
      sources: `main.blood`
      `2107671f6c812759c9732350b4ce1addd911e2577b9c05b953485c4712724f99`,
      `x86.blood`
      `1e481f0aa5b49783d0bc6a1d9d3166cdb50f9e82a3f0a3d23a81cd85703ffec5`,
      `x86_decode_tests.blood`
      `7542b2cdd24cdd6a133b9bb34688ac00eb09a4c639cc29f88bfcf5ba424c3253`,
      `package.blood`
      `c1a1b4ac90d29437afdc8306886c7ed1c9e2cf4ac32ad4430e9f6a45ce319ec1`.
      Attempt4 staged pin: isolated runtime scratch evidence (not included in
      the tracked package and not re-run or claimed as this lane's execution);
      the exact overlay/support hashes are pinned in `manifest.json`.
- [x] Integrated self-contained opt-in public-safe overlay package: Blood
      overlay sources, frozen historical patch series `00`–`03` plus combined
      patch, 82 frozen fixtures in four sets (candidate 13 incl. frozen real
      payload, review 14, oracle 32, got_prefix 23) plus frozen real guard
      payload, and fixture checksums. The Python verification/generation
      scripts and five fixture generators that produced/checked the package
      were retired on 2026-12-27 and are preserved only under the archival
      path.
- [x] Retained historical static compiler test discovery model
      (`x86_decode_tests.blood` owns 13 tests, inferred `[.Test, .Leaf]` batch)
      and strict contract checks including startup-tail correction and
      attempt4 source parity; active Python checks were retired with their
      scripts.
- [x] Retained historical tamper/refusal/version-separation evidence:
      package/fixture/patch pins, baseline mismatch, relaxed guard/assertion/
      scan, stale startup-tail count, stale emitter, stale output dir,
      discovery tamper refusal, and distinct v3/v2/v1 pins/artifacts with v1
      intentional `0f 05` tail, no raw literal syscall bytes in v2/v3 payloads,
      and active-path-only patches. These are frozen pre-retirement results;
      no active verifier runs them now.

## Frozen pre-retirement evidence

- `evidence/release-verify.{json,log}`: candidate 13/13, review 14/14,
  oracle 32/32, got_prefix 23/23, assumptions 38/38, actual payloads 4/4,
  boot images 2/2, historical controls 5/5, historical static runs rc=0,
  fixture regeneration byte-identical 93 files (pre-retirement count incl.
  five generator files), combined patch deterministic, 0 failures.
- `evidence/clean-source-verify.{json,log}`: same 0-failure summary on clean
  tracked `HEAD` export (`has_git=false`, `has_bloodos=false`).
- `evidence/lightweight-verify.{json,log}`: 8/8 sections PASS.
- `evidence/tamper-refusal.{json,log}`: 10/10 tamper rows PASS.
- `evidence/deterministic-regeneration.log`: two runs byte-identical.
- `evidence/staging-apply.log`, `evidence/discovery-check.{json,log}`,
  `evidence/clean-staging.log`, `evidence/gated-fail-closed.log`,
  `evidence/historical-architecture-check.log`,
  `evidence/historical-verify-static.log`.

All listed evidence is unchanged pre-retirement output from now-retired Python
tools; post-retirement verification has not been run and is not claimed.

## Retired deferred gated runner (not runnable)

`scripts/gated_repro.sh` now fails closed and invokes no interpreter,
compiler, QEMU, heavy gate, or helper. Historically the deferred gated command
was intended to run under the shared heavy gate and require: package/root pins,
strict contract/version/discovery preflight, pinned patched
compiler/std-store hash verification, Blood `check .`, real `test --list .`
(canonical test name, `listed=13 picked=13`), real `test --engine vm .` with
exact `picked=13 executed=13 passed=13 failed=0 skipped=0 refused=0`, fresh
non-symlink emitter build, and 85/85 built-emitter regressions with evidence
under `evidence/gated-runs/<run-id>/`. The Python strictness, discovery, and
regression harnesses for that path are retired and preserved under the
archival path; no gated run or tracked gated-run evidence exists here.

## Publication dependencies (all open before release claim)

1. Provide Blood replacements for the retired Python verifier, strictness,
   discovery, overlay-apply/regeneration, fixture generation, and gated runner
   tooling; then run authorized serial gated reproduction and capture passing
   evidence. Any failure stops at the cheapest check and is reported to the
   owning source lane without weakening pins, guards, assertions, or fixtures.
2. Independent review of overlay Blood files, historical patches/fixtures, and
   any future gated evidence; this lane's historical lightweight self-check is
   not independent review.
3. Separate owner decision/publication for any actual tracked-target overlay
   application, boot acceptance, or v3 pin/artifact refresh; no such target
   edit occurred here. Historical patches still target retired Python files
   and the retired overlay boot-test path and are not an active apply path.
4. Serial Git publication of the updated tracked
   `toolchain/guest-decoder-v1/` directory and any coordination/profile/docs
   index updates remain with the serial publication owner; preserve
   `boot/serial-guest-v1/`, published v3 and preserved v2/legacy-v1
   pins/artifacts unchanged. Other lanes pinning this package's pre-retirement
   manifest/README/overlay hashes or deleted Python paths must refresh their
   own pins.
5. Open owner blockers remain: dynamic `C3`/CFG return targets, unsupported ISA
   surface, fixed boot-bridge decoder boundary, pinned compiler patch raw-loop
   test, and any full-boot acceptance evidence.

## Non-claims

Historical lightweight host-side static/package verification only; no compiler
build, Blood test execution, emitter execution, guest boot, QEMU, independent
review, Ubuntu compatibility, security, performance, or release claim. The
2026-12-27 retirement pass performed no Python execution, compiler/preflight,
scope/heavy job, QEMU, Git write, or new Python file creation.
