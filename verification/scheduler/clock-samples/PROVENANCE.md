# Provenance, pinned bindings, and public-safety boundary

This candidate is a lean, path-relocatable publication snapshot of the
completed corrected clock-samples adapter lane. It carries exact corrected
Blood stage bytes, pinned dependency identities, sanitized real receipts from
the single corrected warm-only host run, and separately preserved earlier
failed-run receipts/patch. No host Python verification script, host model,
vendor model, binary, bytecode, symlink, or external scratch is bundled.

## Pinned source/stage/dependency identities

- Self-contained stage (`stage/`): 8 payload files + `MANIFEST.sha256`
  `977a98e0d6f30835064da9cb3485ea184937271239894af3e9207dab74de36e7`
  + `stage.json`
  `3bba5db8d67c20dd59cf03589942c1e2cb27eb34273432b4e5c16693a7090aeb`.
- `clock_samples.blood`
  `8cb395000e537905a72f9ea9c6a889994e47a29ae207dd7980268011965b52b8`
- `clock_samples_tests.blood` (8 tests / 97 assertions)
  `7f7a3a04482baf95ff20b7484ad4972e9551dd03de1589b1d9b02b4aa04c6255`
- `demo.blood` (explicit match fix)
  `e3c2bf8134371dd66d3115ce0be1c1a02a7b0850b2ec2c2b62a2249feebd0a08`
- `package.blood`
  `be30ea117192bb0adcfdf54fdc0da83cbe4a2b49a63d3c90b661131df46592fb`
- `blood-lint.json`
  `03cca215e8ce26c60ee33d4105cbe6fb9f88e47dacc3d64033a74702eafc073f`
  (allow only `large_copy_struct`, `unwired_export`; no
  `affine`/`unmarked_copy` allowance)
- Bundled pinned dependencies in `stage/`:
  - `time_conversion.blood`
    `3aa085890935d2bcc5cb7d51231847500696687a2133f3ba4c9332680af89459`
    from frozen team-time-conversion-fix portable package stage;
  - `clock.blood`
    `ea2a4678dc897708cf15de241033d2f763bd89f1d22e4a29a8f4082b47f41e85`
    and `scheduler.blood`
    `81b6c3adfb2ca5c4ce12399602613a8f53852472b1b60d92230bb3a9086c6c79`
    from published `verification/scheduler/deadline-queue/inputs/fixed/` at
    commit `383c135acea09165d4d05d652aa663241a0fad809652a07dc3de9d8756e9457e`.

Top-level package Blood/lint files are byte-identical to the corresponding
`stage/` files. The stage needs no sibling repo files or hidden host models;
destination/compile root is `verification/scheduler/clock-samples/stage/`.

## Real receipt provenance and sanitization

Only path-like internal labels were sanitized; actual command output, summaries,
error lines, lint advice text, and scope lines are preserved byte-for-byte
except for documented token replacements:

- **Corrected warm-only run** (`evidence/warm-only/`): exact 14 real gated
  receipt files. Sanitization: internal runtime scratch path
  `<runtime-scratch>/art/clock-samples-demo-x64` replaces the original
  scratch path in `build.log`/`standalone.txt`; `run.txt` uses
  `lane=<owner-lane>` and `reconciled_review=<review-lane>`. All other
  receipt bytes, including the complete single published lint advice line
  `clock.MonotonicClock: advice lint[unmarked_copy] ...`, `status.txt`,
  version `blood 0.0.23 (#304e45c1, store vintage #ce5d0f30)`, exact 8
  identities, VM summary, static standalone properties, and binary SHA-256
  `6d722fb2253b5725ff5d924479d16a2e74337fd92ef467133341a7d1f686f4e1`, are
  unchanged from the real run. Scope remains verbatim:
  `scope=warm-only check/lint/test-list/vm-tests/standalone-build-run; no QEMU/physical/cold claim`.
- **Earlier failed warm-only run** (`evidence/earlier-build-failure/`):
  sanitized `run.txt` lane/review tokens; all other receipts are byte-identical
  to the real failed run, including `status.txt` (`status=FAIL`,
  `earliest_failure_step=build`, `rc=1`, `scratch=cleaned`) and exact
  `build.log` error line for missing provider symbol
  `blood$std.Eq_for_Option_...`. The failed pre-fix `demo.blood`
  (`b4001cb45feef3e4f067fb332fd7fcdd242af020c3df1741e67f18ab98360b09`) and
  correction patch (`f81eb238f056283425e4ab5326078439ea6a1288840b2bd9515162e3415ca7d0`)
  are preserved here too. The earlier run was not retried; the single
  corrected run above passed all steps.

Raw source receipt hashes and sanitized public receipt hashes are both bound
in `pins.json` for the corrected run and the earlier failed run so provenance
can be independently checked without copying host logs or raw scratch
identifiers. For the earlier run, raw `run.txt` is
`14ec41a321298aee13ccaf99776ad56333a84ee3a68bbcd5566902647f13ffb3` and
sanitized `run.txt` is
`9702f02aab18707eb85ed2b0de849ae10db30efcc0bdb371da64df85460ba323`;
they differ only in the documented `lane`/`reconciled_review` token lines.

**Verification transcript note:** an earlier provenance check compared the
sanitized earlier-run `run.txt` hash (`9702f0…`) against the raw earlier
`run.txt` (`14ec41…`) because its validation loop skipped only failed-demo and
patch. That assertion failure was a verifier comparison error, not a
candidate/provenance mismatch. The failed transcript is preserved unchanged in
the publication lane; a separate clean verification record binds both raw and
sanitized earlier `run.txt` and all other raw/sanitized receipts.

The root `MANIFEST.sha256` covers every candidate file except itself,
including `stage/MANIFEST.sha256`. Compile/test destination is
`verification/scheduler/clock-samples/stage/` only; public files use normalized
0644 modes and directories 0755.

## Failure progression

1. Earlier warm-only run: check ok, lint exit 0 with actual published
   `unmarked_copy` advice, exact 8 identities, VM 8/8; standalone build failed
   because `demo.blood` used derived `Option.None` equality requiring missing
   `std.Eq_for_Option` provider symbol in direct-x64 standalone mode.
2. Correction: `demo.blood` now uses the verified explicit match
   `match a.deadline(due) { .None => {}, .Some(_) => need(false)?, }`, matching
   published scheduler/waitset standalone precedent; no tests/assertions or
   pinned dependency bytes changed.
3. Single corrected warm-only run: all steps passed with the actual lint
   advice preserved and standalone demo exit 0 (binary SHA-256 above).
   No retry/rerun/independent reproduction is claimed here.

## Public-safety boundary

No host home/checkout path, account name, raw numeric run/PID, raw scope/uid,
private key, binary, bytecode, symlink, or temporary file is included. Active
docs use relative paths and public/provenance labels; sanitized receipts use
only documented placeholder tokens. The candidate contains no Python files or
duplicated host/vendor models; verification used existing owner-lane tools
read-only from outside this candidate.
