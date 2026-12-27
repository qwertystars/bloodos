# Causes, classifications, and preserved failures

> **Python retirement note (2026-12-27, complete).** References below to
> `scripts/*.py` and `tests/*.py` are historical pre-retirement records; those
> 20 files were removed and preserved under
> `.bloodos/work/python-retired/vfs-lanes/`. The last frozen pinned Python
> snapshot `inputs/frozen/fix/reference.py` was removed on 2026-12-27 and
> preserved under
> `.bloodos/work/python-retired/frozen/verification/vfs/init-archive/inputs/frozen/fix/reference.py`
> plus Git history; historical pins/manifests/evidence retain its pre-retirement
> hash unchanged, and frozen evidence bytes remain unchanged. No `.py` remains
> in the lane. Active verification is the reduced shell-only `scripts/check.sh`
> (verifies remaining frozen files and rejects any `.py`); no active command
> invokes Python.

## Publication packaging failure (first failure of this pass)

An isolated public-path snapshot attempt using the frozen ready package at
`components/init-vfs` (a two-component public path) failed first at
`scripts/regenerate.py`/`scripts/stage.py`: the scripts computed the checkout
root with fixed `parents[2]`, which is wrong for a two-component path, and
`source/pins.json` pointed at checkout scratch `init_archive` and
`components/vfs` paths outside the package. The failure also printed an
absolute host path into the evidence stream.

- **Classification:** packaging/path-portability defect (publication harness,
  not Blood source or model). No parser/VFS/adapter safety rule was involved.
- **Correction:** make the candidate self-contained and location-independent:
  bundle byte-identical pinned dependency snapshots under `inputs/` with
  public origin metadata; resolve roots by walking up to `PROJECT.md`; remove
  checkout-scratch paths from pins/stage metadata; sanitize generated
  evidence; update stage schema/marker to public identity; keep strict privacy
  scanning (now rejecting `.bloodos/` anywhere in the stage, including
  metadata).
- **Regression:** `tests/test_ready.py::test_public_path_portability_regression`
  rejects fixed `parents[2]`/external lane paths, asserts package-local inputs,
  and checks root discovery from two-component, three-component, and
  space-containing paths; the owning publication lane also runs the full
  lightweight suite from relocated clean snapshots.
- **Safeguards:** all parser-first ordering, archive/extent/trailer bounds,
  owner/transient-handle release, destination-unchanged/retry, nine native
  test identities, fixture/regeneration checks, and privacy negative controls
  are retained or strengthened; none weakened.
- **Publication packaging follow-ups:** removed the literal host-account
  token from the new public scanner/tests while keeping generic host-home,
  checkout-root, tmp, and stage/package `.bloodos/` negative controls; split
  private `HOME`/`XDG_CACHE_HOME`/`TMPDIR` exports in the deferred runner to
  match its guard regression; made the missing-`PROJECT.md` portability test
  mock ancestor markers instead of relying on an out-of-package temp path;
  sanitized carried runtime log path tokens while preserving failure
  status/text, nine-identity summaries, package hashes and the static demo
  hash. Regressions remain in `tests/test_ready.py` and
  `tests/test_runner_guards.py`; no model/source semantics changed.

## Frozen ready findings (two source/model, one harness)

1. **Parser error-ordering divergence (source/model issue).** Baseline fix
   model reports `NameTooLong` for a 17-byte component containing an invalid
   byte; pinned parser derivation and corrected model report `InvalidPath`
   before `NameTooLong`. Correction: parser-order model, generated inert
   fixture, and native regression retained.
2. **Trailer content not revalidated (source/model issue).** Baseline fix
   accepts 368 parser-rejected trailer mutations; corrected Blood/model
   revalidate trailer magic/hex fields/checksum/file-size/name/padding/trailing
   bytes as `InvalidRecord` before VFS work. Native regressions retained.
3. **Gated handoff broad grep false positive (harness issue).** Fix-lane
   `grep -R ... '.bloodos/' stage/` matched legitimate relative pin metadata in
   `stage/stage.json` and would exit 2 before compiling; no source rule was
   involved. Corrected split stage/package privacy checks and public scanner
   negative controls reject planted leaks.

## Carried runtime failures (warm-only, not independently rerun)

- **runtime run1 earliest failure:** check `ok`, lint `0`, test-list 9/9, VM
  9/9 passed, then standalone demo build failed with
  `error: [lower] rejected emit: standalone x64: requires LLVM-generated type
  glue (dev)` from the materialized `b"a/b/f"` slice literal. Classification:
  isolated demo source defect under pinned compiler direct-x64 standalone
  boundary. Correction: fixed-array const `DEMO_PATH: [u8; 5]` plus regression.
  Preserved byte-for-byte under `evidence/runtime-run1/`.
- **runtime run2:** PASS for check/lint/9 VM tests/standalone static ELF64
  demo exit 0 (SHA-256 `2296ab5e...`), carried under `evidence/runtime-run2/`
  and bound in `evidence/runtime-binding.json`; this publication lane did not
  rerun Blood and makes no independent runtime claim.
- **runtime lane verifier harness bug:** earlier runtime lightweight verifier
  mistook a typed `fails { ... }` effect brace for the function body; fixed in
  the frozen runtime lane by skipping the effect brace (61 checks PASS). Not a
  source/package defect and not reproduced as a product failure here.

## Post-publication semantic binding correction (2026-12-27)

Post-publication controls reproduced seven persistent semantic false accepts by
the published `scripts/check.sh` after mechanical `pins.json` regeneration:
tampered `evidence/preserved/runtime-lightweight-run1.txt`; tampered
`evidence/runtime-run2/standalone.txt` static hash; tampered
`evidence/runtime-run2/demo-sha256.txt`; tampered binding
`runtime_run2.static_demo_sha256`; reversed binding `test_identities_ordered`;
tampered `tested_source_binding` boolean; tampered README static hash claim.
Earliest failure of this pass was accepted tampering of preserved runtime
verifier failure evidence (rc=0 PASS). Classification:
verification/evidence-binding coverage gap in the publication verification
harness, not Blood source/model.

Integrated `scripts/verify_ready.py::semantic_binding_checks` binds carried
runtime evidence semantically and anchors immutable expected values (preserved
runtime verifier failure hash, static demo hash, exact test-list/VM summaries
and ordered identities, source/staged/binding demo and package hashes,
run1 failure evidence, unknown authorship, documentation hash claims).
Permanent mutation regressions in `tests/test_ready.py` cover all seven
controls plus consistent-static-hash rotation and paired test-list summary
tampering. Actual sources, historical evidence bytes, parser/VFS safeguards,
and gates are unchanged or strengthened.

## Residual boundaries (not claimed)

Pre-trailer entry header bytes are not fully reparsed by the adapter (index
owns record metadata), and `stage_records` enforces parser constant
`MAX_ARCHIVE_BYTES` rather than caller parse policy (carried from ready). No
booted-OS, extraction, device, persistence, DAC, security, compatibility,
performance, hardware, or release claim; no cold build, QEMU, Git write,
worktree, or delegation.
