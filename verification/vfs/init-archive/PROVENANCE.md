# Provenance and unknown embedded review authorship

> **Python retirement note (2026-12-27, complete).** All active lane Python
> scripts and tests (20 files) were removed and preserved under
> `.bloodos/work/python-retired/vfs-lanes/`. The final frozen pinned Python
> snapshot `inputs/frozen/fix/reference.py` was removed on 2026-12-27 and
> preserved byte-exact under
> `.bloodos/work/python-retired/frozen/verification/vfs/init-archive/inputs/frozen/fix/reference.py`
> plus Git history; no `.py` remains in the lane. Active verification is
> reduced to shell-only `scripts/check.sh`, which verifies remaining frozen
> files and rejects any `.py`, and no active command invokes Python. Remaining
> frozen snapshots under `inputs/frozen/` (historical `run_gated.sh` copies,
> `fix/init_vfs.blood`, `fix-stage/`) and preserved evidence remain
> byte-unchanged; historical `pins.json`/manifests/evidence retain the
> pre-retirement `fix/reference.py` hash unchanged and were not rewritten.

## Established facts

- The portable candidate is built from frozen `team-init-vfs-ready` and frozen
  `team-init-vfs-runtime` run2 outputs, both read-only in the publication lane.
  Dependency snapshot identities are derived from the actual sources:
  - `inputs/init_archive.blood` is a byte-identical snapshot of the corrected
    `team-init-archive-fix` isolated parser source
    `sha256 1ce749c83f07d08fb09621b2d3fb10209b1d3ca7904bfafeab091ec65eae7764`.
  - `inputs/vfs.blood` is a byte-identical snapshot of published
    `components/vfs/vfs.blood`
    `sha256 5705fffdab608e36726a835f4b7dc86cb84ba0bbeb7b5bb095031bfcce99d184`.
- `source/` files match the runtime run2 verified package hashes except that
  `demo.blood` carries the single documented fixed-array correction
  `priv const DEMO_PATH: [u8; 5] = b"a/b/f";` in place of the materialized
  slice literal `b"a/b/f"`; all seven other staged files are byte-identical
  to frozen ready. `evidence/runtime-binding.json` binds the carried run2
  package hashes to the candidate stage package.
- Exact frozen failure evidence is preserved byte-for-byte under
  `evidence/preserved/`, and the frozen baseline/review snapshots needed to
  reproduce the ready findings are bundled under `inputs/frozen/`.
- Original earliest runtime failure is preserved at
  `evidence/runtime-run1/build.log` (`error: [lower] rejected emit: standalone
  x64: requires LLVM-generated type glue (dev)`), with `status=FAIL` and
  `earliest_failure_step=build`; the preceding check/lint/test-list/vm logs
  passed. The public publication first failure is preserved in
  `evidence/packaging-first-failure.txt` as a packaging/path-portability
  defect (fixed lane-depth root lookup and external scratch dependency paths in
  an isolated public-path snapshot), not a source/model defect. Carried
  runtime logs replace host/lane path tokens with `<checkout>`/`<runtime-lane>`
  placeholders while preserving failure status/text, test summaries, package
  hashes and the static demo hash; the earliest runtime verifier harness
  failure is preserved at
  `evidence/preserved/runtime-lightweight-run1.txt`. Bundled frozen
  `run_gated.sh` snapshots under `inputs/frozen/` are sanitized only by
  replacing the literal host-account token in the historical grep guard with
  `/<user>`; finding-3 reproduction still reads the bundled fix snapshot and
  matches its legitimate relative pin metadata.
- Embedded review documents exist with these exact hashes and exact byte
  copies under `evidence/preserved/`:
  - frozen `team-init-vfs/REVIEW.md`
    `sha256 59d4de5f132fc479bd684f49222a2519325a0929c6a2a8dea37f7c733310811c`;
  - frozen `team-init-vfs-fix/REVIEW.md`
    `sha256 fba12008a34bae8afe2b1dfa6b29eb3d942250a99fc554295045fef8281d592d`.

## Unknown provenance (not established)

Embedded `REVIEW.md` authorship and independence status: **UNKNOWN**.

Who authored either embedded `REVIEW.md`, whether either was produced by a
separate reviewer/agent, and whether a separate `team-init-vfs-review` lane
ever existed are not established by preserved evidence. The frozen fix lane's
`REVIEW.md` is titled "team-init-vfs-fix independent review" but is embedded
in the fix lane; its independence is not established. The frozen lane's
`REVIEW.md` is embedded in `team-init-vfs`; no separate review handoff or
reviewer signature is preserved. This public candidate's `REVIEW.md` is a
consolidation/publication record, not a claim of authorship or independence
for either embedded review.

## Resolution and runtime boundary

Treat both embedded `REVIEW.md` files as claims to verify, not authoritative
independent review handoffs. Parser error precedence and trailer content rules
are derived directly from the pinned parser source; exact failure evidence is
preserved and the three findings are reproduced with inert fixtures.

The warm-only run1/run2 gated Blood evidence is carried from frozen
`team-init-vfs-runtime`; the publication lane did not execute Blood or
independently reproduce the runtime result. No independent runtime claim is
made. Embedded/frozen snapshots are public-safe relative data; no host paths,
private scratch, or credentials are included.
