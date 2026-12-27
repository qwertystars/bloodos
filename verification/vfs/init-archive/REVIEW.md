# init_vfs public candidate review record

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

## Scope and non-independence of embedded reviews

This record is the public-candidate consolidation/publication review, not an
independent review of the frozen lanes and not an independent runtime
reproduction. Frozen source/tests/fixtures are byte-identical to the reviewed
`team-init-vfs-ready` package except `demo.blood`, which carries the single
documented fixed-array correction verified by frozen `team-init-vfs-runtime`
run2. Both embedded `REVIEW.md` files are preserved byte-for-byte under
`evidence/preserved/`; their authorship and independence remain **UNKNOWN**
(`PROVENANCE.md`) and are not claimed.

## Derived rules and reproduced findings

`scripts/parser_rules.py` derives path error precedence and trailer content
rules directly from the bundled corrected `init_archive` source:
`InvalidPath` for an invalid path byte is checked before component
increment/`NameTooLong`; trailer magic/hex fields/checksum/file-size/name
padding/trailing alignment are validated before VFS work. The model/source
mirror passes with 740 trailer-region mutations and zero unsound accepts.

`scripts/reproduce_findings.py` reproduces the three frozen ready findings with
preserved exact failure evidence: two source/model issues (parser error
ordering and trailer content revalidation) and one harness issue (broad gate
grep false positive). All preserved copies match their frozen SHA-256 values.
Embedded review documentation is treated as claims, not authoritative
independent handoffs.

## Public packaging and privacy

The candidate is self-contained: pinned dependency snapshots are bundled under
`inputs/`; scripts locate the checkout root by walking up to `PROJECT.md`;
stage/source metadata contains no checkout-scratch references. The first
publication failure (fixed lane-depth root lookup and external scratch
dependency paths at a two-component public path) was classified as a
packaging/path-portability defect, fixed in the isolated package, and covered
by `tests/test_ready.py::test_public_path_portability_regression`. Additional
packaging corrections preserve the same boundary: the literal host-account
token was removed from the new public scanner/tests (generic host-home,
checkout-root, tmp, and stage/package `.bloodos/` negative controls remain),
`run_gated.sh` exports `HOME`/`XDG_CACHE_HOME`/`TMPDIR` on separate guarded
lines, the missing-marker portability test mocks ancestor markers so it does
not touch files outside the package, and carried runtime log paths are
sanitized.

Carried runtime run2 identity binding is exact: the nine ordered VM test names
come from source discovery, match `test-list.log`, and produce the
`9 executed/9 passed/0 failed/skipped/refused` summary; the tested package
matches stage `pkg-sha256`; the static demo binary hash is
`2296ab5ec6593504a93ebfbeadb606df54b98cf115c175ba020b3879d611cece` and the
source `demo.blood` hash is
`32a79cfadd37d60e2e7a624f3fb7a988851a7501c3cc171523dafab2f6c0372c`.
`evidence/runtime-binding.json` records both and makes no independent runtime
claim.

## Post-publication semantic binding review

Independent post-publication controls reproduced seven persistent semantic
false accepts after mechanical pins regeneration: preserved runtime verifier
failure evidence, standalone and demo static hash files, binding static hash/
ordered identities/tested binding, and README static hash claim. Earliest
failure was preserved runtime verifier failure evidence accepted (rc=0 PASS).
Classification: verification/evidence-binding coverage gap in the publication
harness, not Blood source/model. The integrated verifier adds semantic binding
checks and immutable runtime-evidence anchors (static demo hash, exact
test-list/VM summaries and ordered identities) with permanent regressions in
`tests/test_ready.py`; all seven controls and consistent-rotation/paired-summary
controls are rejected. Actual sources and historical evidence bytes are
preserved.

Privacy scanning rejects absolute host paths and `.bloodos/` anywhere under
the stage tree (including `stage.json`); negative controls plant each leak in
package-local temp copies and verify rejection and cleanup. Whole-package
checks confirm no actual host checkout/home path leaks. Carried runtime
evidence is sanitized and explicitly not an independent run. All results are
host-process/static/model only; no booted-OS, extraction, device, persistence,
security, compatibility, or runtime claim is made. Gated checks remain
deferred to an authorized serial `heavy_job.py` slot (`HANDOFF.md`).
