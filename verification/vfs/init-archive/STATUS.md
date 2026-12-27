# init_vfs public candidate STATUS

Updated: 2026-12-27. Isolated portable publication candidate from frozen
`team-init-vfs-ready` and `team-init-vfs-runtime` run2.

**Python retirement (2026-12-27, complete):** all 20 active lane Python files
(`scripts/*.py` 16, `tests/*.py` 4) were removed and preserved byte-exact under
`.bloodos/work/python-retired/vfs-lanes/`. The final frozen pinned Python
snapshot `inputs/frozen/fix/reference.py` was removed on 2026-12-27 and
preserved byte-exact under
`.bloodos/work/python-retired/frozen/verification/vfs/init-archive/inputs/frozen/fix/reference.py`
plus Git history; no `.py` remains in the lane. Frozen historical
`inputs/frozen/*/run_gated.sh` copies, remaining frozen inputs, and preserved
evidence remain unchanged; historical `pins.json`/manifests retain the
pre-retirement `reference.py` hash unchanged (not rewritten). `scripts/check.sh`
now runs a reduced shell-only hash/manifest/parity check on remaining files and
rejects any `.py` (stdout only; frozen evidence untouched);
`scripts/run_gated.sh` is a fail-closed retirement stub. Blood sources, stage,
fixtures, and frozen evidence are unchanged. Historical provenance/checks below
and in README/HANDOFF/REVIEW/CAUSES are pre-retirement records; retired Python
checks and their semantic-binding/unit coverage are not active until
Blood-native replacements exist.

Historically: bundled dependency snapshots/pins derived from actual sources;
fixed-array demo delta, nine source-derived VM identities, stage manifest,
public path portability, privacy, preserved provenance, and semantic
evidence-binding anchors verified. First failures classified as
packaging/path-portability and post-publication evidence-binding coverage gap;
regressions added and corrections integrated. Carried warm run2 evidence only
— not independently rerun. Pre-retirement lightweight checks PASS; temps
cleaned, evidence retained. No compiler/build/QEMU/scope/extraction/Git/
delegation in this retirement pass.
