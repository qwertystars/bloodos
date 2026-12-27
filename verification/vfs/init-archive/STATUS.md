# init_vfs public candidate STATUS

Updated: 2026-12-27. Isolated portable publication candidate from frozen
`team-init-vfs-ready` and `team-init-vfs-runtime` run2.

**Python retirement:** all 20 active lane Python files (`scripts/*.py` 16,
`tests/*.py` 4) were removed and preserved byte-exact under
`.bloodos/work/python-retired/vfs-lanes/`. The pinned frozen snapshot
`inputs/frozen/fix/reference.py` and frozen `inputs/frozen/*/run_gated.sh`
copies remain unchanged for provenance only. `scripts/check.sh` now runs a
reduced shell-only hash/manifest/parity check (stdout only; frozen evidence
untouched); `scripts/run_gated.sh` is a fail-closed retirement stub. Blood
sources, stage, fixtures, and frozen evidence are unchanged. Historical
provenance/checks below and in README/HANDOFF/REVIEW/CAUSES are pre-retirement
records; retired Python checks and their semantic-binding/unit coverage are
not active until Blood-native replacements exist.

Historically: bundled dependency snapshots/pins derived from actual sources;
fixed-array demo delta, nine source-derived VM identities, stage manifest,
public path portability, privacy, preserved provenance, and semantic
evidence-binding anchors verified. First failures classified as
packaging/path-portability and post-publication evidence-binding coverage gap;
regressions added and corrections integrated. Carried warm run2 evidence only
— not independently rerun. Pre-retirement lightweight checks PASS; temps
cleaned, evidence retained. No compiler/build/QEMU/scope/extraction/Git/
delegation in this retirement pass.
