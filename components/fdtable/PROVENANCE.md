# Provenance, preservation, and public-safety boundary

This public candidate is a sanitized, path-relocatable reduction of the
completed corrected fdtable lane, its preserved failed predecessor history, and
its independent reproduction. It reuses verified source identities and keeps
provenance/failure records without copying host logs, private trees, account
names, raw numeric scope identifiers, binaries, bytecode, or symlinks.
**Warm-only host** evidence from the original run is joined by an
**independently reproduced** warm-only host run from the separate reproduction
lane against exact tested sources/stage and pinned warm toolchain; standalone
ELF hash matches. **Independent review pending.**

## Python retirement (2026-12-27, complete)

Active Python host tools formerly under `components/fdtable/scripts/*.py` and
`tests/test_fdtable.py` (25 files) were removed from the active lane tree and
archived/available in Git history; local copies were preserved under ignored
`.bloodos/work/python-retired/fdtable/`. On 2026-12-27 the remaining 11 frozen
historical `.py` copies formerly under `evidence/` and `provenance/`
(`evidence/pre_correction/fd_model_baseline.py`,
`provenance/pre-propagation/scripts/compile_conventions.py`, the reviewed-lane
scripts/tests copies under `provenance/reviewed-lane/`, and the reviewed-lane
baseline copy) were removed from the lane tree and preserved byte-exact under
ignored `.bloodos/work/python-retired/frozen/` plus Git history. No `.py` file
remains anywhere under `components/fdtable/`.

Historical evidence/provenance files (including all frozen logs, `pins.json`,
`evidence/ready.json`, `provenance/manifests/*.sha256`,
`provenance/public-manifests/*.sha256`, and carried heavy manifests) retain
their pre-retirement hashes and bytes unchanged; they were not rewritten and
their entries for retired `.py` files are historical provenance only. Active
verification is the Blood-only shell flow in `test.sh` with shell static/pin
checks, no Python invocation, and a no-`.py` guard; it verifies all remaining
pinned active files and does not require the removed frozen `.py` hashes. The
former Python tools and frozen copies described below are historical provenance
only, archived in Git history / `.bloodos/work/python-retired/frozen/`.

## Verified source and stage identities

- `fdtable.blood` `d285b3d8da11a1ca99c923f7abcbc7ffb451979e73e053405e63c2a77468ff86`
- `fdtable_tests.blood` `3f46949ccf7a14f51882c0d130c626f656f90b1e4be65bfa7ad66bf0e32abada`
- `demo.blood` `cf3569038ca389d943cfab1bcc8137aca52dbf6d284430a6d025319de94abb1a`
- `package.blood` `5492aa33045d847c15b4a20a946caa361019d739e115e7af758e5ac85e02dd43`
- `blood-lint.json` `03cca215e8ce26c60ee33d4105cbe6fb9f88e47dacc3d64033a74702eafc073f`
- Published stage dependency `components/vfs/vfs.blood`
  `5705fffdab608e36726a835f4b7dc86cb84ba0bbeb7b5bb095031bfcce99d184`
- Clean stage: 6 files (`fdtable.blood`, `fdtable_tests.blood`, `demo.blood`,
  `package.blood`, `blood-lint.json`, `vfs.blood`) plus `MANIFEST.sha256`
  `48fd19aa12e380cdf2474ab7e25c52c0f7869b756dd119660cb67c8ca3ebc5f6` and
  `stage.json` `3a23f3a95ad8329d726938cac521da9504757bd1ba3bd91893fa41eec4bc1895`.

## Historical manifests and public copies

Exact historical snapshot manifests from the reviewed/runtime/F19 source lanes
are preserved unchanged under `provenance/manifests/`:

| Manifest | SHA-256 |
|---|---|
| `REVIEWED-LANE.sha256` | `3f1e636c40d260f27e6cea09e9dd3a2afb765bb60ce0b5372caafe3edfa9ee2f` |
| `REVIEWED-INPUTS.sha256` | `e1eff282d861a8a186660a6a651119c6f95e6dae8ea6a8b119a9f117e6dff206` |
| `RUNTIME.sha256` | `446f3967d0398843e20278ace484e5b38296078bed64c72c24d4c9f5cb981166` |
| `PRE-PROPAGATION.sha256` | `35d1b7a3b89aa27b7b0fc19728f83b4784779aca156d0cbcc4d0223766a27368` |
| `FAILED-TESTED.sha256` | `a607ed8167f92ac82b6b767654a8ec6fd233bd70433d5ee033868a46198beca5` |
| `REPRO-PRESERVED-ORIGINAL.sha256` | `65093f8e467b3ab8e791a2e05c8604b0b6b5e0a701a67b7e96db6040934bc95b` |

Sanitized public snapshot trees under `provenance/` were historically verified
against `provenance/public-manifests/` produced by the retired Python
snapshot-manifest tool (archived in Git history)
(`REVIEWED-LANE`/`REVIEWED-INPUTS`/`PRE-PROPAGATION` unchanged hashes;
`RUNTIME` `484b585e3cdc7822027179af810fa21cfc7e3e00f2ae1be8f743aec9f95e3a9d`
and `FAILED-TESTED`
`b2ac8623317abcb46afb0bd8d5d2235ba6deabcc8d8752c266be81a2d19650c5` differ
only in the sanitized preflight uid/scope and failed-tested heavy-result
research path prefixes recorded in `provenance/failed-evidence/README.md`).
Those manifests retain pre-retirement hashes for the retired frozen `.py`
entries and are preserved read-only history, not rewritten; active shell checks
verify all remaining pinned non-Python files.

## Failure progression and preserved evidence

1. **F1–F11 pre-correction model failures:** preserved baseline model,
   pre-correction Blood draft, earliest 3 PASS / 20 FAIL fixture output, and
   source-correction diff under `evidence/pre_correction/` and `evidence/`.
2. **F12–F16 reviewed-lane corrections:** reviewed team lane snapshot preserved
   under `provenance/reviewed-lane/` with historical manifest; corrected source
   and ownership fixtures/tests/oracle carry permanent regressions.
3. **F17 runtime failure:** preserved runtime review report/patch/heavy log,
   pre-propagation sources, isolated correction, and review logs under
   `provenance/runtime/` and `provenance/pre-propagation/`; exact hashes in the
   historical/public manifests and the retired Python runtime-reconciliation
   tool (archived in Git history).
4. **F18 output enforcement:** the retired Python output checker had a
   22-control selftest and exact `test.sh` capture checks; exact capture checks
   are now implemented in shell in `test.sh`.
5. **F19 failed-tested candidate:** preserved public-sanitized identity/evidence
   under `provenance/failed-tested/`: failed `demo.blood` SHA-256
   `6745408ffa1705843f211e6f3e09a1b38a85dd8744c8011f0b2e0c302a7881ab`,
   failure log SHA-256
   `77309628fe534d6cb07502af19ede05f51d8afbcd84d5fe62bafe6b2223f7c48` (rc 1,
   F19 type-glue error); sanitized preflight SHA-256
   `88ae8f98c47c8578b16bb319bd313a5c803caf638420e18615f88083f9ea7eba`
   (source `6697009e...`), sanitized heavy result SHA-256
   `d4d59232b1a687e761eb6210e3dd594c0aec339331f748ce784ca8ed61ba854e`
   (source `dbb64c5e...`). Corrected demo uses fixed byte array
   `let demo_name: [u8; 1] = [102u8]`; reachable-path scan and 11 pinned
   reference anchors guard against regression.
6. **Corrected warm-only run:** sanitized original evidence under
   `evidence/warm-only/` (log SHA-256 `6fe7a4d3...`, preflight `ebda0f77...`,
   ELF `1b1e895f...`); no retry of the failed tested candidate.
7. **Independent reproduction:** separate reproduction lane preserved the
   original 200-file snapshot (`65093f8e...`), reproduced exact 140-file
   non-evidence candidate sources (`fd8c52f5...`) with exact `test.sh`
   (`5a40ad6b...`) and pinned warm toolchain in one gated slot, and recorded
   PASS with matching 16 identities and standalone ELF hash. Sanitized evidence
   and source/public hashes are under `evidence/independent-repro/`; the
   retired Python reproduction-binding tool (archived in Git history) bound
   source/stage/runner/preservation/result/log hashes and rejected
   contradictory provenance or tampering; **independent review pending**.

## Public-safety boundary

No host home/checkout path, account name, private key, raw numeric scope/uid
identifier, raw lane temp PID, binary, bytecode, or symlink is included.
Historical repository-relative internal scratch labels retained inside
`provenance/` are provenance tokens only; active docs and shell checks use
relative paths and validated checkout `.bloodos` scratch discovery (the retired
Python scripts used upward `PROJECT.md` root discovery). Full raw historical
snapshots and raw preflight scope logs are not copied; exact manifests preserve
their identities. Former Python whole-tree privacy/script-path checks are
retired and archived in Git history; active `test.sh` shell checks verify
pinned hashes and reject any `.py` file in the lane (retired 2026-12-27;
removed frozen copies preserved under `.bloodos/work/python-retired/frozen/`,
with historical manifests retaining pre-retirement hashes). Warm-only host
independent reproduction is integrated; independent review pending.
