# HANDOFF — components/fdtable public candidate

## State

**READY FOR INDEPENDENT REVIEW — public-safe candidate with independently
reproduced warm-only host evidence.** Owned publication writes were confined to
the public publication lane; no tracked file, source lane, sibling scratch, Git
metadata, compiler, preflight/scope, QEMU, build, or delegation was touched/run
by this lane.

## Deliverable

- Candidate tree for destination `components/fdtable/` is this candidate
  directory (no symlinks, bytecode, binaries, temp leftovers, private logs,
  host paths, or raw numeric scope identifiers).
- Self-contained and path-relocatable: active `test.sh` discovers the validated
  checkout `.bloodos` root upward (the retired Python scripts, archived in Git
  history, located `PROJECT.md` upward); minimal relocation dependency set is
  `PROJECT.md` plus `components/vfs/vfs.blood` (pinned
  `5705fffdab608e36726a835f4b7dc86cb84ba0bbeb7b5bb095031bfcce99d184`).
  Staged dependency is bundled in `stage/vfs.blood`; `stage/` is byte-identical
  to the tested stage (`MANIFEST.sha256` `48fd19aa...`).
- **Python retirement (2026-12-27, complete):** active Python host tools (25
  files) and the 11 frozen historical `.py` copies were removed from the lane
  and archived/available in Git history; copies are preserved under ignored
  `.bloodos/work/python-retired/fdtable/` and `.bloodos/work/python-retired/frozen/`.
  No `.py` remains in the lane. Historical manifests/logs retain pre-retirement
  hashes unchanged. Active verification is the Blood-only shell flow in
  `test.sh`.

## Verified candidate identities

- `fdtable.blood`: `d285b3d8da11a1ca99c923f7abcbc7ffb451979e73e053405e63c2a77468ff86`
- `fdtable_tests.blood`: `3f46949ccf7a14f51882c0d130c626f656f90b1e4be65bfa7ad66bf0e32abada`
- `demo.blood`: `cf3569038ca389d943cfab1bcc8137aca52dbf6d284430a6d025319de94abb1a`
- `package.blood`: `5492aa33045d847c15b4a20a946caa361019d739e115e7af758e5ac85e02dd43`
- `blood-lint.json`: `03cca215e8ce26c60ee33d4105cbe6fb9f88e47dacc3d64033a74702eafc073f`
- `test.sh` (current shell-only, Python retirement complete):
  `8fd055dacf11ea3407e3b8723980c32feec9990fae1acf8c299c1aaf803d4b82`
  (historical pre-retirement tested identity
  `5a40ad6bfe17950269aea974b33fbbdd9fe3b281615b3bad4c73f7aef3bdbf57`
  preserved in evidence/provenance manifests and not rewritten)
- `stage/MANIFEST.sha256`: `48fd19aa12e380cdf2474ab7e25c52c0f7869b756dd119660cb67c8ca3ebc5f6`
- `stage/stage.json`: `3a23f3a95ad8329d726938cac521da9504757bd1ba3bd91893fa41eec4bc1895`
- `pins.json`/`evidence/ready.json`: frozen historical snapshot manifests from
  the retired Python generators (archived in Git history); preserved unchanged
  as read-only pins pending Blood replacement (owner gap), retaining
  pre-retirement hashes (including entries for the retired frozen `.py` copies).

## Evidence labels and limits

- Carried evidence is **warm-only host** evidence from the single recorded
  original corrected run and an **independently reproduced** warm-only host run
  from the separate reproduction lane against exact tested package/stage/test.sh
  sources (`test.sh` hash equal, reproduced candidate non-evidence manifest
  `fd8c52f5...`, preserved original 200-file manifest `65093f8e...`) and pinned
  warm toolchain (`blood 0.0.23 (#304e45c1, store vintage #ce5d0f30)`): check
  ok, lint 0 findings, exact 16 sorted qualified identities, VM 16/16,
  standalone direct-x64 build/run exit 0, static ELF, standalone ELF and
  rebuild hash `1b1e895f7d6ed70987b102a5426dff971deb967dd745d7c8a3ce7cc5cc02b89f`
  matching original exactly. Logs/preflight/precheck/result/post-run are
  sanitized for host checkout prefix, numeric uid/scope/PID and candidate
  scratch path; raw source and public hashes are documented in
  `evidence/warm-only/README.md` and `evidence/independent-repro/README.md`.
  **Independent review pending.**
- The retired Python evidence/reproduction binding tools (archived in Git
  history) bound exact source/stage/test identities, ELF hash, original and
  reproduction log/result hashes, preservation manifests, runner/fact
  comparison, sanitized scope fields, and rejected status/hash/summary/
  preservation/mixed-run/privacy tamper and contradictory provenance phrases.
  Negative controls covered these cases; preserved evidence is unchanged. Active
  `test.sh` shell checks pin current core/stage/reference/fixture hashes and
  exact heavy outputs; re-binding historical logs is an owner gap pending Blood
  replacement.
- Prior F17 runtime failure/patch and F19 failed-tested identity (`demo.blood`
  `6745408f...`, log `77309628...`, rc 1) are preserved under `provenance/`;
  not retried.
- This is **not cold/QEMU**, booted-OS, kernel enforcement, syscall ABI,
  signal delivery, blocking/concurrency, hardware, security, performance,
  compatibility, or release evidence.

## Reviewer checks

From candidate directory (or after relocation to `components/fdtable/`):

```sh
bash -n test.sh                              # shell syntax check
BLOODOS_FDTABLE_STATIC_ONLY=1 ./test.sh      # shell-only static/pin checks, no compiler
```

The former Python verifier and its full host-model/oracle/static/trace/
evidence/negative-control suite are retired and archived in Git history; its
preserved evidence and frozen timing bytes remain unchanged under `evidence/`
and `provenance/`. Python retirement completed on 2026-12-27; the 11 frozen
historical `.py` copies were removed and preserved under
`.bloodos/work/python-retired/frozen/`, and historical manifests retain
pre-retirement hashes. Active `test.sh` runs shell-only required-file/pin
checks, stage manifest verification, and the no-`.py` guard before any compiler
step.

## Deferred

- Any authorized fresh heavy rerun must use the warm pinned toolchain only via
  `coordination/scripts/heavy_job.py` (never nested/wrapped/bypassed), stop at
  first failure, and leave gates/tests unweakened.
- Independent review and tracked promotion are publisher/owner actions.
