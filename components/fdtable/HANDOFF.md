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
- Self-contained and path-relocatable: scripts locate checkout root upward to
  `PROJECT.md`; minimal relocation dependency set is `PROJECT.md` plus
  `components/vfs/vfs.blood` (pinned
  `5705fffdab608e36726a835f4b7dc86cb84ba0bbeb7b5bb095031bfcce99d184`).
  Staged dependency is bundled in `stage/vfs.blood`; `stage/` is byte-identical
  to the tested stage (`MANIFEST.sha256` `48fd19aa...`).

## Verified candidate identities

- `fdtable.blood`: `d285b3d8da11a1ca99c923f7abcbc7ffb451979e73e053405e63c2a77468ff86`
- `fdtable_tests.blood`: `3f46949ccf7a14f51882c0d130c626f656f90b1e4be65bfa7ad66bf0e32abada`
- `demo.blood`: `cf3569038ca389d943cfab1bcc8137aca52dbf6d284430a6d025319de94abb1a`
- `package.blood`: `5492aa33045d847c15b4a20a946caa361019d739e115e7af758e5ac85e02dd43`
- `blood-lint.json`: `03cca215e8ce26c60ee33d4105cbe6fb9f88e47dacc3d64033a74702eafc073f`
- `test.sh`: `5a40ad6bfe17950269aea974b33fbbdd9fe3b281615b3bad4c73f7aef3bdbf57`
- `stage/MANIFEST.sha256`: `48fd19aa12e380cdf2474ab7e25c52c0f7869b756dd119660cb67c8ca3ebc5f6`
- `stage/stage.json`: `3a23f3a95ad8329d726938cac521da9504757bd1ba3bd91893fa41eec4bc1895`
- `pins.json`/`evidence/ready.json`: regenerated only by
  `scripts/make_pins.py` / `scripts/verify.py`.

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
- `scripts/evidence_check.py` and `scripts/repro_check.py` bind exact
  source/stage/test identities, ELF hash, original and reproduction log/result
  hashes, preservation manifests, runner/fact comparison, sanitized scope
  fields, and reject status/hash/summary/preservation/mixed-run/privacy tamper
  and contradictory provenance phrases. Negative controls cover these cases.
- Prior F17 runtime failure/patch and F19 failed-tested identity (`demo.blood`
  `6745408f...`, log `77309628...`, rc 1) are preserved under `provenance/`;
  not retried.
- This is **not cold/QEMU**, booted-OS, kernel enforcement, syscall ABI,
  signal delivery, blocking/concurrency, hardware, security, performance,
  compatibility, or release evidence.

## Reviewer checks

From candidate directory (or after relocation to `components/fdtable/`):

```sh
python3 -B scripts/verify.py                 # read-only verification (isolated copy)
python3 -B scripts/verify.py --write-evidence # explicit owner evidence write
BLOODOS_FDTABLE_STATIC_ONLY=1 ./test.sh      # static/model/public checks, no compiler
```

Default `verify.py` is read-only: it runs the full suite in an isolated scratch
copy and checks the candidate tree hash is unchanged, preserving frozen run
identities and `unit_tests.log` timing evidence. Explicit `--write-evidence`
regenerates evidence in the owner lane (`--preserve-timing` preserves frozen
`unit_tests.log` timing bytes when test output matches); `public_checks` are
derived from actual check results and forced/omitted public-check failures
cannot publish `ok: true`. The suite runs pins, public snapshot manifests,
stage, static audit, reference validation, glue scan, compile conventions,
unused bindings, demo contract, native/demo model trace (223 assertions),
runtime failure reconciliation, carried warm-only evidence check, independent
reproduction check, fixtures/oracle determinism, earliest-failure preservation,
legacy regression, correction diff, shell syntax, unit tests, negative/tamper
controls, relocation to `components/fdtable` and a path with spaces using only
`PROJECT.md` + `components/vfs/vfs.blood`, whole-tree privacy scan, script-path
checks, and no-clutter check.

## Deferred

- Any authorized fresh heavy rerun must use the warm pinned toolchain only via
  `coordination/scripts/heavy_job.py` (never nested/wrapped/bypassed), stop at
  first failure, and leave gates/tests unweakened.
- Independent review and tracked promotion are publisher/owner actions.
