# STATUS — components/fdtable public candidate

Date: 2026-12-27. State: **public-safe candidate ready for independent review**;
carried single-lane **warm-only host** evidence plus **independently
reproduced** warm-only host evidence integrated; **independent review pending**;
not tracked, committed, or pushed.

## Deliverable

- Candidate tree for destination `components/fdtable/`: self-contained and
  path-relocatable; minimal relocation dependency set is `PROJECT.md` plus
  `components/vfs/vfs.blood`.
- Public-only checks: `scripts/verify.py` defaults to read-only isolated-copy
  verification (`--write-evidence` explicit owner write; derived
  `public_checks`; `--preserve-timing` keeps frozen `unit_tests.log` timing);
  it runs pins, public snapshot manifests,
  stage, static audit, reference validation, glue scan, compile conventions,
  unused bindings, demo contract, 223-assertion model trace, runtime failure
  reconciliation, carried warm-only evidence binding, independent reproduction
  binding, fixtures/oracle/determinism, earliest-failure preservation, legacy
  regression, correction diff, shell syntax, unit tests, negative/tamper
  controls, privacy scan, script-path checks, relocation to `components/fdtable`
  and a path with spaces, and no-clutter check.

## Reused verified identities

- `fdtable.blood` `d285b3d8da11a1ca99c923f7abcbc7ffb451979e73e053405e63c2a77468ff86`
- `fdtable_tests.blood` `3f46949ccf7a14f51882c0d130c626f656f90b1e4be65bfa7ad66bf0e32abada`
- `demo.blood` `cf3569038ca389d943cfab1bcc8137aca52dbf6d284430a6d025319de94abb1a`
- `package.blood` `5492aa33045d847c15b4a20a946caa361019d739e115e7af758e5ac85e02dd43`
- `blood-lint.json` `03cca215e8ce26c60ee33d4105cbe6fb9f88e47dacc3d64033a74702eafc073f`
- Published stage dependency `components/vfs/vfs.blood`
  `5705fffdab608e36726a835f4b7dc86cb84ba0bbeb7b5bb095031bfcce99d184`
- Stage manifest `48fd19aa12e380cdf2474ab7e25c52c0f7869b756dd119660cb67c8ca3ebc5f6`;
  stage.json `3a23f3a95ad8329d726938cac521da9504757bd1ba3bd91893fa41eec4bc1895`;
  test.sh `5a40ad6bfe17950269aea974b33fbbdd9fe3b281615b3bad4c73f7aef3bdbf57`.
- Standalone ELF/rebuild hash
  `1b1e895f7d6ed70987b102a5426dff971deb967dd745d7c8a3ce7cc5cc02b89f`.

## Carried evidence and failed history

- Original warm-only run: sanitized log `6fe7a4d3...`, preflight `ebda0f77...`,
  result JSON `e09fcc28...`, pre/post tested-source manifests equal
  `1026ef27...`; source/public sanitization chain in
  `evidence/warm-only/README.md`.
- Independent reproduction: separate lane preserved original 200-file snapshot
  `65093f8e...`, exact 140-file non-evidence candidate sources `fd8c52f5...`,
  candidate pins `09891a0b...`, exact test.sh `5a40ad6b...`, and PASS warm-only
  run with matching 16 identities and ELF hash; sanitized evidence under
  `evidence/independent-repro/` (log `6fe7a4d3...`, preflight `6086ba13...`,
  result `811d324b...`, post-run `ee0effd0...`, precheck `7667bd21...`;
  raw source hashes documented in its README).
- Preserved F17 runtime failure/patch/log and F19 failed-tested identity
  (`demo.blood` `6745408f...`, heavy log `77309628...`, rc 1) under
  `provenance/`; exact historical manifests plus sanitized public manifests;
  no retry of failed identity.

## Provenance and public safety

- Exact historical manifests under `provenance/manifests/`; sanitized public
  snapshot manifests under `provenance/public-manifests/`; preserved failed
  evidence under `provenance/failed-evidence/`, `provenance/runtime/`,
  `provenance/failed-tested/`, `provenance/pre-propagation/`.
- Whole-tree `scripts/privacy_check.py` and `scripts/check_paths.py` reject host
  paths, account names, raw numeric scope/uid identifiers, raw lane PIDs,
  private keys, binaries/bytecode/symlinks/temp clutter, and internal scratch
  tokens outside documented `provenance/`.

## Open / deferred

- Independent review and tracked promotion remain open.
- No compiler/heavy/QEMU/scope run was performed by this publication lane; the
  two recorded warm-only host runs (original and independent reproduction)
  remain host-process/VM model evidence only, not cold/QEMU/booted-OS/kernel
  enforcement/syscall ABI/signal/blocking/concurrency/hardware/security/
  performance/compatibility/release evidence. Any fresh heavy rerun remains
  deferred to an authorized serial slot through the mandatory gate.
