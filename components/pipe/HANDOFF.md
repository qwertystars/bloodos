# HANDOFF — components/pipe public candidate

## Deliverable

- Public-safe candidate tree for destination `components/pipe/` is this
  candidate directory; lane-level evidence and review report live alongside it
  in the publication lane (not published).
- Candidate is self-contained and path-relocatable: scripts locate the checkout
  root upward to `PROJECT.md`; the minimal relocation dependency set is
  `PROJECT.md` plus `components/ipc/ipc.blood` (pinned
  `a36f1a1c...`). Staged dependency is bundled in `stage/ipc.blood`.
- No tracked files, Git metadata, source lanes, or sibling scratch lanes were
  modified; no compiler, heavy gate, preflight, scope, QEMU, build, or
  delegation was run by this publication lane.

## Verified candidate identities

- `pipe.blood`: `3f5a3e5fc15c7711988662dd8d4fc38980086af5736ba9f83f2db8e009bc0839`
- `pipe_tests.blood`: `ded9b018e111f22a6a7551333c23cfeb68c2c7006f31005b8bb49c0863f84f08`
- `demo.blood`: `710a06528a445e9e0ec9ebacc969459aa01d71acc2bf77ae0d961f12afe29896`
- `package.blood`: `90531cfb577f54f145f02b520700adf7075b719e68858721bd1606993427addb`
- `blood-lint.json`: `8238e13a2e7a6e25349eea29bbc67d07847957bf47a423a9429fe913eb364d1e`
- `stage/MANIFEST.sha256` and `stage/stage.json`: regenerated only by
  `scripts/stage.py`; `pins.json`: generated only by `scripts/make_pins.py`.
- Key provenance/evidence hashes are listed in `PROVENANCE.md`,
  `provenance/failed-evidence/README.md`, and `evidence/warm-only/README.md`.

## Evidence labels and limits

- Carried heavy evidence is **warm-only host** evidence from the recorded
  original run and an **independently reproduced** warm-only host run in the
  separate reproduction lane: exact tested package/stage sources and pinned
  warm toolchain, check ok, lint 0 findings, exact 16 qualified identities,
  VM 16/16, standalone direct-x64 build/run exit 0, standalone ELF hash
  `17df5199...` equal to original. Logs are sanitized only for host checkout
  prefix `<checkout>` (and `<uid>` in the transient scope name); raw preflight
  scope identifiers are omitted. **Independent review pending.**
- Runner differences are explicit: original `static-audit`/`pipe/test`/no
  `--list` vs independent `repro-ready`/`repro/test`/`blood test --list .`;
  normalized comparison has zero diffs. `scripts/repro_check.py` and negative
  controls reject mixed runs, binary/ELF-hash tampering, summary tampering,
  and runner-marker mixing.
- This is **not cold/QEMU**, booted-OS, kernel enforcement, syscall ABI,
  signal delivery, blocking/concurrency, hardware, security, performance,
  compatibility, or release evidence.
- Preserved provenance/failed evidence is documented under `provenance/`; full
  historical snapshot trees are not copied (manifests pin exact contents), and
  no private logs/binaries are included.

## Reviewer checks

From the candidate directory (or after relocation to `components/pipe/`):

```sh
python3 -B scripts/verify.py
```

`verify.py` runs pins, stage, static audit, independent-repro evidence check,
compile conventions, unused bindings, demo contract, shell syntax, reproduction,
earliest failures, independent oracle/fixture checks, 16 traces, negative
controls (including mixed-run, binary/ELF-hash, summary, and privacy tampering),
unit tests, privacy scan, script-path checks, and portable relocation to
`components/pipe` and to a path with spaces using only `PROJECT.md` +
`components/ipc/ipc.blood`.

## Deferred

- Any authorized fresh heavy rerun must use the warm pinned toolchain only via
  `coordination/scripts/heavy_job.py` (never nested/wrapped/bypassed), stop at
  first failure, and leave gates/tests unweakened.
- Independent review and tracked promotion are publisher/owner actions.
