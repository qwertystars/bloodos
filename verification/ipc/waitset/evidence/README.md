# verification/ipc/waitset evidence index

All retained gated and failure logs are sanitized: checkout paths use
`<checkout>` and home paths use `<home>` placeholders and trailing log
whitespace is normalized; no account path, private
scratch tree, symlink, binary, or bytecode is published.

## Independently reproduced gated evidence

- `gated/repro2/` — PASS from the independent `team-waitset-reproduction` lane
  through the mandatory heavy slot: `check.log`, `lint.log`, `test-list.log`
  (exact 13 identities), `test-vm.log` (13/13 VM tests), `build.log` (standalone
  `waitset.demo.main`), `binary.txt` (static ELF64, no dynamic section/writable
  `LOAD`, SHA-256 `b5816274…`), `demo-run.log` (`demo_exit=0`), `pkg-sha256.txt`,
  `run.txt`, `status.txt`. These are distinct from the host-static status/model
  evidence below.
- `gate-repro2.log` — criteria checker output for `repro2`.

## Preserved earliest failures (stop-at-first-failure)

- `earliest_gated_failures/run1`..`run6` and `gate-run1.log`..`gate-run6.log` —
  runtime lane failures in order: `type_mismatch` multi-failure direct `try`
  (run1), lint findings (run2), unhandled failure (run3), standalone `main`
  signature (run4), standalone `Eq_for_u64` provider symbol (run5), then PASS
  (run6). Run6 belongs to the corrected source, not frozen-ready.
- `gated/repro1/` and `gate-repro1.log` — independent reproduction first
  failure at `test-list-criteria`: lane-local checker compared sorted
  `blood test --list` output to declaration order even though the listed 13
  identities were exact. Checker fixed to exact identity-set comparison and
  regression added; `repro2` then passed.
- `pre_correction/` — byte-preserved superseded frozen-ready snapshot
  (`waitset.blood` `bde68b0e…`, `waitset_tests.blood` `d9d0d507…`,
  `demo.blood` `79af4b0d…`, `package.blood`, manifest/pins/stage metadata).
  Used by negative controls and identity checks; not attributed `repro2`.

## Generated lightweight host-static outputs

`earliest_failures.txt`, `invariants.json`, `oracle.json`, `source_traces.json`,
`traces/`, `regressions_*.txt`, `negative_controls.txt`, `portability.txt`,
`unit_tests.txt`, `lightweight.txt`, and `ready.json` are regenerated only by
the owning scripts (`verify_ready.py` and its component scripts). `ready.json`
records SHA-256 hashes of all retained failure/gated/pre-correction evidence
under `gated_evidence_binding.evidence_sha256`, plus the stage manifest hash,
source/package hashes, and binary hash binding. Reproduce with:

```sh
python3 -B verification/ipc/waitset/scripts/verify_ready.py
```

All outputs are host-static lightweight trace/model/oracle/contract evidence
unless they are the preserved warm-only `repro2` gated logs. Not QEMU/guest,
booted-OS, kernel enforcement, real concurrency/locking, hardware, security,
performance, or release evidence.
