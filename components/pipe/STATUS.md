# STATUS — components/pipe public candidate

Date: 2026-12-27. Destination shape: `components/pipe/`. State:
**public-safe candidate ready for review; independently reproduced warm-only
host evidence integrated; independent review pending; not tracked or committed
by this lane.**

## Current evidence boundary

- Carried evidence is **warm-only host** evidence from the single recorded
  original run plus an **independently reproduced** warm-only host run in the
  separate reproduction lane: exact tested package/stage sources, pinned warm
  toolchain, check ok, lint 0 findings, exact 16 `test --list` identities, VM
  `16/16`, standalone direct-x64 static ELF64 build and `standalone_run_exit=0`,
  standalone ELF SHA-256 `17df5199...` equal to original; slot released, no
  retry. Sanitized original evidence is under `evidence/warm-only/`; sanitized
  independent reproduction evidence, identities, comparison, and runner
  differences are under `evidence/independent-repro/`. **Independent review
  pending.**
- No fresh compiler/build/VM/native/QEMU/heavy scope was run in this public
  candidate lane. This is **not cold/QEMU**, booted-OS, kernel enforcement,
  syscall ABI, signal delivery, blocking/concurrency, hardware, security,
  performance, compatibility, or release evidence.
- Active host-static verification is shell-only in `test.sh`: pins, stage
  bytes/manifest, source hygiene/delimiters, compile conventions, demo
  root-Send contract, privacy/clutter/docs boundaries, and no active Python
  files other than the frozen provenance model. The former host-model/oracle/
  trace/negative-control/unit-test Python scripts and tests are retired and
  preserved under `.bloodos/work/python-retired/pipe/`; their recorded outputs
  under `evidence/` remain unchanged historical evidence, not rerun results.

## Provenance and preservation

- Verified source hashes reused exactly:
  `pipe.blood` `3f5a3e5f...`, `pipe_tests.blood` `ded9b018...`,
  `demo.blood` `710a0652...`, `package.blood` `90531cfb...`,
  `blood-lint.json` `8238e13a...`; published dependency `ipc.blood`
  `a36f1a1c...`.
- Exact historical manifests for reviewed, audit, reviewed-inputs,
  failed-candidate, runtime, and compile-fix snapshots are preserved under
  `provenance/manifests/`; frozen reviewed model under
  the retired 2026-12-27 `provenance/frozen/pipe_model.py` archive; key failed evidence (runtime refusal log,
  compile-fix heavy log with only host checkout prefix replaced by `<checkout>`,
  fix/next-fix patches, regression, status/handoff records) under
  `provenance/failed-evidence/`.
- Complete historical snapshot trees, raw preflight scope identifiers, host
  paths, usernames, private keys, binaries, and bytecode are excluded for a
  minimal reproducible public dependency set. Internal repository-relative
  historical labels remain only in preserved provenance/fixture files and are
  documented.

## Open / deferred

- Independent review and tracked promotion remain open.
- Any fresh heavy rerun remains deferred to an authorized serial
  `coordination/scripts/heavy_job.py` slot with warm pinned toolchain; never
  weaken gates or add test backdoors.
- Kernel enforcement, syscall ABI, signal delivery, blocking/scheduling,
  concurrency, QEMU/guest, hardware, security, performance, compatibility, and
  release claims remain outside scope.
