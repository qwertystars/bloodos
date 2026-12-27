# Provenance and preserved failed evidence

This public candidate is a self-contained, path-relocatable reduction of the
completed corrected pipe lane. It reuses verified source identities and keeps
provenance and failure history without duplicating private scratch trees or
host logs. **Warm-only host** evidence from the original recorded run is now
joined by an **independently reproduced** warm-only host run from the separate
reproduction lane against exact tested sources/stage and pinned warm toolchain;
standalone ELF hash matches and runner differences are documented. No host
logs with private paths are included; **independent review pending**.

## Verified source and stage identities

- `pipe.blood` `3f5a3e5fc15c7711988662dd8d4fc38980086af5736ba9f83f2db8e009bc0839`
- `pipe_tests.blood` `ded9b018e111f22a6a7551333c23cfeb68c2c7006f31005b8bb49c0863f84f08`
- `demo.blood` `710a06528a445e9e0ec9ebacc969459aa01d71acc2bf77ae0d961f12afe29896`
- `package.blood` `90531cfb577f54f145f02b520700adf7075b719e68858721bd1606993427addb`
- `blood-lint.json` `8238e13a2e7a6e25349eea29bbc67d07847957bf47a423a9429fe913eb364d1e`
- Published stage dependency `components/ipc/ipc.blood`
  `a36f1a1c9aad3e808d48bde1d207d51c1bde9ad0533f965e9b4231ea1569a022`
- Frozen lineage fixture (4 files) and frozen reviewed model
  `provenance/frozen/pipe_model.py` `e29406ae4c375ce028bf5b8ceda0dcd55340332d8ac4e743a79dcadd1e53e6a1`
- Clean stage manifest: 6 files (`pipe.blood`, `pipe_tests.blood`, `demo.blood`,
  `package.blood`, `blood-lint.json`, `ipc.blood`) plus `MANIFEST.sha256` and
  `stage.json`.

## Historical snapshot manifests (exact copies under `provenance/manifests/`)

Original complete snapshot trees are intentionally omitted to keep a minimal
reproducible dependency set. Their exact manifest files are preserved:

| Manifest | SHA-256 |
|---|---|
| `REVIEWED-LANE.sha256` | `4df9b163c68068b85a8ff0158a44f359d741de49c47a56a4fe9c6c781ef98e81` |
| `REVIEWED-INPUTS.sha256` | `7d093c3b97b9695f5afc9be0cf35bf1aa91bb67a6595b34325f13dd6a69a80a7` |
| `AUDIT-LANE.sha256` | `d22a2f5504ca87fbf5b50d7bf0d9ab8acf36161d89b315dd37f81b554b4f7903` |
| `FAILED-CANDIDATE.sha256` | `4e2d7296b9b88ae0f2a239485173383ac073f67ff8ce055eb7a17213a189157e` |
| `RUNTIME.sha256` | `58c81c29e8d4f12175d5d97ac4a5907c50ba168b0d7a6755476d899fc142d95a` |
| `COMPILE-FIX.sha256` | `2a7732939bc5f392dc9ffb1a85362a27929f0fd6de8cdd031920c13dae6f9efc` |

These manifests pin the historical reviewed source (`pipe.blood`
`c7a3da7a...`), audit, failed candidate, runtime failure, and compile-fix
snapshots, including their internal repository-relative historical labels.

## Failure progression and preserved evidence

1. **Frozen/reviewed close-detach and byte-stream defects:** the frozen model
   cleared child parent links on close and failed atomic/EOF/broken-pipe
   semantics. Preserved by `provenance/frozen/pipe_model.py`, `fixture/`, and
   model differentials in `scripts/earliest_failures.py`.
2. **Runtime heavy run (`blood check .`):** refused 14 definitions (ambiguous
   bare `Option.None` and missing call-site `mut` markers). Exact log preserved
   at `provenance/failed-evidence/runtime-heavy-run.log`
   (`8d53af5e0de0e2febeb18061ffdd909937d59a7e7ba1ece24087432d509b8984`);
   isolated fix patch preserved at `runtime-fix.patch` (`028046e9...`);
   narrative preserved at `runtime-HANDOFF.md` (`62fd8b61...`).
3. **Compile-fix heavy run:** passed `blood check`, `blood lint` (0 findings),
   all 16 VM tests, and the standalone build, then the demo exited 1 at
   `write_closed_after_write_c_close` because the live all-rights root still
   held `Send`. Log preserved at
   `provenance/failed-evidence/compile-fix-heavy-run.log`: original source
   sha256 `89bfad6ef166d15593417fc535e04ff9e7dd8ede6fefbdb9676f02094d48857d`
   was sanitized only by replacing the host checkout prefix with `<checkout>`,
   giving sha256
   `e45015926d3fe373e705b77153ac2913491fc12f6f3a0b47a0518a2ec884844b`;
   isolated one-line demo fix preserved at `compile-fix-next-fix-demo.patch`
   (`998e658a...`) with regression
   `compile-fix-next-fix-regression.txt` (`86b6edd7...`) and status
   `compile-fix-STATUS.md` (`0823aab7...`).
4. **Corrected candidate:** closes the creator root after grants; the recorded
   single heavy run passed and its sanitized **warm-only host** log is under
   `evidence/warm-only/` (`heavy_run.txt` sha256 `84b52da2...`; source log
   sha256 `d5ce2593...`). Failed candidate narrative remains at
   `failed-candidate-STATUS.md` (`c16b96d7...`).
5. **Independent reproduction:** the separate reproduction lane preserved the
   original snapshot (`4b3d7e0d...`), verified exact tested package/stage
   hashes and 16 identities with the pinned warm toolchain, and completed one
   gated run (no retry, slot released): check ok, lint 0 findings, exact
   `test --list` 16 qualified identities, VM 16/16, standalone direct-x64
   build/run exit 0, ELF SHA-256 `17df5199...` equal to original. Sanitized
   evidence under `evidence/independent-repro/` binds all files by hash;
   `repro_check.py` rejects mixed runs, binary/ELF-hash tampering, summary
   tampering, and runner-marker mixing. Tested `stage.json` hash
   `7342df35...` differs from this public `stage.json` only in scope metadata;
   all tested source/stage file hashes and manifest `ccb91405...` match.
   Runner differences: original static-audit/`pipe/test`/no list vs
   independent `repro-ready`/`repro/test`/`blood test --list .`; shared
   outcomes compare with zero diffs. `repro_result.json` source sha256
   `2273e068...` is sanitized only by replacing the numeric transient scope UID
   with `<uid>` (`bloodos-heavy-<uid>.scope`, public sha256 `9332085e...`,
   source/public hashes recorded in `evidence/independent-repro/README.md`);
   all other carried repro files are exact sanitized public copies or already
   sanitized logs.

## Public-safety boundary

No host home/account path, username, private key, raw preflight scope/cgroup
identifier, binary, bytecode, or symlink is included. The historical
repository-relative labels retained inside `provenance/` and `fixture/` are
evidence/provenance tokens, not host paths; active scripts and docs use upward
`PROJECT.md` root discovery and checkout `.bloodos` scratch rules. Full raw
historical snapshots are not copied; manifests preserve their exact contents.
Warm-only host independent reproduction is integrated; independent review
pending.
