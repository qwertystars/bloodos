# Independently reproduced warm-only host evidence

This directory carries sanitized evidence from the independent reproduction
lane (`surplus-fd-repro`), which ran the exact preserved `resume-fd-standalone`
candidate package/stage sources with the pinned warm toolchain in a single
gated heavy run (no retry, slot released). The public candidate lane did not
run the compiler/heavy gate; `scripts/repro_check.py` verifies this carried
evidence against the exact source identities below. **Warm-only host** evidence
only; **independent review pending**.

## Exact tested sources, stage, and preservation records

- Tested package source hashes are byte-identical to this public candidate,
  the original warm-only run, and the reproduced isolated candidate:
  - `fdtable.blood` `d285b3d8da11a1ca99c923f7abcbc7ffb451979e73e053405e63c2a77468ff86`
  - `fdtable_tests.blood` `3f46949ccf7a14f51882c0d130c626f656f90b1e4be65bfa7ad66bf0e32abada`
  - `demo.blood` `cf3569038ca389d943cfab1bcc8137aca52dbf6d284430a6d025319de94abb1a`
  - `package.blood` `5492aa33045d847c15b4a20a946caa361019d739e115e7af758e5ac85e02dd43`
  - `blood-lint.json` `03cca215e8ce26c60ee33d4105cbe6fb9f88e47dacc3d64033a74702eafc073f`
- Stage files are byte-identical (`stage/vfs.blood` `5705fffd...`, manifest
  `48fd19aa12e380cdf2474ab7e25c52c0f7869b756dd119660cb67c8ca3ebc5f6`,
  `stage/stage.json` `3a23f3a95ad8329d726938cac521da9504757bd1ba3bd91893fa41eec4bc1895`).
- Reproduced candidate copy: 144 files (140 non-evidence files + 4 baseline
  evidence inputs), non-evidence manifest SHA-256
  `fd8c52f59e3d768e8b25fa80d1bd61543c5a55acf59cb34b3a3479140fc2cced`
  (`heavy_pre_manifest.sha256` == `heavy_post_manifest.sha256`); candidate
  `pins.json` SHA-256
  `09891a0bd5c0bf1145c12c46cd35411defb139a3989aa8512948e07ed4125d33`;
  candidate `test.sh` SHA-256
  `5a40ad6bfe17950269aea974b33fbbdd9fe3b281615b3bad4c73f7aef3bdbf57` equals
  this public candidate's `test.sh`. The public candidate tree has additional
  public docs/scripts/evidence but the tested source/stage/runner bytes are
  exact.
- Preserved original source-lane manifest (200 files, exact copy at
  `provenance/manifests/REPRO-PRESERVED-ORIGINAL.sha256`): SHA-256
  `65093f8e467b3ab8e791a2e05c8604b0b6b5e0a701a67b7e96db6040934bc95b`.
  The prior F19 failed-tested identity, runtime/pre-propagation baselines,
  fixtures, references, and reviewed inputs were not edited or retried.

## Independent run results and sources

Single warm gated run (pinned toolchain `blood 0.0.23 (#304e45c1, store
vintage #ce5d0f30)`): preflight PASS; `blood check .` ok; `blood lint .` 0
findings; exact 16 sorted qualified test identities
(`repro_result.json`, `vm_identities.json`) with list summary
`ok listed=16 picked=16 executed=0 passed=0 failed=0 skipped=0 refused=0`; VM
`ok listed=0 picked=16 executed=16 passed=16 failed=0 skipped=0 refused=0`;
standalone direct-x64 build/run PASS; static stripped ELF64, no dynamic
section, no writable LOAD, `ldd_exit=1`, `standalone_run_exit=0`; ELF and
deterministic rebuild SHA-256
`1b1e895f7d6ed70987b102a5426dff971deb967dd745d7c8a3ce7cc5cc02b89f` exactly
matches the original warm run and pin.

Sanitization source/public hashes (only host path/uid/scope tokens changed):

- `heavy_run.txt`: source raw repro log SHA-256
  `62155a2caa0eb2be70a02f47e84380fcf9271214d65b94ac990691d709bf61df`
  (host checkout prefix -> `<checkout>`, numeric lane temp PID -> `<pid>`)
  -> public SHA-256
  `6fe7a4d37c6ddace0a07006f1681776ba2dd298b4dd5b6cd8d297caaae4f6f1f`.
  The sanitized original and reproduction logs are byte-identical; their raw
  source logs differ because of host temp paths/PIDs.
- `heavy_preflight.txt`: source SHA-256
  `81dc19676ca5a4cf1cf30d5b74a0aae1bdfbfbe91b2145414d71f71a1637129e`;
  numeric uid/slice/service and caller scope identifier -> `<uid>` /
  `<caller-scope>` -> public SHA-256
  `6086ba130fb5e4611f87ca7332e9b93134ada64d167b78d69b582ba39ac250da`.
- `repro_result.json`: source SHA-256
  `04a0e009fbbd19ac711959a833e7b26b8b358d67c280010da6085c3a3067c0db`
  sanitized only transient scope UID to `bloodos-heavy-<uid>.scope` -> public
  SHA-256 `811d324b807bf86c9ef7aaa2c678aa9424ad7e5b7fc4c603ee220547f8b433c7`.
- `post_run_check.txt`: source SHA-256
  `f8587f0b70ee4859862e244150d6f52313a6065db7e70fe87c7322c4e3256438`
  sanitized only scope UID to `<uid>` -> public SHA-256
  `ee0effd0dc298ecfa3e295e41747998e88af0527e5eb9385fe1be07d32f15521`.
- `precheck.json`: source SHA-256
  `4dd033875b6037a9c367e7e8a623149f5376214324ada6f175aa3499e93220ed`
  sanitized candidate scratch path to `<candidate>` -> public SHA-256
  `7667bd21f7230d25ac1d5bb81fe905ca7ffb499bfa518d139b80150dd08d5ab1`.
- Exact carried copies (no sanitization needed): `precheck.txt`
  `a254dbda...`, `vm_identities.json` `f2e4c524...`, `vm_identities.txt`
  `145b0151...`, `log_comparison.json` `d1f4f6cd...`, `log_comparison.txt`
  `7c13bca2...`, `repro_result.txt` `f1999ca2...`,
  `heavy_preflight.rc`/`heavy_run.rc` `9a271f2a...`,
  `heavy_pre_manifest.sha256`/`heavy_post_manifest.sha256` `fd8c52f5...`,
  `repro_pins.json` `4f751f8f...`.

## Verification and non-claims

`scripts/repro_check.py` binds all exact source/stage/runner hashes, 16
source-ordered/runtime-qualified identities, summaries, ELF hash, preserved
original/candidate manifests, preflight/heavy/post-run result hashes,
contradictory-provenance phrase absence, and raw-scope/lane marker separation;
negative controls reject status/hash/summary/preservation/scope tampering.
**Independent review pending.** Independently reproduced warm-only host evidence
for the bounded fdtable package only; not cold/QEMU/guest, booted-OS, kernel
enforcement, syscall ABI, filesystem/devices, concurrency, security,
performance, hardware, compatibility, or release evidence.
