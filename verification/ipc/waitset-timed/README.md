# verification/ipc/waitset-timed — portable publication candidate

Self-contained **isolated publication candidate** for the bounded timed
multi-endpoint wait-set adapter (`waitset_deadlines`) over published
`verification/ipc/waitset@905bbda`, published corrected
`verification/scheduler/deadline-queue` inputs (`383c135`, inputs fixed at
`1478fe0`), and published `components/ipc/ipc.blood`. It is staged at
`verification/ipc/waitset-timed/` for separate independent review; it has **no
Git write, commit, or publication yet**.

## Evidence basis and honest limits

- **Imported warm-only gated run2 PASS** from the completed frozen runtime lane
  (`evidence/gated/run2/`): `blood check` `ok: check`; scoped `blood lint` exit
  0 with the single published
  non-blocking `clock.MonotonicClock: advice lint[unmarked_copy]` advisory;
  exact **8** native test identities in `test-list.log` and **8/8** VM tests;
  standalone direct-x64 demo `waitset_deadlines.demo.main` built static ELF64
  with no dynamic section and no writable `LOAD`, exit 0, SHA-256
  `e558d1e3bdad8cf56e4634b65bac57b99a716b3e1261309cdc12623189264d1d`.
- **No independent reproduction claim:** run2 is same-lane runtime evidence
  imported from the completed runtime lane; this publication candidate ran no
  Blood compiler, build, VM, native, scope, or QEMU command.
- **Lint advisory limit:** published corrected `clock.blood` emits one
  non-blocking `unmarked_copy` advisory; `blood-lint.json` allows only
  `large_copy_struct` and `unwired_export` (no `affine`/`unmarked_copy`
  allowance added). Shell `scripts/gate_contract.sh` (replacing retired
  `gate_contract.py`) accepts only that exact published advice line and rejects
  extra findings/cache fallback.
- **Strengthened gate verifier:** shell `scripts/gate_contract.sh` also pins the
  demo binary identity (`e558d1e3…`, basename `waitset-deadlines-demo`),
  rejects `INTERP`/`DYNAMIC` headers and writable `LOAD` (wrapped or wide
  `readelf`), requires exact native-line format with one `query-v2` line and
  one summary, exact check/test-VM summaries, and exact 8-file
  `MANIFEST.sha256` check output including `blood-lint.json`. Imported run2
  `contract-check.log` is preserved as the historical four-line record;
  future gated reruns emit six contract lines (`check`, `lint`, `test-list`,
  `test-vm`, `binary`, `pkg-sha256`) and verify `sha256sum -c MANIFEST.sha256`.
- **Demo limit:** the standalone direct-x64 demo is a deterministic smoke path,
  distinct from the 8 VM regression tests; no kernel/guest/hardware claim.
- **Model-only limit:** terminal scheduler `CounterOverflow` near
  `u64::MAX` is private-state injection model-only (`next_order` is absent from
  native stage/tests); native terminal timeout exhaustion covers reachable
  cleanup and repeat-wake rejection.
- **No QEMU/guest, booted-OS, cold-build, kernel enforcement, real concurrency/
  preemption, driver/event-producer integration, security, performance,
  hardware, compatibility, or release claim.**

## Python retirement (2026-12-27, complete)

Active tracked Python scripts/tests in this lane and the three frozen historical
vendor reference-model copies under `vendor/` were removed so no `.py` file
remains in the lane tree; copies are preserved byte-exact under ignored
`.bloodos/work/python-retired/` (including
`.bloodos/work/python-retired/frozen/verification/ipc/waitset-timed/vendor/`)
and Git history. Historical `pins.json`, `baseline/review-corrected-pins.json`,
stage provenance, and historical traces/logs retain their pre-retirement hashes
and upstream-path entries unchanged; they are preserved historical provenance
and were not rewritten. Shell replacements retain feasible checks:
`scripts/static_preflight.sh` (pins, 10-entry stage, manifest/bytes, test
declaration count, `next_order` absence; warns on missing dated-retired
historical Python pins/upstreams while verifying all remaining pinned files),
`scripts/gate_contract.sh` (check/lint/test-list/test-vm/binary/pkg-sha256 log
contract), and shell-based sanitization in `scripts/run_gated.sh`. Retired
Python coverage (historical evidence retained unchanged) includes
baseline/corrected identity and contract audits, invariant/model checks,
trace/scenario reviews, publication binding, commit-dependency derivation,
negative controls, unit tests, relocation/full-package privacy, and standalone
`verify.py`; mentions of removed `.py` tools below describe historical
provenance, not active commands.

## Exact candidate identities

- Sources: `waitset_deadlines.blood` `7ce84f91…`, `waitset_deadlines_tests.blood`
  `66329882…`, `demo.blood` `35c9b21c…`, `package.blood` `978ca805…`,
  `blood-lint.json` `03cca215…`.
- Clean 10-entry stage manifest `c2a62047ff3399e987dff0f79c6fd38ec8edf7e23c2aaa5a528f918055570a04`
  over 8 files: the 5 candidate files plus byte-identical published
  `scheduler.blood` `81b6c3ad…`, `clock.blood` `ea2a4678…`, and `ipc.blood`
  `a36f1a1c…`, with `MANIFEST.sha256` and `stage.json`.
- Tested dependency hashes versus published commits (derived read-only by
  `scripts/derive_commit_dependencies.py`, bound in
  `evidence/dependency_commits.json` and `evidence/dependency_hashes.json`):
  - `383c135` corrected scheduler/clock/ipc inputs match all tested hashes
    (`81b6c3ad…`, `ea2a4678…`, `a36f1a1c…`);
  - `905bbda` waitset stage carries old pre-deadline `scheduler.blood`
    `4b8a60e0…` and no `clock.blood`, while `ipc.blood` `a36f1a1c…` matches.
- Exact eight VM identities and publication binding:
  `evidence/vm_identities.json`/`.txt`, `evidence/publication_binding.json`,
  `evidence/lint_advisory.json`, `evidence/demo_limits.json`,
  `evidence/publication_limits.json`.
- Mixed-run and drift negative controls: 13/13 rejected
  (`evidence/publication_negative_controls.txt`), including run1 contract log
  mixing, zero-finding lint substitution, 905bbda test-list/13-VM mixing, old
  stage manifest, pkg hash mixing, source/staged/dependency/manifest/pin drift,
  and published-dependency drift.
- Contract, privacy, stage, and gate-verifier controls: 49/49 PASS
  (`evidence/negative_controls.txt`), including six accepted run2/manifest
  baselines, 28 gate/demo/native mutation/rejection cases, and the 15 original
  contract/privacy/stage cases. Unit tests: 18/18 PASS
  (`evidence/unit_tests.log`). All 73 original binding-review controls are
  individually mapped in [`CONTROL-MAPPING.md`](CONTROL-MAPPING.md); the
  repro-contract-only baseline snapshots are documented in that mapping and
  the package-relevant gaps are tested by permanent controls and the audit
  comparison.

## Reconciliation and provenance

- Independent binding review of the frozen reproduction lane reconciled its
  prose test count against evidence: `tests/test_ready.py` contains **18 test
  methods** and `evidence/unit_tests.log` records `Ran 18 tests` (the earlier
  handoff/status prose `17` is superseded by that evidence). The frozen
  reproduction lane was not modified; this package's own unit suite also has
  18 tests and is reported separately.
- Historical runtime `run2` evidence is preserved as an imported sanitized
  copy: every file matches the frozen runtime bytes except `run.txt` (and
  `run1/run.txt`), whose lane/isolation lines replace internal lane names with
  documented `<runtime-lane>`/`<ready-lane>` placeholders while preserving
  failure text, summaries, hashes, and the manifest line. The pre-strengthening
  four-line `contract-check.log`, wrapped `readelf -l` binary record, and
  digest-format `pkg-sha256.txt` are byte-identical.
  the retired Python `scripts/check_publication.py` historically verified the
  exact preserved contract record, the sanitized `run.txt` attribution, and the
  run2 logs with the strengthened verifier; new gated runs use shell
  `scripts/gate_contract.sh` with the six-line contract and manifest-check
  output.
- Dated superseded-count notes and the complete evidence inventory are in
  [`evidence/README.md`](evidence/README.md): preserved historical
  `input_verification.txt` (`lightweight=23/23`) and `earliest_failures.txt`
  (`11/11` unit tests, `23/23` lightweight) remain byte-identical for
  provenance but are superseded by current owner-generated `unit_tests.log`
  (18 tests) and `lightweight.txt` (19 checks).

## Packaging and privacy

- The retired `scripts/timed_common.py` located the checkout root by walking
  upward for `PROJECT.md`; no fixed work-lane depth assumption. The historical
  relocation evidence records verification from its nested candidate path and
  from a clean relocated `<root>/verification/ipc/waitset-timed/` copy
  (`evidence/relocation.txt`), including the published 13-test mixing fixture.
- `scripts/run_gated.sh` fails closed outside the mandatory serialized
  coordination heavy-job scope, allows the portable package path under
  `verification/ipc/waitset-timed/` as well as ignored work lanes, pins private
  0700 tmp, private home and cache inside the lane, cleans scratch on exit, and
  invokes no Python (shell sanitization, static preflight, and gate contract).
- Historical full-package privacy scan clean (`evidence/candidate_privacy.txt`)
  and exception list were produced by the now-retired Python
  `scripts/timed_common.py`: no host home/account path, username, host checkout
  path, private key, symlink, binary, or bytecode anywhere; internal
  scratch/lane tokens were rejected everywhere except the exact historical
  exception list. Current shell preflight performs reduced pattern checks on
  `pins.json` and `stage/`. Preserved exceptions are the classified baseline
  fixture and owner-regenerated baseline failure outputs, the historical
  publication-staging failure record, and the preserved historical runtime-lane
  input-verification record. Imported run1/run2/wrapper evidence uses
  documented `<runtime-lane>`/`<ready-lane>`/`<lane>` token replacements.

## Reproduce lightweight checks (shell-only, no compiler)

From the checkout root:

```sh
./verification/ipc/waitset-timed/scripts/static_preflight.sh
```

The retired Python `scripts/verify.py` previously ran full lightweight checks
(relocation, publication binding, negative controls, unit tests). Historical
outputs remain under `evidence/` unchanged; active shell checks cover pins,
stage/manifest/bytes, test declaration count, `next_order` absence, and gated
log contracts (reduced coverage). Deferred gated rerun remains only via the
mandatory serialized heavy-job scope running `scripts/run_gated.sh`, not
executed by this publication-staging pass.
