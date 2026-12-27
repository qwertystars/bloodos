# verification/sessions/bounded-storage — opt-in bounded-storage comparison

Self-contained, public-safe, **opt-in** verification package comparing tracked
published host sessions (`components/sessions/`) with three isolated source
packages: the published host baseline plus two packaged bounded-storage
variants (`ready` and `quota_release`). It is not a default test suite and does
not run automatically. The third authorized **warm host-process** gated
attempt passed all 12 `check`/`lint`/`VM`/`native` commands
(`published_host` 30/30, `ready` 37/37, `quota_release` 44/44) with the warm
pinned Blood 0.0.23 toolchain. Its exact validated result, 12 bounded logs, and
summary are integrated under
`evidence/validated/attempt-3-warm-host-pass-snapshot-625188a0/`; the tested
pre-retirement snapshot identity is preserved at
`625188a075aa8b64685be6e9309aacd5447b8c18e727b07c2cdb25cfdee0de93`; the first and
second authorized gated attempts remain preserved immutably as **FAIL**
(`evidence/historical/gated-attempt-1-lint-fail/` and
`evidence/historical/gated-attempt-2-quota-vm-fail/`), and live
`evidence/gated/` is absent. Warm host-process results are not QEMU/guest,
cold-toolchain, hardware, booted-OS, enforcement, security, performance,
durability, or release evidence.

## Python retirement and active tooling

The 26 tracked active Python files that previously implemented the lane's
oracles, models, staging, gating, validation, archiving, and regression tests
were removed from the public tree on 2026-12-27 and preserved byte-identically
under checkout `.bloodos/work/python-retired/bounded-storage/` (ignored,
non-public, non-runtime; file hashes in `RETIRED.sha256`). No Python file
remains under this lane. Active checks are shell-only:

```sh
verification/sessions/bounded-storage/test.sh
verification/sessions/bounded-storage/scripts/sync_frozen_fixtures.sh --check
```

`test.sh` is read-only, uses bash/coreutils/`jq` (host static tools, no Python),
and checks the current static contract: no active/frozen Python file or
symlink in the lane, frozen fixture mirror parity with delta owners, frozen
provenance hashes, staged variant manifest and 30/37/44 test-identity
discovery, pinned input and oracle-output hashes, immutable attempt-1/attempt-2
FAIL archives, and the validated attempt-3 result plus its 12 bounded logs.
Historical evidence/provenance is preserved untouched, including the frozen
pre-retirement `snapshot/MANIFEST.sha256`, `pins.json`, `stage/MANIFEST.sha256`,
frozen model/output snapshots, and the `evidence/` tree; historical text in
those immutable artifacts still names retired tooling where it recorded the
prior test identity. The former Python gated runner, model oracle rerun,
mutation/refusal regression suites, and Python result validator were retired
rather than ported; no active rerun or validation command invokes Python.

## Scope and non-claims

- Published baseline inputs are the tracked `components/sessions/` files pinned
  by hash in `fixtures/comparison.json`, `pins.json`, and the frozen
  `snapshot/MANIFEST.sha256`. Variant Blood sources/fixtures are packaged under
  `inputs/deltas/`; the ready and quota `sessions.blood` files are derived from
  the published base by explicit unified delta patches and verified
  byte-identical to the packaged full delta files.
- `ready` and `quota_release` are distinct incompatible policies and remain in
  separate immutable staged packages with their own fixtures, required and
  forbidden tokens, and classified DT/IC expectations. They are never merged.
- `inputs/frozen/` and `inputs/model/` contain packaged deterministic
  oracle/model snapshots retained for byte-parity and frozen regression checks.
  Frozen fixture mirrors under `inputs/frozen/{lifetime,state}/tests/source/`
  are regenerated from the authoritative delta owners under
  `inputs/deltas/` by `scripts/sync_frozen_fixtures.sh` (edit owners only; never
  hand-edit frozen mirrors). There is no runtime read of any sibling scratch
  lane, private directory, or external path by the shell verifier.
- No new Blood VM/native test, build, QEMU/guest boot, stack measurement,
  security, performance, booted-OS, or release claim is made by this package's
  active static shell verification. The archived first gated attempt records
  only `published_host-check` PASS and `published_host-lint` FAIL (strict
  `unused_local` on an intentionally ID-reserving fixture binding) before
  VM/native; that archived first-attempt lint log (one warning, exit 1) is the
  preserved failure evidence. The archived second gated attempt records
  `published_host` 30/30 and `ready` 37/37 check/lint/VM/native PASS,
  `quota_release` check/lint PASS, then `quota_release-vm` FAIL 42/44 with two
  differential test assertion failures before `quota_release-native`. The
  third warm host-process attempt passed all 12 commands with `failed=0
  skipped=0 refused=0` on warm pinned Blood 0.0.23 (including post-fix
  `check`/`lint` clean logs); its exact result/logs are preserved under
  `evidence/validated/attempt-3-warm-host-pass-snapshot-625188a0/` and are
  preserved host-process comparison evidence only, not booted/enforced OS
  evidence. Retained Python model evidence in historical artifacts is not
  Blood execution evidence.
- ID reservation note: `Realm.create_session`/`GuestRealm.create_session`
  increment `next_session` on every successful call, so fixture calls whose
  returned handle is intentionally discarded must remain; underscore-prefixed
  bindings (`_c0`, `_h`, `_gh`, `_gc`) preserve the calls and asserted IDs
  (`h2=5`, `s9=9`, `s10=10`) while satisfying strict lint without widening
  `blood-lint.json` allowances.

## Variants and expected discovery

| Variant | Source family | Baseline | Integrated DT-1..DT-6 | Expected total |
|---|---|---|---|---|
| `published_host` | published `components/sessions` + packaged fixture | 24 | 6 | 30 |
| `ready` | published baseline + explicit ready delta patch/files | 31 | 6 | 37 |
| `quota_release` | published baseline + explicit quota delta patch/files + declared quota-owner assertion overlay | 38 | 6 | 44 |

The quota-owner assertion overlay is applied only to the isolated staged
`quota_release` copy; packaged owner bytes remain unchanged. Policy
expectations preserve IC-1..IC-8 and DT-1..DT-6 classifications, including
intentional semantic divergence and all-variant parity cases.

## Execution policy and artifacts

`fixtures/comparison.json` declares `execution_policy`:
`opt_in: true`, `default_execution: "disabled"`,
`requires_heavy_gate_for_runtime: true`, and `runtime_status: "unrun"` (the
frozen pre-run fixture-contract state; the validated warm host-process attempt
3 result is bound separately under versioned evidence without altering tested
fixture/contract identity).

- `inputs/` — packaged published-host deltas/fixtures, frozen parity snapshots,
  and model metadata.
- `fixtures/` — comparison manifest, expected outcomes, transcript and state
  expectations, and quota-owner overlay patch.
- `snapshot/MANIFEST.sha256` — frozen pre-retirement package snapshot identity
  at `625188a0…` over tracked published host inputs plus the package's
  `inputs/`, `fixtures/`, and retired `scripts/`/`tests/` hashes; preserved
  untouched as provenance and checked by `test.sh`.
- `pins.json` — frozen generated input/compiler/oracle hashes and test
  identity digest; checked by `test.sh`.
- `scripts/sync_frozen_fixtures.sh` — shell generator/checker for the frozen
  fixture mirrors from their delta owners. Historical Python scripts are not
  present in the public tree; preserved copies are only under ignored
  `.bloodos/work/python-retired/bounded-storage/`.
- `test.sh` — active read-only static shell verification command described
  above; there are no active Python tests in the lane.
- `stage/` — frozen clean isolated variant packages and deterministic staging
  manifest (`30` files, sha256 `ab9c3a00…`), verified by `test.sh`.
- `evidence/` — preserved static/model and gated evidence.
  `evidence/historical/gated-attempt-1-lint-fail/` and
  `evidence/historical/gated-attempt-2-quota-vm-fail/` are the immutable
  archived first and second gated FAILs with exact tested input identities.
  `evidence/validated/attempt-3-warm-host-pass-snapshot-625188a0/` holds the
  exact validated warm host-process PASS result, all 12 bounded logs, and
  summary, bound to the preserved pre-retirement snapshot `625188a0…`; live
  `evidence/gated/` is absent.

## Validated warm host-first result and retired rerun handoff

Attempt 3 warm host-process PASS is preserved under the versioned evidence
above; live `evidence/gated/` remains absent and the frozen historical tested
snapshot/contract identity is unchanged. The pre-retirement Python gated runner,
oracle rerun, result validator, archivers, and regression suites have been
removed from the public tree and preserved only under ignored
`.bloodos/work/python-retired/bounded-storage/`. No active gated rerun command
remains in this lane; any future rerun requires a fresh authorized serial heavy
slot and Blood-native replacement tooling, and must leave these
historical/validated artifacts and frozen provenance untouched. No
QEMU/guest/cold-toolchain/hardware/enforcement/security/performance/durability
or release claim is added by this retirement.
