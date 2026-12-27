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
`evidence/validated/attempt-3-warm-host-pass-snapshot-625188a0/` with tested
snapshot identity kept intact at
`625188a075aa8b64685be6e9309aacd5447b8c18e727b07c2cdb25cfdee0de93`; the first and
second authorized gated attempts remain preserved immutably as **FAIL**
(`evidence/historical/gated-attempt-1-lint-fail/` and
`evidence/historical/gated-attempt-2-quota-vm-fail/`), and live
`evidence/gated/` is absent. Warm host-process results are not QEMU/guest,
cold-toolchain, hardware, booted-OS, enforcement, security, performance,
durability, or release evidence.

## Scope and non-claims

- Published baseline inputs are the tracked `components/sessions/` files pinned
  by hash in `fixtures/comparison.json`, `pins.json`, and
  `snapshot/MANIFEST.sha256`. Variant Blood sources/fixtures are packaged under
  `inputs/deltas/`; the ready and quota `sessions.blood` files are derived from
  the published base by explicit unified delta patches and verified
  byte-identical to the packaged full delta files.
- `ready` and `quota_release` are distinct incompatible policies and remain in
  separate immutable staged packages with their own fixtures, required and
  forbidden tokens, and classified DT/IC expectations. They are never merged.
- `inputs/frozen/` and `inputs/model/` contain packaged deterministic
  oracle/model snapshots used for byte-parity and frozen regression checks.
  Frozen fixture mirrors under `inputs/frozen/{lifetime,state}/tests/source/`
  are regenerated from the authoritative delta owners under
  `inputs/deltas/` by `scripts/sync_frozen_fixtures.py` (edit owners only;
  never hand-edit frozen mirrors). `scripts/internal/` vendors the
  deterministic Python oracles/explorer; there is no runtime read of any
  sibling scratch lane, private directory, or external path.
- No Blood VM/native test, build, QEMU/guest boot, stack measurement, security,
  performance, booted-OS, or release claim is made by this package's
  lightweight verification. The archived first gated attempt records only
  `published_host-check` PASS and `published_host-lint` FAIL (strict
  `unused_local` on an intentionally ID-reserving fixture binding) before
  VM/native; that archived first-attempt lint log (one warning, exit 1) is the
  preserved failure evidence. The archived second gated attempt records
  `published_host` 30/30 and `ready` 37/37 check/lint/VM/native PASS,
  `quota_release` check/lint PASS, then `quota_release-vm` FAIL 42/44 with two
  differential test assertion failures before `quota_release-native`. The
  third warm host-process attempt passed all 12 commands with `failed=0
  skipped=0 refused=0` on warm pinned Blood 0.0.23 (including post-fix
  `check`/`lint` clean logs); its exact result/logs are validated under
  `evidence/validated/attempt-3-warm-host-pass-snapshot-625188a0/` and are
  preserved host-process comparison evidence only, not booted/enforced OS
  evidence. Python model evidence is not Blood execution evidence.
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
snapshot/fixture identity).

- `inputs/` — packaged published-host deltas/fixtures, frozen parity snapshots,
  and model metadata.
- `fixtures/` — comparison manifest, expected outcomes, generated transcript
  and state expectations, and quota-owner overlay patch.
- `snapshot/MANIFEST.sha256` — clean snapshot identity over tracked published
  host inputs plus this package's `inputs/`, `fixtures/`, `scripts/`, and
  `tests/`.
- `pins.json` — generated input/compiler/oracle hashes.
- `scripts/` — deterministic oracle, snapshot generator/verifier, stager,
  result/log validator, deferred gated runner, lightweight verifier,
  frozen-fixture mirror generator, immutable first-/second-FAIL archivers, and
  transcript/state comparators/generators.
- `tests/test_mocked_gated.py` — synthetic mocked-compiler command/failure
  regressions (30/37/44, isolation, strict policy, refusals, timeouts, and
  warm-only execution safeguards); never real compiler execution or evidence.
- `tests/test_portability_regressions.py` — permanent isolated mutation
  regressions for exact identity pinning, closed result-log layout/elapsed
  bindings, symlinked gated/base refusal, child env/PWD containment, gate-like
  HOME portability with negative privacy controls, and executable-mode drift;
  never real compiler execution or evidence.
- `tests/test_complete_binding_regressions.py` — permanent isolated mutation
  regressions for the complete 111-identity binding chain from discovery
  through result validation, stale pins schema/identity/expected-test/policy
  and provenance/oracle-output refusal, and gated pre-run contract binding
  against pins or comparison manifest mutation; never real compiler execution
  or evidence.
- `tests/test_private_cache_regressions.py` — permanent isolated mutation
  regressions for private 0700 per-job `XDG_CACHE_HOME` binding, no explicit
  in-checkout cache env keys or unused cache directories, compiler external
  cache fallback refusal, per-command and post-command private-dir
  revalidation (including late-command `xdg`/`.bloodos/tmp` mutation refusal),
  and private base/symlink/ownership/containment helper invariants; never real
  compiler execution or evidence.
- `tests/test_fixture_owner_regressions.py` — static owner-fixture
  ID-reservation and strict-lint regressions: underscore-prefixed intentional
  `create_session` bindings and exact ID assertions, no unused non-underscore
  delta fixture locals, scanner negative control, unchanged strict lint
  allowances, frozen-mirror owner check, immutable first-/second-FAIL archive
  checks (canonical MANIFEST bytes, exactly-one-warning and failing-test/count
  controls), canonical dynamic host-identity privacy including split-literal
  detection; never real compiler execution or runtime evidence.
- `stage/` — generated clean isolated variant packages and deterministic
  staging manifest (generated by `scripts/verify_lightweight.py`).
- `evidence/` — generated static/model evidence from lightweight verification.
  `evidence/historical/gated-attempt-1-lint-fail/` and
  `evidence/historical/gated-attempt-2-quota-vm-fail/` are the immutable
  archived first and second gated FAILs with exact tested input identities.
  `evidence/validated/attempt-3-warm-host-pass-snapshot-625188a0/` holds the
  exact validated warm host-process PASS result, all 12 bounded logs, and
  summary, bound to tested snapshot `625188a0…`; live `evidence/gated/` is
  absent.

## Reproduce lightweight verification (no compiler execution)

From the checkout root:

```sh
python3 -B verification/sessions/bounded-storage/scripts/make_snapshot.py --check
python3 -B verification/sessions/bounded-storage/scripts/verify_snapshot.py
python3 -B verification/sessions/bounded-storage/scripts/sync_frozen_fixtures.py --check
python3 -B verification/sessions/bounded-storage/scripts/archive_first_failure.py --check
python3 -B verification/sessions/bounded-storage/scripts/archive_attempt2_failure.py --check
python3 -B verification/sessions/bounded-storage/scripts/verify_lightweight.py
python3 -B verification/sessions/bounded-storage/scripts/validate_results.py \
  --results verification/sessions/bounded-storage/evidence/validated/attempt-3-warm-host-pass-snapshot-625188a0/evidence/gated/results.json
```

The lightweight verifier checks clean self-contained snapshot identity and
tamper refusal (delta byte, manifest line, cross-variant fixture injection),
deterministic staging and delta patch application, exact 30/37/44 fixture
discovery with complete pinned identity sets/digest, complete pins/result
contract binding (schema, 111-identity digest, expected tests, policy mode,
provenance and pinned oracle outputs), private 0700 per-job XDG/cache binding
with per-command and post-command revalidation, frozen fixture mirror owner
parity, immutable first-/second-FAIL archive integrity, static unused-local/ID-
reservation fixture guard, policy isolation, non-vacuous test audit,
executable mode bits on the
direct-executable scripts,
account-based host-identity privacy without redirected-HOME false positives,
deterministic model oracle
rerun/parity, 21 lifetime transcript and 22 state-trace mutation refusals,
malformed/missing/stale/compiler-mismatch result refusal, cross-variant
evidence refusal, closed gated-log directory/symlink/elapsed validation,
bounded log capture/validation, and the explicit opt-in/unrun state.

Optional synthetic mocked-compiler and portability mutation regressions (no
real Blood execution; scratch is created under checkout `.bloodos/` and
removed):

```sh
python3 -B verification/sessions/bounded-storage/tests/test_mocked_gated.py
python3 -B verification/sessions/bounded-storage/tests/test_portability_regressions.py
python3 -B verification/sessions/bounded-storage/tests/test_complete_binding_regressions.py
python3 -B verification/sessions/bounded-storage/tests/test_private_cache_regressions.py
python3 -B verification/sessions/bounded-storage/tests/test_fixture_owner_regressions.py
```

## Validated warm host-first result and deferred rerun handoff

Only in an authorized serial heavy slot (future rerun; attempt 3 already
executed in an isolated exact copy):

```sh
python3 -B coordination/scripts/heavy_job.py preflight
python3 -B coordination/scripts/heavy_job.py run -- \
  python3 -B verification/sessions/bounded-storage/scripts/run_gated.py
```

`run_gated.py` refuses direct non-heavy invocation, reruns lightweight
verification, stages isolated variants from published host inputs plus packaged
deltas, and runs warm pinned Blood 0.0.23 `check`, `lint`, VM, and native tests
host-first with bounded logs. Private cache/XDG bindings are revalidated before
each command and again after the command loops before result acceptance.
Scratch is created under checkout
`.bloodos/tmp/` and removed on exit; logs/results are written only under this
package's `evidence/gated/` when the gated command actually executes. The
first attempt is archived immutably at
`evidence/historical/gated-attempt-1-lint-fail/` (check PASS, lint FAIL on
`unused_local`; VM/native not run), the second attempt is archived immutably at
`evidence/historical/gated-attempt-2-quota-vm-fail/` (published_host/ready
pass, quota_release check/lint pass, quota_release-vm 42/44 with two
differential test assertion failures, quota_release-native not run), and the
third warm host-process attempt PASS is integrated at
`evidence/validated/attempt-3-warm-host-pass-snapshot-625188a0/` (12/12 commands
exit 0, warm host-process only, no QEMU/guest/cold/hardware claim). Live
`evidence/gated/` remains absent. No QEMU/guest phase is included. Validate the
retained attempt-3 result with:

```sh
python3 -B verification/sessions/bounded-storage/scripts/validate_results.py \
  --results verification/sessions/bounded-storage/evidence/validated/attempt-3-warm-host-pass-snapshot-625188a0/evidence/gated/results.json
```
