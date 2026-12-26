# Programmatic bootstrap ordering closure recheck

Date: 2026-12-26. Scope: independent scratch-fixture rerun of the prior programmatic `fetch_primary.bootstrap(lock)` ordering counterexample and the valid `make_spec()` seed offline path. Historical evidence (`SCOPE_VERDICT.md`, `recheck-scope-lock-checks.json`, `EXTERNAL_TRUST.md`, `RECHECK.md`, `REPORT.md`) is preserved unchanged. Only `verification/inventory/` was written; no git writes, system changes, or delegation.

## Verdict

**Closed.** The prior residual ordering gap in `SCOPE_VERDICT.md` is fixed. `fetch_primary.bootstrap(lock)` now calls `validate_baseline_scope(lock)` at entry, before any keyring directory/copy, network download, or lock write. Invalid-scope inputs are rejected before network/writes. The valid `make_spec()` seed (48 fixed bindings) passes scope validation and `bootstrap(make_spec())` succeeds offline with all files present, no network calls, no writes, and returns a lock equal to the pinned `inventory/sources.lock.json`.

Evidence: `verification/inventory/recheck-bootstrap-checks.json`, `recheck-bootstrap-tests.log`, `recheck-bootstrap-architecture.log`, `recheck-bootstrap-coordination-tests.log`.

## Original programmatic counterexample rerun (scratch fixtures)

Fixture: copied `inventory/scripts/fetch_primary.py`, symlink mirror of `inventory/primary` with targeted files removed, copied lock; loaded fixture module so its `INVENTORY` is the fixture; `urllib.request.urlopen` replaced by a denying recorder; `validate_baseline_scope` wrapped to record call order.

| Case | Result |
|---|---|
| Invalid scope: missing `resolute-backports` suite + missing keyring + missing WSL manifest | Rejected `RuntimeError: lock suite scope mismatch...`; events `['validate_scope']`; `urlopen_calls: []`; no writes; keyring and missing manifest remain absent |
| Invalid scope: substituted `target.cdimage_url = https://attacker.invalid/ubuntu` + missing keyring + missing WSL manifest | Rejected `RuntimeError: lock target cdimage_url mismatch...`; events `['validate_scope']`; `urlopen_calls: []`; no writes; keyring and missing manifest remain absent |
| Original valid-lock + missing-manifest case (scope valid) | Events now `['validate_scope', 'urlopen']`; `validate_before_urlopen_attempt: true`; download is attempted only after valid scope preflight (expected fetch for a missing file), denied by mock; no writes; missing manifest not created |

The old failure mode (download attempt before any scope check) is no longer observed; the prior `SCOPE_VERDICT.md` statement that `validate_called_before_download: false` is historical and preserved there.

## Valid seed offline in scratch

- `make_spec()` now contains 48 fixed expected file bindings and passes `validate_baseline_scope` (`make_spec_file_count: 48`, `make_spec_passes_scope: true`).
- In-process fixture with all real primary files present via symlink mirror, network denied: `bootstrap(make_spec())` raises no error, `events: ['validate_scope', 'validate_scope', ...]`, `urlopen_calls: []`, tree unchanged (`no_writes_tree_unchanged: true`), rebuilt lock passes scope validation, has 48 files all with SHA-256 and byte sizes, and equals the pinned `sources.lock.json` (`rebuilt_equals_pinned_sources_lock: true`).
- CLI fixture `python3 -B <fixture>/scripts/fetch_primary.py --bootstrap` from a valid seed-shaped lock (48 bindings, no hashes): exit 0, stdout `wrote sources.lock.json with 48 files`, no fetch lines, only `sources.lock.json` changed, written lock is byte-identical to the pinned repo lock and passes scope validation.

## Tests and downstream

- `recheck-bootstrap-tests.log`: inventory **35 tests OK** (105.743s), including `test_bootstrap_rejects_invalid_scope_before_network_or_writes` and `test_valid_make_spec_bootstrap_works_offline_without_writes_or_network`; `trust/scope-evidence.json` records `tests_run: 35`.
- `recheck-bootstrap-architecture.log`: architecture checker 38/38 checks passed.
- Coordination validator passes. Coordination tests currently have **5 failures entirely outside inventory** (`test_compatibility_verification_findings_indexed`, `test_memory_and_recovery_findings_scope`, and three orchestration evidence freshness/snapshot/version assertions); log preserved in `recheck-bootstrap-coordination-tests.log`. No inventory/bootstrap test fails. Coordination `RC-INV-09` remains `open` in `coordination/root-causes.json` pending owning-lane update to cite this closure evidence.
- Existing unsigned metadata (`G-MANIFEST-01`) and host provenance (`G-TRUST-01`/`RC-INV-08`) limits are unchanged and remain tracked separately.
- No files under `inventory/` were modified; no `__pycache__` remains under `inventory/` or `verification/inventory/`, and scratch fixture directories were removed.
