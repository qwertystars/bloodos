# Scoped verdict: fixed baseline scope and preflight recheck

Date: 2026-12-26. Scope: independent local-fixture recheck of the fixed baseline input scope, the original omitted-suite reproducer, default/explicit/build entry points, and preflight ordering before downloads/writes. No cryptanalysis, network downloads, system changes, commits, or delegation were used. Prior evidence (`REPORT.md`, `test-run.log`, `RECHECK.md`, `EXTERNAL_TRUST.md`, and prior `recheck-external-trust-*.json/log`) is preserved unchanged.

## Verdict

The original omitted-suite reproducer is **fixed and closed** across the default, explicit external-anchor, and build entry points. All three entry points independently enforce the exact fixed 26.04.1 amd64 baseline (4 suites, 4 components, 2 index types, 48 expected file/media bindings, 32 archive indexes, 40 archive files, 5 unsigned side files) from `fetch_primary.py` constants/`planned_entries()`, not from lock-supplied lists. The valid fixture passes all three; every tested scope/binding/path/JSON-key mutation is rejected before writes or success.

There is one **residual ordering gap** outside the three fixed-scope entry points: the programmatic `fetch_primary.bootstrap(lock)` function attempts missing-file downloads before its final `validate_baseline_scope(lock)` call (CLI `--bootstrap` always constructs fixed `make_spec()` and ignores any existing lock, so this is not a tampered-lock vector through the documented CLI). Details below.

## Original omitted-suite reproducer

The prior `EXTERNAL_TRUST.md`/`recheck-external-trust-checks.json` recorded that the regenerated lock omitting `resolute-backports` was accepted (`status: verified`, 3 suites/24 indexes/48 files, or 3/24/38 when backports files were also dropped). Re-running both exact mutations in a copied fixture now rejects in default, explicit, and build entry points:

| Shadow lock mutation | Default `fetch_primary.py` | Explicit `verify_external_trust.py` | Build `build_inventory.py` (verify true/false) |
|---|---|---|---|
| Remove `resolute-backports` from `suites`, retain all files | Rejected: `lock suite scope mismatch` | Rejected: `lock suite scope mismatch` | Rejected before writes; out dir empty/absent |
| Remove `resolute-backports` from `suites` and remove its file entries | Rejected: `lock suite scope mismatch` | Rejected: `lock suite scope mismatch` | Rejected before writes; out dir empty/absent |

All result in `verification/inventory/recheck-scope-lock-checks.json` (`invalid_mutations.omit_backports_suite_keep_files`, `omit_backports_suite_and_files`); return codes are 1 for default/build and 2 for explicit (CLI failure), with no fixture tree writes (`no_tree_writes: true`).

## Fixed baseline coverage by entry point

Evidence: `recheck-scope-lock-checks.json` (`scope_evidence`, `fixture_valid`, `invalid_mutations`), `recheck-scope-default-fetch.log`, `recheck-scope-explicit.log`, `recheck-scope-tests.log`.

- **Baseline constants/evidence:** independent reconstruction of `planned_entries()` gives 48 entries: 40 archive files (4 suites × 8 indexes + 4 InRelease + 4 Release) plus 7 CD files plus 1 keyring; 32 archive indexes; 5 unsigned manifest/list side files. `trust/scope-evidence.json` matches independently for suites/components/indexes/media paths/expected entries and counts. It is descriptive repo metadata (not read by enforcement); enforcement is in `fetch_primary.validate_baseline_scope`.
- **Default:** valid copied fixture CLI verifies 4 suites, 32 indexes, 48 files (`status: verified`). Real repo default CLI passes (`recheck-scope-default-fetch.log`).
- **Explicit external anchor:** valid copied fixture CLI verifies 4 InRelease, 32 indexes, 48 files, 5 unsigned side files (`status: verified`); real repo explicit CLI passes (`recheck-scope-explicit.log`).
- **Build:** valid copied fixture CLI builds all 13 outputs and its `build.lock.json` is byte-identical to the pinned repo `inventory/dist/build.lock.json`; return 0. Real inventory tests also pass (33 tests, `recheck-scope-tests.log`).
- **Scope coverage mutations rejected by all three entry points (and build with `--skip-signature-check`):** omitting backports suite (with/without files), omitting source index dict, substituting binary-amd64v3 index path, dropping expected file entry, unexpected extra path, duplicate component, substituted suite binding, incomplete side-file list, wrong target architecture, duplicate JSON object key. Each got the expected error regex, return code nonzero/2, and no files written or output files created.

## Preflight ordering before downloads/writes (local fixtures only)

Evidence: `recheck-scope-lock-checks.json` (`preflight`).

- **`fetch_primary.main` default and `--download`:** lock is loaded and `validate_baseline_scope` runs before the download loop. Local fixture with tampered omitted-suite lock, a deliberately missing side file, `--download`, and `urllib.request.urlopen` replaced by a denying recorder: result was `RuntimeError: lock suite scope mismatch...`, `urlopen_calls: []`, missing manifest not created, fixture tree unchanged. Same result with all files present.
- **`build_inventory.build` (verify true and false):** lock load/scope validation occurs before signature chain verification and before `out_dir.mkdir`/output writes. Local fixture with tampered lock, pre-created empty `out` dir, and nonexistent `out2`: both `--out-dir out` and `--skip-signature-check --out-dir out2` failed on scope; `out` remained empty and `out2` absent; fixture tree unchanged.
- **`verify_external_trust.verify_external_trust`:** provenance JSON is loaded (read-only) first, then lock load/scope validation before external keyring/dpkg/gpgv checks. Fixture with tampered lock plus `--keyring /nonexistent`: returned scope mismatch error (`lock suite scope mismatch`), did **not** report missing external keyring; no writes.
- **Residual ordering gap — `fetch_primary.bootstrap(lock)`:** local fixture with a missing manifest and a valid copied lock: programmatic `bootstrap(lock)` did not check its own scope before attempting download; it printed `fetch https://releases.ubuntu.com/26.04/...manifest` and called the intercepted `urlopen` before its final `validate_baseline_scope` (`validate_called_before_download: false`, error `AssertionError: network attempted`). CLI `--bootstrap` does `lock = make_spec()` from fixed constants and does not read an existing lock, so a tampered repo lock cannot redirect the CLI bootstrap download; however programmatic callers passing an untrusted `lock` are not preflighted. Recommendation (inventory lane, not changed here): call `validate_baseline_scope(lock)` at the start of `bootstrap()` before keyring copy/download.

## Separated trust limits (unchanged by scope fix)

### Unsigned metadata boundary (`G-MANIFEST-01` remains open)

- `sources.lock.json` remains an unsigned repo-local SHA-256 byte lock; `trust/scope-evidence.json` and `trust/external-anchor.json` are repo metadata/provenance pins, not cryptographically signed roots. The fixed constants enforce scope independently of lock-supplied scope lists, but do not authenticate lock-supplied hashes or side-file content.
- Five `.manifest`/`.list` side files remain unsigned and lock-only. Prior `recheck-external-trust-checks.json#/manifest_boundary` still applies: tampering a manifest is rejected without lock change, but accepted by explicit and default verification if the unsigned lock hash is forged; explicit output correctly labels them `unsigned_lock_only_side_files` and `repo_lock_is_cryptographic_signature: false`.

### Host provenance boundary (`G-TRUST-01` / `RC-INV-08` remain open)

- Explicit external verification still trusts the host OS `ubuntu-keyring` package and `/var/lib/dpkg/status`/package-owned `.list`/`.md5sums` as an unsigned OS-provisioned anchor; host `gpg`/`gpgv` are trusted; no network keyserver/expiry refresh beyond overlap with packaged `ubuntu-archive-removed-keys.gpg`. It is not a cryptographically signed offline root.
- Default offline flow still uses the repo-local keyring/lock and hardcoded fingerprints; `coverage.json G-TRUST-01.external_trust_source_verified_in_suite` remains `false`.

## Tests and downstream

- `recheck-scope-tests.log`: inventory **33 tests OK** (96.605s), including 7 `ScopeEnforcementTests`.
- `recheck-scope-downstream.log`: coordination validation OK; coordination **37 tests OK**; architecture **38/38 checks**; compatibility **27 tests OK**. No downstream test breakage.

Evidence files: `recheck-scope-lock-checks.json`, `recheck-scope-tests.log`, `recheck-scope-default-fetch.log`, `recheck-scope-explicit.log`, `recheck-scope-downstream.log`. No files under `inventory/` were modified; no `__pycache__` or scratch artifacts remain.
