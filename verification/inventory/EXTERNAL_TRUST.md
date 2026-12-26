# Explicit external trust-anchor verification check

Date: 2026-12-26. Scope: independent verification of the new `inventory/scripts/verify_external_trust.py`, `inventory/trust/external-anchor.json`, its tests/documentation, and the boundary between default and explicit verification. No cryptanalysis, system changes, commits, or delegation were performed. Historical inventory evidence (`REPORT.md`, `test-run.log`, `RECHECK.md`, prior recheck logs) is preserved unchanged; new evidence is in this directory.

## Verdict

The explicit external-anchor command works on the real pinned host inputs, uses established tools (`gpgv`, `gpg`, `dpkg`/`dpkg-query`), makes no network calls, fails closed for missing/mismatched anchor or signature inputs, and correctly distinguishes the default repo-local flow from explicit OS-package-anchored verification. Unrelated package updates do not break the dpkg provenance pins; changes to the pinned `ubuntu-keyring` package provenance do.

Two **residual trust-boundary limitations** remain (not regressions, and mostly documented):

1. The external anchor trusts the host dpkg database/package files as an unsigned OS-provisioned anchor; it is not a cryptographically signed offline root. `G-TRUST-01` remains open and the default flow sentinel stays false.
2. The explicit script still takes the suite/file scope from the unsigned repo-local `sources.lock.json`. A shadow test removing `resolute-backports` from the lock's suite list (or also dropping its file entries) still returns `"status": "verified"` with 3 suites / 24 indexes (or 38 files), rather than enforcing the expected 4 suites / 48 files. The five unsigned manifest/list side files are correctly documented as lock-only: a tampered manifest is rejected when the lock is unchanged, but is accepted by both explicit and default verification if the unsigned lock hash is also forged; the explicit result still lists those files in `locks_vs_signatures.unsigned_lock_only_side_files` and reports `repo_lock_is_cryptographic_signature: false`.

## Real pinned inputs and established tools

Evidence: `recheck-external-trust-default.log`, `recheck-external-trust-default-fetch.log`, `recheck-external-trust-checks.json` (`real_inputs`, `explicit_base`).

- Host package: `ubuntu-keyring 2023.11.28.1build1` (`Architecture: all`, `Status: install ok installed`), matching `external-anchor.json`; `dpkg-query` output matches exactly and `dpkg --verify ubuntu-keyring` exits 0.
- Pinned files match the anchor: `/usr/share/keyrings/ubuntu-archive-keyring.gpg` (3,607 bytes, md5 `8132968e…`, sha256 `80a36b0a…`), `ubuntu-archive-removed-keys.gpg` (1,227 bytes, sha256 `5b3e3196…`), `/var/lib/dpkg/info/ubuntu-keyring.md5sums` (sha256 `1e924557…`), and `ubuntu-keyring.list` (sha256 `fecf8e12…`).
- Direct `gpgv --keyring /usr/share/keyrings/ubuntu-archive-keyring.gpg` verifies all four `InRelease` files with archive key `F6ECB3…BC93C` and `SHA256SUMS.gpg` over `SHA256SUMS` with CD key `843938…E21092` (independent of the script).
- `python3 -B inventory/scripts/verify_external_trust.py` returns `status: verified`: 4 archive InRelease signatures, CD detached signature, 32 indexes and 48 files checked; archive/removed key identities match the anchor; repository keyring is byte-identical to the host keyring and the lock keyring entry matches. `fetch_primary.py` default verification separately reports 48 files verified.

## Portability of dpkg provenance pins across unrelated package updates

Evidence: `recheck-external-trust-checks.json` (`portability`). Targeted shadow checks used real host files with temporary copies of `/var/lib/dpkg/status`:

| Simulated change | Result |
|---|---|
| Unrelated fake package stanza prepended before `ubuntu-keyring` | Pass (`verified`) |
| Unrelated fake package stanza appended after `ubuntu-keyring` | Pass (`verified`) |
| Existing unrelated package's `Version` changed | Pass (`verified`) |
| `ubuntu-keyring` stanza moved to end/reordered | Pass (`verified`) |
| `ubuntu-keyring` `Version` changed in status | Rejected: dpkg package Version mismatch |
| `ubuntu-keyring` `Status` changed in status | Rejected: dpkg package Status mismatch |
| `/var/lib/dpkg/info/ubuntu-keyring.md5sums` altered | Rejected: sha256 mismatch with anchor |
| `/var/lib/dpkg/info/ubuntu-keyring.list` altered | Rejected: sha256 mismatch with anchor |

The anchor does **not** pin a hash of `/var/lib/dpkg/status`; it parses the package stanza, so unrelated package updates/status rewrites are portable. It does pin `ubuntu-keyring`-owned file hashes and version/status/architecture, so an `ubuntu-keyring` update or local change to those files fails closed until `trust/external-anchor.json` is deliberately updated (consistent with `remaining_limits` and PROVENANCE). Cross-host portability therefore relies on provisioning the same package version/provenance, as documented.

## Default vs explicit verification and fail-closed behavior

Evidence: `recheck-external-trust-default-fetch.log`, `recheck-external-trust-checks.json` (`offline`, `default_boundary`, `fail_closed`, `cli_fail_closed`).

- Default `fetch_primary.py`/build scripts do not import/call `verify_external_trust.py`; default chain still verifies with the repo-local keyring/lock (4 InRelease, 32 indexes, 48 files).
- `coverage.json` `G-TRUST-01.observed.external_trust_source_verified_in_suite` remains `false`; README/PROVENANCE/GAPS correctly state that the default flow still uses the repo-local keyring/lock and external verification is a separate offline command.
- With network access monkeypatched to raise in-process, `verify_external_trust.verify_external_trust()` still succeeds with zero network attempts; the script only uses local files plus `gpg`/`gpgv` subprocesses.
- Missing external keyring via CLI exits 2, prints `external trust verification failed` to stderr, and emits no `status: verified` stdout.
- A valid but substituted keyring (the package removed-key keyring) is rejected by keyring size/hash mismatch; replacing the repo keyring in a shadow inventory is rejected as repository keyring substitution; an altered `ubuntu-keyring` version/status/md5sums/file-list is rejected.
- Tampering an `InRelease` signed body or `SHA256SUMS` while forging its hash in the shadow lock is rejected by direct external-keyring `gpgv` (`BAD signature` verification failure).

## Unsigned manifest/list boundary

Evidence: `recheck-external-trust-checks.json` (`manifest_boundary`, `explicit_base.unsigned_side_files`).

- Tampering `ubuntu-26.04.1-desktop-amd64.manifest` without updating the lock is rejected (`sha256 mismatch for primary/cdimage/ubuntu-26.04.1-desktop-amd64.manifest`).
- Forging the manifest hash/size in the unsigned shadow `sources.lock.json` makes both default `verify_release_chain` and explicit `verify_external_trust` accept the tampered manifest (`status: verified`). In the explicit result, the five manifest/list files remain listed as `unsigned_lock_only_side_files`, `repo_lock_is_cryptographic_signature` is `false`, and `remaining_limits`/`G-MANIFEST-01` state they are lock-only. This confirms the documented boundary rather than signed manifest coverage; the side files are neither in signed `SHA256SUMS` nor individually signed.

## Tests

`PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s inventory/tests -v`: **25 tests, OK** (92.429s), including the five `ExternalTrustAnchorTests`: real external anchor/lock distinction, valid-keyring substitution/missing/mismatched fail-closed tests, CLI missing-file test, and docs/sentinel preservation test. The test run used temporary scratch directories outside the repository and left no `__pycache__`. This supersedes the earlier `RECHECK.md` note that the external-anchor substitution test was still required/absent; `RECHECK.md` is preserved as historical evidence.

## Downstream impact

No downstream breakage: `coordination/scripts/validate.py` passes; coordination tests **32 tests OK**; `architecture/check_references.py` **38/38 checks passed**; compatibility tests **27 tests OK**. All logs are in `recheck-external-trust-downstream.log`. `G-TRUST-01` / `RC-INV-08` remain the explicitly open residual caveat (host dpkg/database anchor is not a cryptographically signed offline root; default flow and unsigned side files retain their documented boundaries).

Evidence files: `recheck-external-trust-default.log`, `recheck-external-trust-default-fetch.log`, `recheck-external-trust-checks.json`, `recheck-external-trust-tests.log`, `recheck-external-trust-gpgv-dpkg.log`, `recheck-external-trust-downstream.log`.
