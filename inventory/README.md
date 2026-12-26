# BloodOS Ubuntu inventory (initial reproducible baseline)

This directory is the initial machine-readable inventory and declared relation graph for
the Ubuntu target that BloodOS intends to be equivalent to. It covers package identity,
provenance, raw relation declarations, actionable candidate matches, and official edition
manifests. It does not yet model package contents, ABI/API interfaces, per-package
licenses, runtime behavior, or a solved install transaction. Structured gaps and root
causes are in [`GAPS.md`](GAPS.md); the machine-readable source of counts is
`dist/summary.json` and `dist/coverage.json` (see `dist/build.lock.json` for hashes).

## Exact supported target

| Field | Value |
|---|---|
| Distribution | Ubuntu |
| Release | **26.04.1 LTS (Resolute Raccoon)** |
| Version ID / codename | 26.04 / `resolute` |
| Architecture | **amd64** (x86_64; archive index includes `Architecture: amd64` and `all`) |
| Archive snapshot | **2026-12-26T07:15:00Z** (`20261226T071500Z`) |
| Suites | `resolute`, `resolute-updates`, `resolute-security`, `resolute-backports` |
| Components | `main`, `restricted`, `universe`, `multiverse` |
| Primary archive host | `https://snapshot.ubuntu.com/ubuntu/20261226T071500Z` |
| Image manifests host | `https://releases.ubuntu.com/26.04` |
| Amd64 host used | Ubuntu 26.04.1 LTS (Resolute Raccoon), kernel arch x86_64 |

Point-release evidence: the signed archive `Release`/`InRelease` headers establish Ubuntu
26.04 / codename `resolute`; the signed CD `SHA256SUMS` lists `ubuntu-26.04.1-*.iso`
image names; the official (not individually signed) 26.04.1 amd64 desktop, live-server,
and WSL manifests show the point release and package set. The archive package indexes are
pinned to a signed snapshot after the 2026-12-26 05:38Z updates/security publication.

## What is authenticated and stored

`inventory/primary/` contains **39,879,633 bytes** of primary inputs in 48 files, frozen
in [`sources.lock.json`](sources.lock.json) with SHA-256, byte size, and source reference.
The lock carries pinned fetch URLs for **47 files**; the keyring entry has no URL and is
identified by its host source path in [`PROVENANCE.md`](PROVENANCE.md).

- Archive files: **4 suites × (InRelease + Release + 4 components × (Packages.xz + Sources.xz)) = 40 archive files**.
  `InRelease`/`Release` are signed; `Packages.xz`/`Sources.xz` are **not individually
  signed** — they are Release-checksum-authenticated because their SHA-256 and byte size
  are covered by the signed `Release` body.
- Ubuntu archive signing keyring (`ubuntu-keyring` package, key fingerprint
  `F6ECB3762474EDA9D21B7022871920D1991BC93C`).
- `SHA256SUMS` + detached `SHA256SUMS.gpg` (CD image key
  `843938DF228D22F7B3742BC0D94AA3F0EFE21092`).
- Official 26.04.1 amd64 manifests: desktop, live-server, WSL; desktop/live-server ISO
  `.list` files.

Authentication chain:

1. `gpgv` verifies each suite `InRelease` against the pinned Ubuntu archive keyring; its
   signed body must match the `Release` file.
2. Every `Packages.xz`/`Sources.xz` SHA-256 and byte count is verified against the signed
   `Release` checksum section.
3. `gpgv` verifies `SHA256SUMS.gpg` over `SHA256SUMS` (covers the ISO images, not the
   `.manifest`/`.list` side files).
4. The five `.manifest`/`.list` side files are **not individually signed**; they are
   HTTPS-retrieved and frozen only by `sources.lock.json` SHA-256. Their package names are
   cross-checked against the signed archive indexes.

### Trust boundary

- **Input scope is fixed, not lock-supplied**: both default verification
  (`fetch_primary.verify_release_chain`, `fetch_primary.py` default/`--download`, and
  `build_inventory.build`) and explicit external verification
  (`verify_external_trust.py`) call `validate_baseline_scope` against fixed constants:
  exact target 26.04.1 amd64, four suites, four components, `binary-amd64/Packages.xz` +
  `source/Sources.xz`, and exact 48 file/media path bindings (including the five
  unsigned manifest/list side files). Programmatic `fetch_primary.bootstrap(lock)`
  preflights the same fixed scope before any keyring copy, directory creation, network
  download, or lock write; `make_spec()` carries the fixed expected bindings so valid
  bootstrap seeds still pass and work offline. A lock missing a suite/index,
  duplicating or substituting entries/bindings, or adding unexpected paths is rejected
  before success or writes/downloads. Recorded bindings/evidence:
  `trust/scope-evidence.json`; regression tests: `ScopeEnforcementTests` in
  `tests/test_inventory.py`.
- Archive metadata (`InRelease`, signed `Release` body, and indexes checked against its
  checksums) and the detached CD checksum signature are cryptographically authenticated.
  `SHA256SUMS.gpg` is itself hash-locked by the repo-local lock, then verified over
  `SHA256SUMS` with the pinned CD key.
- The five manifest/list side files have **no cryptographic signature**; an attacker who
  can replace both the files and the repo-local unsigned lock would not be caught by the
  signature chain. See `G-TRUST-01` in `dist/coverage.json` and `PROVENANCE.md`.
- The keyring is copied from the host package and hash-locked inside this repository;
  the expected fingerprints are hardcoded constants for the default offline flow. A repo
  lock hash is not a signature. External-anchor verification is provided separately by
  `scripts/verify_external_trust.py` against the independently OS-provisioned
  `ubuntu-keyring` package with explicit provenance in `trust/external-anchor.json`
  (dpkg status/version, package file list/md5sums, active/removed key identities,
  keyring byte equality, direct gpgv signatures, fail-closed missing/mismatch tests).
  Trust assumptions and limits remain explicit: the host dpkg package/database is
  assumed intact and is not cryptographically signed; host gpg/gpgv are assumed;
  removed-key checking uses the packaged removed-key file only with no network
  keyserver/expiry check; the five manifest/list side files remain unsigned and
  lock-only. The default offline `fetch_primary.py`/build path still uses the
  repo-local keyring/lock, so `G-TRUST-01`'s default-flow sentinel stays unchanged;
  external verification is a separate offline command.

## Reproduce

All commands are offline over the stored primary files except `--download` (and only
downloads files missing from the pinned URLs). No packages were installed and no system
files were changed. The pipeline only uses Python 3 stdlib plus host `gpgv`.

```sh
# 1. Verify signatures, signed checksums and lock hashes of raw inputs.
python3 inventory/scripts/fetch_primary.py
# Optional if raw files are absent: fetch missing pinned files, then verify.
python3 inventory/scripts/fetch_primary.py --download

# 2. Deterministically rebuild all machine-readable outputs and build.lock.json.
python3 inventory/scripts/build_inventory.py

# 3. Verify integrity, graph semantics, fault injection, and byte-determinism.
python3 -m unittest discover -s inventory/tests -v

# 4. Separate external trust-anchor verification against OS-provisioned Ubuntu keyring
# (offline; fails closed if ubuntu-keyring package/keyring/provenance is missing/mismatched).
python3 -B inventory/scripts/verify_external_trust.py
```

`verify_external_trust.py` uses only local files from the host's installed
`ubuntu-keyring` package and the repository; its provenance is
`inventory/trust/external-anchor.json`. It does not perform network keyserver queries
and does not replace the default offline verification path or alter existing output
schemas/evidence.

To deliberately move the pinned snapshot, update the constants in
`scripts/fetch_primary.py` and run `--bootstrap` (it re-authenticates all downloads before
writing a new lock). Do not use `--bootstrap` for ordinary verification.

## Machine-readable outputs (`inventory/dist/`)

`dist/build.lock.json` records SHA-256, byte size and record count for every output.
Gzip streams are written with fixed `mtime=0`; records and JSON keys are sorted.
Package node identifiers are stable tuple strings: binary `<package>|<version>|<architecture>`
(`amd64` or `all`), source `<package>|<version>`.

| File | Records | What it contains |
|---|---:|---|
| `inventory.jsonl.gz` | 90,877 | Unique binary package versions: complete original `fields`, normalized core metadata, merged origins, per-origin field overrides, parsed `provides`, source reference. IDs unchanged. |
| `source_inventory.jsonl.gz` | 41,489 | Unique source package versions: origins, binaries, source file hashes, Build-Depends* raw fields, complete raw fields. IDs unchanged. |
| `relations.jsonl.gz` | 520,566 | **Raw declarations only**: every parsed clause from all eight relation fields, raw text, parsed alternatives (name, constraint, qualifier, restrictions), kind/group. Includes self-targeting and out-of-scope declarations; no match interpretation. |
| `relation_matches.jsonl.gz` | 520,566 | **Actionable resolution per clause**: status (`matched`, `active_unmatched`, `inactive_out_of_scope`, `ignored_self_target_only`), active/inactive alternatives, actionable candidate IDs, ignored self candidates, reasons. |
| `unresolved_relations.jsonl.gz` | 4,970 | Active-unmatched positive dependency/optional clauses only (no inactive out-of-scope alternatives, no negative relations). |
| `inactive_relations.jsonl.gz` | 118 | Clauses with no active in-scope alternative (102 `recommends` + 16 `conflicts`). |
| `relation_edges.jsonl.gz` | 703,474 | All actionable edges across all 8 relation kinds; excludes self-target candidates for `Conflicts`/`Breaks`/`Replaces`; retains kind and group. |
| `dependency_edges.jsonl.gz` | 678,619 | Positive dependency edges only: `Depends`/`Pre-Depends` (561,734) + `Recommends`/`Suggests`/`Enhances` (116,885). Conflicts/Breaks/Replaces are not counted here. |
| `parse_errors.jsonl.gz` | 0 | Unparseable relation terms. |
| `edition_manifests.jsonl.gz` | 3,101 | Manifest entries separating `deb` packages and `snap:` entries; snaps preserve distinct `channel`, `revision`, `version: null`; deb match status vs inventory nodes. |
| `edition_file_lists.jsonl.gz` | 1,785 | Paths from desktop/live-server ISO `.list` files (live-image root files, not installed rootfs package files). |
| `summary.json` | 1 | Target, lock hash, counts, relation stats by kind/group, self-target anomaly counts, active/inactive unresolved split, edition stats, unique field counts, output hashes. |
| `coverage.json` | 1 | Machine-readable license/interface/functionality coverage metrics and structured gaps with root causes/closure. |
| `build.lock.json` | 1 | Input lock hash and all output hashes/sizes/record counts. |

## Corrected baseline semantics (pointer to `dist/summary.json`)

All counts below are generated facts and are recorded under `counts`,
`relation_stats_by_kind`, `relation_stats_by_group`, `self_target_declarations`,
`active_unmatched_positive_by_kind`, `inactive_out_of_scope_by_kind`,
`field_presence_unique_package_versions`, and `editions` in `dist/summary.json`.

- Package universe unchanged: 100,407 raw binary entries → **90,877 unique binary
  versions** (82,107 names), 41,979 raw source entries → **41,489 unique source
  versions**; package IDs stable.
- Relation semantics split:
  - **520,566 raw clauses** preserved in `relations.jsonl.gz`.
  - **4,537 self-target candidates ignored** for negative relations (`Conflicts` 1,558,
    `Replaces` 2,815, `Breaks` 164; 65 direct same-name, 4,472 via own `Provides`),
    following Debian Policy 7.3/7.4 special exception for declaring conflict/break with
    one's own package name or provided virtual package. 2,202 clauses were matched solely
    by self and are labelled `ignored_self_target_only`, not actionable matches. Raw
    declarations remain, and the archive anomaly is surfaced in summary/coverage.
  - **703,474 actionable relation edges** total = **678,619 positive dependency edges**
    (561,734 hard + 116,885 optional) + **24,855 conflict/replacement edges**
    (`Conflicts` 11,495, `Breaks` 439, `Replaces` 12,921).
  - `edges_via_provides`: 137,314 total = 121,352 positive + 15,962
    conflict/replacement.
  - **4,970 active-unmatched positive clauses** (hard 157; optional 4,813: recommends
    527, suggests 4,060, enhances 226) in `unresolved_relations.jsonl.gz`.
  - **118 inactive out-of-scope clauses** total (102 positive `recommends`, notably
    `:i386` alternatives; plus 16 `conflicts`) in `inactive_relations.jsonl.gz`.
- Metadata field counts are **unique package versions**, not raw index-line occurrences
  (e.g. `Commands` 41, `Modaliases` 31, `Build-Ids` 127, `Task` 7,032,
  `Description-md5` 90,877). The raw `Description-md5` occurrence count across raw
  entries is 100,407; it is not used as a unique-package claim.
- Edition manifests: desktop 1,829 entries = 1,814 deb + 15 snaps; live-server 728 =
  724 deb + 4 snaps; WSL 544 deb. All 19 snap rows preserve name, `channel`, and
  `revision` separately (`version: null`). Archive snapshot vs frozen manifest version
  drift: desktop 263, live-server 88, WSL 77; zero manifest deb package names absent.
- **0 binary/source packages carry a machine-readable license field**.

## Ownership, licenses, temporary tooling

See [`PROVENANCE.md`](PROVENANCE.md) for source hashes/table, trust-boundary caveat,
licenses of stored/generated/host-used materials, absence of a project license
declaration, and removal of temporary host scratch/tooling.
