# Independent verification of `inventory/`

Scope: read-only verification of `inventory/`; the only writes are in this `verification/inventory/` directory. No system changes, commits, or delegation were performed.

## Verification outcome

The inventory is substantially reproducible and authentic for the signed archive inputs. The 14-test suite passes (`14 tests in 53.331s`), including the byte-for-byte full rebuild. I found several concrete semantic and documentation defects, listed below; they do not invalidate the signed archive metadata, but they make some counts and labels misleading.

### Independently confirmed

- **Release identity:** `/etc/os-release` reports Ubuntu 26.04.1 LTS (Resolute Raccoon), version `26.04`, codename `resolute`, host kernel `7.0.0-48-generic x86_64`. The signed archive `Release`/`InRelease` headers say `Version: 26.04` / `Codename: resolute`; the point release `26.04.1` is also evidenced by the signed `SHA256SUMS` listing `ubuntu-26.04.1-*.iso` image names and by the live `releases.ubuntu.com/26.04` listing. Snapshot URLs return the same stored `InRelease`/`Release` bytes over the network.
- **Input lock:** `sources.lock.json` SHA-256 is `a12e7d18a6f69a2c94a6774830657f912fc371077294a5441749ba43238916d0`; it lists 48 files totaling 39,879,633 bytes (16 binary indexes, 16 source indexes, 4 InRelease, 4 Release, 7 CD files, 1 keyring). All stored hashes/sizes match the lock.
- **Signatures and checksums:** `gpgv` verifies all four `InRelease` files with Ubuntu Archive Automatic Signing Key (2018), fingerprint `F6ECB3762474EDA9D21B7022871920D1991BC93C`; the signed bodies equal the stored `Release` files, whose SHA-256/size sections match all 16 binary and 16 source indexes. `SHA256SUMS.gpg` verifies over `SHA256SUMS` with Ubuntu CD Image Automatic Signing Key (2012), fingerprint `843938DF228D22F7B3742BC0D94AA3F0EFE21092`. Both key fingerprints were independently corroborated from `keyserver.ubuntu.com`; the stored keyring matches the host `/usr/share/keyrings/ubuntu-archive-keyring.gpg` (sha256 `80a36b0a...`, `ubuntu-keyring 2023.11.28.1build1`, also the archive's package version), and neither key is in `ubuntu-archive-removed-keys.gpg`.
- **Unsigned manifests:** Confirmed `SHA256SUMS` covers `.iso`/`.wsl` image names only, not the five `.manifest`/`.list` side files. `SHA256SUMS` itself is authenticated by `SHA256SUMS.gpg`; the five manifest/list side files are not covered by that signature and are only HTTPS-retrieved plus hash-locked in the repo-local unsigned lock. Their live `releases.ubuntu.com/26.04` bytes match the stored hashes.
- **Independent raw counts:** From the raw `Packages.xz`/`Sources.xz` indexes: 100,407 raw binary entries -> 90,877 unique `(Package, Version, Architecture)` (9,530 duplicates; 82,107 names; 51,686 amd64 + 39,191 all); 41,979 raw source entries -> 41,489 unique (490 duplicates; 40,414 names); 520,566 raw declared clauses across the eight relation fields; 4,538 binary versions have no matching source version and all have a source name present at another version; 45 pockets have multiple versions; 69 binary / 3 source same-version duplicate conflicts; 0 license fields; 15,130 unique binary versions missing Homepage; 0 missing Description/SHA-256.
- **Version semantics:** `build_inventory.debian_version_compare` agreed with `dpkg --compare-versions` on 1,620 sampled/adversarial version pairs (0 mismatches).
- **Manifests/file lists:** Raw manifest counts match (desktop 1,829 = 1,814 deb + 15 snaps; live-server 728 = 724 + 4; WSL 544), list paths are 951 and 834 and contain no duplicates, and no manifest deb entry matched an archive package of the wrong architecture.

## Concrete defects and misleading claims

### 1. Dependency graph creates self-loops and self-matched conflict/replace/break relations (semantic defect)

In `inventory/scripts/build_inventory.py` (`build_graph`, candidate matching around lines 502-539), candidates are collected for `Conflicts`, `Breaks`, and `Replaces` from `by_name` and from `providers` without excluding the source node itself. Debian/dpkg semantics exclude a package conflicting with itself, and a `Conflicts: virtual` on a virtual package the same package `Provides:` conflicts with other providers, not itself.

Observed in `dist/`:

- **4,537 self-loop edges** in `dependency_edges.jsonl.gz`: `conflicts` 1,558, `replaces` 2,815, `breaks` 164.
- Of these, **4,472 are via the package's own `Provides`** and 65 are direct same-name clauses present in the archive metadata.
- **2,202 relation clauses are marked `matched` solely by a self-candidate**: `conflicts` 519, `replaces` 1,546, `breaks` 137. Examples: `adns-tools|1.6.1-1build1|amd64` (`Provides: libadns1-bin`, `Conflicts/Replaces: libadns1-bin`) produces `adns-tools -> adns-tools`; `apertium-spa-ast` conflicts with its own provided names; `cloud-init-base` Breaks/Replaces itself.
- This inflates `relation_stats_by_kind[conflicts|breaks|replaces].matched`, `edges_via_provides` (the 141,786 total includes 20,434 conflict/replacement provider edges, 4,472 of them self-edges), and the `dependency_edges` count.

Fix: exclude `target["id"] == from_id` (and provider self-records) when building candidates, or model self-provide conflicts specifically as "other providers only"; if archive metadata itself has direct same-name conflicts, surface it as a metadata anomaly rather than a graph edge.

### 2. Snap manifest revisions are discarded and channels are mislabeled as `version` (data-loss defect)

The official manifests' snap rows are three columns, e.g. `snap:core24\tstable\t1643` (name, channel, revision). `build_inventory.load_editions` (lines 639-684) splits each line and only reads `parts[0]` and `parts[1]`. For snaps it records `version = parts[1]` (the channel, e.g. `"stable"`/`"stable/ubuntu-26.04"`) and drops the revision entirely.

Result: all 19 snap records (15 desktop + 4 live-server) have a channel string in a field named `version` and no revision field, even though the primary manifests contain revisions (e.g. core24 revision 1643, snapd 27710). Example record for `snap:bare`: `snap_name: "bare"`, `version: "stable"`, no revision. GAPS §6 says snap revisions/channels are not in Packages/Sources, but the manifest inputs do contain both; the inventory should preserve both with distinct field names.

### 3. Interface/metadata counts are raw index-line occurrences, not unique packages (misleading counts)

`summary.json.field_presence` and `coverage.json.interfaces.package_metadata_interface_fields` are computed from `binary_stats["field_presence"]`, which is counted while iterating all **100,407 raw** index entries, including the 9,530 duplicates. GAPS §2/§3 labels these numbers as "packages" (e.g. `Commands`: 43 packages; `Task`: 7,576 packages) and GAPS §2 uses `Description-md5: 100,407` alongside unique package totals.

Examples (raw vs unique package versions):

| Field | GAPS/summary count | Unique count |
|---|---:|---:|
| Commands | 43 | 41 |
| Modaliases | 41 | 31 |
| Pmaliases | 28 | 18 |
| Build-Ids | 157 | 127 |
| Gstreamer-Elements | 37 | 30 |
| Gstreamer-Decoders / Encoders | 12 / 12 | 10 / 10 |
| Gstreamer-Uri-Sinks / Sources | 9 / 10 | 7 / 8 |
| Python-Version | 5 | 4 |
| Support | 28 | 18 |
| Task | 7,576 | 7,032 |
| Description-md5 | 100,407 | 90,877 |

The `Description-md5` figure is described as all 100,407 index entries in GAPS §7, which is accurate, but the other GAPS "packages" statements and the coverage field name overstate unique coverage.

### 4. `dependency_edges` count includes non-dependency relations and self-loops (misleading metric)

`summary.json.counts.dependency_edges = 708,011` includes all eight relation kinds: only 561,734 hard (`Depends`/`Pre-Depends`) + 116,885 optional (`Recommends`/`Suggests`/`Enhances`) = 678,619 are positive dependency edges. **29,392 (4.15%) are `conflict_or_replacement` edges** (Conflicts 13,053, Breaks 603, Replaces 15,736), and 4,537 are self-loops from defect 1. README's per-file table says edges retain kind, but `GAPS.md` §3 and coverage's `G-FUNCTIONALITY-01`/`G-SOLVER-01` present 708,011 as the dependency graph/edge count without that qualification. Similarly `edges_via_provides = 141,786` includes 20,434 conflict/replacement provider edges. Recommend splitting metrics by relation group or renaming to "declared relation edges".

### 5. Unresolved optional count includes intentionally inactive foreign-architecture alternatives (count-semantics issue)

Of the 629 unmatched `Recommends` clauses in `summary.json`/GAPS §3, **102 are solely foreign-architecture (`:i386`) clauses** marked inactive with reason `foreign_architecture_qualifier_out_of_scope` (e.g. `gamemode` Recommends `libgamemode0:i386`). They are included in `unresolved_relations.jsonl.gz` (5,072 total) even though they were deliberately excluded from scope rather than failing to match active archive candidates. The GAPS root cause mentions foreign-architecture dependencies, but the headline unresolved count would be clearer split into "active unmatched" (4,970 total; 527 Recommends after removing 102 foreign-only clauses) versus "inactive/out-of-scope".

### 6. Documentation authenticity/signature wording is stronger or arithmetically wrong (minor)

- README lines 33-34: "Four suites × (`InRelease`, `Release`, signed `Packages.xz`, signed `Sources.xz`) × four components = 40 archive files." The actual 40 files are `4 suites × (InRelease + Release + 4 components × (Packages.xz + Sources.xz))`; the literal formula in the text would be 64. Also `Packages.xz`/`Sources.xz` are **not individually signed**; their hashes are covered by the signed `Release` body. Calling them "signed" in README/PROVENANCE is imprecise.
- README line 30 calls all 39,879,633 bytes "authentic primary inputs", while the five manifest/list side files are only HTTPS-fetched and hash-locked in the unsigned repo-local lock (and `SHA256SUMS.gpg` itself is hash-locked rather than signed over another document). The limitation is disclosed later (and in `G-MANIFEST-01`/`PROVENANCE.md`), so "authentic" should be qualified as "cryptographically authenticated for archive inputs; HTTPS/lock-frozen for unsigned side files".
- README lines 24-26 attribute the point-release identity only to the official 26.04.1 manifests; the signed `SHA256SUMS` does list the 26.04.1 image names, so the point release has signed naming evidence, but the manifest contents remain outside the signature chain.
- README says lock carries "SHA-256 + byte size + source URL" for all 48 files; the keyring entry has `url: ""` (host path is only in PROVENANCE). Minor.

### 7. Test-suite gaps (tests pass but do not catch the above)

All 14 tests pass, but none assert that a node cannot target itself for `Conflicts`/`Breaks`/`Replaces`, that snap revisions are present, that field counts refer to unique vs raw entries, or that only positive relation edges are counted as dependency edges. Fault injection covers only a tampered backports `Packages.xz`; it does not inject tampering into the keyring, `InRelease`/`Release`, `SHA256SUMS.gpg`, or manifests/lists.

## Trust-anchor caveat

The tests' trust anchor is the host-copied keyring hash-locked inside the same repository (`sources.lock.json`), with expected fingerprints also hardcoded in `fetch_primary.py`. Independent `keyserver.ubuntu.com` lookup confirmed both fingerprints and the stored keyring matches the host package; no expiry/revocation was reported. However, the reproducible suite itself cannot independently prove the keyring's provenance beyond that self-lock and hardcoded fingerprint constants. For durable supply-chain verification, pin the key material/fingerprint from an external trust source or signed keyring package artifact, and test keyring substitution explicitly.

## Evidence artifacts

- `verification/inventory/test-run.log`: full verbose test output (14 tests, exit 0).
- No files under `inventory/` were written or modified; no `__pycache__` remains under `inventory/`.
