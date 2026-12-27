# Coverage gaps and architectural root causes

**Python retirement note (2026-12-27):** the inventory Python scripts/tests were removed
from the tracked tree (copies archived under `.bloodos/work/python-retired/trust-research/`).
Preserved `primary/`, `dist/`, JSON metadata/pins (`sources.lock.json`, `dist/*.json`,
`trust/*.json`), and evidence reports/logs remain unchanged historical records; no active
in-repo command rebuilds or rechecks them. This file's closure/verification pointers
describe historical evidence or future work needing a Blood or other non-Python
replacement.

Baseline: Ubuntu 26.04.1 LTS amd64, signed archive snapshot 2026-12-26T07:15:00Z.
Authoritative regenerated counts and hashes are in `dist/summary.json`,
`dist/coverage.json`, and `dist/build.lock.json`; this file indexes those JSON pointers
and the historical regression tests rather than treating prose as the source of truth.

This inventory covers **package identity, provenance, raw relation declarations,
actionable candidate matches, and official edition manifests**. It is not yet a
system-level equivalence model.

## 0. Debian semantics validation and declaration/match separation

- Raw declarations are preserved separately from actionable matches:
  `relations.jsonl.gz` contains every raw parsed clause from primary `Packages.xz`
  (including self-targeting declarations and inactive foreign-architecture
  alternatives); `relation_matches.jsonl.gz` records `matched`, `active_unmatched`,
  `inactive_out_of_scope`, or `ignored_self_target_only` plus actionable candidate IDs;
  `relation_edges.jsonl.gz` contains all actionable edges; `dependency_edges.jsonl.gz`
  contains only positive dependency edges (`Depends`/`Pre-Depends`/`Recommends`/
  `Suggests`/`Enhances`).
- Debian Policy 7.3 (`Breaks`) and 7.4 (`Conflicts`) state the special exception that
  declaring a break/conflict with one's own package name or a virtual package one
  provides is not real breakage/conflict. `Replaces` self-targeting is likewise not an
  actionable replacement edge. Primary archive declarations were checked directly:
  `inventory/primary/archive/resolute/universe/binary-amd64/Packages.xz` has
  `adns-tools 1.6.1-1build1` with `Provides: libadns1-bin`, `Conflicts: libadns0,
  libadns1-bin`, `Replaces: libadns1-bin`; `resolute/main/...` has `cloud-init-base`
  declaring `Breaks/Replaces: cloud-init-base`; `gamemode` recommends
  `libgamemode0:i386` (inactive in amd64 scope).
- Corrected actionable metrics (JSON pointers in `dist/summary.json`):
  - `counts.self_target_candidates_ignored` = 4,537 (65 direct, 4,472 via own
    `Provides`); `counts.self_target_only_matched_clauses` = 2,202; all raw clauses remain
    in `relations.jsonl.gz`; `self_target_declarations.by_kind` gives per-kind direct/via
    splits.
  - `counts.actionable_relation_edges_total` = 703,474 =
    `counts.dependency_edges_positive` 678,619 (`counts.hard_dependency_edges` 561,734 +
    `counts.optional_dependency_edges` 116,885) + `counts.conflict_or_replacement_edges`
    24,855 (`relation_stats_by_kind.conflicts.edges` 11,495,
    `breaks.edges` 439, `replaces.edges` 12,921).
  - `edges_via_provides` = 137,314 total = 121,352 positive + 15,962
    conflict/replacement.
  - `counts.active_unmatched_positive_relation_clauses` = 4,970 (hard 157; optional
    4,813: recommends 527, suggests 4,060, enhances 226).
  - `counts.inactive_out_of_scope_relation_clauses` = 118
    (`inactive_out_of_scope_by_kind`: recommends 102, conflicts 16;
    `counts.inactive_out_of_scope_positive_relation_clauses` = 102).
- Historical regression tests (now retired with the Python scripts):
  `test_debian_self_and_inactive_semantics_against_primary`,
  `test_dependency_graph_and_actionable_edges` in `tests/test_inventory.py`.

## 1. Licenses

**Observed** (`dist/coverage.json#/licenses`, `dist/summary.json#/counts`)

- Binary packages with a `License` field in `Packages`: 0 / 90,877; source packages in
  `Sources`: 0 / 41,489.
- The repository has no project license file; generated scripts/data assert no license.
- `ubuntu-keyring` provenance: keys carry no copyright; support files are GPL-2+ per
  `/usr/share/doc/ubuntu-keyring/copyright` (host package `2023.11.28.1build1`).

**Root cause**: Debian/Ubuntu `Packages`/`Sources` control schemas do not standardize a
license field; license facts live in per-source `debian/copyright` and
`/usr/share/doc/<pkg>/copyright` inside `.deb` payloads.

**Closure**: Harvest DEP-5/copyright from source packages or `.deb` payloads with
per-package hashes; choose the BloodOS project license separately.

## 2. Interfaces

**Observed** (`dist/coverage.json#/interfaces`, `dist/summary.json#/field_presence_unique_package_versions`)

- Field counts are now unique binary package versions, not raw index entries:
  `Commands` 41, `Modaliases` 31, `Pmaliases` 18, `Build-Ids` 127,
  `Gstreamer-Elements` 30 (`Decoders/Encoders` 10/10, `Uri-Sinks/Sources` 7/8),
  `Python-Version` 4, `Support` 18, `Task` 7,032, `Description-md5` 90,877. The raw
  `Description-md5` occurrence count across 100,407 raw entries is not unique coverage.
- `Contents` indexes fetched: **no**; `.deb` payloads fetched: **no**.
- ELF binaries, SONAMEs, exported symbols, ABI compatibility, headers, systemd units,
  D-Bus services, desktop entries, udev rules, config schemas, AppArmor profiles, kernel
  modules/ABI, firmware metadata: **not extracted**.
- Official ISO `.list` files (desktop 951, live-server 834 paths) enumerate live-image
  root files (`boot` 614, `casper` 167/19, `pool` 155/186) rather than installed rootfs
  files, and are not package-attributed; no `/usr/bin` package file inventory exists.

**Root cause**: `Packages`/`Sources` are installer metadata. File ownership lives in
`Contents-<arch>.gz`; interfaces live inside package payloads. Even `Contents` is only
filename-to-package mapping, not ABI/API contracts or behavior.

**Closure**: Fetch signed `Contents-amd64.gz`, then extract file ownership, ELF
SONAME/symbols/ABI, language interfaces, unit/D-Bus/desktop/kernel-module metadata from
`.deb` payloads.

## 3. Functionality and install semantics

**Observed** (`dist/summary.json#/relation_stats_by_kind`,
`#/relation_stats_by_group`, `#/counts`, `dist/coverage.json#/gaps` ids
`G-FUNCTIONALITY-01`, `G-SOLVER-01`)

- Coverage unit is package metadata, raw relation declarations, and actionable candidate
  adjacency; there are no behavioral specs, service orchestration models, device
  compatibility profiles, runtime test contracts, or agent capability contracts.
- `Task` annotations (7,032 unique packages), `Section`, and `Priority` provide coarse
  edition taxonomy, not function.
- The graph is **not a solved install closure**: no release-pocket priority/apt pinning
  policy, alternative selection, provider choice, or co-installability/SAT check for
  `Conflicts`/`Breaks`/`Replaces`.
- Positive dependency edges: 678,619 (`hard_dependency` 561,734, `optional_dependency`
  116,885). Active unmatched positive clauses: 4,970. Inactive out-of-scope clauses:
  118 (102 positive foreign-arch `recommends`, 16 `conflicts`); these are separated in
  `unresolved_relations.jsonl.gz` and `inactive_relations.jsonl.gz`.
- `Depends`/`Pre-Depends` unmatched active clauses: 157 / 393,340
  (`unresolved_hard_dependency_reason_counts`). Optional active unmatched: recommends
  527, suggests 4,060, enhances 226.
- Source `Build-Depends*`/`Build-Conflicts*` fields are preserved in
  `source_inventory.jsonl.gz`, but 0 build-graph edges are resolved and source
  payloads/dsc files are not fetched.
- No conffile/ucf/dpkg trigger/diversion/alternatives/installed-state model.
- Official desktop/live-server manifests include snaps outside apt; all 19 snap rows
  preserve name, channel, and revision metadata (`editions.*.snaps`), while snap
  contents/hashes remain outside this inventory.

**Root cause**: apt indexes describe package availability and relation names; they do
not encode transactional solver policy or runtime behavior. Ubuntu also spans apt
pockets, snap channels, and image-specific seeds.

**Closure**: Add pocket-priority/candidate-selection policy, solver-verified install
closures against apt/dpkg semantics, per-edition seed manifests, service/config/state
models, and executable compatibility tests.

## 4. Source/build provenance and archive metadata anomalies

**Observed** (`dist/summary.json#/counts`, `#/self_target_declarations`,
`#/unresolved_hard_dependency_reason_counts`)

- 86,339 / 90,877 binary versions link to a matching source version; 4,538 binary
  versions have no matching source version in the snapshot (all have a source name
  present at other versions, e.g. stale `gromacs-data 2025.2-1`, `golang-snappy-go-dev
  0.0.2-3`).
- 45 pockets retain multiple versions; 69 binary same-version entries appear in two
  pockets with differing `Filename`/`Section` metadata, and 3 source same-version
  entries differ in `Directory`/`Section` (2) or `Checksums-Sha512` (1); overrides are
  preserved in `origin_field_overrides`.
- Self-target archive metadata: 4,537 raw `Conflicts`/`Breaks`/`Replaces` clauses target
  the declaring package itself or a virtual package it provides (65 direct, 4,472 via
  own `Provides`); 2,202 had no other candidate. These are preserved as raw declarations
  and surfaced as anomalies, but are not actionable edges.
- Source file checksums/names are recorded from `Checksums-Sha256`; source tarballs,
  `.dsc` signatures, and build reproducibility are not downloaded/tested.
- Official 26.04.1 manifests drift from the archive snapshot: 263 desktop, 88
  live-server, 77 WSL deb versions differ; 0 package names absent.

**Root cause**: The archive is a mutable multi-pocket publication with asynchronous
binary/source publication and dangling/self-target metadata; package metadata alone
cannot prove build provenance.

**Closure**: Model per-origin variants/publication time and self-target anomalies
explicitly; verify build-dependency resolution and source hashes/signatures; compare
against real apt/dpkg closure state or a pinned consistent snapshot.

## 5. Archive dependency gaps

**Observed** (`dist/summary.json#/unresolved_hard_dependency_packages`,
`#/unresolved_targets_by_kind`, `#/counts`)

- 157 unresolved active hard clauses / 393,340 hard clauses:
  - 77 clauses in stale `libghc-hakyll-dev`, `-prof`, `-doc` versions targeting old GHC
    library names absent from the snapshot;
  - NVIDIA module packages depending on `nvidia-kernel-common-610`/`-615` or matching
    `linux-signatures-nvidia-*` absent from the amd64 snapshot;
  - `steam-installer` depending on i386 multiarch package name `steam-libs-i386`,
    outside amd64 scope.
- 102 `Recommends` clauses are inactive solely due to foreign-architecture qualifiers
  (`:i386`, e.g. `gamemode -> libgamemode0:i386`) and are not counted as active
  unmatched failures.

**Root cause**: Archive metadata can contain stale/dangling relationships and
foreign-architecture dependencies; without a release-consistent set and apt solver
policy these cannot resolve from amd64 indexes alone.

**Closure**: Evaluate against a known-consistent archive snapshot and apt solver policy;
explicitly model multiarch/i386 where required; do not widen amd64 scope silently.

## 6. Edition, snap, signature drift, and scope

**Observed** (`dist/summary.json#/editions`, `dist/coverage.json#/gaps` ids
`G-MANIFEST-01`, `G-SNAP-01`, `G-EDITION-01`, `G-SCOPE-01`, `G-TRUST-01`)

- Desktop manifest: 1,829 entries = 1,814 debs + 15 snaps; live-server: 728 = 724 debs
  + 4 snaps; WSL: 544 debs + 0 snaps. All 19 snap rows preserve
  `snap_name`/`channel`/`revision` (e.g. `core24` stable revision 1643, `snapd` stable
  revision 27710, `subiquity` `26.04/stable/ubuntu-26.04.1` revision 7403); `version` is
  null for snaps. Snap contents/revisions' content hashes remain outside archive indexes.
- Snap revisions/channels are preserved from manifests; they are not in `Packages`/
  `Sources`, and snap contents/checksums are not fetched.
- Manifest/list side files are not individually covered by signed `SHA256SUMS` (which
  signs images only); they are HTTPS-retrieved and lock-hash-frozen. A repo lock hash is
  not a signature. Trust boundary is documented in
  `PROVENANCE.md#trust-boundary-and-trust-anchor-caveat` and `G-TRUST-01`.
- Historical input scope enforcement (now-retired Python tooling): it was enforced
  independently of the supplied lock in both default and explicit verification via
  `fetch_primary.validate_baseline_scope`: exact 26.04.1 amd64 target, four suites, four
  components, exact binary/source index paths, and exact 48 file/media path bindings;
  programmatic `fetch_primary.bootstrap(lock)` preflighted that scope before any keyring
  copy, directory creation, network download, or lock write, and `make_spec()` carried
  the fixed bindings so valid bootstrap seeds worked offline; missing suites/indexes,
  duplicate/substituted entries, unexpected paths, incomplete side-file lists, and
  duplicate lock JSON keys failed closed before success or writes/downloads. Baseline
  evidence remains in `trust/scope-evidence.json`; historical tests were
  `ScopeEnforcementTests` (`test_missing_suite_or_unexpected_suite_rejected`,
  `test_omitted_or_substituted_index_rejected`,
  `test_duplicate_suite_component_index_media_and_file_entries_rejected`,
  `test_substituted_bindings_and_unexpected_paths_rejected`,
  `test_incomplete_side_file_lists_rejected`,
  `test_duplicate_json_keys_in_lock_file_rejected`,
  `test_bootstrap_rejects_invalid_scope_before_network_or_writes`,
  `test_valid_make_spec_bootstrap_works_offline_without_writes_or_network`) in the
  now-retired `tests/test_inventory.py`; no active scope-enforcement command remains.
- Historical explicit external-anchor verification was provided separately by the
  now-retired `scripts/verify_external_trust.py` against the independently
  OS-provisioned `ubuntu-keyring` package with preserved provenance in
  `trust/external-anchor.json`: it verified package status/version/architecture, package
  file list/md5sums, active/removed keyring hashes and key identities,
  lock/expected-fingerprint agreement, repository keyring byte equality, all four
  InRelease signatures and `SHA256SUMS.gpg`, and failed closed on missing or mismatched
  external inputs (`ExternalTrustAnchorTests` in the now-retired
  `tests/test_inventory.py`, including
  `test_keyring_substitution_rejected_against_external_anchor`). No active in-repo
  command now reruns it.
- Remaining trust limits: the anchor is the host OS package/dpkg database (not a
  cryptographically signed offline root), removed-key checking uses the packaged
  `ubuntu-archive-removed-keys.gpg` only (no network keyserver/expiry refresh), host
  `gpg`/`gpgv` are trusted, and the five manifest/list side files remain unsigned and
  lock-only. The historical default offline fetch/build boundary used the repo-local
  keyring and lock, so `G-TRUST-01`'s `external_trust_source_verified_in_suite=false`
  sentinel is preserved as historical status for that default flow; external
  verification was a separate offline command. Both pipelines are retired on 2026-12-27
  (scripts/tests archived outside the tracked tree), so current coverage is reduced to
  preserved artifacts/evidence and requires a Blood or other non-Python replacement.
- Scope is amd64 only (`Architecture: amd64` 51,686 + `all` 39,191 versions);
  `amd64v3`, i386 multiarch, arm64/armhf/ppc64el/riscv64/s390x are outside scope. 147
  relation alternatives carry foreign arch qualifiers (`i386` 114, `x32` 8, `armhf` 5,
  `arm64`/`powerpc`/`ppc64el`/`riscv64`/`s390x` 4 each).
- Editions acquired only desktop/live-server/WSL amd64; preinstalled server images,
  cloud images, netboot, and other desktop flavours are not acquired.
- One snapshot only (2026-12-26T07:15:00Z); no PPAs/snaps/third-party repositories,
  contents, or installed-state data.

**Root cause**: Ubuntu's product surface combines apt pockets, snap channels, image
seeds, and architectures. Apt index metadata cannot cover snap content delivery,
cloud/preinstalled seeds, or other architectures.

**Closure**: Model snap channels/revisions as a separate origin with pinned hashes/
licenses, or define BloodOS replacements; acquire signed manifests for every target
edition/architecture and verify them inside signed image metadata; anchor keyring trust
externally.

## 7. Data quality / documentation discipline

- 15,130 binary versions lack `Homepage`; 0 lack description/SHA-256.
- Field-presence counts are unique package versions (`#/field_presence_unique_package_versions`);
  raw index occurrence counts are not used as unique coverage.
- License/interface/functionality gaps are machine-readable with root causes and closure
  actions in `dist/coverage.json#/gaps`; each gap points to measured fields and historical
  regression tests under the now-retired `tests/test_inventory.py` (no active test suite
  remains after Python retirement).

## Architectural root causes (summary)

1. **Metadata layer mismatch**: apt indexes identify packages and relation formulas; OS
   equivalence needs file/ABI/interface, service/state, license and behavioral models.
2. **License is out-of-band**: control metadata omits licenses; source/package payload
   harvesting is required.
3. **Multi-channel distribution**: apt pockets, snap channels, image seeds, and
   architecture variants overlap; one archive index is not the whole Ubuntu product.
4. **Static graph ≠ solver**: candidate edges across all versions require explicit
   pocket priority/pinning/SAT policy; self-target declarations and stale/dangling
   archive metadata must be surfaced, not hidden or counted as edges.
5. **Authenticity stops at images**: archive metadata signatures are strong, but
   manifest/list side files are unsigned and lock-only; manifests freeze at release
   while pockets move. Trust anchors need an external root.
6. **Scope boundaries need policy**: amd64 only, no Contents/.deb payload, no source
   build verification; next increments add these at their true layer.
