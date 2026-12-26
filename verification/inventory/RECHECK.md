# Inventory re-verification after regeneration

Date: 2026-12-26. Scope: independent read-only re-verification of the regenerated `inventory/` against the seven findings and trust-anchor caveat in the preserved historical report [`REPORT.md`](REPORT.md). The historical report and original [`test-run.log`](test-run.log) were not modified. This recheck writes only in `verification/inventory/`.

## Verdict

All seven prior findings are **closed** in the current regenerated inventory. The separate trust-anchor caveat remains a **documented residual** (not closed by an external trust root). No downstream tests or validators broke. Two downstream status documents still describe the inventory as pending regeneration/recheck and need their owning lanes to update them.

Evidence:

- [`recheck-fetch.log`](recheck-fetch.log): `python3 -B inventory/scripts/fetch_primary.py` verifies 48 files and all five signature/checksum relationships (`files_checked: 48`, archive key `F6EC…BC93C`, CD key `843938…E21092`).
- [`recheck-test-run.log`](recheck-test-run.log): `PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s inventory/tests -v` -> **20 tests, OK** (102.097s), including byte-deterministic rebuild.
- [`recheck-independent.json`](recheck-independent.json): independent recomputation directly from raw `primary/` indexes, not by importing `build_inventory` or trusting generated records. It reproduces and compares gzip-decompressed JSONL payloads and all count/trust/identifier checks; all computed assertion results in the file are `true`.
- [`recheck-coordination-validate.log`](recheck-coordination-validate.log), [`recheck-coordination-tests.log`](recheck-coordination-tests.log), [`recheck-architecture.log`](recheck-architecture.log), [`recheck-compatibility.log`](recheck-compatibility.log): downstream checks.

## Independent method and results

The independent check parsed all raw `Packages.xz` and `Sources.xz` paragraphs directly, rebuilt canonical package nodes and IDs, independently parsed `Provides` and the eight relation fields, implemented Debian version/constraint rules separately (spot-checked against `dpkg --compare-versions` on 200 sampled actual version pairs, 0 mismatches), rebuilt candidate matching, and regenerated the expected JSONL payloads for relations, matches, edges, unresolved/inactive subsets, and edition manifests. Their decompressed payload SHA-256 values equal the shipped gzip payloads byte-for-byte; raw counts and summary counts also match.

Key independently reproduced values (details in `recheck-independent.json`):

- 100,407 raw binary entries -> 90,877 unique nodes (82,107 names; 51,686 amd64 + 39,191 all; 9,530 merged duplicates; 69 field conflicts); 41,979 raw source entries -> 41,489 unique source nodes; 0 parse errors.
- 520,566 raw relation clauses in `relations.jsonl.gz` (`declared_relation_clause`, no match/candidate fields), exact independent payload match.
- 520,566 `relation_matches.jsonl.gz` records, exact independent payload match; statuses: 469,324 `matched`, 48,922 `active_unmatched`, 2,202 `ignored_self_target_only`, 118 `inactive_out_of_scope`.
- 4,537 self-target candidates ignored: 4,472 via own `Provides` and 65 direct; by kind Conflicts 1,558 (35 direct/1,523 via), Replaces 2,815 (26/2,789), Breaks 164 (4/160); 2,202 clauses have no other candidate and are labeled `ignored_self_target_only`.
- 703,474 actionable `relation_edges` with **zero self-loops** (`from != to` for every edge), exact payload match. Breakdown: hard 561,734 + optional 116,885 = **678,619 positive dependency edges** (exact payload match to `dependency_edges.jsonl.gz`) plus 24,855 conflict/replacement edges (Conflicts 11,495, Breaks 439, Replaces 12,921). `via_provides` = 137,314 total = 121,352 positive + 15,962 conflict/replacement.
- 4,970 active-unmatched positive clauses in `unresolved_relations.jsonl.gz` (Depends 157, Pre-Depends 0, Recommends 527, Suggests 4,060, Enhances 226; exact payload match). 118 inactive out-of-scope clauses separated in `inactive_relations.jsonl.gz` (Recommends 102 foreign-arch, Conflicts 16; exact payload match).
- 3,101 manifest records, exact payload match: 19 snap rows (desktop 15, live-server 4) all preserve distinct `channel` and `revision`, with `version: null`; all deb rows preserve `version` with `channel`/`revision: null`.
- Unique field-presence map matches all raw fields across canonical records plus duplicate overrides: Commands 41, Modaliases 31, Pmaliases 18, Build-Ids 127, Gstreamer-Elements 30, Python-Version 4, Support 18, Task 7,032, Description-md5 90,877; summary and coverage agree.

## Trust boundary and stable identifiers

- **Trust boundary (verified, residual documented):** `fetch_primary.py` verifies all four `InRelease` signatures against the locked keyring, `Release` bodies/checksums for 32 indexes, and `SHA256SUMS.gpg` over `SHA256SUMS`. `SHA256SUMS` lists only the six `.iso`/`.wsl` image names; all five manifest/list side files are absent from it and are lock-hash-only, as documented. The keyring URL is empty and its SHA-256 matches the host package; 47 of 48 lock entries have URLs. `G-TRUST-01` exists in `coverage.json` with `external_trust_source_verified_in_suite: false`, `manifests_individually_signed: false`. Tests cover tampering of the keyring, `InRelease`, `Release`, `SHA256SUMS.gpg`, `SHA256SUMS`, an index, and manifest/list side files.
- **Residual trust-anchor caveat (open, not closed):** the reproducible suite still anchors trust in the repo-local keyring/lock plus hardcoded fingerprints; an external keyserver/signed keyring trust root is not part of the reproducible suite. Prior external keyserver corroboration remains valid for unchanged inputs, but `coordination/root-causes.json` `RC-INV-08` still requires `test_keyring_substitution_rejected_against_external_anchor`, which is not present. Also the present keyring tamper test replaces the keyring with invalid bytes, not a valid attacker key; the fingerprint comparison in `fetch_primary.py` is the relevant guard for that case.
- **Stable identifiers (verified):** binary and source IDs equal independently derived `package|version|architecture` / `package|version` sets and remain sorted unique. `inventory.jsonl.gz` is byte-identical to the pre-regeneration pinned artifact (`sha256 4f4c7d31…ccef`, 33,087,721 bytes), matching `compatibility/debs.lock.json`; `source_inventory.jsonl.gz` is also unchanged (`sha256 97c30d57…a0`, 23,650,189 bytes). All 44 compatibility selection IDs and all edge endpoint IDs resolve in the inventory.

## Disposition of the seven prior findings

| Prior finding | Disposition | Recheck basis |
|---|---|---|
| 1. Self-loops / self-matched conflict, replace, break relations | **Closed** | Exact payload match: 0 self-loops in `relation_edges` and `dependency_edges`; 4,537 self candidates removed and retained as ignored-self metadata; 2,202 self-only clauses no longer count as actionable matches; raw declarations preserved. Tests `test_debian_self_and_inactive_semantics_against_primary` and `test_dependency_graph_and_actionable_edges` pass. Observation: 2,099 negative edges still connect different versions of the same binary package name (e.g. `cloud-init-base` versions, `containerd` versions); they are cross-version candidate edges, not self-loops, and the graph remains explicitly non-solver candidate adjacency. |
| 2. Snap manifest revisions discarded / channels stored as version | **Closed** | All 19 snapshot rows have separate `channel`/`revision`, `version: null`, `manifest_column_count: 3`; exact payload match against raw manifest columns. Summary editions and GAPS/README match. |
| 3. Raw vs unique field-count labeling | **Closed** | `field_presence_unique_package_versions` and coverage interface fields match independent unique-node union; raw 100,407 occurrences no longer used as package counts; docs updated; `test_field_counts_are_unique_package_versions` passes. |
| 4. `dependency_edges` included non-dependency relations/self-loops | **Closed** | `dependency_edges.jsonl.gz` now contains only positive dependency edges (678,619), exact payload match; separate `relation_edges.jsonl.gz` totals all actionable relations (703,474) with conflict/replacement split (24,855) and by-kind/group/via metrics; docs/GAPS/coverage updated. |
| 5. Unresolved optional count mixed inactive foreign-arch clauses | **Closed** | `unresolved_relations.jsonl.gz` = 4,970 active-unmatched positive clauses only (exact payload match); 102 inactive Recommends (+16 Conflicts = 118) separated in `inactive_relations.jsonl.gz`; summary/GAPS updated; tests pass. |
| 6. Signature/authenticity wording and archive-file arithmetic | **Closed** | README/PROVENANCE now use the correct `4 suites × (InRelease + Release + 4 components × (Packages.xz + Sources.xz)) = 40` formula, describe `Packages.xz`/`Sources.xz` as Release-checksum-authenticated not individually signed, describe five manifest/list side files as unsigned/HTTPS/lock-only, state 47 URLs + keyring no URL, and explain point-release evidence correctly. Documentation test passes. Low-severity unrelated wording note: GAPS §4 still says differing `Filename`/`Section`/checksum metadata; actual binary duplicate conflicts differ only in `Filename`/`Section`, and source conflicts differ in `Directory`/`Section` (2) or `Checksums-Sha512` (1). |
| 7. Test-suite gaps | **Closed** | Suite grew from 14 to 20 tests, all pass: semantic self/inactive and edge tests, unique-field test, edition snap test, keyring/InRelease/Release/SHA256SUMS(.gpg)/manifest tamper tests, trust reference test, documentation test, byte-determinism rebuild. The residual external-anchor/keyring-substitution strength point is tracked under the trust caveat above, not the seven count/semantic defects. |

## Downstream impact

All downstream checks passed:

- `python3 -B coordination/scripts/validate.py` -> `coordination validation OK` (exit 0); `coordination/tests` -> 21 tests OK.
- `python3 -B architecture/check_references.py` -> 15/15 checks passed, including zero self-loops in current `dependency_edges` and all 44 compatibility selection IDs resolving.
- `compatibility/tests` -> 21 tests OK, including pinned inventory/debs lock verification and tamper rejection.

Downstream **status/documentation lag** (no failing test, needs owning-lane updates; this recheck does not write outside `verification/inventory/`):

- `coordination/root-causes.json` still has `policy.inventory_regeneration_pending: true` and `RC-INV-01`..`RC-INV-08` at `open_pending_regeneration`; it does not reference `verification/inventory/RECHECK.md`. `coordination/status.json` similarly still labels the inventory baseline `pending_regeneration` and the verification `must be re-run or updated after inventory regeneration`. The validator currently enforces the pending-status consistency, so it passes; after accepting this recheck, the coordination owner should update RC-INV-01..07 closures and retain RC-INV-08 open for the external trust root.
- `architecture/GATES.md`, `architecture/README.md`, and `architecture/REFERENCES.md` still say regenerated inventory outputs await fresh verification/regression. Their checker passes against historical `REPORT.md` and the current artifacts; architecture owners should update the reference to this `RECHECK.md`/evidence if the lane accepts the recheck.

No files under `inventory/` were modified by this recheck; no `__pycache__` or scratch artifacts were left in the repository.
