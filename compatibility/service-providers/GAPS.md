# Service-provider lane coverage, gaps, and residuals

**Python retirement note (2026-12-27):** the service-provider Python scripts/tests were
removed from the tracked tree (copies archived under
`.bloodos/work/python-retired/trust-research/`). Preserved `dist/` outputs, locks, JSON
metadata, and evidence remain unchanged historical records; no active in-repo command
rebuilds or rechecks them. Closure actions below require a Blood or other non-Python
replacement.

Machine-readable evidence is in `dist/resolutions.json`,
`dist/summary.json#/counts`, `dist/coverage.json#/gaps`,
`dist/payload_index.jsonl.gz`, and `dist/licenses.jsonl.gz`. This file explains
the boundaries without duplicating generated totals.

## Covered in this lane

- Additional provider packages pinned by exact inventory IDs in
  `selection.json`; deb SHA-256/size and canonical inventory record hash verified in
  `debs.lock.json` and at build time.
- Static payload membership proof for resolved service Exec paths and config link
  targets, including merged-/usr path resolution via preserved baseline `base-files`
  (`/bin -> usr/bin`) and symlink resolution inside a provider package
  (`gjs`: `/usr/bin/gjs -> gjs-console`).
- Referencing baseline services with their fields and conditions copied from the
  preserved baseline records (no baseline edits).
- Direct selected-relation and source-chain relation evidence from inventory
  records; conditional/admin/site-local classifications explicitly separated from
  resolved provider payloads.
- Verbatim provider copyright attribution with SHA-256 ties, including kmod's
  `/usr/share/doc/kmod -> libkmod2` doc symlink resolution; common-license references
  checked against preserved base-files paths.
- Historical regression tests (now retired with the Python scripts) covered exact ties,
  baseline preservation, raw payload/license checks, tamper rejection, no code execution,
  and byte-deterministic rebuild; preserved outputs/evidence remain, but no active in-repo
  test suite remains.

## Structured gaps (`dist/coverage.json#/gaps`)

### `E-GAP-CONTENTS-01` — no signed Contents index

**Evidence:** `dist/coverage.json#/gaps/0`; `dist/resolutions.json`.

Provider file membership is proven from exact hash-verified provider payloads, not
from an archive signed `Contents-amd64` index, which is absent from the pinned
snapshot. Closure: fetch/authenticate signed Contents indexes and add archive-wide
file-ownership proof.

### `E-GAP-ABSENCE-01` — conditional/admin/site-local paths not proven absent

**Evidence:** `dist/coverage.json#/gaps/1`;
`dist/resolutions.json` target `/etc/rc.local` and `/etc/modules`;
`dist/summary.json#/counts/unresolved_not_proven_absent`,
`#/counts/conditional_admin_created`, `#/counts/conditional_site_local_unresolved`,
`#/counts/proven_absent_unresolved`.

`/etc/rc.local` is gated by `ConditionFileIsExecutable` and has no binary package
`initscripts` record in the snapshot (while source `sysvinit` declares that binary);
it is classified `conditional_admin_created`. `/etc/modules` is the target of the
baseline systemd config link and is absent from the checked `kmod` candidate payload;
it is classified `conditional_site_local_unresolved`, not proven absent. Without a
Contents index, absence from every archive package cannot be proven. Closure: add
Contents-based ownership search and an explicit site/admin-created path policy.

### `E-GAP-PROVIDER-CLOSURE-01` — targeted providers, not solved install closure

**Evidence:** `dist/coverage.json#/gaps/2`;
`dist/resolutions.json#/targets/*/candidate_providers/*/relation_evidence`;
`inventory/dist/inventory.jsonl.gz` selected/provider records.

Additional provider packages were selected to resolve the baseline unresolved paths;
their own dependencies are not solved or added, and relation/source-chain evidence
is declared metadata, not a solver-verified closure. Closure: run a solver-verified
closure for the combined baseline+provider set with hash/record ties for any added
dependencies.

### `E-GAP-BEHAVIOR-01` — static evidence only

**Evidence:** `dist/coverage.json#/gaps/3`; `dist/build.lock.json#/package_code_executed`;
`dist/coverage.json#/metrics/behavioral_tests_executed`.

No provider binary, maintainer script, unit, or service was executed; all evidence is
static payload/record analysis. Closure: execute the compatibility behavioral
criteria on a disposable VM/image including provider packages.

### `E-GAP-LICENSE-01` — attribution preserved, not legal SPDX review

**Evidence:** `dist/coverage.json#/gaps/4`; `dist/licenses.jsonl.gz`;
`dist/licenses/*.copyright`; `dist/summary.json#/counts/licenses`.

Copyright texts are stored verbatim with hashes, doc symlinks are resolved, and all
selected provider packages have direct or resolved attribution; common-license
references resolve in preserved base-files. Freeform expressions remain literal
`License:` lines/hints, not legally reviewed SPDX. Closure: legal SPDX normalization
while preserving verbatim texts.

## Residuals outside this lane

- Inventory signature/trust-anchor caveat remains owned by the inventory lane; this
  lane verifies inventory hashes/records but does not re-root the trust anchor.
- Existing compatibility behavior/ABI/VM residuals remain in the baseline
  `compatibility/` lane; this lane adds static provider evidence only.
