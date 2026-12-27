# Service provider evidence lane (`compatibility/service-providers/`)

This lane historically resolved the baseline unresolved service `Exec` paths and the
dangling `/etc/modules-load.d/modules.conf -> ../modules` config link using **additional,
independently fetched and hash-verified Ubuntu `.deb` payloads** pinned to exact
`inventory/` records. It preserves all existing `compatibility/` baseline artifacts
and inputs read-only (`README.md`; `selection.json`; `debs.lock.json`; `primary/debs/`;
`dist/`).

**Python retirement note (2026-12-27):** the Python scripts and tests formerly in
`compatibility/service-providers/scripts/` and `compatibility/service-providers/tests/`
were removed from the tracked tree (copies archived under
`.bloodos/work/python-retired/trust-research/`). Preserved `dist/` artifacts, JSON
metadata/pins, input `.deb`/lock files, reports, and evidence remain unchanged. No active
command in this lane invokes Python; fetching, rebuilding, or re-testing is
reduced/unavailable until replaced by Blood or another non-Python implementation.

The authoritative scope is [`selection.json`](selection.json): 7 additional packages
(`gjs`, `gnome-shell-extension-prefs`, `kmod`, `libkmod2` for kmod license attribution,
`procps`, `quota`, `util-linux`), each pinned by exact inventory ID. Target paths and
candidate providers are declared in [`targets.json`](targets.json). The provider
download lock [`debs.lock.json`](debs.lock.json) records each provider's SHA-256, byte
size, source, origins, pinned snapshot URL, `inventory_record_sha256` and queryable
inventory ID. No package code was executed: `.deb` archives were historically parsed
statically in memory by now-retired Python stdlib tooling; preserved outputs are its
historical generated artifacts.

## Inputs and preservation

- Additional provider `.deb` files: `primary/debs/` (historically verified against
  `inventory/dist/inventory.jsonl.gz` records and pinned snapshot URLs).
- Inventory identity: `inventory/sources.lock.json` and
  `inventory/dist/inventory.jsonl.gz` hashes were verified at fetch and build time by
  now-retired scripts; `inventory/dist/build.lock.json` had to agree with both. Preserved
  lock artifacts remain unchanged, but no active fetch/build verifier remains.
- Preserved baseline inputs: `compatibility/dist/files.jsonl.gz`,
  `summary.json`, `services.jsonl.gz`, `compatibility/debs.lock.json`,
  `compatibility/selection.json` and `compatibility/dist/build.lock.json` are read
  only, verified against their own baseline lock, and their SHA-256 hashes are pinned
  in `dist/build.lock.json#/inputs`. Baseline path context (notably base-files
  `/bin -> usr/bin`) comes only from those preserved read-only records.

## Outputs (`dist/`)

| Output | Contents |
|---|---|
| `providers.jsonl.gz` | One record per additional provider package: exact inventory tie, roles, deb control identity/hash, conffiles, payload counts, payload path list, license files and resolved cross-provider doc attribution. |
| `payload_index.jsonl.gz` | Static payload index for provider debs: absolute path, type, mode, size, SHA-256 of regular files, symlink/hardlink target, conffile flag. |
| `resolutions.json` | Per target path: status/activation context, referencing baseline services with unit conditions and `failure_ignored_exec_prefix`, candidate provider matches, resolution steps, matched payload path/type/hash, direct target payload entry, relation/source-chain evidence, missing-path absence evidence, and residual classification. |
| `licenses.jsonl.gz` + `licenses/*.copyright` | Verbatim provider copyright texts with SHA-256/bytes, format (`dep5`/`freeform`), license expressions/copyright lines/hints; kmod's `/usr/share/doc/kmod` symlink resolves to `libkmod2`'s copyright. |
| `summary.json` | Authoritative target resolution counts, activation contexts, license metrics, common-license references, and pinned input hashes. |
| `coverage.json` | Round-boundary metrics and structured gaps (`E-GAP-*`). |
| `build.lock.json` | SHA-256/bytes/record counts for every output, input hashes, host parser identity, and `package_code_executed: false`. |

## Resolution outcomes

See `dist/resolutions.json` and `dist/summary.json` for exact current values. The
evidence distinguishes three classes explicitly:

1. **Resolved provider payload** (`status: resolved_provider_payload`): `/bin/kill`
   (`procps` payload `/usr/bin/kill` via preserved base-files `/bin -> usr/bin`),
   `/usr/bin/gjs` (`gjs` symlink `/usr/bin/gjs -> gjs-console`, resolved regular
   `/usr/bin/gjs-console`), `/usr/bin/gnome-extensions-app`
   (`gnome-shell-extension-prefs`), `/usr/sbin/agetty` (`util-linux`), `/usr/bin/kmod`
   (`kmod`), and `/usr/sbin/quotaon` (`quota`). `activation_context` records whether
   the referencing unit is conditional (`kmod`, `quotaon`, `agetty`) or
   unconditional (`kill`, `gjs`, `gnome-extensions-app`), including unit
   `Condition*` fields and `-` failure-ignored exec prefixes.
2. **Conditional/admin-created** (`status: conditional_admin_created`):
   `/etc/rc.local` is gated by `ConditionFileIsExecutable=/etc/rc.local` in
   `rc-local.service`. The snapshot binary index has no `initscripts` binary package
   record, while the `sysvinit` source record lists `initscripts` in its `Binary`
   field. It is an optional admin-created site hook, not a package payload; file-level
   absence across all archive packages is not proven because no Contents index exists.
3. **Conditional/site-local unresolved, not proven absent**
   (`status: conditional_site_local_unresolved`): `/etc/modules` is the target of the
   baseline systemd config link `/etc/modules-load.d/modules.conf -> ../modules`.
   The candidate `kmod` payload does not contain `/etc/modules`; neither selected
   baseline payloads nor the checked provider candidate contain it. It is retained as
   site-local/unresolved (`proven_absent_from_archive: false`), not as proven absent;
   a snapshot-wide absence proof requires a Contents index.

Relation evidence is recorded for each candidate: direct selected-package
`Depends`/`Suggests` relations (for example `gdm3 -> procps`, `gnome-shell -> gjs`,
`gnome-shell -> gnome-shell-extension-prefs`) and selected-package source-chain
relations via another inventory binary sharing the provider source (`systemd -> mount`
and `libglib2.0-0t64 -> libmount1` for `util-linux`; `udev -> libkmod2` for `kmod`).
These are declared relation/source evidence, not a solved install closure.

## Reproduce and verify (historical; tooling retired)

The former Python commands (`fetch_providers.py`, `build_providers.py`, and
`compatibility/service-providers/tests/`) were retired on 2026-12-27. No active in-repo
command now verifies provider debs/locks, downloads missing/mismatched pinned provider
debs, deterministically rebuilds `dist/`, or runs the historical test suite. Preserved
`primary/debs/`, locks, `dist/` outputs, JSON metadata, and reports remain unchanged
historical records; fresh verification/rebuild requires a Blood or other non-Python
replacement. Historically, the pipeline performed offline verification of existing
provider debs + lock (no network), optional pinned-URL download of missing/mismatched
provider debs, deterministic rebuild of `dist/`, and tests covering hashes, inventory
ties, baseline preservation, target classifications, primary-payload matches, licenses,
tamper rejection, no-code-execution, and determinism.

## Residuals and limits

- No Contents index exists in the pinned snapshot; ownership proof comes from exact
  provider `.deb` payloads, and archive-wide path absence is **not** proven
  (`E-GAP-CONTENTS-01`, `E-GAP-ABSENCE-01`).
- Provider packages are additional hash-verified payloads targeted at these paths;
  their dependencies are not solved or included (`E-GAP-PROVIDER-CLOSURE-01`).
- No provider binary, maintainer script, systemd unit, or D-Bus service was executed
  (`E-GAP-BEHAVIOR-01`); behavior criteria remain specifications. Historical regression
  tests were retired with the Python scripts, so preserved static/resolution evidence is
  no longer rechecked by an active in-repo suite.
- License texts are preserved verbatim and cross-doc symlinks resolved, but license
  expressions/hints are not legally reviewed SPDX (`E-GAP-LICENSE-01`).
- Inventory trust-anchor caveat remains owned by the inventory lane.

See [`GAPS.md`](GAPS.md) and [`PROVENANCE.md`](PROVENANCE.md).
