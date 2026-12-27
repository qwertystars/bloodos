# BloodOS compatibility interface inventory (initial static slice)

This directory is the initial compatibility static slice for the pinned Ubuntu target,
preserved as a historical artifact after Python tooling retirement. It reads the
authenticated package metadata from [`../inventory/`](../inventory/README.md), selects an
explicit slice of baseline Ubuntu `.deb` packages for **core runtime, ELF loader, shell,
init, and graphical/session services**, and its preserved locks/extraction record
hash-verified package files and extracted public interfaces without executing package code.

**Python retirement note (2026-12-27):** the Python scripts and tests formerly in
`compatibility/scripts/`, `compatibility/tests/`, `compatibility/service-providers/scripts/`,
and `compatibility/service-providers/tests/` were removed from the tracked tree (copies
archived under `.bloodos/work/python-retired/trust-research/`). All generated `dist/`
artifacts, `debs.lock.json`/`build.lock.json` pins, JSON metadata, and evidence reports/logs
are preserved unchanged. No active command in this lane invokes Python; rebuilding,
re-fetching, or re-running the former tests/checks is reduced/unavailable until replaced by
Blood or another non-Python implementation.

The authoritative scope is [`selection.json`](selection.json); the authoritative
layout/hash record for the downloaded packages is [`debs.lock.json`](debs.lock.json).
Every package, file, ELF object, symbol, header, service and license record carries
its exact inventory record identity:
`inventory_id = "<package>|<version>|<architecture>"`, plus
`inventory_record_sha256` (canonical hash of the full inventory JSON record) in the
package and lock records. See `compatibility/dist/packages.jsonl.gz` and
`compatibility/debs.lock.json#/packages`.

## Exact target and inputs

- Target and snapshot are inherited from `inventory/dist/build.lock.json#/target`:
  **Ubuntu 26.04.1 LTS (Resolute Raccoon)**, codename `resolute`, amd64, snapshot
  `2026-12-26T07:15:00Z` (`20261226T071500Z`).
- Input identity is recorded in `compatibility/dist/build.lock.json#/inputs`:
  `inventory/sources.lock.json` SHA-256, `inventory/dist/inventory.jsonl.gz` SHA-256
  and byte size, `selection.json` SHA-256, `debs.lock.json` SHA-256, and
  `criteria/behavior.json` SHA-256.
- The total scope categories are declared in `selection.json#/categories`:
  `core-runtime`, `elf-loader`, `shell`, `init`, `graphical-session`,
  `session-services`. Each package entry pins one exact inventory ID.
- The downloaded `.deb` files live under `compatibility/primary/debs/`. Each is
  verified against the `SHA256` and `Size` on its exact selected inventory record
  and its matching archive origin, and fetched from the pinned snapshot URL
  `https://snapshot.ubuntu.com/ubuntu/20261226T071500Z/<filename>`.

## What is extracted

The now-retired Python builder `compatibility/scripts/build_interfaces.py` parsed each
`.deb` statically in memory with Python 3.14 stdlib only (`ar`/tar readers and a direct
ELF64 little-endian reader). It never ran maintainer scripts, package binaries, or `dpkg`
maintainer code; maintainer script contents were not extracted or executed. The preserved
`dist/` records below are its historical generated outputs; no active rebuild command remains.

| Output under `compatibility/dist/` | Contents |
|---|---|
| `packages.jsonl.gz` | One record per selected package: exact inventory tie, source reference, all origins/selected origin, pinned URL/deb path, deb control fields, control-vs-index differences, conffiles, control member names (not script bodies), interface counts (including ELF classification and symbol composition), ELF/SONAME summaries, direct license files, and resolved cross-package doc-symlink license attribution. |
| `files.jsonl.gz` | Non-directory payload paths at their absolute installed locations (including `/usr/...`, `/etc/...`, `/var/...` and merged-/usr root symlinks such as `/bin`, `/lib`, `/lib64`, `/sbin`), type (regular/symlink/hardlink/special), mode, size, SHA-256 of regular files, symlink/hardlink target, and conffile flag. Directories are counted per package in `packages.jsonl.gz`; each package's root `.` tar entry is excluded, so archive content listings that include root will show one extra directory per package. |
| `elf.jsonl.gz` | One record per ELF payload: SHA-256/bytes/mode, ELF class/machine/type, `elf_classification` (`relocatable`, `pie-executable`, `shared-object`, `executable`, `core`, or `other`), entry point, interpreter, SONAME, DT_NEEDED list, RPATH/RUNPATH, dynamic flags (including `DF_1_STUB`/`DF_1_PIE`), and symbol counts. |
| `symbols.jsonl.gz` | Dynamic global/weak/unique symbols: ELF path, name, `version`, `version_hidden` (non-default version), `version_file` (version-providing/needed library), `version_source` (`verdef`/`verneed`/null), `version_definition_symbol`, `copy_relocation`, binding, type, visibility, defined/imported flag, size. Defined symbols with a VERNEED version node (copy relocations) now retain their `version`/`version_file` and are marked `copy_relocation: true`; summary `exported` counts all defined dynamic entries and is qualified by `defined_copy_relocations`/`defined_version_definition_symbols`/`defined_versioned_by_source`. |
| `headers.jsonl.gz` | Public `.h` paths under `/usr/include/`, with bytes and SHA-256. Declarations are not parsed yet. |
| `services.jsonl.gz` | Static public service/config descriptors: systemd units/drop-ins/enablement links/direct unit alias-or-mask links (`systemd-unit-link`, with `resolved_target`/`is_mask`), D-Bus activation services/policies/main bus configs (`dbus-main-config` with policies/includes/includedirs/limits/listen/auth fields)/interface XML, desktop/autostart entries, GNOME session descriptors, xdg-desktop-portal descriptors, SysV init scripts/links, udev rules (logical `rule_count` folding backslash continuations plus `physical_line_count`) and hwdb, systemd config fragments and links (`config-fragment-link`), polkit `.policy` XML plus static `.rules` files (`polkit-rules`/`polkit-rules-link` with action-subject fields), GSettings schemas plus overrides (`gsettings-override`/`-link`). |
| `licenses.jsonl.gz` + `licenses/*.copyright` | Every `/usr/share/doc/*/copyright` in the selected payloads: path, SHA-256/bytes, stored verbatim text, format (`dep5`/`freeform`), license expressions, copyright lines and heuristic hints. DEP-5 `Copyright:` fields are parsed structurally; freeform `copyright_lines` are extracted from old-style `Copyright:` blocks and notice-looking lines by a documented static heuristic (not a legal interpretation). |
| `behavior_criteria.json` | Validated copy of `criteria/behavior.json`: behavioral test criteria referencing real extracted interfaces; **not executed here**. |
| `summary.json` | Counts and distributions; authoritative for current totals and category/service/ELF/license metrics. |
| `coverage.json` | Machine-readable coverage metrics plus structured gaps (`gaps[]` root causes and closures). |
| `build.lock.json` | SHA-256/bytes/record counts for every output, input hashes, host parser identity, and `package_code_executed: false`. |

## Authentication chain and invariants

1. The inventory lane authenticates Ubuntu archive metadata through signed
   `InRelease`/`Release`, signed `Packages.xz`, and the pinned keyring; see
   `../inventory/PROVENANCE.md`.
2. The now-retired `fetch_debs.py` verified the pinned inventory identity: it checked that
   `inventory/dist/build.lock.json` agreed with `inventory/sources.lock.json` and
   `inventory/dist/inventory.jsonl.gz`, and loaded selected records by exact ID. It
   did **not** re-run `gpgv` itself; that is tracked as `C-GAP-AUTH-01` in
   `dist/coverage.json`.
3. Each `.deb` had to equal the selected record's `sha256`/`size_bytes` and the
   matching origin `sha256`; the retired `build_interfaces.py` re-verified every lock record
   against the inventory record hash, source, origins, categories, pinned URL and deb
   bytes before parsing. Historical tamper tests lived in the now-retired
   `tests/test_interfaces.py`; no active test suite remains.

## Reproduce and verify (historical; tooling retired)

The former Python workflow (`compatibility/scripts/fetch_debs.py`,
`compatibility/scripts/build_interfaces.py`, and `tests/test_interfaces.py`) was retired on
2026-12-27. No active in-repo command now downloads, verifies, rebuilds, or tests this
slice. Preserved `dist/` outputs, `debs.lock.json`, and build locks remain unchanged
historical artifacts; fresh verification/rebuild requires a Blood or another non-Python
replacement. Historically the commands were offline unless `--download` was needed to
materialize a missing pinned `.deb`; they did not install packages or change the host.
They verified existing debs + lock, deterministically rebuilt `dist/`, and ran integrity,
graph/schema, license, no-code-execution, fault-injection, and determinism tests.

To broaden or narrow scope, a future replacement must edit `selection.json` (exact
inventory IDs), update `debs.lock.json`/missing debs with hash verification, then rebuild
and test; it must refuse mismatched locks or inventory records rather than silently
widening scope.

## Verification follow-up: schema changes and residuals

These changes resolved the findings in
[`../verification/compatibility/REPORT.md`](../verification/compatibility/REPORT.md)
while preserving `selection.json`, `debs.lock.json` package/record IDs, and pinned
inputs. Output hashes and totals were regenerated by the now-retired Python builder under
`dist/` and recorded in `dist/build.lock.json`, `dist/summary.json`, and
`dist/coverage.json`; those files are preserved unchanged historical artifacts, and no
active rebuild/test command remains after the 2026-12-27 retirement.

- **ELF metadata (`elf.jsonl.gz`, `summary.json#/counts/elf`)**: `_FLAGS_1` now maps
  `DF_1_STUB` and `DF_1_PIE`; each ELF gains `elf_classification`; the misleading
  `pie_or_dynamic_loader_interpreter` / `shared_libraries_with_soname` summary labels
  were replaced by `pie_executables`, `shared_objects`, `relocatable_objects`,
  `executable_objects`, `core_objects`, `other_objects`, plus PIE/shared interpreter
  and SONAME composition counts (`pie_without_interpreter`,
  `shared_objects_with_interpreter`, `shared_objects_with_soname`, etc.). Package
  counts likewise replace the old mixed labels with `elf_classifications`,
  `shared_objects_with_soname`, `elf_with_interpreter`, and symbol-composition counts.
- **Symbol versions (`symbols.jsonl.gz`, `summary.json#/counts/symbols`)**: defined
  symbols whose versym references a VERNEED node now resolve `version`/`version_file`
  and carry `version_source`/`copy_relocation`; summary adds
  `defined_copy_relocations`, `defined_version_definition_symbols`, and
  `defined_versioned_by_source`. `exported` remains the count of defined dynamic
  entries (including copy relocations and version-definition markers) and is now
  qualified by those fields. All ELF metadata/flags/symbols were rechecked against
  host `readelf` on scratch-extracted primary payloads (development-only check, no
  package code executed).
- **Services/config (`services.jsonl.gz`, `summary.json#/counts/service_kinds`)**:
  added `systemd-unit-link` (direct alias/mask symlinks), `dbus-main-config`
  (system/session bus configs with policy blocks, includes/includedirs, limits,
  listen/auth/user/servicehelper/pidfile), `polkit-rules`/`polkit-rules-link`
  (static text fields from `.rules`), `gsettings-override`/`-link`, and
  `config-fragment-link`. D-Bus policy records also carry bus-config fields and
  `config_kind`; udev `rule_count` is now logical rules with continuations folded
  while `physical_line_count` preserves the old physical-line count. Summary adds
  `service_exec_references` (resolved/unresolved absolute Exec paths against the
  selected slice, with unresolved examples); portal activation paths resolve.
- **Licenses (`licenses.jsonl.gz`, `summary.json#/counts/licenses`)**: freeform
  `copyright_lines` are extracted by a static notice heuristic (old-style
  `Copyright:` blocks and notice-looking lines), and summary adds
  `freeform_with_copyright_lines` and `freeform_copyright_line_total`. This is a
  metadata heuristic, not a legal SPDX conclusion; DEP-5 parsing is unchanged.
- **Residuals**: no behavioral/VM/syscall/ABI-layout verdicts were executed; transitive
  dependency closure, full header API semantics, polkit JS/udev/GSettings runtime
  semantics, and legal SPDX review remain open (see [`GAPS.md`](GAPS.md) and
  `dist/coverage.json#/gaps`). The inventory trust-anchor caveat remains owned by the
  inventory lane; this lane still does not re-run `gpgv` itself (`C-GAP-AUTH-01`).
  Behavioral criteria remain specifications only (`dist/behavior_criteria.json#/executed`
  is `false`).

## Coverage, gaps, behavior, provenance

- [`GAPS.md`](GAPS.md): measured coverage limits and architectural gaps, with
  pointers to `dist/coverage.json`.
- [`BEHAVIOR.md`](BEHAVIOR.md): how the behavioral criteria in
  `dist/behavior_criteria.json` must be executed later on a disposable VM/BloodOS
  image (never against package bytes here).
- [`PROVENANCE.md`](PROVENANCE.md): provenance, license attribution status,
  no-system-change/no-code-execution record, and temporary tooling cleanup.

## Ownership and license status

This lane owns `compatibility/` only and reads `inventory/` only. Selected `.deb`
payloads and extracted copyright texts retain their upstream Ubuntu/package licenses
and attribution; no project license is asserted for the lane's preserved data/artifacts
(`G-LICENSE-02` in `../inventory/GAPS.md`, and `C-GAP-LICENSE-01` in
`dist/coverage.json`; retired Python scripts/tests are archived outside the tracked tree).
No commits, system changes, package installations, or delegation were performed.
