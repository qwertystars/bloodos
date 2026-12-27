# Coverage, gaps, and closure actions

**Python retirement note (2026-12-27):** the compatibility Python scripts and tests were
removed from the tracked tree (copies archived under
`.bloodos/work/python-retired/trust-research/`). Preserved `dist/` artifacts, locks, JSON
metadata, and evidence remain unchanged historical records; no active in-repo command
rebuilds or rechecks them. Closure actions below describe future work and require a Blood
or other non-Python replacement; historical closures/gaps cannot be re-verified with active
lane tooling.

Machine-readable coverage metrics and structured gaps live in
[`dist/coverage.json`](dist/coverage.json); authoritative generated totals live in
[`dist/summary.json`](dist/summary.json) and output hashes in
[`dist/build.lock.json`](dist/build.lock.json). This file explains the measured
limits without duplicating generated counts.

## What the initial inventory actually covers

- Exact pinned binary-package slice in [`selection.json`](selection.json), with
  package identity, source reference and archive origins tied to
  `inventory/dist/inventory.jsonl.gz` by full-record hash
  (`debs.lock.json#/packages`, `packages.jsonl.gz`).
- Actual payload paths, symlinks, hardlinks, file modes/sizes/SHA-256 and conffiles
  for that slice (`dist/files.jsonl.gz`).
- Static ELF metadata and dynamic symbol/version interfaces (`dist/elf.jsonl.gz`,
  `dist/symbols.jsonl.gz`), including interpreter, SONAME, DT_NEEDED, RPATH/RUNPATH,
  dynamic flags, GNU symbol version definitions/requirements, hidden versions and
  version-definition marker symbols.
- Public header path enumeration (`dist/headers.jsonl.gz`).
- Static service/config interface metadata for systemd, D-Bus, desktop/sessions,
  portals, SysV init, udev, config fragments, polkit and GSettings
  (`dist/services.jsonl.gz`).
- Verbatim copyright texts and structured license attribution for all selected
  packages, including symlinked doc-directory resolution within the selected slice
  (`dist/licenses.jsonl.gz`, `dist/licenses/`, `packages.jsonl.gz`).
- Behavioral test criteria referencing real interfaces (`dist/behavior_criteria.json`);
  see [`BEHAVIOR.md`](BEHAVIOR.md). They are **not executed** here.

## Structured gaps (see `dist/coverage.json#/gaps`)

### `C-GAP-SCOPE-01` — initial slice is not a rootfs or install closure

**Evidence:** `compatibility/selection.json`; `compatibility/dist/summary.json#/counts/packages`,
`#/counts/categories`, `#/counts/service_exec_references`;
`compatibility/dist/coverage.json#/gaps/0`.

**Root cause:** Scope is the hand-pinned package slice in `selection.json`, one
package version per name from the current snapshot. It intentionally starts with core
runtime, ELF loader, shell, init and graphical/session services, but does not contain
the full declared dependency closure for all services (for example display libraries,
`libsystemd-shared`, snap content, full Xorg, or the rest of the desktop seed). Some
selected service `Exec` references therefore resolve outside the slice; exact paths
are listed in `summary.json#/counts/service_exec_references/unresolved_references`
and this is a dependency-closure gap, not a missing selected path or portal activation
failure (all selected portal activation Exec paths resolve). It also excludes other
architectures, snaps, cloud/preinstalled images and kernel/initrd components.

**Closure:** Add explicit dependency-closure selection for each target edition,
include snap/channel origins separately where Ubuntu delivers them, and run full
install-solver verification against the inventory graph; re-check service `Exec`
references after expanding closure.

### `C-GAP-FILES-01` — no Contents index and no header declaration model

**Evidence:** `compatibility/dist/coverage.json#/gaps/1`;
`compatibility/dist/summary.json#/counts/files`, `#/counts/headers`.

**Root cause:** File ownership is known only for selected `.deb` payloads because
signed `Contents-amd64` indexes were not fetched. Paths cover the full payload
(including `/etc`, `/var`, and merged-/usr root symlinks such as `/bin`, `/lib`,
`/lib64`, `/sbin`), not only `/usr`. Directory entries are summarized per package,
not stored as individual records; each package's root `.` tar entry is excluded, so
content listings that include that root entry report one extra directory per package
(`dist/summary.json#/counts/directories`, `packages.jsonl.gz` counts). Public `.h`
files are enumerated by path and hash but C/C++ declarations, type layouts, macros and
includable APIs are not parsed.

**Closure:** Fetch signed `Contents-amd64` indexes for global ownership, then parse
headers/declarations or generate API summaries from headers plus compiler AST/BTF data.

### `C-GAP-ABI-01` — static symbols are not an ABI compatibility verdict

**Evidence:** `compatibility/dist/coverage.json#/gaps/2`;
`compatibility/dist/summary.json#/counts/elf`, `#/counts/symbols`;
`compatibility/dist/symbols.jsonl.gz`.

**Root cause:** SONAMEs, DT_NEEDED, interpreter paths, dynamic flags (including
`DF_1_STUB`/`DF_1_PIE`), PIE/shared/relocatable classification, defined/imported
dynamic symbols and GNU versions are extracted statically. Defined symbols whose
versym index is a VERNEED node (copy relocations) now retain `version`/`version_file`
and are marked `version_source: "verneed"`, `copy_relocation: true`; summary counts
qualify `exported` with copy-relocation/version-definition composition. No transitive
import-vs-export closure, symbol-size/type layout compatibility,
struct/bitfield/calling-convention check, C++ ABI/RTTI/exception behavior, TLS
relocation semantics, weak/IFUNC resolution behavior, or runtime loader verdict is
computed. Development-only cross-checks of all extracted ELF objects against host
`readelf`/`nm` on scratch copies are not part of the reproducible pipeline.

**Closure:** Build import/export closure per package set, compare type layouts using
debug/BTF or header analysis, and add compiled ABI probes plus VM behavior runs tied to
the same artifact hashes.

### `C-GAP-SERVICES-01` — static service/config metadata, not behavior

**Evidence:** `compatibility/dist/coverage.json#/gaps/3`;
`compatibility/dist/services.jsonl.gz`; `compatibility/dist/behavior_criteria.json`;
`compatibility/dist/coverage.json#/metrics/behavioral_tests_executed`.

**Root cause:** Static extraction now also covers direct systemd unit alias/mask
symlinks (`systemd-unit-link`), D-Bus main bus configs (`dbus-main-config` including
policies/includes/limits/listen/auth fields), polkit `.rules` text fields
(`polkit-rules`/`polkit-rules-link`), GSettings overrides (`gsettings-override`) and
config-fragment symlinks (`config-fragment-link`). Udev `rule_count` is logical rules
with backslash continuations folded, with `physical_line_count` separately recorded.
Unit ordering/socket activation, D-Bus policy enforcement, portal method semantics,
polkit JS rule execution, udev rule execution, GSettings defaults/types behavior,
display-manager/login/session startup and PipeWire/WirePlumber runtime behavior remain
unexecuted and unmodel-checked. Polkit rules expose static action/subject literals, not
executed predicates; GSettings schema extraction records key names/types but not
default values or backend behavior; udev extraction records logical counts/keys, not
rule semantics. Dependency packages not in the selection can be required to actually
run these services; see `C-GAP-SCOPE-01` and
`dist/summary.json#/counts/service_exec_references` for unresolved Exec references.

**Closure:** Execute the criteria in [`BEHAVIOR.md`](BEHAVIOR.md) inside a disposable
VM/boot image with full dependency closure (or BloodOS replacement) and attach logs
and hashes per criterion.

### `C-GAP-LICENSE-01` — copyright attribution is not legal SPDX review

**Evidence:** `compatibility/dist/coverage.json#/gaps/4`;
`compatibility/dist/licenses.jsonl.gz`; `compatibility/dist/licenses/`;
`compatibility/dist/summary.json#/counts/licenses`.

**Root cause:** Verbatim copyright texts are extracted and hash-tied from
`/usr/share/doc/*/copyright`; cross-package doc-directory symlinks resolve when the
target copyright is in the selected slice. DEP-5 `License:`/`Copyright:` fields are
parsed structurally; freeform `copyright_lines` are extracted from old-style
`Copyright:` blocks and notice-looking lines by a static heuristic, and freeform
license expressions remain literal `License:` lines or heuristic hints. The heuristic
may include license-text notices or miss unusual formats; no legal review or canonical
SPDX normalization has been performed (`dist/summary.json#/counts/licenses`), and wider
scopes could encounter doc symlinks to packages outside the selected slice.

**Closure:** Normalize every stored copyright text to reviewed SPDX expressions while
keeping verbatim attribution, and extend selection to cover any external doc-symlink
targets in broader scopes.

### `C-GAP-METADATA-01` — deb control vs inventory-normalized fields

**Evidence:** `compatibility/dist/coverage.json#/gaps/5`;
`compatibility/dist/packages.jsonl.gz` field
`control_vs_inventory_field_differences`; historical regression test
`test_packages_tie_to_selection_and_inventory` in the now-retired `tests/test_interfaces.py`.

**Root cause:** Some inventory-normalized fields differ from the `.deb` control fields
(for example the inventory keeps only the first `Description` line, normalizes
`Priority`/`Section`, or archive metadata overrides values). Both the parsed deb
control fields and the differences list are preserved rather than silently choosing
one.

**Closure:** Adopt an explicit normalization policy and distinguish archive overrides
from payload metadata in both datasets.

### `C-GAP-AUTH-01` — compatibility relies on inventory signature verification

**Evidence:** `compatibility/dist/coverage.json#/gaps/6`;
`compatibility/debs.lock.json#/inputs`;
historical retired `compatibility/scripts/fetch_debs.py` (`verify_inventory`).

**Root cause:** This lane pins the inventory source lock, index hash and canonical
record hashes, and historically verified `.deb` hashes against selected records. It did
not itself re-run `gpgv` on `InRelease`/`Release`; it trusted the inventory lane's
authenticated metadata pipeline and its documented provenance/trust-caveat records
(inventory re-verification and trust-anchor records remain owned by that lane). Both
lanes' Python scripts/tests are now retired, so active verification is unavailable in-repo.

**Closure:** Future work must recreate the inventory verification and compatibility
build/test pipeline in Blood or another non-Python implementation before CI reliance, or
add an optional verified-inventory call in that replacement; the retired
`inventory/scripts/fetch_primary.py`, inventory tests, and `fetch_debs.py` no longer exist
in the tracked tree.

### `C-GAP-TOOLING-01` — static-only extraction, no VM/runtime evidence

**Evidence:** `compatibility/dist/coverage.json#/gaps/7`;
`compatibility/dist/build.lock.json#/package_code_executed`;
`compatibility/dist/build.lock.json#/host_parser`;
`compatibility/dist/behavior_criteria.json#/executed`.

**Root cause:** The historical pipeline was scalar deterministic Python 3.14 stdlib
parsing over hash-verified archives and never executed package code; its scripts are now
retired. No active rebuild/parser exists and no booted-OS, syscall/GLIBC runtime, process
isolation or hardware/device evidence exists yet.

**Closure:** Recreate the extraction/verification pipeline in Blood or another non-Python
implementation, and run the behavioral criteria on a disposable VM/BloodOS test image with
recorded artifacts and logs.
