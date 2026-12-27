# Compatibility re-verification after regeneration

Date: 2026-12-26. **Python retirement note (2026-12-27):** the former Python
verifiers/tests (`scripts/verify.py`, `scripts/recheck.py`,
`tests/test_recheck.py`, `tests/test_service_providers_recheck.py`, and
`privacy_redaction_check.py`) were removed from the public tree; frozen
historical logs and hash manifests remain unchanged as historical evidence.
[`run.sh`](run.sh) and [`run-service-providers.sh`](run-service-providers.sh)
now perform shell-only pin/JSON/evidence-presence and source-immutability
checks with documented reduced coverage pending Blood-native replacement.

Scope: independent read-only recheck of regenerated
[`compatibility/`](../../compatibility/README.md) against the findings in the preserved
historical [`REPORT.md`](REPORT.md), the current regenerated [`inventory/`](../../inventory/README.md),
and the pinned `.deb` payloads. The original `REPORT.md`, `evidence/`, and original harness
copy (`scripts/run-historical.sh`) are preserved with their historical findings/hashes in
[`recheck-evidence/historical-hashes.sha256`](recheck-evidence/historical-hashes.sha256)
and frozen check in [`recheck-evidence/historical-preserved.log`](recheck-evidence/historical-preserved.log)
(that frozen manifest still names retired Python paths). Historical logs are under
[`recheck-evidence/`](recheck-evidence/). No package code was executed,
no system files or packages were changed, no commits were made, and no delegation was used.

## Verdict

All seven findings in the historical report are closed or explicitly reduced to
documented static-only residuals:

- Findings 1–6 are **closed** at the static-schema level and independently match raw
  `.deb` payloads / host `readelf` / `nm` (see table below).
- Finding 7 remains the intentional static-only limitation: behavior criteria are
  specifications (`executed=false`), not runtime/ABI evidence. The 14 unresolved
  service `Exec` references are now explicitly listed in
  `compatibility/dist/summary.json#/counts/service_exec_references/unresolved_references`
  and mapped to pinned package provenance below.
- The `verification/orchestration` opt-in failure was caused by stale assertions in
  the historical verifier and an isolation-hostile `git rev-parse HEAD` call, not by
  the regenerated compatibility data; the current harness passes the isolated suite
  when the copied source tree is stable (see orchestration section).

Current shell-only reproduction (offline, private scratch; no Python):

```sh
./verification/compatibility/run.sh
```

Historically the Python runner executed compatibility tests (27 passing), offline
lock verification, a byte-identical rebuild (52 locked outputs + `build.lock.json`),
the read-only inventory signature/checksum chain, the schema-aware independent recheck
(`scripts/recheck.py`), the recheck tests (`tests/test_recheck.py`), and
historical-evidence/source preservation checks. Those Python owners are retired;
the current shell runner checks pinned deb hashes/sizes, JSON validity, frozen
evidence presence, absence of active Python files, and source immutability, and
records reduced coverage. Historical results are in [`recheck-evidence/`](recheck-evidence/):
`compat-tests.log`, `compat-fetch.log`, `compat-rebuild.log`, `inventory-chain.log`,
`recheck-independent.log`, `recheck-tests.log`, `historical-preserved.log`,
`inputs.log`, `inputs-unchanged.log`, and `orchestration-opt-in-isolated.log`.

## Historical findings closure

| Original finding | Current status | Independent evidence |
|---|---|---|
| 1. `DF_1_PIE` omitted | **Closed.** All 356 ELFs match `readelf` metadata/classification/flags: 291 `pie-executable` (290 with interpreter, 1 without: `/usr/sbin/ldconfig`), 56 `shared-object` (1 with interpreter: `libc.so.6`, 42 with SONAME, 14 without), 9 `relocatable`, 0 executable/core/other; PIE flag mismatches 0. Old misleading summary keys absent. | [`recheck-evidence/recheck-independent.log`](recheck-evidence/recheck-independent.log) §ELF; historical `tests/test_recheck.py` `test_finding1_pie_flags_and_classification` (retired) |
| 2. Defined copy-relocation version loss | **Closed.** All 64,612 dynamic symbols match a readelf-derived multiset including new `version_source`/`copy_relocation`; all 1,633 defined VERNEED symbols have `copy_relocation=true`, `version_source="verneed"`, `version`+`version_file` non-null; e.g. `bash` `stdout@GLIBC_2.2.5`/`libc.so.6` and `BC@NCURSES6_TINFO_5.0.19991023`/`libtinfo.so.6`; `base-files` `locale-check` `stderr`; summary `defined_copy_relocations=1633`, `defined_versioned_by_source={verdef:19627, verneed:1633}`; `exported_versioned=21260`, `exported_unversioned=9364`. | [`recheck-evidence/recheck-independent.log`](recheck-evidence/recheck-independent.log) §ELF; `test_finding2_copy_relocation_schema_and_versions` |
| 3. udev physical-line overcount | **Closed.** Independent continuation-folding gives 874 logical rules and 955 nonblank/non-comment physical lines across 50 rule files; `rule_keys` match per file; samples `60-evdev.rules` 8/16, `71-seat.rules` 24/32, `70-uaccess.rules` 44/45. `physical_line_count` is nonblank/non-comment lines (comments/blank excluded). | [`recheck-evidence/recheck-independent.log`](recheck-evidence/recheck-independent.log) §services; `test_finding3_udev_logical_and_physical_counts` |
| 4. Omitted service/config descriptors | **Closed.** 559 service records now include all 14 `systemd-unit-link` alias/mask symlinks, 2 `dbus-main-config`, 4 `polkit-rules` + 1 `polkit-rules-link`, 3 `gsettings-override`, 1 `config-fragment-link`; independent raw XML/regex/symlink checks match all fields (D-Bus policies/includes/limits/listen/auth, polkit action/subject fields, override values, resolved target/mask). | [`recheck-evidence/recheck-independent.log`](recheck-evidence/recheck-independent.log) §services; `test_finding4_service_descriptor_coverage` |
| 5. Misleading ELF summary labels / missing REL count | **Closed.** New fields recomputed from `readelf` header/classification: `relocatable_objects=9`, `pie_executables=291`, `shared_objects=56`, `pie_with_interpreter=290`, `pie_without_interpreter=1`, `shared_objects_with_interpreter=1`, `shared_objects_with_soname=42`, `shared_objects_without_soname=14`; old `pie_or_dynamic_loader_interpreter`/`shared_libraries_with_soname` absent from `summary.json`; package counts use `elf_classifications`/`elf_with_interpreter`/`shared_objects_with_soname` and qualified symbol counts. | [`recheck-evidence/recheck-independent.log`](recheck-evidence/recheck-independent.log) §ELF/§summary; `test_finding1...`, `test_finding5_and_finding6_and_residuals` |
| 6. Freeform copyright lines empty / doc accuracy | **Closed at metadata level.** All 10 freeform files now have `copyright_lines` (501 total); every extracted line is grounded in raw bytes (source line or `Copyright:` field value); DEP-5 expressions/copyright_lines match independent parser; README now documents full payload paths, root-directory exclusion, and freeform heuristic. Residual heuristic limits noted below. | [`recheck-evidence/recheck-independent.log`](recheck-evidence/recheck-independent.log) §licenses; `test_finding5_and_finding6_and_residuals` |
| 7. Behavioral criteria unexecuted / slice closure | **Open by design.** 9 criteria / 79 refs all resolve, `executed=false`, static preconditions resolve, all 4 portal activation Exec paths resolve; 117 selected service Exec refs: 103 resolved / 14 unresolved (7 unique paths), now exposed in summary/coverage/GAPS; no behavior/ABI/VM execution. | [`recheck-evidence/recheck-independent.log`](recheck-evidence/recheck-independent.log) §criteria/§provenance; `test_unresolved_service_references_and_provenance_limits` |

Additional independent integrity checks repeated on the current regenerated outputs:
44 `.deb` controls and 7,234 payload entries match static extraction (hashes, modes,
symlinks, hardlinks, conffiles, control-vs-inventory diffs); 1,521 headers match bytes;
42 copyright files/stored copies match hashes; 44 packages retain direct/resolved
licensing; 14 common-license references resolve; summary/coverage counts recomputed
from records match; inventory chain re-verification still reports 48 files and both
keys. The compatibility lane's own suite now has 27 tests, all passing, and the full
dataset rebuilds byte-for-byte (52 outputs + lock).

## Remaining unresolved service Exec paths and package provenance

`summary.json#/counts/service_exec_references` records 14 unresolved references
(7 unique paths) from `systemd-unit`/`dbus-service` Exec paths. Pinned provider
records below are from regenerated `inventory/dist/inventory.jsonl.gz`; full hashes
and origins are in [`recheck-evidence/recheck-independent.log`](recheck-evidence/recheck-independent.log)
§provenance. Host `dpkg-query -S` was used only as read-only corroboration; the
pinned snapshot has no Contents index (`C-GAP-FILES-01`), so file ownership is not
independently proven by a signed file list.

| Unresolved path | Referencing services | Provider candidate / pinned record | Relation or gating evidence | Confidence / limitation |
|---|---|---|---|---|
| `/bin/kill` | `gdm3` `gdm.service` (ExecReload) | `procps` `procps\|2:4.0.4-9ubuntu1\|amd64` sha256 `471b0280…f1da90`, 710224 B, resolute/main | Selected `gdm3` **Depends** `procps`; `base-files` `/bin -> usr/bin`; host `dpkg-query -S /usr/bin/kill -> procps` | Strong relation + host file ownership; pinned Contents absent |
| `/usr/bin/gjs` | `gnome-shell` 4 D-Bus services | `gjs` `gjs\|1.88.0-1\|amd64` sha256 `8fe90b1c…49767`, 120214 B, resolute/main | Selected `gnome-shell` **Depends** `gjs (>= 1.87.1)`; host owns `/usr/bin/gjs` | Strong relation + host file ownership; pinned Contents absent |
| `/usr/bin/gnome-extensions-app` | `gnome-shell` `org.gnome.Extensions.service` | `gnome-shell-extension-prefs` `gnome-shell-extension-prefs\|50.1-0ubuntu1.5\|amd64` sha256 `dd0cfbc8…93541`, 12692 B, resolute-security/updates universe, source `gnome-shell\|50.1-0ubuntu1.5` | Selected `gnome-shell` **Suggests** `gnome-shell-extension-prefs`; same source/version as selected gnome-shell | Candidate inferred; host not installed and no Contents proof |
| `/usr/sbin/agetty` | `systemd` `getty@`, `console-getty`, `serial-getty@` | `util-linux` `util-linux\|2.41.3-3ubuntu2.4\|amd64` sha256 `d03dfe1b…d3325`, 1070276 B, resolute-security/updates main | Selected `systemd` **Depends** `mount` (source `util-linux\|2.41.3-3ubuntu2.4`); host owns `/usr/sbin/agetty`; ExecStart uses `-/usr/sbin/agetty` (failure ignored) | Distributions chain + host ownership; no direct util-linux Depends |
| `/usr/bin/kmod` | `systemd` `kmod-static-nodes.service` | `kmod` `kmod\|34.2-2ubuntu2\|amd64` sha256 `5595fb6b…ae91`, 100832 B, resolute/main | Unit has `ConditionPathExists=/usr/bin/kmod`; host owns `/usr/bin/kmod` | Unit skipped when absent; no selected relation; Contents absent |
| `/usr/sbin/quotaon` | `systemd` `quotaon@.service`, `quotaon-root.service` | `quota` `quota\|4.09-1build1\|amd64` sha256 `88b702cb…e3cd2c`, 211980 B, resolute/main | `quotaon@.service` has `ConditionPathExists=/usr/sbin/quotaon`; `quotaon-root.service` has no such condition; no selected relation; host not installed | Candidate inferred from package name/description; `quotaon-root.service` not enabled by selection; no host/Contents proof |
| `/etc/rc.local` | `systemd` `rc-local.service` | none (no binary `initscripts` record in snapshot; source `sysvinit` lists an `initscripts` binary) | Unit has `ConditionFileIsExecutable=/etc/rc.local`; generator comment says pulled only if local file is executable; host not owned | Optional admin-created local hook, not a selected-package dependency |

Other check: 4 `desktop-entry`/autostart Exec tokens are all resolved in the slice,
though `service_exec_references` currently sums only `systemd-unit` and `dbus-service`
Exec paths. The added `config-fragment-link` target `/etc/modules` is also absent from
the selected slice (not an Exec path and not included in the 117 summary references).

## Residual limitations / counterexamples (current schema)

- **Freeform copyright heuristic:** 501 extracted lines are grounded, but 2 lines are
  bare continuation fragments without a `copyright`/`©` token
  (`2019-2025 Jan Alexander Steffens (heftig)` in `gnome-session` and
  `gnome-session-bin`), and at least one actual notice is missed:
  `libcrypt1` `/usr/share/doc/libcrypt1/copyright` line
  `* Copyright <vt at altlinux.org>; 0-clause BSD:` (the notice regex requires a
  digit/uppercase/© after `Copyright`). It remains a documented static heuristic, not
  legal review.
- **`version_file` wording:** all 19,627 `version_source="verdef"` symbols have
  `version_file=null` (verified `verdef version_file non-null=0`); the README phrase
  "`version_file` (version-providing/needed library)" could be read as applying to
  definitions too. Data is consistent with VERNEED-only file attribution; clarify
  wording to "VERNEED library (imports/copy relocations)".
- **Udev count wording:** `physical_line_count` is nonblank/non-comment physical
  lines (955), not total text lines including comments/blanks.
- **Static-only:** no behavior/VM/ABI-layout/syscall or polkit JS/udev/GSettings
  execution; criteria remain specifications. Inventory signature chain was re-run
  through `inventory/scripts/fetch_primary.py`; the documented residual trust-anchor
  caveat (`G-TRUST-01`/external anchor provenance) remains owned by the inventory
  lane, not independently re-rooted here.
- **Concurrent source drift:** during recheck, other lanes edited `inventory/` files
  (`inventory/scripts/verify_external_trust.py`, `inventory/trust/scope-evidence.json`)
  while an isolated orchestration check was running; orchestrator
  `source_integrity.unchanged` therefore flagged those runs even though the
  compatibility step itself exited 0. The stable-input run recorded in
  `orchestration-opt-in-isolated.log` passed with `unchanged=true`.

## Orchestration opt-in `verification-compatibility` failure and harness fix

The failure recorded in [`verification/orchestration/REPORT.md`](../orchestration/REPORT.md)
(`evidence/opt-in/verification-compatibility.json`, 09:09:55–09:10:21Z,
`RESULT: FAIL (10 errors)`) was reproduced in diagnostics as **stale verifier
assertions**, not a compatibility data failure:

1. The preserved historical `verification/compatibility/scripts/verify.py` assumed the
   pre-regeneration schema. It compared freeform `copyright_lines` (now populated by
   the documented heuristic) against an old independent parser returning `[]`, producing
   10 errors, and still reported resolved old service omissions as findings.
2. The old `run.sh` called `git rev-parse HEAD` in the orchestration isolated copy
   (which contains no `.git`), producing `fatal: not a git repository` and a blank
   provenance field (D10 in the orchestration report).
3. The old runner wrote to the historical `evidence/` directory, which would overwrite
   historical logs if rerun in place.

Corrections made only under `verification/compatibility/`:

- Historically preserved `REPORT.md`, `evidence/`, and `scripts/verify.py`;
  archived the original harness as `scripts/run-historical.sh` and added then-current
  schema-aware `scripts/recheck.py` plus `tests/test_recheck.py` (the Python verifier/
  recheck/tests were later removed under Python retirement; `run-historical.sh` now
  provides shell-only reduced checks).
- Updated `run.sh` to run the recheck, write only to `recheck-evidence/`, avoid
  requiring `.git` (use `BLOODOS_SOURCE_REV` or explicit "isolated copy" label),
  snapshot/hash `compatibility/`, `inventory/`, and non-log
  `verification/compatibility/` sources before/after, and verify historical hashes.
- Historical independent isolated orchestration run (stable inputs,
  2026-12-26T09:24:27Z; former Python orchestration harness command, now retired
  and not an active command) recorded **pass**, step `compatibility-verification-run` exit 0,
  duration 30,033 ms, `source_integrity.unchanged=true` (paths
  `verification/compatibility`, `compatibility`, `inventory`, sha256
  `3c879c16…c817`), scratch removed. Evidence:
  [`recheck-evidence/orchestration-opt-in-isolated.log`](recheck-evidence/orchestration-opt-in-isolated.log).
  A subsequent run during concurrent inventory edits passed its step (exit 0) but was
  marked `source_tree_modified` by the orchestrator because another lane changed
  `inventory/trust/scope-evidence.json`; this is external source drift, not the
  compatibility harness. No edits to `coordination/` or `verification/orchestration/`
  were made.

### Required copy paths and prerequisites for the central owner

- **Required copy/preserve paths:** `verification/compatibility`, `compatibility`,
  `inventory` (already declared in `coordination/orchestration.json` for suite
  `verification-compatibility`). No `.git`, `coordination/`, or other lane is needed;
  the isolated copy works with historical evidence and new recheck logs present.
- **Required tools after Python retirement:** `tool:bash`, `tool:jq`,
  `tool:sha256sum`/coreutils/findutils, `tool:dpkg-deb`, `tool:readelf`, `tool:nm`,
  `tool:gpgv`. The historical orchestration suite declaration may still list
  `tool:python3` outside this lane until coordination is updated.
- **POSIX/coreutils/findutils utilities used by `run.sh`** (present on host; consider
  explicit declarations if orchestrator enforces strict prerequisites):
  `mktemp`, `mkdir`, `chmod`, `rm`, `find`, `sort`, `xargs`, `sha256sum`, `diff`,
  `tail`, `head`, `cat`, `wc`. `git` is optional and no longer invoked when absent.
- **Historical optional host corroboration:** `dpkg-query` was used for read-only
  host package-owner checks in retired `recheck.py`; it is not invoked by the
  current shell runner. No network, package installation, or system writes are
  required.
- **Timeout:** existing 150 s suite timeout is ample (~30 s observed isolated run).
- **Write boundary:** runner writes only inside its private scratch and inside the
  copied `verification/compatibility/recheck-evidence/` directory; original source
  integrity remained unchanged in the stable isolated run.

## Evidence index

- Historical preserved: [`REPORT.md`](REPORT.md), [`evidence/`](evidence/),
  [`scripts/run-historical.sh`](scripts/run-historical.sh),
  frozen hashes in [`recheck-evidence/historical-hashes.sha256`](recheck-evidence/historical-hashes.sha256)
  and frozen check in [`recheck-evidence/historical-preserved.log`](recheck-evidence/historical-preserved.log).
  The retired Python verifier `scripts/verify.py` was removed from the public tree;
  its frozen hash remains in the historical manifest.
- Historical independent recheck logs: [`recheck-evidence/recheck-independent.log`](recheck-evidence/recheck-independent.log),
  [`recheck-evidence/recheck-tests.log`](recheck-evidence/recheck-tests.log);
  former owners `scripts/recheck.py` and `tests/test_recheck.py` were removed under
  Python retirement.
- Compatibility suite/rebuild/inventory chain:
  [`recheck-evidence/compat-tests.log`](recheck-evidence/compat-tests.log),
  [`recheck-evidence/compat-fetch.log`](recheck-evidence/compat-fetch.log),
  [`recheck-evidence/compat-rebuild.log`](recheck-evidence/compat-rebuild.log),
  [`recheck-evidence/inventory-chain.log`](recheck-evidence/inventory-chain.log).
- Harness/input integrity:
  [`recheck-evidence/inputs.log`](recheck-evidence/inputs.log),
  [`recheck-evidence/inputs-unchanged.log`](recheck-evidence/inputs-unchanged.log),
  [`recheck-evidence/orchestration-opt-in-isolated.log`](recheck-evidence/orchestration-opt-in-isolated.log).
