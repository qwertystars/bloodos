# Independent verification of `compatibility/service-providers/`

Date: 2026-12-26. **Python retirement note (2026-12-27):** the former Python
provider verifier, recheck tests, and privacy checker were removed from the public
tree; frozen historical evidence logs remain unchanged below.
[`run-service-providers.sh`](run-service-providers.sh) now performs shell-only
provider deb/JSON/evidence-presence and source-immutability checks with documented
reduced coverage pending Blood-native replacement.

Scope: read-only verification of
[`compatibility/service-providers/`](../../compatibility/service-providers/README.md)
against the preserved baseline [`compatibility/`](../../compatibility/README.md) and
regenerated [`inventory/`](../../inventory/README.md) records. All new writes are under
`verification/compatibility/`; the verification runner uses a private scratch directory
under `<checkout>/.bloodos/tmp/` (root resolved dynamically or via `BLOODOS_WORKSPACE_ROOT`)
that is removed on exit. No package code was executed (no
provider binary, maintainer script, unit, or D-Bus service was run), no host packages or
system files were changed, no Git writes/commits were made, and no delegation was used.
Prior verification evidence (`REPORT.md`, `RECHECK.md`, `evidence/`, `recheck-evidence/`,
and existing scripts/tests) was preserved unchanged; the 25-file prior-evidence hash
manifest checks `OK` in [`service-providers-evidence/prior-evidence-preserved.log`](service-providers-evidence/prior-evidence-preserved.log).

## Verdict

The service-provider evidence lane is statically consistent and independently
reproduces:

- **All six executable-provider targets** resolve to real executables in the seven
  hash-verified additional provider `.deb` payloads, and **exactly all 14 baseline
  unresolved `Exec` references** are covered with no missing, duplicate, or fabricated
  references. Five resolved files are x86-64 ELF PIE executables; the sixth,
  `/usr/bin/gnome-extensions-app`, is a 75-byte POSIX shell script (mode 0755) that
  invokes `/usr/bin/gjs -m /usr/share/gnome-shell/org.gnome.Extensions "$@"`, whose
  referenced paths are present in the combined payload set.
- **`/etc/modules` is the correct target** of the baseline symlink
  `/etc/modules-load.d/modules.conf -> ../modules`. The earlier `/etc/missing_modules`
  string was an error in a prior chat summary, not in any pre-existing repository
  artifact or payload; no pre-existing repository file, compatibility/service-providers
  file, or checked payload contained `/etc/missing_modules` (this report necessarily
  mentions it while documenting the reconciliation). The new lane's `/etc/modules`
  claim is correct and internally consistent.
- `/etc/modules` is **not** present in any selected baseline or additional provider
  payload, is not directly referenced by a unit condition, and is correctly classified
  `conditional_site_local_unresolved` rather than proven absent (no Contents index).
- Lane tests **11/11 pass**, the provider dataset rebuilds byte-for-byte (12 locked
  outputs + `build.lock.json`), and all 542 provider payload paths, controls, license
  hashes, common-license references, and lock/inventory ties match actual payload bytes.

## Reproduction and evidence

```sh
./verification/compatibility/run-service-providers.sh
```

- Historical independent static verifier (`scripts/verify_service_providers.py`,
  retired and removed from the public tree) used host `dpkg-deb` static
  extraction/control reading, `readelf`, and Python stdlib only, never executing
  package code. Frozen log:
  [`service-providers-evidence/independent-verify.log`](service-providers-evidence/independent-verify.log).
- Historical recheck tests (`tests/test_service_providers_recheck.py`, retired and
  removed; 5 new tests; together with prior retired `test_recheck.py`, 14/14 passed in
  [`service-providers-evidence/recheck-tests.log`](service-providers-evidence/recheck-tests.log)).
  Current `run-service-providers.sh` performs shell-only provider pin/evidence checks
  with reduced coverage; provider payload/static/rebuild re-verification awaits a
  Blood-native replacement.
- Lane tests: [`service-providers-evidence/provider-tests.log`](service-providers-evidence/provider-tests.log)
  (11/11 pass); offline fetch verification: [`service-providers-evidence/fetch.log`](service-providers-evidence/fetch.log);
  deterministic rebuild: [`service-providers-evidence/rebuild.log`](service-providers-evidence/rebuild.log);
  input/source identity and unchanged checks:
  [`service-providers-evidence/inputs.log`](service-providers-evidence/inputs.log),
  [`service-providers-evidence/inputs-unchanged.log`](service-providers-evidence/inputs-unchanged.log)
  (239 files hash-identical during the run).

## Reconciliation: `/etc/missing_modules` vs `/etc/modules`

| Check | Independent result |
|---|---|
| Actual symlink bytes | Extracted baseline `systemd\|259.9-0ubuntu0.1\|amd64` payload has `/etc/modules-load.d/modules.conf` as a symlink whose raw target is exactly `../modules` (10 bytes, hex `2e2e2f6d6f64756c6573`; mode 0777). |
| Resolution | From `/etc/modules-load.d`, `../modules` normalizes to **`/etc/modules`**. It is not `/etc/missing_modules` (no pre-existing repository artifact, lane doc, baseline/provider payload, or test string checked contained that name). |
| Package attribution | `/etc/modules-load.d/modules.conf` belongs to baseline `systemd\|259.9-0ubuntu0.1\|amd64` (recorded in `compatibility/dist/files.jsonl.gz` and confirmed by raw extraction). The target `/etc/modules` is absent from all 44 baseline `.deb` payloads and all 7 provider `.deb` payloads (including candidate `kmod\|34.2-2ubuntu2\|amd64`), verified from actual extraction and `dpkg-deb --contents`. Host read-only `dpkg-query -S /etc/modules` reports **no owner**; read-only corroboration only. |
| Archive-wide absence | **Not proven**: no Contents index exists in the pinned snapshot (`E-GAP-CONTENTS-01`); absence is proven only for selected/candidate payloads. The lane correctly sets `proven_absent_from_archive: false` and classifies it `conditional_site_local_unresolved`. |
| Unit conditions | Actual baseline `systemd-modules-load.service` (and alias `kmod.service -> systemd-modules-load.service`) has `ConditionCapability=CAP_SYS_MODULE`; `ConditionDirectoryNotEmpty` includes `\|/etc/modules-load.d` alongside `/lib`, `/usr/lib`, `/usr/local/lib`, `/run` modules-load dirs; `ConditionKernelCommandLine` includes `\|modules-load`, `\|modules_load`, `\|rd.modules-load`, `\|rd.modules_load`; `ExecStart=/usr/lib/systemd/systemd-modules-load`. No condition references `/etc/modules` or `/etc/missing_modules` directly; the directory gate is on `/etc/modules-load.d`, not the target file. |
| Lane record | `targets.json` records `target_path=/etc/modules`, `source_service_path=/etc/modules-load.d/modules.conf`, `source_link_target=../modules`; `resolutions.json` records one referencing config-fragment-link service, `kmod` candidate `matched: false`, `conditions: []`, `conditional_activation: false`, `proven_absent_from_archive: false`, status `conditional_site_local_unresolved`. `/etc/modules` is **not** counted among the 14 unresolved `Exec` references. |
| Prior evidence consistency | `REPORT.md`/`RECHECK.md` and prior `recheck-evidence` already name `/etc/modules`; no pre-existing repository artifact contains `/etc/missing_modules`. The prior chat summary typo is corrected here; no historical file was edited. |

Static nuance only: because the symlink exists in `/etc/modules-load.d`, that directory is
non-empty even though the resolved target `/etc/modules` is absent. No runtime check was
performed; behavior remains a documented gap (`E-GAP-BEHAVIOR-01`).

## Six executable providers and their activation conditions

All six resolved targets were checked against actual extracted provider payload bytes
and `readelf`; hashes/modes match `payload_index.jsonl.gz` and `resolutions.json`.

| Target | Provider (pinned inventory ID) | Resolved payload / type | Path resolution & relation evidence | Referencing units / conditions |
|---|---|---|---|---|
| `/bin/kill` | `procps\|2:4.0.4-9ubuntu1\|amd64` | `/usr/bin/kill`, ELF64 PIE, 0755, 22,992 B, sha256 `a69ef60b…b442f3` | Baseline `base-files` raw `/bin -> usr/bin`; `gdm3` **Depends** `procps` | 1 (`gdm.service` ExecReload): unconditional, no conditions, `-` failure prefix not used |
| `/usr/bin/gjs` | `gjs\|1.88.0-1\|amd64` | `/usr/bin/gjs` symlink raw `gjs-console` (0777) → `/usr/bin/gjs-console`, ELF64 PIE, 0755, 23,256 B, sha256 `afa278af…923d4c` | Provider symlink resolution; `gnome-shell` **Depends** `gjs`; source-chain `libgjs0` | 4 GNOME Shell D-Bus activation services: unconditional, no unit conditions |
| `/usr/bin/gnome-extensions-app` | `gnome-shell-extension-prefs\|50.1-0ubuntu1.5\|amd64` | Regular **POSIX shell script** (`#!/bin/sh`), 0755, 75 B, sha256 `0dce225f…8f3b`; invokes `/usr/bin/gjs -m /usr/share/gnome-shell/org.gnome.Extensions "$@"` | Direct provider payload; `gnome-shell` **Suggests** `gnome-shell-extension-prefs`; same source/version as selected gnome-shell | 1 (`org.gnome.Extensions.service`): unconditional, no unit conditions |
| `/usr/sbin/agetty` | `util-linux\|2.41.3-3ubuntu2.4\|amd64` | `/usr/sbin/agetty`, ELF64 PIE, 0755, 63,968 B, sha256 `d13d8b33…636bf9` | Direct provider payload; source-chain `systemd`→`mount` and `libglib2.0-0t64`→`libmount1` (same util-linux source) | 4 getty units: `console-getty` (`/dev/console`), `container-getty@` (`/dev/pts/%I`), `getty@` (`/dev/tty0`), `serial-getty@` (no `Condition*`); all use `-/usr/sbin/agetty`; target flagged conditional because ≥1 ref has conditions |
| `/usr/bin/kmod` | `kmod\|34.2-2ubuntu2\|amd64` | `/usr/bin/kmod`, ELF64 PIE, 0755, 174,472 B, sha256 `6edf6233…85bdc7` | Direct provider payload; no direct selected relation; source-chain `udev` **Depends** `libkmod2` (same kmod source) | 1 (`kmod-static-nodes.service`): `ConditionPathExists=/usr/bin/kmod`, `ConditionCapability=CAP_SYS_MODULE`, `ConditionFileNotEmpty=/lib/modules/%v/modules.devname`; no `-` prefix |
| `/usr/sbin/quotaon` | `quota\|4.09-1build1\|amd64` | `/usr/sbin/quotaon`, ELF64 PIE, 0755, 55,784 B, sha256 `4fafe8b8…4db3b9` | Direct provider payload; no direct/source-chain relation evidence | 2 (`quotaon-root.service` and `quotaon@.service`): only `quotaon@` has `ConditionPathExists=/usr/sbin/quotaon` (both have `ConditionPathExists=!/etc/initrd-release`); target flagged conditional; neither unit uses `-` prefix |

Additional static verification for the six executables:

- All five ELF files have `Machine: Advanced Micro Devices X86-64`, ELF64 little-endian,
  and interpreter `/lib64/ld-linux-x86-64.so.2` resolving in the baseline loader path.
- `/usr/bin/gnome-extensions-app` is the one non-ELF executable; its script dependencies
  `/bin/sh` (via baseline `/bin -> usr/bin` and `/usr/bin/sh -> dash`), `/usr/bin/gjs`
  (provider symlink), and `/usr/share/gnome-shell/org.gnome.Extensions` (baseline
  `gnome-shell-common`) all exist in the combined payload set.
- **Residual provider-closure limitation:** `gjs` `/usr/bin/gjs-console` has
  `DT_NEEDED libgjs.so.0`, which is **not** in the combined baseline + selected-provider
  payloads (it belongs to the separate `libgjs0` binary package not selected). This is an
  instance of the already-declared `E-GAP-PROVIDER-CLOSURE-01`, not a false path match;
  the lane's six targets are static payload resolutions, not a runtime closure verdict.
- All other `DT_NEEDED` entries for the ELF providers (`libc.so.6`, `libglib-2.0.so.0`,
  `libgobject-2.0.so.0`, `libgio-2.0.so.0`, `libsystemd.so.0`, `libcrypto.so.3`) resolve
  within the combined selected baseline + provider payload set.

## Coverage of the 14 baseline unresolved references

The baseline `compatibility/dist/summary.json#/counts/service_exec_references/unresolved_references`
contains 14 entries. Every entry appears exactly once as a `referencing_services` item
in `resolutions.json`, with identical tuple
(`service_inventory_id`, `service_path`, `exec_path`, `service_kind`), and the baseline
service file/record conditions were independently matched to raw extracted files:

| Target path | Referencing services | Count | Resolution |
|---|---|---:|---|
| `/bin/kill` | `gdm.service` | 1 | resolved provider payload (`procps`) |
| `/usr/bin/gjs` | `org.gnome.ScreenSaver`, `Shell.Extensions`, `Shell.Notifications`, `Shell.Screencast` D-Bus services | 4 | resolved provider payload (`gjs`, symlink → `gjs-console`) |
| `/usr/bin/gnome-extensions-app` | `org.gnome.Extensions.service` | 1 | resolved provider payload (`gnome-shell-extension-prefs`, shell script) |
| `/usr/sbin/agetty` | `console-getty`, `container-getty@`, `getty@`, `serial-getty@` | 4 | resolved provider payload (`util-linux`) |
| `/usr/bin/kmod` | `kmod-static-nodes.service` | 1 | resolved provider payload (`kmod`) |
| `/usr/sbin/quotaon` | `quotaon-root.service`, `quotaon@.service` | 2 | resolved provider payload (`quota`) |
| `/etc/rc.local` | `rc-local.service` | 1 | `conditional_admin_created` (no provider; `ConditionFileIsExecutable=/etc/rc.local`; no binary `initscripts` record; source `sysvinit\|3.15-5ubuntu1` declares `initscripts`) |
| **Total** | | **14** | **6 provider target paths cover 13/14 Exec refs; `/etc/rc.local` covers the remaining ref; `/etc/modules` is a separate config link, not an Exec ref** |

Target summary counts verified: statuses `resolved_provider_payload=6`,
`conditional_admin_created=1`, `conditional_site_local_unresolved=1`; activation
contexts `unconditional_provider_payload=3`, `conditional_provider_payload=3`,
`conditional_admin_created=1`, `conditional_site_local_unresolved=1`;
`proven_absent_unresolved=0`, `unresolved_not_proven_absent=1`.

## Integrity, provenance, and limitations

- Provider locks: 7 additional packages, 2,277,108 bytes; actual debs match `debs.lock.json`
  and inventory canonical record hashes; 7/7 raw `Packages.xz` records match
  SHA-256/Size/Filename/Source/origins; provider selection is disjoint from baseline
  selection.
- Provider payloads: 542 paths (508 regular, 34 symlink) match extracted bytes/modes/
  hashes/link targets; 7 control records match control tar bytes; no `/DEBIAN/` paths;
  no `/etc/modules` or `/etc/missing_modules` path.
- Licenses: 6 verbatim provider copyright files/stored copies match byte hashes; `kmod`
  `/usr/share/doc/kmod -> libkmod2` resolves to `libkmod2`'s stored copyright; all 7
  providers have direct or resolved attribution; 10 common-license references resolve in
  baseline `base-files`; no legal SPDX/legal review claimed.
- Coverage gaps `E-GAP-CONTENTS-01`, `E-GAP-ABSENCE-01`, `E-GAP-PROVIDER-CLOSURE-01`,
  `E-GAP-BEHAVIOR-01`, `E-GAP-LICENSE-01` are present in order in coverage.json and
  GAPS.md; `package_code_executed=false` and `behavioral_tests_executed=false`; scripts/tests
  AST scan shows no subprocess/exec/extractall/dpkg tool invocation and no `__pycache__`.
- **Not verified / residual:** no package code, maintainer scripts, systemd units, or
  D-Bus services were executed; no runtime/ABI/syscall behavior or install closure;
  no Contents index means archive-wide ownership/absence of `/etc/modules` or
  `/etc/rc.local` is unproven; `/usr/bin/gnome-extensions-app` is a wrapper script and
  `/usr/bin/gjs` still lacks `libgjs.so.0` in this static payload union; `/usr/sbin/agetty`
  and `/usr/sbin/quotaon` target-level "conditional" is an aggregate of heterogeneous
  unit conditions (some refs are unconditional by `Condition*`, though all agetty units
  ignore exec failure via `-` and quotaon-root has no provider-path condition).
