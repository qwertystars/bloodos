# Independent verification of `compatibility/`

> **Python retirement note (2026-12-27):** the former Python verifier
> (`scripts/verify.py`), recheck scripts, tests, and Python tooling were removed
> from the public tree under the Python-retirement requirement. Frozen historical
> evidence logs remain unchanged below; [`run.sh`](run.sh) now performs shell-only
> pin/JSON/preservation checks with explicitly reduced coverage pending
> Blood-native replacement.

Scope: read-only verification of [`compatibility/`](../../compatibility/README.md) against the regenerated [`inventory/`](../../inventory/README.md) and the actual pinned `.deb` payloads. The only repository writes are under `verification/compatibility/`; all extraction and rebuilds ran in a private scratch directory under `~/.cache/tmp/opencode/` that was removed on exit. No package code was executed, no host packages or system files were changed, no commits were made, and no delegation was used.

## Verification outcome

The static extraction, pinning, hash/attribution integrity, and determinism checks reproduce cleanly. The lane's 21 tests pass, the full dataset rebuilds byte-for-byte in scratch, all 44 selected `.deb` records tie to the regenerated inventory and raw `Packages.xz` metadata, and every payload file/header/copyright/service record checked matches the extracted bytes. Independent `readelf`/`nm` checks confirm all 356 ELF headers/dynamic entries and all 64,612 non-local dynamic symbols except for concrete metadata gaps listed below.

I found several concrete defects and coverage omissions, most importantly:

1. `dynamic_flags_1` omits `DF_1_PIE` on all 291 PIE objects.
2. 1,633 defined copy-relocation symbols lose their VERNEED version/version library.
3. udev `rule_count` overcounts logical rules (19/50 files; 955 recorded vs 874 logical).
4. Service/config extraction omits systemd unit alias/mask symlinks, polkit `.rules`, D-Bus main policy configs, GSettings overrides, and a config-fragment symlink.
5. The `pie_or_dynamic_loader_interpreter` summary metric is computed as `with_interpreter` and is not a PIE count; `elf_summary` also omits the 9 `REL` objects.
6. Freeform copyright files have no extracted `copyright_lines` (10/10), and documentation/count wording has minor inaccuracies.

## Reproduction

```sh
./verification/compatibility/run.sh
```

Historically `run.sh` ran the lane tests, offline deb/lock verification, a deterministic rebuild into private scratch, the inventory signature/checksum chain (read-only), and `scripts/verify.py`; it then proved `compatibility/` hashes were unchanged. The former independent Python script never invoked any extracted binary or maintainer script; tool and input identities are preserved in [`evidence/inputs.log`](evidence/inputs.log). After Python retirement, `run.sh` performs shell-only pinned-deb/JSON/evidence-presence and source-immutability checks; full extraction/rebuild/independent static verification is deferred to a Blood-native replacement (reduced coverage).

## Independently confirmed

| Check | Result | Evidence |
|---|---|---|
| Lane test suite | 21/21 tests pass (7.6s), including tamper rejection and byte-deterministic rebuild | [`evidence/compat-tests.log`](evidence/compat-tests.log), `compatibility/tests/test_interfaces.py` |
| Offline deb/lock verification | 44 debs, 29,295,784 bytes verified from pinned lock | [`evidence/compat-fetch.log`](evidence/compat-fetch.log) |
| Deterministic rebuild | Scratch rebuild byte-identical to `compatibility/dist/` (52 locked outputs + `build.lock.json`) | [`evidence/compat-rebuild.log`](evidence/compat-rebuild.log) |
| Regenerated inventory | 13 inventory outputs and 48 raw primary files hash-match `inventory/dist/build.lock.json` / `inventory/sources.lock.json`; inventory index hash `4f4c…ccef` matches compatibility locks | [`evidence/independent-verify.log`](evidence/independent-verify.log) §inputs, [`evidence/inputs.log`](evidence/inputs.log) |
| Signature/checksum chain | Inventory `fetch_primary.py` verifies 48 files, four suites, archive key `F6EC…BC93C` and CD key `843938…E21092` | [`evidence/inventory-chain.log`](evidence/inventory-chain.log); trust-anchor caveat in [`inventory/PROVENANCE.md`](../../inventory/PROVENANCE.md) and `G-TRUST-01` remains |
| Raw `Packages.xz` metadata | 16 binary indexes parsed independently; 44/44 selected records match raw `SHA256`/`Size`/`Filename`/`Section`/`Source` and origin sets; actual deb bytes match | [`evidence/independent-verify.log`](evidence/independent-verify.log) §raw Packages; origin counts `{1: 25, 2: 19}` |
| Selection/record ties | 44 unique records; canonical full-record SHA-256, source, categories, pinned snapshot URL, origin and actual deb SHA-256/size all match `debs.lock.json` | `scripts/verify.py` `check_locks`; [`evidence/independent-verify.log`](evidence/independent-verify.log) |
| Deb control/payload | 44 control records and 7,234 payload entries match static extraction: control hash/fields, control members, conffiles, modes, symlinks, hardlink inodes, regular-file SHA-256/size | [`evidence/independent-verify.log`](evidence/independent-verify.log) §control/payload |
| Public headers | 1,521 `/usr/include/*.h` files match extracted bytes/hashes and file records | [`evidence/independent-verify.log`](evidence/independent-verify.log) §headers |
| ELF metadata | All 356 ELF objects match `readelf` for class, endianness, type, machine, entry point, section count, interpreter, `DT_NEEDED`, `SONAME`, `RPATH`, `RUNPATH` | [`evidence/independent-verify.log`](evidence/independent-verify.log) §ELF |
| Loader paths | `/lib64/ld-linux-x86-64.so.2` and `/usr/lib64/ld-linux-x86-64.so.2` resolve to `/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2`; all 291 `PT_INTERP` references use `/lib64/ld-linux-x86-64.so.2`; `/sbin/init -> /usr/lib/systemd/systemd`; `/bin/sh -> /usr/bin/dash` | [`evidence/independent-verify.log`](evidence/independent-verify.log) §ELF sample lines |
| Representative symbols | `readelf`/`nm` confirm `__libc_start_main@@GLIBC_2.34`, `printf@@GLIBC_2.2.5`, `memcpy@@GLIBC_2.14` (IFUNC), `SSL_connect@OPENSSL_3.0.0`, `_ZSt4cout@GLIBCXX_3.4`, unversioned `deflate`, `sd_notify@LIBSYSTEMD_209`, `dbus_bus_get@LIBDBUS_1_3`, `crypt@XCRYPT_2.0`, `selinux_check_access@LIBSELINUX_1.0`, `udev_new@LIBUDEV_183` | [`evidence/independent-verify.log`](evidence/independent-verify.log) §ELF sample lines; `scripts/verify.py` `check_elves` |
| Dynamic symbols (all) | 64,612 readelf non-local symbols vs 64,612 records; all names/versions/bindings/types/visibility/size/defined/version-definition fields agree except the 1,633 defined copy-relocation cases in finding 2 | [`evidence/independent-verify.log`](evidence/independent-verify.log) §ELF |
| Licenses | 42 payload copyright files and stored copies are byte/hash-identical; 27 doc symlinks checked; 2 cross-package doc-directory attributions (`libgcc-s1`, `libstdc++6` → `gcc-16-base`) resolve; all 44 packages have direct or resolved attribution; all 14 referenced common-license paths exist in `base-files`; DEP-5/freeform format, expression sets and DEP-5 copyright lines match an independent parser | [`evidence/independent-verify.log`](evidence/independent-verify.log) §licenses; `scripts/verify.py` `check_licenses` |
| Services | 534 records exist, are unique, and match payload hashes/sizes/link targets; independently enumerated family counts match for systemd regular units/drop-ins/enablement links, D-Bus activation services/policies/interfaces, desktop/session/portal entries, sysv script, udev rules/hwdb, config fragments, polkit `.policy`, GSettings schemas; representative raw fields verified (`dbus.socket`, `gdm.service`, `gnome.portal`) | [`evidence/independent-verify.log`](evidence/independent-verify.log) §services; `scripts/verify.py` `check_services` |
| Behavior criteria | 9 criteria / 79 interface refs all resolve to existing paths/ELFs/defined default-exported symbols/services; categories cover selection + license-attribution; `executed=false`; static preconditions (merged-/usr loader, libc linker script, coreutils chain, license targets, 4 portal activation Exec paths) verified; `dist/behavior_criteria.json` is semantically equal to `criteria/behavior.json` | [`evidence/independent-verify.log`](evidence/independent-verify.log) §behavior; `scripts/verify.py` `check_criteria` |
| Counts | All `summary.json` and `coverage.json` counts recomputed from records and matched; gap IDs/order match `GAPS.md` | [`evidence/independent-verify.log`](evidence/independent-verify.log) §summary |
| No package code execution | AST/source scan of `compatibility/scripts/*.py` and tests: no `subprocess`/`pty`/`multiprocessing`, no `os.system`/`popen`/exec, no `extractall`, no `dpkg-deb`; no `__pycache__`; `compatibility/` hash-unchanged (108 files) | [`evidence/independent-verify.log`](evidence/independent-verify.log) §no-execution, [`evidence/inputs-unchanged.log`](evidence/inputs-unchanged.log) |

## Concrete defects and counterexamples

### 1. `dynamic_flags_1` omits `DF_1_PIE` (291 ELF objects)

`compatibility/scripts/debstatic.py` `parse_elf` maps `DT_FLAGS_1` through `_FLAGS_1`, which has no bit for `DF_1_PIE` (`0x08000000`, nor `DF_1_STUB` `0x04000000`). Independent `readelf -dW` reports `Flags: NOW PIE` for 291 objects, while `elf.jsonl.gz` records only `["NOW"]` (or no PIE flag). Example: `libc-bin` `/usr/sbin/ldconfig` at `elf.jsonl.gz` vs [`evidence/independent-verify.log`](evidence/independent-verify.log) `FINDING dynamic_flags_1 omissions`; `base-files` `/usr/bin/locale-check` and `dash` `/usr/bin/dash` show the same. This is a metadata incompleteness defect, not a symbol-resolution error. Closure: add `DF_1_STUB`/`DF_1_PIE` (and test flag extraction against `readelf`).

### 2. Defined copy-relocation symbols lose their VERNEED version/library (1,633 symbols)

In `debstatic.py` `parse_elf`, defined symbols look up `verdef_map` only; `verneed_map` is used only for undefined imports. Executables contain defined `OBJECT` copy-relocation symbols whose `versym` index refers to a VERNEED node rather than a VERDEF node. Independent `readelf --dyn-syms` reports e.g. `stderr@GLIBC_2.2.5 (2)` in `base-files` `/usr/bin/locale-check`; `symbols.jsonl.gz` records `defined: true, version: null, version_file: null` (and includes it in `exported_unversioned`). This affects 1,633 symbols in 247 ELFs across 18 packages (e.g. `gnu-coreutils` 852, `systemd` 511; `bash` `stdout@GLIBC_2.2.5`, `BC@NCURSES6_TINFO_5.0.19991023`). Counterexample is reproducible from [`evidence/independent-verify.log`](evidence/independent-verify.log) §ELF and `scripts/verify.py` `check_elves`. Closure: resolve VERNEED version/file for defined symbols too, or explicitly rename/qualify the fields and documented export counts so `version`/`version_file` claims are not overstated.

### 3. udev `rule_count` counts physical lines, not logical rules (19/50 files)

`compatibility/scripts/build_interfaces.py` `classify_service` counts every non-empty, non-comment line as a rule; backslash continuations are counted separately. Independently folding continuations gives 874 logical rules across the 50 rule files versus 955 recorded; 19 files are affected. Examples: `udev` `/usr/lib/udev/rules.d/60-evdev.rules` records 16 vs 8 logical; `systemd` `/usr/lib/udev/rules.d/71-seat.rules` 32 vs 24; `70-uaccess.rules` 45 vs 44. Evidence: [`evidence/independent-verify.log`](evidence/independent-verify.log) §services. `rule_keys` was not audited for all continuation semantics; closure: join continued lines or relabel the metric as physical lines.

### 4. Service/config extraction omits adjacent public descriptors

Independent enumeration from the same payloads shows these absent from `services.jsonl.gz` (see [`evidence/independent-verify.log`](evidence/independent-verify.log) §services `FINDING service omissions`):

- **14 direct systemd unit alias/mask symlinks** directly under unit directories: e.g. `gdm3 /usr/lib/systemd/system/gdm3.service -> gdm.service`, `systemd default.target -> graphical.target`, `cryptdisks.service -> /dev/null`, `dbus-org.freedesktop.login1.service -> systemd-logind.service`. Only regular unit files (268) are recorded; enablement links are recorded, direct alias/mask links are skipped.
- **5 polkit `.rules` files** under `/usr/share/polkit-1/rules.d/` (e.g. `gdm3 /usr/share/polkit-1/rules.d/20-gdm.rules`, `systemd /usr/share/polkit-1/rules.d/empower.rules`, `systemd-networkd.rules`); only `.policy` action XML (12) is parsed, so authorization-rule diagnostics are absent from the promised "polkit policies" coverage.
- **2 D-Bus main configs** `/usr/share/dbus-1/system.conf` and `/usr/share/dbus-1/session.conf`, which contain 4 and 1 `<policy>` blocks respectively (plus includes); the 9 `dbus-policy` records cover only `system.d/...`/`session.d/...`.
- **3 GSettings override files** (`*.gschema.override`) and **1 config-fragment symlink** (`/etc/modules-load.d/modules.conf -> ../modules`).

These are coverage omissions relative to [`compatibility/README.md`](../../compatibility/README.md) "What is extracted" / `GAPS.md`; recommend extending path classification and documenting exclusions. Also, 14 Exec paths referenced by recorded selected services are unresolved in the initial slice (e.g. `gdm.service /bin/kill`, gnome-shell D-Bus services `/usr/bin/gjs` and `/usr/bin/gnome-extensions-app`, systemd `/usr/sbin/agetty`, `/usr/bin/kmod`, `/etc/rc.local`). That is the already-declared `C-GAP-SCOPE-01` dependency-closure gap, not a portal-activation failure: all four selected portal activation Exec paths exist.

### 5. ELF summary metric mislabels PIE/interpreter composition; REL count omitted

`summary.json#/counts/elf/pie_or_dynamic_loader_interpreter` equals `with_interpreter` (291), but independent `readelf` classification gives 291 PIE objects (`DF_1_PIE`) with a different set: `libc6 /usr/lib/x86_64-linux-gnu/libc.so.6` is a shared object with a `SONAME` and `PT_INTERP` (not PIE), while `libc-bin /usr/sbin/ldconfig` is PIE without `PT_INTERP`; 56 shared-object `DYN` files exist. `executable_type` counts only `ET_EXEC` (0), and `elf_summary` omits the 9 `REL` objects (`crt*.o`, `libmcheck.a`, etc.). The computed number is reproducible but its label/composition are misleading. Closure: record PIE/shared-object distinction from `DF_1_PIE`/header type and add `relocatable`/`shared_object` counts.

### 6. Freeform license metadata and wording gaps

All 10 freeform copyright files have `copyright_lines: []` even though their stored texts contain extensive copyright notices (e.g. `xserver-common`/`xwayland` and `gcc-16-base`); 4 freeform files yield `license_expressions` only from literal `License:` lines, and the rest use heuristic `license_hints`. This is consistent with `C-GAP-LICENSE-01`'s no-legal-review caveat, but the table in `compatibility/README.md` ("extracted license expressions, copyright lines and heuristic hints") should state that copyright-line extraction is DEP-5 only. Also `compatibility/README.md` describes `files.jsonl.gz` as `/usr/...` paths, while the slice contains 57 non-`/usr/` entries (`52 /etc`, symlink roots `/bin`, `/lib`, `/lib64`, `/sbin`, and `/var/lib/xkb/README.compiled`), and `directories` counts exclude each package's root `.` entry (dpkg-deb contents has one more directory per package; `summary.json#/counts/directories` is 1,080).

### 7. Behavioral criteria are static specifications only; closure is incomplete by design

The 9 criteria / 79 references are structurally valid and unexecuted; all referenced symbols are default-exported, and static preconditions resolve. However, 14 `Exec` paths in recorded selected services point outside the selected slice (see finding 4), and no behavior/ABI/VM test was executed. The criteria's own non-claims and [`compatibility/GAPS.md`](../../compatibility/GAPS.md) / `C-GAP-SCOPE-01` already disclose this; static interface presence must not be reported as runtime equivalence.

## Limitations of this verification and evidence

- This is static verification only: no booted VM, syscall, ABI layout, service runtime, D-Bus policy enforcement, or legal SPDX conclusion is claimed. No package binary or maintainer script was executed; `dpkg-deb` was used only for static extraction/control streaming.
- The inventory signature chain was re-run through the inventory lane's `fetch_primary.py` against its repo-local keyring and hardcoded fingerprints ([`evidence/inventory-chain.log`](evidence/inventory-chain.log)); I did not independently fetch keys from an external trust root or perform external revocation checks. The residual `G-TRUST-01` caveat remains with inventory.
- `verify.py` compares all ELF metadata/symbols against host `readelf`/`nm`, but uses a deliberately conservative readelf parser; it checks documented representative service/license fields and recomputes counts rather than interpreting every service parser field or every license clause semantically.
- All scratch extraction was under `~/.cache/tmp/opencode/` and was removed; [`evidence/inputs-unchanged.log`](evidence/inputs-unchanged.log) confirms all 108 files under `compatibility/` were hash-identical after the run.

## Files

- [`run.sh`](run.sh) — shell-only pin/evidence/preservation wrapper with reduced coverage (private scratch; does not overwrite frozen evidence logs).
- Former `scripts/verify.py` and Python lane/recheck tooling — retired and removed from the public tree; their historical results are preserved in the frozen logs below.
- [`evidence/`](evidence/) — tool/input identities and frozen historical logs: `compat-tests.log`, `compat-fetch.log`, `compat-rebuild.log`, `inventory-chain.log`, `independent-verify.log`, `inputs.log`, `inputs-unchanged.log`.
