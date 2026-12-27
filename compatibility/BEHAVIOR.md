# Behavioral test criteria (specifications, not executed here)

**Python retirement note (2026-12-27):** the compatibility builder/test Python scripts
were removed from the tracked tree (copies archived under
`.bloodos/work/python-retired/trust-research/`). This retained specification,
`dist/behavior_criteria.json`, and generated artifacts/locks/evidence are preserved
unchanged. No active in-repo command validates or rebuilds them; reduced coverage means
the historical build/test checks described below cannot be rerun without a Blood or other
non-Python replacement.

The machine-readable behavioral contract is
[`dist/behavior_criteria.json`](dist/behavior_criteria.json) (authored in
[`criteria/behavior.json`](criteria/behavior.json), historically validated against the
extracted interfaces at build time; see `dist/summary.json#/counts/behavior_criteria`).

`dist/behavior_criteria.json#/executed` is `false`. The extraction pipeline never
executes package code, and these criteria have **not** been run on a booted OS in this
lane. They are acceptance specifications for a later, disposable VM/BloodOS test
image; host-process or static-parser checks are not booted-OS/equivalence evidence.

## How a future behavioral run must work

1. Build a disposable target image/VM using either the declared dependency closure of
   the pinned Ubuntu baseline (not just the interface slice in `selection.json`) or
   the BloodOS replacement under test. Record image/package-set hashes.
2. Run each criterion's steps from `behavior_criteria.json` only in that disposable
   environment. Never run selected `.deb` binaries or maintainer scripts on the
   analysis host.
3. Capture all evidence named in each criterion's `acceptance`/`evidence` fields:
   exact commands, exit codes, stdout/stderr excerpts, `systemctl`/`busctl`/
   `journalctl`/process output, screenshots where applicable, and VM/image identity.
4. Update a separate runtime-results artifact with these observations; do not rewrite
   the static interface inventory or claim an executed result from static data.

Criteria reference exact `inventory_id` + extracted path/symbol/service keys; historically
the now-retired build failed if any reference did not exist in the generated datasets, and
its retired test suite checked that every scope category was covered and that criteria
remained marked unexecuted. No active in-repo validator remains after Python retirement.

## Criteria index

| ID | Category | What it specifies (details in `dist/behavior_criteria.json`, matched by criterion `id`) |
|---|---|---|
| `ELF-LOADER-01` | `elf-loader` | Merged-/usr loader paths, `/lib64/ld-linux-x86-64.so.2`, loading `dash`/compiled libc probe, versioned `__libc_start_main@GLIBC_2.34` + `printf@GLIBC_2.2.5`, ldconfig/ldd. |
| `CORE-RUNTIME-01` | `core-runtime` | Dynamic symbol/version resolution and safe smoke calls for selected OpenSSL, zlib, libstdc++, libgcc, libsystemd, libdbus, glib, libcrypt, libselinux, libudev interfaces. |
| `SHELL-BASH-DASH-01` | `shell` | `bash` 5.3 version/arrays/pipefail/redirection/status behavior vs `dash` POSIX behavior and bash-syntax rejection. |
| `SHELL-COREUTILS-01` | `shell` | Default `coreutils-from-uutils` symlinks into `rust-coreutils` multicall binary and GNU-prefixed `gnu-coreutils` commands. |
| `INIT-SYSTEMD-01` | `init` | systemd PID 1 boot via `systemd-sysv` `/sbin/init`; journald/logind/dbus.socket active; system/D-Bus bus tools and daemon version. |
| `INIT-RESOLVED-01` | `init` | `systemd-resolved` unit/binary starts and `org.freedesktop.resolve1` answers system D-Bus Peer.Ping. |
| `SESSION-GDM-GNOME-01` | `graphical-session` | GDM service/greeter Wayland session, GNOME Wayland user session via recorded desktop/session files, and on-demand Xwayland. |
| `SESSION-PORTALS-AUDIO-01` | `session-services` | User PipeWire socket/service + WirePlumber, `org.freedesktop.portal.Desktop` and GNOME portal backend D-Bus activation/introspection. |
| `LICENSE-ATTRIBUTION-01` | `license-attribution` | Static verification that every selected package's stored copyright bytes/hashes match payloads, including resolved doc symlinks and base-files common licenses. |

## Necessary preconditions and non-claims

- **Full dependency closure:** Some selected packages declare dependencies outside the
  initial `selection.json` slice (display libraries, shared systemd libraries, portal
  dependencies, etc.). A behavioral run that installs only the slice will fail for
  missing dependencies; that is a scope issue (`C-GAP-SCOPE-01`), not an interface
  absence. The interface inventory records those DT_NEEDED and service requirements,
  including unresolved selected-service `Exec` paths in
  `dist/summary.json#/counts/service_exec_references` (all selected portal activation
  Exec paths resolve).
- **Graphical test hardware:** `SESSION-GDM-GNOME-01` needs a disposable VM with a
  virtual display/GPU or headless-capable Wayland path; a text-only container cannot
  satisfy it.
- **No equivalence claim:** Passing these criteria would only establish the listed
  public behaviors for those interfaces. It would not prove full Ubuntu equivalence,
  all-Blood independence, security, or performance; see the project release criteria
  owned by the coordination lane.
- **Static gaps remain:** ABI layout verdicts, transitive closure, full header API
  semantics, polkit/udev behavior, and legal SPDX review are not covered by these
  criteria alone; see [`GAPS.md`](GAPS.md) and `dist/coverage.json#/gaps`.
