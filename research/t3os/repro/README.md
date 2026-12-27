# Historical T3OS reproduction logs (Python scripts retired)

**Python retirement note (2026-12-27):** the independent Python scripts formerly in this
directory (`independent_eval.py` and `firewall_eval.py`) were removed from the tracked
tree (copies archived under `.bloodos/work/python-retired/trust-research/`). The
historical logs (`independent-eval.log`, `firewall-eval.log`, `unit-tests.log`) and
`../REPORT.md`/`../evidence.json`/`../catalog.json` metadata are preserved unchanged. No
active command in this lane invokes Python; rerunning these checks is reduced/unavailable
until the scripts are restored externally or reimplemented in Blood or another non-Python
implementation.

These scripts were run against the pinned tarball/source for `pingdotgg/t3os` tag `v0.0.6`
commit `808d72338a3f6459b57f8f6be5b9ac6f38ce233f`, extracted in a scratch directory. They did
not modify the host and did not execute t3os installers or flash/install anything.

## `independent_eval.py` (retired; log preserved)

Historically needed a checkout/tree of the pinned commit and Python 3.9+ on Linux. It
created a `TemporaryDirectory` under `<checkout>/.bloodos/tmp/` (root resolved dynamically
or via `BLOODOS_WORKSPACE_ROOT`; `TMPDIR`/`TMP`/`TEMP` set before work) with Unix sockets
and fake `by-key` display mappings, ran the real
`stick/root/usr/local/lib/t3os/agent-shell.sh` through Bash with `BASH_ENV`, tested
stock-vs-hook display behavior, nested agents, `env -u DISPLAY`, shared `T3OS_DISPLAY`,
and symlink rejection; then ran `desktop_mcp.py` over stdio for MCP
initialize/tools/list/tool-call/error checks and verified `VERSION` and optional release
tarball SHA-256. The first block of `independent-eval.log` is the saved 16/16 run.

## `firewall_eval.py` (retired; log preserved)

Historically needed Linux with `unshare`, user namespaces, `nftables`, `iproute2`,
`nsenter`, `ss`, and Python 3. It ran the real
`stick/root/etc/t3os/firewall.nft` inside a fresh user/net/mount namespace, created
`internet` and `lan` peer netns connected by veth, started TCP listeners 22/3000/8080 and
UDP 41641, and asserted the exact expected reachability (internet only 22 + UDP 41641;
LAN 22/3000/8080). Saved run `firewall-eval.log` matched 7/7 expectations.

## Upstream unit suite log

`unit-tests.log` is the output of the historical upstream Python unittest run against a
writable scratch copy of the pinned checkout with `PYTHONDONTWRITEBYTECODE=1` and a scratch
`TMPDIR`. Result: 177 tests, OK, 0 skipped, 21.843 s. It includes the upstream firewall
namespace test, systemd unit verification, PyYAML autoinstall parse, desktop MCP tests and
installer/storage/firstboot/doctor/update tests. No active command is provided after the
Python retirement.

## Not reproduced here

- Full `tests/vm-install.sh` (KVM, ~12 GB RAM, ~30 GB disk, 3 GB ISO, sudo host firewall
  rule, 20–90 min). Upstream release CI run `51893096426` passed it on the same pinned commit;
  see `../evidence.json`.
- Live Tailscale/T3 Code/Claude Code/Codex/Xvnc/Chrome/VNC flows or physical hardware.
- The unpublished 70%/2x/3x performance claims (no public eval methodology/data exists).
