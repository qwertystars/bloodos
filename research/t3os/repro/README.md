# Safe reproduction scripts for t3os research

These scripts were run against the pinned tarball/source for `pingdotgg/t3os` tag `v0.0.6`
commit `808d72338a3f6459b57f8f6be5b9ac6f38ce233f`, extracted in a scratch directory. They do
not modify the host and do not execute t3os installers or flash/install anything.

## `independent_eval.py`

Needs a checkout/tree of the pinned commit and Python 3.9+ on Linux:

```sh
T3OS_SRC=/path/to/t3os \
  python3 -B independent_eval.py [--release-tar /path/to/t3os.tar.gz]
```

It creates a `TemporaryDirectory` under `<checkout>/.bloodos/tmp/` (root resolved
dynamically or via `BLOODOS_WORKSPACE_ROOT`; `TMPDIR`/`TMP`/`TEMP` set before work)
with Unix sockets and fake `by-key` display mappings,
runs the real `stick/root/usr/local/lib/t3os/agent-shell.sh` through Bash with
`BASH_ENV`, tests stock-vs-hook display behavior, nested agents, `env -u DISPLAY`, shared
`T3OS_DISPLAY`, and symlink rejection; then runs `desktop_mcp.py` over stdio for MCP
initialize/tools/list/tool-call/error checks and verifies `VERSION` and optional release
tarball SHA-256. The first block of `independent-eval.log` is the saved 16/16 run.

## `firewall_eval.py`

Needs Linux with `unshare`, user namespaces, `nftables`, `iproute2`, `nsenter`, `ss`,
Python 3:

```sh
python3 -B firewall_eval.py /path/to/t3os
```

Runs the real `stick/root/etc/t3os/firewall.nft` inside a fresh user/net/mount namespace,
creates `internet` and `lan` peer netns connected by veth, starts TCP listeners 22/3000/8080
and UDP 41641, and asserts the exact expected reachability (internet only 22 + UDP 41641;
LAN 22/3000/8080). Saved run `firewall-eval.log` matched 7/7 expectations.

## Upstream unit suite log

`unit-tests.log` is the output of:

```sh
cd /path/to/pinned/checkout
PYTHONDONTWRITEBYTECODE=1 TMPDIR=/some/scratch/dir python3 -m unittest discover tests -v
```

Result: 177 tests, OK, 0 skipped, 21.843 s. It includes the upstream firewall namespace test,
systemd unit verification, PyYAML autoinstall parse, desktop MCP tests and installer/storage/
firstboot/doctor/update tests.

## Not reproduced here

- Full `tests/vm-install.sh` (KVM, ~12 GB RAM, ~30 GB disk, 3 GB ISO, sudo host firewall
  rule, 20–90 min). Upstream release CI run `51893096426` passed it on the same pinned commit;
  see `../evidence.json`.
- Live Tailscale/T3 Code/Claude Code/Codex/Xvnc/Chrome/VNC flows or physical hardware.
- The unpublished 70%/2x/3x performance claims (no public eval methodology/data exists).
