# Theo T3OS for AI agents — primary-source research report

**Snapshot:** 2026-12-26T07:26:09Z  
**Owner scope:** `research/t3os/` only. No host changes, no untrusted installers executed, no upstream commits, no delegation.  
**Pinned subject:** `pingdotgg/t3os` tag `v0.0.6`, commit `808d72338a3f6459b57f8f6be5b9ac6f38ce233f` (also `main` HEAD at snapshot).  
**Base:** Ubuntu 26.04 Server live ISO `ubuntu-26.04-live-server-amd64.iso` (SHA-256 `dec49008a71f6098d0bcfc822021f4d042d5f2db279e4d75bdd981304f1ca5d9`), not a custom Linux distribution.

**Python retirement note (2026-12-27):** the independent Python reproduction scripts `research/t3os/repro/independent_eval.py` and `research/t3os/repro/firewall_eval.py` were removed from the tracked tree (copies archived under `.bloodos/work/python-retired/trust-research/`). Historical logs (`repro/independent-eval.log`, `repro/firewall-eval.log`, `repro/unit-tests.log`), report findings, catalog/evidence JSON metadata, and pinned sources are preserved unchanged. No active command in this lane invokes Python; rerunning these checks is reduced/unavailable until scripts are restored externally or reimplemented in Blood or another non-Python implementation.

This report is the narrative summary. The required per-record catalog (evidence, problem, affected users, conditions, architectural cause, assumptions validity, current fix, limitations, native BloodOS alternative layer, verification) is in [`CATALOG.md`](CATALOG.md) and [`catalog.json`](catalog.json) (40 records). Pinned metadata, checksums, CI and local tests are in [`evidence.json`](evidence.json); sources are in [`SOURCES.md`](SOURCES.md).

---

## 1. Executive findings

1. **What t3os is.** Theo Browne launched t3os on 2026-12-25 as an MIT-licensed early-alpha "OS for agents": **a pile of scripts and configuration hacks over Ubuntu 26.04 Server**, not a new distro. It turns a dedicated x86_64 PC into a headless agent fleet node: personalized autoinstall ISO, package layer, unattended first boot, passwordless sudo, preinstalled dev/agent CLIs, optional Tailscale/T3 Code access, one private Xvnc screen per agent session, a desktop MCP server, a CLI-driven update model, and an agent-focused doctor/feedback command.
2. **Latest at snapshot.** Six alpha releases shipped in about three days: `v0.0.1` (2026-12-23T04:47Z), `v0.0.2`, `v0.0.3`, `v0.0.4`, `v0.0.5`, and `v0.0.6` (2026-12-26T04:05Z). There are 62 commits from 2026-12-21 to the pinned commit. At snapshot there were **21 open issues and 17 open PRs** unmerged in v0.0.6 (#109 predates the release but remained open; the rest opened after v0.0.6); open PRs are **not** part of the pinned release.
3. **The central design bet is real and coherent for a *disposable* box.** Move the trust boundary from per-command/permission prompts to the *whole dedicated PC*: agents get root via NOPASSWD sudo, no personal data is supposed to live on the box, and headless shells get screens on demand. This eliminates permission friction at the direct cost of no per-agent isolation, plaintext credentials, no disk encryption, and prompt-injection = full root on the box.
4. **The headline performance evaluation is not reproducible from public artifacts.** Theo's launch post claims ">70% reduction in tool call errors compared to macOS", "zero permission errors", "up to 2x faster UI-based tasks", and "up to 3x more agents running in parallel than a similarly spec'd Mac", saying he ran "dozens of evals" over >1T tokens across several OSes. The README/site repeat an anecdotal ~70% fewer machine-caused errors. **No eval harness, workload definitions, models/harnesses, sample sizes, logs, error taxonomy, baselines, or results are in the repo.** I could not reproduce the published eval; I built and ran labeled independent *mechanism* equivalents instead (below).
5. **Verification performed.**
   - Local upstream unit suite at pinned commit: **177 tests, all pass, 0 skipped**, 21.843 s (`repro/unit-tests.log`).
   - Historical independent script `repro/independent_eval.py` (now retired; log preserved): **16/16 pass** — headless/display isolation policy vs stock shell, MCP handshake/tools/error protocol, artifact VERSION/tarball hash.
   - Historical independent `repro/firewall_eval.py` (now retired; log preserved) in isolated user/net namespaces: **7/7 expectations matched** — actual `firewall.nft` lets internet reach only TCP 22 and UDP 41641; LAN reaches 22/3000/8080.
   - Pinned release tarball SHA-256 matches official `t3os.tar.gz.sha256`, release `VERSION` matches commit; tarball contents match the commit tree except expected generated `stick/layer.sha256` and excluded tests/developer files. `t3os-packages.txt` hash matches API; `t3os-packages.squashfs` digest matches API and `layer.sha256` (blob not downloaded locally).
   - Upstream release CI run `51893096426` on pinned commit **succeeded** for unit tests on Ubuntu 24.04 + macOS 26, lint/schema, `tests/vm-install.sh` in QEMU/KVM, and publish. I did **not** run the VM install or real hardware locally.
6. **Biggest correctness/security caveats.** Open defects include Wi-Fi typo breaking Ethernet, rfkill soft-block, `sp5100_tco` reboot loop on a Lenovo laptop, Incus ACPI power-button ignore, GTK newline loss, F1-F12 Alt bug, background app launch death, screenshot race, update/info/notice drift, doctor false positives/gaps, YAML `username: null`, share host key, one 8-char VNC password for all screens, T3 LAN plaintext, no disk encryption, and unsigned/mutable upstream installers executed at first boot. v0.0.6 has many recent fixes but still ships alpha caveats.

---

## 2. Primary sources and pinned history

Primary material used:

- Theo's launch post on X, 2026-12-25T18:41:15Z (`https://x.com/theo/status/2136532744041607632`, text retrieved via public fxtwitter JSON). It states the design choices (Ubuntu-based "slop", headless, screens one per thread, Bash, personalized image) and all headline performance claims.
- Repo README signed by Theo, plus the `"The Slop Line"` notice that everything below the signed letter was written by LLMs; `t3os.dev` mirrors it.
- Pinned code at commit `808d723...` from the GitHub commit tarball; release v0.0.6 assets from GitHub Releases API (sizes/digests) and official `.sha256`; full 62-commit history, all issues/PRs, and Actions run metadata via GitHub API.
- Release assets: `t3os.tar.gz` (291,743 B, SHA-256 `3725e700...`), `t3os.tar.gz.sha256`, `VERSION`, `t3os-packages.txt` (46,071 B, 759 package lines, SHA-256 `3f76c5f4...`), `t3os-packages.squashfs` (1,204,457,472 B, SHA-256 `478d923d...`).
- History: `a9ff2c4` `feat: t3os Alpha Release 0.0.1` (2026-12-21T09:18:44Z) through `808d723` `docs: release 0.0.6 (#110)` (2026-12-26T03:53:15Z). Tags: v0.0.1 `9aea2dc`, v0.0.2 `acc664f`, v0.0.3 `9174965`, v0.0.4 `dcbf156`, v0.0.5 `d5abb0b`, v0.0.6 `808d723`.
- Primary change log in `CHANGELOG.md`: v0.0.1 firewall; v0.0.2 silent VNC viewer keep-awake; v0.0.3 orphan doctor fix/progress; v0.0.4 nested agent screens, tailscale-off, disk/settings preflight; v0.0.5 security review fixes (SSH order + /tmp screen ownership), tailscale-less screens, key/typing/window fixes; v0.0.6 own-screen isolation, desktop tool fixes, headless-web docs, PATH, doctor, guide, layer/stick fixes.
- Documentation is unusually candid about limits: `README.md` Known catches, `docs/why.md` "Not solved yet", `docs/security.md`, `UPDATING.md`, `stick/README.md`, `setup/PLAYBOOK.md`.

Method notes:

- `git clone` of upstream was blocked by the local identity hook, so I extracted the pinned **commit tarball** and v0.0.6 release tarball in scratch and used GitHub API for history/issues/PRs/CI. I made **no commits** to any repo.
- Tests/repros ran from a scratch directory under `~/.cache/tmp/opencode/`, with temp HOME/sockets/namespaces; they were deleted/cleaned when finished. `research/t3os/repro/` holds the preserved logs and README; the independent Python scripts were retired on 2026-12-27 (copies archived under `.bloodos/work/python-retired/trust-research/`).
- I did **not** download/run untrusted vendor installers, flash media, install t3os on host, or run sudo/destructive commands.

---

## 3. Base vs modification map (catalog summary)

The full catalog is 40 records in `CATALOG.md` / `catalog.json`. By domain:

| Domain | What t3os changes from stock Ubuntu 26.04 Server | Key catalog records |
|---|---|---|
| Install/provisioning | Agent-driven personalized ISO, offline autoinstall, disk consent guard, staged first-boot reconciler, 1.2 GB package layer, per-PC GitHub/Claude/Codex auth, shared build SSH host key, default-on install ping | `install.personalized-agent-driven-iso`, `install.offline-autoinstall-disk-guard`, `install.firstboot-reconciler`, `install.package-layer`, `install.credentials-hostkey-github`, `install.telemetry-ping` |
| Storage/defaults | LVM root ≤100 GiB, swap LV, XFS reflink `/home`, separate `/var/lib/t3` LV for T3 Code, disk-backed `/tmp`, VDO rejected; performance governor, Wi-Fi powersave off, 80% battery limit, MT7925 ASPM quirk; sleep masked; aggressive watchdog/kernel panic reboot; IPv4 preference; trusted HTTPS Date clock bootstrap + NTS chrony | `storage.lvm-xfs-reflink`, `defaults.power-thermal-peripherals`, `defaults.sleep-watchdog-power-key`, `config.kernel-7.3-overlay`, `config.limits-sysctls-userns`, `config.time-ipv4-gai` |
| Kernel/dependencies | Linux 7.3 from Ubuntu 26.10 (`stonking`) pinned over 26.04 base with 7.0 fallback; snapd/kdump removed, vendor apt origins (Chrome/gh/Tailscale); broad preinstalled dev toolchain; upstream installer scripts for Claude Code/Codex/T3/OpenCode/Playwright/Bun/pnpm/etc.; hourly agent auto-update; Bash-only PATH | `config.kernel-7.3-overlay`, `apt.package-policy-updates`, `dependencies.dev-toolchain`, `dependencies.agent-clis-autoupdate`, `shell.bash-path` |
| Network/security | Key-only SSH with first-sorting config and build host key; NOPASSWD sudo; nftables internet guard trusting RFC1918/ULA/tailnet with Docker DNAT-aware forward filter; Tailscale auto-join and watchdog; T3 Code on LAN/tailnet with pairing; VNC localhost + tailscale serve; no disk encryption; control socket in `/tmp` with owner/symlink checks; mutable unsigned installers | `security.sudo-root-sandbox-model`, `security.ssh`, `security.firewall-nft`, `security.remote-access-vnc-tailscale`, `security.disk-encryption-secrets`, `security.tmp-socket-untrusted-input`, `security.supply-chain`, `network.wifi-netplan`, `network.watchdog-tailscale` |
| Headless/computer use/concurrency | Always-on Xvnc `:99` main viewer + on-demand per-agent Xvnc `:101-:140` spaces via daemon, 6 GiB slice per space, silent VNC viewer anti-1FPS, cleanup/sweep/port-reuse/ownership, Tailscale sharing; 12-tool Python desktop MCP; per-session `DISPLAY` via `BASH_ENV`/SessionStart hook, headless-by-default shells, nested-agent isolation; Chrome per-screen profile wrapper; agent manifest loaded into Claude/Codex | `headless.main-display`, `concurrency.space-daemon`, `headless.shell-hook`, `computer-use.desktop-mcp`, `computer-use.browser-chrome` |
| Update/observability | Agent-mediated manual `t3os update` with backups, append-only history `chattr +a`, notices once/day, no rollback/atomic update; 1340-line stdlib `t3os-doctor` (~45 checks in 8 groups) + masked share/feedback + offline guide | `update.model-manual-review`, `observability.doctor-feedback` |
| Evals | 177 unit tests across 14 files, CI matrix Ubuntu/macOS (Python 3.9), ShellCheck/schema/private checks, full QEMU/KVM nightly/release VM install; no published agent-performance eval; doctor `NOT_BUILT` hides unbuilt undo/job-runner/persistent-browser goals | `eval.unit-ci`, `eval.vm-install`, `eval.performance-claims`, `eval.doctor-readiness-and-notbuilt`, `eval.independent-reproduction` |
| Open defects | Grouped in 3 defect records covering computer-use, installer/config/power/network, doctor/update/telemetry, with issue/PR evidence and current fixes (all unmerged in v0.0.6) | `defects.computer-use-open`, `defects.installer-config-open`, `defects.doctor-update-telemetry-open` |

Notable specifics worth pulling out of the catalog:

- **The package layer is not an SBOM/attestation system.** It is a hash-checked (from the same release) squashfs third Ubuntu installer layer built in a chroot; it saves ~1.6 GB of first-boot downloads. Layer hash matches release asset digest in API (`478d923d...`), verified locally only from metadata.
- **The kernel design is a cross-release compatibility bet, not a rolling kernel service.** Ubuntu 26.10 `stonking` provides Linux 7.3 on a 26.04 LTS base to support new hardware. README itself warns apt breaks after Ubuntu 26.10 archive removal (~after 2027-07-15), NVIDIA/Broadcom drivers don't build against 7.3, and a MediaTek MT7925 crash requires staying on 7.0. Issue #104 argues this makes CVE tracking hard.
- **The display architecture is the most distinctive hack.** Each agent session gets its own Xvnc/Openbox/panel and systemd slice, tied to an MCP stdio connection, with a silent VNC viewer to defeat TigerVNC's 1 FPS idle frame clock. The `:101-:140` reuse rules, sweep-of-stale-apps and Tailscale serve reconciliation led to many v0.0.6 fixes; remaining X11/xdotool semantics still produce open bugs (#94/#98/#99/#80/#112 missing tools, etc.).
- **Headless shells still need agent-specific hooks.** Codex uses `BASH_ENV`; Claude uses `BASH_ENV` plus `SessionStart` because Bash skips `BASH_ENV` when stdin is a socket; the manifest `/etc/t3os/AGENTS.md` is loaded into both as managed instructions. Other agents (e.g., OpenCode) are installed but not given the same display hook/manifest.
- **The "machine is the sandbox" security model is explicit and load-bearing** (`docs/why.md`, `docs/security.md`): passwordless sudo for the login user, agents share uid/root and can read every file/token, firewall only guards internet not LAN/tailnet, and prompt injection has full agent power.

---

## 4. Published eval vs independent verification

### What was published

Theo's launch post (primary source) claims:

> "I did extensive benchmarking and made dozens of evals based on the over 1 trillion tokens I've run through MacOS, Windows, Omarchy, Ubuntu, CachyOS, Nix and more."
> ">70% reduction in tool call errors compared to macOS", "Zero permission errors whatsoever", "Up to 2x faster time to complete on UI-based tasks", "Up to 3x more agents running in parallel compared to a similarly spec'd Mac."

README/site letter claims ~70% fewer machine-caused errors vs his Macs in day-to-day work.

**What exists in the repo:** only correctness tests (`tests/`), `t3os-doctor` runtime checks, and `tests/vm-install.sh` full install test. **No benchmark/eval directory, task list, harness, model versions, prompts, token accounting, seeds, hardware matrix, raw logs, error taxonomy, statistical analysis, or baseline run scripts.** `docs/why.md` gives a qualitative table and two anecdotes (VDO 3x slower small writes; stray `import` froze shared screen). Therefore the headline performance evaluation **cannot be reproduced from public sources**; it is a self-reported marketing claim, not a published eval.

### What I could reproduce safely

| Evidence | Result | Scope / limits |
|---|---|---|
| Upstream unit suite at pinned commit | **177/177 OK**, 0 skipped, 21.843 s (`repro/unit-tests.log`) | Ran locally; includes firewall netns, systemd-analyze, YAML parse, MCP, installer/screen/storage/firstboot/doctor/update tests. No live agents/GUI/hardware. |
| Historical independent `repro/independent_eval.py` (script retired; log preserved) | **16/16 OK** (`repro/independent-eval.log`) | Own harness, not upstream tests. 10 display/hook checks comparing stock inherited `:99` vs hook, per-session route, explicit display, missing X socket, nested agent isolation, `env -u DISPLAY`, shared opt-in, symlink rejection; 4 MCP protocol checks (12 tools, wait, unknown method, tool error as result); VERSION pin + release tar SHA-256. |
| Historical independent `repro/firewall_eval.py` (script retired; log preserved) | **7/7 expectations matched** (`repro/firewall-eval.log`) | Actual `firewall.nft` inside user+net+mount namespaces; internet reaches only TCP 22 + UDP 41641, LAN reaches 22/3000/8080. Does not test IPv6 or Docker DNAT (upstream test_firewall does, and passed locally). |
| Pinned artifacts | SHA-256 tar `3725e700...` matches official `.sha256`; VERSION matches commit; tar contents match commit tree minus expected generated/excluded files; `t3os-packages.txt` SHA-256 `3f76c5f4...`; layer hash `478d923d...` matches API digest & `stick/layer.sha256` | Tarball and metadata verified; 1.2 GB squashfs blob not downloaded. |
| Upstream release CI | **success** run `51893096426` on pinned commit: Ubuntu 24.04 + macOS 26 test jobs, lint/schema, **VM install job**, publish | Not locally run. Upstream VM test checks install/firstboot/clock/kernel/storage/services/doctor/t3os. Explicitly excludes Wi-Fi, Tailscale join, real firmware, `desktop.sh`, physical PC and update path per README/PR #110. |

**Labeled independent equivalent of the performance claim:** I did not create a fake 70%/2x/3x benchmark. Instead I verified the mechanisms that are supposed to cause those effects (headless default isolation, per-session display routing, MCP tool protocol, firewall containment) and the general readiness test suite. These demonstrate the mechanisms work under isolated/mocked conditions on the pinned code, **not** that agents have 70% fewer errors or 2x–3x speedups vs macOS.

### Gaps not verified locally

- Full `tests/vm-install.sh` (needs KVM, ~12 GB RAM, ~30 GB disk, 3 GB ISO, sudo time-block rules, 20–90 min); we rely on upstream release CI pass on the same commit.
- Real hardware/CPU/GPU/Wi-Fi/Broadcom/NVIDIA/MT7925/Lenovo S145/Incus behavior.
- Live Claude Code/Codex/T3 Code auth and UI tasks; live Xvnc/Openbox/Chrome/VNC interaction.
- Tailscale join, T3 Connect, VNC/tailnet sharing, SSH doctor against a real box.
- Upgrade path from older releases (upstream itself says untested on installed/real PC in PR #110).
- ShellCheck/check-jsonschema locally (tools not installed); upstream CI ran them and passed.
- 70%/2x/3x eval (no public method/data).

---

## 5. Security and validity assessment

**Assumptions that hold by construction**

- “Zero permission errors” is structurally true: `<user> ALL=(ALL) NOPASSWD:ALL`, key-only SSH, locked console password, agents run as that user. That is a permission-friction metric, not an agent success metric.
- One private screen per agent session is real in code and v0.0.6 fixed major `:101-:140` reuse/sharing/sweep bugs; independent hook checks and upstream tests pass. It still depends on X11/xdotool and agent session-ID hooks.

**Assumptions that are fragile or contradicted by evidence**

- **Dedicated box assumption is not enforced.** Agents are root and can read every token/login, firewall, doctor, or t3os binary; one prompt injection from a web page/repo/log has full control of the box and network. Docs warn; no technical isolation.
- **Shared SSH host key per `T3OS_HOME`.** `find.sh`/`wait.sh` rely on it, so every box/stick built from one setup machine shares identity; docs acknowledge one PC/stick holder can impersonate another. Loss requires manual revocation.
- **Network boundary trusts LAN/tailnet.** `firewall.nft` accepts all RFC1918/ULA/tailnet new connections; docs warn people in same office/house can reach agent servers. T3 Code LAN is plain HTTP with pairing; VNC uses one 8-char password for all screens; Tailscale node key expires after 180 days unless manually disabled.
- **No disk encryption, plaintext logins.** Unattended boot is prioritized; a thief can read provider tokens/SSH keys. There is no TPM unlock, vault, per-agent credential isolation, or remote wipe.
- **Mutable/untrusted supply chain.** First boot runs `curl | bash` / vendor installers for Tailscale, Claude Code, Codex, T3 Code, uv, Playwright, pnpm, Bun, Vite+, OpenCode, etc., unpinned except a few assets. Chrome .deb from Google; GitHub latest tags without checksums. `docs/security.md` explicitly says t3os does not check what is in first-boot installers. Root compromise is persistent. Also documented `gh release verify-asset` command failed on installed `gh 2.46.0` (unknown command), an evidence/doc mismatch.
- **Kernel/network watchdogs are globally forced.** Linux 7.3 from 26.10 breaks NVIDIA/Broadcom driver builds; 26.10 archive removal eventually breaks apt; sp5100_tco force-load caused immediate reboot loop on Lenovo S145 incl. rescue; `HandlePowerKey=ignore` broke Incus graceful stop; Wi-Fi typo in `/etc/t3os/wifi.yaml` breaks Ethernet too; rfkill soft-block stops Wi-Fi-only boot.
- **Agent-facing computer-use semantics are partial.** Open issues demonstrate v0.0.6 gives `ok` while doing wrong/no-op things: F1-F12 with Alt, GTK newlines lost, background launch `&`/`setsid` killed, removed cwd breaks apps, screenshot old/new mismatch, Codex config duplicate table, doctor misses missing xdotool/import or malformed Claude JSON. Several have open PRs but are **not** in v0.0.6.
- **Update path is LLM-mediated manual editing.** No atomic/signed update, no rollback beyond backup tar of changed files; update/tooling can show one release then record another; info omits intermediate/stopped updates; notices can advertise withdrawn release; old `t3box` done file can rerun first boot. Upstream says upgrade steps not checked on physical box.

**Native BloodOS alternative layer (design proposal)**

> **Important validity note:** the `bloodos` repository at commit `a2c6bd6` currently contains only `README.md` (`# bloodos`). There is **no BloodOS architecture/code/spec** in this repo, so everything below is a proposed layer mapping, not an existing implementation claim. It maps each t3os hack to a cleaner native OS/control-plane capability.

| t3os hack | Native BloodOS layer proposal |
|---|---|
| Agent-driven personalized Ubuntu ISO + secret-laden USB + shared build host key | **Provisioning & identity layer:** declarative typed device profile, signed/pinned image or first-boot bundle, per-device hardware-backed identity/attestation, short-lived pairing, provider-secret vault/broker (no secrets on ISO, no shared SSH host key) |
| Shell first-boot steps with `.done` stamps, retries, backup tar manual update, no rollback | **Boot/update reconciliation layer:** transactional desired-state engine, signed content-addressed artifacts/SBOM, A/B or CoW-root atomic updates with health gates and rollback, durable journal/status API |
| Root agent/NOPASSWD sudo, machine-as-sandbox, plaintext disk | **Capability & secret isolation layer:** typed per-agent capabilities (filesystem/network/display/secrets), cgroups/LSM/namespaces, TPM-sealed storage/credentials, scoped short-lived tokens, audit log; optional coarse dedicated-box mode |
| Per-agent Python `t3os-space` Xvnc daemon tied to MCP connection, `/tmp` socket, process sweep heuristics, slice 6G, no job manager | **Session/compositor & job layer:** native virtual display per session (Wayland/remote compositor or VKMS), supervisor-owned lifecycle, global resource budgets, first-class background job/service manager with logs/exit codes (fixes "no `t3os run`") |
| `agent-shell.sh` env hooks for Claude/Codex only; headless default; desktop MCP over X11/xdotool | **Computer-use & environment layer:** compositor-native input/screenshot/accessibility API, structured text/key events (not xdotool strings), session-scoped display/input capability handles injected by supervisor for any agent harness, action verification/audit |
| nftables with LAN trust + Docker ct original NAT | **Network policy layer:** per-workload network namespace/egress+ingress capability policy, default-deny even LAN/tailnet except explicit services, managed container publishing, authenticated remote gateway (no shared VNC password/plaintext T3 LAN) |
| curl-ready tools, site-specific installer scripts, hourly self-updater, Chrome/Playwright hacks | **Runtime/toolchain store:** signed immutable content-addressed packages/runtimes with version channels, staged updates, offline cache, SBOM/provenance, browser profile/cookie broker |
| `t3os-doctor` 1340-line heuristic checker with `NOT_BUILT` skip; `t3os update/info` drift; unpublished 70%/2x/3x claims | **Observability & evaluation layer:** capability/health API generated from actual contracts, structured privacy-preserving support bundles, release-pinned upgrade state, and a public reproducible benchmark harness (pinned models/harnesses/hardware, fault injection, full logs, error taxonomy, baselines, confidence intervals) that can actually test the claims |

---

## 6. Open issues / PR summary at snapshot

At 2026-12-26T07:26:09Z: **21 open issues** and **17 open PRs** unmerged in v0.0.6 (so not in the pinned release; #109 predates the release but remained open). All details and evidence are in the defect records of the catalog.

- **Computer-use open defects:** #94 F1-F12 Alt (PR #111), #98 GTK newlines (PR #117), #99 background launch stops (PR #113), #80 screenshot old/new race, PR #112 removed cwd, PR #121 Codex config comment, PR #122 doctor xdotool/import, PR #123 Claude malformed settings.
- **Installer/network/power open defects:** #97 wifi typo breaks Ethernet, #107 rfkill soft-block, #106 `sp5100_tco` reboot loop, #96 Incus power button, #57 desktop setup re-enables disabled services, #70 Codex header comment, #73 YAML username, #79 ready after Playwright fail, #81 hostname `incomplete`, #86 quoted `~/` layer override (PR #109), PR #114/#118 YAML username, PR #119 old `t3box` firstboot, PR #120 incomplete hostname, PR #125 tests on host named `t3os`, PR #126 publish checksum with Git 2.34, PR #127 doctor temp pack rename.
- **Doctor/update/notice open defects:** #85 `tail -f vite.log` counted orphan (PR #116), #74 Codex desktop doctor, #71 update can record different release than reviewed, #82 `t3os info` omissions, #84 withdrawn-release notice.
- **Other:** #43 PXE/network bare-metal install request; #104 Debian Stable proposal for kernel/CVE tracking.

v0.0.6 itself contains fixes for: own-screen isolation (#64), non-ASCII typing (#66), key warning errors (#62), window geometry (#92), drag (#35), Chrome per-screen profile (#77), shared screen check (#83), SSH tunnel fallback (#93/#105), VNC doctor (#72), Codex desktop doctor (#76), wait first reply (#89), symlinked layer (#67), failure screen installer errors (#65), Go/Cargo PATH (#69), find Tailscale no-route (#95), Hyper-V eth* netplan (#58), mask project names (#61), guide withdrawn release (#31), update pending notes, env -u DISPLAY headless (#37), nested private screen (#27), tailscale-off (#41/#64), etc.

---

## 7. Reproduction and artifacts in this folder

All files created by this research are under `research/t3os/` only:

- `REPORT.md` — this report.
- `CATALOG.md`, `catalog.json` — 40 per-record catalog entries with all requested fields.
- `evidence.json` — pinned metadata, release asset sizes/hashes, upstream CI run/jobs, local reproduction summaries, open-work snapshot.
- `SOURCES.md` — primary links/perm URL base and confirmation notes.
- `repro/unit-tests.log` — full local upstream unit suite output (177 tests OK).
- `repro/independent_eval.py` (retired), `repro/independent-eval.log` — safe independent headless/MCP/artifact checks (16/16); log preserved.
- `repro/firewall_eval.py` (retired), `repro/firewall-eval.log` — safe isolated namespace firewall check (7/7); log preserved.
- `repro/README.md` — historical log/result notes and retirement status; scripts are no longer tracked.

The former reproduction commands invoked the now-retired Python scripts and upstream Python
unit tests. No active command is provided here after the 2026-12-27 Python retirement.
Historical results remain recorded in `repro/*.log` and `evidence.json`; rerunning requires
restoring the retired scripts outside the tracked tree or reimplementing the checks in Blood
or another non-Python implementation against a pinned checkout, without modifying the host.

**What remains open / gaps:** public performance eval methodology and results; local full VM install/hardware/live agent/Tailscale/VNC/Chrome verification; live security audit rather than code/assumption review; BloodOS architecture confirmation (repo currently README-only); open PRs post-v0.0.6 not merged into release.

---

## 8. Primary sources index

- Repo: https://github.com/pingdotgg/t3os (pinned blob base: `https://github.com/pingdotgg/t3os/blob/808d72338a3f6459b57f8f6be5b9ac6f38ce233f/`)
- Site: https://t3os.dev
- Launch post: https://x.com/theo/status/2136532744041607632 (text retrieved via https://api.fxtwitter.com/theo/status/2136532744041607632)
- Releases: https://github.com/pingdotgg/t3os/releases/tag/v0.0.6 ; release CI run: https://github.com/pingdotgg/t3os/actions/runs/51893096426
- Issues/PRs: https://github.com/pingdotgg/t3os/issues and `/pull/<n>`
- See [`SOURCES.md`](SOURCES.md) for per-area pinned file links and issue/PR URLs.
