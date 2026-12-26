# NixOS Omarchy implementations and Omarchy's withdrawn Nix plan

**Question:** What actually exists, how does each implementation bridge Omarchy's Arch assumptions to NixOS, and what do the failures reveal about an independent desktop OS?

**Bottom line:** There are five materially different NixOS/Omarchy projects: three active vendor ports, one presentation-only integration that was archived, and one native reimplementation that was abandoned. Vendoring preserves the real desktop but buys a large, moving patch surface; reimplementation avoids patches but loses parity; runtime stubs keep compatibility but leak state outside the declarative model. Upstream Omarchy itself examined and withdrew a Nix foundation after three days. These results argue for taking the failure modes seriously, not for choosing a packaging architecture yet.

## 1. Upstream Omarchy: the system being ported

Omarchy is an Arch-based, Hyprland/Wayland, keyboard-first desktop by DHH/37signals. In Quattro (v4, August 2026) the bar, launcher, menus, notifications, lock screen, OSDs, panels, and polkit agent are plugins of one long-running Quickshell process; a Lua Hyprland configuration and hundreds of `omarchy-*` shell scripts drive the rest. Themes use a TOML/template engine. Updates are `omarchy update` over pacman plus migrations; snapshots are Btrfs/Snapper root snapshots exposed through Limine or systemd-boot; `/home` is a separate subvolume and is not restored. [S2, S7]

This is not a minimal distro with a few dotfiles. Depending on the snapshot, the porting sources count roughly 540–700 shell commands and 60 or so scripts that call `pacman`/`yay`; the exact count changes with upstream releases. [S1, S2] The scripts assume `/usr/share/omarchy`, `/usr/bin`, pacman's package database, and Arch's mutable filesystem and service setup. Those are exactly the names and operations NixOS does not have.

Agent support is part of the upstream product: first-boot default-agent selection, agent terminals, skill symlinks for many harnesses, crash-dump handoff, local models, and account copying. The manual explicitly says agents launched through some shortcuts run unattended in their respective auto-approving modes, and describes passwordless sudo as useful when an agent does a long stretch of system work. It warns that while passwordless sudo is active, anything running as the user can do anything as root. It advises users to try agent changes in plan mode and be ready to roll back or reinstall configs. [S7]

That combination—an agent given broad shell authority, a mutable system, and a root escalation path kept for agent convenience—is a security/HCI observation about the product's current assumptions, not a claim that every Omarchy user enables it. It is load-bearing for an all-Blood OS because agent usability is not just a chat window; it is an authority model.

## 2. Omarchy's own Nix plan: diagnosis, then withdrawal

On 2026-09-06 Omarchy committed `plans/nix.md`, titled "Plan: Nix — replace Arch with a sovereign Nix foundation." Revision 2 said it incorporated adversarial review. On 2026-09-09 DHH deleted it with "Premature to have this included like this. Lots of great discussions, but it's for Omarchy Cinque, if it happens. This repo is for Quattro for now." [S6] This was not an implementation or a rejected benchmark; it is evidence that the project took the Arch coupling problem seriously and did not settle on Nix.

The retained commit diff lists concrete Arch-coupling defects from Omarchy's own perspective [S6]:

- pacman cannot own conflicting files, so `omarchy-update-system-pkgs-when-conflicted` uses about 150 lines of quarantine/retry/restore choreography.
- An `etc-overrides/` mechanism exists because pacman packages cannot both own one `/etc` file; copies are made from `/usr/share/omarchy/etc-overrides/` by scriptlets.
- An ALPM hook aborts direct `pacman -Syu`, because bypassing `omarchy update` skips snapshots, migrations, hooks, and restart checks.
- Keyring bootstrap uses `keys.openpgp.org` and five external keyservers; the OpenPGP trust chain roots outside Omarchy's infrastructure.
- Updates are not atomic, so Snapper/Limine boot snapshots approximate atomicity; pacnew/pacsave handling is called an open wound.
- The v3→v4 upgrade script is 2,389 lines.
- The AUR path executes unsigned build scripts fetched live from `aur.archlinux.org`; a T2 Mac repository is noted as using `SigLevel = Never`; independent installs drift, so "we tested this update" describes one machine, not the fleet.

Its advantages for a declarative design are equally explicit. A NixOS closure is immutable and content-addressed, generation selection is atomic, file conflicts and pacnew files disappear, old generations stay bootable, and identical store paths are rebuilt from the same inputs. The plan also makes the critical distinction that **selecting a generation is atomic, but activating one is a sequence of stops, scripts, and starts**. It proposed reboot-staged updates, a boot transaction with user blessing, shared-home snapshots before cutover, two-stage rollback, and a CI gate that blocks release unless a clean machine can install/update with outbound traffic limited to omarchy.org and rebuild the closure offline from an archive. [S6]

Those safeguards—and the deletion—are the useful evidence. The plan does not prove Nix would fail on Omarchy; it shows that even a well-reviewed migration still needs a different trust chain, staged activation, home-state handling, and a migration estimate. Withdrawing the plan leaves that work unsolved upstream.

## 3. The actual NixOS implementations

| Project | Status / pin | Strategy | Package/update model | Scope and evidence limits |
|---|---|---|---|---|
| **nixarchy** (`olafkfreund/nixarchy`) [S1] | Active; 210 stars, 6 open issues at retrieval; Omarchy `v4.6.3`; commit `c3d8ac4` (2026-12-25) | **Vendor upstream as one derivation**, rewrite menu/Arch-facing pieces in Nix, replace some commands outright | Install menu edits `~/.config/nixarchy/apps.nix`; `nh os switch` rebuilds; pacman shim exits 1 with guidance; themes/plugins remain runtime git installs | x86_64 fully tested; aarch64 community-supported but no cache/ISO/VM tests; ISO explicitly risky; many VM tests and some hardware verification |
| **zicochaos/omarchy-nix** [S2] | Public snapshot 2026-10-22; Omarchy quattro `3c7027d`; 35 stars | **Vendor unchanged tree**; Nix layer is derivation/modules; Arch-only system mutators classified and stubbed | `omarchy update` drives `nix flake update` + rebuild against consumer flake; Arch mutators fail closed via manifest | x86_64 only; 46 flake checks incl. 4 VM tests; physical GPU verification pending for this bump; known VM/GPU and desktop-entry shadows |
| **OmniXY** (`TheArctesian/omnixy`) [S3] | Last push 2026-11-08; Omarchy v4.0.6; 93 stars | Package upstream, patch shebangs and paths, replace Arch-only scripts with stubs | Package helpers (`omarchy-pkg-add`) install into **Nix profile**; ~60 `omarchy-install-*` menu entries work without a rebuild; system-service apps print NixOS options | Live ISO and module; user-config seeding every login; runtime theme switching; material claims are from README, not independently tested here |
| **henrysipp/omarchy-nix** [S4] | Last push 2025-11-13; 846 stars; **abandoned** | **Reimplementation** of Omarchy as a NixOS flake, not vendoring | Native NixOS/Home Manager options | README says it is not meant for full parity and "likely never will be"; author moved to Arch Omarchy and is inactive |
| **Omanixy** (`atqamz/omanixy`) [S5] | Archived/discontinued 2026-09-10; 17 stars | Presentation-only integration: consumes Quattro presentation, owns an integration boundary | No pacman/AUR, no OS integration, no installer, no Omarchy CLI | Narrow by design; explicitly not a distro; discontinued after upstream direction moved |

### 3.1 nixarchy: the most complete vendor port, and its cost

nixarchy's design is clear: keep the upstream tree and `OMARCHY_PATH`, replace only what assumes Arch. That yields real coverage, including menus, panel launch, themes, session, installer, and agent skills. Its README also documents a deliberate boundary: package installation edits a declaration and stops; themes and plugins clone from git at runtime because trying one should not require a rebuild. [S1]

The source shows why this is expensive to maintain:

- A single `pkgs/omarchy/default.nix` is **2,587 lines** at the retrieved commit.
- It contains **139 `substituteInPlace` calls**, **41 literal `patch` invocations**, and **26 `.patch` files** under `pkgs/omarchy/`.
- The README says 698 scripts, then later 707 commands; it says 61 scripts use pacman/yay, then describes 9 replacements in one paragraph while a later paragraph says 19 scripts are replaced. Automated tests try to derive prose counts from code, but the snapshot still shows the human-facing drift problem. [S1]
- The flake pins `github:basecamp/omarchy/v4.6.3` as a non-flake source, patches shebangs/paths/menu rows, detects upstream changes at patch anchors, and runs a daily "follow upstream" workflow that opens a PR with unmapped rows marked for a decision. [S1]

nixarchy's testing page is unusually candid and is useful evidence for any new OS [S1]:

- It separates evaluate/build, VM behavior, install, and prose-truth tests, with CI gates that ensure defined checks actually run.
- **"No machine here is real."** All install tests use QEMU/virtual NIC. A guest reports virtualization, so `nixos-generate-config` omitted firmware/microcode lines it writes on bare metal. Installed machines shipped without firmware; Wi-Fi worked during install and vanished after reboot while tests stayed green. The diagnosis was generalized into an engineering rule: a check that cannot vary proves nothing about the variable it holds constant.
- VM install checks cover blank disk, dual-boot free space, encryption, and booting the published ISO, but not physical firmware/GPU/Bluetooth/NPU/suspend variations.
- x86_64 is the only fully supported platform; aarch64 has weekly package builds but no binary cache, ISO, or VM tests. The ISO is explicitly called the least mature part and partitions disks.

nixarchy also demonstrates agent-specific needs directly in its docs and code. It explains that **skills written from memory drift**: they caught removed `services.ollama.acceleration` and renamed `services.ollama.models`; an MCP server (`mcp-nixarchy`) answers package and option questions against the installed option set because Nix is lazy, untyped, and option names are not guessable. It documents the failure of imperative-looking success: an agent running `omarchy pkg add` gets a nonzero exit, may retry `pacman` (absent), then `nix-env -i` or `nix profile install`, which appear to work and vanish at the next rebuild. [S1]

The most concrete agent-usability finding is session staleness: after `nixos-rebuild switch`, `PATH` and `OMARCHY_PATH` in an already-running session still point at the old generation. Running the full path of the new script passes, while a keybinding still runs the old one. nixarchy added a `Session` doctor check and explicit agent instructions because, without them, a correct change looks broken. [S1] That is a whole-system observability problem, not a documentation bug.

Its plugin browser also states the prompt-injection boundary honestly: audit findings can be handed to an agent running with auto-approve flags on a copy of **untrusted** plugin code; "A prompt injection hidden in a plugin could still make the agent run commands as you while it works." [S1]

### 3.2 zicochaos/omarchy-nix: stronger automated behavior checks, still bounded

zicochaos's project claims a broader automated behavioral suite: 46 flake checks, including four VM tests for desktop stack, UX behavior (theme live color, lock cycle, monitor hotplug, plugin reload), fish parity, and the SDDM login path. It also states plainly what those tests do **not** establish: every live shell color path, physical monitor identity, CJK input path, interactive SDDM login, or a full update followed by activation. Earlier revisions were verified on real Intel GPU hardware; this bump's physical GPU verification was pending. [S2]

It is x86_64-only because VM checks need 32-bit graphics and aarch64 support waits on checks being evaluable. It records concrete compatibility traps [S2]:

- Without `inputs.nixpkgs.follows`, a consumer measured **~360 duplicated packages and 1.7 GiB duplicated closure**, and desktop apps trailed the system's nixpkgs. Following shares packages but forces rebuilding the vendored tree and apps per nixpkgs revision; Hyprland's cache does not retain this pinned release, so it compiles locally on bumps.
- A third-party app (`ZCode`) writes a user desktop entry with an unwrapped store binary that can dangle after garbage collection and shadow the packaged entry forever if its marker is lost. This is an application-owned mutable state bypassing the declarative model.
- Quickshell crashes under VirtualBox VMSVGA while working on real Intel GPU and QEMU virtio-gpu, a concrete example that "VM passed" is environment-specific.

### 3.3 OmniXY: runtime helpers vs. declarative persistence

OmniXY packages upstream v4.0.6, patches `/usr` paths, stubs Arch-only commands, and seeds user configs on every login without overwriting existing files. Its defining difference is package installation: `omarchy-pkg-add` and friends install from nixpkgs into the **Nix profile**, so about 60 install menu entries work immediately without a rebuild; system services instead print the NixOS option. [S3]

That is a real usability tradeoff, not a hidden flaw: immediate installs preserve Omarchy's interaction model, but the installed state lives in a mutable profile outside the flake. The README provides a helper that prints the profile installs as an `environment.systemPackages` snippet so they can be made permanent. It also says system upgrade is `nix flake update` plus rebuild, then profile upgrades. [S3] So the system can have declared OS packages and separately evolved profile state. Rollback of the OS generation does not necessarily undo profile changes, a milder form of the same state-coupling found in upstream snapshots and agent sessions.

### 3.4 Reimplementation and narrow-boundary alternatives

henrysipp's NixOS flake had the largest star count of the older efforts (846), but its README already conceded it was a launch pad, would likely never reach full parity, and was inactive because the author moved to upstream Arch Omarchy. [S4] That is evidence against assuming a native Nix reimplementation can cheaply track a fast-moving, opinionated desktop. A reimplementation is cleaner until parity becomes the requirement.

Omanixy took the opposite boundary: only Quattro's presentation shell and integration, leaving compositor, session, boot, drivers, apps, and policy to the consumer. It was discontinued after the upstream Nix plan appeared and the maintainer chose to follow upstream. [S5] It shows that a clean ownership boundary can still fail on upstream pace and maintainer capacity.

## 4. What this evidence does and does not establish

**Supported (E2–E3):**

- Nix's core deployment properties are real: immutable closures, content-addressed builds, atomic generation selection, and boot-menu rollback remove a class of package conflicts and failed in-place upgrades. [P25–P27, S6]
- Layering a desktop onto an existing distro without an interface contract creates a persistent patch surface. Each of the five projects pays a different part of that integration cost: vendor ports patch Arch path, package-manager, service, and menu assumptions; the reimplementation duplicates the desktop; the presentation-only project gives up the OS layer. [S1–S5]
- Declarative system state is not the whole running system. Sessions, home configs, Nix profiles, runtime themes/plugins, self-updating apps, and agent environment variables diverge. [S1–S3, S7, S8]
- Automated VM behavior tests are valuable but insufficient for physical hardware qualification; both x86-only limits and real firmware/GPU gaps are documented by the ports themselves. [S1, S2]
- Upstream churn is a first-order maintenance cost; native reimplementation did not survive, and the vendor project spends substantial effort on upstream adoption and anchor matching. [S1, S4]

**Not established:**

- That NixOS is the right foundation for BloodOS. The ports inherit the Linux kernel, systemd, nixpkgs, and its hosting/trust assumptions; they are not independent OS alternatives.
- That a different packaging model eliminates the same failures. Snapper-based Omarchy still has non-atomic activation, home-state incompatibility, and migration-marker bugs; a new package manager would have to solve those separately.
- That users prefer one model. `nixarchy` reports 4.0% of Nix survey respondents understand every error message and 47.6% want better error messages (2025 survey, 3,399 self-selected responses). [S9] That supports "Nix config UX is hard", not "users reject reproducibility".

## 5. Failure modes that transfer beyond NixOS

1. **Mutable home outlives system rollback.** Omarchy's manual states `/home` and `~/.config` are not restored and migration completion markers survive while their root changes are undone. Issue #5916 shows Lua configs left for an older release; #9828 documents how rollback silently un-applies migrations because the home ledger still marks them done, including an agent-authored, source-verified reproduction. [S7, S8] Any OS with atomic system snapshots must version or checkpoint user/system schema state.
2. **Selection atomicity is not activation atomicity.** NixOS's own `switch-to-configuration` stops units, runs activation, restarts/reloads units, and can report failures after the profile and bootloader already point at the new generation. [S18] Boot staging does not make live service transitions transactional.
3. **The agent's environment is part of the OS state.** If an agent sees a stale `PATH`, docs from a previous release, or a GUI it can only drive through accessibility/DBus/Hyprland APIs, its most reasonable verification loop gives the wrong answer. Machine-readable, version-matched system introspection (options, packages, current session generation, accessible UI state) is an OS API requirement.
4. **Runtime extensibility conflicts with closed-world guarantees until explicitly contained.** Themes/plugins installed from git are useful; they are code executing in user/session context and mutable state outside the closure. An OS can permit this, but must classify and contain it rather than claim the closure covers it.
5. **Trust roots move with the supply chain.** The Omarchy plan's keyring/AUR examples and Nix's own trusted-users/daemon warnings show that package reproducibility and package provenance are different properties. [S6, S12] Signed closures do not fix compromised build credentials or a root-equivalent trusted-user/daemon socket.

## 6. Verification that any target architecture should pass

These are candidate gates, not requirements selected here:

- **Source-truth gates:** counts/claims in docs derived from code; upstream anchor checks fail the build when a patch no longer applies; unmapped upstream features require an explicit reasoned exception.
- **State-boundary tests:** rebuild for an app and verify the running session, user configs, profiles, and agent environment agree; test rollback across a config-format migration and then update again; verify migration receipts reflect what is actually present.
- **Install/update tests with variation:** blank disk, dual boot, full disk, encrypted, offline mirror only, power loss at activation phases, no-network install, and a rebuild that provably builds nothing. Vary hostname, user, disk mode, firmware, and VM hypervisor generation, not just constants.
- **Hardware qualification:** real GPUs, Wi-Fi/Bluetooth, audio, camera, suspend/resume, firmware/microcode, dock/hotplug, NPU/acceleration. A VM pass is a prefilter, never a release qualification.
- **Supply-chain isolation:** clean machine restricted to first-party hosts can install, update, and install every curated extra; offline archive can rebuild the closure; signing keys and bootstrap inputs are enumerated and tested.
- **Agent tests:** stale-session detection, permission/redaction tests, malicious content in plugin/crash/web input, auto-approve off by default, explicit authority grant and revocation, action audit, and recovery from an agent-caused state change.
- **Usability tests:** time-to-install, time-to-first-change, recovery from broken update, error comprehension, keyboard/locale/screen-reader/scale/contrast tasks by people not already expert in the system.
