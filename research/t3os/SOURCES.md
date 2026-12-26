# Primary sources and pinned links

Base commit for every source link: `808d72338a3f6459b57f8f6be5b9ac6f38ce233f` (tag `v0.0.6`).  
Blob prefix: `https://github.com/pingdotgg/t3os/blob/808d72338a3f6459b57f8f6be5b9ac6f38ce233f/`

## Author / project primary statements

- Theo launch post (2026-12-25T18:41:15Z): https://x.com/theo/status/2136532744041607632 — claims and design rationale; text retrieved via https://api.fxtwitter.com/theo/status/2136532744041607632.
- Project README signed letter and docs: `README.md`, `docs/why.md`, `docs/security.md`, `docs/daily-use.md`, `docs/setup-by-hand.md`, `setup/PLAYBOOK.md`, `stick/README.md`, `UPDATING.md`, `CONTRIBUTING.md`.
- Site: https://t3os.dev (source `site/public/index.html`).

## Release and CI

- Release tag v0.0.6: https://github.com/pingdotgg/t3os/releases/tag/v0.0.6
- Release assets API: https://api.github.com/repos/pingdotgg/t3os/releases/tags/v0.0.6
- `t3os.tar.gz` SHA-256: `3725e700b12125b541b2cef6ec493f026c0d5b58e06c5e1f816fa7127df16731` (matches official `.sha256`).
- `VERSION`: `version=0.0.6`, `stage=alpha`, `commit=808d72338a3f6459b57f8f6be5b9ac6f38ce233f`.
- `t3os-packages.txt`: 759 lines, SHA-256 `3f76c5f468e7febe5c786709cf7cf5a90d528f26c77e2e5e66284efbe3aa1963`.
- `t3os-packages.squashfs`: 1,204,457,472 bytes, digest `sha256:478d923d316e1ee697022b2bd78310641599223a5c1fc8d01137b295082bfb3c` == `stick/layer.sha256`.
- Release CI run 51893096426: https://github.com/pingdotgg/t3os/actions/runs/51893096426 (success on pinned commit; install job 03:53:43–04:03:07Z; tests/lint/publish success).
- Nightly/VM install workflow: `.github/workflows/vm-install.yml`, `tests/vm-install.sh`.

## Key source files (pinned)

- Installer/provisioning: `stick/build.sh`, `stick/autoinstall.yaml`, `stick/early.sh`, `stick/late.sh`, `stick/screen.sh`, `stick/flash.sh`, `stick/find.sh`, `stick/wait.sh`, `stick/layer.sh`, `stick/install-linux-user.sh`, `stick/secret.sh`, `stick/github.sh`, `stick/desktop.sh`.
- First boot & defaults: `stick/root/usr/local/sbin/t3os-firstboot`, `t3os-desktop-setup`, `t3os-kernel-check`, `t3os-wifi`, `t3os-tailscale-join`, `net-watchdog`; `stick/root/etc/sysctl.d/90-t3os.conf`, `stick/root/etc/security/limits.d/90-t3os.conf`, `stick/root/etc/systemd/logind.conf.d/90-t3os.conf`, `sleep.conf.d/90-t3os.conf`, `system.conf.d/90-t3os.conf`, `system/cpu-performance.service`, `hw-watchdog-load.service`, `t3os-firewall.service`.
- Storage: `stick/root/usr/local/lib/t3os/storage.sh`, `stick/root/usr/local/lib/t3os/packages.sh`.
- Security/network: `stick/root/etc/ssh/sshd_config.d/00-t3os.conf`, `stick/root/etc/t3os/firewall.nft`, `stick/root/etc/gai.conf`, `stick/root/etc/chrony/sources.d/t3os-cloudflare.sources`, `stick/root/usr/local/lib/t3os/clock.py`.
- Headless/computer use/concurrency: `stick/root/usr/local/lib/t3os/desktop_mcp.py`, `stick/root/usr/local/bin/t3os-space`, `stick/root/usr/local/lib/t3os/agent-shell.sh`, `stick/root/usr/local/bin/google-chrome`, `stick/root/etc/claude-code/managed-settings.json`, `stick/root/etc/codex/hooks.json`, `stick/root/etc/t3os/AGENTS.md`, `stick/root/etc/systemd/user/t3os-display.service`, `t3os-spaced.service`, `t3os-wm.service`, `t3os-panel.service`, `t3os-update-agents.timer`, `t3os-space-.slice.d/90-limit.conf`.
- Observability/update/eval: `bin/t3os-doctor`, `stick/root/usr/local/bin/t3os`, `stick/root/usr/local/lib/t3os/release`, `CHANGELOG.md`, `UPDATING.md`, `docs/guide.txt`, `tests/`.

## Issue / PR links referenced

- #43 PXE: https://github.com/pingdotgg/t3os/issues/43
- #57 desktop setup re-enables services: https://github.com/pingdotgg/t3os/issues/57
- #70 Codex header comment: https://github.com/pingdotgg/t3os/issues/70 ; PR #121 https://github.com/pingdotgg/t3os/pull/121
- #71 update review/record drift: https://github.com/pingdotgg/t3os/issues/71
- #73 YAML username null: https://github.com/pingdotgg/t3os/issues/73 ; PRs #114 https://github.com/pingdotgg/t3os/pull/114 , #118 https://github.com/pingdotgg/t3os/pull/118
- #74 Codex desktop doctor: https://github.com/pingdotgg/t3os/issues/74
- #79 Playwright ready: https://github.com/pingdotgg/t3os/issues/79
- #80 screenshot race: https://github.com/pingdotgg/t3os/issues/80
- #81 hostname incomplete: https://github.com/pingdotgg/t3os/issues/81 ; PR #120 https://github.com/pingdotgg/t3os/pull/120
- #82 info omissions: https://github.com/pingdotgg/t3os/issues/82
- #84 withdrawn release notice: https://github.com/pingdotgg/t3os/issues/84
- #85 orphan vite.log: https://github.com/pingdotgg/t3os/issues/85 ; PR #116 https://github.com/pingdotgg/t3os/pull/116
- #86 quoted ~/ layer override: https://github.com/pingdotgg/t3os/issues/86 ; PR #109 https://github.com/pingdotgg/t3os/pull/109
- #94 F-key Alt: https://github.com/pingdotgg/t3os/issues/94 ; PR #111 https://github.com/pingdotgg/t3os/pull/111
- #96 Incus power button: https://github.com/pingdotgg/t3os/issues/96
- #97 wifi typo: https://github.com/pingdotgg/t3os/issues/97
- #98 GTK newlines: https://github.com/pingdotgg/t3os/issues/98 ; PR #117 https://github.com/pingdotgg/t3os/pull/117
- #99 background launch: https://github.com/pingdotgg/t3os/issues/99 ; PR #113 https://github.com/pingdotgg/t3os/pull/113
- #104 Debian Stable/kernel CVE: https://github.com/pingdotgg/t3os/issues/104
- #106 sp5100_tco reboot loop: https://github.com/pingdotgg/t3os/issues/106
- #107 rfkill soft-block: https://github.com/pingdotgg/t3os/issues/107
- #112 removed cwd PR: https://github.com/pingdotgg/t3os/pull/112
- #115 Rust compiler PR: https://github.com/pingdotgg/t3os/pull/115
- #119 old t3box firstboot PR: https://github.com/pingdotgg/t3os/pull/119
- #122 doctor xdotool/import PR: https://github.com/pingdotgg/t3os/pull/122
- #123 Claude malformed settings PR: https://github.com/pingdotgg/t3os/pull/123
- #125 tests on host named t3os PR: https://github.com/pingdotgg/t3os/pull/125
- #126 publish checksum Git 2.34 PR: https://github.com/pingdotgg/t3os/pull/126
- #127 doctor temp pack rename PR: https://github.com/pingdotgg/t3os/pull/127
