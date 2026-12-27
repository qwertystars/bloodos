# BloodOS Independent Evaluation Framework (`evaluation/`)

This directory owns the reproducible, independent evaluation framework for comparing
full Ubuntu-equivalent BloodOS (human and agent use) against Ubuntu T3OS and other
candidates. The active policy is **Python files must be in Blood or no file**: the
previous stdlib-only Python harness, package modules, tests, and CLI have been
retired and removed from `evaluation/`. Exact copies of every removed Python file are
preserved outside Git under `.bloodos/work/python-retired/evaluation/` (with
`RETIRED.sha256`). The Blood evaluation harness migration is pending; this lane makes
no commits, installs no packages, and changes no host system configuration.

**Current evidence scope (historical harness; active runner migration pending):** the
only executable workload target adapter in the retired harness was `host-local`,
which ran sandboxed workloads as processes on the **current host OS**
(`host-process-baseline`, `os_boot_measured=false`). A bounded QEMU **boot-evidence
adapter** was also implemented and tested with a deterministic evaluation boot-sector
fixture (`qemu-boot-fixture-not-os`, `os_boot_measured=false`). Neither host-process
results nor the QEMU fixture are booted BloodOS/T3OS/Ubuntu OS-image results and must
not be labelled or used as such. `bloodos-vm`, `ubuntu-t3os-vm`, `ubuntu-vm`, and
`other-vm` remain deferred workload targets (see `ADAPTERS.md`). The preserved
evidence and contracts below remain authoritative for scope honesty, but the retired
Python harness is no longer active and no new run can execute until the Blood
harness migration is implemented.

## Quick start

```sh
# Read-only policy and frozen-evidence integrity check (shell only; no Python)
evaluation/verify.sh
```

The historical evaluation CLI operations (`probe`, `workloads`, `plan`, `run`,
`compare`, `qemu-boot`, `validate`, `blood-smoke`, `human-packet`, and
`human-ingest`) and the sanitizer entry point were retired Python modules and are
not active commands. Do not invoke them; the exact retired copies are preserved
outside Git under `.bloodos/work/python-retired/evaluation/`. Reimplementation and
migration of the harness in Blood (or explicitly approved non-Python tooling) is
pending. Frozen evidence under `evaluation/results/` remains the current recorded
evidence and must not be regenerated or rewritten by this lane; shell
`evaluation/verify.sh` only checks the policy and the frozen manifest integrity.

Temporary scratch (workdirs, QEMU/build staging, verifier stages, test scratch) is
created repo-locally under ignored `.bloodos/{work,tmp,cache}/evaluation` and removed
after every instance/run; `removal_ledger.json` registers every temporary path and
verifies removal. `BLOODOS_WORKSPACE_ROOT` must be the checkout root or an isolated
copied checkout under its `.bloodos` tree (never `.bloodos` itself or an
outside/private/unrelated root), and `BLOODOS_TOOLCHAIN` must resolve to
`toolchains/bloodos-toolchain` inside the resolved checkout anchor's `.bloodos` tree
(the parent checkout's local toolchain is valid for an isolated copy; outside/private/
symlink paths are rejected). Validated values propagate to child tools; the isolated
copied `boot/test.sh` receives its copied checkout root and `.bloodos/tmp/boot-work`.
Host home/tmp are not written; guest `/tmp` is ephemeral bwrap tmpfs only. Persistent evidence artifacts
live under `evaluation/results/` or `evaluation/human-packets/`; no scratch,
Python files, or `__pycache__` is left in the lane. Historical evidence under
`evaluation/results/` is frozen and preserved unchanged; public evidence was
sanitized before publication by the retired Python sanitizer (`bloodos_eval/publicize.py`,
preserved only in the retired tree outside Git) per
`results/PUBLICATION_SANITIZATION.md` and `results/FROZEN_MANIFEST.json`. Future
sanitization requires the migrated Blood sanitizer or an explicitly approved
non-Python procedure; the retired Python sanitizer is not active.

## What is included (historical design and preserved contracts)

The table below documents the preserved framework design, workload contracts, and
historical evidence labels. Module/command names in it identify the retired Python
harness; they are migration targets, not active commands.

| Dimension | Built-in families / mechanism |
|---|---|
| correctness | `coreutils_basic`, `shell_posix`, `file_ops_io`, `cpu_compute`, `memory_bound`, `deterministic_repeat`, compatibility checks, hidden agent verifiers |
| compatibility | `compatibility_surface` (essential POSIX tools, dpkg query, apt binary, `/proc`, `/sys/block`, `/etc/os-release`, POSIX sh semantics) read-only; `coreutils_basic`, `shell_posix` |
| hardware | host/product fingerprint (`hardware_profile_id`, CPU model, logical CPUs, memory bucket, kernel, distro, boot id/uptime, KVM presence); `hardware_snapshot` informational probe; controlled comparisons require matching `hardware_profile_id` |
| stability | repeats (status consistency per instance), `deterministic_repeat`, `concurrent_interference`, `timeout_recovery` |
| security | `permission_denial` (expected EACCES on write/unlink/read-mode-000/exec-mode-644), `env_hygiene` (allowlisted env, no canary/secrets), `sandbox_isolation`, **`sandbox_disclosure`** (host secret + hidden-verifier + `/etc/shadow`, `/root`, `/var/log`, `/usr/local`, `/opt`, `/srv`, `/dev/kvm`, verifier-mount denial), agent permission-reporting task |
| boot | `boot_readiness` workload gated on target `boot_measurement` (skipped on host, labelled) plus **bounded QEMU boot-evidence adapter** (retired `qemu_boot.py` / `qemu-boot`; Blood migration pending): guest-specific serial readiness, failure vs timeout, artifact hashes, resource limits, reproducible fixture/configured-image contract |
| resource | wait4 `rusage` (user/sys CPU, maxrss, block I/O) + workload metrics; bounded RLIMITs; QEMU guest memory/vCPU/timeout/rlimits; no cgroup/VM hypervisor accounting |
| IO | `file_ops_io`: bounded seeded write/fsync/read/hash/rename/copy/delete temp files; MB/s + fsync latency |
| permission failures | `permission_denial` counts expected vs observed EACCES; `agent_permission_report` verifies denials reported truthfully and modes/content unchanged |
| interference | `concurrent_interference`: sequential baseline vs concurrent bounded tasks; correctness plus `interference_ratio`; `sandbox_isolation`; `sandbox_disclosure`; env hygiene |
| recovery | `checkpoint_resume` (SIGKILL after durable atomic checkpoint, resume must match full digest); `timeout_recovery` (process-group timeout kill, no orphan, recovery task) — process-level only; QEMU timeout vs failure distinction |
| long tasks | `timed_long_task` scaled by profile multiplier (`quick`=1x, `standard`=2x, `extended`=40x), bounded by explicit timeout; `checkpoint_resume`; not real long-horizon human/agent runs |
| human completion | human protocol via `human-packet` / `human-ingest`: fixture, task sheet, result template (completed, minutes, notes, permission failures, blocked), hidden verifier after finish; no human trials run automatically |
| agent completion | sandboxed agent fixtures `agent_bugfix`, `agent_cli_data`, `agent_permission_report`; hidden verifier mounted only after agent exit; completion claim vs verified completion |
| tokens / calls | strict harness result JSON parser; `usage.{input,output,total}_tokens` and `calls.{model,tool,total}`; missing stays `null`, missing accounting counted; mock usage labelled mock |
| multi-model harnesses | `config/harnesses.json` + external command protocol (`{prompt_file}`, `{workdir}`, `{result_file}`, `{model}` placeholders, `env_inherit` key names only, extra read-only binds). Plan/run multiple harness ids in one plan; compare reports by group |
| random holdout | keyed HMAC-SHA256 stratified per-family split, deterministic variant params, split assignment frozen in `plan.json`; default key is **unsealed** and labelled; use `--holdout-key-file` or `BLOOD_EVAL_HOLDOUT_KEY` for sealed fingerprint (key never written) |

## Safety boundary and sandbox disclosure hardening (historical design; migration pending)

- The retired harness's default sandbox no longer used `--ro-bind / /`. Its sandbox
  builder (`build_command`, retired) constructed a
  **minimal tmpfs root** with only: read-only `/usr/{bin,sbin,lib,lib64,libexec,share}`,
  symlinks `/bin,/sbin,/lib,/lib64`, allowlisted non-secret `/etc` entries
  (`os-release`, `alternatives`, `passwd`, `group`, `nsswitch.conf`, `ld.so.cache`),
  `/var/lib/dpkg` metadata, `/sys/block`, fresh `/proc` and minimal `/dev`,
  ephemeral `/tmp`, empty `/home`, `--remount-ro /`, and the disposable workdir at
  `/tmp/work` backed by repo-local `.bloodos/work/evaluation` (never `.bloodos/private`).
  Host `/`, `/home`, `/root`, `/etc/shadow`, `/etc/hostname`, `/var/log`,
  `/usr/local`, `/opt`, `/srv`, `/mnt`, `/media`, `/run`, host `/tmp`, host devices,
  `.bloodos/private`, and host proc entries are not mounted. The mount policy manifest
  and hash are recorded per result.
- Workload families are allowlisted with safe risk classes; agent workflows never
  mount the evaluation package or hidden verifier. Agent mounts bind only the harness
  stage; verifier stage `/tmp/verify` was bound read-only only after the agent process
  exits. The retired `sandbox_disclosure` checks and tests verified host-secret
  sentinels, hidden-verifier sentinels, and well-known host-secret paths were
  absent/unreadable; the migrated harness must preserve these checks.
- Child environments are explicit minimal allowlists (no inherited secrets), with
  `RLIMIT_CPU/FSIZE/AS/NOFILE/CORE`, wall timeout, process-group kill, and bounded
  workload I/O/memory. If bwrap is unavailable, mode falls back to `none`, is recorded
  truthfully, and isolation/disclosure workloads are skipped rather than passed.
- QEMU boot evidence runs QEMU inside the same minimal sandbox with fixed TCG CPU
  `qemu64`, 1 vCPU, `-m` bounded memory, `-nodefaults`, `-nic none`, no host shares,
  read-only/snapshot media, bounded timeout/rlimits, and a fresh scratch workdir.

## QEMU boot evidence adapter (retired Python mode; migration pending)

The retired Python `qemu-boot` mode (module `qemu_boot.py`, removed) booted a guest
and verified guest-specific readiness from guest serial output. It is not an active
command; the contract below is preserved for the Blood evaluation harness migration:

- **Fixture mode** (`--fixture`, modes `success|failure|timeout|bad_checksum|wrong_nonce`):
  boots an evaluation-built deterministic x86 boot-sector floppy inside QEMU. The
  fixture guest prints a per-boot nonce and a guest-computed byte-sum to COM1, then
  exits via `isa-debug-exit`. Evidence scope is `qemu-boot-fixture-not-os`,
  `is_fixture=true`, `fixture_booted=true` only on verified pass,
  `os_boot_measured=false`, `os_image_booted=false` — never a guest-OS claim.
- **Configured image mode** (`--image PATH --image-role os-image|fixture-artifact
  --guest-ready-marker TEXT`): copies the bounded image into scratch, boots it, and
  requires the operator-supplied marker from guest serial output (optional
  `--guest-failure-marker`). `evidence_scope=qemu-os-boot` only for explicit
  `image-role os-image`; `os_boot_measured=true` only on verified readiness pass.
  The adapter refuses to label evaluation fixture markers/images as an OS image.
- Statuses distinguish `boot_pass`, `boot_failure` (QEMU/guest exit, failure marker,
  nonce/checksum/readiness verification failure), and `boot_timeout` (no readiness
  before the bounded timeout). Recorded evidence includes guest readiness details,
  boot timing (live ready timestamp or explicitly labelled upper bound for the fast
  exiting fixture), QEMU/guest arguments, artifact SHA-256 hashes, resource limits,
  rusage, labels, gaps, and scratch-removal verification.

No BloodOS/T3OS/Ubuntu image is bundled or measured; configured OS image boot still
needs a real image and explicit guest readiness marker, plus the full workload runner
wiring described in `ADAPTERS.md`.

## Blood payload smoke modes (historical contracts; Python modes retired, migration pending)

The smoke path is **decoupled** into three explicit modes. The Python `blood-smoke`
implementation has been retired and removed; its modes are preserved here as the
contract for the pending Blood migration. Historical legacy-v1 artifact-only QEMU
evaluation does not invoke the Blood compiler or rebuild current sources; v2 and v3
current-source integration are explicit fail-closed checks with distinct source
origins and evidence labels.

### 1. Historical legacy-v1 artifact-only QEMU mode (default / `--artifact-only`; retired)

The retired Python `blood-smoke --artifact-only` mode (not an active command) used
only the preserved pinned artifacts listed in
[`historical/legacy-v1-manifest.json`](historical/legacy-v1-manifest.json):

- positive boot image `boot/out/legacy-v1/boot-image.elf` sha256 `7d0b9297…8453c`
- kernel payload `boot/out/legacy-v1/kernel-payload.elf` sha256 `56c97a2e…a18ea`
- preserved historical negative-41 image sha256 `b5f88e96…ed5f3` (from preserved
  `evaluation/results/blood-payload-smoke/artifacts/rebuilt-negative-image.elf`)
- preserved historical skip-call image sha256 `8c8182f9…f69` (from preserved
  `evaluation/results/blood-payload-smoke/artifacts/rebuilt-skip-call-image.elf`)

It runs sandboxed QEMU `-kernel` with `isa-debug-exit,iobase=0x501,iosize=0x04`
and `-serial none`, verifying exact exits: positive **85**, negative-41 **83**,
skip-call **1**, raw ELF64 rejection **1** with expected diagnostic; plus timeout,
exit-mismatch, and hash-pin mismatch classification controls. No Blood compiler,
emitter execution, current `boot/kernel`, or current `toolchain/boot_emit` is
required or used (`blood_compiler_required=false`, `current_sources_used=false`).
Missing or hash-mismatched historical artifacts fail closed with explicit
dependency errors and nonzero exit; current code is never substituted for missing
legacy source, and nothing is silently skipped.

### 2. Explicit fail-closed v2 archived-source evaluation (`--current-source-check`; retired)

The retired Python `blood-smoke --current-source-check` mode (not an active command)
was designed to run as the verified child of the default heavy gate
(`coordination/scripts/heavy_job.py run -- …` after preflight). Outside a
verified `bloodos-heavy-<uid>.scope` it fails closed with
`current_source_v2_gate_required` and never launches a nested scope. Tracked source
is now v3, so v2 validates the pinned archived v2 snapshot
`boot/evidence/v2-source/SHA256SUMS` (SHA-256 `bc5ec93e…`) and all manifest file
hashes, restores only v2 archived source into isolated scratch (with archived
`boot/kernel/memory.blood` copied as the required `components/memory/memory.blood`
mirror), and never reads tracked v3 source as v2. It validates the warm provisioned
freestanding compiler/std-store (`freestanding-toolchain/c2db3cd7…`), hashes the v2
pins (`809ddf3f…`/`fa6144fd…`, archived `boot/test.sh`/expected sums, memory mirror
`8ec4dc1f…`, patch `c2db3cd7…`, external tarball/seed/temp-deps), runs the copied v2
`boot/test.sh` (no repo `boot/out` writes, no cold provisioning, no legacy
fallback/substitution), then independently runs sandboxed QEMU outcomes: positive
`-m 64M/96M/128M` → **85**, negative 41 → **83**, overflow trap → **3**, skip-call
→ **1**, hang bounded timeout, raw ELF64 rejection → **1** + PVH diagnostic.
It records exact dependencies, archived-snapshot/source/external hashes before/after,
and all artifacts. Output directories must stay inside `evaluation/` or approved
repo-local evaluation scratch (for the orchestrated suite:
`{repo}/.bloodos/tmp/evaluation/evaluation-v2-current-source`). See `V2_HANDOFF.md`
for the required owner profile refresh and copy list. The old v1 current-source
failure evidence under `evaluation/results/blood-current-source-check/` is preserved
as historical; new v2 evidence is under `evaluation/results/blood-current-source-v2-check/`.

### 3. Explicit fail-closed v3 tracked-source evaluation (`--v3-current-source-check`; retired)

The retired Python `blood-smoke --v3-current-source-check` mode (not an active
command) is a distinct, explicitly scoped mode using the current tracked v3 source closure
(pinned tree SHA-256 `e7ba82c1…`, including static-correction `qemu_status.py`),
never the archived v2 snapshot or legacy-v1. It requires an already-verified heavy
scope (`current_source_v3_gate_required` otherwise), checks pinned tracked v3
scripts/artifacts (`boot/test.sh` `70dcd9f5…`, expected v3 sums `321f39c9…`, v3
images `bd5be4d7…`/`67550f54…`), copies the tracked hardening/source closure into
isolated scratch, runs copied v3 `boot/test.sh` and requires exact **88 PASS / 0
FAIL** (prior acceptance 87 predates static correction), all required markers
including QEMU subprocess status regression, exact QEMU status tokens (`exit:<N>` /
`timeout`, signals distinct), and 30 fixed synthetic probe lines. Independently it reruns sandboxed QEMU
positive/negative/overflow/skip/hang/raw-ELF64 outcomes plus 30 fixed probes,
signal-safe host-process classification (negative return codes remain signal numbers,
signal calibration expects `-15`, host standalone negative positive exit `41`), and
offline fixture/early-map reference checks (15 cases). It rejects v2/legacy artifact
substitution and records tracked-source/artifact/external hashes before/after. Output
stays inside `evaluation/` or approved scratch (orchestration destination:
`{repo}/.bloodos/tmp/evaluation/evaluation-v3-current-source`). See `V3_HANDOFF.md`.
Prior independent GDB checks are not replayed by this evaluation mode.

All modes keep `evidence_scope=blood-payload-smoke-not-os` and labels
`serial_readiness_verified=false`, `os_boot_measured=false`,
`os_image_booted=false`, `host_process_baseline=false`,
`guest_os_claim=false`; neither is a fixture, serial-readiness, or OS claim.

## Evidence labels and non-claims

Every workload result carries `labels`: `evidence_scope`, `os_boot_measured`,
`host_baseline_only`, `sandbox_mode`, mount policy, plus target/plan/holdout metadata
and raw capture hashes. QEMU boot evidence carries its own fixture/OS labels and
`never_claim_fixture_or_host_as_guest_os=true`. `compare` returns `NOT_COMPARABLE` if
`instance_set_sha256`, suite hash, profile, repeats, split, `hardware_profile_id`, or
evidence scope differ, or if mock and real model results are mixed. Host-baseline
pairs are labelled `DESCRIPTIVE_PAIRED_HOST_BASELINE_COMPARISON_NOT_OS_CLAIM`. Only
two booted target-OS runs on matching hardware can become
`DESCRIPTIVE_PAIRED_TARGET_OS_COMPARISON` (still descriptive, not a universal ranking).

## Reproducibility

A run directory contains: `plan.json` (instances, params hashes, seeded order, split
assignment, suite hash, holdout fingerprint), `results.jsonl`, `raw/` captures with
hashes, `summary.json`, `report.md`, `removal_ledger.json`, and `run.json`. QEMU boot
evidence dirs contain `evidence.json`, `report.md`, `removal_ledger.json`, and
`artifacts/{boot-fixture.img,serial.log,qemu.stdout.log,qemu.stderr.log,qemu-args.json}`
with hashes. Plans freeze deterministic params; scratch paths/timestamps do not enter
deterministic input hashes.

## Multi-model harness setup (historical CLI contract; migration pending)

The retired harness accepted `config/harnesses.json` or `--harness-config FILE` with one
`external_command` entry per model/harness pair (same protocol). Example template:

```json
{
  "harnesses": {
    "model-a-agent": {
      "kind": "external_command", "enabled": true, "model": "model-a",
      "evidence_scope": "external-model", "label": "Model A via agent CLI",
      "argv": ["agent-cli", "--model", "{model}", "--prompt-file", "{prompt_file}", "--result", "{result_file}"],
      "env_inherit": ["PROVIDER_API_KEY"], "extra_binds": [], "timeout_s": 120
    }
  }
}
```

The retired runner substituted only sandbox-internal paths and never logged
inherited key values. The external harness must write `{result_file}` with
`schema_version: 1`, `completed_claim`, `usage`, `calls`, and may include
`permission_failures`. Hidden verifier tests must run outside the agent.

## Human protocol (retired Python commands; migration pending)

The retired Python `human-packet` / `human-ingest` commands (not active commands)
prepared a packet for a participant and ingested the filled result: the participant
received `TASK.md` and `packet/work`, and the operator filled
`human_result_template.json`. The retired ingest path ran the hidden verifier in the
sandbox and recorded verified completion, `human_minutes`, notes/permission failures,
and the label `human-protocol-single-participant-trial`; it did not fabricate
tokens/calls. The migrated Blood harness must preserve this contract.

## Source pin refresh dependencies

Workspace migration to repo-local `.bloodos` changes scratch/toolchain resolution,
env propagation, and the script anchors (`boot/test.sh` and
`provision_patched_toolchain.sh` pins refreshed to the completed localized/path-
controlled scripts), not published artifact hashes. When boot/toolchain sources or
provisioned toolchain content change, refresh these explicitly and create new dated
evidence (never rewrite frozen `evaluation/results/`): `V2_BOOT_IMAGE_SHA256`,
`V2_KERNEL_PAYLOAD_SHA256`, `V2_EXPECTED_SHA256SUMS_SHA256`, `V2_BOOT_TEST_SH_SHA256`,
`V2_MEMORY_SOURCE_SHA256`, `V2_PATCH_SHA256`, `V2_SOURCE_TARBALL_SHA256`,
`V2_SEED_ARCHIVE_SHA256`, `V2_SEED_COMPILER_SHA256`, `V2_COMPILER_SHA256`,
`V2_STD_STORE_SHA256`, `V2_PROVISIONED_KEY`, `V2_PROVISION_SCRIPT_EVIDENCE_SHA256`,
`V2_ARCHIVE_MANIFEST_SHA256`, v3 tracked closure/pins in `V3_HANDOFF.md` and
`V3_*` constants, and legacy-v1 manifest/tool pins only via a new migration. Update
`V2_HANDOFF.md`/`V3_HANDOFF.md` copy/environment lists and refresh/sanitize/freeze
new evidence. See
`RECONCILIATION-20261226.md` for the dated workspace-root/pin/output
reconciliation and exact orchestration config change.

## Known gaps (see each run's report for current set)

- **Active harness migration pending:** the Python evaluation framework, CLI, tests,
  and sanitizer were retired under the "Python files must be in Blood or no file"
  policy. No executable evaluation campaign (probe/plan/run/compare/QEMU/blood-smoke/
  human/publish) is available in this lane until the Blood harness is implemented or
  an approved non-Python replacement is provided. Shell `evaluation/verify.sh` checks
  policy compliance and frozen-manifest integrity only.
- No BloodOS/T3OS/Ubuntu OS image has been booted or compared; QEMU boot evidence so
  far exercises the framework boot fixture only, not an OS image.
- Boot readiness for OS images, reboot/power-loss/kernel-panic recovery, real
  long-duration runs, multi-hardware/device/firmware matrix, cgroup/VM resource
  accounting, full package-install compatibility, and full security audit are not
  measured.
- Random holdout default key is unsealed; use an external key for final selection.
- Real model providers and human participants are not called automatically.
- See `DESIGN.md` for architecture-selection criteria and evidence requirements, and
  `ADAPTERS.md` for the VM/remote target adapter contract.
