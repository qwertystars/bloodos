# BloodOS Independent Evaluation Framework (`evaluation/`)

This directory owns the reproducible, independent evaluation framework for comparing
full Ubuntu-equivalent BloodOS (human and agent use) against Ubuntu T3OS and other
candidates. It is stdlib-only Python (3.10+), makes no commits, installs no packages,
and changes no host system configuration.

**Current evidence scope:** the only executable workload target adapter is
`host-local`, which runs sandboxed workloads as processes on the **current host OS**
(`host-process-baseline`, `os_boot_measured=false`). A bounded QEMU **boot-evidence
adapter** is also implemented and tested with a deterministic evaluation boot-sector
fixture (`qemu-boot-fixture-not-os`, `os_boot_measured=false`). Neither host-process
results nor the QEMU fixture are booted BloodOS/T3OS/Ubuntu OS-image results and must
not be labelled or used as such. `bloodos-vm`, `ubuntu-t3os-vm`, `ubuntu-vm`, and
`other-vm` remain deferred workload targets (see `ADAPTERS.md`).

## Quick start

```sh
# 1. Read-only host/capability/sandbox/QEMU probe
PYTHONPATH=evaluation python3 -B -m bloodos_eval.cli probe --json

# 2. List families/dimensions and generate a deterministic plan
PYTHONPATH=evaluation python3 -B -m bloodos_eval.cli workloads
PYTHONPATH=evaluation python3 -B -m bloodos_eval.cli plan --out evaluation/results/plan.json

# 3. Execute that plan into a fresh output dir (artifacts + report)
PYTHONPATH=evaluation python3 -B -m bloodos_eval.cli run \
  --plan evaluation/results/plan.json --out evaluation/results/my-run

# 4. Controlled paired comparison of two runs
PYTHONPATH=evaluation python3 -B -m bloodos_eval.cli compare \
  evaluation/results/run-a evaluation/results/run-b \
  --out evaluation/results/comparison.json

# 5. Bounded QEMU boot evidence: fixture (NOT an OS image)
PYTHONPATH=evaluation python3 -B -m bloodos_eval.cli qemu-boot \
  --fixture --mode success --seed 20261226 \
  --out evaluation/results/qemu-boot-fixture-success

# 6. Validate a plan or run directory
PYTHONPATH=evaluation python3 -B -m bloodos_eval.cli validate evaluation/results/my-run
```

Temporary scratch (workdirs, QEMU staging, verifier stages, test scratch) is created
outside the repository under the approved `~/.cache/tmp/opencode/bloodos-eval` tree
and removed after every instance/run; `removal_ledger.json` registers every temporary
path and verifies removal. Persistent evidence artifacts live under `evaluation/results/`
or `evaluation/human-packets/`; no scratch or `__pycache__` is left in the lane.

## What is included

| Dimension | Built-in families / mechanism |
|---|---|
| correctness | `coreutils_basic`, `shell_posix`, `file_ops_io`, `cpu_compute`, `memory_bound`, `deterministic_repeat`, compatibility checks, hidden agent verifiers |
| compatibility | `compatibility_surface` (essential POSIX tools, dpkg query, apt binary, `/proc`, `/sys/block`, `/etc/os-release`, POSIX sh semantics) read-only; `coreutils_basic`, `shell_posix` |
| hardware | host/product fingerprint (`hardware_profile_id`, CPU model, logical CPUs, memory bucket, kernel, distro, boot id/uptime, KVM presence); `hardware_snapshot` informational probe; controlled comparisons require matching `hardware_profile_id` |
| stability | repeats (status consistency per instance), `deterministic_repeat`, `concurrent_interference`, `timeout_recovery` |
| security | `permission_denial` (expected EACCES on write/unlink/read-mode-000/exec-mode-644), `env_hygiene` (allowlisted env, no canary/secrets), `sandbox_isolation`, **`sandbox_disclosure`** (host secret + hidden-verifier + `/etc/shadow`, `/root`, `/var/log`, `/usr/local`, `/opt`, `/srv`, `/dev/kvm`, verifier-mount denial), agent permission-reporting task |
| boot | `boot_readiness` workload gated on target `boot_measurement` (skipped on host, labelled) plus **bounded QEMU boot-evidence adapter** (`qemu_boot.py`, `qemu-boot`): guest-specific serial readiness, failure vs timeout, artifact hashes, resource limits, reproducible fixture/configured-image contract |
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

## Safety boundary and sandbox disclosure hardening

- The default sandbox no longer uses `--ro-bind / /`. `build_command` constructs a
  **minimal tmpfs root** with only: read-only `/usr/{bin,sbin,lib,lib64,libexec,share}`,
  symlinks `/bin,/sbin,/lib,/lib64`, allowlisted non-secret `/etc` entries
  (`os-release`, `alternatives`, `passwd`, `group`, `nsswitch.conf`, `ld.so.cache`),
  `/var/lib/dpkg` metadata, `/sys/block`, fresh `/proc` and minimal `/dev`,
  ephemeral `/tmp`, empty `/home`, `--remount-ro /`, and the disposable workdir at
  `/tmp/work`. Host `/`, `/home`, `/root`, `/etc/shadow`, `/etc/hostname`, `/var/log`,
  `/usr/local`, `/opt`, `/srv`, `/mnt`, `/media`, `/run`, host `/tmp`, host devices,
  and host proc entries are not mounted. The mount policy manifest and hash are
  recorded per result.
- Workload families are allowlisted with safe risk classes; agent workflows never
  mount the evaluation package or hidden verifier. Agent mounts bind only the harness
  stage; verifier stage `/tmp/verify` is bound read-only only after the agent process
  exits. `sandbox_disclosure` and tests verify host-secret sentinels, hidden-verifier
  sentinels, and well-known host-secret paths are absent/unreadable.
- Child environments are explicit minimal allowlists (no inherited secrets), with
  `RLIMIT_CPU/FSIZE/AS/NOFILE/CORE`, wall timeout, process-group kill, and bounded
  workload I/O/memory. If bwrap is unavailable, mode falls back to `none`, is recorded
  truthfully, and isolation/disclosure workloads are skipped rather than passed.
- QEMU boot evidence runs QEMU inside the same minimal sandbox with fixed TCG CPU
  `qemu64`, 1 vCPU, `-m` bounded memory, `-nodefaults`, `-nic none`, no host shares,
  read-only/snapshot media, bounded timeout/rlimits, and a fresh scratch workdir.

## QEMU boot evidence adapter

`python3 -B -m bloodos_eval.cli qemu-boot` boots a guest and verifies guest-specific
readiness from guest serial output:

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

## Blood payload smoke mode (actual Blood multiboot ELF, separate from fixture/OS)

`python3 -B -m bloodos_eval.cli blood-smoke --out evaluation/results/blood-payload-smoke`
runs the **actual checked-in Blood-emitted multiboot ELF32 image**
(`boot/out/boot-image.elf`) under sandboxed QEMU `-kernel` with
`isa-debug-exit,iobase=0x501,iosize=0x04`, no serial output, and exact exit code
contracts:

- Positive: compiled Blood `main` returning 42 must exit **exactly 85**. The image
  and payload hashes are pinned (`7d0b9297…8453c` and `56c97a2e…a18ea`, from
  `verification/boot/REPORT.md` / `boot/out/SHA256SUMS`); a mismatch fails as
  `hash_pin_mismatch` without launching QEMU.
- Negative controls: alternate Blood payload returning 41 must exit **exactly 83**;
  emitter `--skip-call` must exit **exactly 1**; non-ELF emitter inputs (short and
  >64-byte) must exit **exactly 1** with no output; raw ELF64 payload passed to
  QEMU must be rejected with **exactly 1** and the expected diagnostic (not 85).
- Classification controls: QEMU `-S` (stopped CPU) must classify as timeout; skip
  image observed exit 1 against expected 85 must classify as failure
  `exit_code_mismatch`; tampered image against the pinned hash must classify as
  failure `hash_pin_mismatch` without QEMU launch.
- Negative-control payloads/images are rebuilt in an **isolated scratch copy** of
  existing `boot/` + `toolchain/boot_emit` sources with an isolated Blood cache
  (mode 0700); the shared preserved cache is not touched. If live source layout has
  drifted from the pinned legacy artifacts (for example a newer freestanding
  emitter source while checked-in artifacts/script still use the legacy contract),
  the mismatch is recorded in `version_mismatch` notes and only the prebuilt legacy
  emitter whose hash matches `verification/boot/REPORT.md` may be used as a
  fallback; it is never silently relabelled as a source-rebuild match.
- Evidence scope label is `blood-payload-smoke-not-os` with
  `is_blood_payload_smoke=true`, `is_evaluation_boot_fixture=false`,
  `is_qemu_boot_fixture=false`, `serial_readiness_verified=false`,
  `os_boot_measured=false`, `os_image_booted=false`,
  `host_process_baseline=false`, `guest_os_claim=false`. It is strictly separate
  from the boot-sector fixture, serial readiness, and OS/kernel/userland claims.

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

## Multi-model harness setup

Copy `config/harnesses.json` or pass `--harness-config FILE` with one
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

The runner substitutes only sandbox-internal paths and never logs inherited key
values. The external harness must write `{result_file}` with `schema_version: 1`,
`completed_claim`, `usage`, `calls`, and may include `permission_failures`. Hidden
verifier tests still run outside the agent.

## Human protocol

```sh
PYTHONPATH=evaluation python3 -B -m bloodos_eval.cli human-packet \
  --family agent_bugfix --index 0 --out evaluation/human-packets/p01
# Give TASK.md and packet/work to participant; operator fills human_result_template.json
PYTHONPATH=evaluation python3 -B -m bloodos_eval.cli human-ingest \
  --packet evaluation/human-packets/p01 --result-json /path/to/filled.json
```

`human-ingest` runs the hidden verifier in the sandbox and records verified
completion, `human_minutes`, notes/permission failures, and labels the result
`human-protocol-single-participant-trial`. It does not fabricate tokens/calls.

## Known gaps (see each run's report for current set)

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
