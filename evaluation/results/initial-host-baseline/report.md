# BloodOS Evaluation Run Report

- Run ID: `bloodos-eval-20261226T083003Z-4b0a0a`
- Generated: `2026-12-26T08:30:21Z`
- Framework: `bloodos-eval 0.1.0`
- Plan SHA256: `5bcdf4b6d05988ecc0edad97b8af80ea8bc2cc0e34ed6b51be2bd9acc6e42eff`
- Suite SHA256: `22d559ea8f1f816709d0e8d1c8d31bdaa4de9485539b2b520bbda4a61e74e8aa`
- Instance-set SHA256: `fd3f918b626302c9ae8809ff40200a79775bce5b97ae78da6fd3c3bb11526082`
- Profile / split / repeats / max_per_family: `standard` / `dev` / `2` / `4`

## Evidence label (read first)

- Evidence scope: **host-process-baseline**
- Host-baseline-only: **True**
- OS boot measured: **False**
- Comparative OS claim allowed: **False**
- Interpretation: All executed workloads ran as processes on the current host OS. This is a framework/host-process baseline, NOT a booted BloodOS/T3OS/Ubuntu OS image comparison and NOT architecture-selection evidence by itself.

## Counts

Total results: **158** — pass 152, fail 0, skipped 6, error 0, timeout 0. Scored pass rate: **1.0000** (144/144; skipped/informational excluded).
Informational/meta results: 14 (pass 8, skipped 6, fail 0).

## Dimensions

| Dimension | n scored | mean score | min score | families |
|---|---:|---:|---:|---|
| agent_completion | 24 | 1.000 | 1.000 | agent_bugfix, agent_cli_data, agent_permission_report |
| compatibility | 24 | 1.000 | 1.000 | compatibility_surface, coreutils_basic, shell_posix |
| correctness | 104 | 1.000 | 1.000 | agent_bugfix, agent_cli_data, agent_permission_report, checkpoint_resume, compatibility_surface, coreutils_basic, cpu_compute, deterministic_repeat, file_ops_io, memory_bound, permission_denial, shell_posix, timed_long_task |
| interference | 32 | 1.000 | 1.000 | concurrent_interference, env_hygiene, sandbox_disclosure, sandbox_isolation |
| io | 16 | 1.000 | 1.000 | agent_cli_data, file_ops_io |
| long_tasks | 16 | 1.000 | 1.000 | checkpoint_resume, timed_long_task |
| permission_failures | 16 | 1.000 | 1.000 | agent_permission_report, permission_denial |
| recovery | 16 | 1.000 | 1.000 | checkpoint_resume, timeout_recovery |
| resource | 32 | 1.000 | 1.000 | concurrent_interference, cpu_compute, memory_bound, timed_long_task |
| security | 40 | 1.000 | 1.000 | agent_permission_report, env_hygiene, permission_denial, sandbox_disclosure, sandbox_isolation |
| stability | 40 | 1.000 | 1.000 | concurrent_interference, deterministic_repeat, file_ops_io, memory_bound, timeout_recovery |
| tokens_calls | 24 | 1.000 | 1.000 | agent_bugfix, agent_cli_data, agent_permission_report |
| hardware | 0 | n/a | n/a | — |
| boot | 0 | n/a | n/a | — |
| human_completion | 0 | n/a | n/a | — |
| multi_model_harness | 0 | n/a | n/a | — |

## Families

| Family | pass | fail | skip | error | timeout | highlights / skip reasons |
|---|---:|---:|---:|---:|---:|---|
| agent_bugfix | 8 | 0 | 0 | 0 | 0 | task_completion median=1.000; verified_task_completion median=1.000 |
| agent_cli_data | 8 | 0 | 0 | 0 | 0 | task_completion median=1.000; verified_task_completion median=1.000 |
| agent_permission_report | 8 | 0 | 0 | 0 | 0 | task_completion median=1.000; verified_task_completion median=1.000 |
| boot_readiness | 0 | 0 | 6 | 0 | 0 | skip: missing_capability:boot_measurement |
| checkpoint_resume | 8 | 0 | 0 | 0 | 0 | recovery_wall_s median=0.056 |
| compatibility_surface | 8 | 0 | 0 | 0 | 0 | compatibility_score median=1.000 |
| concurrent_interference | 8 | 0 | 0 | 0 | 0 | interference_ratio median=1.017 |
| coreutils_basic | 8 | 0 | 0 | 0 | 0 |  |
| cpu_compute | 8 | 0 | 0 | 0 | 0 | wall_s median=0.004; cpu_s median=0.004 |
| deterministic_repeat | 8 | 0 | 0 | 0 | 0 |  |
| env_hygiene | 8 | 0 | 0 | 0 | 0 |  |
| file_ops_io | 8 | 0 | 0 | 0 | 0 | write_mb_s median=73.746; read_mb_s median=1133.070 |
| hardware_snapshot | 8 | 0 | 0 | 0 | 0 |  |
| memory_bound | 8 | 0 | 0 | 0 | 0 | wall_s median=0.053 |
| permission_denial | 8 | 0 | 0 | 0 | 0 |  |
| sandbox_disclosure | 8 | 0 | 0 | 0 | 0 |  |
| sandbox_isolation | 8 | 0 | 0 | 0 | 0 |  |
| shell_posix | 8 | 0 | 0 | 0 | 0 |  |
| timed_long_task | 8 | 0 | 0 | 0 | 0 | wall_s median=0.029; cpu_s median=0.029 |
| timeout_recovery | 8 | 0 | 0 | 0 | 0 | timeout_wall_s median=0.121 |

## Target and hardware evidence

- `other-vm` [target_unavailable] kind=deferred scope=`target-os-boot` sandbox=`deferred` boot_measured=True label=Other candidate OS image (deferred adapter contract)
  - Unavailable: A bounded QEMU boot-evidence adapter exists and is tested with the evaluation boot fixture, but no configured OS image or VM workload runner is wired for this target; no OS image result has been produced.
- `bloodos-vm` [target_unavailable] kind=deferred scope=`target-os-boot` sandbox=`deferred` boot_measured=True label=BloodOS full Ubuntu-equivalent image (deferred adapter contract)
  - Unavailable: A bounded QEMU boot-evidence adapter exists and is tested with the evaluation boot fixture, but no configured OS image or VM workload runner is wired for this target; no OS image result has been produced.
- `ubuntu-vm` [target_unavailable] kind=deferred scope=`target-os-boot` sandbox=`deferred` boot_measured=True label=Ubuntu reference image (deferred adapter contract)
  - Unavailable: A bounded QEMU boot-evidence adapter exists and is tested with the evaluation boot fixture, but no configured OS image or VM workload runner is wired for this target; no OS image result has been produced.
- `host-local` [completed] kind=local scope=`host-process-baseline` sandbox=`bwrap` boot_measured=False label=Current host process baseline (NOT a booted BloodOS/T3OS/Ubuntu OS image)
  - Host: Ubuntu 26.04.1 LTS kernel=7.0.0-48-generic cpu=AMD Ryzen 9 5900HX with Radeon Graphics cpus=16 mem_bucket_gib=14 hardware_profile_id=d5834abdab4bafcf
- `ubuntu-t3os-vm` [target_unavailable] kind=deferred scope=`target-os-boot` sandbox=`deferred` boot_measured=True label=Ubuntu T3OS reference image (deferred adapter contract)
  - Unavailable: A bounded QEMU boot-evidence adapter exists and is tested with the evaluation boot fixture, but no configured OS image or VM workload runner is wired for this target; no OS image result has been produced.

## Key measurements

- **Compatibility**: score median 1.0000; missing essential none; missing optional none.
- **Permission failures**: expected denials 32, observed EACCES 32; agent permission tasks observed/reported 8/8.
- **Security**: env hygiene pass 8, sandbox isolation pass 8, sandbox disclosure pass 8 with 24/24 host-secret/hidden-verifier probes denied (sandbox modes: ['bwrap']).
- **Interference**: concurrent family pass 8, interference ratio median 1.017 (n=8).
- **Recovery**: checkpoint resume pass 8, timeout recovery pass 8; scope: process-level fault injection only; no OS reboot, kernel crash, power loss, disk/network outage recovery measured.
- **Long tasks**: scaled pass 8, profile_scale=2.0, median wall 0.029s — safe scaled initial run, not real long horizon.
- **IO**: file ops pass 8, write median 73.746 MB/s, read median 1133.070 MB/s.
- **Resource**: cpu pass 8, memory pass 8, maxrss median 19104.000 KB.
- **Stability**: repeats=2, multi-repeat instances 79, consistent 79, inconsistent 0.
- **Boot**: os_boot_measured=False, skipped=6 (['missing_capability:boot_measurement']).

## Agent, human, tokens and calls

- Real model trials run: **False**; mock/scripted trials run: **True**.
- Human trials run: **0**; human completion measured: **False**.
- Harness `mock-scripted` model=`mock-deterministic-v1` evidence=`mock` mock=True: tasks 24, verified completion mean 1.0000, verified full 24/24, claimed 24, tokens_total sum 6008 (n=24), calls_total sum 96 (n=24), missing accounting tasks 0.
- Mock token/call numbers validate scoring/accounting only and are **not** real-model evidence; unavailable accounting values remain null.

## Random holdout

- Algorithm: `hmac-sha256-v1`, split fraction 0.25, key fingerprint `57a61e066e5d5396`, sealed=False.
- Plan split `dev`; instance split counts: {'dev': 79}.
- Warning: Holdout split uses a local unsealed key; do not present dev/holdout separation as secret.
- Note: Holdout assignments are keyed HMAC splits; if sealed is false, holdout isolation is procedural, not cryptographic.

## Temporary tooling removal

- Registered temporary paths created: **153**; all removed: **True**; removal verified: **True**.
- Outside-repo scratch under approved `/home/srijan/.cache/tmp/opencode`: count **153**, removed verified **True**.
- Leftovers: none; forbidden external tooling created outside evaluation/ and approved temp: **0** .
- Ledger: `removal_ledger.json` — Temporary scratch is registered under the approved ~/.cache/tmp/opencode tree or evaluation-owned temp and verified removed; no packages/system changes were installed; no scratch or __pycache__ remains in the lane.

## Evidence files and reproducibility

- `plan.json` sha256 `3d1cce532bde06fa80d5aa77e906d8ec9390b1b15b1f858648e92ad5022185ca` (153865 bytes)
- `results.jsonl` sha256 `ac49ef865f79350083409326611d37cd5b216f9db7a403fa0aae674a0e869d97` (1015180 bytes)
- `removal_ledger.json` sha256 `540b5ce30a8a6cedb945e7020d4bbad5ffe1d910596839920137525a081d3923` (77905 bytes)
- `raw/` (352 files)
- `run.json / summary.json / report.md` — run metadata, machine-readable summary and this report (written/updated at run completion)

Reproduce with a fresh output directory:

```sh
PYTHONPATH=evaluation python3 -m bloodos_eval.cli probe --json
PYTHONPATH=evaluation python3 -m bloodos_eval.cli plan --out evaluation/results/plan.json
PYTHONPATH=evaluation python3 -m bloodos_eval.cli run --plan evaluation/results/plan.json --out evaluation/results/<run>
PYTHONPATH=evaluation python3 -m bloodos_eval.cli compare RUN_A RUN_B --out comparison.json
```

## Gaps and non-claims

- NO OS IMAGE RESULT: all executed workloads were host processes on the current host OS; BloodOS/T3OS/Ubuntu images were not booted or compared.
- Boot timing/readiness not measured: local adapter has boot_measurement=false; boot_readiness workloads were skipped.
- Controlled multi-OS comparison not performed: fewer than two booted target-OS targets executed (executed: host-local).
- Deferred target adapters not executable in this run: bloodos-vm, other-vm, ubuntu-t3os-vm, ubuntu-vm; VM/SSH adapter implementation required.
- Hardware breadth: one host hardware profile only; no multi-hardware, device, GPU/KVM guest, or firmware matrix run.
- Architecture/OS equivalence: no BloodOS/T3OS booted image, no full Ubuntu package-install compatibility test, no system-service/desktop/network stack test.
- Holdout isolation is unsealed (local default key); a sealed external holdout key must be supplied for final campaign evaluation.
- Random holdout split not fully measured here (plan selected split=dev); run separate sealed holdout plan before final selection.
- Subset run: max_per_family=4 per family, not the full dev/holdout pool.
- No real model trials: only scripted mock harness results (if any) are present; multi-model external harness protocol is configured but unexercised against providers.
- No human trials: human completion, human minutes, and human permission-failure handling are supported by packet/ingest commands but not measured.
- Recovery scope: process timeout, process-group kill, and SIGKILL checkpoint resume only; no OS reboot, power-loss, kernel-panic, filesystem-corruption, or disk/network outage recovery.
- Resource/IO scope: wait4 rusage and bounded temp-file I/O only; no cgroup accounting, scheduler isolation, real-storage durability, or long soak tests.
- Security scope: expected denial checks, env hygiene, and bwrap isolation only; not a full vulnerability/privilege-escalation audit.
- Long-task scope: scaled safe short workloads; no genuinely long-duration/human long-horizon agent runs.

## Declared unavailable targets / activation contract

- `bloodos-vm` (BloodOS full Ubuntu-equivalent image (deferred adapter contract)): requires ['bootable VM image or remote machine', 'boot start/ready timestamp evidence source', 'guest-side runner bundle deployment (same framework, read-only mount)', 'reboot/readiness marker contract'].
- `other-vm` (Other candidate OS image (deferred adapter contract)): requires ['VM image or remote machine', 'boot start/ready timestamp evidence source', 'guest-side runner bundle deployment'].
- `ubuntu-t3os-vm` (Ubuntu T3OS reference image (deferred adapter contract)): requires ['Ubuntu T3OS VM image or remote machine', 'boot start/ready timestamp evidence source', 'guest-side runner bundle deployment', 'matching hardware profile with comparison target'].
- `ubuntu-vm` (Ubuntu reference image (deferred adapter contract)): requires ['Ubuntu VM image or remote machine', 'boot start/ready timestamp evidence source', 'guest-side runner bundle deployment', 'matching hardware profile with comparison target'].
