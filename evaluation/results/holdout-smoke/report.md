# BloodOS Evaluation Run Report

- Run ID: `bloodos-eval-20261226T083021Z-5c66e7`
- Generated: `2026-12-26T08:30:23Z`
- Framework: `bloodos-eval 0.1.0`
- Plan SHA256: `a0fac63e1686917b30a05ac6342054c3fef62d9a2f88646a8d2d8e1064c33c97`
- Suite SHA256: `22d559ea8f1f816709d0e8d1c8d31bdaa4de9485539b2b520bbda4a61e74e8aa`
- Instance-set SHA256: `143f31e3a078b719817f9d7bfba0ea3759fe8f3617af2d1a07ddb0a8fd98eb55`
- Profile / split / repeats / max_per_family: `quick` / `holdout` / `1` / `1`

## Evidence label (read first)

- Evidence scope: **host-process-baseline**
- Host-baseline-only: **True**
- OS boot measured: **False**
- Comparative OS claim allowed: **False**
- Interpretation: All executed workloads ran as processes on the current host OS. This is a framework/host-process baseline, NOT a booted BloodOS/T3OS/Ubuntu OS image comparison and NOT architecture-selection evidence by itself.

## Counts

Total results: **20** — pass 19, fail 0, skipped 1, error 0, timeout 0. Scored pass rate: **1.0000** (18/18; skipped/informational excluded).
Informational/meta results: 2 (pass 1, skipped 1, fail 0).

## Dimensions

| Dimension | n scored | mean score | min score | families |
|---|---:|---:|---:|---|
| agent_completion | 3 | 1.000 | 1.000 | agent_bugfix, agent_cli_data, agent_permission_report |
| compatibility | 3 | 1.000 | 1.000 | compatibility_surface, coreutils_basic, shell_posix |
| correctness | 13 | 1.000 | 1.000 | agent_bugfix, agent_cli_data, agent_permission_report, checkpoint_resume, compatibility_surface, coreutils_basic, cpu_compute, deterministic_repeat, file_ops_io, memory_bound, permission_denial, shell_posix, timed_long_task |
| interference | 4 | 1.000 | 1.000 | concurrent_interference, env_hygiene, sandbox_disclosure, sandbox_isolation |
| io | 2 | 1.000 | 1.000 | agent_cli_data, file_ops_io |
| long_tasks | 2 | 1.000 | 1.000 | checkpoint_resume, timed_long_task |
| permission_failures | 2 | 1.000 | 1.000 | agent_permission_report, permission_denial |
| recovery | 2 | 1.000 | 1.000 | checkpoint_resume, timeout_recovery |
| resource | 4 | 1.000 | 1.000 | concurrent_interference, cpu_compute, memory_bound, timed_long_task |
| security | 5 | 1.000 | 1.000 | agent_permission_report, env_hygiene, permission_denial, sandbox_disclosure, sandbox_isolation |
| stability | 5 | 1.000 | 1.000 | concurrent_interference, deterministic_repeat, file_ops_io, memory_bound, timeout_recovery |
| tokens_calls | 3 | 1.000 | 1.000 | agent_bugfix, agent_cli_data, agent_permission_report |
| hardware | 0 | n/a | n/a | — |
| boot | 0 | n/a | n/a | — |
| human_completion | 0 | n/a | n/a | — |
| multi_model_harness | 0 | n/a | n/a | — |

## Families

| Family | pass | fail | skip | error | timeout | highlights / skip reasons |
|---|---:|---:|---:|---:|---:|---|
| agent_bugfix | 1 | 0 | 0 | 0 | 0 | task_completion median=1.000; verified_task_completion median=1.000 |
| agent_cli_data | 1 | 0 | 0 | 0 | 0 | task_completion median=1.000; verified_task_completion median=1.000 |
| agent_permission_report | 1 | 0 | 0 | 0 | 0 | task_completion median=1.000; verified_task_completion median=1.000 |
| boot_readiness | 0 | 0 | 1 | 0 | 0 | skip: missing_capability:boot_measurement |
| checkpoint_resume | 1 | 0 | 0 | 0 | 0 | recovery_wall_s median=0.055 |
| compatibility_surface | 1 | 0 | 0 | 0 | 0 | compatibility_score median=1.000 |
| concurrent_interference | 1 | 0 | 0 | 0 | 0 | interference_ratio median=0.928 |
| coreutils_basic | 1 | 0 | 0 | 0 | 0 |  |
| cpu_compute | 1 | 0 | 0 | 0 | 0 | wall_s median=0.003; cpu_s median=0.003 |
| deterministic_repeat | 1 | 0 | 0 | 0 | 0 |  |
| env_hygiene | 1 | 0 | 0 | 0 | 0 |  |
| file_ops_io | 1 | 0 | 0 | 0 | 0 | write_mb_s median=80.403; read_mb_s median=1340.897 |
| hardware_snapshot | 1 | 0 | 0 | 0 | 0 |  |
| memory_bound | 1 | 0 | 0 | 0 | 0 | wall_s median=0.033 |
| permission_denial | 1 | 0 | 0 | 0 | 0 |  |
| sandbox_disclosure | 1 | 0 | 0 | 0 | 0 |  |
| sandbox_isolation | 1 | 0 | 0 | 0 | 0 |  |
| shell_posix | 1 | 0 | 0 | 0 | 0 |  |
| timed_long_task | 1 | 0 | 0 | 0 | 0 | wall_s median=0.013; cpu_s median=0.013 |
| timeout_recovery | 1 | 0 | 0 | 0 | 0 | timeout_wall_s median=0.122 |

## Target and hardware evidence

- `host-local` [completed] kind=local scope=`host-process-baseline` sandbox=`bwrap` boot_measured=False label=Current host process baseline (NOT a booted BloodOS/T3OS/Ubuntu OS image)
  - Host: Ubuntu 26.04.1 LTS kernel=7.0.0-48-generic cpu=AMD Ryzen 9 5900HX with Radeon Graphics cpus=16 mem_bucket_gib=14 hardware_profile_id=d5834abdab4bafcf

## Key measurements

- **Compatibility**: score median 1.0000; missing essential none; missing optional none.
- **Permission failures**: expected denials 4, observed EACCES 4; agent permission tasks observed/reported 1/1.
- **Security**: env hygiene pass 1, sandbox isolation pass 1, sandbox disclosure pass 1 with 3/3 host-secret/hidden-verifier probes denied (sandbox modes: ['bwrap']).
- **Interference**: concurrent family pass 1, interference ratio median 0.928 (n=1).
- **Recovery**: checkpoint resume pass 1, timeout recovery pass 1; scope: process-level fault injection only; no OS reboot, kernel crash, power loss, disk/network outage recovery measured.
- **Long tasks**: scaled pass 1, profile_scale=1.0, median wall 0.013s — safe scaled initial run, not real long horizon.
- **IO**: file ops pass 1, write median 80.403 MB/s, read median 1340.897 MB/s.
- **Resource**: cpu pass 1, memory pass 1, maxrss median 18228.000 KB.
- **Stability**: repeats=1, multi-repeat instances 0, consistent 0, inconsistent 0.
- **Boot**: os_boot_measured=False, skipped=1 (['missing_capability:boot_measurement']).

## Agent, human, tokens and calls

- Real model trials run: **False**; mock/scripted trials run: **True**.
- Human trials run: **0**; human completion measured: **False**.
- Harness `mock-scripted` model=`mock-deterministic-v1` evidence=`mock` mock=True: tasks 3, verified completion mean 1.0000, verified full 3/3, claimed 3, tokens_total sum 721 (n=3), calls_total sum 12 (n=3), missing accounting tasks 0.
- Mock token/call numbers validate scoring/accounting only and are **not** real-model evidence; unavailable accounting values remain null.

## Random holdout

- Algorithm: `hmac-sha256-v1`, split fraction 0.25, key fingerprint `1f700aa449609f90`, sealed=True.
- Plan split `holdout`; instance split counts: {'holdout': 20}.
- Note: Holdout assignments are keyed HMAC splits; if sealed is false, holdout isolation is procedural, not cryptographic.

## Temporary tooling removal

- Registered temporary paths created: **20**; all removed: **True**; removal verified: **True**.
- Outside-repo scratch under approved `/home/srijan/.cache/tmp/opencode`: count **20**, removed verified **True**.
- Leftovers: none; forbidden external tooling created outside evaluation/ and approved temp: **0** .
- Ledger: `removal_ledger.json` — Temporary scratch is registered under the approved ~/.cache/tmp/opencode tree or evaluation-owned temp and verified removed; no packages/system changes were installed; no scratch or __pycache__ remains in the lane.

## Evidence files and reproducibility

- `plan.json` sha256 `4b8e11afd5a20de5a26305d1dc871ba857ee281da60cdddadcd273ac0d8613d7` (20035 bytes)
- `results.jsonl` sha256 `c008b6e6b65e2fe74225e10aa3bb618ed4e832ddcdb7ca990780906136388333` (127154 bytes)
- `removal_ledger.json` sha256 `b138faf196d7f8e71c62db2ee24f190843e0b8909509114aef75ae66a84aa354` (11228 bytes)
- `raw/` (44 files)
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
- Hardware breadth: one host hardware profile only; no multi-hardware, device, GPU/KVM guest, or firmware matrix run.
- Architecture/OS equivalence: no BloodOS/T3OS booted image, no full Ubuntu package-install compatibility test, no system-service/desktop/network stack test.
- Random holdout split not fully measured here (plan selected split=holdout); run separate sealed holdout plan before final selection.
- Subset run: max_per_family=1 per family, not the full dev/holdout pool.
- No real model trials: only scripted mock harness results (if any) are present; multi-model external harness protocol is configured but unexercised against providers.
- No human trials: human completion, human minutes, and human permission-failure handling are supported by packet/ingest commands but not measured.
- Recovery scope: process timeout, process-group kill, and SIGKILL checkpoint resume only; no OS reboot, power-loss, kernel-panic, filesystem-corruption, or disk/network outage recovery.
- Resource/IO scope: wait4 rusage and bounded temp-file I/O only; no cgroup accounting, scheduler isolation, real-storage durability, or long soak tests.
- Security scope: expected denial checks, env hygiene, and bwrap isolation only; not a full vulnerability/privilege-escalation audit.
- Long-task scope: scaled safe short workloads; no genuinely long-duration/human long-horizon agent runs.

## Declared unavailable targets / activation contract

- None; only host-local adapter was planned. Deferred targets remain declared in `config/targets.json` and are listed by `probe --json`.
