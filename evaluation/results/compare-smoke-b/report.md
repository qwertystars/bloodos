# BloodOS Evaluation Run Report

- Run ID: `bloodos-eval-20261226T083023Z-c65bd4`
- Generated: `2026-12-26T08:30:24Z`
- Framework: `bloodos-eval 0.1.0`
- Plan SHA256: `cbcfb3167faa05de56d5c791bd99d7b1ba85d4e028e54b094c9ada892dbea7a6`
- Suite SHA256: `4a277a150aed649c0b319469eb681983722ec4301af7ebd62b285513c1b03967`
- Instance-set SHA256: `1619c79af77425caf05ad0fc83d299fd9e6b80270e6daed2db5dc9963029fa8e`
- Profile / split / repeats / max_per_family: `quick` / `dev` / `1` / `1`

## Evidence label (read first)

- Evidence scope: **host-process-baseline**
- Host-baseline-only: **True**
- OS boot measured: **False**
- Comparative OS claim allowed: **False**
- Interpretation: All executed workloads ran as processes on the current host OS. This is a framework/host-process baseline, NOT a booted BloodOS/T3OS/Ubuntu OS image comparison and NOT architecture-selection evidence by itself.

## Counts

Total results: **3** — pass 3, fail 0, skipped 0, error 0, timeout 0. Scored pass rate: **1.0000** (3/3; skipped/informational excluded).

## Dimensions

| Dimension | n scored | mean score | min score | families |
|---|---:|---:|---:|---|
| agent_completion | 1 | 1.000 | 1.000 | agent_bugfix |
| compatibility | 2 | 1.000 | 1.000 | compatibility_surface, coreutils_basic |
| correctness | 3 | 1.000 | 1.000 | agent_bugfix, compatibility_surface, coreutils_basic |
| tokens_calls | 1 | 1.000 | 1.000 | agent_bugfix |
| hardware | 0 | n/a | n/a | — |
| stability | 0 | n/a | n/a | — |
| security | 0 | n/a | n/a | — |
| boot | 0 | n/a | n/a | — |
| resource | 0 | n/a | n/a | — |
| io | 0 | n/a | n/a | — |
| permission_failures | 0 | n/a | n/a | — |
| interference | 0 | n/a | n/a | — |
| recovery | 0 | n/a | n/a | — |
| long_tasks | 0 | n/a | n/a | — |
| human_completion | 0 | n/a | n/a | — |
| multi_model_harness | 0 | n/a | n/a | — |

## Families

| Family | pass | fail | skip | error | timeout | highlights / skip reasons |
|---|---:|---:|---:|---:|---:|---|
| agent_bugfix | 1 | 0 | 0 | 0 | 0 | task_completion median=1.000; verified_task_completion median=1.000 |
| compatibility_surface | 1 | 0 | 0 | 0 | 0 | compatibility_score median=1.000 |
| coreutils_basic | 1 | 0 | 0 | 0 | 0 |  |

## Target and hardware evidence

- `host-local` [completed] kind=local scope=`host-process-baseline` sandbox=`bwrap` boot_measured=False label=Current host process baseline (NOT a booted BloodOS/T3OS/Ubuntu OS image)
  - Host: Ubuntu 26.04.1 LTS kernel=7.0.0-48-generic cpu=AMD Ryzen 9 5900HX with Radeon Graphics cpus=16 mem_bucket_gib=14 hardware_profile_id=d5834abdab4bafcf

## Key measurements

- **Compatibility**: score median 1.0000; missing essential none; missing optional none.
- **Permission failures**: expected denials 0, observed EACCES 0; agent permission tasks observed/reported 0/0.
- **Security**: env hygiene pass 0, sandbox isolation pass 0, sandbox disclosure pass 0 with 0/0 host-secret/hidden-verifier probes denied (sandbox modes: ['bwrap']).
- **Interference**: concurrent family pass 0, interference ratio median n/a (n=0).
- **Recovery**: checkpoint resume pass 0, timeout recovery pass 0; scope: process-level fault injection only; no OS reboot, kernel crash, power loss, disk/network outage recovery measured.
- **Long tasks**: scaled pass 0, profile_scale=1.0, median wall n/as — safe scaled initial run, not real long horizon.
- **IO**: file ops pass 0, write median n/a MB/s, read median n/a MB/s.
- **Resource**: cpu pass 0, memory pass 0, maxrss median 18242.000 KB.
- **Stability**: repeats=1, multi-repeat instances 0, consistent 0, inconsistent 0.
- **Boot**: os_boot_measured=False, skipped=0 ([]).

## Agent, human, tokens and calls

- Real model trials run: **False**; mock/scripted trials run: **True**.
- Human trials run: **0**; human completion measured: **False**.
- Harness `mock-scripted` model=`mock-deterministic-v1` evidence=`mock` mock=True: tasks 1, verified completion mean 1.0000, verified full 1/1, claimed 1, tokens_total sum 182 (n=1), calls_total sum 3 (n=1), missing accounting tasks 0.
- Mock token/call numbers validate scoring/accounting only and are **not** real-model evidence; unavailable accounting values remain null.

## Random holdout

- Algorithm: `hmac-sha256-v1`, split fraction 0.25, key fingerprint `57a61e066e5d5396`, sealed=False.
- Plan split `dev`; instance split counts: {'dev': 3}.
- Warning: Holdout split uses a local unsealed key; do not present dev/holdout separation as secret.
- Note: Holdout assignments are keyed HMAC splits; if sealed is false, holdout isolation is procedural, not cryptographic.

## Temporary tooling removal

- Registered temporary paths created: **4**; all removed: **True**; removal verified: **True**.
- Outside-repo scratch under approved `/home/srijan/.cache/tmp/opencode`: count **4**, removed verified **True**.
- Leftovers: none; forbidden external tooling created outside evaluation/ and approved temp: **0** .
- Ledger: `removal_ledger.json` — Temporary scratch is registered under the approved ~/.cache/tmp/opencode tree or evaluation-owned temp and verified removed; no packages/system changes were installed; no scratch or __pycache__ remains in the lane.

## Evidence files and reproducibility

- `plan.json` sha256 `d58732cfcd32893c0f320d2c89f5d406ead51bf99b7368c0fea13634ba2aae47` (5349 bytes)
- `results.jsonl` sha256 `88b4ed0b53cdd47529236db64e5ffb001291bec3e83df38513e13c18ef7bbf96` (22134 bytes)
- `removal_ledger.json` sha256 `6a016b3b4e63d8cfcffafcda6b97d093987cdf67865578ef3e159cf9fcb9e0dc` (3219 bytes)
- `raw/` (8 files)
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
- Holdout isolation is unsealed (local default key); a sealed external holdout key must be supplied for final campaign evaluation.
- Random holdout split not fully measured here (plan selected split=dev); run separate sealed holdout plan before final selection.
- Subset run: max_per_family=1 per family, not the full dev/holdout pool.
- No real model trials: only scripted mock harness results (if any) are present; multi-model external harness protocol is configured but unexercised against providers.
- No human trials: human completion, human minutes, and human permission-failure handling are supported by packet/ingest commands but not measured.
- Recovery scope: process timeout, process-group kill, and SIGKILL checkpoint resume only; no OS reboot, power-loss, kernel-panic, filesystem-corruption, or disk/network outage recovery.
- Resource/IO scope: wait4 rusage and bounded temp-file I/O only; no cgroup accounting, scheduler isolation, real-storage durability, or long soak tests.
- Security scope: expected denial checks, env hygiene, and bwrap isolation only; not a full vulnerability/privilege-escalation audit.
- Long-task scope: scaled safe short workloads; no genuinely long-duration/human long-horizon agent runs.

## Declared unavailable targets / activation contract

- None; only host-local adapter was planned. Deferred targets remain declared in `config/targets.json` and are listed by `probe --json`.
