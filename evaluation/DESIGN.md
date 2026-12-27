# Evaluation design for BloodOS architecture selection

## Goal

Before selecting the BloodOS architecture, provide a reproducible, independent,
label-honest evaluation harness that can compare:

- **BloodOS**: full Ubuntu-equivalent OS candidate (human and agent use)
- **Ubuntu T3OS** (reference baseline named by stakeholders)
- **Ubuntu** and other candidates

on one controlled suite across correctness, compatibility, hardware, stability,
security, boot, resource, IO, human/agent completion, tokens/calls, permission
failures, interference, recovery, long tasks, multi-model harnesses, and random
holdout. The harness must be usable for a bare OS image, a VM, or a remote host
without changing the workload or comparison rules.

## Layer separation (historical design; Python modules retired, Blood migration pending)

The `.py` modules named below were retired and removed from `evaluation/` under the
"Python files must be in Blood or no file" policy; exact copies are preserved outside
Git under `.bloodos/work/python-retired/evaluation/`. The layer contracts below are
preserved requirements for the pending Blood evaluation harness migration, not active
Python code.

1. **Workload suite** (retired Python modules `workloads.py`, `workload_impl.py`,
   `agent_tasks.py`, `mock_agent.py`): deterministic seeded families, bounded and
   safe, each with assertions, metrics, dimension scores, risk class, capability
   gates.
2. **Holdout/plan** (retired Python modules `holdout.py`, `matrix.py`): keyed
   stratified random split, deterministic params, seeded balanced order across
   targets/repeats/harnesses, frozen plan hashes and full instance/params snapshot.
3. **Target adapters** (retired Python modules `adapters.py`, `sandbox.py`;
   `ADAPTERS.md`): local host process baseline was the only executable adapter;
   deferred VM/SSH target contracts remain ready to wire in the Blood migration.
4. **Execution boundary** (retired Python modules `runner.py`, `sandbox.py`): minimal
   constructed tmpfs root (only allowlisted `/usr` runtime paths, non-secret `/etc`
   files, dpkg metadata, `/sys/block`, fresh `/proc` and `/dev`, ephemeral `/tmp`,
   empty `/home`, remounted read-only root, disposable workdir) — never host `/` —
   plus network/pid isolation, sanitized env, rlimits, process-group timeout, hidden
   verifier staged only after agent exit, rusage metrics, raw capture persistence,
   per-instance cleanup + external scratch removal ledger.
   QEMU boot evidence (retired `qemu_boot.py`) ran inside the same boundary with fixed
   CPU/memory/network-free args, guest serial readiness verification, and distinct
   failure/timeout statuses; fixture boot evidence is never labelled as OS boot.
   Blood payload smoke (retired `blood_smoke.py`) was a **separate** mode for the
   actual Blood multiboot ELF, split into (a) historical legacy-v1 artifact-only QEMU
   tests using pinned preserved artifacts in `historical/legacy-v1-manifest.json`
   (exact exits 85/83/1/1, fail closed on missing/tampered dependency, no Blood
   rebuild/current-code substitution) and (b) explicit fail-closed
   `--current-source-check` of current boot/toolchain sources that reports exact
   dependencies and first failure without historical-artifact substitution, legacy
   fallback, or silent skipping. Both carry explicit `blood-payload-smoke-not-os`
   labels (no serial readiness, no OS claim). Historical evidence under
   `evaluation/results/blood-payload-smoke/` is preserved and not overwritten.
5. **Harnesses** (retired Python modules `harness.py`, `mock_agent.py`; human
   commands retired): scripted mock for offline validation; external command
   protocol for multi-model providers; human packet/ingest protocol for human
   completion/time/permission-failure data. These contracts remain migration targets.
6. **Reporting/comparison** (retired Python modules `report.py`, `compare.py`):
   explicit evidence scope labels, per-dimension/family metrics, gaps, comparability
   refusal rules, paired descriptive deltas, separate mock vs real model usage.

## Safety rules

- Owned repository writes only under `evaluation/` and ignored repo-local
  `.bloodos/{work,tmp,cache}/evaluation` scratch; validated `BLOODOS_WORKSPACE_ROOT`
  is the checkout root or isolated copied checkout under its `.bloodos` tree (never
  `.bloodos` itself or outside/private/unrelated roots) and `BLOODOS_TOOLCHAIN` resolves
  to `toolchains/bloodos-toolchain` in the checkout anchor's `.bloodos` tree (parent
  checkout toolchain valid for isolated copies; never `.bloodos/private`); scratch is
  registered in `TempToolingRegistry`, repo-backed, and verified removed; host
  home/tmp and paths outside both approved trees are forbidden
  (`external_tooling_created_count` stays zero). No scratch or `__pycache__` is left
  in `evaluation/`.
- No commits, no system package/config changes, no root escalation, no real
  network service access, bounded file/memory/CPU/time budgets.
- Workload risk classes are allowlisted; destructive workloads are rejected.
- Agent sandboxes never mount the evaluation package or hidden verifier; verifier
  is mounted read-only only after the agent process exits.

## Evidence ladder (what is needed before choosing BloodOS vs Ubuntu T3OS)

1. **Framework validation** (current initial run): host-process baseline,
   all safe families execute/skip accurately, mock harness scores/completes,
   permission denials, isolation, interference, recovery, IO/resource metrics,
   cleanup ledger verified. Not architecture evidence.
2. **Image boot validation**: QEMU boot-evidence adapter (currently tested with
   the evaluation fixture only) wired to real BloodOS/Ubuntu T3OS images: identical
   plans on matching hardware profile; guest-specific boot timing/readiness evidence,
   compatibility surface, package/OS differences, human/agent suites. Fixture
   evidence and host-process baselines remain explicitly non-OS claims.
3. **Controlled paired campaign**: sealed holdout key, full dev + holdout pools,
   repeats, multiple hardware profiles, provider harnesses (multiple models),
   human trials, fault injection/reboot validation.
4. **Architecture decision**: only after 2–3 with limitations/gaps reported; the
   framework produces paired descriptive metrics, not automatic winner claims.

## Random holdout

Each family has 8 seeded variants (4 for boot). For a key K, HMAC-SHA256(K,
`family:index`) orders variants; a stratified 25% is holdout, 75% dev. The split
key never enters artifacts (only SHA256 fingerprint + sealed flag), achievements
and params are seeded independently of K, and `plan.json` freezes split labels.
Default local key is labelled unsealed; final selection must use
`BLOOD_EVAL_HOLDOUT_KEY` or `--holdout-key-file`.

## Controlled comparison rules

The (retired Python `compare.py`) comparison contract requires identical
`instance_set_sha256`, suite hash, profile, repeats, split, hardware profile id, and
evidence scope; mixing mock and real model results is refused. It pairs on
`(instance_id, repeat)`, reports common scored pairs, pass-rate delta, paired
wins/losses/ties, dimension and metric deltas, and flags agent token/call deltas
involving mock. Host-baseline pairs always get `..._NOT_OS_CLAIM`; target-OS pairs
get `DESCRIPTIVE_PAIRED_TARGET_OS_COMPARISON` only when both have boot evidence. The
Blood migration must preserve these rules.
