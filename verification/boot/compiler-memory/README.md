# Compiler-memory cold bootstrap diagnostics — public-safe evidence

Status: evidence-only curation, 2026-12-26. No retry, build, heavy job, install,
or Git write was performed while preparing this directory. The raw private
evidence was preserved by relocation without loss; this directory contains only
sanitized summaries and already-sanitized samples.

**Python retirement note (2026-12-27):** the watchdog and cold-sanitization
Python tools were removed from the tracked tree (copies archived under
`.bloodos/work/python-retired/verification-misc/`). The reduced and phased
shell wrappers now fail closed before any probe/compiler action because no
Blood-native watchdog replacement exists; cold sanitization is not rerunnable.
Historical evidence and `provenance/SHA256SUMS` are preserved unchanged; their
script hashes refer to the pre-retirement script versions.

This directory indexes four observed workstreams for the pinned seed compiler
(`blood 0.0.23`) cold-bootstrap memory blocker:

- original 1800 s cold provisioning timeout;
- targeted cold diagnostic showing `MemoryHigh` reclaim/PSI throttling;
- systemd-oomd/heavy-gate PSI chronology; and
- one reduced bootstrap attempt and one bounded phase probe.

See [`CHRONOLOGY.md`](CHRONOLOGY.md) for timestamps, observed measurements,
and hypotheses that remain unproven. Raw evidence locations are mapped in
[`RELOCATED.md`](RELOCATED.md).

## Safeguards used by the diagnostics

- **Default gate only (historical):** the coordination heavy-job gate `run --`
  after preflight; admission required `MemAvailable >= 9 GiB` (5 GiB
  reserve + 4 GiB budget). The child ran in the default user scope with
  `MemoryHigh=3G` (3,221,225,472 B), `MemoryMax=4G` (4,294,967,296 B),
  `MemorySwapMax=0`, `TasksMax=256`, and serial env
  (`BLOODOS_HEAVY_SERIAL=1`, `BLOODOS_BUILD_JOBS=1`, `MAKEFLAGS=-j1`, and
  related serial settings). The outer monitor samples PSI and can stop with
  exit `79`; its thresholds are conservative versus systemd-oomd's observed
  50%/20 s policy.
- **Checkout-local scratch only:** `.bloodos/work/compiler-memory/` (now with
  private raw trees moved to `.bloodos/private/compiler-memory-20261226/`) and
  the checkout `.bloodos/` tree. No network fetch, system configuration change,
  or non-checkout scratch is used. Scripts require physical, non-symlink paths.
- **Write confinement:** the watchdog applies a Landlock write ruleset (ABI 8
  observed) allowing writes only inside the single attempt/probe directory,
  then starts one `blood` child with clean `env -i`, scratch
  `HOME`/`TMPDIR`/`XDG_*` and `BLOOD_STD_STORE=0`, `BLOOD_OBJ_CACHE=0`,
  `BLOOD_JOBS=1`, `BLOOD_THREADS=1`, `BLOOD_JOBSERVER=0` (phase probe also
  sets `BLOOD_QUERY_PROFILE=1`). Missing cgroup/PSI/Landlock observability fails
  closed.
- **Single-use, no fallback:** fixed attempt paths `runs/attempt-001` and
  `phase-runs/probe-001` fail closed on any existing entry. No retry flag, no
  full-tree build fallback, and no `--std-store` build exist. The phase probe is
  non-compiling (`load --stage-only` and scoped `check` only), stops at the
  first failure, and has a 900 s total / 300 s per-phase bound.
- **Watchdog early stop and bounds:** 5 s sampling; 1 MiB log caps; reduced
  wall limit 600 s, stall limit 90 s; phase per-stage wall limit 300 s, stall
  limit 90 s; memory ceiling 3,154,116,608 B (64 MiB below `MemoryHigh`);
  reclaim rise, PSI margins, OOM/max, observability failure, and no-progress
  each stop the single child tree. On stop it records peaks and exits.
- **Input preservation:** all pinned inputs are read-only and re-hashed before
  and after; before/after manifests must diff empty. `inputs-preservation.diff`
  / `inputs-unchanged=true` were observed.

## Observed results (short form)

- **Reduced attempt (`runs/attempt-001`, 17:05:14Z–17:07:00Z):** stopped at
  105.585 s by watchdog `reclaim_rising` (exit 21). Peak RSS 2,741,136 KB,
  cgroup `memory.current` 3,105,824,768 B, `memory.events high=193`, PSI
  0.00%, `max=0`, `oom=0`; no compiler/std-store output; inputs preserved.
- **Phase probe (`phase-runs/probe-001`, 17:42:59Z–17:44:23Z):**
  `load --stage-only .` completed in 12.262 s (watchdog RSS 1,579,848 KB,
  self-profile peak 1,822,187,520 B, +1,448,124,416 B in `stage`); `check
  compiler/ir` completed in 12.757 s (watchdog RSS 539,864 KB, self-profile
  peak 601,317,376 B, +384,475,136 B dispatch); `check compiler/drive_core`
  reached RSS 2,003,028 KB / cgroup 2,931,376,128 B at 55.4 s before the outer
  heavy gate stopped it (`fast_stall_delta`, exit 79; host/caller-chain PSI;
  job `high/max/oom=0` and job PSI `avg10=0.00`). No profile JSON exists for
  that interrupted phase because the seed emits it only on normal exit.
- **Cold chronology:** run 1 (`20261226T113328Z-251426`) timed out at 1800 s
  with 0-byte `provision.log`; run 2 (`20261226T121017Z-274094`) sampled 0–190 s,
  showed `high=597` at 120 s, `some avg10=28.57%` at 130 s, peak `some
  avg10=74.70%` at 160 s and `high=15465` / `current=3,399,028,736 B` by 190 s,
  process state `D`, `max/oom/oom_kill=0`, no output; externally interrupted by
  an agent-server restart. See `evidence/cold/`.

## Reproducible commands and scripts (retired)

The Python watchdogs used by the reduced and phased runs were removed with the
Python retirement (copies archived under
`.bloodos/work/python-retired/verification-misc/`). The shell wrappers
[`scripts/run_reduced_bootstrap.sh`](scripts/run_reduced_bootstrap.sh) and
[`scripts/phase_probe.sh`](scripts/phase_probe.sh) were retained only as
fail-closed stubs: invoking either exits 2 before creating scratch or calling
the compiler, because no Blood-native watchdog/Landlock/cgroup enforcement
exists. Their current bytes therefore differ from the pre-retirement hashes
recorded in `provenance/SHA256SUMS` and README provenance; those hashes are
preserved as historical provenance only.

Do not run these in this checkout: the historical slots are consumed and
fail-closed guard markers remain at
`.bloodos/work/compiler-memory/runs/attempt-001` and
`phase-runs/probe-001`. Historical cold commands were the self-gated
`cold-provision-harness.sh` invocations recorded in `CHRONOLOGY.md` (defaults
timeout 1800 s for run 1; timeout 240 s, progress 10 s, stall 120 s, trace 1
for run 2); no cold rerun was performed. Active reduced/phased/cold rerun
coverage is unavailable (reduced coverage documented).

Cold sanitization historically used the retired Python
`scripts/sanitize_cold_evidence.py` (whitelisting only time, numeric, state,
and status fields; never copying host paths/PIDs). That generator is removed,
so existing sanitized `evidence/cold/` files are preserved unchanged and cannot
be regenerated without a Blood-native replacement. Existing reduced/phased
sanitized files are copied unchanged from the preserved private runs.

## Provenance

- Pinned inputs (all verified unchanged): patch
  `c2db3cd77746466da1dc0cbc3ac61bc13a0b77f99e3a80c8f4c6eb1a73c3e8e0`;
  source tarball
  `18d244b5a0ae0c4ce81bee1432f41c2b8928bfb10f2713931ef7b0a049e77178`;
  seed archive
  `22bc7b4896607dfc0d69dab91db54416b94367b81646e77d12054f682866ec9a`;
  seed compiler
  `94a976eface5c6d2aa6e47ecc67791e0efbd041c6cc01b56c430428855e3d654`;
  Clang
  `412bbe8c60571a1eb06f48fde89635033621caeb01a9b4ee76d46711bae8e932`;
  LLD
  `6a65863a9eba1af6b6e8969f8e96a5ad4df0e8b705f98491a28b1790ce35718c`;
  Clang deb `792701d9...14bd314b03`; LLD deb `eb4f4208...3983c0603`;
  pinned stager
  `34cd8f5b69e35b6e8247209ae1b92dd22893e0f59fa7be228c80f82fbf663207`;
  bootstrap members
  `f3bbff46d3da4f464b03917b7f75d6452562643f55e6c0bb4e11644e0212fa6b`;
  expected compiler
  `5b1a8e55c8954fa9ff90a10a3bd6ab758d785235d8f31c34a4ea1b9e2cc98749`;
  expected std-store
  `d61d7221ffbdcd7d137019899f48aa71cc6eff8559faaeb5b0adb3a71d9216dc`.
- Historical pre-retirement scripts: reduced runner
  `b7e3ff63aa52c6c60cbc45ebe5b19efd9a6608217e828c4631b2aed792d14c52`,
  reduced watchdog (retired Python, removed)
  `1433575260163cf76de1bd7a558468292bc8a7d2a995d1706b20458b36cfd342`;
  phase probe
  `dbad36f3c673ec47434118fccf83d5d9f849840d62d0d4b6a5eec77791160796`,
  phase watchdog (retired Python, removed)
  `c85748d94a636ef5d8aff0ef8b770b1f94fe9697128408701e3a124040139e90`.
  Current tracked shell wrappers are fail-closed retired stubs and do not match
  those historical hashes.
- Heavy gate (historical): coordination gate current checkout hash
  `12e3e17f7ede0911fa9383b73b9646cc19874f1a7bf116f1f19fc42e0cc97f9a`;
  earlier PSI evidence pinned `09810e1c...` (pre-PSI check) and
  `f4322193...` (PSI/pidfd check), with post-migration live recheck deferred
  as documented in `verification/orchestration/HEAVY-JOB-PSI-PIDFD-CHECK.md`.
- Public file hashes: [`provenance/SHA256SUMS`](provenance/SHA256SUMS).
- Raw relocation manifest (public-safe mapping): [`provenance/raw-relocation.tsv`](provenance/raw-relocation.tsv);
  full per-file private manifests and loss checks are under
  `.bloodos/private/compiler-memory-20261226/`.
