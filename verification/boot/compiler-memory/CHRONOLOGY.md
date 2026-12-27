# Chronology and observed-versus-hypothesis record

All times are UTC on 2026-12-26. Numeric values below are from preserved
evidence; interpretations are labeled explicitly.

## UTC timeline

| UTC / date | Event | Observed result | Evidence |
|---|---|---|---|
| 11:33:28Z | Cold provisioning run 1, default gate, timeout 1800 s | `provision_rc=124`, `elapsed_s=1803`, `provision.log` 0 B (truncated=no), no compiler/std-store output; inputs and shared warm cache unchanged. No memory-event sampling existed in this run. | `evidence/cold/run-1-summary.txt`; raw private run `20261226T113328Z-251426` |
| 12:10:17Z–12:13:28Z | Cold provisioning diagnostic run 2 (timeout 240 s, 10 s progress, trace on) | RAM/PSI climb: RSS 2,030,664 KB at 10 s; `high=597`, `some avg10=0.18%` at 120 s; `high=4142`, `avg10=28.57%` at 130 s; `avg10=74.70%` at 160 s; `RSS=3,344,892 KB`, `current=3,399,028,736 B`, `high=15465` at 190 s, process state `D`, `max/oom/oom_kill=0`, cache 9 files/994 B, no output. Externally interrupted by an agent-server restart at ~190 s; 7,617-file / 237,960,649 B scratch salvaged and cleaned; shared warm inputs preserved (manual salvage log omitted one informational line only). | `evidence/cold/run-2-summary.txt`, `evidence/cold/run-2-progress.tsv`; raw private run `20261226T121017Z-274094` |
| 13:36:51Z | Systemd-oomd / heavy-gate PSI check | Host `systemd-oomd` active; `user@<uid>.service` `ManagedOOMMemoryPressure=kill`, limit `2147483648` (50%), config `DefaultMemoryPressureDurationSec=20s`. Then-current coordination heavy-job gate SHA `09810e1c...` had zero PSI references/reads. The report title records this check followed **systemd-oomd terminal losses**; exact terminal-loss timestamps are not present in preserved evidence. | `verification/orchestration/HEAVY-JOB-PSI-CHECK.md`, `psi-verify-evidence/source-config-checks.json` |
| later 2026-12-26 | PSI/pidfd/abstract-lock verification | Independent light check verified PSI sampling/thresholds and fast-stall deltas, bounded stop of benign mocked-PSI child after 3 samples (exit 79, pidfd SIGTERM only, no `systemctl kill`), abstract checkout-local lock, 20 tests. Captured against coordination heavy-job gate SHA `f4322193...`; subsequent `.bloodos` workspace migration changed it to current SHA `12e3e17f...`; live rerun post-migration deferred, so current live monitor is not re-verified by that report. | `verification/orchestration/HEAVY-JOB-PSI-PIDFD-CHECK.md`, `psi-pidfd-verify-evidence-20261226/results.json` |
| 17:05:14Z–17:07:00Z | Reduced staged-bootstrap diagnostic (one attempt) | `RESULT=FAIL_DIAGNOSTIC_STOPPED`, `reclaim_rising`, exit 21, elapsed 105.585 s; watchdog stopped child at `high=193` (baseline 0), cgroup `current=3,105,824,768 B`, peak RSS 2,741,136 KB, PSI `0.00%`, `max/oom=0`, one `blood` process, output absent, 9 store files/971 B. Staged closure 3,069 files / 124,086,066 B; inputs preserved; Landlock ABI 8. | `evidence/reduced/attempt-001-pressure-samples.log`, `attempt-001-stage-results.txt`, `attempt-001-watchdog.json` |
| 17:42:59Z–17:44:23Z | Bounded phase probe (one probe; `load --stage-only` + scoped `check` only) | `load --stage-only .` completed 12.262 s: watchdog peak RSS 1,579,848 KB, max cgroup 2,086,375,424 B; self-profile peak 1,822,187,520 B, `stage` +1,448,124,416 B, `checkout_publish` 268,651,122 B; cache 3,066 files/457,423,751 B afterward. `check compiler/ir` completed 12.757 s: RSS 539,864 KB, cgroup 1,431,494,656 B, self-profile peak 601,317,376 B, dispatch +384,475,136 B; roots 1,242/checks 3,091/producers 13,632. `check compiler/drive_core` reached RSS 2,003,028 KB / cgroup 2,931,376,128 B at 55.4 s (state R, cache stable 3,072 files/473,680,998 B, high/max/oom 0, PSI 0.00), then outer heavy monitor stopped the scope at 17:44:23Z: exit 79, `fast_stall_delta`, max fast delta 17.25%, host/caller-chain PSI reasons, job cgroup high/max/oom 0 and job PSI 0.00. Later phases did not run; no profile JSON for the interrupted phase (normal-end only). | `evidence/phased/*.json`, `query-profile.txt`, `pressure-samples.log`, `gate-stop.txt`, `input-verification.txt` |

## Observed findings

- Cold run 1 produced no diagnostic output within its 1800 s bound; run 2
  shows the seed compiler was silent while memory climbed above `MemoryHigh`,
  entered `D`, generated `memory.events high` and high PSI, and produced no
  output. The observed run-2 stall is MemoryHigh reclaim/throttle, not a cgroup
  OOM kill (`max=0`, `oom=0`, `oom_kill=0`).
- The reduced staged closure still reached reclaim (`high=193`) before any
  compiler output; stopping was a fail-closed watchdog action at 0.00% PSI,
  below the outer gate's PSI trigger.
- The phase probe observed real retention in `load --stage-only` (staging +
  catalog publish, ~1.35 GiB RSS delta and a ~457 MB persisted workspace store)
  and in `check compiler/ir` (~367 MiB RSS delta). `check compiler/drive_core`
  reproduced >2.0 GB process RSS / >2.9 GB cgroup charge before close/emit and
  was stopped by outer host/caller-chain fast PSI delta, not by job-cgroup
  pressure or OOM.
- Warm inputs matched all pins after every diagnostic; no `k2-objects` or
  compiler/std-store output was produced by the reduced or phased runs.
- The systemd-oomd policy is observed at 50% PSI for 20 s; the later gate
  checks use conservative PSI thresholds and fast-delta stops. Exact
  systemd-oomd terminal-loss event times are not preserved in this evidence.

## Hypotheses / not established

- **Close/source overlap:** `UnitSource.expr_locs` + `ClosedBundle` coexisting
  with the live query heap before `ReleaseForEmit` is source-derived; this
  probe stopped inside `check compiler/drive_core`, before any `.Link` close.
- **Emission overlap:** retaining all rendered IR strings plus all in-process
  libLLVM objects before writing is source-derived; no emit/build was run.
- **Exact attribution of attempt-001 / cold runs:** the split among query wave,
  source collection, close bundle, and allocator retention in the actual
  `build --dev` path is not measured. `BLOOD_QUERY_CACHE_MB=0`, external
  Clang/`--emit-ir`, and other alternatives remain untested.
- **Cold completion feasibility:** whether the cold compiler can ever complete
  under the default gate is unproven; no cold compiler or std-store hash was
  produced. The cause of run-1's empty log is consistent with run-2's
  MemoryHigh throttle and silent seed compiler, but run 1 itself captured no
  memory samples.
- **Systemd-oomd involvement in cold runs:** no cgroup OOM kill is observed in
  run 2 (`max/oom/oom_kill=0`); run 1 has no memory-event samples. No claim is
  made that systemd-oomd killed either cold process. Systemd-oomd terminal-loss
  events are referenced by the orchestration report, whose exact event
  timestamps were not preserved.

## Historical cold commands and provenance

Run 1 used the self-gated `verification/boot/cold-provision-harness.sh`
(default `BLOODOS_COLD_BUILD_TIMEOUT=1800`, `BLOODOS_COLD_MAX_LOG_BYTES=1048576`;
harness SHA `2dec6e49...`, logcap SHA `427263bf...`). Run 2 used the same
self-gating path with `BLOODOS_COLD_BUILD_TIMEOUT=240`,
`BLOODOS_COLD_PROGRESS_INTERVAL=10`, `BLOODOS_COLD_STALL_WINDOW=120`,
`BLOODOS_COLD_TRACE_PROVISION=1` (harness SHA `5f16ec9b...`, monitor
`edc3d691...`, logcap `427263bf...`). Both wrote evidence under the historical
`verification/boot/cold-provision-evidence/` path and scratch under checkout
`.bloodos/tmp/`; that historical harness and its raw output are now archived
privately (see `RELOCATED.md`). Do not rerun either historical command without
new explicit authorization; no retry occurred for this curation.
