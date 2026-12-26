# Controlled Comparison Report

- Generated: `2026-12-26T08:30:24Z`
- Verdict: **DESCRIPTIVE_PAIRED_HOST_BASELINE_COMPARISON_NOT_OS_CLAIM**
- Claim scope: aggregate paired descriptive comparison across groups; all groups matched controlled checks; host-process baseline only, NOT an OS-image claim

## Runs

- **left**: `/home/srijan/development/bloodos/evaluation/results/compare-smoke-a` run `bloodos-eval-20261226T083023Z-f6d3fa` groups=2
  - group `host-local::mock-scripted::mock-deterministic-v1::mock` target `host-local` scope `host-process-baseline` hardware `d5834abdab4bafcf` results=1
  - group `host-local::suite::none::suite` target `host-local` scope `host-process-baseline` hardware `d5834abdab4bafcf` results=2
- **right**: `/home/srijan/development/bloodos/evaluation/results/compare-smoke-b` run `bloodos-eval-20261226T083023Z-c65bd4` groups=2
  - group `host-local::mock-scripted::mock-deterministic-v1::mock` target `host-local` scope `host-process-baseline` hardware `d5834abdab4bafcf` results=1
  - group `host-local::suite::none::suite` target `host-local` scope `host-process-baseline` hardware `d5834abdab4bafcf` results=2

## Comparability checks

- all_groups_comparable: **True**
- all_groups_same_hardware_profile: **True**
- all_groups_same_instance_set: **True**
- all_groups_same_evidence_scope: **True**
- All controlled checks passed for the declared scope.

## Group comparison summaries

| Group | verdict | comparable | scored pairs | left pass rate | right pass rate |
|---|---|---|---:|---:|---:|
| `host-local::mock-scripted::mock-deterministic-v1::mock` | DESCRIPTIVE_PAIRED_HOST_BASELINE_COMPARISON_NOT_OS_CLAIM | True | 1 | 1.0 | 1.0 |
| `host-local::suite::none::suite` | DESCRIPTIVE_PAIRED_HOST_BASELINE_COMPARISON_NOT_OS_CLAIM | True | 2 | 1.0 | 1.0 |

## Paired outcomes

- Common instance×repeat pairs: 3; scored pairs: 3; skipped excluded: 0
- Pass rate left 1.0 vs right 1.0; delta (left-right) 0.0
- Paired wins left/right/ties: 0 / 0 / 3

### Dimension deltas

| Dimension | pairs | left mean | right mean | left-right |
|---|---:|---:|---:|---:|
| agent_completion | 1 | 1.0 | 1.0 | 0.0 |
| compatibility | 2 | 1.0 | 1.0 | 0.0 |
| correctness | 3 | 1.0 | 1.0 | 0.0 |
| tokens_calls | 1 | 1.0 | 1.0 | 0.0 |

### Metric deltas (paired median)

| Metric | pairs | left median | right median | left-right |
|---|---:|---:|---:|---:|
| compatibility_score | 1 | 1.0 | 1.0 | 0.0 |
| process_maxrss_kb | 2 | 18116.0 | 18242.0 | -126.0 |
| process_wall_s | 3 | 0.075949 | 0.076047 | -9.8e-05 |

### Agent deltas (mean paired; mock involvement flagged)

| Metric | pairs | left | right | left-right | mock involved |
|---|---:|---:|---:|---:|---|
| calls_model | None | 1.0 | 1.0 | 0.0 | True |
| calls_tool | None | 2.0 | 2.0 | 0.0 | True |
| calls_total | None | 3.0 | 3.0 | 0.0 | True |
| tokens_input | None | 140.0 | 140.0 | 0.0 | True |
| tokens_output | None | 42.0 | 42.0 | 0.0 | True |
| tokens_total | None | 182.0 | 182.0 | 0.0 | True |
| verified_completion | None | 1.0 | 1.0 | 0.0 | True |

## Gaps / non-claims

- Paired output is descriptive; it does not establish statistical significance or architecture-suitability beyond this workload set.
- Host-process baseline comparisons are not OS image comparisons even when hardware profile matches.
- Aggregate combines 2 result groups (e.g. non-agent suite and agent harness groups); inspect group_comparisons for per-group detail.
