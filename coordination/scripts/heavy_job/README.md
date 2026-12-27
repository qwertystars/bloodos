# Pure Blood heavy-job policy model

This directory contains pure Blood modules replacing policy portions of the
retired host Python heavy-job gate: admission policy and runtime PSI fast-stall
delta/counter-regression decisions. It is a deterministic, side-effect-free
policy library (`package.blood` declares `caps: []` and empty FFI), not a
runnable gate and not an enforcement boundary.

## Historical traceability

Historical source (read-only via `git show fc74318^`):

- commit: `fc74318^` (`239ddf593ab035801ef5a55b38eaa0dc67d8bd9315127b19cadaee1565f78ecc`
  in `coordination/scripts/heavy_job.py` SHA-256)
- path: `coordination/scripts/heavy_job.py` (removed by commit `fc74318`)
- historical tests:
  `coordination/tests/test_heavy_job.py` (SHA-256
  `09bdb4beae45a71b2a9dc7fff1bf3e8157727543a78a3cce2fba5ed32f743fb9`) and
  `coordination/tests/test_heavy_job_aggregate.py` (SHA-256
  `495dd23938ada365b2703af553ca134f18248a5c81e6262a3767b27852127b10`)

The policy functions map to the retired gate as follows:

| Pure Blood symbol | Historical source symbol/policy |
|---|---|
| `MIN_RESERVE_GIB`, `MIN_RESERVE_BYTES`, `SCOPE_MEMORY_HIGH_BYTES`, `SCOPE_MEMORY_MAX_BYTES`, `SCOPE_TASKS_MAX`, `ADMISSION_REQUIRED_BYTES`, `PSI_*` constants | Module constants and `SERIAL_ENV`-adjacent limits in `coordination/scripts/heavy_job.py`; 5 GiB reserve after the 4 GiB budget means 9 GiB admission; `PSI_FAST_STALL_DELTA_PERCENT`/`PSI_FAST_STALL_MIN_DELTA_US` mirror the runtime fast-stall limits |
| `parse_cgroup_limit`, `parse_cgroup_current` | `_parse_cgroup_limit`, `_parse_cgroup_current` |
| `parse_mem_available_bytes`, `parse_host_meminfo` | `_host_mem_available_bytes`, `_host_meminfo` |
| `parse_self_cgroup_v2` | `_proc_self_cgroup_v2` |
| `parse_memory_pressure` | `_parse_pressure_text` |
| `evaluate_psi_absolute`, `evaluate_initial_pressure` | `_psi_absolute_reasons`, `_caller_chain_psi_reasons`, `_initial_pressure_reasons` policy |
| `evaluate_psi_delta` | `_source_psi_delta_reason` runtime fast-stall delta, immediate-stop signal, non-positive interval, and PSI total counter-regression fail-closed decisions |
| `evaluate_memory_admission` | `preflight_memory` policy (reserve, host MemAvailable, non-root controls, finite ancestor headroom, root namespace exception) |
| `canonical_cgroup_rel` | `_canonical_cgroup_rel` lexical checks |
| `scope_unit_name` | `scope_unit_name` prefix validation and fixed per-user scope name |
| `parse_caller_layout`, `validate_caller_uid_slice_record` | `_caller_uid_slice_record` real systemd user slice/service/scope layout checks |
| `verify_child_scope_limits` | `verify_child_limits` expected scope/limits checks |

Boundary regressions in `admission_tests.blood` mirror historical test cases:
5 GiB reserve and 9 GiB admission exact/one-byte-short host and ancestor
headroom, root omission exception, all five non-root controls required,
negative/unparseable/overflowing values, PSI section/token/field/NaN/negative
failures, exact PSI threshold equality as unsafe, caller-chain sum 10%
boundary, missing pressure observability, real systemd layout UID/scope
refusals, canonical cgroup path boundaries, and child limit normalization and
exact limit checks.

Boundary regressions in `runtime_psi_tests.blood` cover the runtime PSI delta
policy: 10% and 100,000 us constants, absent elapsed interval, zero/negative
intervals with exact minimum-delta boundaries, positive-interval minimum-delta
and percent-threshold exact/just-below/above boundaries, equality as unsafe,
independent some/full reasons and max-delta percent, one-microsecond total
counter regression fail-closed on some/full and positive/non-positive
intervals, preserved source labels, and non-finite elapsed refusals.

Historical test anchors:

- `HeavyJobPreflightTests.test_admission_requires_5gib_after_4gib_budget_on_host_and_ancestors`
- `HeavyJobPreflightTests.test_invalid_memory_current_and_missing_nonroot_controls_fail_closed`
- `HeavyJobPreflightTests.test_child_limit_verification_rejects_mismatch_and_wrong_scope`
- `HeavyJobMonitorTests.test_monitor_capture_refuses_missing_observability_and_non_scope_caller`
- `HeavyJobMonitorTests.test_monitor_initial_pressure_refused_and_psi_sources_sampled`
- `HeavyJobMonitorTests.test_monitor_detects_real_psi_thresholds_and_fast_stall_delta`
  (absolute-threshold and fast-stall delta decisions covered; monitor-loop/stop
  orchestration remains deferred)
- `HeavyJobMonitorTests.test_monitor_loop_stops_on_psi_pressure_and_fast_stall`
  (fast-stall immediate decision covered; loop/stop orchestration remains deferred)
- `AggregatePressureTests.test_adversarial_psi_counter_decrease_and_negative_copy_fail_closed`
  (host/cgroup counter-regression decisions covered as pure policy)
- `AggregatePressureTests.test_identity_replacement_outside_uid_slice_and_invalid_layout_fail_closed`
  (caller layout/UID checks only)

## Clear limitations

- **Policy only, no host I/O.** These modules do not read `/proc`, `/sys`,
  cgroup files, meminfo, environment variables, or timestamps; callers must
  obtain and pass the observations. No locks, sockets, scopes, systemd probes,
  pipes, or signal/pidfd operations exist here.
- **No continuous monitor or stop logic.** Runtime previous/baseline sample
  selection, timestamp/observability plumbing, caller-session and user-slice
  growth, host swap limits, outside-job aggregate accounting, sibling/escape
  attribution, monitor loop/stop reasons, teardown, and bounded diagnostics
  remain out of scope. `evaluate_psi_delta` covers only the pure elapsed/delta
  and counter-regression decision, not sample collection or stopping.
- **No launch/environment policy.** Scope launch flags, handshake timeouts,
  abstract-lock naming/ownership, serial environment mutation, child env
  defaults/stripping, private runtime directory creation, and path filesystem
  defenses (`O_NOFOLLOW`, symlink/ownership checks) are not ported here.
- **Strict parsing differences.** Cgroup limit/current parsing accepts only
  trimmed unsigned decimal integers (or literal `max` for limits) and refuses
  negative values (including `-0`, unlike Python `int`); unsupported Python
  `int()` spellings and overflow fail closed instead of arbitrary precision.
  Meminfo parsing requires the exact `<Field>:<whitespace><digits><whitespace>kB`
  line shape and refuses u64 overflow. PSI averages use pinned `std` f64
  parsing plus finite/non-negative checks, so NaN/Infinity fail closed.
  Runtime delta evaluation explicitly refuses non-finite elapsed values
  (`PsiDeltaError.NonFiniteElapsed`) rather than letting NaN comparisons pass;
  missing elapsed returns no delta decision, matching the historical early
  return before counter comparison.
- **Lexical path check only.** `canonical_cgroup_rel` validates bytes/lexical
  shape; it does not resolve symlinks or prove host filesystem containment.
  Future I/O code must retain dirfd/`O_NOFOLLOW`/`lstat` and containment
  defenses.
- **No compiler or runtime verification yet.** The authoring pass ran only
  lightweight static checks (no compiler, lint, VM test, heavy command,
  Python, Git write, or delegation). Native test execution is deferred to the
  publisher/a future authorized Blood-native gate; these tests do not claim
  compiler, booted-OS, security, equivalence, performance, or release evidence.
  `blood-lint.json` keeps the pure-component lint allowances
  (`large_copy_struct`, `unwired_export`); it is not a compiler result.
- **Not a replacement gate.** Heavy execution remains blocked until the
  Blood-native lock/scope/monitor/stop gate replacement lands and is
  independently verified.
