# Pure Blood heavy-job policy model

This directory contains pure Blood modules replacing policy portions of the
retired host Python heavy-job gate: admission policy, runtime PSI fast-stall
delta/counter-regression decisions, and readiness handshake validation/state
transitions with fail-closed refusal gates. It is a deterministic,
side-effect-free policy library (`package.blood` declares `caps: []` and empty
FFI), not a runnable gate and not an enforcement boundary.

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
| `SCOPE_MEMORY_MAX_TEXT`, `SCOPE_MEMORY_HIGH_TEXT`, `SCOPE_MEMORY_SWAP_MAX_TEXT`, `SCOPE_TASKS_MAX_TEXT` | Exact trimmed child-scope limit strings used by historical `verify_child_limits` (`str(SCOPE_MEMORY_MAX_BYTES)`, etc.) |
| `parse_cgroup_limit`, `parse_cgroup_current` | `_parse_cgroup_limit`, `_parse_cgroup_current` |
| `parse_mem_available_bytes`, `parse_host_meminfo` | `_host_mem_available_bytes`, `_host_meminfo` |
| `parse_self_cgroup_v2` | `_proc_self_cgroup_v2` |
| `parse_memory_pressure` | `_parse_pressure_text` |
| `evaluate_psi_absolute`, `evaluate_initial_pressure` | `_psi_absolute_reasons`, `_caller_chain_psi_reasons`, `_initial_pressure_reasons` policy |
| `evaluate_psi_delta` | `_source_psi_delta_reason` runtime fast-stall delta, immediate-stop signal, non-positive or missing elapsed interval, and PSI total counter-regression fail-closed decisions. Intentional tightening: `Option.None` elapsed refuses `MissingElapsed` after counter checks instead of returning no decision; pass a timestamped baseline. |
| `evaluate_memory_admission` | `preflight_memory` policy: validated canonical caller path, canonical continuous caller-to-root ancestor chain with path-derived `"."` root (empty/rootless/mislabeled/malformed chains refused), reserve, host MemAvailable, non-root controls, finite ancestor headroom, root namespace exception |
| `canonical_cgroup_rel` | `_canonical_cgroup_rel` lexical checks, including ASCII controls/space and Unicode whitespace scalar refusal |
| `scope_unit_name` | `scope_unit_name` prefix validation and fixed per-user scope name |
| `parse_caller_layout`, `validate_caller_uid_slice_record` | `_caller_uid_slice_record` real systemd user slice/service/scope layout checks |
| `verify_child_scope_limits` | Requires the observed real UID, matching user slice and service, fixed `bloodos-heavy-<uid>.scope` and exact trimmed limits. Unlike the historical basename check, a matching leaf outside that UID's hierarchy fails. Host-side cgroup identity pinning remains required. |
| `HANDSHAKE_SCHEMA`, `HANDSHAKE_NONCE_HEX_LENGTH`, `HEAVY_JOB_HANDSHAKE_MAX_BYTES`, `HEAVY_JOB_READY_TIMEOUT_SECONDS`, `HEAVY_JOB_RELEASE_WAIT_SECONDS`, `HEAVY_JOB_RELEASE_WRITE_TIMEOUT_SECONDS`, `EXIT_SCOPE_UNAVAILABLE` | Readiness handshake schema/type/nonce/frame/timeout boundaries and `ScopeUnavailableError` exit code |
| `validate_handshake_nonce`, `validate_handshake_payload_size`, `validate_scope_handshake_fds`, `checked_scope_handshake_fds` | Nonce regex `[0-9a-f]{32}`, 1024-byte frame bound, and distinct child descriptors in `3..=i32::MAX` before conversion to the host ABI. Open state, ownership and pipe direction require host verification. |
| `validate_scope_ready_message`, `validate_scope_release_message`, `build_scope_ready_message`, `build_scope_release_message` | `_await_scope_ready`/`_await_scope_release` payload token checks and `_send_scope_ready`/`_send_scope_release` payload fields (without JSON serialization) |
| `child_exit_refusal_code` | `ScopeChildExitError` safe exit-code preservation: observed `1..=255` preserved, otherwise `77` |
| `parent_handshake_stage`/`child_cgroup`/`nonce`, `child_handshake_*` | Read-only accessors for host adapters; return copies and cannot construct or mutate state. Private handshake fields remain unconstructible outside the package. |
| `advance_parent_handshake`, `parent_release_message`, `parent_release_line` | Ordered parent gates from `run_heavy_job` and `_verify_pinned_scope_limits`: ready -> pin -> limits/identity -> monitor attach with observed PIDs -> pre-release identity -> release. `parent_release_line(move state)` consumes state and returns a linear `PreparedRelease`; `prepared_release_text` borrows its line, `finish_release_write(move prepared, ...)` consumes it, and `abandon_prepared_release` cancels before a write. Raw release events cannot complete a write. State fields are `priv`. |
| `advance_child_handshake` | `_run_inside_scope` child gates: ready write -> await release -> exact release nonce/cgroup validation -> payload exec permission; parent loss, timeout, mismatch, malformed paths, and early exec fail closed; state fields are `priv` so external callers cannot forge exec permission |

Boundary regressions in `admission_tests.blood` mirror historical test cases:
5 GiB reserve and 9 GiB admission exact/one-byte-short host and ancestor
headroom, root omission exception, all five non-root controls required,
empty/rootless/mislabeled/malformed memory ancestor chain refusals with
canonical caller path validation and path-derived root, negative/unparseable/
overflowing values, PSI section/token/field/NaN/negative failures, exact PSI
threshold equality as unsafe, caller-chain sum 10% boundary, missing pressure
observability, real systemd layout UID/scope refusals, canonical cgroup path
boundaries including Unicode whitespace rejection, and child limit trimming
with exact decimal string checks (leading zeros, plus signs, `max`, missing
files, and alternate spellings refused).

Boundary regressions in `runtime_psi_tests.blood` cover the runtime PSI delta
policy: 10% and 100,000 us constants, missing-elapsed refusal and regression precedence, zero/negative
intervals with exact minimum-delta boundaries, positive-interval minimum-delta
and percent-threshold exact/just-below/above boundaries, equality as unsafe,
independent some/full reasons and max-delta percent, one-microsecond total
counter regression fail-closed on some/full and positive/non-positive
intervals, preserved source labels, and non-finite elapsed refusals.

Boundary regressions in `handshake_tests.blood` cover the pure readiness
handshake policy: schema/nonce/frame/fd/exit-code constants and strict
boundaries; parent ready -> pin -> limits -> monitor attach (including observed
child PIDs) -> pre-release identity -> release ordering with early release
refused at every earlier or completed stage; parent ready timeout, peer close
with safe child exit status (including preserved `rc=78` and fallback `77`),
stale nonce, wrong schema/type, malformed paths, pin failure/mismatch, limits
failure, identity replacement at each gate, monitor attach failure, zero
observed child PIDs, and release-write timeout/size refusals; child parent-loss
EOF before release, ready/release wait timeouts, nonce/schema/type/cgroup
mismatch, malformed release paths, frame bounds, and early exec refusals before
exact release validation; canonical cgroup round-trip and message builder/
validator agreement.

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
- `AggregatePressureTests.test_scope_exec_handshake_blocks_exec_on_parent_loss_stale_and_timeout`
  (child parent-loss, stale release, wrong cgroup, and release timeout decisions)
- `AggregatePressureTests.test_parent_launch_failures_never_release_or_signal_unverified_pid`
  (parent pin/limits/monitor attach, stale/wrong ready, ready timeout, early
  child exit `rc=78`, and ordered release gate decisions; signaling/reaping is
  outside the pure model)
- `AggregatePressureTests.test_real_verify_limits_format_canonical_handshake_and_malformed_refusal`
  (canonical ready/release/cgroup path checks; host limit I/O is covered by the
  pure child-scope limit model)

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
- **Child pipe targets.** Build the launch plan with `scope_spawn_fds()`.
  The spawn adapter must map the ready writer to child FD 3 and release
  reader to child FD 4. Use `parse_spawned_child_argv` at helper entry to
  enforce that order before acquiring the lock. Actual endpoint type,
  ownership, direction and inheritance require separate host checks.
- **Helper arguments.** `parse_child_argv` takes the slice starting at
  launch index 16: `helper __scope-exec --lock-name NAME --scope-unit UNIT
  --ready-fd FD --release-fd FD --nonce TOKEN -- COMMAND ...`. It compares
  the prefix with the parent plan and returns private-field `ChildArgs`.
  `child_fds`, `child_nonce` and `child_command_index` expose the checked
  slots, token and payload offset (13 in that same slice). `ChildArgError`
  maps parent encoder failures, including bad nonce, to `InvalidPlan`.
  `child_argv_tests.blood` covers prefix changes and literal payloads.
  Hosts must authenticate the executable, UID and pipe endpoints, bind the
  nonce to the current handshake and retain the original immutable argv.
  Parsing does not execute the command or acquire the lock.
- **Launch plan only.** `build_fixed_scope_argv` constructs arguments for a
  native helper using checked descriptor numbers, a validated nonce, a fixed
  UID-derived lock name and decimal limits. Decimal
  `MemoryHigh=3221225472`/`MemoryMax=4294967296` replace the historical
  `3G`/`4G` spellings while matching the same cgroup bytes. The helper CLI is
  `HELPER __scope-exec --lock-name NAME --scope-unit UNIT --ready-fd FD
  --release-fd FD --nonce TOKEN -- COMMAND ...`; there is no `--lock-file`
  override. `scope_argv_tests.blood` checks order, maximum UID, literal payload
  values and refusals. The host must independently establish the real
  UID and trusted paths, check support for `--expand-environment=no`, and
  verify installed limits before release. Lock ownership, helper execution,
  serial environment mutation, child env defaults/stripping,
  private runtime directory creation, and path filesystem defenses
  (`O_NOFOLLOW`, symlink/ownership checks) are not ported here.
- **Native pipe framing.** `inspect_handshake_frame` checks the accumulated
  prefix on each read. Close all duplicate writers and close the ready writer
  **before** waiting for release, unlike the retired `_run_inside_scope`.
  Close the release writer immediately after sending. After LF, probe for
  one more byte under the original deadline even at the byte cap. Reject
  any extra byte. Only actual EOF after LF permits decoding. Pass the total
  wire length including LF to the transition checks. Raw controls inside
  the line are refused. `framing_tests.blood` covers split and duplicate
  records, EOF, truncation and the byte limit. `wire.blood` connects the
  frame check to the parent and child transitions. Use `child_ready_line`
  and `parent_release_line` to send, `receive_ready_line` and
  `receive_release_line` to receive. Only compact, byte-identical native
  JSON is accepted, with keys in cgroup, nonce, schema, type order.
  The receiver derives length from the bytes and nonce from its state.
  `handshake_tests.blood` has synthetic round trips and refusal cases.
  Start one `HandshakeDeadline` per operation. Check `remaining_handshake_ns`
  on every retry and use the same budget for final receive after EOF. Calling
  either receive function consumes its budget, even on malformed input.
  Call `parent_release_line(move state)` once and read `prepared_release_text(prepared)`.
  Then pass `finish_release_write(move prepared, ...)` the exact submitted bytes, signed
  write result, close result and completion time. The linear token owns the parent state,
  so an ambiguous failed write cannot be retried or re-prepared. Use `finish_ready_write`
  similarly for the child ready frame.
  Require one atomic nonblocking Linux pipe write within `PIPE_BUF`.
  After any release attempt keep monitoring even on error: timeout or
  close failure cannot prove that the child did not receive the message.
  Never resend an ambiguous release. `advance_parent_handshake` rejects raw
  release completion and timeout events. Actual close timing must be observed
  by the host before it reports completion. Clock acquisition, descriptor
  ownership, actual writes, closure and monitoring remain unwired.
- **Process membership.** `verify_child_membership` checks the complete
  `cgroup.procs` text at monitor attachment. The expected helper PID must
  appear once at attachment and again before release. The raw parser preserves
  duplicates. Admission refuses any repeated PID because migration or PID
  reuse can make the snapshot ambiguous. Both observations
  require EOF and the pinned path after `canonical_cgroup_rel` removes
  an optional single leading slash. `proc_stat.blood`
  reads field 22 after the final comm delimiter from bounded input. The
  second observation must match the original PID and start time. See
  `proc_stat_tests.blood` and the pre-release refusal cases. The host must
  supply one fresh raw stat record including its final LF. The userspace
  helper name is limited to 15 bytes; embedded LF is allowed only inside
  that name. Retain a validated pidfd: same-tick
  PID reuse and races after observation remain possible. It must establish the
  helper's identity independently, read through EOF, and recheck identity
  before release. A PID match cannot establish ownership or prevent reuse.
  See `cgroup_procs_tests.blood` and the `MonitorAttached` refusal cases.
- **Handshake model only, no pipe/process enforcement.** The parent requires
  a `ChildLimitsVerified` result for the exact pinned path and an observed
  `memory.current` before monitor attachment. The host must obtain fresh
  observations from the pinned directory and independently detect replacement
  at the same path. The handshake module
  models decoded payload validation and pure parent/child state transitions.
  `ParentHandshakeState` and `ChildHandshakeState` fields are `priv` under the
  pinned Blood visibility rule (`research/blood/REPORT.md` source snapshot
  `b04a14cdc212cd0dbddd5e9a0d8d049616ec381d`, `docs/guide/language.md`): only
  `namespace heavy_job` may build, update, or destructure them, while
  same-package tests may read fields; external callers cannot forge release or
  exec-ready state. This privacy rule is compiler-enforced and is not
  runtime-tested in the static-only authoring pass. Callers must still perform
  and pass in pipe/fd creation and closing,
  `select`/partial-write/full-frame I/O, monotonic timeout sampling,
  child-exit observation/reaping, actual cgroup pinning, kernel limit reads,
  monitor attachment/PID observation, pinned-scope identity checks, and payload
  execution. Parent loss is an explicit event mapped to a fail-closed refusal
  before release, not a kernel EOF observer. The model emits no signal, closes
  no fd, reaps no process, and refuses empty (`0`-byte) frames as malformed;
  it does not claim timing, isolation, or enforcement behavior.
- **Strict parsing differences.** Cgroup limit/current parsing accepts only
  trimmed unsigned decimal integers (or literal `max` for limits) and refuses
  negative values (including `-0`, unlike Python `int`); unsupported Python
  `int()` spellings and overflow fail closed instead of arbitrary precision.
  Child-scope verification does not parse numeric values: it trims raw limit
  text with ASCII `std.text.trim` and compares exact expected decimal strings,
  so leading zeros, plus signs, `max`, and alternate spellings fail closed
  (Unicode-whitespace wrappers also fail closed rather than being trimmed).
  Meminfo parsing requires the exact `<Field>:<whitespace><digits><whitespace>kB`
  line shape and refuses u64 overflow. PSI averages use pinned `std` f64
  parsing plus finite/non-negative checks, so NaN/Infinity fail closed.
  Runtime delta evaluation explicitly refuses non-finite elapsed values
  (`PsiDeltaError.NonFiniteElapsed`) rather than letting NaN comparisons pass;
  missing elapsed between observations fails with `MissingElapsed` after
  checking both counters for regression. This tightens the historical early
  return. Collect the first baseline separately before calling the evaluator.
- **Lexical path check only.** `canonical_cgroup_rel` validates bytes/lexical
  shape, including ASCII controls/space and Unicode `White_Space` scalars
  (U+0085, U+00A0, U+1680, U+2000..U+200A, U+2028, U+2029, U+202F, U+205F,
  U+3000); malformed UTF-8 fails closed as control-like input. It does not
  resolve symlinks or prove host filesystem containment. Future I/O code must
  retain dirfd/`O_NOFOLLOW`/`lstat` and containment defenses.
- **No compiler or runtime verification yet.** The authoring passes ran only
  lightweight static checks (no compiler, lint, VM test, heavy command,
  Python, Git write, or delegation). Native test execution is deferred to the
  publisher/a future authorized Blood-native gate; these tests do not claim
  compiler, booted-OS, security, equivalence, performance, or release evidence.
  `blood-lint.json` keeps the pure-component lint allowances
  (`large_copy_struct`, `unwired_export`); it is not a compiler result.
- **Not a replacement gate.** Heavy execution remains blocked until the
  Blood-native lock/scope/monitor/stop gate replacement lands and is
  independently verified.
