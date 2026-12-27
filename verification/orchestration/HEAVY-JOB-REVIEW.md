# Independent lightweight review of `coordination/scripts/heavy_job.py`

> **Python retirement note (2026-12-27):** the former Python reproducer
> (`reproduce_heavy_job_checks.py`) was removed from the public tree under the
> Python-retirement requirement. Frozen historical evidence/manifests remain
> unchanged. The active shell-only preservation check is
> [`check-preserved.sh`](check-preserved.sh); fresh heavy-job review execution is
> deferred to Blood-native replacements (reduced coverage).

Date: 2026-12-26. Scope: independent **lightweight** verification of
`coordination/scripts/heavy_job.py` (reviewed SHA-256
`2a2bdc96b8c70f8af7bc1f78b1c96aac6a2ab53b0fd94962683a8569aad688ca`). Only
mocked cases and harmless minimal child commands were used; no heavy build/test
suites, stress tests, system changes, commits, delegation, or `coordination/`
edits were made. All evidence is under `verification/orchestration/`; the 181
pre-existing files under `verification/orchestration/` are hash-identical before
and after (`heavy-job-evidence/prior-orchestration-files.sha256`).

## Verdict

Actual child-scope limits, serial build environment verification, host and
cgroup ancestor reserve arithmetic, and most fail-closed paths work as
documented. Two **lock-design defects** were confirmed:

1. **The default lock is not user-wide when `HOME` or `XDG_RUNTIME_DIR` differs.**
2. **Lock lifetime is tied to the outer runner parent, not the scope child**:
   if the parent exits/is killed while a child is running under the transient
   scope, the lock is released while the child can continue, allowing a second
   heavy job to start.

Two smaller fail-closed observations and one stale-metadata observation are
also recorded below.

## Findings

### F1 (high) Default lock path is environment-dependent, not user-wide

`default_lock_path()` uses `$XDG_RUNTIME_DIR` only when it names an existing
directory; otherwise it uses `Path.home()`, i.e. `$HOME`. With
`XDG_RUNTIME_DIR` unset, missing, or a non-directory, processes with different
`HOME` values get different lock paths. Existing different `XDG_RUNTIME_DIR`
values also produce different lock paths. This violates the AGENTS'
"user-wide nonblocking lock" requirement.

Evidence (`heavy-job-evidence/checks.json`, cases `default_lock_path` and
`lock_different_HOME`):

- `HOME=A` vs `HOME=B` with missing `XDG_RUNTIME_DIR`:
  paths differ (`.../home-a/.cache/tmp/opencode/bloodos-coordination-heavy-job.lock`
  vs `.../home-b/...`).
- Same existing `XDG_RUNTIME_DIR` with different `HOME`: paths match (only this
  case preserves user-wide locking).
- Different existing `XDG_RUNTIME_DIR` values: paths differ.
- Two `heavy_job.py run` processes with different `HOME` and no usable
  `XDG_RUNTIME_DIR` both returned **0** and ran concurrently (two 0.5 s mocked
  jobs completed in `558.18 ms`, with separate lock files). This is a mock of
  the lock path logic using a harmless fake `systemd-run`/`systemctl`; no heavy
  work ran.

Fix direction: derive the fallback from a stable per-user identity
(`/run/user/<uid>`, `pwd.getpwuid(os.getuid()).pw_dir`, or a documented
non-env path), not `$HOME`/ambient XDG; fail closed if a stable lock path
cannot be established.

### F2 (high) Lock is released on runner-parent exit while scope child may still run

`run_heavy_job()` holds `exclusive_job_lock` in the outer Python parent while
it waits on `systemd-run --user --scope`. The lock file descriptor is owned by
the parent process, not by the transient scope child. If the parent is killed
or exits unexpectedly, `flock` is released even though the scope child may
continue (the real child is launched by `systemd-run`/systemd, not as a
lock-holding descendant).

Evidence (`heavy-job-evidence/checks.json`, case `lock_lifetime_parent_exit`,
using a harmless fake `systemd-run` that sleeps):

- While the first parent was alive, a second job with the same lock exited
  **75** with `heavy job lock busy` in `110.11 ms`.
- After killing the first parent (SIGKILL), its fake scope child PID remained
  alive; a third job acquired the **same** lock and returned **0** while the old
  child was still alive
  (`child_alive_after_parent_exit=true`,
  `old_child_still_alive_after_second_job_acquired=true`).
- The lock file metadata still contained the dead parent's PID/command until
  the next job overwrote it.

The mock isolates the lock lifetime from the real scope child; the structural
issue applies directly: killing the parent closes the only lock fd. The real
transient scope is managed by user systemd, so a dead parent can leave the
child running without the lock. Fix direction: hold the lock in the process
whose lifetime matches the scope child (e.g., have the verified scope-exec
process acquire/hold it after parent handoff, or tie parent exit to terminating
the scope), and ensure lock release/re-acquisition cannot race.

### Host and cgroup ancestor reserve arithmetic (verified)

`preflight_memory` correctly enforces the 5 GiB minimum reserve on host
`MemAvailable` and on every finite `memory.max`/`memory.high` ancestor,
including the current cgroup, intermediate ancestors, and cgroup root.
Evidence (`checks.json`, cases `preflight_memory`; live
`heavy-job-evidence/preflight-live.json`):

- Reserve below 5 GiB -> `MemoryPreflightError`; live CLI
  `preflight --reserve-gib 4.9` -> rc **1** (`--reserve-gib must be >= 5 GiB`).
- Host `MemAvailable` 5 GiB - 1024 bytes -> fail; exactly 5 GiB -> pass;
  missing `MemAvailable` -> fail.
- Current cgroup `memory.max` headroom exactly 5 GiB -> pass; one byte short ->
  fail with exact arithmetic message.
- Intermediate ancestor `test.slice` headroom short -> fail; exact -> pass.
- Root (`.`) headroom short -> fail.
- Finite `memory.high` headroom short -> fail.
- Finite limit with unreadable/missing `memory.current` -> fail.
- Malformed or negative `memory.max` -> fail.
- Live preflight passed with `MemAvailable=12363931648 bytes`,
  `reserve_bytes=5368709120`, and reported all ancestors (root currently has
  no `memory.max`/`memory.high` files on this host).

**Observations (hardening, not observed failures):**

- **Negative `memory.current` is accepted**: at
  `test.slice/job.scope/memory.max=20 GiB`, `memory.current=-1` produced
  `finite_headroom["memory.max"]=21474836481` and preflight passed. Negative
  current (corrupt/placeholder value) should fail closed rather than inflate
  headroom (`checks.json`, `negative_memory_current_accepted_with_finite_max`).
- **Missing limit files are treated as unbounded**: a cgroup tree with missing
  `memory.max`/`memory.high` passed preflight (recorded as `null` limits).
  This is currently necessary for the host `/` cgroup here (files absent), but
  at a non-root ancestor it could mask a missing/unreadable memory controller as
  "no limit"; consider requiring the files at the current cgroup and
  documenting the root exception.
- `memory.swap.max` is recorded but no finite-swap headroom is checked; the
  scope forces `MemorySwapMax=0`, so this is likely intentional but worth
  stating explicitly.

### Actual child scope limits and fail-closed behavior (verified)

Evidence:

- `heavy-job-evidence/minimal-child.stdout.log` and
  `minimal-child-limits.stdout.log`: a harmless real child under
  `systemd-run --user --scope --collect` ran in cgroup
  `/user.slice/user-1000.slice/user@1000.service/app.slice/bloodos-heavy-<pid>-<token>.scope`
  with actual kernel values `memory.max=4294967296`,
  `memory.high=3221225472`, `memory.swap.max=0`, `pids.max=256`, and serial
  environment `MAKEFLAGS=-j1`, `MFLAGS=-j1`,
  `CMAKE_BUILD_PARALLEL_LEVEL=1`, `CARGO_BUILD_JOBS=1`, `GOMAXPROCS=1`,
  `BLOODOS_BUILD_JOBS=1`, `BLOODOS_HEAVY_SERIAL=1`; rc 0; no lingering
  `bloodos-heavy-*` scope units remained.
- `heavy-job-evidence/scope-exec-outside.*`: invoking `__scope-exec` outside
  the expected scope returned **78** and did not execute the child.
- `checks.json` mocked `verify_child_limits`: valid scope/limits pass; wrong
  scope basename, missing scope directory, missing `memory.max`, wrong
  `memory.max`/`memory.high`/`memory.swap.max`/`pids.max` all raise
  `ChildLimitError` (fail closed).
- `checks.json` serial-env cases: missing `MAKEFLAGS` or wrong
  `CMAKE_BUILD_PARALLEL_LEVEL` fail with `ChildLimitError` **before** `execvp`,
  and no marker file is created; all serial vars set calls `execvp`.
- `checks.json` `systemd_scope_fail_closed`: missing `systemd-run` or
  `systemctl`, `systemctl --user` timeout, and nonzero `systemctl` rc all raise
  `ScopeUnavailableError` (exit class 77). The missing-`systemd-run` CLI returned
  **77**, printed `heavy-job: systemd-run not found ... refusing heavy job`,
  and released the lock.
- Scope child return code propagation: fake scope exit 42 returned **42**.
- Lock file creation/mode: `minimal.lock` was mode `0600` outside the
  repository; lock paths inside the repository are rejected by
  `exclusive_job_lock`.

## Reproduction

The original Python mocked/live review commands are retired under the
Python-retirement requirement and are not active reproduction commands. Frozen
historical evidence remains under `heavy-job-evidence/`. The active shell-only
preservation check is:

```sh
./verification/orchestration/check-preserved.sh
```

REDUCED COVERAGE: fresh mocked lock/preflight/child-limit and live harmless-child
checks require a Blood-native or shell-native review harness; the former Python
reproducer (`reproduce_heavy_job_checks.py`, retired/removed) is not invoked and
no heavy command is wrapped or executed by the active check.

## Local validation note (historical, frozen logs)

- Historical `coordination/scripts/validate.py` runner -> `coordination validation OK`
  (`heavy-job-evidence/live-coordination-validate.log`).
- Historical `coordination/tests` unit-test command -> 42 tests ran;
  all `test_heavy_job.py` tests passed, but 2 pre-existing/concurrent
  `test_orchestration.py` freshness assertions failed because current
  `components/introspection` hash `7309a202...` differs from the deferred
  recorded identity `66e97ece...` (another lane's change; not caused by this
  review, and `coordination/` was not edited). Log:
  `heavy-job-evidence/live-coordination-tests.log`. This is an orchestration
  evidence-freshness issue outside the `heavy_job.py` review scope and is
  reported rather than masked.

## Evidence index

- `heavy-job-evidence/heavy_job.py.sha256` — reviewed file hash
- `heavy-job-evidence/preflight-live.json` / `.stderr.log` — live preflight
- `heavy-job-evidence/preflight-below-min.*` — CLI below-minimum reserve
  fail-closed
- `heavy-job-evidence/minimal-child.*` — actual minimal scope child
- `heavy-job-evidence/minimal-child-limits.*` — actual child cgroup limits and
  serial env
- `heavy-job-evidence/scope-exec-outside.*` — fail-closed outside-scope child
- `heavy-job-evidence/checks.json` / `checks.stdout.log` — all mocked cases and
  assertions (all assertions passed, including detection of F1/F2 behavior)
- `heavy-job-evidence/prior-orchestration-files.sha256` — prior evidence
  preservation inventory (181 files, unchanged)
- Former `reproduce_heavy_job_checks.py` — retired/removed Python lightweight check
  script; frozen `checks.json`/logs and manifests remain

No task scratch, default heavy-job lock, transient `bloodos-heavy-*` scope, or
`__pycache__` was left behind by this review; `coordination/` was not modified.
