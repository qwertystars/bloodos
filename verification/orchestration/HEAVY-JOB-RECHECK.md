# Independent recheck of the updated `heavy_job.py` gate

> **Python retirement note (2026-12-27):** the former Python reproducer
> (`reproduce_heavy_job_recheck.py`) was removed from the public tree under the
> Python-retirement requirement. Frozen historical evidence/manifests remain
> unchanged. The active shell-only preservation check is
> [`check-preserved.sh`](check-preserved.sh); fresh heavy-job recheck execution is
> deferred to Blood-native replacements (reduced coverage).

Date: 2026-12-26. Scope: independent **lightweight** recheck of the updated
`coordination/scripts/heavy_job.py`
(SHA-256 `bfb701bdb14592090d11e0f9decf3e216173b1eb7fcc670b50128ce56a349ab8`)
against the updated AGENTS.md memory-safe gate (AGENTS.md SHA-256
`c087b030b15d18779b6957bf462f0b2aad6486c1991ad7d50f18aef4ec4803d8`).

Constraints honored: no coordination edits, git writes, delegation, system
changes, or heavy jobs. Only mocked cases, harmless process/lock tests, and
two tiny harmless isolated test scopes (`JSON print` and a `1.5 s` sleep) were
used. All 203 pre-existing files under `verification/orchestration/` are
hash-identical before and after
(`heavy-job-recheck-evidence/prior-orchestration-files.sha256`).

## Active boot scope exclusion

An active boot scope was reported before this recheck. This review **did not
touch, interrupt, query for mutation, or compete with it**:

- The default lock path
  `/run/user/<uid>/bloodos-coordination-heavy-job.lock` existed (read-only
  metadata observed: 185 bytes, mtime 2026-12-26 16:10:39 +0530); it was never
  opened, locked, modified, or removed by this review.
- The default fixed scope `bloodos-heavy-<uid>.scope` was never started,
  stopped, or queried; the default `heavy_job.py run` invocation was never
  used.
- Every mocked CLI/process test used an explicit scratch `--lock-file`.
  Real isolated scope checks used alternate prefixes
  `bloodos-heavy-recheck` / `bloodos-heavy-recheck-pd`, each with a scratch
  lock, and only harmless minimal child commands.
- Full `coordination/tests` were excluded during the active boot scope (they
  include a real scope test); read-only `coordination/scripts/validate.py` was
  run and passed (`coordination validation OK`). No heavy build/test suite was
  run.
- Exclusion record: `heavy-job-recheck-evidence/exclusions.txt`.

## Verdict

The updated gate **passes all requested recheck areas**: UID-based default
lock, fixed per-user scope naming, parent-death/surviving-descendant lock
holding, 9 GiB admission threshold and ancestor arithmetic, real child cgroup
limits/serial env, and fail-closed paths. The two lock defects from the prior
review (`HEAVY-JOB-REVIEW.md` F1/F2) are fixed in the updated implementation.
No blocking defect was found in the updated gate. Residual notes/exclusions
are listed at the end.

## Verified behavior

### 1. Stable UID-based default lock and fixed scope name

Evidence: `heavy-job-recheck-evidence/checks.json`
(`uid_lock_and_scope_name`, `fixed_unit_name_default_and_validation`,
`fixed_scope_unit_used_in_scope_command`):

- With `HOME`, `XDG_RUNTIME_DIR`, `BLOODOS_HEAVY_LOCK`,
  `BLOODOS_HEAVY_JOB_LOCK`, and `USER` all changed to hostile values,
  `default_lock_path()` still returned
  `/run/user/<uid>/bloodos-coordination-heavy-job.lock`; environment overrides
  cannot redirect the default lock.
- When runtime write access is unavailable, the fallback resolved through
  `pwd.getpwuid(uid).pw_dir` to
  `/home/<user>/.cache/tmp/opencode/bloodos-coordination-heavy-job.lock`
  identically under differing `HOME`/XDG/environment overrides. Missing passwd
  entry and relative passwd home both raised `HeavyJobError` (fail closed).
- Default `scope_unit_name()` is `bloodos-heavy-1000`; invalid prefix
  `../bad` raised `HeavyJobError`.
- The mocked runner `scope_command` recorded by fake `systemd-run` used
  `--unit=bloodos-heavy-1000` and `--scope-unit bloodos-heavy-<uid>.scope`,
  plus `MemoryHigh=3G`, `MemoryMax=4G`, `MemorySwapMax=0`, `TasksMax=256`.

### 2. Fixed scope active/inactive check

Evidence: `checks.json` (`fixed_scope_inactive`):

- Mocked `systemctl --user is-active` states `active` and `activating` raised
  `LockBusyError` with exit code **75**.
- `inactive`, `failed`, and `unknown` states were accepted.
- Manager error, missing `systemctl`, and timeout raised
  `ScopeUnavailableError` (fail closed).
- Live default scope was not queried; isolated test scopes were distinct names.

### 3. 9 GiB admission threshold and ancestor reserve arithmetic

Evidence: `checks.json` (`preflight_memory`), live
`heavy-job-recheck-evidence/preflight-live.json`:

- Admission requirement is `reserve_bytes + SCOPE_MEMORY_MAX_BYTES`
  (5 GiB reserve + 4 GiB budget = **9 GiB**).
- Host `MemAvailable` 8.5 GiB (would have passed the old 5 GiB gate) failed
  with the new 4 GiB budget message; `9 GiB - 1024 bytes` failed; exactly
  `9 GiB` passed with `admission_required_bytes=9663676416`,
  `scope_budget_bytes=4294967296`, `reserve_bytes=5368709120`.
- Reserve 6 GiB required 10 GiB; host 9 GiB failed and host 10 GiB passed.
- Current cgroup and intermediate ancestor `memory.max`/`memory.high` headroom
  exactly 9 GiB passed; 9 GiB minus one byte failed; root finite headroom short
  failed; finite root max without `memory.current` failed.
- Negative `memory.current`, malformed `memory.current`, and negative
  `memory.max` all raised `MemoryPreflightError`.
- Missing non-root controls (`memory.max` at current, `pids.max` at
  intermediate ancestor) failed closed with explicit missing-control errors;
  root control omission (the host root exception) was allowed.
- Live preflight passed: `MemAvailable=12916801536` bytes (~12.03 GiB) >=
  `admission_required_bytes=9663676416` (9 GiB), `fixed_scope_unit=
  bloodos-heavy-1000`, all cgroup ancestors currently `max`/no finite headroom,
  root controls omitted as on host.

### 4. Lock held by scope child, inherited across exec/descendants, across parent death

Evidence:

- `checks.json` `child_lock_exec_descendant`: a process called
  `acquire_child_held_lock` (inheritable fd), `execv`'d a child which observed
  a separate `flock` on the lock path was blocked, then forked a grandchild;
  after the original scope-child process exited, the lock remained busy while
  the grandchild lived and became acquirable only after the grandchild exited.
- `checks.json` `parent_death_with_child_lock`: mocked runner launched a fake
  scope child which acquired the real lock through `acquire_child_held_lock`;
  lock was busy while parent lived, **remained busy after the runner parent
  was SIGKILLed** while the fake scope child stayed alive, and was released
  after the child was killed. Lock metadata showed
  `"role": "scope_child"`.
- `heavy-job-recheck-evidence/real-parent-death.json`: real harmless isolated
  scope (`bloodos-heavy-recheck-pd-1000.scope`, scratch lock, 1.5 s sleep
  child). Lock was busy before parent kill; after killing the runner parent
  (`parent_returncode=-9`), the scope child remained alive and the lock
  remained busy (`lock_busy_after_parent_death=true`); after the child exited
  the lock was released and the isolated scope was inactive. No default scope
  or lock was touched.

### 5. Real kernel limits, serial env, and fail-closed behavior

Evidence:

- `heavy-job-recheck-evidence/real-isolated-scope.stdout.log`: actual child in
  isolated `bloodos-heavy-recheck-1000.scope` observed
  `cgroup=/user.slice/.../bloodos-heavy-recheck-1000.scope`,
  `memory.max=4294967296`, `memory.high=3221225472`,
  `memory.swap.max=0`, `pids.max=256`, all serial env values set
  (`MAKEFLAGS=-j1`, `MFLAGS=-j1`, `CMAKE_BUILD_PARALLEL_LEVEL=1`,
  `CARGO_BUILD_JOBS=1`, `GOMAXPROCS=1`, `BLOODOS_BUILD_JOBS=1`,
  `BLOODOS_HEAVY_SERIAL=1`), and `child_inherited_lock_held=true` from a
  separate flock attempt inside the child. Scratch lock was free after scope
  exit; isolated scope state after was inactive/not active.
- `heavy-job-recheck-evidence/scope-exec-outside.*`: `__scope-exec` outside
  the expected scope exited **78**, refused heavy work, and did not create the
  scratch lock file or run the child.
- `heavy-job-recheck-evidence/missing-systemd-run.*`: with empty PATH, `run`
  exited **77** with `systemd-run not found on PATH ... refusing heavy job`;
  scratch lock existed and was free after the failure.
- Mocked fixed-scope and child-limit profiles in `checks.json` reject wrong
  scope/active scope/mismatched child limits; live preflight verified host and
  ancestor capacity.

## Residual notes / exclusions

- **Explicit CLI overrides**: `--lock-file` and `--unit-prefix` remain
  supported for isolated tests; environment variables cannot redirect the
  default lock, and the default scope name is fixed. We used the explicit
  overrides only to avoid competing with the reported active boot scope.
- **Startup handoff window**: the parent probe lock is released before the
  scope child acquires its lock; the fixed-scope inactivity check and fixed
  unit name are separate guards. This review did not stress or race-test that
  handoff under real systemd, per the no-compete/no-heavy constraint.
- **Swap headroom**: finite `memory.swap.max` is required/parsed but not
  headroom-checked; child scope sets `MemorySwapMax=0`, so this appears
  intentional.
- **Full coordination tests** were not run during the active boot scope; only
  the read-only validator passed. No evidence claim is made for coordination
  tests during this exclusion period.

## Reproduction

The original Python mocked/process and read-only preflight commands are retired
under the Python-retirement requirement and are not active reproduction commands.
Frozen historical evidence remains under `heavy-job-recheck-evidence/`. The active
shell-only preservation check is:

```sh
./verification/orchestration/check-preserved.sh
```

REDUCED COVERAGE: fresh mocked/process, preflight, parent-death, and isolated-scope
checks require a Blood-native or shell-native recheck harness; the former Python
reproducer (`reproduce_heavy_job_recheck.py`, retired/removed) is not invoked and the
active check starts no scopes or heavy jobs. Historical isolated real-scope outputs
remain in `heavy-job-recheck-evidence/real-isolated-scope.*`,
`real-parent-death.*`, and `scope-exec-outside.*`.

## Evidence index

- `heavy-job-recheck-evidence/targets.sha256` — reviewed `heavy_job.py` and
  AGENTS.md hashes
- `heavy-job-recheck-evidence/exclusions.txt` — active boot scope/default lock
  exclusion record
- `heavy-job-recheck-evidence/preflight-live.json` — live 9 GiB preflight
- `heavy-job-recheck-evidence/checks.json` / `checks.stdout.log` — mocked UID
  lock, scope, 9 GiB/cgroup arithmetic, parent death, descendant inheritance,
  fixed scope args
- `heavy-job-recheck-evidence/real-isolated-scope.*` — actual isolated child
  limits/serial env/child lock
- `heavy-job-recheck-evidence/real-parent-death.*` — actual isolated
  parent-death lock retention
- `heavy-job-recheck-evidence/scope-exec-outside.*` — fail-closed outside
  scope
- `heavy-job-recheck-evidence/missing-systemd-run.*` — fail-closed unavailable
  systemd-run and lock release
- `heavy-job-recheck-evidence/prior-orchestration-files.sha256` — prior 203
  files preserved
- `heavy-job-recheck-evidence/live-coordination-validate.log` — validator OK
- Former `reproduce_heavy_job_recheck.py` — retired/removed Python check script;
  frozen `checks.json`/logs and manifests remain

No task scratch, fake helper process, default lock modification, or
`__pycache__` was left behind; the isolated test scopes were inactive after
their runs.
