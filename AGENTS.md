# Working rules for BloodOS agents

These instructions apply to the whole repository. Lane-specific evidence remains
owned by its directory; central coordination lives in `coordination/`.

## Goal and non-claims

The goal is an independent, all-Blood, Ubuntu 26.04.1 LTS equivalent OS for
desktop, server, and headless-agent use, including a native compiler/runtime that
self-hosts, Blood drivers and applications, no foreign wrappers, measured
usability, and independent security verification. Architecture selection belongs
to a separate lane: do not treat a proposed architecture, prototype, host-process
baseline, research note, or T3OS reference as an implemented BloodOS result.

Do not claim equivalence, independence, all-Blood coverage, security, or
performance without the evidence required by
[`coordination/release-criteria.json`](coordination/release-criteria.json).

## Ownership and change boundaries

- Edit only the lane or files assigned to your task. Do not overwrite another
  lane's in-progress work or generated artifacts.
- `coordination/` is the one-writer central index. When evidence changes, update
  the relevant machine-readable register and validation tests rather than
  copying live metrics into prose.
- Root [`README.md`](README.md) is the project entry point; preserve its intent
  and keep its relative links valid.
- Do not commit, change the host system, install packages, or start/delegate
  additional agents unless the task explicitly authorizes it.
- Keep temporary files, caches, logs, and test scratch outside the repository
  (use a task-specific directory under `~/.cache/tmp/opencode/`) and clean them
  up. Never leave `__pycache__` or scratch artifacts in owned lanes.

## Evidence and count discipline

- Every root cause, gap, status claim, and release gate must index authoritative
  evidence (path plus heading, JSON pointer, test symbol, or log) and closure or
  verification tests. Prefer pointers over restated facts.
- Inventory re-verification is recorded in
  [`verification/inventory/RECHECK.md`](verification/inventory/RECHECK.md): the
  seven prior findings are independently confirmed closed on the regenerated
  baseline. The residual trust-anchor caveat (`G-TRUST-01` / `RC-INV-08`) and
  architectural gaps remain open. Explicit offline verification now exists via
  `inventory/scripts/verify_external_trust.py`, `inventory/trust/external-anchor.json`,
  and regression tests, but it relies on host `ubuntu-keyring`/dpkg provenance
  (not a cryptographically signed offline root), while the default fetch/build
  flow still uses the repo-local keyring/lock and manifest/list side files remain
  unsigned/lock-only. Treat the regenerated baseline as independently rechecked;
  do not describe it as awaiting fixes or re-verification, and do not copy
  generated counts into coordination docs, root cause entries, or status files:
  point at `inventory/dist/*`, `RECHECK.md`, or the relevant report instead.
  Stale duplicate counts are a defect.
- Preserve scope and honesty labels: host-process evaluation is not a booted OS
  result; metadata inventory is not installed-state closure; static candidate
  edges are not solver-verified dependencies; research is not implementation.
- Distinguish **actual** artifacts (present local files or pinned external
  inputs) from **proposed** repositories/components/architecture work in
  `coordination/repositories.json` and `coordination/status.json`.

## Verification and working method (orchestration section 0)

1. Order work by real dependencies; parallelize only independent units and give
   each shared file one writer.
2. Scope guards, retries, skips, and caps to the root cause and exact place they
   cover; stop and report when a cause is unknown instead of widening a guard.
3. Re-check accumulated decisions at each wave: remove duplicates, resolve
   contradictions, and surface conflicts rather than hiding them.
4. Reuse work already paid for, such as pinned artifacts, finished runs, and
   evidence references; do not redo or re-fetch without need.
5. Keep time, processes, and external resources behind replaceable boundaries;
   prefer deterministic tests, virtual clocks, and targeted fault injection over
   real waits or outages.
6. Check cheapest first and stop at the first failure: syntax/types and links,
   targeted tests, related suites, full suite, then real-surface validation.

## Memory-safe heavy builds and tests

- Run **at most one memory-heavy job across all agents at a time**. Use the
  opt-in runner in [`coordination/scripts/heavy_job.py`](coordination/scripts/heavy_job.py)
  before any heavy build/test suite; do not start a second heavy job when the
  user-wide nonblocking lock is held.
- The runner holds a stable UID-based user-wide exclusive lock independent of
  `HOME`/`XDG_RUNTIME_DIR` (default `/run/user/<uid>/bloodos-coordination-heavy-job.lock`,
  falling back to the passwd-home cache path; exact environment overrides cannot
  redirect the default lock). A fixed per-user transient scope
  (`bloodos-heavy-<uid>.scope`) plus a lock held by the verified scope child
  and inherited across exec/descendants keeps exclusion active across parent
  death and remaining child processes until all scope processes exit.
- Preflight requires **at least 5 GiB remaining after the 4 GiB job budget**
  (`>= 9 GiB` host `MemAvailable` and finite cgroup-v2 ancestor headroom at
  admission). It fails closed on invalid/negative `memory.current` and on
  missing non-root cgroup controls (root namespace omission is the only
  exception), and refuses insufficient memory/headroom.
- Only the child build/test command runs under transient
  `systemd-run --user --scope --collect` with `MemoryHigh=3G`, `MemoryMax=4G`,
  `MemorySwapMax=0`, and `TasksMax=256`. Never wrap the agent session, shell,
  editor, or supervisor in the scope. Never change host sysctl/cgroup/systemd
  configuration or leave persistent units.
- Before executing the command, the runner verifies the actual child cgroup
  limits and serial build environment inside that scope (`MAKEFLAGS=-j1`,
  `CMAKE_BUILD_PARALLEL_LEVEL=1`, `CARGO_BUILD_JOBS=1`, `BLOODOS_BUILD_JOBS=1`,
  etc.). If the lock, memory preflight, user systemd scope, or child limits
  cannot be verified, fail closed with the reported error and defer the heavy
  work; do not bypass the gate.
- Practical usage:

  ```sh
  python3 -B coordination/scripts/heavy_job.py preflight
  python3 -B coordination/scripts/heavy_job.py run -- <heavy command> [args...]
  ```

  For example, wrap a heavy orchestration or inventory suite command after
  checking with other agents that no heavy job is running. Keep checks
  lightweight and serial, bound/truncate logs, avoid loading whole inventory or
  metadata corpora into memory, stream/compress large outputs, and checkpoint
  progress/evidence to durable files before starting long or heavy work.
  Record any deferred heavy validations explicitly in the handoff/report
  instead of claiming they ran or weakening freshness checks.

## Required local checks

Before reporting completion, run the checks relevant to your lane, and for any
change touching this repository's central coordination run:

```sh
python3 -B coordination/scripts/validate.py
python3 -B -m unittest discover -s coordination/tests -v
```

The validator verifies JSON structure, evidence anchors, test references,
dependency acyclicity, registry actual/proposed separation, temporary-dependency
removal criteria, release gates, and relative documentation links. For lane
changes, also run the lane's own tests and record the exact evidence path in the
report.
