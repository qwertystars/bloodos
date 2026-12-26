# Heavy-job PSI verification after systemd-oomd terminal losses

Date: 2026-12-26. Material: `coordination/scripts/heavy_job.py` SHA-256
`09810e1c194eed5cd5fcc00797da75588dafb3d3183aa5f43be9a69dc5322fc1`;
`coordination/tests/test_heavy_job.py`.

Constraints: no Git writes, heavy jobs, delegation, host pressure, or signals to
default/shared units. Evidence is in `psi-verify-evidence/`.

## Verdict: PSI not implemented; stop ownership has reuse race

1. **Actual PSI is not read or acted on.** Zero `/proc/pressure`,
   `memory.pressure`, or PSI references exist in the runner/tests (only prose
   "pressure" in `heavy_job.py:19` and the test name at `test_heavy_job.py:393`).
   `_host_meminfo` reads only `MemAvailable/SwapTotal/SwapFree`; `_read_monitor_cgroup`
   (`heavy_job.py:317-345`) reads only `memory.current/max/high`;
   `evaluate_monitor_sample` (`:449-504`) has no PSI reason/window.
   Read-only host evidence: systemd-oomd is active; `user@<uid>.service` has
   `ManagedOOMMemoryPressure=kill`, limit `2147483648` (50%), and
   `/usr/lib/systemd/oomd.conf.d/10-oomd-defaults.conf` sets duration `20s`.
   Both `/proc/pressure/memory` and user-slice `memory.pressure` are readable.
   So oomd's >50% PSI for 20s kill can occur while this monitor reports safe.
   The passing "slice_pressure" test only exercises `memory.current` growth.

2. **No aggregate PSI threshold.** Checks are per-cgroup `memory.current` growth
   (caller >=1 GiB; each `.slice` >=5 GiB), per-cgroup finite max/high headroom
   below 5 GiB, plus host MemAvailable/swap. There is no summed sibling/user
   slice threshold, no PSI aggregation along the caller chain, and no 20s PSI
   time window; unsafe means only 3 consecutive 1s samples.

3. **Ownership/reuse race.** `stop_owned_scope` (`heavy_job.py:703-776`) validates
   only the `.scope` regex and signals `systemctl --user kill --kill-whom=all`
   by unit name, without verifying invocation ID, cgroup path, or PID start
   time. Mock evidence: original proc already exited, a new invocation reuses the
   same unit name, and the routine still sends SIGKILL to the name
   (`reuse-race-mock.json`). `--collect` permits name reuse; on old-scope exit the
   child-held lock is released, so another heavy job can acquire the lock and
   reuse the fixed name during stop. Fallback `os.killpg(proc.pid)` also exposes
   PID/PGID reuse.

4. **Bounded synthetic stop works only for non-PSI inputs.** On isolated unique
   `bloodos-heavy-verify-f2181d34-<uid>.scope` with tiny `sleep 30` child and
   scratch lock, a synthetic 1 GiB `MemAvailable` sample (no real pressure)
   triggered after 3 samples; stop sent SIGTERM only (`rc=0`), proc `-15`,
   scope inactive, scratch lock free, bounded events. Default scope stayed
   inactive and default lock metadata was unchanged before/after. Six monitor
   unit tests passed (`monitor-unit-tests.log`), none cover PSI.

Evidence: `psi-verify-evidence/source-config-checks.json`,
`live-synthetic-stop.json`, `reuse-race-mock.json`, `monitor-unit-tests.log`.
