# components/vfs evidence

- [`static-check.txt`](static-check.txt) — generated only by running
  `python3 -B components/vfs/scripts/static_check.py` from checkout root (or
  from this lane with `python3 -B scripts/static_check.py`). It is a
  lightweight source-hygiene audit, not a compiler or test result.
- [`test-run.txt`](test-run.txt) — sanitized command output of the authorized
  single-slot run `python3 -B coordination/scripts/heavy_job.py run --
  ./components/vfs/test.sh` (host scratch paths normalized to `<scratch>`).
  It records static checks, pinned Blood check/lint (0 findings), 10/10 VM
  tests, standalone build, binary checks, and host run. Never fabricate or
  hand-edit a pass log; rerun only through the mandatory gate in a new slot.

Scope labels: static source audit = lightweight source work; compiled host VM
tests and standalone demo = host-process model evidence only, not booted-OS,
syscall, Linux VFS conformance, persistence, or security evidence.
