# verification/scheduler/ evidence

`test-run.log` is the sanitized owning-command log captured under the serialized
heavy-job slot on 2026-12-26:

```sh
python3 -B coordination/scripts/heavy_job.py preflight
python3 -B coordination/scripts/heavy_job.py run -- ./verification/scheduler/test.sh \
  > verification/scheduler/evidence/test-run.log 2>&1
```

Result: heavy-job exit 0; pinned compiler `blood 0.0.23 (#304e45c1, store
vintage #ce5d0f30)`; `blood check` ok; `blood test --list` listed 5; `blood test
--engine vm` passed 5/5 (failed 0, skipped 0, refused 0). No counterexamples
were observed in this run. The log records relative source/conformance hashes,
the static boundary scan, test names, and scope line; private scratch is removed
on exit.

Scope is deterministic host Blood VM logical-clock model tests over the
scheduler public API only — not kernel scheduling/preemption, context switching,
latency, QEMU/guest boot, or hardware evidence.
