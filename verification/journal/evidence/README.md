# verification/journal/ evidence

`test-run.log` is sanitized output captured from the authorized serialized
heavy-job command:

```sh
python3 -B coordination/scripts/heavy_job.py run -- ./verification/journal/test.sh \
  > verification/journal/evidence/test-run.log 2>&1
```

Recorded result: pinned compiler version check, source/conformance hashes and
boundary scan, `blood check` PASS, 5/5 independent VM conformance tests
listed/executed/passed, isolated journal+recovery staging, `caps: []` checks,
and private cache removed on exit. The recorded log uses `<checkout>` and
`<private-cache>` placeholders; no host paths are retained.

The first gated attempt failed at `blood check` because the independent test
omitted an `Option<recovery.Pair>` type annotation. That verification-test
defect was fixed without changing component logic, and the rerun passed.

**Scope:** deterministic host Blood VM byte/model conformance over actual
serialized recovery frames only — not durable storage, filesystem/journal,
fsync/ordering, real lock or concurrency, QEMU/guest boot, power-cut, or G4/G3/G6
evidence.
