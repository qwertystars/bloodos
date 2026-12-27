# verification/ipc/ evidence

`test-run.log` is sanitized output captured inside the authorized serialized
heavy-job scope (the mandatory gate is coordination-owned) running the lane
harness:

```sh
./verification/ipc/test.sh > verification/ipc/evidence/test-run.log 2>&1
```

Recorded result: pinned compiler version check, component lightweight static
check PASS, source/independent-test SHA-256 hashes, comment/string-stripped
boundary scan PASS, `blood check` PASS, 7/7 independent VM tests
listed/executed/passed, `caps: []` grep PASS, and private work/cache removed on
exit. The recorded log uses `<checkout>`, `<private-work>`, and `<private-cache>`
placeholders; no host paths are retained. The recorded run predates the
2026-12-27 lane Python retirement; current `test.sh` uses shell-native static
checks and invokes no Python (reduced coverage noted in the lane README).

The first gated attempt failed before compilation because the original shell
boundary grep matched forbidden words inside documentation comments. That
harness scan was fixed to strip comments/strings; component logic was not
changed, and the rerun passed.

**Scope:** deterministic host Blood VM model tests against published
`components/ipc/`; not kernel enforcement, syscall/wire ABI, real concurrency,
scheduler, QEMU/guest boot, or I2/I5/G3/G6 conformance.
