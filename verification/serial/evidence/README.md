# verification/serial/evidence/

Sanitized gated evidence from the authorized serialized heavy-job slot:

- `first-run-failure.log` — first gated run (exit 1); preserved behavioral
  finding. Eight of nine independent VM tests passed. The failing test asserted
  `error_status=0xE4` for LSR `0xE4`; the published model correctly masks out
  non-error bits and returns `0x84` (132 vs expected 228 in the raw assertion).
  Check, list (9), and boundary scan passed before the VM failure. The raw
  checkout path was sanitized to `<checkout>`.
- `test-run.log` — final gated run (exit 0): pinned compiler, relative-path
  input hashes, static boundary scan, `blood check`, `blood test --list`
  (9 listed), and `blood test --engine vm` (9 executed, 9 passed, 0 failed).
  Private work/cache paths are placeholders.

Only the independent test expectation and harness output sanitization were
corrected after the first run; no `components/serial/` source was modified.

Commands, from the checkout root:

```sh
python3 -B coordination/scripts/heavy_job.py preflight
python3 -B coordination/scripts/heavy_job.py run -- ./verification/serial/test.sh \
  > verification/serial/evidence/test-run.log 2>&1
```

**Scope:** deterministic host-process Blood VM model tests against the published
driver logic with a local test register model; not port I/O, timing, QEMU,
hardware, kernel, booted-OS, or baud-accuracy evidence.
