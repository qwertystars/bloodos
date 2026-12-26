# verification/vfs/ evidence

- [`test-run.log`](test-run.log) — command-produced output from the authorized
  single heavy slot:
  `python3 -B coordination/scripts/heavy_job.py preflight` then
  `python3 -B coordination/scripts/heavy_job.py run -- ./verification/vfs/test.sh`.
  Host checkout/scratch paths were sanitized to `<checkout>`,
  `<private-work>`, and `<private-cache>` when saving the log. The run records
  the pinned Blood compiler, both static audits, source/independent-test hashes,
  `blood check`, the 8 listed independent tests, and VM results `8/8` passed
  (`failed=0`, `skipped=0`, `refused=0`). No component counterexamples were
  observed.

Scope is deterministic host Blood VM model tests against the published
`components/vfs/` bounded model with bounded in-memory fixtures only — not
kernel enforcement, syscall/wire ABI, real filesystem probes,
concurrency/preemption, QEMU/guest boot, or Ubuntu/security conformance. Never
fabricate or hand-edit a pass log or any future evidence capture.
