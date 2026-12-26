# verification/boot/vm-guest-v1

Independent warm-toolchain gated rerun of the frozen
[`boot/vm-guest-v1/`](../../../boot/vm-guest-v1/README.md) mapping-plan overlay,
separate from the owner self-run scratch.

- [`REPORT.md`](REPORT.md) — method, results, evidence pointers, and scope
  limits.
- [`verify_rerun.py`](verify_rerun.py) — independent checker (run under
  `coordination/scripts/heavy_job.py` after fresh default preflight).
- [`evidence/`](evidence/) — sanitized fresh gated run outputs, rerun
  verification output, preflight logs, and `MANIFEST.sha256`.
- [`tests/test_stack_reconciliation.py`](tests/test_stack_reconciliation.py) —
  portable regressions for the dated stack-bound correction, published
  identities, historical evidence preservation, and claim rejection
  (`python3 -B -m unittest discover -s verification/boot/vm-guest-v1/tests -v`).

This is a mapping-plan model rerun only: not page-table installation, loader/
enforcement, Ubuntu compatibility, security, performance, hardware, or
booted-OS evidence. Preserved v2/v3 pins/artifacts and `boot/vm-guest-v1/` are
unchanged; no `vm-guest-v1` artifact namespace/pin is published.
