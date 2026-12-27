# verification/boot/vm-guest-v1

Independent warm-toolchain gated rerun of the frozen
[`boot/vm-guest-v1/`](../../../boot/vm-guest-v1/README.md) mapping-plan overlay,
separate from the owner self-run scratch.

- [`REPORT.md`](REPORT.md) — method, results, evidence pointers, and scope
  limits.
- Retired `verify_rerun.py` and `tests/test_stack_reconciliation.py` —
  historical independent checker and portable regression tests, removed from
  the tracked tree on 2026-12-27 (copies archived under
  `.bloodos/work/python-retired/verification-misc/`). Their historical results
  and evidence remain; active re-run coverage is reduced/unavailable.
- [`evidence/`](evidence/) — sanitized fresh gated run outputs, rerun
  verification output, preflight logs, and `MANIFEST.sha256`.

Preserved evidence can be hash-checked natively:

```sh
( cd verification/boot/vm-guest-v1/evidence && \
  sha256sum -c MANIFEST.sha256 )
```

This is a mapping-plan model rerun only: not page-table installation, loader/
enforcement, Ubuntu compatibility, security, performance, hardware, or
booted-OS evidence. Preserved v2/v3 pins/artifacts and `boot/vm-guest-v1/` are
unchanged; no `vm-guest-v1` artifact namespace/pin is published.
