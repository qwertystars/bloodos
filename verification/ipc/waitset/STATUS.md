# verification/ipc/waitset STATUS

Date: 2026-12-27. State: **independently reproduced warm-only waitset candidate
published with PASS evidence; frozen-ready candidate superseded; no new compiler
or heavy run in this publication pass**.

- **Published version:** independent `team-waitset-reproduction` `repro2` PASS
  (`evidence/gated/repro2/`). Exact corrected sources: `waitset.blood`
  `539ee67e…`, `waitset_tests.blood` `c70205f1…`, `demo.blood` `5dd532df…`,
  `package.blood` unchanged `d68b04c5…`, scoped `blood-lint.json` `03cca215…`;
  clean stage manifest `6c9d8cea…`. Superseded frozen-ready bytes remain only
  as provenance in `evidence/pre_correction/`.
- **Evidence classes (distinct):** `blood check` ok; scoped `blood lint` 0
  findings with only `large_copy_struct`/`unwired_export` allowed; exact 13
  `blood test --list` identities and 13/13 `blood test --engine vm` tests;
  standalone direct-x64 demo `waitset.demo.main` statically linked ELF64 with
  no dynamic section/writable `LOAD`, exit 0, SHA-256 `b5816274…`.
- **First failure and classification preserved:** runtime run1 `type_mismatch`
  (multi-failure direct `try`), run2 lint findings, run3 unhandled failure,
  run4 standalone `main` signature, run5 `Eq_for_u64` provider symbol, run6
  PASS; reproduction repro1 failed only in the lane-local checker that compared
  sorted `blood test --list` output to declaration order (`test-list-criteria`).
  Checker fixed to exact identity-set/uniqueness comparison; regression added
  in `tests/test_ready.py`; repro2 PASS. No product source or gate weakened.
- **Historical lightweight verification (outputs retained):** pins/stage/
  invariant audit, source-linked traces, preserved failures/regressions,
  oracle, negative controls, unit tests (including checker-order regression,
  privacy, clean snapshot portability), and gated-evidence binding passed under
  the since-retired Python tooling.
- **Python retirement (2026-12-27):** all active lane Python scripts/tests were
  removed; historical `evidence/` outputs are retained unchanged. Shell-native
  `check_pins.sh`/`check_stage.sh` now cover pins (warning on externally retired
  historical Python inputs), stage bytes/manifest, and 13 test identities; the
  remaining model/oracle/regression/negative-control/unit-test/gated-binding
  coverage is retired (reduced coverage).
- **Scope limits:** warm-only host VM/native and standalone direct-x64 demo
  evidence only; terminal scheduler `CounterOverflow` is unreachable via finite
  public APIs and synthetic `next_order` restore is a non-public fixture only.
  Heavy slot was released after repro2; this publication pass ran no build,
  scope, or QEMU.

## Non-claims

No QEMU/guest, booted-OS, kernel enforcement, real concurrency/locking,
hardware, security, performance, compatibility, cold-build, or release claim.
Published scheduler/IPC inputs remain read-only and unmodified.
