# HANDOFF — verification/ipc/waitset (2026-12-27)

## Completed and published scope

- Adopted only the independently reproduced corrected waitset candidate from
  `team-waitset-reproduction` `evidence/gated/repro2/` (PASS). The earlier
  frozen-ready snapshot is preserved unchanged under
  `evidence/pre_correction/` and is not attributed `repro2`.
- Published corrected sources/config and generated clean stage/pins:
  `waitset.blood` `539ee67e…`, `waitset_tests.blood` `c70205f1…`, `demo.blood`
  `5dd532df…`, `package.blood` `d68b04c5…`, `blood-lint.json` `03cca215…`,
  stage manifest `6c9d8cea…`.
- Preserved earliest gated failures (`evidence/earliest_gated_failures/`
  run1–run6) and checker-order failure (`evidence/gated/repro1/`), classified
  them, and added the checker-order regression in `tests/test_ready.py`.
- Bound sanitized `repro2` evidence to the stage manifest, source/test hashes,
  exact 13 test identities, standalone static ELF64 demo hash/properties, and
  scoped lint criteria via `verify_ready.py` and `evidence/ready.json`.
- Regenerated lightweight host-static evidence with owning scripts; clean
  snapshot portability, pins, privacy, and scoped diff verified. The heavy slot
  was released after the independent reproduction; no build/scope/QEMU ran in
  this publication pass.

## Exact independent reproduction evidence pointers

`evidence/gated/repro2/`:
- `check.log`: `ok: check`
- `lint.log`: `ok: 0 lint findings`
- `test-list.log`: exactly 13 identities and exact 13-test list summary
- `test-vm.log`: `listed=0 picked=13 executed=13 passed=13 failed=0 skipped=0 refused=0`
- `build.log`: `ok: built waitset.demo.main`
- `binary.txt`: ELF64 statically linked, no dynamic section, no writable `LOAD`,
  SHA-256 `b58162740c32efd4d8aba4c86b354129368467ceb0167551177c408a4e3ce030`
- `demo-run.log`: `demo_exit=0`
- `pkg-sha256.txt` and `run.txt`: stage manifest `6c9d8cea…` and exact source
  hashes bound to `stage/`
- `status.txt`: `status=PASS`, `vm_tests=13/13`, `standalone_demo_exit=0`

## Reproduce lightweight checks (shell-only, no compiler)

From checkout root:

```sh
./verification/ipc/waitset/scripts/check_pins.sh
./verification/ipc/waitset/scripts/check_stage.sh
```

**Python retirement (2026-12-27):** active lane Python scripts/tests (models,
traces, oracle, regressions, fixers, pin/stage/verify tooling, unit tests) were
removed and preserved in local ignored scratch; no active lane command invokes
Python. Shell checks retain pins, stage/manifest/byte, and test-identity checks;
model/oracle/regression/negative-control/unit-test/gated-binding/portability
coverage is retired and its historical evidence remains unchanged.

## Deferred gated rerun (authorized serialized slot only)

No gated work was repeated for publication. If a future owner authorizes a
rerun, use the mandatory coordination-owned serialized heavy gate from checkout
root (never nest), then run inside that scope:

```sh
verification/ipc/waitset/scripts/run_gated.sh <run-id>
```

`scripts/run_gated.sh` fails closed unless inside the verified heavy serial
scope, invokes no Python (shell-native stage/audit/criteria checks with reduced
coverage), uses checkout `.bloodos/tmp` scratch cleaned on exit, sanitizes logs
with `<checkout>`/`<home>` placeholders, and writes per-run evidence under
`verification/ipc/waitset/evidence/gated/<run-id>/`.

## Open items / non-claims

- Driver/event-producer integration, real concurrency/locking, kernel
  enforcement, guest boot merge, real hardware, security, performance, and
  release claims remain outside this package.
- Terminal scheduler `CounterOverflow` remains unreachable through finite
  public APIs; no gate resets private scheduler state.
- Warm-only host VM/native/standalone direct-x64 demo evidence; not
  QEMU/booted-OS/cold/hardware/security/release evidence.
