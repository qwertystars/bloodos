# Carried warm-only host evidence

`heavy_run.txt` is the public-safe copy of the single recorded warm heavy run
from the completed correction lane. Source log sha256:
`d5ce2593612170f1e0dd95afdc20edcdf053f59dcf0648494c4a76bccf626498`.
Only the host checkout prefix was replaced by `<checkout>`; public copy sha256:
`84b52da2c1585c963ea99acfc8f30bbe8ae9b6ca8f356a6ef95215c2191768af`.

Recorded result: static audit PASS (`tests=16`); `blood check .` ok; `blood
lint .` 0 findings; `blood test --engine vm .` listed=0 picked=16 executed=16
passed=16 failed=0 skipped=0 refused=0; standalone direct-x64 build ok; static
ELF64 with no dynamic section and no writable LOAD; `ldd_exit=1`;
`standalone_run_exit=0`; all `test.sh` checks passed; `heavy_run_rc=0`.

Preflight source log sha256 `494eca7f4e1dbff9db12f452891a2fb91e98f3d8564ede6ebcea0b35648e7995`
reported PASS (admission 9.00 GiB, reserve 5.00 GiB, systemd-run present).
The raw preflight log is omitted because it contains caller scope/cgroup
identifiers; no raw preflight logs are published.

This is **warm-only host** evidence from the original completed lane. An
**independently reproduced** warm-only host run against exact tested sources
and standalone ELF hash is carried under `evidence/independent-repro/`, with
runner differences documented and mixed-run/binary/summary tampering rejected.
**Independent review pending.** It is not cold build, QEMU/guest, booted-OS,
kernel enforcement, syscall ABI, signal delivery, blocking/concurrency,
hardware, security, performance, compatibility, or release evidence.
