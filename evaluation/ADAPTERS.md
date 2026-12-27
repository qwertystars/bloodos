# Target adapter contract (OS-image / remote targets)

The framework separates **what is measured** (plans, workload families, hidden
verifiers, comparison rules) from **where it runs** (target adapters). The historical
Python harness implemented only the `host-local` executable adapter; that harness is
retired (removed; exact copies preserved outside Git under
`.bloodos/work/python-retired/evaluation/`) and the Blood evaluation harness migration
is pending, so no target adapter is currently executable in this lane.
`bloodos-vm`, `ubuntu-t3os-vm`, `ubuntu-vm`, and `other-vm` are declared deferred in
`config/targets.json`; they must not be reported as measured until a real adapter
supplies evidence.

## Requirements for an OS-image target adapter

1. **Boot the image on a controlled hardware profile.** Record a hardware profile
   (CPU model, logical CPUs, memory bucket GiB, architecture, virtualization
   config). Comparison only treats two target-OS runs as controlled when
   `host_fingerprint.hardware_profile_id` matches, the suite/instance-set/profile/
   repeat/split hashes match, and both runs have `evidence_scope = target-os-boot`
   with `os_boot_measured = true`.
2. **Measure boot start/ready evidence.** Provide `boot_measurement`:
   `{"boot_start_utc", "boot_ready_utc", "readiness_markers": [...]}`. Markers
   should include userland readiness (e.g. login/shell, systemd or equivalent,
   network loopback, package tool availability) and must come from target logs,
   not host estimates. The adapter must set capability `boot_measurement=true`.
   Optional reboot capability/measurement records cold vs warm reboot.
3. **Run the same suite inside the target.** Deploy the migrated Blood evaluation
   harness (or approved non-Python implementation) read-only into the guest/remote
   target and execute the workload child in a bounded sandbox or equivalent boundary.
   Copy back `results.jsonl`, raw
   captures, sandbox mode, rusage/limits support, and guest hardware
   fingerprint. If a capability (bwrap, timeout, rusage) is unavailable inside
   the target, record it and skip capability-gated families rather than passing.
4. **Use the same plan artifact.** Generate one plan with all targets selected
   (`--target host-local,bloodos-vm,ubuntu-t3os-vm,ubuntu-vm`) so the instance
   set, params hashes, profile, repeats, and order are identical; runner executes
   paired target entries in seeded order. For multi-machine comparisons, run
   targets sequentially under the same host/hypervisor conditions and record
   load/contention labels; do not reuse drifted runs.
5. **Keep labels honest.** Set `evidence_scope: "target-os-boot"`,
   `os_boot_measured: true` only when boot evidence exists, and report guest
   kernel/distro/hardware separately from host metadata. Host baseline remains
   `host-process-baseline`; compare refuses mixed scopes.
6. **Clean up temporary tooling.** Images/VM disks and remote temp files created
   for evaluation must be registered and removed (or explicitly retained as
   campaign artifacts with paths and cleanup status). Scratch belongs outside the
   repo-local under `.bloodos/{work,tmp,cache}/evaluation` (validated checkout-root
   `BLOODOS_WORKSPACE_ROOT` and checkout-anchor `.bloodos` `BLOODOS_TOOLCHAIN`;
   `.bloodos/private` excluded) and is verified removed. No system modifications to
   the evaluation host.
7. **Constrain guest mounts.** Guest images/VM hosts must not receive the host root,
   home, credentials, or hidden verifier files; bind only needed read-only runtime
   paths plus the explicit workload/harness stage and the disposable workdir.

## Historical implementation and remaining QEMU boot work (Python retired; migration pending)

The retired Python implementation lived in `bloodos_eval/qemu_boot.py` with CLI
`qemu-boot` (both removed from `evaluation/`; preserved outside Git) and provided:

- Bounded QEMU boot evidence (TCG, `cpu=qemu64`, 1 vCPU, `-m` bounded memory,
  `-nodefaults`, `-nic none`, no host shares, read-only/snapshot media,
  timeout/rlimits, minimal-sandbox host boundary, scratch removal ledger).
- Guest-specific readiness from serial output: deterministic evaluation boot-sector
  fixture with per-boot nonce + guest-computed checksum + `isa-debug-exit`; or a
  configured image with explicit operator-supplied guest readiness marker.
- Distinct `boot_pass` / `boot_failure` / `boot_timeout` statuses, artifact SHA-256
  hashes, reproducibility fields, and strict labels: fixture boot is
  `qemu-boot-fixture-not-os` with `os_boot_measured=false`; fixture images/markers
  are refused for `image-role os-image`.
- Historically tested in the retired `evaluation/tests/test_framework.py::QemuBootTests`
  (test file removed; preserved outside Git); migrated tests are pending.
- **Separate actual-payload smoke modes** (retired `blood_smoke.py`, CLI
  `blood-smoke`; not active commands):
  1. historical legacy-v1 **artifact-only** QEMU tests (default/`--artifact-only`)
     use pinned preserved artifacts from `historical/legacy-v1-manifest.json`
     (positive/negative/skip/raw) with exact `isa-debug-exit` exits 85/83/1/1 and
     timeout/failure/pin classification; no Blood compiler/current-source rebuild;
     missing/tampered artifacts fail closed without current-code substitution.
  2. explicit fail-closed **`--current-source-check`** copies current
     `boot/kernel`, `boot/tests/negative`, `toolchain/boot_emit`, builds/emits and
     tests with pinned compiler in isolated scratch/cache, reports exact
     dependencies and current failure, never substitutes historical artifacts or
     legacy emitter, and never skips. Both label `blood-payload-smoke-not-os` with
     no serial/O-S claim. Tested in `BloodPayloadSmokeTests`.

Still required before real BloodOS/T3OS/Ubuntu OS-image evaluation:

- Implement the evaluation harness in Blood (or an approved non-Python
  implementation) and wire a `vm` workload adapter that boots a configured real
  image with the QEMU evidence contract, waits for real guest OS readiness
  (systemd/init/userspace), mounts the migrated evaluation harness read-only plus a
  9p/virtio share (only planned files, never host root/credentials/hidden
  verifiers), runs the same plan inside the guest, copies results back, and shuts
  the VM down. Map guest hardware profile from inside the guest so comparisons use
  guest facts; keep the fixture evidence path separate from `target-os-boot`.
- Add an `ssh` adapter for pre-booted remote targets with the same commands and
  explicit boot timestamp evidence supplied by the target operator.
- Have the migrated campaign runner dispatch target-specific execution to the
  adapter instead of the historical local-only `InstanceExecutor`, while keeping
  result schema, labels, holdout, hidden verifier, and comparison rules unchanged.

## Current unavailable target entries

- `bloodos-vm`: BloodOS full Ubuntu-equivalent OS image — **not measured**
- `ubuntu-t3os-vm`: Ubuntu T3OS reference — **not measured**
- `ubuntu-vm`: Ubuntu reference — **not measured**
- `other-vm`: other candidate image — **not measured**

Each is marked deferred in `config/targets.json` with explicit required
activation evidence; the historical probe and every report listed them as
unavailable. Active probe/report execution is pending the Blood harness migration.
