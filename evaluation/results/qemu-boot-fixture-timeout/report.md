# QEMU Boot Evidence Report

- Run ID: `qemu-boot-20261226T082906Z-74f7fb`
- Status: **boot_timeout**
- Evidence scope: **qemu-boot-fixture-not-os**
- Guest is fixture: **True**; fixture booted: **False**; OS boot measured: **False**; OS image booted: **False**
- Interpretation: QEMU-booted deterministic evaluation fixture only (not BloodOS/T3OS/Ubuntu OS image; not a guest OS result).
- Failure reason: `timeout_before_readiness`; timed out: **True**; readiness verified: **False**

## Boot timing

- start UTC: `2026-12-26T08:29:06Z`; ready UTC: `None`
- boot seconds (live ready): None; upper bound: None; process wall: 0.51543
- ready after process exit: False — fixture guest exits immediately after serial output; if live marker polling missed before exit, upper bound equals process wall time

## Guest-specific readiness

- kind: `fixture_nonce_and_guest_computed_checksum`
- expected_nonce: `90bea59a3fd4d674`
- observed_nonce: `None`
- expected_checksum: `96`
- observed_checksum: `None`
- expected_ready_line: `BLOODOS_GUEST_READY nonce=90bea59a3fd4d674 sum=96`
- observed_ready_line: `None`
- guest_exit_code_expected_qemu_rc: `1`
- guest_exit_code_observed_qemu_rc: `-9`
- serial_ready_timestamp_live: `False`
- ready_observed: `False`
- guest_reported_failure_marker: `False`
- failed_checks: `[]`

## Resource limits and isolation

- sandbox_mode: `bwrap`
- sandbox_mount_policy: `minimal-root-v2`
- guest_memory_mb: `32`
- guest_vcpus: `1`
- guest_cpu_model: `qemu64`
- guest_accel: `tcg`
- qemu_network: `-nic none`
- qemu_nodefaults: `True`
- drive_mode: `readonly`
- host_limits: `{'timeout_s': 0.5, 'rlimit_cpu_s': 2, 'rlimit_fsize_mb': 32, 'rlimit_as_mb': 2048, 'rlimit_nofile': 256, 'rlimit_core': 0, 'artifact_max_image_mb': 64}`
- process: `{'qemu_returncode': -9, 'timed_out': True, 'wall_s': 0.51543, 'user_s': 0.001162, 'sys_s': 0.002325, 'maxrss_kb': 17700, 'inblock': 0, 'oublock': 0}`

## Artifacts and hashes

- `artifacts/boot-fixture.img` sha256 `7ceb30783863cf99b6a49d223f67c06418c630e8bf90163cb021b438a8c1f9b8` bytes 65536 role `boot_fixture_image`
- `artifacts/serial.log` sha256 `7e15f4a47d0006d81e33c54adbd9da763aff614cbb3808c8cf5ac2ad458ac01f` bytes 23 role `guest_serial_output`
- `artifacts/qemu.stdout.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0 role `qemu_stdout`
- `artifacts/qemu.stderr.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0 role `qemu_stderr`
- `artifacts/qemu-args.json` sha256 `2cb2f48cbf34c59250095890f653098606c78b71e1ea3c95a1eacfb8ddc4b295` bytes 2774 role `qemu_arguments`
- guest input: `{"fixture_version": "bloodos-qemu-boot-fixture-v1", "image_bytes": 65536, "image_sha256": "7ceb30783863cf99b6a49d223f67c06418c630e8bf90163cb021b438a8c1f9b8", "mode": "timeout", "role": "evaluation_boot_fixture", "seed": "20261226", "sha256_matches_artifact": true}`

## Reproducibility

- fixture_builder_version: `bloodos-qemu-boot-fixture-v1`
- fixture_mode: `timeout`
- seed: `20261226`
- nonce: `90bea59a3fd4d674`
- deterministic_inputs_sha256: `c0422cc81e505fb0e9f6f00144d8328dfde77860d15e9de15323ac78a129b6e4`
- qemu_version: `QEMU emulator version 10.2.1 (Debian 1:10.2.1+ds-1ubuntu3.4)`
- qemu_args_template: `['qemu-system-x86_64', '-accel', 'tcg', '-machine', 'pc', '-cpu', 'qemu64', '-m', '32M', '-smp', '1', '-nodefaults', '-display', 'none', '-vga', 'none', '-monitor', 'none', '-nic', 'none', '-no-reboot', '-serial', 'file:/tmp/work/serial.log', '-device', 'isa-debug-exit,iobase=0xf4,iosize=0x04', '-drive', 'file=/tmp/work/fixture.img,format=raw,if=floppy,readonly=on', '-boot', 'order=a,menu=off']`
- input_image_sha256: `7ceb30783863cf99b6a49d223f67c06418c630e8bf90163cb021b438a8c1f9b8`
- qemu_boot_evidence_version: `1`
- guest_readiness_source: `guest-executed boot sector serial nonce+checksum + isa-debug-exit success code`
- host_echo_serial: `False`

## Temporary tooling removal

- tracked paths: 1; outside-repo scratch: 1; removed verified: True; leftovers: []; external tooling: []

## Gaps / non-claims

- Fixture boot validates QEMU boot evidence plumbing only; it is not a BloodOS/T3OS/Ubuntu OS image and cannot be used as guest-OS evidence.
- Fixture uses TCG, 1 vCPU, 32-bit real-mode boot sector; it does not test kernel/init/userspace/systemd/network/package boot.
- Configured OS image boot requires an external image and operator-supplied guest serial marker; no OS image is bundled or has been measured here.
- Boot timing for the fixture may be an upper bound (process wall time) because the guest exits immediately after serial output.
