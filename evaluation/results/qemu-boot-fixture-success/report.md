# QEMU Boot Evidence Report

- Run ID: `qemu-boot-20261226T082906Z-230c7e`
- Status: **boot_pass**
- Evidence scope: **qemu-boot-fixture-not-os**
- Guest is fixture: **True**; fixture booted: **True**; OS boot measured: **False**; OS image booted: **False**
- Interpretation: QEMU-booted deterministic evaluation fixture only (not BloodOS/T3OS/Ubuntu OS image; not a guest OS result).
- Failure reason: `None`; timed out: **False**; readiness verified: **True**

## Boot timing

- start UTC: `2026-12-26T08:29:06Z`; ready UTC: `2026-12-26T08:29:06Z`
- boot seconds (live ready): None; upper bound: 0.105786; process wall: 0.105786
- ready after process exit: True — fixture guest exits immediately after serial output; if live marker polling missed before exit, upper bound equals process wall time

## Guest-specific readiness

- kind: `fixture_nonce_and_guest_computed_checksum`
- expected_nonce: `90bea59a3fd4d674`
- observed_nonce: `90bea59a3fd4d674`
- expected_checksum: `96`
- observed_checksum: `96`
- expected_ready_line: `BLOODOS_GUEST_READY nonce=90bea59a3fd4d674 sum=96`
- observed_ready_line: `BLOODOS_GUEST_READY nonce=90bea59a3fd4d674 sum=96`
- guest_exit_code_expected_qemu_rc: `1`
- guest_exit_code_observed_qemu_rc: `1`
- serial_ready_timestamp_live: `False`
- ready_observed: `True`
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
- host_limits: `{'timeout_s': 3.0, 'rlimit_cpu_s': 5, 'rlimit_fsize_mb': 32, 'rlimit_as_mb': 2048, 'rlimit_nofile': 256, 'rlimit_core': 0, 'artifact_max_image_mb': 64}`
- process: `{'qemu_returncode': 1, 'timed_out': False, 'wall_s': 0.105786, 'user_s': 0.0, 'sys_s': 0.003396, 'maxrss_kb': 17484, 'inblock': 0, 'oublock': 0}`

## Artifacts and hashes

- `artifacts/boot-fixture.img` sha256 `93769793bd73ecd29eca198b133f2d6c9917b3221227372124f50a5a6f5a29a7` bytes 65536 role `boot_fixture_image`
- `artifacts/serial.log` sha256 `29e81599ec2c5e27b8c866fcc39bc1d913b1557d7a6d8659bdf8b0ce5d7dffd0` bytes 51 role `guest_serial_output`
- `artifacts/qemu.stdout.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0 role `qemu_stdout`
- `artifacts/qemu.stderr.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0 role `qemu_stderr`
- `artifacts/qemu-args.json` sha256 `a965d87db2506a87bf84e995b5045c1f378bc9d09c6f68eda53a1137e44b84ca` bytes 2774 role `qemu_arguments`
- guest input: `{"fixture_version": "bloodos-qemu-boot-fixture-v1", "image_bytes": 65536, "image_sha256": "93769793bd73ecd29eca198b133f2d6c9917b3221227372124f50a5a6f5a29a7", "mode": "success", "role": "evaluation_boot_fixture", "seed": "20261226", "sha256_matches_artifact": true}`

## Reproducibility

- fixture_builder_version: `bloodos-qemu-boot-fixture-v1`
- fixture_mode: `success`
- seed: `20261226`
- nonce: `90bea59a3fd4d674`
- deterministic_inputs_sha256: `b5dfcce383ffe28162c8a4aa8460094c3f6b424994bce2362c82e56e3cac77b8`
- qemu_version: `QEMU emulator version 10.2.1 (Debian 1:10.2.1+ds-1ubuntu3.4)`
- qemu_args_template: `['qemu-system-x86_64', '-accel', 'tcg', '-machine', 'pc', '-cpu', 'qemu64', '-m', '32M', '-smp', '1', '-nodefaults', '-display', 'none', '-vga', 'none', '-monitor', 'none', '-nic', 'none', '-no-reboot', '-serial', 'file:/tmp/work/serial.log', '-device', 'isa-debug-exit,iobase=0xf4,iosize=0x04', '-drive', 'file=/tmp/work/fixture.img,format=raw,if=floppy,readonly=on', '-boot', 'order=a,menu=off']`
- input_image_sha256: `93769793bd73ecd29eca198b133f2d6c9917b3221227372124f50a5a6f5a29a7`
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
