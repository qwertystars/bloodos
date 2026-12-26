# Current Blood Source v3 Tracked-Source Integration Evaluation (fail-closed, heavy-gated)

- Run ID: `blood-current-source-v3-20261226T165354Z-7f37ed`
- Status: **current_source_v3_pass**; failure_closed: **False**; skipped: **False**
- Failure reason: `None`
- Scope: `current-source-v3-tracked-integration-check-not-os-or-v2-proof`
- Source origin: `tracked_v3_source` (tracked v3; v2 archived source excluded)
- Interpretation: Explicit distinct v3 tracked-source evaluation in a verified heavy-job scope: tracked pinned v3 closure + copied boot/test.sh, exact 88 controls, independent QEMU/synthetic probes/process/early-map checks, signal-safe negative-status classification, no v2/legacy substitution.
- Heavy gate verified: **True**; nested scope launched: **False**; signal-safe process controls: **True**

## Heavy gate / scope contract

- verified=True; expected_scope=`bloodos-heavy-<uid>.scope`; cgroup=`<caller-cgroup-scope>`; limits=`{'memory.max': '4294967296', 'memory.high': '3221225472', 'memory.swap.max': '0', 'pids.max': '256', 'cgroup_dir': '<cgroup-dir>'}`

## Dependencies and pins

- heavy gate: verified already-inside bloodos-heavy-<uid>.scope; no nested scope launched
- tracked v3 source closure pin: e7ba82c1daf2abffce2e0919d3ffc535c023033926035abc2673bcd81069e1b4
- warm provisioned toolchain required: <repo>/.bloodos/toolchains/bloodos-toolchain/freestanding-toolchain/c2db3cd77746466d-18d244b5a0ae0c4c
- qemu-system-x86_64: QEMU emulator version 10.2.1 (Debian 1:10.2.1+ds-1ubuntu3.4)
- python3 stdlib evaluation runner
- tracked v3 source closure copied to isolated scratch: boot/kernel, boot/tests/negative, boot/tests/overflow, boot/tests/hardening, boot/hardening-fixtures, boot/hardening-specs, toolchain/boot_emit, toolchain/patches, toolchain/scripts, components/memory, boot/test.sh, boot/expected-sha256sums.v3, boot/MEMORY-HANDOFF.md, boot/README.md, boot/V3-INTEGRATION-HANDOFF.md, toolchain/README.md, toolchain/PROVENANCE.md
- expected_v3_pins: `{'boot_image_sha256': 'bd5be4d7888dc06d13a9ee994e9e6b7d8874f5bdc48e47e38d82fcaf73190988', 'kernel_payload_sha256': '67550f54014bd9b912189f5d5e02e71f7fc4b770f88b7f0af40bbd8917ba99a6', 'expected_sha256sums_sha256': '321f39c9804e4aa9f41e1f9ce32a5cfac2c793468242b38b2f8d936f58355790', 'boot_test_sh_sha256': '70dcd9f53b467179e51875d44bc136769932f2a6c51dd41d316bbdec67bf6f6e', 'memory_source_sha256': '8ec4dc1f604be66ed940e603aa453ed261751b9b42adafbef9d2ed28fc96e125', 'patch_sha256': 'c2db3cd77746466da1dc0cbc3ac61bc13a0b77f99e3a80c8f4c6eb1a73c3e8e0', 'provision_script_sha256': '899e469592d2f2765794480f9f37fe8f06829635b87a8375a21447ec0c61b3d1', 'source_closure_tree_sha256': 'e7ba82c1daf2abffce2e0919d3ffc535c023033926035abc2673bcd81069e1b4', 'expected_check_count': 88, 'expected_early_map_cases': 15, 'expected_probe_count': 30}`
- excluded_v2_and_legacy_pins: `{'v2_boot_image_sha256': '809ddf3f7e2dc13acb41e4512986f200c2268050e7662275bcabab2345994340', 'v2_kernel_payload_sha256': 'fa6144fd4a1ea88d5c0f8ccfc8e589a21ccce31b76d389273c83f5d0dc04dc5a', 'legacy_v1_boot_image_sha256': '7d0b929708452763a9633f75fe48029721627c29780ed18889991143b698453c', 'legacy_v1_kernel_payload_sha256': '56c97a2eaeb48b2d3e894275c538a9907d215165ef52a03d75ed7e532c8a18ea'}`
- warm toolchain valid=True copied=True compiler_sha256=`5b1a8e55c8954fa9ff90a10a3bd6ab758d785235d8f31c34a4ea1b9e2cc98749` std_store_sha256=`d61d7221ffbdcd7d137019899f48aa71cc6eff8559faaeb5b0adb3a71d9216dc`
- external readonly inputs all_verified=True unchanged_after_run=True
- source_origin=`tracked_v3_source` tracked_used=True archived_v2_used=False copied=True files=42 tree_sha256=`e7ba82c1daf2abffce2e0919d3ffc535c023033926035abc2673bcd81069e1b4` tracked_closure_pin=True source_unchanged=True
- pins: boot_test=True expected_v3=True memory_mirror=True patch=True provision=True

## Isolated copied v3 boot/test.sh run

- rc=0 timed_out=False wall=40.032162s log=`artifacts/v3-isolated-boot-test.log` sha256=`7af4c37f4f52c61f9141ceaf72689646ad928f0cd508d405e3e1b3b1ceededc7`
- child_workspace_root=`<repo>/.bloodos/work/evaluation/blood-current-source-v3-20261226T165354Z-7f37ed/repo` child_boot_work=`<repo>/.bloodos/work/evaluation/blood-current-source-v3-20261226T165354Z-7f37ed/repo/.bloodos/tmp/boot-work` serial_env=`{'MAKEFLAGS': '-j1', 'MFLAGS': '-j1', 'CMAKE_BUILD_PARALLEL_LEVEL': '1', 'CARGO_BUILD_JOBS': '1', 'GOMAXPROCS': '1', 'BLOODOS_BUILD_JOBS': '1', 'BLOODOS_HEAVY_SERIAL': '1'}`
- parsed: passed=88/88 failed=0 exact_count=True all_controls=True qemu_pass=True markers_pass=True probes_pass=True
  - positive_memory_64M: expected=85 observed=85 pass=True line=`PASS positive memory-handoff QEMU boot (-m 64M) (exit 85)`
  - positive_memory_96M: expected=85 observed=85 pass=True line=`PASS positive memory-handoff QEMU boot (-m 96M) (exit 85)`
  - positive_memory_128M: expected=85 observed=85 pass=True line=`PASS positive memory-handoff QEMU boot (-m 128M) (exit 85)`
  - negative_blood_41: expected=83 observed=83 pass=True line=`PASS negative Blood payload QEMU boot (exit 83)`
  - overflow_trap: expected=3 observed=3 pass=True line=`PASS overflow trap IDT handler QEMU boot (integer_overflow=1 -> exit 3) (exit 3)`
  - skip_call: expected=1 observed=1 pass=True line=`PASS skip-call control QEMU boot (exit 1)`
  - hang_timeout: expected=None observed=None pass=True line=`PASS emitter --hang control bounded timeout (timeout)`
  - raw_elf64_reject: expected=1 observed=1 pass=True line=`PASS QEMU rejects raw ELF64 payload (exit 1)`
  - probe FAULT-DF: expected=147 observed=147 pass=True
  - probe FAULT-EXC-GUARD: expected=135 observed=135 pass=True
  - probe FAULT-GP: expected=145 observed=145 pass=True
  - probe FAULT-NP: expected=141 observed=141 pass=True
  - probe FAULT-PF-EXEC: expected=133 observed=133 pass=True
  - probe FAULT-PF-NOTPRESENT: expected=129 observed=129 pass=True
  - probe FAULT-PF-WRITE: expected=131 observed=131 pass=True
  - probe FAULT-RESERVED-PTE: expected=137 observed=137 pass=True
  - probe FAULT-STACK-OVERFLOW: expected=135 observed=135 pass=True
  - probe FAULT-UD-UNEXPECTED: expected=255 observed=255 pass=True
  - probe WX-ALLOWED-SMOKE: expected=97 observed=97 pass=True
  - probe WX-BITMAP-EXEC: expected=133 observed=133 pass=True
  - probe WX-BOOT-WRITE: expected=131 observed=131 pass=True
  - probe WX-EXCSTACK-EXEC: expected=133 observed=133 pass=True
  - probe WX-GDT-EXEC: expected=133 observed=133 pass=True
  - probe WX-GUARD-EXC-READ: expected=135 observed=135 pass=True
  - probe WX-GUARD-NORMAL-READ: expected=135 observed=135 pass=True
  - probe WX-HANDOFF-EXEC: expected=133 observed=133 pass=True
  - probe WX-HIGH-DATA-EXEC: expected=133 observed=133 pass=True
  - probe WX-IDT-EXEC: expected=133 observed=133 pass=True
  - probe WX-IDT-WRITE: expected=131 observed=131 pass=True
  - probe WX-LOW-EXEC: expected=133 observed=133 pass=True
  - probe WX-LOW-WRITE: expected=131 observed=131 pass=True
  - probe WX-PAYLOAD-HOLE-READ: expected=129 observed=129 pass=True
  - probe WX-PT-EXEC: expected=133 observed=133 pass=True
  - probe WX-RODATA-EXEC: expected=133 observed=133 pass=True
  - probe WX-RODATA-WRITE: expected=131 observed=131 pass=True
  - probe WX-STACK-EXEC: expected=133 observed=133 pass=True
  - probe WX-STACK-WRITE: expected=97 observed=97 pass=True
  - probe WX-TEXT-WRITE: expected=131 observed=131 pass=True

## Independent sandboxed QEMU + synthetic probe controls

- `v3_independent_positive_64M` status=pass expected_exit=85 observed_exit=85 timed_out=False control_pass=None failure_reason=None
- `v3_independent_positive_96M` status=pass expected_exit=85 observed_exit=85 timed_out=False control_pass=None failure_reason=None
- `v3_independent_positive_128M` status=pass expected_exit=85 observed_exit=85 timed_out=False control_pass=None failure_reason=None
- `v3_independent_negative_41` status=pass expected_exit=83 observed_exit=83 timed_out=False control_pass=None failure_reason=None
- `v3_independent_overflow_trap` status=pass expected_exit=3 observed_exit=3 timed_out=False control_pass=None failure_reason=None
- `v3_independent_skip_call` status=pass expected_exit=1 observed_exit=1 timed_out=False control_pass=None failure_reason=None
- `v3_independent_hang_timeout` status=timeout expected_exit=None observed_exit=-9 timed_out=True control_pass=True failure_reason=None
- `v3_independent_probe_FAULT-DF` status=pass expected_exit=147 observed_exit=147 timed_out=False control_pass=None failure_reason=None
- `v3_independent_probe_FAULT-EXC-GUARD` status=pass expected_exit=135 observed_exit=135 timed_out=False control_pass=None failure_reason=None
- `v3_independent_probe_FAULT-GP` status=pass expected_exit=145 observed_exit=145 timed_out=False control_pass=None failure_reason=None
- `v3_independent_probe_FAULT-NP` status=pass expected_exit=141 observed_exit=141 timed_out=False control_pass=None failure_reason=None
- `v3_independent_probe_FAULT-PF-EXEC` status=pass expected_exit=133 observed_exit=133 timed_out=False control_pass=None failure_reason=None
- `v3_independent_probe_FAULT-PF-NOTPRESENT` status=pass expected_exit=129 observed_exit=129 timed_out=False control_pass=None failure_reason=None
- `v3_independent_probe_FAULT-PF-WRITE` status=pass expected_exit=131 observed_exit=131 timed_out=False control_pass=None failure_reason=None
- `v3_independent_probe_FAULT-RESERVED-PTE` status=pass expected_exit=137 observed_exit=137 timed_out=False control_pass=None failure_reason=None
- `v3_independent_probe_FAULT-STACK-OVERFLOW` status=pass expected_exit=135 observed_exit=135 timed_out=False control_pass=None failure_reason=None
- `v3_independent_probe_FAULT-UD-UNEXPECTED` status=pass expected_exit=255 observed_exit=255 timed_out=False control_pass=None failure_reason=None
- `v3_independent_probe_WX-ALLOWED-SMOKE` status=pass expected_exit=97 observed_exit=97 timed_out=False control_pass=None failure_reason=None
- `v3_independent_probe_WX-BITMAP-EXEC` status=pass expected_exit=133 observed_exit=133 timed_out=False control_pass=None failure_reason=None
- `v3_independent_probe_WX-BOOT-WRITE` status=pass expected_exit=131 observed_exit=131 timed_out=False control_pass=None failure_reason=None
- `v3_independent_probe_WX-EXCSTACK-EXEC` status=pass expected_exit=133 observed_exit=133 timed_out=False control_pass=None failure_reason=None
- `v3_independent_probe_WX-GDT-EXEC` status=pass expected_exit=133 observed_exit=133 timed_out=False control_pass=None failure_reason=None
- `v3_independent_probe_WX-GUARD-EXC-READ` status=pass expected_exit=135 observed_exit=135 timed_out=False control_pass=None failure_reason=None
- `v3_independent_probe_WX-GUARD-NORMAL-READ` status=pass expected_exit=135 observed_exit=135 timed_out=False control_pass=None failure_reason=None
- `v3_independent_probe_WX-HANDOFF-EXEC` status=pass expected_exit=133 observed_exit=133 timed_out=False control_pass=None failure_reason=None
- `v3_independent_probe_WX-HIGH-DATA-EXEC` status=pass expected_exit=133 observed_exit=133 timed_out=False control_pass=None failure_reason=None
- `v3_independent_probe_WX-IDT-EXEC` status=pass expected_exit=133 observed_exit=133 timed_out=False control_pass=None failure_reason=None
- `v3_independent_probe_WX-IDT-WRITE` status=pass expected_exit=131 observed_exit=131 timed_out=False control_pass=None failure_reason=None
- `v3_independent_probe_WX-LOW-EXEC` status=pass expected_exit=133 observed_exit=133 timed_out=False control_pass=None failure_reason=None
- `v3_independent_probe_WX-LOW-WRITE` status=pass expected_exit=131 observed_exit=131 timed_out=False control_pass=None failure_reason=None
- `v3_independent_probe_WX-PAYLOAD-HOLE-READ` status=pass expected_exit=129 observed_exit=129 timed_out=False control_pass=None failure_reason=None
- `v3_independent_probe_WX-PT-EXEC` status=pass expected_exit=133 observed_exit=133 timed_out=False control_pass=None failure_reason=None
- `v3_independent_probe_WX-RODATA-EXEC` status=pass expected_exit=133 observed_exit=133 timed_out=False control_pass=None failure_reason=None
- `v3_independent_probe_WX-RODATA-WRITE` status=pass expected_exit=131 observed_exit=131 timed_out=False control_pass=None failure_reason=None
- `v3_independent_probe_WX-STACK-EXEC` status=pass expected_exit=133 observed_exit=133 timed_out=False control_pass=None failure_reason=None
- `v3_independent_probe_WX-STACK-WRITE` status=pass expected_exit=97 observed_exit=97 timed_out=False control_pass=None failure_reason=None
- `v3_independent_probe_WX-TEXT-WRITE` status=pass expected_exit=131 observed_exit=131 timed_out=False control_pass=None failure_reason=None
- `v3_independent_raw_elf64_rejected` status=pass expected_exit=1 observed_exit=1 timed_out=False control_pass=None failure_reason=None

## Signal-safe process controls

- `v3_independent_signal_calibration` status=signaled returncode=-15 signal_number=15 classified_positive_exit=None timed_out=False pass=True failure_reason=None
- `v3_independent_host_negative_41` status=pass returncode=41 signal_number=None classified_positive_exit=41 timed_out=False pass=True failure_reason=None

## Independent offline early-map/fixture controls

- `v3_independent_hardening_fixtures_static` status=pass returncode=0 timed_out=False pass=True scope=offline_static failure_reason=None
- `v3_independent_early_map_offline_reference` status=pass returncode=0 timed_out=False pass=True scope=offline_synthetic_reference_not_booted_guest failure_reason=None
- `v3_independent_qemu_status_regression` status=pass returncode=0 timed_out=False pass=True scope=offline_synthetic_process_status_regression_not_qemu_guest failure_reason=None

## Rebuilt v3 artifacts

- boot_image_sha256=`bd5be4d7888dc06d13a9ee994e9e6b7d8874f5bdc48e47e38d82fcaf73190988` payload_sha256=`67550f54014bd9b912189f5d5e02e71f7fc4b770f88b7f0af40bbd8917ba99a6` matches_v3_pins=True equals_v2_or_legacy=False sums_match=True
- boot image structure valid=True issues=[]
- payload structure valid=True issues=[]

## Artifacts and hashes

- `artifacts/v3-built-SHA256SUMS` sha256 `321f39c9804e4aa9f41e1f9ce32a5cfac2c793468242b38b2f8d936f58355790` bytes 166
- `artifacts/v3-built-boot-image.elf` sha256 `bd5be4d7888dc06d13a9ee994e9e6b7d8874f5bdc48e47e38d82fcaf73190988` bytes 179465
- `artifacts/v3-built-kernel-payload.elf` sha256 `67550f54014bd9b912189f5d5e02e71f7fc4b770f88b7f0af40bbd8917ba99a6` bytes 89704
- `artifacts/v3-input-copy-manifest.json` sha256 `0d16c016fa3eb163be6a65f1b06408c7eed31e3120e7b7c529e42287b8ad3001` bytes 15700
- `artifacts/v3-isolated-boot-test.log` sha256 `7af4c37f4f52c61f9141ceaf72689646ad928f0cd508d405e3e1b3b1ceededc7` bytes 5501
- `artifacts/v3_independent_hang_timeout.stderr.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_hang_timeout.stdout.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_negative_41.stderr.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_negative_41.stdout.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_overflow_trap.stderr.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_overflow_trap.stdout.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_positive_128M.stderr.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_positive_128M.stdout.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_positive_64M.stderr.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_positive_64M.stdout.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_positive_96M.stderr.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_positive_96M.stdout.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_FAULT-DF.stderr.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_FAULT-DF.stdout.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_FAULT-EXC-GUARD.stderr.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_FAULT-EXC-GUARD.stdout.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_FAULT-GP.stderr.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_FAULT-GP.stdout.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_FAULT-NP.stderr.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_FAULT-NP.stdout.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_FAULT-PF-EXEC.stderr.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_FAULT-PF-EXEC.stdout.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_FAULT-PF-NOTPRESENT.stderr.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_FAULT-PF-NOTPRESENT.stdout.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_FAULT-PF-WRITE.stderr.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_FAULT-PF-WRITE.stdout.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_FAULT-RESERVED-PTE.stderr.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_FAULT-RESERVED-PTE.stdout.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_FAULT-STACK-OVERFLOW.stderr.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_FAULT-STACK-OVERFLOW.stdout.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_FAULT-UD-UNEXPECTED.stderr.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_FAULT-UD-UNEXPECTED.stdout.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_WX-ALLOWED-SMOKE.stderr.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_WX-ALLOWED-SMOKE.stdout.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_WX-BITMAP-EXEC.stderr.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_WX-BITMAP-EXEC.stdout.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_WX-BOOT-WRITE.stderr.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_WX-BOOT-WRITE.stdout.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_WX-EXCSTACK-EXEC.stderr.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_WX-EXCSTACK-EXEC.stdout.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_WX-GDT-EXEC.stderr.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_WX-GDT-EXEC.stdout.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_WX-GUARD-EXC-READ.stderr.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_WX-GUARD-EXC-READ.stdout.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_WX-GUARD-NORMAL-READ.stderr.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_WX-GUARD-NORMAL-READ.stdout.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_WX-HANDOFF-EXEC.stderr.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_WX-HANDOFF-EXEC.stdout.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_WX-HIGH-DATA-EXEC.stderr.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_WX-HIGH-DATA-EXEC.stdout.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_WX-IDT-EXEC.stderr.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_WX-IDT-EXEC.stdout.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_WX-IDT-WRITE.stderr.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_WX-IDT-WRITE.stdout.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_WX-LOW-EXEC.stderr.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_WX-LOW-EXEC.stdout.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_WX-LOW-WRITE.stderr.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_WX-LOW-WRITE.stdout.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_WX-PAYLOAD-HOLE-READ.stderr.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_WX-PAYLOAD-HOLE-READ.stdout.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_WX-PT-EXEC.stderr.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_WX-PT-EXEC.stdout.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_WX-RODATA-EXEC.stderr.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_WX-RODATA-EXEC.stdout.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_WX-RODATA-WRITE.stderr.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_WX-RODATA-WRITE.stdout.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_WX-STACK-EXEC.stderr.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_WX-STACK-EXEC.stdout.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_WX-STACK-WRITE.stderr.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_WX-STACK-WRITE.stdout.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_WX-TEXT-WRITE.stderr.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_probe_WX-TEXT-WRITE.stdout.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_raw_elf64_rejected.stderr.log` sha256 `10494bc18cef945e544d1f19eecddaa563b963037fa6cf2df4852d3c4d49c1f2` bytes 75
- `artifacts/v3_independent_raw_elf64_rejected.stdout.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_skip_call.stderr.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v3_independent_skip_call.stdout.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0

## Temporary tooling removal

- tracked paths=1 outside_scratch=1 removed=True leftovers=[] external=[]

## Gaps / non-claims / owner handoff

- v3 evaluation checks the tracked v3 candidate source and exact v3 controls; it is not an OS/kernel/userspace boot, fixture, serial-readiness, independent GDB replay, or equivalence claim.
- It never uses v2 archived source, legacy-v1 artifacts, v2/legacy pins as pass criteria, legacy emitter fallback, or historical manifest substitution.
- Heavy builds/tests run only in the verified default heavy_job.py scope after preflight; nested scopes are forbidden and missing/failed gate fails closed.
- Warm provisioned toolchain only; cold provisioning is not attempted by evaluation.
- Independent GDB harness checks from prior boot acceptance evidence are not replayed by this evaluation mode.
- Required owner profile refresh and copy list documented in `evaluation/V3_HANDOFF.md`.
