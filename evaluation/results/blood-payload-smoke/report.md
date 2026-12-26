# Blood Payload Smoke-Test Evidence Report

- Run ID: `blood-smoke-20261226T084832Z-b9373a`
- Status: **blood_smoke_pass**
- Failure reason: `None`
- Evidence scope: **blood-payload-smoke-not-os**
- Labels: is_blood_payload_smoke=True; is_evaluation_boot_fixture=False; serial_readiness_verified=False; os_boot_measured=False; os_image_booted=False; host_process_baseline=False
- Interpretation: Actual Blood-emitted multiboot ELF payload smoke test: QEMU -kernel runs compiled Blood main returning 42 -> exact exit 85. Separate from the evaluation boot fixture, serial readiness, and any OS/kernel/userland boot or equivalence claim.

## Hash pins and layout

- Expected image SHA-256 `7d0b929708452763a9633f75fe48029721627c29780ed18889991143b698453c`; observed `7d0b929708452763a9633f75fe48029721627c29780ed18889991143b698453c`; match **True**
- Expected payload SHA-256 `56c97a2eaeb48b2d3e894275c538a9907d215165ef52a03d75ed7e532c8a18ea`; observed `56c97a2eaeb48b2d3e894275c538a9907d215165ef52a03d75ed7e532c8a18ea`; match **True**
- Resolved layout: boot/out; path `/home/srijan/development/bloodos/boot/out/boot-image.elf`
- Version mismatch present: **True**; notes: ['toolchain/boot_emit/main.blood now references BLOOD_DEV_STANDALONE=freestanding while boot/test.sh still sets BLOOD_DEV_STANDALONE=1', 'isolated current-source emitter cannot emit the legacy-era payload built from current boot/kernel (boot.emit: payload startup tail contains a non-freestanding or syscall path)', 'pinned prebuilt legacy-v1 emitter artifact used for negative controls because isolated current-source emitter rebuild/emit did not match legacy payload contract (emitter sha256 matches verification/boot/REPORT.md)']
- Layout variants: `[{"exists": true, "layout": "primary", "path": "boot/out/boot-image.elf", "sha256": "7d0b929708452763a9633f75fe48029721627c29780ed18889991143b698453c", "sha256_matches_pin": true}, {"exists": true, "layout": "legacy-v1", "path": "boot/out/legacy-v1/boot-image.elf", "sha256": "7d0b929708452763a9633f75fe48029721627c29780ed18889991143b698453c", "sha256_matches_pin": true}]`

## Positive control (actual Blood multiboot payload)

- Status **pass**; failure_reason `None`; expected exit **85**; observed exit **85**; exact match **True**; timed_out **False**
- QEMU launched True; wall 0.083036s; sandbox mode `bwrap`; mount policy `minimal-root-v2`; port `0x501`; serial `none`

## Negative and classification controls

- `negative_blood_payload_41` status **pass**; expected_exit=83; observed_exit=83; exit_match=True; timed_out=False; failure_reason=None
- `skip_call_control` status **pass**; expected_exit=1; observed_exit=1; exit_match=True; timed_out=False; failure_reason=None
- `raw_elf64_payload_rejected` status **pass**; expected_exit=1; observed_exit=1; exit_match=True; timed_out=False; failure_reason=None
- `emitter_invalid_short` status **pass**; expected_exit=1; observed_exit=1; exit_match=True; timed_out=False; failure_reason=None
- `emitter_invalid_long_nonelf` status **pass**; expected_exit=1; observed_exit=1; exit_match=True; timed_out=False; failure_reason=None
- `classification_timeout_control` status **timeout** classification_control=True control_pass=True; expected_exit=None; observed_exit=-9; exit_match=None; timed_out=True; failure_reason=None
- `classification_exit_mismatch_control` status **failure** classification_control=True control_pass=True; expected_exit=85; observed_exit=1; exit_match=False; timed_out=False; failure_reason=None
- `classification_hash_pin_mismatch_control` status **failure** classification_control=True control_pass=True; expected_exit=85; observed_exit=None; exit_match=None; timed_out=False; failure_reason=None

## Isolated scratch rebuild

- Performed: True scope=isolated_scratch_host_build_not_sandboxed build_status=pass version_match=True isolated_cache_used=True cache_mode=0o700 scratch_cleanup={'path': '/home/srijan/.cache/tmp/opencode/bloodos-eval/blood-smoke-20261226T084832Z-b9373a/rebuild', 'removed': True, 'error': None}
- Blood compiler `/home/srijan/.cache/tmp/opencode/bloodos-toolchain/v0.0.23/blood` sha256 `94a976eface5c6d2aa6e47ecc67791e0efbd041c6cc01b56c430428855e3d654` version ['blood 0.0.23 (#304e45c1, store vintage #ce5d0f30)']
- Rebuilt image sha `7d0b929708452763a9633f75fe48029721627c29780ed18889991143b698453c`; rebuilt payload sha `56c97a2eaeb48b2d3e894275c538a9907d215165ef52a03d75ed7e532c8a18ea`; emitter sha `9e3aaf5af047274deddb9ac234374c2e94f2c7213648048774a967b6b8b61105`; deterministic positive emit True
  - `blood_check_kernel` rc=0 timed_out=False wall=0.286061s
  - `build_kernel_payload` rc=0 timed_out=False wall=0.679611s
  - `blood_check_negative` rc=0 timed_out=False wall=0.214215s
  - `build_negative_payload` rc=0 timed_out=False wall=0.744639s
  - `blood_check_emitter_current` rc=0 timed_out=False wall=0.288623s
  - `build_boot_emit_current` rc=0 timed_out=False wall=0.520205s
  - `emit_positive_current_source_probe` rc=1 timed_out=False wall=0.00092s
  - `emit_positive` rc=0 timed_out=False wall=0.004568s
  - `emit_positive_again` rc=0 timed_out=False wall=0.003616s
  - `emit_negative` rc=0 timed_out=False wall=0.003706s
  - `emit_skip_call` rc=0 timed_out=False wall=0.003879s
  - `emitter_invalid_short` rc=1 timed_out=False wall=0.001051s
  - `emitter_invalid_long_nonelf` rc=1 timed_out=False wall=0.000836s

## Artifacts and hashes

- `artifacts/classification_exit_mismatch_control.stderr.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/classification_exit_mismatch_control.stdout.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/classification_timeout_control.stderr.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/classification_timeout_control.stdout.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/input-boot-image.elf` sha256 `7d0b929708452763a9633f75fe48029721627c29780ed18889991143b698453c` bytes 29497
- `artifacts/input-kernel-payload.elf` sha256 `56c97a2eaeb48b2d3e894275c538a9907d215165ef52a03d75ed7e532c8a18ea` bytes 5272
- `artifacts/negative_blood_payload_41.stderr.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/negative_blood_payload_41.stdout.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/positive_blood_payload.stderr.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/positive_blood_payload.stdout.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/raw_elf64_payload_rejected.stderr.log` sha256 `10494bc18cef945e544d1f19eecddaa563b963037fa6cf2df4852d3c4d49c1f2` bytes 75
- `artifacts/raw_elf64_payload_rejected.stdout.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/rebuild-blood_check_emitter_current.log` sha256 `6df7c4d4ff013dba756ec601a2aac50f7db529170292416bc0225f84d008ad90` bytes 10
- `artifacts/rebuild-blood_check_kernel.log` sha256 `6df7c4d4ff013dba756ec601a2aac50f7db529170292416bc0225f84d008ad90` bytes 10
- `artifacts/rebuild-blood_check_negative.log` sha256 `6df7c4d4ff013dba756ec601a2aac50f7db529170292416bc0225f84d008ad90` bytes 10
- `artifacts/rebuild-build_boot_emit_current.log` sha256 `d303cf22d24d983753e6b0d01e583fc0f098259265f6e6ca762a55d99609e744` bytes 141
- `artifacts/rebuild-build_kernel_payload.log` sha256 `6132fa239b384c6e4f6ae57046f5149fe8cc3e8d40e8d9ce1e00e57f7fff86ba` bytes 144
- `artifacts/rebuild-build_negative_payload.log` sha256 `df445e21982184d29b47bc03c058ba0beffdd50c44c7ba438bce767260166645` bytes 148
- `artifacts/rebuild-emit_negative.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/rebuild-emit_positive.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/rebuild-emit_positive_again.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/rebuild-emit_positive_current_source_probe.log` sha256 `4b2599ed00ffee4be965f4adc34ae013553dd05dd9f99637fb7ddf5221ed0703` bytes 76
- `artifacts/rebuild-emit_skip_call.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/rebuild-emitter_invalid_long_nonelf.log` sha256 `30a392e71a0bac5f2c446790283a040a58d8b254cb9757b445cd2ead5427881d` bytes 30
- `artifacts/rebuild-emitter_invalid_short.log` sha256 `6e3923a0f6d13d9eb435924c474c915a37eb90196a1407809052510da1eff148` bytes 51
- `artifacts/rebuilt-boot-image.elf` sha256 `7d0b929708452763a9633f75fe48029721627c29780ed18889991143b698453c` bytes 29497
- `artifacts/rebuilt-kernel-payload.elf` sha256 `56c97a2eaeb48b2d3e894275c538a9907d215165ef52a03d75ed7e532c8a18ea` bytes 5272
- `artifacts/rebuilt-negative-image.elf` sha256 `b5f88e96cacd6c476a3152353081d7c3ee0d2a6b5d0814f6efb62ff8418ed5f3` bytes 29545
- `artifacts/rebuilt-skip-call-image.elf` sha256 `8c8182f9991459894e3f09bb246b4a11431bc1c2552fbfb176063b972f765f69` bytes 29497
- `artifacts/skip_call_control.stderr.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/skip_call_control.stdout.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0

## Temporary tooling removal

- Tracked paths 1; outside-repo scratch 1; removed verified **True**; leftovers []; external tooling []
- Shared Blood cache untouched by env: True; ledger `removal_ledger.json`.

## Reproducibility

- deterministic_inputs_sha256: `98e3919ce596686a4b973d1ad07492d230dc347de206e2a962b5be81a44916bc`
- qemu_version: `QEMU emulator version 10.2.1 (Debian 1:10.2.1+ds-1ubuntu3.4)`
- qemu_args_template: `['qemu-system-x86_64', '-accel', 'tcg', '-machine', 'pc', '-cpu', 'qemu64', '-m', '64M', '-smp', '1', '-nodefaults', '-display', 'none', '-vga', 'none', '-monitor', 'none', '-nic', 'none', '-no-reboot', '-serial', 'none', '-device', 'isa-debug-exit,iobase=0x501,iosize=0x04', '-kernel', '/tmp/work/boot-image.elf']`
- blood_compiler_path: `/home/srijan/.cache/tmp/opencode/bloodos-toolchain/v0.0.23/blood`
- blood_compiler_sha256: `94a976eface5c6d2aa6e47ecc67791e0efbd041c6cc01b56c430428855e3d654`
- blood_compiler_version: `['blood 0.0.23 (#304e45c1, store vintage #ce5d0f30)']`
- isolated_rebuild_command_contract: `blood check/build in copied boot/kernel, boot/tests/negative, toolchain/boot_emit; isolated BLOOD_CACHE_DIR mode 0700; no shared cache; scratch removed`
- checked_in_artifact_hashes: `{'boot_image': '7d0b929708452763a9633f75fe48029721627c29780ed18889991143b698453c', 'kernel_payload': '56c97a2eaeb48b2d3e894275c538a9907d215165ef52a03d75ed7e532c8a18ea'}`
- qemu_observation_contract: `QEMU -kernel isa-debug-exit port 0x501; positive expected exit 85; negative controls expected exits 83, 1, 1`

## Gaps / non-claims

- Blood payload smoke only: proves the actual Blood-emitted multiboot image enters QEMU, runs compiled Blood main returning 42, and exits exactly 85; it does not prove a BloodOS kernel/OS/userland/scheduler/syscall ABI/driver/filesystem/init/display/serial boot.
- Strictly separate from the evaluation boot-sector fixture (nonce/checksum), serial readiness, and OS-boot claims; no serial output is produced or verified here.
- QEMU-specific isa-debug-exit port 0x501 and QEMU 10.2.1 multiboot loader; TCG only, no KVM/hardware/non-QEMU claim.
- Payload retains unreachable Linux syscall machine code (startup exit_group and compiler trap helper) and the candidate boot bridge uses a RWX 1 GiB identity map with no IDT, per verification/boot/REPORT.md; this smoke test does not remediate those risks.
- Isolated scratch rebuild controls execute the pinned host Blood compiler and host LLVM/LLD temp-deps as host processes (not sandboxed); only QEMU smoke runs are sandboxed.
- No OS equivalence, independence, security, or release-criteria claim; see coordination/release-criteria.json.
