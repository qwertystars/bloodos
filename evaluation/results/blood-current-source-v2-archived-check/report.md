# Current Blood Source v2 Integration Evaluation (fail-closed, heavy-gated)

- Run ID: `blood-current-source-v2-20261226T165939Z-0883b0`
- Status: **current_source_v2_pass**; failure_closed: **False**; skipped: **False**
- Failure reason: `None`
- Scope: `current-source-v2-integration-check-not-historical-artifact-proof`
- Interpretation: Explicit v2 current-source evaluation in a verified heavy-job scope: warm provisioned toolchain only, isolated copied boot/test.sh and source closure, real QEMU outcomes verified, no legacy-v1 substitution or fallback.
- Heavy gate verified: **True**; nested scope launched: **False**; warm compiler only: **True**

## Heavy gate / scope contract

- verified=True; expected_scope=`bloodos-heavy-<uid>.scope`; cgroup=`<caller-cgroup-scope>`; limits=`{'memory.max': '4294967296', 'memory.high': '3221225472', 'memory.swap.max': '0', 'pids.max': '256', 'cgroup_dir': '<cgroup-dir>'}`

## Dependencies and pins

- heavy gate: verified already-inside bloodos-heavy-<uid>.scope; no nested scope launched
- pinned archived v2 source snapshot: boot/evidence/v2-source/SHA256SUMS (sha256 bc5ec93e59e546adcf2ea72ace4c3cf00b262ef98757e2a07dfc8436468f642e)
- warm provisioned toolchain required: <repo>/.bloodos/toolchains/bloodos-toolchain/freestanding-toolchain/c2db3cd77746466d-18d244b5a0ae0c4c
- qemu-system-x86_64: QEMU emulator version 10.2.1 (Debian 1:10.2.1+ds-1ubuntu3.4)
- python3 stdlib evaluation runner
- archived v2 source closure restored to isolated scratch: boot/kernel, boot/tests/negative, boot/tests/overflow, toolchain/boot_emit, toolchain/patches, toolchain/scripts, components/memory, boot/test.sh, boot/expected-sha256sums, boot/MEMORY-HANDOFF.md, boot/README.md, toolchain/README.md, toolchain/PROVENANCE.md
- expected_v2_pins: `{'boot_image_sha256': '809ddf3f7e2dc13acb41e4512986f200c2268050e7662275bcabab2345994340', 'kernel_payload_sha256': 'fa6144fd4a1ea88d5c0f8ccfc8e589a21ccce31b76d389273c83f5d0dc04dc5a', 'expected_sha256sums_sha256': '101e3b3b046b09c5eaaf6e1911b891bf732d42b42c9c14657efba507c57844f6', 'boot_test_sh_sha256_pin': 'd927192713d1bf6e3f256141415802a8bce38f25ced438003eafed782c296dbd', 'memory_source_sha256': '8ec4dc1f604be66ed940e603aa453ed261751b9b42adafbef9d2ed28fc96e125', 'patch_sha256': 'c2db3cd77746466da1dc0cbc3ac61bc13a0b77f99e3a80c8f4c6eb1a73c3e8e0', 'provisioned_compiler_sha256': '5b1a8e55c8954fa9ff90a10a3bd6ab758d785235d8f31c34a4ea1b9e2cc98749', 'provisioned_std_store_sha256': 'd61d7221ffbdcd7d137019899f48aa71cc6eff8559faaeb5b0adb3a71d9216dc', 'archived_v2_manifest_sha256': 'bc5ec93e59e546adcf2ea72ace4c3cf00b262ef98757e2a07dfc8436468f642e'}`
- legacy_v1_excluded_pins: `{'boot_image_sha256': '7d0b929708452763a9633f75fe48029721627c29780ed18889991143b698453c', 'kernel_payload_sha256': '56c97a2eaeb48b2d3e894275c538a9907d215165ef52a03d75ed7e532c8a18ea', 'legacy_emitter_sha256': '9e3aaf5af047274deddb9ac234374c2e94f2c7213648048774a967b6b8b61105'}`
- warm toolchain valid=True compiled_copied=True compiler_sha256=`5b1a8e55c8954fa9ff90a10a3bd6ab758d785235d8f31c34a4ea1b9e2cc98749` std_store_sha256=`d61d7221ffbdcd7d137019899f48aa71cc6eff8559faaeb5b0adb3a71d9216dc`
- external readonly inputs all_verified=True unchanged_after_run=True
- source_origin=`pinned_archived_v2_snapshot` archived_snapshot_used=True archived_manifest_sha256=`bc5ec93e59e546adcf2ea72ace4c3cf00b262ef98757e2a07dfc8436468f642e` manifest_pin=True archived_files=21 current_tracked_source_used=False
- isolated source copy copied=True files=22 tree_sha256=`8a59a6ff63f30849c3f570d1d67ed7d0347880923bca44ae6d327834f2f6ab0c` memory_mirror=True boot_test_sh_pin=True source_unchanged=True
- v2 checkout-cache compatibility shim: applied=True target=boot/test.sh reason=pinned_compiler_rejects_explicit_BLOOD_CACHE_DIR_inside_git_worktree archived_sha256=d927192713d1bf6e3f256141415802a8bce38f25ced438003eafed782c296dbd runtime_sha256=313191fc66531f6372339a705b8b33caffe6f6f8069cfec0bfede4ff4cd90edf only_cache_env_line_changed=True

## Isolated copied boot/test.sh run

- rc=0 timed_out=False wall=35.351838s log=`artifacts/isolated-boot-test.log` sha256=`aaf3e3654a8bd90da9ca21a9cc76ed6960918db4a9c4a18874466ab00e69a977`
- serial env used: `{'MAKEFLAGS': '-j1', 'MFLAGS': '-j1', 'CMAKE_BUILD_PARALLEL_LEVEL': '1', 'CARGO_BUILD_JOBS': '1', 'GOMAXPROCS': '1', 'BLOODOS_BUILD_JOBS': '1', 'BLOODOS_HEAVY_SERIAL': '1'}`; nested scope launched=False
- parsed: passed=53 failed=0 pass_lines=53 fail_lines=0 qemu_outcomes_pass=True required_markers_pass=True
  - positive_memory_64M: expected=85 observed=85 pass=True line=`PASS positive memory-handoff QEMU boot (-m 64M) (exit 85)`
  - positive_memory_96M: expected=85 observed=85 pass=True line=`PASS positive memory-handoff QEMU boot (-m 96M) (exit 85)`
  - positive_memory_128M: expected=85 observed=85 pass=True line=`PASS positive memory-handoff QEMU boot (-m 128M) (exit 85)`
  - negative_blood_41: expected=83 observed=83 pass=True line=`PASS negative Blood payload QEMU boot (exit 83)`
  - overflow_trap: expected=3 observed=3 pass=True line=`PASS overflow trap IDT handler QEMU boot (integer_overflow=1 -> exit 3) (exit 3)`
  - skip_call: expected=1 observed=1 pass=True line=`PASS skip-call control QEMU boot (exit 1)`
  - hang_timeout: expected=124 observed=124 pass=True line=`PASS emitter --hang control is bounded by timeout (exit 124)`
  - raw_elf64_reject: expected=1 observed=1 pass=True line=`PASS QEMU rejects raw ELF64 payload (exit 1)`

## Independent sandboxed QEMU outcomes

- `v2_independent_positive_64M` status=pass expected_exit=85 observed_exit=85 timed_out=False control_pass=None failure_reason=None
- `v2_independent_positive_96M` status=pass expected_exit=85 observed_exit=85 timed_out=False control_pass=None failure_reason=None
- `v2_independent_positive_128M` status=pass expected_exit=85 observed_exit=85 timed_out=False control_pass=None failure_reason=None
- `v2_independent_negative_41` status=pass expected_exit=83 observed_exit=83 timed_out=False control_pass=None failure_reason=None
- `v2_independent_overflow_trap` status=pass expected_exit=3 observed_exit=3 timed_out=False control_pass=None failure_reason=None
- `v2_independent_skip_call` status=pass expected_exit=1 observed_exit=1 timed_out=False control_pass=None failure_reason=None
- `v2_independent_hang_timeout` status=timeout expected_exit=None observed_exit=-9 timed_out=True control_pass=True failure_reason=None
- `v2_independent_raw_elf64_rejected` status=pass expected_exit=1 observed_exit=1 timed_out=False control_pass=None failure_reason=None

## Rebuilt v2 artifacts

- boot_image_sha256=`809ddf3f7e2dc13acb41e4512986f200c2268050e7662275bcabab2345994340` payload_sha256=`fa6144fd4a1ea88d5c0f8ccfc8e589a21ccce31b76d389273c83f5d0dc04dc5a` matches_v2_pins=True equals_legacy_v1=False sums_match=True
- boot image structure valid=True issues=[]
- payload structure valid=True issues=[]

## Legacy substitution checks

- legacy_v1_artifacts_used: `[]`
- legacy_v1_pins_compared_as_pass: `False`
- legacy_emitter_used: `False`
- historical_manifest_used: `False`
- current_code_substitution_used: `False`
- built_artifacts_equal_legacy_v1: `False`

## Artifacts and hashes

- `artifacts/isolated-boot-test.log` sha256 `aaf3e3654a8bd90da9ca21a9cc76ed6960918db4a9c4a18874466ab00e69a977` bytes 3238
- `artifacts/v2-built-SHA256SUMS` sha256 `101e3b3b046b09c5eaaf6e1911b891bf732d42b42c9c14657efba507c57844f6` bytes 166
- `artifacts/v2-built-boot-image.elf` sha256 `809ddf3f7e2dc13acb41e4512986f200c2268050e7662275bcabab2345994340` bytes 143801
- `artifacts/v2-built-kernel-payload.elf` sha256 `fa6144fd4a1ea88d5c0f8ccfc8e589a21ccce31b76d389273c83f5d0dc04dc5a` bytes 82712
- `artifacts/v2-input-copy-manifest.json` sha256 `ca63e508ceadf682cc2ee9b3e557bf71b79b8d26527bcb97e9fd22fdf6541bf1` bytes 8239
- `artifacts/v2_independent_hang_timeout.stderr.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v2_independent_hang_timeout.stdout.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v2_independent_negative_41.stderr.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v2_independent_negative_41.stdout.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v2_independent_overflow_trap.stderr.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v2_independent_overflow_trap.stdout.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v2_independent_positive_128M.stderr.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v2_independent_positive_128M.stdout.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v2_independent_positive_64M.stderr.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v2_independent_positive_64M.stdout.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v2_independent_positive_96M.stderr.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v2_independent_positive_96M.stdout.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v2_independent_raw_elf64_rejected.stderr.log` sha256 `10494bc18cef945e544d1f19eecddaa563b963037fa6cf2df4852d3c4d49c1f2` bytes 75
- `artifacts/v2_independent_raw_elf64_rejected.stdout.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v2_independent_skip_call.stderr.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0
- `artifacts/v2_independent_skip_call.stdout.log` sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` bytes 0

## Temporary tooling removal

- tracked paths=1 outside_scratch=1 removed=True leftovers=[] external=[]

## Gaps / non-claims / owner handoff

- v2 current-source evaluation proves the current copied boot/test.sh and source closure against warm provisioned v2 pins; it is not an OS/kernel/userspace boot, fixture, serial-readiness, or equivalence claim.
- It never uses legacy-v1 artifacts, legacy v1 pins as pass criteria, legacy emitter fallback, or historical manifest substitution.
- Heavy builds/tests run only in the verified default heavy_job.py scope after preflight; nested scopes are forbidden and a missing/failed gate fails closed.
- Warm provisioned toolchain only; cold provisioning is not attempted by evaluation and must be handled separately under the heavy gate if the validated cache is absent.
- Required owner profile refresh and copy list documented in `evaluation/V2_HANDOFF.md`.
