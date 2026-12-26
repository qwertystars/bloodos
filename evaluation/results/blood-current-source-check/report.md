# Current Blood Source Integration Check (fail-closed)

- Run ID: `blood-current-source-20261226T094409Z-68556c`
- Status: **current_source_failure**; failure_closed: **True**; skipped: **False**
- Failure reason: `current_source_command_failed:blood_check_kernel:rc=1:timeout=False`
- Scope: `current-source-integration-check-not-historical-artifact-proof`
- Interpretation: Explicit fail-closed integration check of CURRENT boot/toolchain sources with pinned Blood compiler in isolated scratch; failures are reported, never skipped, and never masked by historical artifacts or legacy emitters.
- Historical artifacts used: **False**; legacy emitter fallback: **False**; current source rebuild attempted: **True**

## Exact dependencies

- tool:python3 stdlib runner
- tool:qemu-system-x86_64 path=qemu-system-x86_64 version=QEMU emulator version 10.2.1 (Debian 1:10.2.1+ds-1ubuntu3.4)
- tool:blood path=/home/srijan/.cache/tmp/opencode/bloodos-toolchain/v0.0.23/blood sha256=94a976eface5c6d2aa6e47ecc67791e0efbd041c6cc01b56c430428855e3d654 version=['blood 0.0.23 (#304e45c1, store vintage #ce5d0f30)'] available=True
- toolchain_root path=/home/srijan/.cache/tmp/opencode/bloodos-toolchain llvm_bin=/home/srijan/.cache/tmp/opencode/bloodos-toolchain/temp-deps/root/usr/lib/llvm-21/bin llvm_bin_exists=True
- source_tree:boot/kernel files=3 tree_sha256=c0dfa8430a88e7c253129f8c2c3748e8d78aa3225b5c958c31239d8ce113a3d6
- source_tree:boot/tests/negative files=2 tree_sha256=d50ccb92d638bc07d9627b8285a3f189d73c30a8bc83fe717c9b611375823988
- source_tree:toolchain/boot_emit files=2 tree_sha256=aadad9f852a3a2a42f930aab107768cb33295f4aa106b2da0673e86ee5f6cff1
- script:boot/test.sh sha256=6ff226fd7bc1dd0b55d96f377ad7c4e9decff470388e6b5dc68c441dee159a15 standalone_values=['1']
- blood compiler available: True; sha256: `94a976eface5c6d2aa6e47ecc67791e0efbd041c6cc01b56c430428855e3d654`; version: ['blood 0.0.23 (#304e45c1, store vintage #ce5d0f30)']
- source tree `boot/kernel`: files=3 tree_sha256=`c0dfa8430a88e7c253129f8c2c3748e8d78aa3225b5c958c31239d8ce113a3d6`
- source tree `boot/tests/negative`: files=2 tree_sha256=`d50ccb92d638bc07d9627b8285a3f189d73c30a8bc83fe717c9b611375823988`
- source tree `toolchain/boot_emit`: files=2 tree_sha256=`aadad9f852a3a2a42f930aab107768cb33295f4aa106b2da0673e86ee5f6cff1`

## Commands executed (bounded, isolated scratch)

- `blood_check_kernel`: rc=1 timed_out=False wall=0.367706s log=`artifacts/current-source-blood_check_kernel.log`
  - diagnostic excerpt:
    - [load] rejected unbound_name: std.PhysRegion (main.blood) at main.blood:66:23
    -   --> main.blood:66:23
    -    |
    - 66 |     let cstr_region = std.PhysRegion { addr, bytes: scan_len }
    - [load] rejected unbound_name: std.PhysRegion (main.blood) at main.blood:94:30
    -   --> main.blood:94:30
    -    |
    - 94 |         let handoff_region = std.PhysRegion { addr: HANDOFF_VADDR, bytes: HANDOFF_BYTES }

## Current failure (reported, not hidden)

- stage: `current_source_build`
- command: `blood_check_kernel`
- argv: `['/home/srijan/.cache/tmp/opencode/bloodos-toolchain/v0.0.23/blood', 'check', '.']`
- exit_code: `1`
- timed_out: `False`
- diagnostic_excerpt: `[load] rejected unbound_name: std.PhysRegion (main.blood) at main.blood:66:23
  --> main.blood:66:23
   |
66 |     let cstr_region = std.PhysRegion { addr, bytes: scan_len }
[load] rejected unbound_name: std.PhysRegion (main.blood) at main.blood:94:30
  --> main.blood:94:30
   |
94 |         let handoff_region = std.PhysRegion { addr: HANDOFF_VADDR, bytes: HANDOFF_BYTES }`
- log_artifact: `artifacts/current-source-blood_check_kernel.log`
- log_sha256: `1428f0ce8cb3dc781ff30a35d23293cab9de3a952def5660e641afcba02485d4`
- cwd_relative: `{SCRATCH_SRC}/boot/kernel`

## Artifacts and hashes

- `artifacts/current-source-blood_check_kernel.log` sha256 `1428f0ce8cb3dc781ff30a35d23293cab9de3a952def5660e641afcba02485d4` bytes 375

## Temporary tooling removal

- Tracked paths 1; outside-repo scratch 1; removed verified **True**; leftovers []; external tooling [].

## Gaps / non-claims

- Current-source integration check is NOT historical artifact verification and NOT an OS/kernel/userland boot or equivalence claim.
- No fallback: historical artifacts and legacy emitter are never used to mask current-source failure; missing dependencies/source fail closed rather than skip.
- Build steps execute pinned host Blood compiler and host LLVM/LLD temp-deps outside the QEMU sandbox; QEMU cases are sandboxed; scratch is removed.
