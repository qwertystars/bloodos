# Historical Legacy-v1 Artifact-Only QEMU Smoke Report

- Run ID: `blood-legacy-v1-artifact-20261226T094408Z-88efd1`
- Status: **blood_smoke_pass**; failure_reason: `None`
- Mode: `historical_legacy_v1_artifact_only`; evidence_scope: **blood-payload-smoke-not-os**
- Labels: historical_artifact_only=True; current_source_rebuild_attempted=False; current_code_substitution_used=False; skipped=False; serial_readiness_verified=False; os_boot_measured=False
- Interpretation: Historical legacy-v1 artifact-only QEMU smoke: preserved pinned Blood multiboot/payload/negative/skip images run in QEMU; no Blood compiler or current source rebuild is used and missing artifacts fail closed without current-code substitution. Not a booted OS, kernel, userland, fixture, or serial-readiness claim.

## Exact artifact dependencies (preserved historical manifest)

- Manifest: `/home/srijan/development/bloodos/evaluation/historical/legacy-v1-manifest.json` sha256 `0ce7f808faf2ae8cf8bcb5ee2322bcdaf646e5cdc85e341db911a1c06e1b2361`
- `boot_image` `boot/out/legacy-v1/boot-image.elf` sha256 `7d0b929708452763a9633f75fe48029721627c29780ed18889991143b698453c` verified=True observed=`7d0b929708452763a9633f75fe48029721627c29780ed18889991143b698453c`
- `kernel_payload` `boot/out/legacy-v1/kernel-payload.elf` sha256 `56c97a2eaeb48b2d3e894275c538a9907d215165ef52a03d75ed7e532c8a18ea` verified=True observed=`56c97a2eaeb48b2d3e894275c538a9907d215165ef52a03d75ed7e532c8a18ea`
- `negative_41_image` `evaluation/results/blood-payload-smoke/artifacts/rebuilt-negative-image.elf` sha256 `b5f88e96cacd6c476a3152353081d7c3ee0d2a6b5d0814f6efb62ff8418ed5f3` verified=True observed=`b5f88e96cacd6c476a3152353081d7c3ee0d2a6b5d0814f6efb62ff8418ed5f3`
- `skip_call_image` `evaluation/results/blood-payload-smoke/artifacts/rebuilt-skip-call-image.elf` sha256 `8c8182f9991459894e3f09bb246b4a11431bc1c2552fbfb176063b972f765f69` verified=True observed=`8c8182f9991459894e3f09bb246b4a11431bc1c2552fbfb176063b972f765f69`
- artifact:boot_image path=boot/out/legacy-v1/boot-image.elf sha256=7d0b929708452763a9633f75fe48029721627c29780ed18889991143b698453c verified=True
- artifact:kernel_payload path=boot/out/legacy-v1/kernel-payload.elf sha256=56c97a2eaeb48b2d3e894275c538a9907d215165ef52a03d75ed7e532c8a18ea verified=True
- artifact:negative_41_image path=evaluation/results/blood-payload-smoke/artifacts/rebuilt-negative-image.elf sha256=b5f88e96cacd6c476a3152353081d7c3ee0d2a6b5d0814f6efb62ff8418ed5f3 verified=True
- artifact:skip_call_image path=evaluation/results/blood-payload-smoke/artifacts/rebuilt-skip-call-image.elf sha256=8c8182f9991459894e3f09bb246b4a11431bc1c2552fbfb176063b972f765f69 verified=True
- tool:qemu-system-x86_64 path=qemu-system-x86_64 version=QEMU emulator version 10.2.1 (Debian 1:10.2.1+ds-1ubuntu3.4) available=True
- tool:bwrap path=/usr/bin/bwrap version=bubblewrap 0.11.1 usable=True
- tool:python3 stdlib-only runner; no Blood compiler or current source dependency
- Blood compiler required/used: False / False; current sources used: False; legacy source required: False; current-code substitution used: False

## Controls

- Positive: status **pass**, expected exit 85, observed exit 85, exact match True, timed_out False, qemu_launched True
- `negative_blood_payload_41`: status **pass**, expected exit 83, observed exit 83, timed_out False, failure_reason None
- `skip_call_control`: status **pass**, expected exit 1, observed exit 1, timed_out False, failure_reason None
- `raw_elf64_payload_rejected`: status **pass**, expected exit 1, observed exit 1, timed_out False, failure_reason None
- `classification_timeout_control`: status **timeout**, expected exit None, observed exit -9, timed_out True, control_pass=True, failure_reason None
- `classification_exit_mismatch_control`: status **failure**, expected exit 85, observed exit 1, timed_out False, control_pass=True, failure_reason None
- `classification_hash_pin_mismatch_control`: status **failure**, expected exit 85, observed exit None, timed_out False, control_pass=True, failure_reason None

## Temporary tooling removal

- Tracked paths 1; outside-repo scratch 1; removed verified **True**; leftovers []; external tooling [].

## Gaps / non-claims

- Historical legacy-v1 artifact-only QEMU evaluation: tests preserved pinned positive/negative/skip/raw artifacts only; does not rebuild or claim current Blood sources.
- Legacy source is not required or used; current code is never substituted for missing legacy source; missing/tampered artifacts fail closed.
- Strictly separate from the boot-sector fixture, serial readiness, and any OS/kernel/userland boot or equivalence claim.
- Current-source rebuild failure/drift is reported separately by `blood-smoke --current-source-check`; this artifact-only result must not be read as current-source success.
