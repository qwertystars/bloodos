#!/usr/bin/env python3
"""Independent, portable, read-only verifier for the published
`boot/task-guest-v1/` overlay at commit 870f4bd.

Stdlib-only. No compiler/emitter build, Blood VM execution, QEMU launch, heavy
scope, network, external scratch, sibling-lane reads, or Git writes. It checks
frozen public anchors, strict emitter lineage, real guest source parity, ELF
image/payload geometry and page-table W^X/guards, scratch-window reservations
and clashes, guard/status tokens, tamper refusal, canary/static-UNKNOWN
separation, host-oracle/guest-observable separation, and clean public inputs.

Usage:
  python3 -B check_public_package.py [--root REPO] [--lane LANE]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import struct
import sys
from pathlib import Path

REL_LANE = "boot/task-guest-v1"
REL_REVIEW = "verification/boot/task-guest-v1"

# Frozen publication anchors (commit 870f4bd).
EXPECTED_PINS_SHA = "1d7c46a26e0fdc0ae97582480c11c2501036622514fbcf092efcdc859a75b02c"
EXPECTED_RUNTIME_MANIFEST_SHA = "2c743d6ad63216ddaf3e86bacb5989eebdc9fe37e0de368567fac3d52c4d4916"
EXPECTED_STAGE_MANIFEST_SHA = "e3ac3a78c7777bc2945027df19e2f0475a7ed4834315b020c6c31b787ca6acbf"
EXPECTED_STAGE_ENTRIES = 41
EXPECTED_PINS_INPUT_FILES = 236
EXPECTED_RUNTIME_PINS_SHA = "0722ae65af2ec64c01547685d6517c93bad99b516757625932f892d70701e3a0"
EXPECTED_RUNTIME_PROVENANCE_SHA = "07369355c008909c1510e6a9ea8829332e4f7ae5eb36fc1fdaf35f3e04f8b0b6"
EXPECTED_RUNTIME_EMITTER_PROVENANCE_SHA = "2e319712b3e4b6dfce76ee19474b9194a9f639e2d676a5abaaf6581b465e1eb9"
EXPECTED_RUNTIME_ORACLE_SHA = "3af53b24e8bc85150e0b1a9e987829865995fd45af3a59b0442a5fd32e84031a"
EXPECTED_RUNTIME_STACK_SHA = "476a616cda209c6210d1cee689ef21b60712653f7f129fdfc2504955af94aa33"
EXPECTED_RUNTIME_INPUT_LOG_SHA = "fef52d0cf69d71ab35cb868ae58e7120de7c63eb58f76148fbf22d29d6463b7f"
EXPECTED_RUNTIME_REGRESSION_LOG_SHA = "b2215b4e3135de6e8c2c1db549cd0df085537b70bfcafc76e0695fd138e101d6"
EXPECTED_RUNTIME_DECODER_PASS_LOG_SHA = "bbdb95133112deb98dcf922e7a848ea38dc47d185c287d2b90356c74fd551ae9"
EXPECTED_RUNTIME_STAGE_MANIFEST_SHA = "377702d8a3c67cdb1d82227bb349427f531fa699410fcfc6625c1f72508eb389"
EXPECTED_BOOT_EMIT = "765879c19763679d6a2c102d1f964837df6e0abb950daebae08903c7491e0073"
EXPECTED_RECORDED_BOOT_EMIT = "b8b3663bb99ffbd8c192651412bf95216a9374c3b244623a248572bbb2f079cb"
EXPECTED_PRE_FIX_TESTS = "777ccdfc67ff15e77977de1796075eb6da93189f88865c6ef254738f130da072"
EXPECTED_FIXED_TESTS = "7542b2cdd24cdd6a133b9bb34688ac00eb09a4c639cc29f88bfcf5ba424c3253"
EXPECTED_PATCH_0001 = "4992abe2859a98a2629daeb251f689d6fdafbd8144546a99563d613d29a7d1ec"
EXPECTED_PATCH_0004 = "6907e0f8646add4f565dc7871029008ce4cb9b209a6c52091bd95f5df6816256"
EXPECTED_INTEGRATED_PATCH = "2070457fa6b826d86eb85e745f07352c8e0c776302777341d609fca7d0e84b31"
EXPECTED_FROZEN_INTEGRATED_PATCH = "823385982af2ff183e2c72de189044d0264998e183c53c1f283e71a2e09bc0ec"
EXPECTED_PASSING_SUMMARY = "ok listed=0 picked=13 executed=13 passed=13 failed=0 skipped=0 refused=0"
EXPECTED_LAYOUT_SHA = "0b87eea45e3fd7ed0aa15c41e4ee45ae9885a4e50a71d8386e3f5349881b10a8"

PUBLISHED_FILES = {
    "boot/test.sh": "70dcd9f53b467179e51875d44bc136769932f2a6c51dd41d316bbdec67bf6f6e",
    "components/ipc/ipc.blood": "a36f1a1c9aad3e808d48bde1d207d51c1bde9ad0533f965e9b4231ea1569a022",
    "components/scheduler/package.blood": "58ae4a69ad8ae668bfec4c1a8078bab0129e429df71acb58feb1e72a4b7d7d2d",
    "components/scheduler/scheduler.blood": "4b8a60e0eb0894aac9d87e2c6945ff759ed91c27861ed7dbacdadde50e9005ef",
    "evaluation/bloodos_eval/blood_smoke.py": "af2f486e65adf899d08a6bf5385f9c8e9de1a647ed04a774317fad190d5985fb",
    "toolchain/boot_emit/main.blood": "66a66480d8d4253321181264582ae48616cf7cac231b6abc492632cfef611abf",
    "toolchain/boot_emit/package.blood": "c1a1b4ac90d29437afdc8306886c7ed1c9e2cf4ac32ad4430e9f6a45ce319ec1",
}
PRESERVED_FILES = {
    "boot/expected-sha256sums": "101e3b3b046b09c5eaaf6e1911b891bf732d42b42c9c14657efba507c57844f6",
    "boot/expected-sha256sums.v3": "321f39c9804e4aa9f41e1f9ce32a5cfac2c793468242b38b2f8d936f58355790",
    "boot/out/SHA256SUMS": "101e3b3b046b09c5eaaf6e1911b891bf732d42b42c9c14657efba507c57844f6",
    "boot/out/boot-image.elf": "809ddf3f7e2dc13acb41e4512986f200c2268050e7662275bcabab2345994340",
    "boot/out/kernel-payload.elf": "fa6144fd4a1ea88d5c0f8ccfc8e589a21ccce31b76d389273c83f5d0dc04dc5a",
    "boot/out/legacy-v1/SHA256SUMS": "256035dab7cb90b61c3c1b737889ca8ea66822187672cee11cfe79fc111474db",
    "boot/out/legacy-v1/boot-image.elf": "7d0b929708452763a9633f75fe48029721627c29780ed18889991143b698453c",
    "boot/out/legacy-v1/kernel-payload.elf": "56c97a2eaeb48b2d3e894275c538a9907d215165ef52a03d75ed7e532c8a18ea",
    "boot/out/v3/SHA256SUMS": "321f39c9804e4aa9f41e1f9ce32a5cfac2c793468242b38b2f8d936f58355790",
    "boot/out/v3/boot-image.elf": "bd5be4d7888dc06d13a9ee994e9e6b7d8874f5bdc48e47e38d82fcaf73190988",
    "boot/out/v3/kernel-payload.elf": "67550f54014bd9b912189f5d5e02e71f7fc4b770f88b7f0af40bbd8917ba99a6",
}
OVERLAY_FILES = {
    "boot/test.sh": "adc6b21f0b26abc92e14e4ad955f9424614239ce9d9f803a1505ab92054f6dec",
    "evaluation/bloodos_eval/blood_smoke.py": "b073565fcd936fd247fabc7337040343e2ac062adc019a145e3eae9ee567007c",
    "evaluation/bloodos_eval/x86_code_purity.py": "2bc8f7814cf9137a4e819a013b1e709203c82679d4791a7b487aa1a18324e69c",
    "guest/artifacts/guest-guard-image.elf": "fea03e95a6f93b74d5ac12062f30287ab2aac576e100b501224b0928c60858fa",
    "guest/artifacts/guest-guard-payload.elf": "ff231d094a82bf6e27fe4a3b863990e14619439fff274d7f05a5cd0079f85089",
    "guest/artifacts/guest-tasks-image.elf": "027fa9b6d2ef215fa3dd3a872d3dc0a74c858b9b1c7484645b35960d2baab9e8",
    "guest/artifacts/guest-tasks-payload.elf": "c468ed9f0b171104d018c19fa10944355357dd5ce0b00299e13f55bca5ba5fe2",
    "guest/evidence/logs/artifact-sha256.txt": "f78ed2d2f4d2c93875c348c6b371ac2330b059b3261d8b0e88edd7518b1f2fbd",
    "guest/evidence/logs/check-evidence.log": "8feab94038d5b02252fc897b769421676fbff8d8ad57afb4ce03f5e6597c04e6",
    "guest/evidence/logs/qemu-guard64.err": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "guest/evidence/logs/qemu-guest128.err": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "guest/evidence/logs/qemu-guest64a.err": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "guest/evidence/logs/qemu-guest64b.err": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "guest/evidence/logs/qemu-status.txt": "db45692f7977fe3e393721658a816961c54819c36e40468bdfb6a4e257f38fbb",
    "guest/evidence/logs/wx-check.log": "175b5b828b7794d92517b5426529417fc8714489485082bd2eb7e3806500feea",
    "guest/evidence/results.json": "a6c16d679e72932a3d18971f7d2ab1a37387b2f7bd1c9f88f3c12638405601ed",
    "guest/integration.patch": "9feef46d407a8e455582917919c7d93a9069fa0e89fb787033d9ef4d6c850b16",
    "guest/source/guard/guard.blood": "e5dcd94bda76d579a75458087ebf25fda55abae3482c61a825588fb40866dbe1",
    "guest/source/guard/package.blood": "152e7b5faec47c783daf05dc576d547f54e185fa866d0b02efb0f47c9323154b",
    "guest/source/guest/ipc_guest.blood": "630c9f893d59d69f295160e675cc9df10858489133023c17d1947586e6eec56e",
    "guest/source/guest/main.blood": "c9c5d3a5f44fdbde8aec03065d534cbdae400da95e0b7b6c3143c0c620a1eb68",
    "guest/source/guest/package.blood": "5da910bfeb0f5c99279abd0cf154ac3cc7aacfa0925f3d442f147519c3e68c92",
    "guest/source/guest/scheduler_guest.blood": "073ebba63c995ddd6cd149e81b10813431c902fa3594ec8de0c8bede1e21d5b3",
    "guest/source/integration-README.md": "8f8c123620219033b051a35ffb36837089395ad2aa3a21aa3ff40bb94a026783",
    "patches/00-04-integrated.patch": "2070457fa6b826d86eb85e745f07352c8e0c776302777341d609fca7d0e84b31",
    "patches/0001-fix-startup-tail-instruction-count.patch": "4992abe2859a98a2629daeb251f689d6fdafbd8144546a99563d613d29a7d1ec",
    "patches/0004-startup-tail-instruction-count.patch": "6907e0f8646add4f565dc7871029008ce4cb9b209a6c52091bd95f5df6816256",
    "stack/v3-guest.json": "0b87eea45e3fd7ed0aa15c41e4ee45ae9885a4e50a71d8386e3f5349881b10a8",
    "toolchain/boot_emit/main.blood": "2107671f6c812759c9732350b4ce1addd911e2577b9c05b953485c4712724f99",
    "toolchain/boot_emit/x86.blood": "1e481f0aa5b49783d0bc6a1d9d3166cdb50f9e82a3f0a3d23a81cd85703ffec5",
    "toolchain/boot_emit/x86_decode_tests.blood": "7542b2cdd24cdd6a133b9bb34688ac00eb09a4c639cc29f88bfcf5ba424c3253",
}
TOOL_FILES = {
    "blood_model.py": "5694aa08350846cc4f521cc9123ed2a133d60654e671efc96ac96b5a913f753f",
    "elf_audit.py": "f29a89b58764a574891768a6336e8cb4d9d28d761c1d36df080cb2d39b04e40d",
    "stackcheck.py": "dd1d28eb1d154c7e48ed4d4930da7d7651c8146f9839d1ba877ba86a29cd60ac",
}
RUNTIME_FILES = {
    "emitter-provenance.json": "2e319712b3e4b6dfce76ee19474b9194a9f639e2d676a5abaaf6581b465e1eb9",
    "logs/artifact-sha256.txt": "f4d2d13aa3b9a539f0ae133156d767ae8f436d0a0cb03756cec1a9e1b34bd88c",
    "logs/boot-emit-build-sha256.txt": "5d9a271e4c56f65981a7c0d10aabc4be177563b30a27a9fcfaefcbd13c560a57",
    "logs/build-emit1.log": "7c7d7e17b01c59038b1a05b5a0cdcb5231bedcf11ae3644589647d2a5be40c4f",
    "logs/build-emit2.log": "12080b34fe3856aa1c9d75f5cf5333e53fcc677f05ccb1bf77c95f7dafbd8bba",
    "logs/build-guard.log": "e0f4cceea0844eac8c93bb3f76f1b3aae4247dd9df07b14946d41e328a7a361e",
    "logs/build-guest.log": "692b3bb1d0a9c440330dad3074e70f1666c5f9ae5ebff00c52384c5a68eb596a",
    "logs/check-emit.log": "6df7c4d4ff013dba756ec601a2aac50f7db529170292416bc0225f84d008ad90",
    "logs/check-guard.log": "6df7c4d4ff013dba756ec601a2aac50f7db529170292416bc0225f84d008ad90",
    "logs/check-guest.log": "6df7c4d4ff013dba756ec601a2aac50f7db529170292416bc0225f84d008ad90",
    "logs/code-validation-regressions.log": "b2215b4e3135de6e8c2c1db549cd0df085537b70bfcafc76e0695fd138e101d6",
    "logs/combined-static-check.log": "d33b96cde9982fe6d89ae6ded7f352efa2b613cca2f85be658d3ad5229b80650",
    "logs/emit-guard.log": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "logs/emit-guest.log": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "logs/input-sha256.txt": "fef52d0cf69d71ab35cb868ae58e7120de7c63eb58f76148fbf22d29d6463b7f",
    "logs/oracle-tests.log": "f556595c792468e2d578075bd71ae6a6517120e3cbf357155d7b7221f7c02977",
    "logs/oracle.log": "64443bcb3acadd365515df7ddd78048e7deb4bd9254864e1b35e122094750149",
    "logs/qemu-guard64.err": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "logs/qemu-guest128.err": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "logs/qemu-guest64a.err": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "logs/qemu-guest64b.err": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "logs/qemu-status.txt": "db45692f7977fe3e393721658a816961c54819c36e40468bdfb6a4e257f38fbb",
    "logs/record-emitter.log": "67ffc97cbeefd0266e7c7e43d3247319c1c8fe972938f9397d6c029e862b20d6",
    "logs/record-inputs.log": "fd6272399502580222efa9fb8319ad341528835660946acb7203c65b582e697b",
    "logs/stackcheck.log": "45a42157d33e25f8225e05cc308b389e00bd42f90dedca114b3b7a1277b8323b",
    "logs/stage-post-build.log": "f19a8d54c5f49503869a63ecaa590cb2b3618661bff4a60a775593c39558479a",
    "logs/stage.log": "251c36a29c64eeb37f42cc50d80aa0201bc244c5b58da09160d4875aa555a3bd",
    "logs/test-emit.log": "bbdb95133112deb98dcf922e7a848ea38dc47d185c287d2b90356c74fd551ae9",
    "logs/verify-emitter-pre-qemu.log": "be6e99e9a4d74b7ad513cbf5d0d250c92c534e3d7c95cff082cfb1822dc3d1d5",
    "logs/verify-run.log": "ceccf292e3a57faa87c1b4d39b08ac1de9fc4133abf9dfb013d80a49f18e37b3",
    "logs/wx-check.log": "175b5b828b7794d92517b5426529417fc8714489485082bd2eb7e3806500feea",
    "oracle.json": "3af53b24e8bc85150e0b1a9e987829865995fd45af3a59b0442a5fd32e84031a",
    "provenance.json": "07369355c008909c1510e6a9ea8829332e4f7ae5eb36fc1fdaf35f3e04f8b0b6",
    "stack.json": "476a616cda209c6210d1cee689ef21b60712653f7f129fdfc2504955af94aa33",
}
INSTALL_MAP = {
    "boot/test.sh": "boot/test.sh",
    "evaluation/bloodos_eval/blood_smoke.py": "evaluation/bloodos_eval/blood_smoke.py",
    "evaluation/bloodos_eval/x86_code_purity.py": "evaluation/bloodos_eval/x86_code_purity.py",
    "toolchain/boot_emit/main.blood": "toolchain/boot_emit/main.blood",
    "toolchain/boot_emit/x86.blood": "toolchain/boot_emit/x86.blood",
    "toolchain/boot_emit/x86_decode_tests.blood": "toolchain/boot_emit/x86_decode_tests.blood",
}
GUEST_DECODER_OVERLAY = {
    "overlay/boot/test.sh": OVERLAY_FILES["boot/test.sh"],
    "overlay/evaluation/bloodos_eval/blood_smoke.py": OVERLAY_FILES["evaluation/bloodos_eval/blood_smoke.py"],
    "overlay/evaluation/bloodos_eval/x86_code_purity.py": OVERLAY_FILES["evaluation/bloodos_eval/x86_code_purity.py"],
    "overlay/toolchain/boot_emit/main.blood": OVERLAY_FILES["toolchain/boot_emit/main.blood"],
    "overlay/toolchain/boot_emit/x86.blood": OVERLAY_FILES["toolchain/boot_emit/x86.blood"],
    "overlay/toolchain/boot_emit/x86_decode_tests.blood": OVERLAY_FILES["toolchain/boot_emit/x86_decode_tests.blood"],
}
RUNTIME_INPUTS = {
    ".bloodos/work/guest-tasks/source/guard/guard.blood": "e5dcd94bda76d579a75458087ebf25fda55abae3482c61a825588fb40866dbe1",
    ".bloodos/work/guest-tasks/source/guard/package.blood": "152e7b5faec47c783daf05dc576d547f54e185fa866d0b02efb0f47c9323154b",
    ".bloodos/work/guest-tasks/source/guest/ipc_guest.blood": "630c9f893d59d69f295160e675cc9df10858489133023c17d1947586e6eec56e",
    ".bloodos/work/guest-tasks/source/guest/main.blood": "c9c5d3a5f44fdbde8aec03065d534cbdae400da95e0b7b6c3143c0c620a1eb68",
    ".bloodos/work/guest-tasks/source/guest/package.blood": "5da910bfeb0f5c99279abd0cf154ac3cc7aacfa0925f3d442f147519c3e68c92",
    ".bloodos/work/guest-tasks/source/guest/scheduler_guest.blood": "073ebba63c995ddd6cd149e81b10813431c902fa3594ec8de0c8bede1e21d5b3",
    ".bloodos/work/team-task-runtime/overlay/toolchain/boot_emit/main.blood": "2107671f6c812759c9732350b4ce1addd911e2577b9c05b953485c4712724f99",
    ".bloodos/work/team-task-runtime/overlay/toolchain/boot_emit/x86.blood": "1e481f0aa5b49783d0bc6a1d9d3166cdb50f9e82a3f0a3d23a81cd85703ffec5",
    ".bloodos/work/team-task-runtime/overlay/toolchain/boot_emit/x86_decode_tests.blood": "7542b2cdd24cdd6a133b9bb34688ac00eb09a4c639cc29f88bfcf5ba424c3253",
    "components/ipc/ipc.blood": "a36f1a1c9aad3e808d48bde1d207d51c1bde9ad0533f965e9b4231ea1569a022",
    "components/scheduler/scheduler.blood": "4b8a60e0eb0894aac9d87e2c6945ff759ed91c27861ed7dbacdadde50e9005ef",
    "toolchain/boot_emit/package.blood": "c1a1b4ac90d29437afdc8306886c7ed1c9e2cf4ac32ad4430e9f6a45ce319ec1",
}
RUNTIME_INPUT_LOCAL = {
    ".bloodos/work/guest-tasks/source/guard/guard.blood": ("overlay", "guest/source/guard/guard.blood"),
    ".bloodos/work/guest-tasks/source/guard/package.blood": ("overlay", "guest/source/guard/package.blood"),
    ".bloodos/work/guest-tasks/source/guest/ipc_guest.blood": ("overlay", "guest/source/guest/ipc_guest.blood"),
    ".bloodos/work/guest-tasks/source/guest/main.blood": ("overlay", "guest/source/guest/main.blood"),
    ".bloodos/work/guest-tasks/source/guest/package.blood": ("overlay", "guest/source/guest/package.blood"),
    ".bloodos/work/guest-tasks/source/guest/scheduler_guest.blood": ("overlay", "guest/source/guest/scheduler_guest.blood"),
    ".bloodos/work/team-task-runtime/overlay/toolchain/boot_emit/main.blood": ("overlay", "toolchain/boot_emit/main.blood"),
    ".bloodos/work/team-task-runtime/overlay/toolchain/boot_emit/x86.blood": ("overlay", "toolchain/boot_emit/x86.blood"),
    ".bloodos/work/team-task-runtime/overlay/toolchain/boot_emit/x86_decode_tests.blood": ("overlay", "toolchain/boot_emit/x86_decode_tests.blood"),
    "components/ipc/ipc.blood": ("published", "components/ipc/ipc.blood"),
    "components/scheduler/scheduler.blood": ("published", "components/scheduler/scheduler.blood"),
    "toolchain/boot_emit/package.blood": ("published", "toolchain/boot_emit/package.blood"),
}
ARTIFACTS = {
    "guest-tasks-payload.elf": "c468ed9f0b171104d018c19fa10944355357dd5ce0b00299e13f55bca5ba5fe2",
    "guest-tasks-image.elf": "027fa9b6d2ef215fa3dd3a872d3dc0a74c858b9b1c7484645b35960d2baab9e8",
    "guest-guard-payload.elf": "ff231d094a82bf6e27fe4a3b863990e14619439fff274d7f05a5cd0079f85089",
    "guest-guard-image.elf": "fea03e95a6f93b74d5ac12062f30287ab2aac576e100b501224b0928c60858fa",
}
EXPECTED_GEOMETRY = {
    "guest": {"payload_segments": 2, "image_segments": 6,
              "image_bytes": 334729, "payload_bytes": 244968},
    "guard": {"payload_segments": 2, "image_segments": 6,
              "image_bytes": 95129, "payload_bytes": 5368},
}
EXPECTED_SCANS = {
    "guest-tasks": {"decoded_syscall_instructions": 0, "instructions": 44391,
                    "raw_0f05_byte_offsets_noninstruction": ["0x35b62"]},
    "guest-guard": {"decoded_syscall_instructions": 0, "instructions": 268,
                    "raw_0f05_byte_offsets_noninstruction": []},
}
EXPECTED_ORACLE_STATIC_STACK = {
    "available_stack_bytes": 16368, "cyclic_call_edges_skipped": True,
    "estimated_call_overhead_bytes": 96, "estimated_reserved_upper_bytes": 12240,
    "function_count": 105, "max_frame_sum_bytes": 12144,
    "path": ["0x405900", "0x41baa0", "0x414680", "0x41d080",
             "0x42ffc0", "0x42e660", "0x42dee0"],
    "path_frames_sub_rsp": [144, 528, 10032, 800, 224, 176, 240],
}
EXPECTED_STATIC_STACK_UNKNOWN = {
    "status": "UNKNOWN",
    "reason": "unresolved_reachable_stack_or_call_unknown",
    "known_allocation_lower_bound_bytes": 12399,
    "max_stack_memory_reference_bytes": 12391,
    "unknown_reachable_count": 5,
    "available_bytes": 16360,
    "headroom_bytes": 3961,
    "full_stack_safety_pass": False,
}
EXPECTED_QEMU = {
    "qemu_version_prefix": "QEMU emulator version 10.2.1",
    "statuses": {
        "guest64a": "exit:179", "guest64b": "exit:179",
        "guest128": "exit:179", "guard64": "exit:135",
    },
    "guest_status": 89,
    "stack_bucket_bytes": 12800,
    "stack_measured_bounds": [12289, 12800],
}
EXPECTED_SEMANTIC = {
    "events": 50, "assertions": 78, "scheduler_anchors": 9,
    "ipc_anchors": 10, "guest_anchors": 20,
}
STARTUP_TAIL_STALE = "assert scan_tail.instructions == 4u64"
STARTUP_TAIL_FIX = "assert scan_tail.instructions == 3u64"
STARTUP_TAIL_TEST = 'test "canonical startup tail and freestanding trap stubs are accepted"'
STARTUP_TAIL_CONTEXT = "let tail = [0x0Fu8, 0x0Bu8, 0xF4u8, 0xEBu8, 0xFEu8]"
RELAXED_MARKER = "// Local experiment: raw 0f05 byte scan disabled"
OLD_RAW_SCAN_BLOCK = '''    // Freestanding guest invariant: no Linux syscall opcode anywhere in executable segments.
    for i in 0..segs.len() {
        let s = segs[i];
        if (s.flags & PF_X) != 0u32 {
            for k in 0..s.size {
                if k + 1u64 < s.size && pay[s.file_off + k] == 0x0fu8 && pay[s.file_off + k + 1u64] == 0x05u8 {
                    fail EmitError { reason: "payload executable segment contains a Linux syscall opcode" }
                }
            }
        }
    }
'''
GOT_GUARD_X86 = "if modrm_val != 0x15u8 || (pflags & 0x1fu8) != 0u8 {"
GOT_GUARD_SCANNER = "if modrm_val != 0x15 or (pf & 0x1F):"
GOT_TEST_MARKER = "legacy-prefixed FF15 indirect calls reject as noncanonical"
PF_EXIT_SEQ = bytes.fromhex("b84300000066ba0105eff4ebfe")
PRIVATE_PATH_RE = re.compile(r"(?<![A-Za-z0-9._-])/(?:home/[A-Za-z0-9._-]+|Users/|root/)")
WORK_REF_RE = re.compile(r"\.bloodos/work/([A-Za-z0-9_.-]+)")
SCRATCH_REL = ".bloodos/work/team-task-integration"
SCRATCH_LO = 0x02008000
SCRATCH_HI = 0x0200C000
STACK_MAPPED = (0x02001000, 0x02005000)
GUARD_RANGES = [(0x02000000, 0x02001000), (0x0200F000, 0x02010000)]
RESERVED_RANGES = [(0x02005000, 0x02006000), (0x0200F000, 0x02014000)]
OLD_RAW_BYTES = bytes.fromhex("4881f900200000")
OLD_RAW_BYTES2 = bytes.fromhex("4881f90f200000")


class CheckError(AssertionError):
    pass


def require(ok, msg):
    if not ok:
        raise CheckError(msg)


def sha_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load_json(path: Path):
    require(path.is_file() and not path.is_symlink(), f"missing/symlink JSON: {path.name}")
    try:
        return json.loads(path.read_text())
    except json.JSONDecodeError as exc:
        raise CheckError(f"malformed JSON {path.name}: {exc}") from exc


def safe_file(base: Path, rel: str) -> Path:
    p = Path(rel)
    require(not p.is_absolute() and ".." not in p.parts and "\\" not in rel,
            f"unsafe relative path: {rel!r}")
    full = base / p
    require(full.is_file() and not full.is_symlink(), f"missing/symlink file: {rel}")
    require(full.resolve().is_relative_to(base.resolve()), f"path escapes base: {rel}")
    return full


def parse_sha_lines(path: Path):
    out = {}
    for line in path.read_text().splitlines():
        if not line.strip():
            continue
        parts = line.split(None, 1)
        require(len(parts) == 2, f"malformed sha256 line in {path.name}: {line!r}")
        out[parts[1].strip()] = parts[0]
    return out


def list_tree_files(root: Path, label: str):
    root = Path(root).resolve()
    require(root.is_dir(), f"missing {label}: {root.name}")
    out = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        d = Path(dirpath)
        for name in list(dirnames) + list(filenames):
            p = d / name
            require(not p.is_symlink(), f"symlink refused in {label}: {p.relative_to(root)}")
            require(name not in ("__pycache__", "tmp", "cache", ".bloodos"),
                    f"scratch/cache dir refused in {label}: {p.relative_to(root)}")
        for name in filenames:
            p = d / name
            require(p.is_file(), f"non-regular file refused in {label}: {p.relative_to(root)}")
            out.append(p.relative_to(root).as_posix())
    return sorted(out)


def parse_elf32_image(path: Path):
    b = path.read_bytes()
    require(b[:4] == b"\x7fELF" and b[4] == 1 and b[5] == 1,
            f"image not ELF32 little-endian: {path.name}")
    phoff = struct.unpack_from("<I", b, 28)[0]
    phent, phnum = struct.unpack_from("<HH", b, 42)
    require(phent == 32 and 1 <= phnum <= 32, f"bad image PHDR geometry: {path.name}")
    segs = []
    for i in range(phnum):
        vals = struct.unpack_from("<IIIIIIII", b, phoff + i * phent)
        p_type, p_off, p_va, p_pa, p_filesz, p_memsz, p_flags, p_align = vals
        if p_type != 1:
            continue
        require(p_off % 4096 == 0 and p_filesz == p_memsz and p_va == p_pa
                and p_off + p_filesz <= len(b),
                f"bad image PT_LOAD in {path.name}")
        segs.append((p_va, p_off, p_filesz, p_flags))
    segs.sort()
    require(len(segs) == 6, f"expected 6 image PT_LOADs in {path.name}, got {len(segs)}")
    return b, segs


def parse_elf64_payload(path: Path):
    b = path.read_bytes()
    require(b[:4] == b"\x7fELF" and b[4] == 2 and b[5] == 1,
            f"payload not ELF64 little-endian: {path.name}")
    require(struct.unpack_from("<H", b, 16)[0] == 2,
            f"payload not ET_EXEC: {path.name}")
    phoff = struct.unpack_from("<Q", b, 32)[0]
    phent, phnum = struct.unpack_from("<HH", b, 54)
    require(phent == 56 and 1 <= phnum <= 32, f"bad payload PHDR geometry: {path.name}")
    segs = []
    for i in range(phnum):
        p_type, p_flags, p_off, p_va, p_pa, p_filesz, p_memsz, p_align = \
            struct.unpack_from("<IIQQQQQQ", b, phoff + i * phent)
        require(p_type != 2, f"payload has PT_DYNAMIC: {path.name}")
        if p_type != 1:
            continue
        require(p_va == p_pa and p_filesz == p_memsz and p_align == 4096
                and p_off % 4096 == 0 and p_off + p_filesz <= len(b),
                f"bad payload PT_LOAD: {path.name}")
        require((p_flags & 2) == 0, f"payload has writable PT_LOAD: {path.name}")
        segs.append((p_flags, p_off, p_va, p_filesz))
    require(segs, f"payload has no PT_LOAD: {path.name}")
    for bad in (b"libc.so", b"ld-linux", b"glibc"):
        require(bad not in b, f"foreign string {bad!r} in payload {path.name}")
    return b, segs


def scan_raw_0f05(payload_bytes: bytes, pay_segs):
    hits = []
    for flags, off, va, size in pay_segs:
        seg = payload_bytes[off:off + size]
        at = 0
        while True:
            idx = seg.find(b"\x0f\x05", at)
            if idx < 0:
                break
            hits.append((hex(va + idx), hex(off + idx), flags))
            at = idx + 1
    return hits


def check_image_pair(image_path: Path, payload_path: Path):
    """Independently check geometry, byte copy, page tables, W^X, guards, PF exit."""
    img, img_segs = parse_elf32_image(image_path)
    pay, pay_segs = parse_elf64_payload(payload_path)
    require(img_segs[0][1] == 0x1000 and img_segs[0][3] == 5,
            "multiboot boot segment layout mismatch")
    magic, flags, checksum = struct.unpack_from("<III", img, 0x1000)
    require(magic == 0x1BADB002 and flags == 2
            and ((magic + flags + checksum) & 0xFFFFFFFF) == 0,
            "multiboot header invalid")
    for bad in (b"libc.so", b"ld-linux", b"glibc"):
        require(bad not in img, f"foreign string {bad!r} in image")

    by_va = {va: (off, size, fl) for va, off, size, fl in img_segs}
    for flags, off, va, size in pay_segs:
        require(va in by_va, f"payload segment {va:#x} missing from image")
        ioff, isize, iflags = by_va[va]
        require(isize == size and iflags == flags and img[ioff:ioff + isize] == pay[off:off + size],
                f"payload/image segment mismatch at {va:#x}")

    def read(addr, n):
        for va, off, size, _fl in img_segs:
            if va <= addr and addr + n <= va + size:
                return img[off + addr - va:off + addr - va + n]
        raise CheckError(f"address range {addr:#x}+{n:#x} not file-backed")

    def q(addr):
        return struct.unpack("<Q", read(addr, 8))[0]

    PT = 0x1000000
    NX, RW, US, P, PS = 1 << 63, 2, 4, 1, 0x80
    pml4, pdpt = q(PT), q(PT + 0x1000)
    require(pml4 == (PT + 0x1000) | 3 and pdpt == (PT + 0x2000) | 3,
            "root page-table pointers mismatch")
    for label, entry in (("PML4[0]", pml4), ("PDPT[0]", pdpt)):
        require((entry & US) == 0 and (entry & P) != 0, f"{label} supervisor/present")
        require((entry & (NX | PS)) == 0 and (entry & RW) != 0,
                f"{label} non-leaf W^X invariant")
    pd_addr = PT + 0x2000
    expected_pt = {0: PT + 0x5000, 2: PT + 0x4000, 8: PT + 0x6000, 16: PT + 0x3000}
    for i in range(512):
        pde = q(pd_addr + i * 8)
        require((pde & P) != 0 and (pde & US) == 0, f"PD[{i}] supervisor/present")
        if i in expected_pt:
            require(pde == expected_pt[i] | 3 and (pde & (PS | NX)) == 0,
                    f"PD[{i}] table pointer invariant")
        else:
            want = (i * 0x200000) | 0x83 | NX
            require(pde == want and (pde & PS) != 0 and (pde & RW) != 0
                    and (pde & NX) != 0, f"PD[{i}] 2MiB data leaf invariant")

    def leaf_check(entry, where, allow_rw=False):
        require((entry & P) != 0 and (entry & US) == 0, f"{where} supervisor/present")
        require((entry & PS) == 0, f"{where} unexpected PS")
        require(not ((entry & RW) and not (entry & NX)), f"{where} raw W+X")
        rw = bool(entry & RW)
        nx = bool(entry & NX)
        require(not (rw and not nx), f"{where} effective W+X")
        if not allow_rw:
            require(not rw, f"{where} writable payload mapping")
        return rw, nx

    exec_pages = set()
    pt_boot = PT + 0x5000
    for i in range(512):
        e = q(pt_boot + i * 8)
        addr = i * 0x1000
        if i == 0x100:
            require(e == addr | 1, f"PT_BOOT[{i:#x}] RX page mismatch")
            leaf_check(e, f"PT_BOOT[{i:#x}]")
            require(not (e & (RW | NX)), f"PT_BOOT[{i:#x}] must be RX")
            exec_pages.add(addr)
        elif i == 0x101:
            require(e == addr | 3 | NX, f"PT_BOOT[{i:#x}] RW+NX mismatch")
            leaf_check(e, f"PT_BOOT[{i:#x}]", allow_rw=True)
        elif i == 0x102:
            require(e == addr | 1 | NX, f"PT_BOOT[{i:#x}] R+NX mismatch")
            leaf_check(e, f"PT_BOOT[{i:#x}]")
        elif i < 0x100:
            require(e == addr | 1 | NX, f"PT_BOOT[{i:#x}] low R+NX mismatch")
            leaf_check(e, f"PT_BOOT[{i:#x}]")
        else:
            require(e == addr | 3 | NX, f"PT_BOOT[{i:#x}] RW+NX mismatch")
            leaf_check(e, f"PT_BOOT[{i:#x}]", allow_rw=True)

    pt_tables = PT + 0x6000
    for i in range(512):
        e = q(pt_tables + i * 8)
        require(e == ((PT + i * 0x1000) | 3 | NX),
                f"PT_TABLES[{i}] RW+NX identity mismatch")

    pt_stack = PT + 0x3000
    for i in range(512):
        e = q(pt_stack + i * 8)
        if i in (0, 15):
            require(e == 0, f"PT_STACK[{i}] guard page present")
            continue
        addr = 0x2000000 + i * 0x1000
        require(e == addr | 3 | NX, f"PT_STACK[{i}] RW+NX mismatch")
        leaf_check(e, f"PT_STACK[{i}]", allow_rw=True)

    # Scratch window [0x02008000,0x0200c000): PT_STACK entries 8..11, present RW+NX.
    for idx in range(8, 12):
        e = q(pt_stack + idx * 8)
        addr = 0x2000000 + idx * 0x1000
        require(e == addr | 3 | NX, f"scratch PT_STACK[{idx}] not present RW+NX")
        require((e & US) == 0 and (e & RW) != 0 and (e & NX) != 0,
                f"scratch PT_STACK[{idx}] permission mismatch")

    expected_payload_pages = {}
    for va, off, size, flags in img_segs:
        if 0x400000 <= va < 0x600000:
            for pa in range(va, va + size, 0x1000):
                expected_payload_pages[pa] = bool(flags & 1)
    require(expected_payload_pages, "image has no payload PT_LOAD pages")
    pt_payload = PT + 0x4000
    for i in range(512):
        e = q(pt_payload + i * 8)
        addr = 0x400000 + i * 0x1000
        if addr not in expected_payload_pages:
            require(e == 0, f"PT_PAYLOAD[{i}] unexpected present hole")
            continue
        require((e & P) != 0 and (e & US) == 0,
                f"PT_PAYLOAD[{i}] supervisor/present")
        rw, nx = leaf_check(e, f"PT_PAYLOAD[{i}]")
        if expected_payload_pages[addr]:
            require(not nx, f"PT_PAYLOAD[{i}] executable page marked NX")
            exec_pages.add(addr)
        else:
            require(nx, f"PT_PAYLOAD[{i}] non-executable page lacks NX")

    expected_exec = {0x100000}
    for va, off, size, flags in img_segs:
        if 0x400000 <= va < 0x600000 and (flags & 1):
            for pa in range(va, va + size, 0x1000):
                expected_exec.add(pa)
    require(exec_pages == expected_exec, "executable mapping whitelist mismatch")
    require(not any(SCRATCH_LO <= p < SCRATCH_HI for p in exec_pages),
            "scratch window is executable")

    idt14 = read(0x102000 + 14 * 16, 16)
    lo, sel, ist, typ, mid, hi, rsvd = struct.unpack("<HHBBHII", idt14)
    require(sel == 8 and ist == 1 and typ == 0x8e and rsvd == 0,
            "IDT[14] gate attributes mismatch")
    target = lo | (mid << 16) | (hi << 32)
    handler = read(target, 200)
    require(PF_EXIT_SEQ in handler, "PF handler lacks guarded-fault exit 0x43 sequence")
    require(OLD_RAW_BYTES in handler and OLD_RAW_BYTES2 in handler,
            "PF handler lacks 64-bit guard CR2 comparisons")
    require(PF_EXIT_SEQ[1] == 0x43, "guard exit value mismatch")
    return {
        "geometry": {
            "payload_segments": len(pay_segs),
            "image_segments": len(img_segs),
            "image_bytes": len(img),
            "payload_bytes": len(pay),
        },
        "guard_page_absent": q(pt_stack) == 0 and q(pt_stack + 15 * 8) == 0,
        "guard_exit_value": 0x43,
        "raw_0f05_hits": scan_raw_0f05(pay, pay_segs),
        "scratch_entries": [8, 9, 10, 11],
    }


def parse_qemu_status_text(text: str, expected: dict | None = None) -> dict:
    expected = expected or EXPECTED_QEMU
    lines = [x for x in text.splitlines() if x.strip()]
    require(bool(lines) and lines[0].startswith("qemu_version "),
            "qemu-status missing version line")
    version = lines[0][len("qemu_version "):].strip()
    require(version.startswith(expected["qemu_version_prefix"]),
            f"QEMU version not pinned 10.2.1: {version!r}")
    statuses = {}
    for line in lines[1:]:
        parts = line.split(None, 1)
        require(len(parts) == 2, f"malformed qemu-status line: {line!r}")
        label, token = parts[0], parts[1].strip()
        require(label not in statuses, f"duplicate qemu-status label: {label}")
        if token.startswith("signal:") or token == "timeout":
            raise CheckError(f"signal/timeout exit refused for {label}: {token}")
        m = re.fullmatch(r"exit:(\d{1,3})", token)
        require(m is not None, f"non-normal QEMU exit token refused for {label}: {token!r}")
        code = int(m.group(1))
        require(0 <= code <= 255, f"QEMU exit status out of range for {label}: {code}")
        statuses[label] = token
    require(set(statuses) == set(expected["statuses"]),
            f"qemu-status run set mismatch: {sorted(statuses)}")
    for label, want in expected["statuses"].items():
        require(statuses[label] == want,
                f"QEMU canary {label} mismatch: got {statuses[label]}, expected {want}")
    guest_tokens = {statuses[k] for k in ("guest64a", "guest64b", "guest128")}
    require(len(guest_tokens) == 1, f"guest repeat statuses disagree: {sorted(guest_tokens)}")
    guest_exit = int(guest_tokens.pop().split(":", 1)[1])
    require(guest_exit % 2 == 1, "isa-debug-exit status must be odd")
    guest_status = (guest_exit - 1) // 2
    require(65 <= guest_status <= 96,
            f"guest pass status outside stack-bucket range: {guest_status}")
    require(guest_status == expected["guest_status"],
            f"guest status differs from pinned expectation: {guest_status}")
    bucket = (guest_status - 64) * 512
    bounds = [bucket - 511, bucket]
    require(bucket == expected["stack_bucket_bytes"],
            f"stack bucket differs from pinned expectation: {bucket}")
    require(bounds == expected["stack_measured_bounds"],
            f"stack measured bounds differ: {bounds}")
    return {"qemu_version": version, "statuses": statuses,
            "guest_status": guest_status, "stack_bucket_bytes": bucket,
            "stack_measured_bounds": bounds}


def parse_hex_u64(value, label):
    require(isinstance(value, str) and value.startswith("0x"), f"{label} not hex string")
    return int(value, 16)


def check_scratch_layout(main_text: str, layout: dict):
    """Validate reserved ranges, guard pages, stack constants, and scratch clashes."""
    require(layout.get("schema") == 1
            and layout.get("name") == "bloodos-v3-guest-normal-stack",
            "stack layout schema/name mismatch")
    mapped = layout.get("stack_mapped")
    require(isinstance(mapped, list) and len(mapped) == 2, "stack_mapped malformed")
    mapped = tuple(parse_hex_u64(x, "stack_mapped") for x in mapped)
    require(mapped == STACK_MAPPED, "stack_mapped differs from pinned handoff")
    entry_rsp = parse_hex_u64(layout.get("entry_rsp"), "entry_rsp")
    rsp0 = parse_hex_u64(layout.get("rsp0"), "rsp0")
    require(entry_rsp == 0x02004FE8 and rsp0 == 0x02004FF0 and rsp0 - entry_rsp == 8,
            "entry_rsp/rsp0 trampoline mismatch")
    guards = [tuple(parse_hex_u64(x, "guard") for x in pair)
              for pair in layout.get("guard_ranges", [])]
    reserved = [tuple(parse_hex_u64(x, "reserved") for x in pair)
                for pair in layout.get("reserved_ranges", [])]
    require(guards == GUARD_RANGES, "guard_ranges differ from pinned handoff")
    require(reserved == RESERVED_RANGES, "reserved_ranges differ from pinned handoff")

    def overlap(a, b):
        return a[0] < b[1] and b[0] < a[1]

    scratch = (SCRATCH_LO, SCRATCH_HI)
    require(SCRATCH_HI - SCRATCH_LO == 16 * 1024, "scratch window is not 16 KiB")
    clashes = []
    regions = [("stack_mapped", mapped)] + \
        [(f"guard_{i}", g) for i, g in enumerate(guards)] + \
        [(f"reserved_{i}", r) for i, r in enumerate(reserved)] + \
        [("bitmap", (0x02006000, 0x02008000)),
         ("handoff_header", (0x02005180, 0x02005190))]
    for name, rng in regions:
        if overlap(scratch, rng):
            clashes.append(name)
    require(not clashes, f"scratch window clashes with: {clashes}")
    require(not any(overlap(scratch, r) for r in reserved),
            "scratch window unexpectedly overlaps reserved ranges")
    # Frozen handoff does not yet reserve the scratch window (open owner gap).
    scratch_reserved = any(overlap(scratch, r) for r in reserved)
    require(scratch_reserved is False,
            "frozen handoff unexpectedly reserves the scratch window")

    expected_decls = {
        "STACK_LOW": 0x02001000,
        "STACK_TOP": 0x02004FF0,
        "CANARY_END": 0x02004800,
        "HANDOFF_SLICE_HEADER": 0x02005180,
        "BITMAP_VADDR": 0x02006000,
        "GUEST_BUF_ADDR": SCRATCH_LO,
    }
    for name, value in expected_decls.items():
        m = re.search(rf"priv const {name}: u64 = (0x[0-9a-fA-F]+)u64;", main_text)
        require(m is not None, f"guest source missing {name} constant")
        require(int(m.group(1), 16) == value,
                f"guest source {name} differs from pinned value")
    require("Fixed 16 KiB non-stack writable guest window" in main_text
            and "entries 8..11" in main_text
            and "(0x02008000..0x0200c000)" in main_text,
            "guest scratch-window documentation marker missing")
    require("set_slice_header(mut words, GUEST_BUF_ADDR, 1u64)" in main_text,
            "guest does not use GUEST_BUF_ADDR in slice header")
    require(0x02005180 >= mapped[1] and 0x02005180 < 0x02008000,
            "handoff header mapping region invalid")
    return {
        "scratch_range": [hex(SCRATCH_LO), hex(SCRATCH_HI)],
        "scratch_bytes": SCRATCH_HI - SCRATCH_LO,
        "pt_stack_entries": [8, 9, 10, 11],
        "clashes": [],
        "reserved_in_frozen_handoff": False,
        "open_owner_gap": "boot/kernel must reserve/track the fixed scratch window before allocator sharing",
    }


def verify_preserved(root: Path):
    for rel, want in sorted(PRESERVED_FILES.items()):
        p = safe_file(root, rel)
        require(sha_file(p) == want, f"preserved version file changed: {rel}")
    for pin_rel, sums_rel in (
        ("boot/expected-sha256sums.v3", "boot/out/v3/SHA256SUMS"),
        ("boot/expected-sha256sums", "boot/out/SHA256SUMS"),
        ("boot/out/legacy-v1/SHA256SUMS", "boot/out/legacy-v1/SHA256SUMS"),
    ):
        require(safe_file(root, pin_rel).read_bytes() == safe_file(root, sums_rel).read_bytes(),
                f"{pin_rel} differs from {sums_rel}")
    return {"verified": True, "files": len(PRESERVED_FILES)}


def verify_strict_sources(root: Path, overlay: Path):
    # Explicit six-file parity with published guest-decoder-v1 overlay and the
    # opt-in overlay copies.
    for dec_rel, want in GUEST_DECODER_OVERLAY.items():
        require(OVERLAY_FILES[dec_rel[len("overlay/"):]] == want,
                f"overlay pin differs from guest-decoder-v1 pin: {dec_rel}")
        require(sha_file(safe_file(overlay, dec_rel[len("overlay/"):])) == want,
                f"overlay target source hash mismatch: {dec_rel}")
        require(sha_file(safe_file(root, "toolchain/guest-decoder-v1/" + dec_rel)) == want,
                f"published guest-decoder-v1 source mismatch: {dec_rel}")
    main = (overlay / "toolchain/boot_emit/main.blood").read_text()
    x86 = (overlay / "toolchain/boot_emit/x86.blood").read_text()
    tests = (overlay / "toolchain/boot_emit/x86_decode_tests.blood").read_text()
    scanner = (overlay / "evaluation/bloodos_eval/x86_code_purity.py").read_text()
    boot_test = (overlay / "boot/test.sh").read_text()
    patch1 = (overlay / "patches/0001-fix-startup-tail-instruction-count.patch").read_text()
    patch4 = (overlay / "patches/0004-startup-tail-instruction-count.patch").read_text()
    patch04 = (overlay / "patches/00-04-integrated.patch").read_text()
    for label, text in (("main", main), ("x86", x86), ("tests", tests),
                        ("scanner", scanner), ("boot test", boot_test),
                        ("patch 0001", patch1), ("patch 0004", patch4),
                        ("integrated patch", patch04)):
        require(RELAXED_MARKER not in text, f"relaxed marker present in {label}")
    require(OLD_RAW_SCAN_BLOCK not in main, "stale raw 0f05 byte scan present")
    require("x86.scan_segment" in main and "x86.validate_targets" in main,
            "instruction-aware strict emitter scan calls missing")
    require("payload executable segment contains a Linux syscall opcode" in main,
            "strict emitter syscall diagnostic missing")
    require(GOT_GUARD_X86 in x86 and "(pflags & 0x1fu8) != 0u8" in x86,
            "legacy GOT-prefix guard missing from overlay decoder")
    require(GOT_TEST_MARKER in tests, "legacy GOT-prefix guard test missing")
    require(STARTUP_TAIL_STALE not in tests, "stale startup-tail 4u64 present")
    require(STARTUP_TAIL_TEST in tests and STARTUP_TAIL_CONTEXT in tests,
            "startup-tail decoder test markers missing")
    require(STARTUP_TAIL_FIX in tests, "startup-tail 3u64 assertion missing")
    counts = re.findall(r"scan_tail\.instructions\s*==\s*(\d+)u64", tests)
    require(counts == ["3"], f"startup-tail instruction count must be [3], got {counts}")
    require(GOT_GUARD_SCANNER in scanner and 'return 0, "indirect_branch"' in scanner,
            "instruction-aware purity scanner weakened")
    require("instruction-aware emitter rejected" in boot_test,
            "instruction-aware boot purity marker missing")
    for label, p in (("0001", patch1), ("0004", patch4)):
        require(re.search(r"(?m)^-\s+assert scan_tail\.instructions == 4u64$", p)
                and re.search(r"(?m)^\+\s+assert scan_tail\.instructions == 3u64$", p),
                f"startup-tail patch {label} is not exact 4u64 -> 3u64")
        require(set(re.findall(r"(?m)^-\s*assert scan_tail\.instructions == (\d+)u64", p)) == {"4"}
                and set(re.findall(r"(?m)^\+\s*assert scan_tail\.instructions == (\d+)u64", p)) == {"3"},
                f"patch {label} carries stale/ambiguous instruction counts")
    require(re.search(r"(?m)^--- a/toolchain/boot_emit/x86_decode_tests\.blood$", patch4)
            and re.search(r"(?m)^\+\+\+ b/toolchain/boot_emit/x86_decode_tests\.blood$", patch4),
            "canonical 0004 patch is not repo-relative")
    require(re.search(r"(?m)^--- a/x86_decode_tests\.blood$", patch1),
            "frozen 0001 patch is not path-local")
    plus04 = set(re.findall(r"(?m)^\+.*scan_tail\.instructions\s*==\s*(\d+)u64", patch04))
    require(plus04 == {"3"} and not re.search(r"(?m)^\+.*scan_tail\.instructions\s*==\s*4u64", patch04),
            "integrated patch lacks exact 3u64 startup-tail correction")
    require("x86.scan_segment" in patch04 and "x86.validate_targets" in patch04,
            "integrated patch lacks instruction-aware strict validation")
    hashes = {
        "fixed_decoder_tests_sha256": sha_file(overlay / "toolchain/boot_emit/x86_decode_tests.blood"),
        "patch_0001_sha256": sha_file(overlay / "patches/0001-fix-startup-tail-instruction-count.patch"),
        "patch_0004_sha256": sha_file(overlay / "patches/0004-startup-tail-instruction-count.patch"),
        "integrated_patch_sha256": sha_file(overlay / "patches/00-04-integrated.patch"),
    }
    require(hashes["fixed_decoder_tests_sha256"] == EXPECTED_FIXED_TESTS,
            "fixed decoder tests hash mismatch")
    require(hashes["patch_0001_sha256"] == EXPECTED_PATCH_0001,
            "patch 0001 hash mismatch")
    require(hashes["patch_0004_sha256"] == EXPECTED_PATCH_0004,
            "patch 0004 hash mismatch")
    require(hashes["integrated_patch_sha256"] == EXPECTED_INTEGRATED_PATCH,
            "integrated patch hash mismatch")
    return {
        "strict_scan_present": True, "raw_scan_absent": True,
        "relaxed_marker_absent": True, "got_guard_present": True,
        "startup_tail_instructions": 3, "startup_tail_stale_refused": True,
        "canonical_0004_patch_present": True, "integrated_patch_fixed": True,
        **hashes,
    }


def verify_integration_patch(overlay: Path):
    patch_text = (overlay / "guest/integration.patch").read_text()
    map_expected = {
        "boot/tests/guest-tasks/guest/main.blood": "guest/source/guest/main.blood",
        "boot/tests/guest-tasks/guest/package.blood": "guest/source/guest/package.blood",
        "boot/tests/guest-tasks/guest/ipc_guest.blood": "guest/source/guest/ipc_guest.blood",
        "boot/tests/guest-tasks/guest/scheduler_guest.blood": "guest/source/guest/scheduler_guest.blood",
        "boot/tests/guest-tasks/guard/guard.blood": "guest/source/guard/guard.blood",
        "boot/tests/guest-tasks/guard/package.blood": "guest/source/guard/package.blood",
        "boot/tests/guest-tasks/README.md": "guest/source/integration-README.md",
    }
    sections = re.split(r"(?m)^diff --git ", patch_text)
    seen = set()
    for section in sections:
        if not section.strip():
            continue
        lines = section.splitlines()
        m = re.match(r"a/(\S+) b/(\S+)", lines[0])
        require(m is not None and m.group(1) == m.group(2), "integration.patch header malformed")
        key = m.group(2)
        require(key in map_expected, f"integration.patch unexpected file {key}")
        added, in_hunk, hunks = [], False, 0
        for line in lines:
            if line.startswith("@@"):
                require(re.match(r"^@@ -\d+(?:,\d+)? \+\d+(?:,\d+)? @@", line),
                        "integration.patch malformed hunk header")
                in_hunk = True
                hunks += 1
                continue
            if not in_hunk:
                continue
            if line.startswith("+"):
                added.append(line[1:])
            elif line.startswith("-"):
                raise CheckError("integration.patch contains deletion")
            elif line.startswith("\\"):
                raise CheckError("integration.patch no-newline marker")
            elif line and not line.startswith(" "):
                raise CheckError("integration.patch malformed hunk line")
        require(hunks == 1, "integration.patch new file must have one hunk")
        actual = (overlay / map_expected[key]).read_text()
        require("\n".join(added) + "\n" == actual,
                f"integration.patch stale versus {map_expected[key]}")
        seen.add(key)
    require(seen == set(map_expected), "integration.patch missing files")
    return len(seen)


def verify_guest_source_parity(root: Path, overlay: Path):
    input_log = parse_sha_lines(overlay.parent / "evidence/runtime/logs/input-sha256.txt")
    require(sha_file(overlay.parent / "evidence/runtime/logs/input-sha256.txt")
            == EXPECTED_RUNTIME_INPUT_LOG_SHA, "runtime input log hash mismatch")
    require(len(input_log) == 12 and set(input_log) == set(RUNTIME_INPUTS),
            "runtime input log path set mismatch")
    hashes = {}
    for key, want in RUNTIME_INPUTS.items():
        require(input_log[key] == want, f"runtime input log hash mismatch: {key}")
        kind, rel = RUNTIME_INPUT_LOCAL[key]
        base = overlay if kind == "overlay" else root
        actual = sha_file(safe_file(base, rel))
        require(actual == want, f"source parity mismatch: {rel}")
        if kind == "published":
            require(PUBLISHED_FILES[rel] == actual, f"published source pins mismatch: {rel}")
        else:
            require(OVERLAY_FILES[rel] == actual, f"overlay source pins mismatch: {rel}")
        hashes[rel] = actual
    # Guest/guard source package and namespace wiring.
    main = (overlay / "guest/source/guest/main.blood").read_text()
    guard = (overlay / "guest/source/guard/guard.blood").read_text()
    sched_guest = (overlay / "guest/source/guest/scheduler_guest.blood").read_text()
    ipc_guest = (overlay / "guest/source/guest/ipc_guest.blood").read_text()
    require("namespace guest.tasks;" in main
            and "scheduler.Scheduler.init_guest" in main
            and "ipc.Realm.init_guest" in main
            and "guest.tasks.main" in (overlay / "guest/source/guest/package.blood").read_text(),
            "guest source does not wire published scheduler/ipc namespaces")
    require("namespace guest.guard;" in guard and "STACK_GUARD: u64 = 0x2000000u64" in guard
            and "0x41u8" in guard, "guard probe source marker mismatch")
    require("namespace scheduler;" in sched_guest and "pub fn Scheduler.init_guest" in sched_guest,
            "scheduler init shim missing")
    require("namespace ipc;" in ipc_guest and "pub fn Realm.init_guest" in ipc_guest,
            "ipc init shim missing")
    return {"match_runtime_input_log": True, "count": len(hashes),
            "hashes": hashes,
            "real_guest_sources": ["components/scheduler/scheduler.blood",
                                   "components/ipc/ipc.blood",
                                   "guest/source/guest/main.blood"]}


def verify_overlay_canary(overlay: Path, pins, geometry, scans, static_stack):
    logs = overlay / "guest/evidence/logs"
    qemu = parse_qemu_status_text((logs / "qemu-status.txt").read_text())
    for label in ("guard64", "guest64a", "guest64b", "guest128"):
        require((logs / f"qemu-{label}.err").read_bytes() == b"",
                f"overlay qemu stderr not empty: {label}")
    artifact_log = parse_sha_lines(logs / "artifact-sha256.txt")
    require(artifact_log == {**ARTIFACTS, "boot-emit": EXPECTED_RECORDED_BOOT_EMIT},
            "recorded overlay artifact log mismatch")
    results = load_json(overlay / "guest/evidence/results.json")
    static_headroom = EXPECTED_ORACLE_STATIC_STACK["available_stack_bytes"] - \
        EXPECTED_ORACLE_STATIC_STACK["estimated_reserved_upper_bytes"]
    runtime_headroom = EXPECTED_ORACLE_STATIC_STACK["available_stack_bytes"] - \
        qemu["stack_bucket_bytes"]
    require(static_headroom == 4128 and runtime_headroom == 3568,
            "headroom arithmetic mismatch")
    expected_results = {
        "qemu_status": qemu["statuses"],
        "guest_status": qemu["guest_status"],
        "stack_bucket_bytes": qemu["stack_bucket_bytes"],
        "stack_measured_bounds": qemu["stack_measured_bounds"],
        "component_inputs": {
            "components/scheduler/scheduler.blood": PUBLISHED_FILES["components/scheduler/scheduler.blood"],
            "components/ipc/ipc.blood": PUBLISHED_FILES["components/ipc/ipc.blood"],
            "toolchain/boot_emit/main.blood": PUBLISHED_FILES["toolchain/boot_emit/main.blood"],
            "toolchain/boot_emit/package.blood": PUBLISHED_FILES["toolchain/boot_emit/package.blood"],
        },
        "guest_artifacts": geometry["guest"],
        "guard_artifacts": geometry["guard"],
        "decoded_syscall_instructions": 0,
        "raw_0f05_byte_offsets_noninstruction":
            scans["guest-tasks"]["raw_0f05_byte_offsets_noninstruction"],
        "static_stack": EXPECTED_ORACLE_STATIC_STACK,
        "v3_emitted_wx_static_check": True,
        "stack_headroom_upper_bound_bytes": runtime_headroom,
        "artifact_hashes": {**ARTIFACTS, "boot-emit": EXPECTED_RECORDED_BOOT_EMIT},
    }
    require(results == expected_results, "recorded overlay results.json mismatch")
    wx = (logs / "wx-check.log").read_text()
    require(wx.count("emitted_wx_static_ok") == 2, "overlay W^X static log incomplete")
    check_log = (logs / "check-evidence.log").read_text()
    require(check_log.startswith("check_evidence: PASS "), "overlay check-evidence PASS absent")
    require(json.loads(check_log[len("check_evidence: PASS "):]) == results,
            "overlay check-evidence JSON differs from results.json")
    require(EXPECTED_RECORDED_BOOT_EMIT != EXPECTED_BOOT_EMIT,
            "recorded relaxed emitter must differ from strict runtime emitter")
    return {
        "qemu": qemu,
        "static_headroom_bytes": static_headroom,
        "runtime_headroom_upper_bound_bytes": runtime_headroom,
        "recorded_boot_emit_sha256": EXPECTED_RECORDED_BOOT_EMIT,
        "recorded_only": True,
        "qemu_reexecuted": False,
    }


def verify_stack_unknown_json(stack, payload_sha, payload_size):
    expected = EXPECTED_STATIC_STACK_UNKNOWN
    require(stack.get("status") == expected["status"]
            and stack.get("reason") == expected["reason"]
            and stack.get("tool") == "stackcheck",
            "static stack status/reason/tool not honest UNKNOWN")
    require(stack.get("input", {}).get("sha256") == payload_sha
            and stack.get("input", {}).get("size") == payload_size,
            "stackcheck input payload hash/size mismatch")
    ana, bounds = stack.get("analysis", {}), stack.get("bounds", {})
    require(ana.get("max_stack_allocation_bytes") == expected["known_allocation_lower_bound_bytes"]
            and ana.get("max_stack_memory_reference_bytes") == expected["max_stack_memory_reference_bytes"]
            and ana.get("max_stack_memory_reference_bytes") != None
            and ana.get("available_stack_bytes") == expected["available_bytes"]
            and ana.get("headroom_bytes") == expected["headroom_bytes"]
            and ana.get("unknown_reachable_count") == expected["unknown_reachable_count"]
            and ana.get("call_graph_cyclic") is False
            and ana.get("call_edges_got_resolved") == 645
            and ana.get("status") == "UNKNOWN",
            "static stack bounds/unknowns mismatch")
    require(len(ana.get("reachable_unknowns", [])) == 5
            and bounds.get("available_bytes") == 16360
            and bounds.get("headroom_bytes") == 3961
            and bounds.get("lowest_stack_address") == 33562489
            and bounds.get("fits_mapped_stack") is True,
            "static stack bounds detail mismatch")
    return {
        "tool": "stackcheck", "status": "UNKNOWN", "reason": stack["reason"],
        "full_stack_safety_pass": False,
        "known_allocation_lower_bound_bytes": ana["max_stack_allocation_bytes"],
        "max_stack_memory_reference_bytes": ana["max_stack_memory_reference_bytes"],
        "unknown_reachable_count": ana["unknown_reachable_count"],
        "available_bytes": ana["available_stack_bytes"],
        "headroom_bytes": ana["headroom_bytes"],
        "runtime_canary_resolves_static_unknown": False,
    }


def verify_runtime(rt: Path, pins, geometry, scans, static_stack, overlay):
    for rel, want in RUNTIME_FILES.items():
        p = safe_file(rt, rel)
        require(sha_file(p) == want, f"runtime evidence hash mismatch: {rel}")
    manifest = load_json(safe_file(rt, "MANIFEST.json"))
    require(sha_file(safe_file(rt, "MANIFEST.json")) == EXPECTED_RUNTIME_MANIFEST_SHA,
            "runtime MANIFEST.json hash mismatch")
    require(manifest.get("schema") == 1
            and manifest.get("type") == "task_guest_v1_sanitized_runtime_evidence"
            and manifest.get("file_count") == len(RUNTIME_FILES)
            and manifest.get("files") == RUNTIME_FILES
            and manifest.get("copied_binaries") is False,
            "runtime evidence MANIFEST.json mismatch")
    require(sha_file(safe_file(rt, "provenance.json")) == EXPECTED_RUNTIME_PROVENANCE_SHA
            and sha_file(safe_file(rt, "emitter-provenance.json")) == EXPECTED_RUNTIME_EMITTER_PROVENANCE_SHA
            and sha_file(safe_file(rt, "oracle.json")) == EXPECTED_RUNTIME_ORACLE_SHA
            and sha_file(safe_file(rt, "stack.json")) == EXPECTED_RUNTIME_STACK_SHA,
            "runtime JSON anchor hash mismatch")
    prov = load_json(rt / "provenance.json")
    emit = load_json(rt / "emitter-provenance.json")
    oracle = load_json(rt / "oracle.json")
    stack = load_json(rt / "stack.json")

    require(prov.get("schema") == 1 and prov.get("type") == "team_task_runtime_provenance"
            and prov.get("status") == "PASS", "runtime provenance status/schema mismatch")
    require(prov.get("pins") == {"path": ".bloodos/work/team-task-runtime/pins.json",
                                 "sha256": EXPECTED_RUNTIME_PINS_SHA,
                                 "input_files": EXPECTED_PINS_INPUT_FILES},
            "runtime provenance pins record mismatch")
    require(prov.get("stage") == {"entries": 255,
                                  "manifest_sha256": EXPECTED_RUNTIME_STAGE_MANIFEST_SHA},
            "runtime provenance stage record mismatch")
    require(prov.get("archive_preserved") == {
        "legacy_v1_manifest_sha256": PRESERVED_FILES["boot/out/legacy-v1/SHA256SUMS"],
        "v2_manifest_sha256": PRESERVED_FILES["boot/expected-sha256sums"],
        "v3_manifest_sha256": PRESERVED_FILES["boot/expected-sha256sums.v3"],
        "v3_pin_manifest_sha256": PRESERVED_FILES["boot/expected-sha256sums.v3"],
        "verified": True,
    }, "runtime provenance archive record mismatch")
    require(prov.get("decoder_blood_tests") == "13/13"
            and prov.get("combined_static_fixtures") == "50/50"
            and prov.get("combined_fixture_regressions") == "50/50"
            and prov.get("got_prefix_fixture_regressions") == "23/23"
            and prov.get("static_model_check") == "PASS"
            and prov.get("wx_static_ok_count") == 2,
            "runtime provenance summary counters mismatch")
    require(prov.get("toolchain_pins") == {
        "patched_blood_sha256": "5b1a8e55c8954fa9ff90a10a3bd6ab758d785235d8f31c34a4ea1b9e2cc98749",
        "patched_std_store_k2_sha256": "d61d7221ffbdcd7d137019899f48aa71cc6eff8559faaeb5b0adb3a71d9216dc",
    }, "runtime provenance toolchain pins mismatch")
    co = prov.get("combined_overlay", {})
    for key in ("applied_exact", "series_exact", "integrated_exact",
                "frozen_integrated_exact", "got_legacy_prefix_guard",
                "got_guard_tests_present", "startup_tail_fix_present",
                "scanner_guard_present", "relaxed_scan_excluded"):
        require(co.get(key) is True, f"runtime combined overlay flag not true: {key}")
    for key in ("raw_scan_present", "relaxed_marker_present"):
        require(co.get(key) is False, f"runtime combined overlay flag not false: {key}")
    require(co.get("integrated_patch", {}).get("sha256") == EXPECTED_INTEGRATED_PATCH
            and co.get("frozen_integrated_patch", {}).get("sha256") == EXPECTED_FROZEN_INTEGRATED_PATCH
            and co.get("startup_tail_patch", {}).get("sha256") == EXPECTED_PATCH_0004
            and co.get("pre_fix_overlay_sha256") == EXPECTED_PRE_FIX_TESTS,
            "runtime combined overlay patch anchors mismatch")
    strict = prov.get("strict_emitter", {})
    require(strict.get("got_legacy_prefix_guard") is True
            and strict.get("startup_tail_fix_present") is True
            and strict.get("raw_scan_present") is False
            and strict.get("relaxed_marker_present") is False,
            "runtime strict emitter flags mismatch")
    expected_sources = {
        "main.blood": OVERLAY_FILES["toolchain/boot_emit/main.blood"],
        "package.blood": PUBLISHED_FILES["toolchain/boot_emit/package.blood"],
        "x86.blood": OVERLAY_FILES["toolchain/boot_emit/x86.blood"],
        "x86_decode_tests.blood": OVERLAY_FILES["toolchain/boot_emit/x86_decode_tests.blood"],
    }
    for name, digest in expected_sources.items():
        require(strict["sources"][name]["sha256"] == digest,
                f"runtime strict source hash mismatch: {name}")
        require(emit["emitter_sources"][name]["sha256"] == digest,
                f"runtime emitter provenance source mismatch: {name}")
    dec = prov.get("decoder_runtime_provenance", {})
    require(dec.get("emitter_matches_passing_decoder_runtime") is True
            and dec.get("fresh_boot_emit_sha256") == EXPECTED_BOOT_EMIT
            and dec.get("passing_boot_emit_sha256") == EXPECTED_BOOT_EMIT
            and dec.get("fixed_x86_decode_tests_sha256") == EXPECTED_FIXED_TESTS
            and dec.get("pre_fix_x86_decode_tests_sha256") == EXPECTED_PRE_FIX_TESTS
            and dec.get("fresh_check_log_ok") is True
            and dec.get("emitter_provenance_sha256") == EXPECTED_RUNTIME_EMITTER_PROVENANCE_SHA
            and dec.get("runtime_patch", {}).get("sha256") == EXPECTED_PATCH_0001
            and dec.get("handoff", {}).get("sha256") == "c6a184908f4f6969b25baf06ec74a59fecc803940b8a6f01c42a52d77c2bc331"
            and dec.get("original_failure_log", {}).get("sha256") == "9c68f6a2d721e63172c308efd228f0954e1f135cb6d85533f703e61974483906"
            and dec.get("passing_test_log", {}).get("sha256") == EXPECTED_RUNTIME_DECODER_PASS_LOG_SHA,
            "runtime decoder provenance mismatch")
    require(dec.get("fresh_test_summary") == {
        "executed": 13, "failed": 0, "passed": 13, "picked": 13,
        "refused": 0, "skipped": 0, "summary_line": EXPECTED_PASSING_SUMMARY,
    }, "runtime decoder test summary mismatch")
    ep = prov.get("emitter_provenance", {})
    require(ep.get("artifact_sha256") == EXPECTED_BOOT_EMIT
            and ep.get("build_sha256") == {"build1": EXPECTED_BOOT_EMIT,
                                           "build2": EXPECTED_BOOT_EMIT}
            and ep.get("built_from_staged_combined_sources") is True
            and ep.get("deterministic_rebuild") is True
            and ep.get("old_relaxed_handle_rejected") is True
            and ep.get("old_relaxed_sha256") == EXPECTED_RECORDED_BOOT_EMIT
            and ep.get("pre_fix_source_refused") is True
            and ep.get("pre_qemu_verified") is True
            and ep.get("recorded_before_guest_artifacts") is True
            and ep.get("sha256") == EXPECTED_RUNTIME_EMITTER_PROVENANCE_SHA
            and ep.get("path") == "emitter-provenance.json",
            "runtime emitter provenance summary mismatch")
    require(prov.get("combined_overlay", {}).get("relaxed_scan_excluded") is True,
            "runtime relaxed scan exclusion missing")

    # Emitter provenance document.
    require(emit.get("schema") == 1
            and emit.get("type") == "team_task_runtime_emitter_provenance"
            and emit.get("status") == "COMPILED"
            and emit.get("boot_emit_sha256") == EXPECTED_BOOT_EMIT
            and emit.get("build_sha256") == {"build1": EXPECTED_BOOT_EMIT,
                                             "build2": EXPECTED_BOOT_EMIT}
            and emit.get("deterministic_rebuild") is True
            and emit.get("old_relaxed_handle_rejected") is True
            and emit.get("old_relaxed_sha256") == EXPECTED_RECORDED_BOOT_EMIT
            and emit.get("input_log_sha256") == EXPECTED_RUNTIME_INPUT_LOG_SHA
            and emit.get("pins_sha256") == EXPECTED_RUNTIME_PINS_SHA
            and emit.get("stage_entries") == 255
            and emit.get("stage_manifest_sha256") == EXPECTED_RUNTIME_STAGE_MANIFEST_SHA,
            "runtime emitter-provenance.json mismatch")
    require(emit.get("combined_overlay", {}).get("startup_tail_patch", {}).get("sha256")
            == EXPECTED_PATCH_0004
            and emit.get("combined_overlay", {}).get("integrated_patch", {}).get("sha256")
            == EXPECTED_INTEGRATED_PATCH
            and emit.get("combined_overlay", {}).get("frozen_integrated_patch", {}).get("sha256")
            == EXPECTED_FROZEN_INTEGRATED_PATCH,
            "runtime emitter-provenance combined patch mismatch")
    edec = emit.get("decoder_runtime_provenance", {})
    require(edec.get("fresh_emitter_sha256") == EXPECTED_BOOT_EMIT
            and edec.get("fixed_x86_decode_tests_sha256") == EXPECTED_FIXED_TESTS
            and edec.get("runtime_patch", {}).get("sha256") == EXPECTED_PATCH_0001
            and edec.get("passing_boot_emit_sha256") == EXPECTED_BOOT_EMIT,
            "runtime emitter-provenance decoder runtime mismatch")

    # Oracle host-static and guest observable separation.
    require(oracle.get("status") == "PASS"
            and oracle.get("qemu_reexecuted_here") is False
            and "host-static" in oracle.get("scope", "")
            and oracle.get("semantic_model") == EXPECTED_SEMANTIC
            and oracle.get("artifacts") == EXPECTED_GEOMETRY
            and oracle.get("scans") == EXPECTED_SCANS
            and oracle.get("static_stack") == EXPECTED_ORACLE_STATIC_STACK
            and oracle.get("qemu_status_recorded") == EXPECTED_QEMU["statuses"]
            and oracle.get("stack") == {"runtime_headroom_upper_bound_bytes": 3568,
                                        "stack_bucket_bytes": 12800,
                                        "static_headroom_bytes": 4128}
            and oracle.get("boot_emit_absent") is True
            and oracle.get("emitter") == {"local_patch_exact": True,
                                          "tracked_scan_present": True}
            and oracle.get("pinned_files") == 19
            and oracle.get("integration_patch_files") == 7
            and oracle.get("source_logs") == {"artifact_entries": 5, "input_files": 10},
            "runtime oracle.json mismatch")
    oracle_log = (rt / "logs/oracle.log").read_text().strip()
    require(oracle_log.startswith("oracle: PASS "), "runtime oracle log missing PASS")
    require(json.loads(oracle_log[len("oracle: PASS "):]) == oracle,
            "runtime oracle log JSON differs from oracle.json")
    oracle_tests = (rt / "logs/oracle-tests.log").read_text()
    require("Ran 14 tests" in oracle_tests and oracle_tests.rstrip().endswith("OK")
            and "FAILED" not in oracle_tests,
            "runtime oracle negative tests log mismatch")
    ev = prov.get("event_oracle", {})
    require(ev.get("oracle_json_sha256") == EXPECTED_RUNTIME_ORACLE_SHA
            and ev.get("qemu_reexecuted_by_oracle") is False
            and ev.get("semantic_model") == EXPECTED_SEMANTIC
            and ev.get("boot_emit_absent_in_historical_inputs") is True
            and ev.get("local_relaxation_patch_exact") is True
            and ev.get("tracked_scan_present") is True,
            "runtime event oracle provenance mismatch")

    # QEMU tokens are exit-status only; empty stderr.
    qemu_text = (rt / "logs/qemu-status.txt").read_text()
    qemu = parse_qemu_status_text(qemu_text)
    require(qemu_text == (overlay / "guest/evidence/logs/qemu-status.txt").read_text(),
            "runtime/overlay QEMU token log differs")
    require(prov.get("qemu") == {"qemu_version": "qemu_version " + qemu["qemu_version"],
                                 "statuses": qemu["statuses"]},
            "runtime provenance QEMU statuses mismatch")
    for label in ("guard64", "guest64a", "guest64b", "guest128"):
        require((rt / "logs" / f"qemu-{label}.err").read_bytes() == b"",
                f"runtime qemu stderr not empty: {label}")
    require("QEMU emulator version 10.2.1" in qemu["qemu_version"],
            "runtime QEMU version not 10.2.1")

    # W^X/check logs.
    wx = (rt / "logs/wx-check.log").read_text()
    require(wx.count("emitted_wx_static_ok") == 2, "runtime W^X static log incomplete")
    for name in ("check-emit.log", "check-guest.log", "check-guard.log"):
        require((rt / "logs" / name).read_text().strip() == "ok: check",
                f"runtime {name} mismatch")
    require((rt / "logs/emit-guest.log").read_bytes() == b""
            and (rt / "logs/emit-guard.log").read_bytes() == b"",
            "runtime emit logs not empty")
    require((rt / "logs/test-emit.log").read_text().strip() == EXPECTED_PASSING_SUMMARY
            and sha_file(rt / "logs/test-emit.log") == EXPECTED_RUNTIME_DECODER_PASS_LOG_SHA,
            "runtime decoder test log mismatch")
    reg = (rt / "logs/code-validation-regressions.log").read_text()
    require("FAIL " not in reg and "got_prefix_cases: 23/23" in reg
            and "combined_fixture_regressions: 50/50" in reg,
            "runtime compiled emitter regression log mismatch")
    static_log = (rt / "logs/combined-static-check.log").read_text()
    require("FAIL" not in static_log
            and "combined_static_model_check: PASS fixtures=50/50" in static_log,
            "runtime combined static model log mismatch")
    stack_log = (rt / "logs/stackcheck.log").read_text()
    require("UNKNOWN (unresolved_reachable_stack_or_call_unknown)" in stack_log
            and "max_stack_depth=12399 available=16360 headroom=3961" in stack_log
            and "unknowns: reachable=5" in stack_log,
            "runtime stackcheck UNKNOWN log mismatch")
    pre = (rt / "logs/verify-emitter-pre-qemu.log").read_text()
    require("PRE-QEMU PASS boot_emit=" + EXPECTED_BOOT_EMIT in pre
            and "fixtures=50/50 got_prefix=23/23" in pre
            and "provenance_sha256=" + EXPECTED_RUNTIME_EMITTER_PROVENANCE_SHA in pre,
            "runtime pre-QEMU verify log mismatch")
    rec = (rt / "logs/record-emitter.log").read_text()
    require("RECORDED boot_emit=" + EXPECTED_BOOT_EMIT in rec
            and "stage=" + EXPECTED_RUNTIME_STAGE_MANIFEST_SHA in rec,
            "runtime record-emitter log mismatch")
    vr = (rt / "logs/verify-run.log").read_text()
    require(vr.startswith("verify_run: PASS ")
            and "strict_emit=" + EXPECTED_BOOT_EMIT in vr
            and "static_stack=UNKNOWN runtime_bucket=12800" in vr,
            "runtime verify-run log mismatch")
    require((rt / "logs/boot-emit-build-sha256.txt").read_text() ==
            f"build1 {EXPECTED_BOOT_EMIT}\nbuild2 {EXPECTED_BOOT_EMIT}\n",
            "runtime emitter rebuild hash log mismatch")
    require((rt / "logs/record-inputs.log").read_text().strip()
            .endswith("entries=12"), "runtime record-inputs log mismatch")
    runtime_art = parse_sha_lines(rt / "logs/artifact-sha256.txt")
    require(runtime_art == {**ARTIFACTS, "boot-emit": EXPECTED_BOOT_EMIT},
            "runtime artifact log mismatch")
    require(runtime_art["boot-emit"] !=
            parse_sha_lines(overlay / "guest/evidence/logs/artifact-sha256.txt")["boot-emit"],
            "runtime and recorded overlay emitter hashes not distinct")

    # Static stack UNKNOWN never erased by canaries.
    stack_summary = verify_stack_unknown_json(
        stack, ARTIFACTS["guest-tasks-payload.elf"], EXPECTED_GEOMETRY["guest"]["payload_bytes"])
    se = prov.get("stack_evidence", {})
    st = se.get("static", {})
    require(st.get("status") == "UNKNOWN"
            and st.get("full_stack_safety_pass") is False
            and st.get("reason") == "unresolved_reachable_stack_or_call_unknown"
            and st.get("known_allocation_lower_bound_bytes") == 12399
            and st.get("max_stack_memory_reference_bytes") == 12391
            and st.get("unknown_reachable_count") == 5
            and st.get("available_bytes") == 16360
            and st.get("headroom_bytes") == 3961
            and st.get("accounting", {}).get("path_total_depth_bytes") == 12399
            and se.get("stack_json_sha256") == EXPECTED_RUNTIME_STACK_SHA,
            "runtime provenance static stack mismatch")
    canaries = se.get("runtime_canaries", {})
    require(canaries.get("guest_status") == 89
            and canaries.get("stack_bucket_bytes") == 12800
            and canaries.get("stack_measured_bounds") == [12289, 12800]
            and canaries.get("stack_headroom_upper_bound_bytes") == 3568
            and canaries.get("qemu_status") == qemu["statuses"]
            and canaries.get("separate_from_static_bounds") is True,
            "runtime canary evidence mismatch")
    sep = se.get("separation", {})
    require(sep.get("known_allocation_bound_within_runtime_bucket") is True
            and sep.get("runtime_canary_resolves_static_unknowns") is False
            and sep.get("runtime_canary_within_static_available_stack") is True
            and sep.get("static_status") == "UNKNOWN",
            "runtime canary/static separation mismatch")
    tsf = se.get("team_stack_fix_evidence", {})
    require(tsf.get("guest_status") == "UNKNOWN"
            and tsf.get("guest_known_allocation_bound_bytes") == 12399
            and tsf.get("guest_unknown_reachable_count") == 5
            and tsf.get("layout_sha256") == EXPECTED_LAYOUT_SHA,
            "runtime stack-fix evidence mismatch")
    require(prov.get("guest_payloads", {}).get("geometry") == EXPECTED_GEOMETRY
            and prov.get("guest_payloads", {}).get("scans") == EXPECTED_SCANS
            and prov.get("guest_payloads", {}).get("oracle_static_frame_model")
            == EXPECTED_ORACLE_STATIC_STACK
            and prov.get("guest_payloads", {}).get("input_log_sha256")
            == EXPECTED_RUNTIME_INPUT_LOG_SHA,
            "runtime guest payload provenance mismatch")
    # Known allocation bound lies within QEMU canary bucket, but canary never resolves UNKNOWN.
    require(12289 <= 12399 <= 12800,
            "known allocation bound outside runtime canary bucket")
    return {
        "qemu": qemu,
        "static_stack": stack_summary,
        "emitter": {"strict": EXPECTED_BOOT_EMIT,
                    "recorded_overlay": EXPECTED_RECORDED_BOOT_EMIT,
                    "distinct": True},
        "oracle": {"status": "PASS", "qemu_reexecuted_here": False,
                   "semantic_model": EXPECTED_SEMANTIC,
                   "qemu_observable": False},
    }


def verify_pins_and_stage(root: Path, lane: Path, overlay: Path):
    pins_path = safe_file(lane, "pins.json")
    require(sha_file(pins_path) == EXPECTED_PINS_SHA, "pins.json hash mismatch")
    pins = load_json(pins_path)
    require(pins.get("schema") == 1 and pins.get("type") == "task_guest_v1_pins",
            "pins schema/type mismatch")
    require(pins.get("published_files") == PUBLISHED_FILES, "pins published_files mismatch")
    require(pins.get("preserved_files") == PRESERVED_FILES, "pins preserved_files mismatch")
    require(pins.get("overlay_files") == OVERLAY_FILES, "pins overlay_files mismatch")
    require(pins.get("tool_files") == TOOL_FILES, "pins tool_files mismatch")
    require(pins.get("runtime_evidence_files") == RUNTIME_FILES,
            "pins runtime_evidence_files mismatch")
    require(pins.get("runtime_manifest_sha256") == EXPECTED_RUNTIME_MANIFEST_SHA,
            "pins runtime manifest hash mismatch")
    exp = pins.get("expected", {})
    require(exp.get("artifact_geometry") == EXPECTED_GEOMETRY,
            "pins artifact geometry mismatch")
    require(exp.get("scans") == EXPECTED_SCANS, "pins scans mismatch")
    require(exp.get("oracle_static_stack") == EXPECTED_ORACLE_STATIC_STACK,
            "pins oracle static stack mismatch")
    require(exp.get("static_stack_unknown") == EXPECTED_STATIC_STACK_UNKNOWN,
            "pins static stack UNKNOWN mismatch")
    require(exp.get("qemu_observable", {}).get("statuses") == EXPECTED_QEMU["statuses"]
            and exp.get("qemu_observable", {}).get("qemu_version_prefix")
            == EXPECTED_QEMU["qemu_version_prefix"]
            and exp.get("qemu_observable", {}).get("guest_status") == 89
            and exp.get("qemu_observable", {}).get("stack_bucket_bytes") == 12800
            and exp.get("qemu_observable", {}).get("stack_measured_bounds") == [12289, 12800],
            "pins QEMU observable summary mismatch")
    require(exp.get("recorded_overlay_boot_emit_sha256") == EXPECTED_RECORDED_BOOT_EMIT
            and exp.get("runtime_strict_boot_emit_sha256") == EXPECTED_BOOT_EMIT,
            "pins emitter anchors mismatch")
    require(exp.get("startup_tail_instructions") == 3
            and exp.get("integration_patch_files") == 7,
            "pins startup-tail/integration count mismatch")
    require(exp.get("headroom") == {"min_headroom_bytes": 1024,
                                    "runtime_headroom_upper_bound_bytes": 3568,
                                    "static_headroom_bytes": 4128},
            "pins headroom mismatch")
    require(exp.get("semantic_model", {}).get("events") == 50
            and exp.get("semantic_model", {}).get("assertions") == 78
            and exp.get("semantic_model", {}).get("scope", "").find("host-static") >= 0,
            "pins semantic model separation mismatch")
    require(exp.get("decoder", {}).get("fixed_x86_decode_tests_sha256") == EXPECTED_FIXED_TESTS
            and exp.get("decoder", {}).get("pre_fix_x86_decode_tests_sha256") == EXPECTED_PRE_FIX_TESTS
            and exp.get("decoder", {}).get("runtime_patch_0001_sha256") == EXPECTED_PATCH_0001
            and exp.get("decoder", {}).get("runtime_patch_0004_sha256") == EXPECTED_PATCH_0004
            and exp.get("decoder", {}).get("integrated_patch_sha256") == EXPECTED_INTEGRATED_PATCH
            and exp.get("decoder", {}).get("passing_test_summary") == EXPECTED_PASSING_SUMMARY,
            "pins decoder anchors mismatch")
    rte = exp.get("runtime_evidence", {})
    require(rte.get("pins_sha256") == EXPECTED_RUNTIME_PINS_SHA
            and rte.get("provenance_sha256") == EXPECTED_RUNTIME_PROVENANCE_SHA
            and rte.get("emitter_provenance_sha256") == EXPECTED_RUNTIME_EMITTER_PROVENANCE_SHA
            and rte.get("oracle_sha256") == EXPECTED_RUNTIME_ORACLE_SHA
            and rte.get("stack_sha256") == EXPECTED_RUNTIME_STACK_SHA
            and rte.get("stage_manifest_sha256") == EXPECTED_RUNTIME_STAGE_MANIFEST_SHA
            and rte.get("stage_entries") == 255
            and rte.get("pins_input_files") == EXPECTED_PINS_INPUT_FILES
            and rte.get("input_log_sha256") == EXPECTED_RUNTIME_INPUT_LOG_SHA
            and rte.get("regression_log_sha256") == EXPECTED_RUNTIME_REGRESSION_LOG_SHA
            and rte.get("layout_sha256") == EXPECTED_LAYOUT_SHA
            and rte.get("combined_fixtures") == "50/50"
            and rte.get("got_prefix_fixtures") == "23/23",
            "pins runtime evidence anchors mismatch")

    # Actual published/preserved/overlay/tool files match hard anchors and pins.
    for rel, want in PUBLISHED_FILES.items():
        require(sha_file(safe_file(root, rel)) == want, f"published input drifted: {rel}")
        require(pins["published_files"][rel] == want, f"pins published stale: {rel}")
    verify_preserved(root)
    actual_overlay = list_tree_files(overlay, "overlay")
    require(actual_overlay == sorted(OVERLAY_FILES),
            "overlay file set mismatch (missing/unlisted/extra)")
    for rel, want in OVERLAY_FILES.items():
        require(sha_file(safe_file(overlay, rel)) == want, f"overlay input drifted: {rel}")
        require(pins["overlay_files"][rel] == want, f"pins overlay stale: {rel}")
    for rel, want in TOOL_FILES.items():
        require(sha_file(safe_file(lane, "tools/" + rel)) == want, f"tool provenance drifted: {rel}")
        require(pins["tool_files"][rel] == want, f"pins tool stale: {rel}")

    # Clean stage metadata and exact mirror.
    stage = lane / "stage"
    files = list_tree_files(stage, "stage")
    expected_staged = {rel: PUBLISHED_FILES[rel] for rel in PUBLISHED_FILES}
    expected_staged.update({"overlay/" + rel: OVERLAY_FILES[rel] for rel in OVERLAY_FILES})
    for rel in INSTALL_MAP:
        expected_staged[INSTALL_MAP[rel]] = OVERLAY_FILES[rel]
    expected_stage_files = ["stage.json", "MANIFEST.sha256"] + \
        sorted("workspace/" + rel for rel in expected_staged)
    require(files == sorted(expected_stage_files),
            f"stage file set mismatch: got {len(files)} expected {len(expected_stage_files)}")
    require(len(expected_staged) == EXPECTED_STAGE_ENTRIES,
            "expected stage entry count mismatch")
    man = safe_file(stage, "MANIFEST.sha256")
    require(sha_file(man) == EXPECTED_STAGE_MANIFEST_SHA, "stage manifest hash mismatch")
    require(parse_sha_lines(man) == expected_staged, "stage manifest entries mismatch")
    info = load_json(safe_file(stage, "stage.json"))
    require(info.get("schema") == 1 and info.get("type") == "task_guest_v1_stage"
            and info.get("manifest_sha256") == EXPECTED_STAGE_MANIFEST_SHA
            and info.get("staged_files") == expected_staged
            and info.get("published_inputs") == PUBLISHED_FILES
            and info.get("overlay_inputs") == OVERLAY_FILES
            and info.get("installed_overlay") == INSTALL_MAP,
            "stage.json metadata mismatch")
    for rel, want in expected_staged.items():
        require(sha_file(safe_file(stage / "workspace", rel)) == want,
                f"staged file mismatch: {rel}")
    strict_stage = info.get("strict_sources", {})
    require(strict_stage.get("strict_scan_present") is True
            and strict_stage.get("raw_scan_absent") is True
            and strict_stage.get("relaxed_marker_absent") is True
            and strict_stage.get("got_guard_present") is True
            and strict_stage.get("startup_tail_instructions") == 3
            and strict_stage.get("fixed_decoder_tests_sha256") == EXPECTED_FIXED_TESTS
            and strict_stage.get("patch_0001_sha256") == EXPECTED_PATCH_0001
            and strict_stage.get("patch_0004_sha256") == EXPECTED_PATCH_0004
            and strict_stage.get("integrated_patch_sha256") == EXPECTED_INTEGRATED_PATCH,
            "stage strict source metadata mismatch")
    return pins, {"entries": EXPECTED_STAGE_ENTRIES,
                  "manifest_sha256": EXPECTED_STAGE_MANIFEST_SHA}


def verify_clean_public_lane(root: Path, lane: Path):
    # Exact expected lane file set, no symlinks/cache/scratch leftovers.
    expected = {
        "stage.py", "make_pins.py", "task_lib.py", "verify_lightweight.py",
        "experiment.py", "README.md", "run.sh", "STATUS.md", "pins.json",
        "evidence/experiment.json", "evidence/lightweight.txt",
        "tests/test_task.py", "evidence/runtime/MANIFEST.json",
    }
    expected.update("tools/" + rel for rel in TOOL_FILES)
    expected.update("overlay/" + rel for rel in OVERLAY_FILES)
    expected.update("evidence/runtime/" + rel for rel in RUNTIME_FILES)
    expected.update({"stage/workspace/" + rel for rel in (
        list(PUBLISHED_FILES) + ["overlay/" + r for r in OVERLAY_FILES] + list(INSTALL_MAP.values())
    )})
    expected.update({"stage/stage.json", "stage/MANIFEST.sha256"})
    files = list_tree_files(lane, "task-guest-v1 lane")
    require(files == sorted(expected),
            f"lane file set mismatch (unexpected/missing): {sorted(set(files) ^ expected)[:10]}")
    # No private host paths/users in any public lane file.
    scanned = 0
    for p in lane.rglob("*"):
        if not p.is_file():
            continue
        text = p.read_bytes().decode("utf-8", "ignore")
        m = PRIVATE_PATH_RE.search(text)
        require(m is None,
                f"private host path/username in public lane file: {p.relative_to(lane)}")
        scanned += 1
    require(scanned == len(expected), "public lane scan count mismatch")
    # Live executable/docs/pins must only refer to the allowed task scratch path.
    live_roots = [p for p in lane.iterdir()
                  if p.is_file() or p.name in ("tools", "tests")]
    for p in live_roots:
        candidates = [p] if p.is_file() else [x for x in p.rglob("*") if x.is_file()]
        for path in candidates:
            if path.suffix not in (".py", ".sh", ".json", ".md", ".txt") and path.name != "Makefile":
                # include task_lib and run scripts etc; skip binary artifacts
                if path.name not in ("task_lib.py", "run.sh"):
                    continue
            text = path.read_text(errors="ignore")
            for m in WORK_REF_RE.finditer(text):
                require(".bloodos/work/" + m.group(1) == SCRATCH_REL,
                        f"live lane file references sibling scratch: {path.relative_to(lane)}")
            require(PRIVATE_PATH_RE.search(text) is None,
                    f"live lane file private path: {path.relative_to(lane)}")
    # README/STATUS preserve honest separation language.
    readme = (lane / "README.md").read_text()
    status = (lane / "STATUS.md").read_text()
    for doc, name in ((readme, "README"), (status, "STATUS")):
        require("UNKNOWN" in doc and "full_stack_safety_pass=false" in doc,
                f"{name} static UNKNOWN marker missing")
        require("not a stack-safety PASS" in doc or "never resolve" in doc,
                f"{name} static/canary separation language missing")
    require("The runtime does not" in readme or "QEMU observes only exit status" in readme
            or "QEMU observable output is exit status only" in readme,
            "README guest observable boundary missing")
    require("not a QEMU event" in readme or "not a QEMU" in readme,
            "README host model/QEMU separation missing")
    return {"files": len(files), "private_path_hits": 0,
            "sibling_scratch_refs": 0, "listed": True}


def verify_experiment(lane: Path, pins, stage_info, runtime_info, parity):
    exp_path = lane / "evidence/experiment.json"
    exp = load_json(exp_path)
    require(exp.get("schema") == 1 and exp.get("type") == "task_guest_v1_experiment"
            and exp.get("status") == "PASS", "experiment status/schema mismatch")
    require(exp.get("inputs", {}).get("pins_sha256") == EXPECTED_PINS_SHA
            and exp.get("inputs", {}).get("stage_manifest_sha256") == stage_info["manifest_sha256"]
            and exp.get("inputs", {}).get("runtime_manifest_sha256")
            == EXPECTED_RUNTIME_MANIFEST_SHA
            and exp.get("inputs", {}).get("published_files") == PUBLISHED_FILES
            and exp.get("inputs", {}).get("overlay_files") == OVERLAY_FILES
            and exp.get("inputs", {}).get("preserved_files") == PRESERVED_FILES
            and exp.get("inputs", {}).get("runtime_evidence_files") == RUNTIME_FILES,
            "experiment input bindings mismatch")
    require(exp.get("parity", {}).get("emitter", {}).get("sources_match_runtime") is True
            and exp.get("parity", {}).get("guest_sources", {}).get("match_runtime_input_log")
            is True
            and exp.get("parity", {}).get("guest_artifacts", {}).get("match_runtime_artifact_log")
            is True, "experiment parity bindings mismatch")
    sm = exp.get("semantic_model", {})
    require(sm.get("events") == 50 and sm.get("assertions") == 78
            and sm.get("qemu_observable") is False
            and "not QEMU runtime" in sm.get("scope", ""),
            "experiment semantic model not marked host-static")
    q = exp.get("qemu_observable_evidence", {})
    require(q.get("statuses") == EXPECTED_QEMU["statuses"]
            and q.get("guest_status") == 89
            and q.get("stack_bucket_bytes") == 12800
            and q.get("stack_measured_bounds") == [12289, 12800]
            and q.get("strict_boot_emit_sha256") == EXPECTED_BOOT_EMIT
            and q.get("recorded_overlay_relaxed_boot_emit_sha256")
            == EXPECTED_RECORDED_BOOT_EMIT
            and q.get("qemu_event_trace") is None,
            "experiment QEMU observable evidence mismatch")
    require(q.get("model_events_not_qemu_observable", {}).get("events") == 50
            and q.get("model_events_not_qemu_observable", {}).get("assertions") == 78,
            "experiment model/QEMU observable separation mismatch")
    c = exp.get("recorded_overlay_canary_evidence", {})
    require(c.get("statuses") == EXPECTED_QEMU["statuses"]
            and c.get("guest_status") == 89
            and c.get("stack_bucket_bytes") == 12800
            and c.get("stack_measured_bounds") == [12289, 12800]
            and c.get("recorded_boot_emit_sha256") == EXPECTED_RECORDED_BOOT_EMIT
            and c.get("recorded_only") is True and c.get("qemu_reexecuted") is False,
            "experiment recorded canary metadata mismatch")
    ss = exp.get("static_stack", {})
    require(ss.get("status") == "UNKNOWN"
            and ss.get("full_stack_safety_pass") is False
            and ss.get("reason") == "unresolved_reachable_stack_or_call_unknown"
            and ss.get("known_allocation_lower_bound_bytes") == 12399
            and ss.get("max_stack_memory_reference_bytes") == 12391
            and ss.get("unknown_reachable_count") == 5
            and ss.get("available_bytes") == 16360
            and ss.get("headroom_bytes") == 3961
            and ss.get("runtime_canary_resolves_static_unknown") is False,
            "experiment static stack UNKNOWN separation mismatch")
    require("model_vs_qemu" in exp.get("separation", {})
            and "canary_vs_static_stack" in exp.get("separation", {}),
            "experiment separation map incomplete")
    transcript = (lane / "evidence/lightweight.txt").read_text()
    require("# boot/task-guest-v1 lightweight verification" in transcript
            and "experiment: PASS" in transcript
            and "Ran 11 tests" in transcript
            and "\nOK\n" in transcript
            and "strict_emit=765879c1" in transcript
            and "static_stack=UNKNOWN" in transcript,
            "lightweight transcript missing expected PASS markers")
    return {"status": "PASS", "semantic_events": 50, "semantic_assertions": 78,
            "qemu_event_trace": None}


def check_parity_runtime(prov, emit, pins, parity_sources):
    # emitter sources match runtime emitter-provenance and provenance.
    expected_sources = {
        "main.blood": OVERLAY_FILES["toolchain/boot_emit/main.blood"],
        "package.blood": PUBLISHED_FILES["toolchain/boot_emit/package.blood"],
        "x86.blood": OVERLAY_FILES["toolchain/boot_emit/x86.blood"],
        "x86_decode_tests.blood": OVERLAY_FILES["toolchain/boot_emit/x86_decode_tests.blood"],
    }
    for name, want in expected_sources.items():
        require(emit["emitter_sources"][name]["sha256"] == want,
                f"emitter provenance source mismatch: {name}")
        require(prov["strict_emitter"]["sources"][name]["sha256"] == want,
                f"provenance strict source mismatch: {name}")
        require(parity_sources[name] == want, f"parity source mismatch: {name}")
    return True


def check_all(root: Path, lane: Path):
    root = root.resolve()
    lane = lane.resolve()
    require(lane == root / REL_LANE, f"lane must be {REL_LANE} under root")
    require(lane.is_dir() and not lane.is_symlink(), "lane dir missing/symlink")
    clean = verify_clean_public_lane(root, lane)
    pins, stage_info = verify_pins_and_stage(root, lane, lane / "overlay")
    signed = verify_strict_sources(root, lane / "overlay")
    require(verify_integration_patch(lane / "overlay") == 7,
            "integration patch file count mismatch")
    guest = verify_guest_source_parity(root, lane / "overlay")

    # Independent ELF image/payload checks first (cheapest strong evidence).
    art = lane / "overlay/guest/artifacts"
    geo, guard_info = {}, {}
    for label, stem in (("guest", "guest-tasks"), ("guard", "guest-guard")):
        res = check_image_pair(art / f"{stem}-image.elf", art / f"{stem}-payload.elf")
        geo[label] = res["geometry"]
        guard_info[label] = res
        require(res["geometry"] == EXPECTED_GEOMETRY[label],
                f"{label} artifact geometry mismatch")
        require(res["guard_page_absent"] is True, f"{label} guard page present")
        require((res["guard_exit_value"] << 1) | 1 == 135,
                f"{label} guard exit encoding mismatch")
    # Raw 0f05 occurrences match pinned non-instruction scan expectations.
    require(guard_info["guest"]["raw_0f05_hits"] == [("0x435b62", "0x35b62", 5)],
            "guest payload raw 0f05 byte fingerprint mismatch")
    require(guard_info["guard"]["raw_0f05_hits"] == [],
            "guard payload contains raw 0f05 bytes")
    scans = EXPECTED_SCANS

    layout = load_json(safe_file(lane / "overlay", "stack/v3-guest.json"))
    main_text = (lane / "overlay/guest/source/guest/main.blood").read_text()
    scratch = check_scratch_layout(main_text, layout)
    require(guard_info["guest"]["scratch_entries"] == scratch["pt_stack_entries"],
            "scratch page-table entry list mismatch")

    # Overlay recorded canary/results/W^X.
    canary = verify_overlay_canary(lane / "overlay", pins, geo, scans,
                                   EXPECTED_ORACLE_STATIC_STACK)
    # Runtime frozen evidence + static UNKNOWN + oracle/QEMU separation.
    runtime = verify_runtime(lane / "evidence/runtime", pins, geo, scans,
                             EXPECTED_ORACLE_STATIC_STACK, lane / "overlay")
    # Cross-bind runtime emitter source hashes and guest source parity.
    prov = load_json(lane / "evidence/runtime/provenance.json")
    emit = load_json(lane / "evidence/runtime/emitter-provenance.json")
    parity_sources = {
        "main.blood": sha_file(lane / "overlay/toolchain/boot_emit/main.blood"),
        "package.blood": sha_file(safe_file(root, "toolchain/boot_emit/package.blood")),
        "x86.blood": sha_file(lane / "overlay/toolchain/boot_emit/x86.blood"),
        "x86_decode_tests.blood":
            sha_file(lane / "overlay/toolchain/boot_emit/x86_decode_tests.blood"),
    }
    check_parity_runtime(prov, emit, pins, parity_sources)
    exp = verify_experiment(lane, pins, stage_info, runtime, None)
    require(canary["qemu"] == runtime["qemu"], "overlay/runtime QEMU token mismatch")
    require(runtime["static_stack"]["status"] == "UNKNOWN"
            and runtime["static_stack"]["full_stack_safety_pass"] is False,
            "static stack UNKNOWN not preserved")
    require(runtime["emitter"]["distinct"] is True, "emitter hashes not distinct")
    require(canary["recorded_only"] is True and canary["qemu_reexecuted"] is False,
            "recorded overlay canary scope mismatch")
    return {
        "status": "PASS",
        "commit_context": "870f4bd",
        "public_inputs_clean": clean,
        "pins_input_files": EXPECTED_PINS_INPUT_FILES,
        "stage_entries": stage_info["entries"],
        "strict_emitter": {
            "boot_emit": EXPECTED_BOOT_EMIT,
            "recorded_overlay": EXPECTED_RECORDED_BOOT_EMIT,
            "lineage_published_guest_decoder_v1": True,
            "startup_tail_instructions": 3,
            "got_guard": True,
            "raw_scan_absent": True,
        },
        "guest_source_parity": {
            "input_log_entries": guest["count"],
            "match_runtime_input_log": True,
            "integration_patch_files": 7,
        },
        "guest_geometry": geo,
        "wx_images_ok": 2,
        "guard_claims_ok": 2,
        "scratch_window": scratch,
        "qemu_statuses": runtime["qemu"]["statuses"],
        "guest_status": runtime["qemu"]["guest_status"],
        "stack_bucket_bytes": runtime["qemu"]["stack_bucket_bytes"],
        "stack_bounds": runtime["qemu"]["stack_measured_bounds"],
        "guard_exit_encoding": {"exit": 135, "guest_value_hex": "0x43"},
        "static_stack": "UNKNOWN",
        "host_oracle_vs_qemu": {
            "oracle_status": runtime["oracle"]["status"],
            "qemu_reexecuted_here": False,
            "semantic_model_events": 50,
            "semantic_model_assertions": 78,
            "qemu_event_trace": None,
        },
        "canary_does_not_resolve_static_unknown": True,
        "experiment": exp,
        "sanitized": True,
    }


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=str(Path(__file__).resolve().parents[3]))
    ap.add_argument("--lane", default=None)
    args = ap.parse_args(argv)
    root = Path(args.root).resolve()
    lane = Path(args.lane).resolve() if args.lane else root / REL_LANE
    try:
        result = check_all(root, lane)
    except (CheckError, OSError, ValueError, KeyError, struct.error,
            json.JSONDecodeError) as exc:
        print(f"task_public_check: FAIL: {type(exc).__name__}: {exc}")
        return 1
    print("task_public_check: PASS " + json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
