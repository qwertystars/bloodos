#!/usr/bin/env python3
"""Generate or verify pins and provenance for the boot/task-trace-v1 overlay.

The overlay is staged from published boot/task-guest-v1 and toolchain/guest-decoder-v1
sources plus published components/toolchain support files and this lane's own delta.
Frozen pre-integration team-trace-public inputs are preserved as fixed historical
hashes/evidence only; they are never read from a sibling `.bloodos/work` tree at
runtime. Refuses symlinks, escapes, missing inputs, changed fixed published base
hashes, changed unchanged frozen sources, tampered historical evidence, and
missing/extra overlay or reservation files. No build/QEMU/GDB/heavy scope/Git writes.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "tools"))
import trace_paths  # noqa: E402

ROOT_DEFAULT = trace_paths.find_root(HERE)
LANE_REL = trace_paths.LANE_REL

# Fixed hashes of the published task-guest-v1 and guest-decoder-v1 base packages plus
# shared published support inputs. Substitution or missing input fails closed even if a
# caller edits/regenerates this lane's pins.
PUBLISHED_FIXED = {
    # Published task-guest-v1 base overlay/tool/evidence inputs.
    "boot/task-guest-v1/overlay/guest/source/guest/main.blood":
        "c9c5d3a5f44fdbde8aec03065d534cbdae400da95e0b7b6c3143c0c620a1eb68",
    "boot/task-guest-v1/overlay/guest/source/guest/package.blood":
        "5da910bfeb0f5c99279abd0cf154ac3cc7aacfa0925f3d442f147519c3e68c92",
    "boot/task-guest-v1/overlay/guest/source/guest/ipc_guest.blood":
        "630c9f893d59d69f295160e675cc9df10858489133023c17d1947586e6eec56e",
    "boot/task-guest-v1/overlay/guest/source/guest/scheduler_guest.blood":
        "073ebba63c995ddd6cd149e81b10813431c902fa3594ec8de0c8bede1e21d5b3",
    "boot/task-guest-v1/overlay/guest/source/guard/guard.blood":
        "e5dcd94bda76d579a75458087ebf25fda55abae3482c61a825588fb40866dbe1",
    "boot/task-guest-v1/overlay/guest/source/guard/package.blood":
        "152e7b5faec47c783daf05dc576d547f54e185fa866d0b02efb0f47c9323154b",
    "boot/task-guest-v1/overlay/guest/artifacts/guest-tasks-payload.elf":
        "c468ed9f0b171104d018c19fa10944355357dd5ce0b00299e13f55bca5ba5fe2",
    "boot/task-guest-v1/overlay/guest/artifacts/guest-tasks-image.elf":
        "027fa9b6d2ef215fa3dd3a872d3dc0a74c858b9b1c7484645b35960d2baab9e8",
    "boot/task-guest-v1/overlay/guest/artifacts/guest-guard-payload.elf":
        "ff231d094a82bf6e27fe4a3b863990e14619439fff274d7f05a5cd0079f85089",
    "boot/task-guest-v1/overlay/guest/artifacts/guest-guard-image.elf":
        "fea03e95a6f93b74d5ac12062f30287ab2aac576e100b501224b0928c60858fa",
    "boot/task-guest-v1/overlay/guest/evidence/logs/artifact-sha256.txt":
        "f78ed2d2f4d2c93875c348c6b371ac2330b059b3261d8b0e88edd7518b1f2fbd",
    "boot/task-guest-v1/overlay/guest/evidence/logs/qemu-guard64.err":
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "boot/task-guest-v1/overlay/guest/evidence/logs/qemu-guest128.err":
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "boot/task-guest-v1/overlay/guest/evidence/logs/qemu-guest64a.err":
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "boot/task-guest-v1/overlay/guest/evidence/logs/qemu-guest64b.err":
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "boot/task-guest-v1/overlay/guest/evidence/logs/qemu-status.txt":
        "db45692f7977fe3e393721658a816961c54819c36e40468bdfb6a4e257f38fbb",
    "boot/task-guest-v1/overlay/guest/evidence/logs/wx-check.log":
        "175b5b828b7794d92517b5426529417fc8714489485082bd2eb7e3806500feea",
    "boot/task-guest-v1/evidence/runtime/stack.json":
        "476a616cda209c6210d1cee689ef21b60712653f7f129fdfc2504955af94aa33",
    "boot/task-guest-v1/tools/stackcheck.py":
        "dd1d28eb1d154c7e48ed4d4930da7d7651c8146f9839d1ba877ba86a29cd60ac",
    "boot/task-guest-v1/pins.json":
        "1d7c46a26e0fdc0ae97582480c11c2501036622514fbcf092efcdc859a75b02c",
    "boot/task-guest-v1/README.md":
        "4ddd4f7159e00ba7fe9db797cf76a5467966cf9d850ea5f22a587aa3f4c5dcf3",
    # Published guest-decoder-v1 package/manifest/overlay base sources.
    "toolchain/guest-decoder-v1/manifest.json":
        "d60a56d0a8c995f675ee4b20c3dd3489ddb7b650280983a1b58c23fa1121b5ef",
    "toolchain/guest-decoder-v1/overlay.sha256":
        "e4ba6ec24b98d78b7951ec1d6e6be41c559278f8eee1fac77d9346396aa55c6b",
    "toolchain/guest-decoder-v1/overlay/toolchain/boot_emit/main.blood":
        "2107671f6c812759c9732350b4ce1addd911e2577b9c05b953485c4712724f99",
    "toolchain/guest-decoder-v1/overlay/toolchain/boot_emit/x86.blood":
        "1e481f0aa5b49783d0bc6a1d9d3166cdb50f9e82a3f0a3d23a81cd85703ffec5",
    "toolchain/guest-decoder-v1/overlay/toolchain/boot_emit/x86_decode_tests.blood":
        "7542b2cdd24cdd6a133b9bb34688ac00eb09a4c639cc29f88bfcf5ba424c3253",
    "toolchain/guest-decoder-v1/README.md":
        "baf3c8884202fccf7de9ebabcbdeaa15c5f6c5345dab97df65bc6fba1d2536a2",
    # Shared published support inputs referenced by both base packages.
    "components/scheduler/scheduler.blood":
        "4b8a60e0eb0894aac9d87e2c6945ff759ed91c27861ed7dbacdadde50e9005ef",
    "components/ipc/ipc.blood":
        "a36f1a1c9aad3e808d48bde1d207d51c1bde9ad0533f965e9b4231ea1569a022",
    "components/memory/memory.blood":
        "8ec4dc1f604be66ed940e603aa453ed261751b9b42adafbef9d2ed28fc96e125",
    "toolchain/boot_emit/package.blood":
        "c1a1b4ac90d29437afdc8306886c7ed1c9e2cf4ac32ad4430e9f6a45ce319ec1",
    "toolchain/patches/blood-freestanding.patch":
        "c2db3cd77746466da1dc0cbc3ac61bc13a0b77f99e3a80c8f4c6eb1a73c3e8e0",
}

OVERLAY_FILES = [
    "overlay/trace_abi.json",
    "overlay/guest/source/guest/main.blood",
    "overlay/guest/source/guest/trace.blood",
    "overlay/toolchain/boot_emit/main.blood",
    "overlay/stack/v3-guest.json",
]

RESERVATION_FILES = [
    "reservation/guest/main.blood",
    "reservation/guest/package.blood",
]

LANE_CODE_FILES = [
    "tools/trace_paths.py",
    "tools/blood_model.py",
    "tools/verify_reproduced_evidence.py",
    "tools/trace_lib.py",
    "tools/source_audit.py",
    "tools/preserve.py",
    "tools/capture_trace.py",
    "tools/compare_oracle.py",
    "tools/reservation_check.py",
    "tools/warm_preflight.py",
    "runner/gated_run.sh",
    "tests/test_trace_public.py",
    "tests/test_reservation.py",
    "tests/test_integration.py",
    "tests/test_trace_regressions.py",
    "verify_lightweight.py",
    "verify_lightweight.sh",
    "stage.py",
    "make_pins.py",
]

PRESERVED_ARCHIVE = {
    "boot/out/v3/boot-image.elf":
        "bd5be4d7888dc06d13a9ee994e9e6b7d8874f5bdc48e47e38d82fcaf73190988",
    "boot/out/v3/kernel-payload.elf":
        "67550f54014bd9b912189f5d5e02e71f7fc4b770f88b7f0af40bbd8917ba99a6",
    "boot/out/v3/SHA256SUMS":
        "321f39c9804e4aa9f41e1f9ce32a5cfac2c793468242b38b2f8d936f58355790",
    "boot/expected-sha256sums.v3":
        "321f39c9804e4aa9f41e1f9ce32a5cfac2c793468242b38b2f8d936f58355790",
    "boot/out/boot-image.elf":
        "809ddf3f7e2dc13acb41e4512986f200c2268050e7662275bcabab2345994340",
    "boot/out/kernel-payload.elf":
        "fa6144fd4a1ea88d5c0f8ccfc8e589a21ccce31b76d389273c83f5d0dc04dc5a",
    "boot/out/SHA256SUMS":
        "101e3b3b046b09c5eaaf6e1911b891bf732d42b42c9c14657efba507c57844f6",
    "boot/expected-sha256sums":
        "101e3b3b046b09c5eaaf6e1911b891bf732d42b42c9c14657efba507c57844f6",
    "boot/out/legacy-v1/SHA256SUMS":
        "256035dab7cb90b61c3c1b737889ca8ea66822187672cee11cfe79fc111474db",
    "boot/out/legacy-v1/boot-image.elf":
        "7d0b929708452763a9633f75fe48029721627c29780ed18889991143b698453c",
    "boot/out/legacy-v1/kernel-payload.elf":
        "56c97a2eaeb48b2d3e894275c538a9907d215165ef52a03d75ed7e532c8a18ea",
}

# Fixed hashes of the frozen pre-integration team-trace-public package. These are
# historical provenance anchors: the package is not read from `.bloodos/work` at
# runtime; unchanged overlay/reservation copies and preserved historical evidence are
# checked against these constants.
FROZEN_TEAM_TRACE_PUBLIC = {
    "README.md": "a44c714253220d4c7f0d073d74fbf25c83deb7062a96f6c3d9c5410f594386f1",
    "STATUS.md": "32867f674f9f63735a41c6aa14c2dd7f5be748d3e99fb8818f2080efa7a4485e",
    "REPORT.md": "4c3086394740b46aac2473bc3c04292a6ee195790bb686846cdab557db4af37a",
    "pins.json": "6f61b99c1d385f71827bc771abf4ca0801eb32126240302a9cab7a151729d263",
    "evidence/lightweight.txt":
        "3af65ac9d07883e69709f1771202f1846c1a3840f7d07cd33bcf4c35320d5e34",
    "make_pins.py": "bb0d744dbfba1418c9344ae3765c93c87d9dcd2a2ae0d597fdde862cdede5f23",
    "overlay/guest/source/guest/main.blood":
        "f8a13119b13f14eb4ad6891a8b0b171f1c2398892023a30c5b08782c32066af4",
    "overlay/guest/source/guest/trace.blood":
        "62494ea3bac56c12d847fd16f519ec93bdbe3903ae35b3eed8248258ee53503b",
    "overlay/stack/v3-guest.json":
        "6fdf5e7a976423e56a67a344db31ec7cf3772fe2a8c164f8a3f4c21ae3121e1d",
    "overlay/toolchain/boot_emit/main.blood":
        "60beb138025d8a6ccacae79d3b3efd13d18c45f244a58070763d27be2429fc6d",
    "overlay/trace_abi.json":
        "f544f102172e949823b7aa20a9376afc9fe23523df4e1750feff72ccbf527ad4",
    "reservation/guest/main.blood":
        "789b18534cd35a134daa9d3c5fc7089c03468b58e6187cf4ec9f54cfabf5f1bd",
    "reservation/guest/package.blood":
        "7f042a5bd8edbabc88fe1dadd4b7669072e93d2c88b5ba8e63afea30cf9dff98",
    "runner/gated_run.sh":
        "541981ba561f40159b542339f710a7ffb5c72bd7588f3eee87b4fffacce5ad02",
    "stage.py": "4ce97cc6877ba66f1f03b1e8fc089a0243ea29d78cb5f45a389cde7890684e18",
    "tests/test_reservation.py":
        "da0172c6d33610db047f99588e4b4352b6af08568bc23e06fd13b084a2bc95e7",
    "tests/test_trace_public.py":
        "e115d80384e607547a759327ec3ec8c7685684c090d1af85ca6bf43b1402de6e",
    "tools/blood_model.py":
        "5694aa08350846cc4f521cc9123ed2a133d60654e671efc96ac96b5a913f753f",
    "tools/capture_trace.py":
        "832e1ab8d14bd1bdbadce773a5df54373178d0951fae6423703e770643a78c31",
    "tools/compare_oracle.py":
        "94987d4d316973117af706e44b02bb8a2711b503c05f94987b3d269f8225d6cc",
    "tools/preserve.py":
        "a3782af8d5b0b59a758b65a0f0dffd2beb847e5a0410901344b371079829f183",
    "tools/reservation_check.py":
        "10a9687d37379ae5f583f0d21ed4fe4efad3410246bfae212794d6eb16678ecd",
    "tools/source_audit.py":
        "78e9fdf2afeadcf4fa6920dabc826c89f1f0b5730495722db00ad40549cb79c3",
    "tools/trace_lib.py":
        "7250c21e277c730e98fe93f3cc804f8d613b60e1b235990bc5057f2f4dbeff5c",
    "tools/warm_preflight.py":
        "156ef9b985f2ef962d976cbf658e8d09e6b422ac96e1f2ec2430b61fe43e8ca8",
    "verify_lightweight.sh":
        "c0c3adfa69d00d26352d1a5401eea8139ab78ef5bcf037d654efb269b66a0a30",
}

# Overlay/reservation sources integrated byte-identically from the frozen input.
FROZEN_UNCHANGED_SOURCE = {
    rel: FROZEN_TEAM_TRACE_PUBLIC[rel] for rel in (
        "overlay/guest/source/guest/trace.blood",
        "overlay/toolchain/boot_emit/main.blood",
        "overlay/trace_abi.json",
        "overlay/stack/v3-guest.json",
        "reservation/guest/package.blood",
    )
}

# Isolated runtime correction to the frozen pre-integration reservation fixture:
# removes the single unreachable wildcard catch arm refused by the pinned strict
# compiler. The frozen original hash remains recorded in FROZEN_TEAM_TRACE_PUBLIC;
# the corrected source is still anchored to an exact fixed digest.
CORRECTED_FROZEN_SOURCE = {
    "overlay/guest/source/guest/main.blood":
        "ee7227428aeb7ef681b8789b644f057f1b4d3fbee0cc92052d2a2617aa340004",
    "reservation/guest/main.blood":
        "fcf33f0311eac283fb3d85a031ae24f87107457aa53cd7f0eab370c1559509e9",
}

# Archived sanitized independently reproduced warm QEMU/GDB evidence. Fixed
# digests fail closed on substitution even if pins are regenerated; two failure
# logs are deterministic path-sanitized copies of preserved earliest failures.
RUNTIME_EVIDENCE = {
    "README.md":
        "39943c5cb8e917fb0ff2b4cf54fd8a218df751ab9a36ffde1a6d389a67cb15ce",
    "capture/capture.json":
        "f42017c7ccf6ccabfac5a2fbabc530abd4a35929c88220e973bdc5bcd9a12d95",
    "capture/gdb.cmd":
        "545f1f670b5671e785a9177a0a4f935dd7c286e8c24b038f33808385141bbf3f",
    "capture/gdb.log":
        "845f9451afd39381254dfb799300dcb1b2609580e66e4a1674a84486223c8d3c",
    "capture/raw-exit.txt":
        "239c6dd810a1ffd66a5e9f4a0aa666f36dc01edb37a803cc9eb7439d16b1ecbb",
    "capture/trace.bin":
        "49d4ffc510f3ebd057c87727ea2c805643ca48a9914a3eb8b6a5d65b871c84d5",
    "failures/attempt01-cache-env.log":
        "7a83813285a3947ea5be97e98e857c8ffd6d695184bca251c30451269db35132",
    "failures/attempt02-unreachable-catch.log":
        "e06f3b75044037a8545c6fb5b746ab0d7a23fa5e16f9aa903adc4aca45fc0146",
    "failures/attempt03-unsafe-stack.log":
        "8d1e1ee5a37b26ad4ce280454828e5060c1216137b8e49adfedbe01ba96f5df1",
    "failures/attempt04-preserve-flag.log":
        "4a29c8c9c598f257e0b10a878acb519ab3efd9372eaae3f1a8862eb327c0f07d",
    "failures/first-failure.txt":
        "f887f1b8cefc205311763c3956be2375c746138a91c30ce413963068df11a820",
    "helper-audit-mutations.json":
        "d019b564ad8487bc79ea2fcb5f0de13f44d8d9f5bcd32c46c001c46f8f08cf7a",
    "independent-verify.json":
        "af454ae34ea0bcfa4024a15bdf7d2fde3a0a479fd2b9c7c2f29176d77db9a4b6",
    "logs/artifact-sha256.txt":
        "db710b23d98055f3e24d8ec8c2b348ca01e69f018f3f1b7868027aa7a99207ec",
    "logs/boot-emit-build-sha256.txt":
        "87cd9d2bdaa24c97ad88f073156f9a705cc082429f81b10c82b7859ae3a0400c",
    "logs/capture-verify.log":
        "c76d7ebd3c97d91dbf67ec7ec7bd8d7e918fa4b1e3fb8e968f3f9fe597a83fb9",
    "logs/fresh-preserve.log":
        "1f2098f62c4b86101ae02f48072ac0d4bad4ad46a5b6ed2dac7b07a0fab2abc8",
    "logs/qemu-guard64.err":
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "logs/qemu-reservation64.err":
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "logs/qemu-status.txt":
        "4eb478cfea4a424f86cc1c17fd2df637f9aa0bbbeedf78abf72453500fa1d718",
    "logs/reservation-check.log":
        "7b2c92d0eec79232c399204222153c7d860c7436764bef0a527488224fa3cf75",
    "logs/source-audit.log":
        "3478e5277e7ed3ea23dceaedf64ae47dedbc78f32efe32d0096a5a6b1ef18cc8",
    "logs/stackcheck.log":
        "a595506e39edb5314aac7544b395063b7473621f50c0f5b32bd81e25197f7427",
    "provenance-check.json":
        "84aa5f8140e2abc8efa83cefdd678059f47e8b7a1f65cd5e1fe2bfe8a75ae20d",
    "reviewed-corrections.json":
        "1b8171afe26062a90529fb5780a60432c9f1f326c8b4e312ed8adfe47f7ac0e6",
    "run-console.txt":
        "304a7bc0e3994893c8d122ac9ba096b9480715e4be4fbf66836e6ec670cef7ab",
    "stack.json":
        "52420950e96a66b4517e2fecf88b0cc5bbed7e2b4d71ade8750c7a5a97b7e7bc",
}

# Historical input documents/manifest/evidence preserved byte-identically in lane.
HISTORICAL_EVIDENCE = {
    "evidence/frozen-team-trace-public/README.md": FROZEN_TEAM_TRACE_PUBLIC["README.md"],
    "evidence/frozen-team-trace-public/STATUS.md": FROZEN_TEAM_TRACE_PUBLIC["STATUS.md"],
    "evidence/frozen-team-trace-public/REPORT.md": FROZEN_TEAM_TRACE_PUBLIC["REPORT.md"],
    "evidence/frozen-team-trace-public/pins.json": FROZEN_TEAM_TRACE_PUBLIC["pins.json"],
    "evidence/frozen-team-trace-public/lightweight.txt":
        FROZEN_TEAM_TRACE_PUBLIC["evidence/lightweight.txt"],
}

EXPECTATIONS = {
    "trace_events": 50,
    "raw_qemu_exit": 179,
    "guest_status": 89,
    "stack_bucket_bytes": 12800,
    "stack_measured_bounds": [12289, 12800],
    "static_stack_status": "UNKNOWN",
    "full_stack_safety_pass": False,
    "oracle_trace_sha256":
        "b619c2aa8a8b29defc2881f4f97c881ec48630efe0ad7d4c6c039ab9e66386f8",
    "baseline_guest_main_sha256":
        "c9c5d3a5f44fdbde8aec03065d534cbdae400da95e0b7b6c3143c0c620a1eb68",
    "scratch_handoff_base": "0x2008000",
    "scratch_handoff_bytes": 16384,
    "trace_handoff_base": "0x200c000",
    "trace_handoff_bytes": 8192,
    "guest_reserved_pages": 6,
    "scratch_failure_guest_status": 101,
    "scratch_failure_raw_qemu_exit": 203,
    "guard_raw_qemu_exit": 135,
    "guard_encoded_value": 67,
    "trace_failure_guest_status": 64,
    "trace_failure_raw_qemu_exit": 129,
    "reservation_fixture_guest_status": 100,
    "reservation_fixture_raw_qemu_exit": 201,
    "toolchain": {
        "patched_blood_sha256":
            "5b1a8e55c8954fa9ff90a10a3bd6ab758d785235d8f31c34a4ea1b9e2cc98749",
        "patched_std_store_k2_sha256":
            "d61d7221ffbdcd7d137019899f48aa71cc6eff8559faaeb5b0adb3a71d9216dc",
        "fixed_x86_decode_tests_sha256":
            "7542b2cdd24cdd6a133b9bb34688ac00eb09a4c639cc29f88bfcf5ba424c3253",
        "warm_cache_key": "c2db3cd77746466d-18d244b5a0ae0c4c",
    },
    "reproduced_runtime": {
        "scope": "archived sanitized warm QEMU 10.2.1/GDB independently "
                 "reproduced evidence; not executed in this publisher integration pass",
        "trace_blob_sha256":
            "49d4ffc510f3ebd057c87727ea2c805643ca48a9914a3eb8b6a5d65b871c84d5",
        "events_canonical_sha256":
            "b619c2aa8a8b29defc2881f4f97c881ec48630efe0ad7d4c6c039ab9e66386f8",
        "guest_image_sha256":
            "6708161225f1007793195e42da7d23ef9735f6303bac2931eda2fd767faa5089",
        "guest_payload_sha256":
            "9394aeb793c54f258d800afbbb8627778472ecee36cab37a273ceda32abf70b8",
        "guard_image_sha256":
            "ef67dd72415a29e4ad6ab7ffdb33f7eb08f141ea34a02ff892775f1b38ebe8ff",
        "guard_payload_sha256":
            "ff231d094a82bf6e27fe4a3b863990e14619439fff274d7f05a5cd0079f85089",
        "reservation_payload_sha256":
            "0b5dd966976340ab7b51ec93105c27ecb75a0a8bcd9285b097c1dcf526522911",
        "reservation_image_sha256":
            "8b70fd80835b0e07dffd5b8aa83a8ffc3d65170e060b3c58cc10549c42f47fcc",
        "boot_emit_sha256":
            "f12ce5c42e7ea8ca2c796633501537f11702b614a1a0b80aafd2afd02310380a",
        "gdb_rip": "0x100320",
        "gdb_rax": 89,
        "gdb_rdx": "0x501",
        "gdb_rsp": "0x2004ff0",
        "stack_max_depth_bytes": 12623,
        "stack_memory_reference_bytes": 12615,
        "stack_available_bytes": 16360,
        "stack_headroom_bytes": 3737,
        "stack_unknown_reachable_count": 7,
        "reviewed_runner_sha256":
            "950be3cb8c9c015e6f875ee77ebb65aa44e168238c60345f1a65875cd7010ab9",
        "reviewed_reservation_main_sha256":
            "fcf33f0311eac283fb3d85a031ae24f87107457aa53cd7f0eab370c1559509e9",
        "reviewed_guest_main_sha256":
            "ee7227428aeb7ef681b8789b644f057f1b4d3fbee0cc92052d2a2617aa340004",
        "reviewed_source_audit_sha256":
            "cca388184a5a9e2bc1699a5a15d0476e978fbadf0e9573c343d2df870c490ebd",
        "reviewed_preserve_sha256":
            "018de7de048b518120079a996d026c8015676c741b885c254c3738726ea7b3e9",
    },
    "preserved_archive": PRESERVED_ARCHIVE,
}


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha_file(path: Path) -> str:
    return sha(path.read_bytes())


def resolve_source(root: Path, lane: Path, origin: str, rel: str) -> Path:
    base = root if origin == "root" else lane
    pp = Path(rel)
    if pp.is_absolute() or ".." in pp.parts or "\\" in rel:
        raise AssertionError(f"unsafe source path: {rel!r}")
    cur = base
    for part in pp.parts:
        cur = cur / part
        if cur.is_symlink():
            raise AssertionError(f"symlink refused: {rel}")
    if not cur.is_file():
        raise AssertionError(f"missing source: {rel}")
    allowed_root = root.resolve() if origin == "root" else lane.resolve()
    if not cur.resolve().is_relative_to(allowed_root):
        raise AssertionError(f"source escapes package root: {rel}")
    return cur


def verify_published(root: Path) -> dict:
    root = root.resolve()
    files = {}
    for rel, want in sorted(PUBLISHED_FIXED.items()):
        path = resolve_source(root, root, "root", rel)
        got = sha_file(path)
        if got != want:
            raise AssertionError(f"published task-guest/decoder/support base stale or substituted: "
                                 f"{rel}: {got} != {want}")
        files[rel] = got
    for rel, want in sorted(PRESERVED_ARCHIVE.items()):
        path = resolve_source(root, root, "root", rel)
        got = sha_file(path)
        if got != want:
            raise AssertionError(f"preserved archive drift: {rel}: {got} != {want}")
        files[rel] = got
    return files


def verify_frozen_history(lane: Path) -> None:
    """Verify preserved frozen input evidence and unchanged frozen overlay sources."""
    lane = lane.resolve()
    hist = lane / "evidence/frozen-team-trace-public"
    if hist.is_symlink() or not hist.is_dir():
        raise AssertionError("frozen historical evidence directory missing/symlink")
    actual = sorted(
        p.relative_to(hist).as_posix()
        for p in hist.rglob("*") if p.is_file() or p.is_symlink()
    )
    expected = sorted(
        Path(rel).relative_to("evidence/frozen-team-trace-public").as_posix()
        for rel in HISTORICAL_EVIDENCE)
    if actual != expected:
        raise AssertionError(f"frozen historical evidence file set mismatch: {actual}")
    for rel, want in sorted(HISTORICAL_EVIDENCE.items()):
        path = resolve_source(lane, lane, "root", rel)
        got = sha_file(path)
        if got != want:
            raise AssertionError(
                f"frozen historical evidence stale/substituted: {rel}: {got} != {want}")
    for rel, want in sorted(FROZEN_UNCHANGED_SOURCE.items()):
        path = resolve_source(lane, lane, "root", rel)
        got = sha_file(path)
        if got != want:
            raise AssertionError(
                f"frozen unchanged overlay source drifted: {rel}: {got} != {want}")
    expected_frozen_sources = set(FROZEN_UNCHANGED_SOURCE) | set(CORRECTED_FROZEN_SOURCE)
    all_frozen_sources = set(FROZEN_UNCHANGED_SOURCE)
    for rel in CORRECTED_FROZEN_SOURCE:
        if rel in FROZEN_UNCHANGED_SOURCE:
            raise AssertionError(f"corrected frozen source duplicated unchanged set: {rel}")
        all_frozen_sources.add(rel)
    if len(all_frozen_sources) != 7 or not expected_frozen_sources:
        raise AssertionError("frozen package source accounting incomplete")
    if not all(rel in FROZEN_TEAM_TRACE_PUBLIC for rel in CORRECTED_FROZEN_SOURCE):
        raise AssertionError("corrected frozen source lacks historical anchor")
    for rel, want in sorted(CORRECTED_FROZEN_SOURCE.items()):
        path = resolve_source(lane, lane, "root", rel)
        got = sha_file(path)
        if got != want:
            raise AssertionError(
                f"corrected frozen source drifted: {rel}: {got} != {want}")
        if want == FROZEN_TEAM_TRACE_PUBLIC[rel]:
            raise AssertionError(f"corrected frozen source is not distinct: {rel}")


def verify_runtime_evidence(lane: Path) -> None:
    """Verify archived sanitized reproduced runtime evidence exact set/digests."""
    lane = lane.resolve()
    runtime_dir = lane / "evidence/runtime"
    if runtime_dir.is_symlink() or not runtime_dir.is_dir():
        raise AssertionError("runtime evidence directory missing/symlink")
    actual = sorted(
        p.relative_to(runtime_dir).as_posix()
        for p in runtime_dir.rglob("*") if p.is_file() or p.is_symlink()
    )
    if actual != sorted(RUNTIME_EVIDENCE):
        raise AssertionError(f"runtime evidence file set mismatch: {actual}")
    for rel, want in sorted(RUNTIME_EVIDENCE.items()):
        path = resolve_source(lane, lane, "root", f"evidence/runtime/{rel}")
        got = sha_file(path)
        if got != want:
            raise AssertionError(
                f"runtime evidence stale/substituted: evidence/runtime/{rel}: "
                f"{got} != {want}")


def build(root: Path, lane: Path, include_lane: bool = True) -> dict:
    root = root.resolve()
    lane = lane.resolve()
    files = verify_published(root)
    if include_lane:
        verify_frozen_history(lane)
        verify_runtime_evidence(lane)
        actual_overlay = sorted(
            p.relative_to(lane).as_posix()
            for p in (lane / "overlay").rglob("*") if p.is_file() or p.is_symlink()
        )
        if actual_overlay != sorted(OVERLAY_FILES):
            raise AssertionError("overlay file set mismatch")
        actual_res = sorted(
            p.relative_to(lane).as_posix()
            for p in (lane / "reservation").rglob("*") if p.is_file() or p.is_symlink()
        )
        if actual_res != sorted(RESERVATION_FILES):
            raise AssertionError("reservation file set mismatch")
        for group in (OVERLAY_FILES, RESERVATION_FILES, LANE_CODE_FILES,
                      list(HISTORICAL_EVIDENCE)):
            for rel in group:
                path = resolve_source(root, lane, "lane", rel)
                files[f"{LANE_REL}/{rel}"] = sha_file(path)
        for rel, want in sorted(RUNTIME_EVIDENCE.items()):
            full = f"evidence/runtime/{rel}"
            path = resolve_source(root, lane, "lane", full)
            files[f"{LANE_REL}/{full}"] = sha_file(path)
    return {
        "schema": 1,
        "type": "task_trace_v1_pins",
        "description": (
            "Pinned published boot/task-guest-v1 and toolchain/guest-decoder-v1 bases, "
            "published components/toolchain support, preserved v3/v2/legacy archives, "
            "boot/task-trace-v1 trace/reservation overlay delta (50 state-derived events, "
            "scratch+trace handoff reservations, real-allocator fixture, fixed GDB capture), "
            "preserved frozen team-trace-public historical input anchors, and archived "
            "sanitized independently reproduced warm QEMU/GDB runtime evidence."
        ),
        "scope": ("lightweight-static-plus-archived-reproduced-warm-qemu-gdb-evidence; "
                  "no build/QEMU/GDB executed in this publisher integration pass"),
        "files": files,
        "expectations": EXPECTATIONS,
    }


def build_provenance(root: Path, lane: Path, pins: dict, pins_text: str) -> dict:
    root = root.resolve()
    lane = lane.resolve()
    lane_files = {
        rel[len(LANE_REL) + 1:]: digest
        for rel, digest in pins["files"].items()
        if rel.startswith(LANE_REL + "/")
    }
    runtime_evidence = {}
    for rel, want in sorted(RUNTIME_EVIDENCE.items()):
        path = resolve_source(lane, lane, "root", f"evidence/runtime/{rel}")
        runtime_evidence[f"evidence/runtime/{rel}"] = {
            "bytes": path.stat().st_size,
            "sha256": want,
        }
    published = {
        rel: pins["files"][rel] for rel in sorted(PUBLISHED_FIXED)
    }
    return {
        "schema": 1,
        "type": "task_trace_v1_provenance",
        "namespace": "task-trace-v1",
        "status": "lightweight-static-plus-reproduced-warm-qemu-gdb-evidence",
        "overlay_root": LANE_REL,
        "runtime": {
            "state": "reproduced-warm-qemu-gdb-evidence-integrated",
            "artifacts_published": False,
            "artifact_namespace": None,
            "independent_review": "pending",
            "compiler_or_emitter_built_here": False,
            "qemu_executed_here": False,
            "gdb_executed_here": False,
            "evidence_mode": (
                "archived sanitized independently reproduced warm QEMU 10.2.1/GDB "
                "capture, fresh artifact preserve/exit/stack evidence, and reviewed "
                "correction records; publisher integration did not rebuild or rerun"
            ),
            "evidence_scope": (
                "warm pinned toolchain/emulator own-check and independent reproduction "
                "only; not booted-OS, kernel enforcement, security, hardware, cold build, "
                "independent review, or release evidence"
            ),
            "static_stack_status": "UNKNOWN",
            "runtime_trace_resolves_static_unknown": False,
        },
        "pins_sha256": hashlib.sha256(pins_text.encode()).hexdigest(),
        "source_origin": {
            "frozen_team_trace_public": {
                "label": "pre-integration frozen historical input; hashes only, "
                         "never read from sibling .bloodos/work at runtime",
                "files": dict(sorted(FROZEN_TEAM_TRACE_PUBLIC.items())),
                "preserved_unchanged_overlay_sources": dict(sorted(FROZEN_UNCHANGED_SOURCE.items())),
                "preserved_historical_evidence_files": dict(sorted(HISTORICAL_EVIDENCE.items())),
            },
            "published_base_files": published,
            "preserved_archive": dict(PRESERVED_ARCHIVE),
            "corrected_frozen_sources": {
                rel: {
                    "frozen_sha256": FROZEN_TEAM_TRACE_PUBLIC[rel],
                    "corrected_sha256": want,
                }
                for rel, want in sorted(CORRECTED_FROZEN_SOURCE.items())
            },
        },
        "runtime_evidence": {
            "directory": "evidence/runtime",
            "binding": (
                "SHA-256 and byte size of archived sanitized independently reproduced "
                "warm QEMU/GDB evidence; two earliest-failure logs are deterministic "
                "path-sanitized copies; no evidence bytes hand-edited"
            ),
            "scope": (
                "warm pinned toolchain/emulator own-check reproduction only; static "
                "stack UNKNOWN; not booted-OS, kernel enforcement, security, hardware, "
                "independent review, or release evidence"
            ),
            "files": runtime_evidence,
        },
        "overlay_files": dict(sorted(lane_files.items())),
        "expectations": EXPECTATIONS,
        "non_claims": [
            "lightweight static/staging/fixture verification plus archived sanitized "
            "independently reproduced warm QEMU/GDB evidence; publisher integration did "
            "not compile, build, execute Blood, QEMU, GDB, or a heavy scope",
            "archived runtime evidence is warm pinned toolchain/emulator own-check and "
            "independent reproduction only; no booted-OS, kernel enforcement, preemption, "
            "security, hardware, cold build, independent review, or release claim",
            "static stack remains UNKNOWN (full_stack_safety_pass=false; "
            "runtime_trace_resolves_static_unknown=false); a runtime trace never resolves "
            "the static stack unknown",
            "published task-guest-v1/guest-decoder-v1 and preserved v3/v2/legacy pins/artifacts "
            "are read-only and unchanged; no task-trace-v1 artifact namespace is published",
        ],
    }


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=str(ROOT_DEFAULT))
    ap.add_argument("--lane", default=str(HERE))
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args(argv)
    root = Path(args.root).resolve()
    lane = Path(args.lane).resolve()
    try:
        if lane != root / LANE_REL:
            raise AssertionError(f"lane must be {LANE_REL} under checkout root")
        pins = build(root, lane)
        pins_text = json.dumps(pins, indent=2, sort_keys=True) + "\n"
        provenance = build_provenance(root, lane, pins, pins_text)
        provenance_text = json.dumps(provenance, indent=2, sort_keys=True) + "\n"
        pins_path = lane / "pins.json"
        provenance_path = lane / "PROVENANCE.json"
        if args.check:
            if not pins_path.is_file() or pins_path.is_symlink():
                raise AssertionError("pins.json missing/symlink")
            if not provenance_path.is_file() or provenance_path.is_symlink():
                raise AssertionError("PROVENANCE.json missing/symlink")
            existing = json.loads(pins_path.read_text())
            if existing != pins:
                raise AssertionError("pins.json is stale/different from regenerated inputs")
            if provenance_path.read_text() != provenance_text:
                raise AssertionError(
                    "PROVENANCE.json is stale/different from regenerated inputs")
            print(f"make_pins: PASS current files={len(pins['files'])} "
                  f"historical={len(HISTORICAL_EVIDENCE)} frozen={len(FROZEN_TEAM_TRACE_PUBLIC)}")
            return 0
        pins_path.write_text(pins_text)
        provenance_path.write_text(provenance_text)
        print(f"make_pins: PASS wrote files={len(pins['files'])} "
              f"historical={len(HISTORICAL_EVIDENCE)} frozen={len(FROZEN_TEAM_TRACE_PUBLIC)}")
        return 0
    except (AssertionError, OSError, ValueError, KeyError) as exc:
        print(f"make_pins[{'check' if args.check else 'write'}]: FAIL: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
