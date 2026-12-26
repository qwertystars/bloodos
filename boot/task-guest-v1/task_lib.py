#!/usr/bin/env python3
"""Shared staging, validation, parity, and provenance helpers for the portable
boot/task-guest-v1 scheduler/IPC overlay. Host-static only; stdlib-only; no
compiler, emitter build, QEMU, network, heavy gate, or sibling-lane reads.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
from pathlib import Path, PurePosixPath

HERE = Path(__file__).resolve().parent
WORK_REL = "boot/task-guest-v1"
SCRATCH_REL = ".bloodos/work/team-task-integration"
# Historical checkout-relative labels used by frozen sanitized runtime evidence.
FROZEN_WORK = "/".join((".bloodos", "work", ""))

PUBLISHED_FILES = [
    "boot/test.sh",
    "components/ipc/ipc.blood",
    "components/scheduler/package.blood",
    "components/scheduler/scheduler.blood",
    "evaluation/bloodos_eval/blood_smoke.py",
    "toolchain/boot_emit/main.blood",
    "toolchain/boot_emit/package.blood",
]

# Preserved v3 pins/artifacts plus historical v2/legacy pins; never modified by
# this opt-in overlay and always re-verified against these frozen hashes.
PRESERVED_FILES = {
    "boot/expected-sha256sums.v3":
        "321f39c9804e4aa9f41e1f9ce32a5cfac2c793468242b38b2f8d936f58355790",
    "boot/out/v3/SHA256SUMS":
        "321f39c9804e4aa9f41e1f9ce32a5cfac2c793468242b38b2f8d936f58355790",
    "boot/out/v3/boot-image.elf":
        "bd5be4d7888dc06d13a9ee994e9e6b7d8874f5bdc48e47e38d82fcaf73190988",
    "boot/out/v3/kernel-payload.elf":
        "67550f54014bd9b912189f5d5e02e71f7fc4b770f88b7f0af40bbd8917ba99a6",
    "boot/expected-sha256sums":
        "101e3b3b046b09c5eaaf6e1911b891bf732d42b42c9c14657efba507c57844f6",
    "boot/out/SHA256SUMS":
        "101e3b3b046b09c5eaaf6e1911b891bf732d42b42c9c14657efba507c57844f6",
    "boot/out/boot-image.elf":
        "809ddf3f7e2dc13acb41e4512986f200c2268050e7662275bcabab2345994340",
    "boot/out/kernel-payload.elf":
        "fa6144fd4a1ea88d5c0f8ccfc8e589a21ccce31b76d389273c83f5d0dc04dc5a",
    "boot/out/legacy-v1/SHA256SUMS":
        "256035dab7cb90b61c3c1b737889ca8ea66822187672cee11cfe79fc111474db",
    "boot/out/legacy-v1/boot-image.elf":
        "7d0b929708452763a9633f75fe48029721627c29780ed18889991143b698453c",
    "boot/out/legacy-v1/kernel-payload.elf":
        "56c97a2eaeb48b2d3e894275c538a9907d215165ef52a03d75ed7e532c8a18ea",
}

OVERLAY_FILES = [
    "boot/test.sh",
    "evaluation/bloodos_eval/blood_smoke.py",
    "evaluation/bloodos_eval/x86_code_purity.py",
    "guest/artifacts/guest-guard-image.elf",
    "guest/artifacts/guest-guard-payload.elf",
    "guest/artifacts/guest-tasks-image.elf",
    "guest/artifacts/guest-tasks-payload.elf",
    "guest/evidence/logs/artifact-sha256.txt",
    "guest/evidence/logs/check-evidence.log",
    "guest/evidence/logs/qemu-guard64.err",
    "guest/evidence/logs/qemu-guest128.err",
    "guest/evidence/logs/qemu-guest64a.err",
    "guest/evidence/logs/qemu-guest64b.err",
    "guest/evidence/logs/qemu-status.txt",
    "guest/evidence/logs/wx-check.log",
    "guest/evidence/results.json",
    "guest/integration.patch",
    "guest/source/guard/guard.blood",
    "guest/source/guard/package.blood",
    "guest/source/guest/ipc_guest.blood",
    "guest/source/guest/main.blood",
    "guest/source/guest/package.blood",
    "guest/source/guest/scheduler_guest.blood",
    "guest/source/integration-README.md",
    "patches/0001-fix-startup-tail-instruction-count.patch",
    "patches/0004-startup-tail-instruction-count.patch",
    "patches/00-04-integrated.patch",
    "stack/v3-guest.json",
    "toolchain/boot_emit/main.blood",
    "toolchain/boot_emit/x86.blood",
    "toolchain/boot_emit/x86_decode_tests.blood",
]

TOOL_FILES = [
    "blood_model.py",
    "elf_audit.py",
    "stackcheck.py",
]

OBSERVED_RUNTIME_FILES = [
    "provenance.json",
    "emitter-provenance.json",
    "oracle.json",
    "stack.json",
]

RUNTIME_LOG_FILES = [
    "artifact-sha256.txt",
    "boot-emit-build-sha256.txt",
    "build-emit1.log",
    "build-emit2.log",
    "build-guard.log",
    "build-guest.log",
    "check-emit.log",
    "check-guard.log",
    "check-guest.log",
    "code-validation-regressions.log",
    "combined-static-check.log",
    "emit-guard.log",
    "emit-guest.log",
    "input-sha256.txt",
    "oracle.log",
    "oracle-tests.log",
    "qemu-guard64.err",
    "qemu-guest128.err",
    "qemu-guest64a.err",
    "qemu-guest64b.err",
    "qemu-status.txt",
    "record-emitter.log",
    "record-inputs.log",
    "stackcheck.log",
    "stage.log",
    "stage-post-build.log",
    "test-emit.log",
    "verify-emitter-pre-qemu.log",
    "verify-run.log",
    "wx-check.log",
]

RUNTIME_EVIDENCE_FILES = sorted(
    OBSERVED_RUNTIME_FILES + ["logs/" + name for name in RUNTIME_LOG_FILES]
)

RECORDED_OVERLAY_BOOT_EMIT = (
    "b8b3663bb99ffbd8c192651412bf95216a9374c3b244623a248572bbb2f079cb"
)
RUNTIME_STRICT_BOOT_EMIT = (
    "765879c19763679d6a2c102d1f964837df6e0abb950daebae08903c7491e0073"
)
PRE_FIX_DECODER_TESTS = (
    "777ccdfc67ff15e77977de1796075eb6da93189f88865c6ef254738f130da072"
)
FIXED_DECODER_TESTS = (
    "7542b2cdd24cdd6a133b9bb34688ac00eb09a4c639cc29f88bfcf5ba424c3253"
)
RUNTIME_PATCH_0001 = (
    "4992abe2859a98a2629daeb251f689d6fdafbd8144546a99563d613d29a7d1ec"
)
RUNTIME_PATCH_0004 = (
    "6907e0f8646add4f565dc7871029008ce4cb9b209a6c52091bd95f5df6816256"
)
INTEGRATED_PATCH_SHA = (
    "2070457fa6b826d86eb85e745f07352c8e0c776302777341d609fca7d0e84b31"
)
FROZEN_INTEGRATED_PATCH_SHA = (
    "823385982af2ff183e2c72de189044d0264998e183c53c1f283e71a2e09bc0ec"
)
RUNTIME_PINS_SHA = (
    "0722ae65af2ec64c01547685d6517c93bad99b516757625932f892d70701e3a0"
)
RUNTIME_PROVENANCE_SHA = (
    "07369355c008909c1510e6a9ea8829332e4f7ae5eb36fc1fdaf35f3e04f8b0b6"
)
RUNTIME_EMITTER_PROVENANCE_SHA = (
    "2e319712b3e4b6dfce76ee19474b9194a9f639e2d676a5abaaf6581b465e1eb9"
)
RUNTIME_ORACLE_SHA = (
    "3af53b24e8bc85150e0b1a9e987829865995fd45af3a59b0442a5fd32e84031a"
)
RUNTIME_STACK_SHA = (
    "476a616cda209c6210d1cee689ef21b60712653f7f129fdfc2504955af94aa33"
)
RUNTIME_STAGE_MANIFEST_SHA = (
    "377702d8a3c67cdb1d82227bb349427f531fa699410fcfc6625c1f72508eb389"
)
RUNTIME_INPUT_LOG_SHA = (
    "fef52d0cf69d71ab35cb868ae58e7120de7c63eb58f76148fbf22d29d6463b7f"
)
RUNTIME_REGRESSION_LOG_SHA = (
    "b2215b4e3135de6e8c2c1db549cd0df085537b70bfcafc76e0695fd138e101d6"
)
RUNTIME_DECODER_PASS_LOG_SHA = (
    "bbdb95133112deb98dcf922e7a848ea38dc47d185c287d2b90356c74fd551ae9"
)
RUNTIME_DECODER_FAIL_LOG_SHA = (
    "9c68f6a2d721e63172c308efd228f0954e1f135cb6d85533f703e61974483906"
)
RUNTIME_HANDOFF_SHA = (
    "c6a184908f4f6969b25baf06ec74a59fecc803940b8a6f01c42a52d77c2bc331"
)
RUNTIME_LAYOUT_SHA = (
    "0b87eea45e3fd7ed0aa15c41e4ee45ae9885a4e50a71d8386e3f5349881b10a8"
)
RUNTIME_PASSING_SUMMARY = (
    "ok listed=0 picked=13 executed=13 passed=13 failed=0 skipped=0 refused=0"
)
PRIVATE_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9._-])/(?:home/[A-Za-z0-9._-]+|" + "Users/|" + "root/)"
)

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
RELAXED_MARKER = "// Local experiment: raw 0f05 byte scan disabled"
GOT_GUARD_X86 = "if modrm_val != 0x15u8 || (pflags & 0x1fu8) != 0u8 {"
GOT_GUARD_SCANNER = "if modrm_val != 0x15 or (pf & 0x1F):"
GOT_TEST_MARKER = "legacy-prefixed FF15 indirect calls reject as noncanonical"
STARTUP_TAIL_TEST = 'test "canonical startup tail and freestanding trap stubs are accepted"'
STARTUP_TAIL_CONTEXT = "let tail = [0x0Fu8, 0x0Bu8, 0xF4u8, 0xEBu8, 0xFEu8]"
STARTUP_TAIL_STALE = "scan_tail.instructions == 4u64"
STARTUP_TAIL_FIXED = "scan_tail.instructions == 3u64"
STARTUP_TAIL_SNIPPET = (
    "    // Startup tail: ud2; hlt; jmp $.\n"
    f"    {STARTUP_TAIL_CONTEXT}\n"
    "    let scan_tail = x86.scan_executable(tail, 0x1000u64)\n"
    "    assert scan_tail.error is .Ok\n"
    f"    assert {STARTUP_TAIL_FIXED}\n"
)

STACK_UNKNOWN_EXPECTED = {
    "status": "UNKNOWN",
    "reason": "unresolved_reachable_stack_or_call_unknown",
    "known_allocation_lower_bound_bytes": 12399,
    "max_stack_memory_reference_bytes": 12391,
    "unknown_reachable_count": 5,
    "available_bytes": 16360,
    "headroom_bytes": 3961,
    "full_stack_safety_pass": False,
}

EXPECTED = {
    "semantic_model": {
        "events": 50,
        "assertions": 78,
        "scheduler_anchors": 9,
        "ipc_anchors": 10,
        "guest_anchors": 20,
        "scope": "host-static deterministic Python reference model over published sources; not a QEMU event trace",
    },
    "artifact_geometry": {
        "guest": {
            "image_bytes": 334729,
            "image_segments": 6,
            "payload_bytes": 244968,
            "payload_segments": 2,
        },
        "guard": {
            "image_bytes": 95129,
            "image_segments": 6,
            "payload_bytes": 5368,
            "payload_segments": 2,
        },
    },
    "scans": {
        "guest-tasks": {
            "decoded_syscall_instructions": 0,
            "instructions": 44391,
            "raw_0f05_byte_offsets_noninstruction": ["0x35b62"],
        },
        "guest-guard": {
            "decoded_syscall_instructions": 0,
            "instructions": 268,
            "raw_0f05_byte_offsets_noninstruction": [],
        },
    },
    "oracle_static_stack": {
        "available_stack_bytes": 16368,
        "cyclic_call_edges_skipped": True,
        "estimated_call_overhead_bytes": 96,
        "estimated_reserved_upper_bytes": 12240,
        "function_count": 105,
        "max_frame_sum_bytes": 12144,
        "path": [
            "0x405900", "0x41baa0", "0x414680", "0x41d080",
            "0x42ffc0", "0x42e660", "0x42dee0",
        ],
        "path_frames_sub_rsp": [144, 528, 10032, 800, 224, 176, 240],
    },
    "headroom": {
        "min_headroom_bytes": 1024,
        "static_headroom_bytes": 4128,
        "runtime_headroom_upper_bound_bytes": 3568,
    },
    "qemu_observable": {
        "qemu_version_prefix": "QEMU emulator version 10.2.1",
        "statuses": {
            "guest64a": "exit:179",
            "guest64b": "exit:179",
            "guest128": "exit:179",
            "guard64": "exit:135",
        },
        "guest_status": 89,
        "stack_bucket_bytes": 12800,
        "stack_measured_bounds": [12289, 12800],
        "observes": ["QEMU version string", "normal isa-debug-exit status token per run"],
        "does_not_observe": [
            "scheduler/IPC event trace",
            "78 model assertion sequence",
            "static stack-safety proof",
        ],
    },
    "static_stack_unknown": STACK_UNKNOWN_EXPECTED,
    "recorded_overlay_boot_emit_sha256": RECORDED_OVERLAY_BOOT_EMIT,
    "runtime_strict_boot_emit_sha256": RUNTIME_STRICT_BOOT_EMIT,
    "decoder": {
        "pre_fix_x86_decode_tests_sha256": PRE_FIX_DECODER_TESTS,
        "fixed_x86_decode_tests_sha256": FIXED_DECODER_TESTS,
        "runtime_patch_0001_sha256": RUNTIME_PATCH_0001,
        "runtime_patch_0004_sha256": RUNTIME_PATCH_0004,
        "integrated_patch_sha256": INTEGRATED_PATCH_SHA,
        "frozen_integrated_patch_sha256": FROZEN_INTEGRATED_PATCH_SHA,
        "passing_test_summary": RUNTIME_PASSING_SUMMARY,
        "passing_test_log_sha256": RUNTIME_DECODER_PASS_LOG_SHA,
        "original_failure_log_sha256": RUNTIME_DECODER_FAIL_LOG_SHA,
        "handoff_sha256": RUNTIME_HANDOFF_SHA,
    },
    "runtime_evidence": {
        "pins_sha256": RUNTIME_PINS_SHA,
        "provenance_sha256": RUNTIME_PROVENANCE_SHA,
        "emitter_provenance_sha256": RUNTIME_EMITTER_PROVENANCE_SHA,
        "oracle_sha256": RUNTIME_ORACLE_SHA,
        "stack_sha256": RUNTIME_STACK_SHA,
        "stage_manifest_sha256": RUNTIME_STAGE_MANIFEST_SHA,
        "stage_entries": 255,
        "pins_input_files": 236,
        "input_log_sha256": RUNTIME_INPUT_LOG_SHA,
        "regression_log_sha256": RUNTIME_REGRESSION_LOG_SHA,
        "layout_sha256": RUNTIME_LAYOUT_SHA,
        "combined_fixtures": "50/50",
        "got_prefix_fixtures": "23/23",
    },
    "integration_patch_files": 7,
    "startup_tail_instructions": 3,
}

INSTALL_MAP = {
    "boot/test.sh": "boot/test.sh",
    "evaluation/bloodos_eval/blood_smoke.py": "evaluation/bloodos_eval/blood_smoke.py",
    "evaluation/bloodos_eval/x86_code_purity.py": "evaluation/bloodos_eval/x86_code_purity.py",
    "toolchain/boot_emit/main.blood": "toolchain/boot_emit/main.blood",
    "toolchain/boot_emit/x86.blood": "toolchain/boot_emit/x86.blood",
    "toolchain/boot_emit/x86_decode_tests.blood": "toolchain/boot_emit/x86_decode_tests.blood",
}

INTEGRATION_MAP = {
    "boot/tests/guest-tasks/guest/main.blood": "source/guest/main.blood",
    "boot/tests/guest-tasks/guest/package.blood": "source/guest/package.blood",
    "boot/tests/guest-tasks/guest/ipc_guest.blood": "source/guest/ipc_guest.blood",
    "boot/tests/guest-tasks/guest/scheduler_guest.blood": "source/guest/scheduler_guest.blood",
    "boot/tests/guest-tasks/guard/guard.blood": "source/guard/guard.blood",
    "boot/tests/guest-tasks/guard/package.blood": "source/guard/package.blood",
    "boot/tests/guest-tasks/README.md": "source/integration-README.md",
}


class ReleaseError(AssertionError):
    """Fail-closed validation/provenance/refusal error."""


def require(ok, message):
    if not ok:
        raise ReleaseError(message)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def load_json(path: Path):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError) as exc:
        raise ReleaseError(f"invalid JSON {path}: {exc}") from exc


def safe_rel_parts(rel: str):
    pp = PurePosixPath(rel)
    require(
        isinstance(rel, str) and rel and not pp.is_absolute()
        and ".." not in pp.parts and "." not in pp.parts,
        f"unsafe relative path refused: {rel!r}",
    )
    return pp.parts


def safe_path(root: Path, rel: str, *, label: str = "path") -> Path:
    root = Path(root).resolve()
    cur = root
    for part in safe_rel_parts(rel):
        cur = cur / part
        require(not cur.is_symlink(), f"symlink refused for {label}: {rel}")
    resolved = cur.resolve(strict=False)
    require(resolved.is_relative_to(root), f"path escapes root for {label}: {rel}")
    return cur


def read_safe(root: Path, rel: str, *, label: str = "path") -> bytes:
    path = safe_path(root, rel, label=label)
    require(path.is_file(), f"missing {label}: {rel}")
    return path.read_bytes()


def text_safe(root: Path, rel: str, *, label: str = "path") -> str:
    try:
        return read_safe(root, rel, label=label).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ReleaseError(f"invalid UTF-8 in {label}: {rel}") from exc


def list_tree_files(root: Path, *, label: str = "tree") -> list[str]:
    root = Path(root).resolve()
    require(root.is_dir(), f"missing {label}: {root.name}")
    out = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        d = Path(dirpath)
        for name in list(dirnames) + list(filenames):
            p = d / name
            require(not p.is_symlink(), f"symlink refused in {label}: {p.relative_to(root)}")
        for name in filenames:
            p = d / name
            require(p.is_file(), f"non-regular file refused in {label}: {p.relative_to(root)}")
            out.append(p.relative_to(root).as_posix())
    return sorted(out)


def overlay_dir(lane: Path) -> Path:
    return Path(lane).resolve() / "overlay"


def parse_manifest_entries(text: str, label: str) -> dict:
    out = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        parts = line.split(None, 1)
        require(len(parts) == 2 and re.fullmatch(r"[0-9a-f]{64}", parts[0]),
                f"malformed manifest line in {label}: {line!r}")
        name = parts[1].strip().lstrip("*")
        require(name not in out, f"duplicate manifest entry in {label}: {name}")
        out[name] = parts[0]
    return out


def verify_preserved_versions(root: Path) -> dict:
    root = Path(root).resolve()
    for rel, want in sorted(PRESERVED_FILES.items()):
        actual = sha256(safe_path(root, rel, label="preserved version file"))
        require(actual == want, f"preserved version file changed: {rel}")
    for pin_rel, sums_rel, label in (
        ("boot/expected-sha256sums.v3", "boot/out/v3/SHA256SUMS", "v3"),
        ("boot/expected-sha256sums", "boot/out/SHA256SUMS", "v2"),
        ("boot/out/legacy-v1/SHA256SUMS", "boot/out/legacy-v1/SHA256SUMS", "legacy-v1"),
    ):
        pin_bytes = read_safe(root, pin_rel, label=f"{label} pin manifest")
        sums_bytes = read_safe(root, sums_rel, label=f"{label} artifact manifest")
        require(pin_bytes == sums_bytes,
                f"{label} pin manifest differs from {sums_rel}")
    for label, sums_rel, base_rel in (
        ("v3", "boot/out/v3/SHA256SUMS", "boot/out/v3"),
        ("v2", "boot/out/SHA256SUMS", "boot/out"),
        ("legacy-v1", "boot/out/legacy-v1/SHA256SUMS", "boot/out/legacy-v1"),
    ):
        entries = parse_manifest_entries(
            text_safe(root, sums_rel, label=f"{label} manifest"), sums_rel)
        require(set(entries) == {"boot-image.elf", "kernel-payload.elf"},
                f"{label} manifest entry set mismatch")
        for name, digest in entries.items():
            rel = f"{base_rel}/{name}"
            require(sha256(safe_path(root, rel, label=f"{label} artifact")) == digest,
                    f"{label} artifact does not match manifest: {rel}")
            require(digest == PRESERVED_FILES[rel],
                    f"{label} manifest hash differs from preserved pin: {name}")
    return {
        "verified": True,
        "files": len(PRESERVED_FILES),
        "v3_pin_manifest_sha256": PRESERVED_FILES["boot/expected-sha256sums.v3"],
        "v3_boot_image_sha256": PRESERVED_FILES["boot/out/v3/boot-image.elf"],
        "v3_kernel_payload_sha256": PRESERVED_FILES["boot/out/v3/kernel-payload.elf"],
        "v2_manifest_sha256": PRESERVED_FILES["boot/expected-sha256sums"],
        "legacy_v1_manifest_sha256": PRESERVED_FILES["boot/out/legacy-v1/SHA256SUMS"],
    }


def runtime_manifest(lane: Path) -> dict:
    lane = Path(lane).resolve()
    evid = lane / "evidence/runtime"
    files = {}
    for rel in RUNTIME_EVIDENCE_FILES:
        path = safe_path(evid, rel, label="runtime evidence")
        require(path.is_file(), f"missing runtime evidence file: {rel}")
        data = path.read_bytes()
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ReleaseError(f"runtime evidence not UTF-8: {rel}") from exc
        require(PRIVATE_PATH_RE.search(text) is None,
                f"private host path present in runtime evidence: {rel}")
        files[rel] = sha256_bytes(data)
    return {
        "schema": 1,
        "type": "task_guest_v1_sanitized_runtime_evidence",
        "source": "frozen team-task-runtime gated passing run (self-run, not independently rerun here)",
        "sanitization": (
            "frozen gated JSON/log transcripts are UTF-8/JSON checked and contain no "
            "absolute private host paths; checkout paths use <checkout> placeholders and "
            "checkout-relative provenance labels are historical only"
        ),
        "copied_binaries": False,
        "artifact_parity": (
            "guest/guard ELF artifacts are byte-identical to overlay/guest/artifacts; "
            "strict boot-emit binary hash is anchored across frozen logs/provenance"
        ),
        "file_count": len(files),
        "files": files,
    }


def verify_layout_and_pins(root: Path, lane: Path, pins: dict):
    root = Path(root).resolve()
    lane = Path(lane).resolve()
    require(lane == root / WORK_REL,
            f"task-guest-v1 lane must live at {WORK_REL} under the checkout root")
    require(pins.get("schema") == 1 and pins.get("type") == "task_guest_v1_pins",
            "unsupported pins schema/type")
    require(set(pins.get("published_files", {})) == set(PUBLISHED_FILES),
            "pins published file set mismatch")
    require(set(pins.get("preserved_files", {})) == set(PRESERVED_FILES),
            "pins preserved file set mismatch")
    require(set(pins.get("overlay_files", {})) == set(OVERLAY_FILES),
            "pins overlay file set mismatch")
    require(set(pins.get("tool_files", {})) == set(TOOL_FILES),
            "pins tool file set mismatch")
    require(set(pins.get("runtime_evidence_files", {})) == set(RUNTIME_EVIDENCE_FILES),
            "pins runtime evidence file set mismatch")
    require(pins.get("expected") == EXPECTED, "pins expected values differ from task overlay contract")
    require(pins.get("preserved_files") == PRESERVED_FILES,
            "pins preserved version hashes differ from frozen pins")

    for rel in PUBLISHED_FILES:
        actual = sha256(safe_path(root, rel, label="published input"))
        require(actual == pins["published_files"][rel],
                f"published input stale/changed: {rel}")
    verified_preserved = verify_preserved_versions(root)

    odir = overlay_dir(lane)
    actual_overlay = list_tree_files(odir, label="overlay")
    require(actual_overlay == sorted(OVERLAY_FILES),
            "overlay file set mismatch (missing, unlisted, or extra files)")
    for rel in OVERLAY_FILES:
        actual = sha256(safe_path(odir, rel, label="overlay input"))
        require(actual == pins["overlay_files"][rel],
                f"overlay input stale/changed: {rel}")

    for rel in TOOL_FILES:
        actual = sha256(safe_path(lane, f"tools/{rel}", label="tool"))
        require(actual == pins["tool_files"][rel], f"tool provenance stale/changed: tools/{rel}")

    rt_files = list_tree_files(lane / "evidence/runtime", label="runtime evidence")
    require(rt_files == sorted(list(RUNTIME_EVIDENCE_FILES) + ["MANIFEST.json"]),
            "runtime evidence missing/extra/unlisted files")
    for rel in RUNTIME_EVIDENCE_FILES:
        actual = sha256(safe_path(lane, f"evidence/runtime/{rel}", label="runtime evidence"))
        require(actual == pins["runtime_evidence_files"][rel],
                f"runtime evidence stale/changed: evidence/runtime/{rel}")
    manifest_path = safe_path(lane, "evidence/runtime/MANIFEST.json",
                              label="runtime evidence manifest")
    require(manifest_path.is_file(), "runtime evidence MANIFEST.json missing")
    require(pins.get("runtime_manifest_sha256") == sha256(manifest_path),
            "runtime evidence MANIFEST.json stale/changed")
    manifest = load_json(manifest_path)
    require(manifest == runtime_manifest(lane),
            "runtime evidence MANIFEST.json content differs from actual files")

    return {
        "published_files": len(PUBLISHED_FILES),
        "preserved_files": len(PRESERVED_FILES),
        "overlay_files": len(OVERLAY_FILES),
        "tool_files": len(TOOL_FILES),
        "runtime_evidence_files": len(RUNTIME_EVIDENCE_FILES),
        "preserved_versions": verified_preserved,
    }


def validate_strict_sources(overlay: Path) -> dict:
    overlay = Path(overlay).resolve()
    main = text_safe(overlay, "toolchain/boot_emit/main.blood", label="overlay emitter main")
    x86 = text_safe(overlay, "toolchain/boot_emit/x86.blood", label="overlay emitter decoder")
    tests = text_safe(overlay, "toolchain/boot_emit/x86_decode_tests.blood", label="decoder tests")
    scanner = text_safe(overlay, "evaluation/bloodos_eval/x86_code_purity.py", label="scanner")
    boot_test = text_safe(overlay, "boot/test.sh", label="boot test")
    patch1 = text_safe(overlay, "patches/0001-fix-startup-tail-instruction-count.patch", label="startup patch 0001")
    patch4 = text_safe(overlay, "patches/0004-startup-tail-instruction-count.patch", label="startup patch 0004")
    patch04 = text_safe(overlay, "patches/00-04-integrated.patch", label="integrated patch")

    for label, text in (
        ("emitter main", main), ("emitter decoder", x86), ("decoder tests", tests),
        ("purity scanner", scanner), ("boot test", boot_test),
        ("startup patch 0001", patch1), ("startup patch 0004", patch4),
        ("integrated patch", patch04),
    ):
        require(RELAXED_MARKER not in text, f"relaxed validation marker present in {label}")

    require(OLD_RAW_SCAN_BLOCK not in main,
            "stale raw 0f05 byte scan present in overlay emitter (relaxed/pre-fix refused)")
    require("x86.scan_segment" in main and "x86.validate_targets" in main,
            "instruction-aware strict emitter scan calls missing")
    require("payload executable segment contains a Linux syscall opcode" in main,
            "strict emitter syscall diagnostic missing")
    require("namespace x86;" in x86, "overlay decoder namespace missing")
    require(GOT_GUARD_X86 in x86 and "(pflags & 0x1fu8) != 0u8" in x86,
            "legacy GOT-prefix guard missing from overlay decoder (relaxed/pre-fix refused)")
    require(GOT_TEST_MARKER in tests, "legacy GOT-prefix guard test missing")
    require(STARTUP_TAIL_STALE not in tests, "stale startup-tail 4u64 present (refused)")
    require(STARTUP_TAIL_TEST in tests and STARTUP_TAIL_CONTEXT in tests,
            "startup-tail decoder test marker/context missing")
    require(STARTUP_TAIL_SNIPPET in tests,
            "startup-tail decoder test is not the exact corrected 3u64 scenario")
    counts = re.findall(r"scan_tail\.instructions\s*==\s*(\d+)u64", tests)
    require(counts == ["3"], f"startup-tail instruction count must be exactly [3], got {counts}")
    require(GOT_GUARD_SCANNER in scanner and 'return 0, "indirect_branch"' in scanner,
            "instruction-aware purity scanner weakened (relaxed validation refused)")
    require("instruction-aware emitter rejected" in boot_test,
            "instruction-aware boot purity marker missing (relaxed validation refused)")

    require(
        re.search(r"(?m)^-\s+assert scan_tail\.instructions == 4u64$", patch1) is not None
        and re.search(r"(?m)^\+\s+assert scan_tail\.instructions == 3u64$", patch1) is not None,
        "startup-tail patch is not the exact 4u64 -> 3u64 correction",
    )
    require(
        set(re.findall(r"(?m)^-\s+assert scan_tail\.instructions == (\d+)u64$", patch1)) == {"4"}
        and set(re.findall(r"(?m)^\+\s+assert scan_tail\.instructions == (\d+)u64$", patch1)) == {"3"},
        "startup-tail patch carries stale or ambiguous instruction counts",
    )
    require(
        re.search(r"(?m)^-\s+assert scan_tail\.instructions == 4u64$", patch4) is not None
        and re.search(r"(?m)^\+\s+assert scan_tail\.instructions == 3u64$", patch4) is not None,
        "canonical 0004 startup-tail patch is not the exact 4u64 -> 3u64 correction",
    )
    require(
        set(re.findall(r"(?m)^-\s+assert scan_tail\.instructions == (\d+)u64$", patch4)) == {"4"}
        and set(re.findall(r"(?m)^\+\s+assert scan_tail\.instructions == (\d+)u64$", patch4)) == {"3"},
        "canonical 0004 startup-tail patch carries stale or ambiguous instruction counts",
    )
    require(
        re.search(r"(?m)^--- a/toolchain/boot_emit/x86_decode_tests\.blood$", patch4) is not None
        and re.search(r"(?m)^\+\+\+ b/toolchain/boot_emit/x86_decode_tests\.blood$", patch4) is not None,
        "canonical 0004 startup-tail patch is not repo-relative",
    )
    plus04 = set(re.findall(r"(?m)^\+.*scan_tail\.instructions\s*==\s*(\d+)u64", patch04))
    stale_plus04 = re.findall(r"(?m)^\+.*scan_tail\.instructions\s*==\s*4u64", patch04)
    require(plus04 == {"3"} and not stale_plus04 and STARTUP_TAIL_FIXED in patch04,
            "integrated patch does not carry exact startup-tail 3u64 correction")
    require(STARTUP_TAIL_STALE not in patch04,
            "integrated patch still contains stale startup-tail 4u64")
    require("x86.scan_segment" in patch04 and "x86.validate_targets" in patch04,
            "integrated patch does not carry instruction-aware strict validation")

    return {
        "strict_scan_present": True,
        "raw_scan_absent": True,
        "relaxed_marker_absent": True,
        "got_guard_present": True,
        "startup_tail_instructions": 3,
        "startup_tail_stale_refused": True,
        "canonical_0004_patch_present": True,
        "integrated_patch_fixed": True,
        "fixed_decoder_tests_sha256": sha256_bytes(tests.encode("utf-8")),
        "patch_0001_sha256": sha256_bytes(patch1.encode("utf-8")),
        "patch_0004_sha256": sha256_bytes(patch4.encode("utf-8")),
        "integrated_patch_sha256": sha256_bytes(patch04.encode("utf-8")),
    }


def parse_sha_lines_text(text: str, label: str = "sha256 log") -> dict:
    out = {}
    for line in text.splitlines():
        s = line.strip()
        if not s:
            continue
        parts = s.split(None, 1)
        require(len(parts) == 2 and re.fullmatch(r"[0-9a-f]{64}", parts[0]),
                f"malformed {label} line: {line!r}")
        require(parts[1] not in out, f"duplicate {label} entry: {parts[1]}")
        out[parts[1]] = parts[0]
    return out


def verify_integration_patch(overlay: Path) -> int:
    overlay = Path(overlay).resolve()
    patch_text = text_safe(overlay, "guest/integration.patch", label="integration patch")
    sections = re.split(r"(?m)^diff --git ", patch_text)
    seen = set()
    for section in sections:
        if not section.strip():
            continue
        lines = section.splitlines()
        m = re.match(r"a/(\S+) b/(\S+)", lines[0])
        require(m is not None, "integration.patch malformed header")
        require(m.group(1) == m.group(2), "integration.patch header path mismatch")
        key = m.group(2)
        require(key in INTEGRATION_MAP, f"integration.patch unexpected file {key}")
        added = []
        in_hunk = False
        hunks = 0
        for line in lines:
            if line.startswith("@@"):
                require(re.match(r"^@@ -\d+(?:,\d+)? \+\d+(?:,\d+)? @@", line) is not None,
                        "integration.patch malformed hunk header")
                in_hunk = True
                hunks += 1
                continue
            if not in_hunk:
                continue
            if line.startswith("+"):
                added.append(line[1:])
            elif line.startswith("-"):
                raise ReleaseError("integration.patch contains deletion")
            elif line.startswith("\\"):
                raise ReleaseError("integration.patch malformed no-newline marker")
            elif line and not line.startswith(" "):
                raise ReleaseError("integration.patch malformed hunk line")
        require(hunks == 1, "integration.patch new file must have one hunk")
        actual = text_safe(overlay, "guest/" + INTEGRATION_MAP[key],
                           label="overlay guest source")
        require("\n".join(added) + "\n" == actual,
                f"integration.patch stale versus {INTEGRATION_MAP[key]}")
        seen.add(key)
    require(seen == set(INTEGRATION_MAP), "integration.patch missing expected files")
    return len(seen)


def parse_qemu_status_text(text: str, expected: dict | None = None) -> dict:
    expected = expected or EXPECTED["qemu_observable"]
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
            raise ReleaseError(f"signal/timeout exit refused for {label}: {token}")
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
    return {
        "qemu_version": version,
        "statuses": statuses,
        "guest_status": guest_status,
        "stack_bucket_bytes": bucket,
        "stack_measured_bounds": bounds,
    }


def verify_recorded_canary_evidence(overlay: Path, pins: dict, artifacts_info: dict,
                                    scans: dict, static_stack: dict) -> dict:
    overlay = Path(overlay).resolve()
    logs = "guest/evidence/logs/"
    qemu = parse_qemu_status_text(text_safe(overlay, logs + "qemu-status.txt", label="qemu-status"))
    for label in ("guard64", "guest64a", "guest64b", "guest128"):
        data = read_safe(overlay, logs + f"qemu-{label}.err", label="qemu stderr log")
        require(data == b"", f"unexpected stderr in qemu-{label}.err")

    artifact_names = [
        "guest-tasks-payload.elf", "guest-tasks-image.elf",
        "guest-guard-payload.elf", "guest-guard-image.elf",
    ]
    artifact_hashes = {
        name: pins["overlay_files"]["guest/artifacts/" + name] for name in artifact_names
    }
    recorded_emit = EXPECTED["recorded_overlay_boot_emit_sha256"]
    results_artifact_hashes = dict(artifact_hashes)
    results_artifact_hashes["boot-emit"] = recorded_emit

    artifact_log = parse_sha_lines_text(
        text_safe(overlay, logs + "artifact-sha256.txt", label="artifact sha log"))
    expected_log = dict(artifact_hashes)
    expected_log["boot-emit"] = recorded_emit
    require(artifact_log == expected_log, "artifact-sha256.txt stale/forged/mismatched")

    min_headroom = EXPECTED["headroom"]["min_headroom_bytes"]
    available = static_stack["available_stack_bytes"]
    static_headroom = available - static_stack["estimated_reserved_upper_bytes"]
    runtime_headroom = available - qemu["stack_bucket_bytes"]
    require(static_headroom >= min_headroom, f"static stack headroom below {min_headroom}")
    require(runtime_headroom >= min_headroom, f"runtime stack headroom below {min_headroom}")
    require(static_headroom == EXPECTED["headroom"]["static_headroom_bytes"],
            "static headroom differs from pinned expectation")
    require(runtime_headroom == EXPECTED["headroom"]["runtime_headroom_upper_bound_bytes"],
            "runtime headroom upper bound differs from pinned expectation")

    component_inputs = {
        rel: pins["published_files"][rel] for rel in (
            "components/scheduler/scheduler.blood", "components/ipc/ipc.blood",
            "toolchain/boot_emit/main.blood", "toolchain/boot_emit/package.blood",
        )
    }
    expected_results = {
        "qemu_status": qemu["statuses"],
        "guest_status": qemu["guest_status"],
        "stack_bucket_bytes": qemu["stack_bucket_bytes"],
        "stack_measured_bounds": qemu["stack_measured_bounds"],
        "component_inputs": component_inputs,
        "guest_artifacts": artifacts_info["guest"],
        "guard_artifacts": artifacts_info["guard"],
        "decoded_syscall_instructions": 0,
        "raw_0f05_byte_offsets_noninstruction":
            scans["guest-tasks"]["raw_0f05_byte_offsets_noninstruction"],
        "static_stack": static_stack,
        "v3_emitted_wx_static_check": True,
        "stack_headroom_upper_bound_bytes": runtime_headroom,
        "artifact_hashes": results_artifact_hashes,
    }
    results = load_json(safe_path(overlay, "guest/evidence/results.json", label="results.json"))
    require(results == expected_results, "recorded results.json stale/forged/mismatched")

    wx_text = text_safe(overlay, logs + "wx-check.log", label="W^X log")
    require(wx_text.count("emitted_wx_static_ok") == 2,
            "v3 W^X static output incomplete or forged")
    check_log = text_safe(overlay, logs + "check-evidence.log", label="check-evidence log")
    prefix = "check_evidence: PASS "
    require(check_log.startswith(prefix), "authoritative check-evidence PASS log missing")
    try:
        logged = json.loads(check_log[len(prefix):])
    except ValueError as exc:
        raise ReleaseError(f"forged/malformed check-evidence log: {exc}") from exc
    require(logged == results, "check-evidence log JSON differs from results.json")

    require(recorded_emit != EXPECTED["runtime_strict_boot_emit_sha256"],
            "recorded overlay relaxed emitter hash must remain distinct from strict runtime emitter")
    return {
        "qemu": qemu,
        "runtime_headroom_upper_bound_bytes": runtime_headroom,
        "static_headroom_bytes": static_headroom,
        "recorded_only": True,
        "qemu_reexecuted": False,
        "recorded_boot_emit_sha256": recorded_emit,
        "observable_scope": (
            "recorded overlay QEMU evidence is exit-status only; the 50-event/78-assertion "
            "model is host-static reference-model output, not a QEMU event log"
        ),
        "artifact_log_verified": True,
        "results_verified": True,
        "check_evidence_verified": True,
    }


def _runtime_text(lane: Path, rel: str) -> str:
    return text_safe(lane, "evidence/runtime/" + rel, label=f"runtime {rel}")


def _runtime_json(lane: Path, rel: str):
    return load_json(safe_path(lane, "evidence/runtime/" + rel, label=f"runtime {rel}"))


def verify_runtime_evidence(root: Path, lane: Path, pins: dict) -> dict:
    """Validate the frozen sanitized team-task-runtime gated PASS evidence.

    This checks frozen evidence and exact anchors; it never claims QEMU was
    re-executed here or that the 50-event model is a runtime event trace.
    """
    root = Path(root).resolve()
    lane = Path(lane).resolve()
    exp = EXPECTED["runtime_evidence"]
    rt = lane / "evidence/runtime"
    for rel, key in (
        ("provenance.json", "provenance_sha256"),
        ("emitter-provenance.json", "emitter_provenance_sha256"),
        ("oracle.json", "oracle_sha256"),
        ("stack.json", "stack_sha256"),
        ("logs/input-sha256.txt", "input_log_sha256"),
        ("logs/code-validation-regressions.log", "regression_log_sha256"),
    ):
        require(sha256(safe_path(rt, rel, label="runtime evidence")) == exp[key],
                f"runtime anchored file hash mismatch: {rel}")

    prov = _runtime_json(lane, "provenance.json")
    emit = _runtime_json(lane, "emitter-provenance.json")
    oracle = _runtime_json(lane, "oracle.json")
    stack = _runtime_json(lane, "stack.json")

    require(prov.get("schema") == 1 and prov.get("type") == "team_task_runtime_provenance"
            and prov.get("status") == "PASS", "runtime provenance schema/type/status mismatch")
    require(prov["pins"].get("path") == FROZEN_WORK + "team-task-runtime/pins.json"
            and prov["pins"].get("sha256") == RUNTIME_PINS_SHA
            and prov["pins"].get("input_files") == 236,
            "runtime pins provenance mismatch")
    require(prov["stage"] == {
        "manifest_sha256": RUNTIME_STAGE_MANIFEST_SHA,
        "entries": 255,
    }, "runtime stage provenance mismatch")
    require(prov["archive_preserved"] == {
        "legacy_v1_manifest_sha256": PRESERVED_FILES["boot/out/legacy-v1/SHA256SUMS"],
        "v2_manifest_sha256": PRESERVED_FILES["boot/expected-sha256sums"],
        "v3_manifest_sha256": PRESERVED_FILES["boot/expected-sha256sums.v3"],
        "v3_pin_manifest_sha256": PRESERVED_FILES["boot/expected-sha256sums.v3"],
        "verified": True,
    }, "runtime preserved archive provenance mismatch")
    require(prov.get("decoder_blood_tests") == "13/13"
            and prov.get("combined_fixture_regressions") == "50/50"
            and prov.get("got_prefix_fixture_regressions") == "23/23"
            and prov.get("static_model_check") == "PASS"
            and prov.get("wx_static_ok_count") == 2,
            "runtime summary counts mismatch")
    require(prov.get("toolchain_pins") == {
        "patched_blood_sha256":
            "5b1a8e55c8954fa9ff90a10a3bd6ab758d785235d8f31c34a4ea1b9e2cc98749",
        "patched_std_store_k2_sha256":
            "d61d7221ffbdcd7d137019899f48aa71cc6eff8559faaeb5b0adb3a71d9216dc",
    }, "runtime toolchain pins mismatch")

    co = prov["combined_overlay"]
    for key in ("applied_exact", "series_exact", "integrated_exact",
                "frozen_integrated_exact", "got_legacy_prefix_guard",
                "got_guard_tests_present", "startup_tail_fix_present",
                "scanner_guard_present", "relaxed_scan_excluded"):
        require(co.get(key) is True, f"runtime combined overlay flag not true: {key}")
    for key in ("raw_scan_present", "relaxed_marker_present"):
        require(co.get(key) is False, f"runtime combined overlay flag not false: {key}")
    require(co["integrated_patch"]["sha256"] == INTEGRATED_PATCH_SHA
            and co["frozen_integrated_patch"]["sha256"] == FROZEN_INTEGRATED_PATCH_SHA
            and co["startup_tail_patch"]["sha256"] == RUNTIME_PATCH_0004
            and co["pre_fix_overlay_sha256"] == PRE_FIX_DECODER_TESTS,
            "runtime overlay patch anchors mismatch")
    require(len(co.get("patches", [])) == 5
            and any(p.get("name") == "0004-startup-tail-instruction-count.patch"
                    and p.get("sha256") == RUNTIME_PATCH_0004
                    for p in co["patches"]),
            "runtime combined patch series mismatch")

    strict = prov["strict_emitter"]
    require(strict.get("got_legacy_prefix_guard") is True
            and strict.get("startup_tail_fix_present") is True
            and strict.get("raw_scan_present") is False
            and strict.get("relaxed_marker_present") is False,
            "runtime strict emitter flags mismatch")
    expected_sources = {
        "main.blood": pins["overlay_files"]["toolchain/boot_emit/main.blood"],
        "package.blood": pins["published_files"]["toolchain/boot_emit/package.blood"],
        "x86.blood": pins["overlay_files"]["toolchain/boot_emit/x86.blood"],
        "x86_decode_tests.blood":
            pins["overlay_files"]["toolchain/boot_emit/x86_decode_tests.blood"],
    }
    for name, digest in expected_sources.items():
        require(strict["sources"][name]["sha256"] == digest,
                f"runtime strict emitter source hash mismatch: {name}")
        require(emit["emitter_sources"][name]["sha256"] == digest,
                f"runtime emitter provenance source hash mismatch: {name}")

    dec = prov["decoder_runtime_provenance"]
    require(dec.get("emitter_matches_passing_decoder_runtime") is True
            and dec.get("fresh_boot_emit_sha256") == RUNTIME_STRICT_BOOT_EMIT
            and dec.get("passing_boot_emit_sha256") == RUNTIME_STRICT_BOOT_EMIT
            and dec.get("fixed_x86_decode_tests_sha256") == FIXED_DECODER_TESTS
            and dec.get("pre_fix_x86_decode_tests_sha256") == PRE_FIX_DECODER_TESTS
            and dec.get("fresh_check_log_ok") is True
            and dec.get("emitter_provenance_sha256") == RUNTIME_EMITTER_PROVENANCE_SHA
            and dec.get("runtime_patch", {}).get("sha256") == RUNTIME_PATCH_0001
            and dec.get("handoff", {}).get("sha256") == RUNTIME_HANDOFF_SHA
            and dec.get("original_failure_log", {}).get("sha256")
            == RUNTIME_DECODER_FAIL_LOG_SHA
            and dec.get("passing_test_log", {}).get("sha256")
            == RUNTIME_DECODER_PASS_LOG_SHA,
            "runtime decoder provenance mismatch")
    require(dec["fresh_test_summary"] == {
        "executed": 13, "failed": 0, "passed": 13, "picked": 13,
        "refused": 0, "skipped": 0, "summary_line": RUNTIME_PASSING_SUMMARY,
    }, "runtime fresh decoder test summary mismatch")

    ep = prov["emitter_provenance"]
    require(ep.get("artifact_sha256") == RUNTIME_STRICT_BOOT_EMIT
            and ep.get("build_sha256") == {
                "build1": RUNTIME_STRICT_BOOT_EMIT, "build2": RUNTIME_STRICT_BOOT_EMIT}
            and ep.get("built_from_staged_combined_sources") is True
            and ep.get("deterministic_rebuild") is True
            and ep.get("old_relaxed_handle_rejected") is True
            and ep.get("old_relaxed_sha256") == RECORDED_OVERLAY_BOOT_EMIT
            and ep.get("pre_fix_source_refused") is True
            and ep.get("pre_qemu_verified") is True
            and ep.get("recorded_before_guest_artifacts") is True
            and ep.get("sha256") == RUNTIME_EMITTER_PROVENANCE_SHA
            and ep.get("path") == "emitter-provenance.json",
            "runtime emitter provenance summary mismatch")
    require(ep["decoder_test_summary"] == dec["fresh_test_summary"],
            "runtime emitter decoder test summary mismatch")
    require(ep["fixture_regressions"] == {
        "combined_passed": 50, "combined_total": 50,
        "counts": {"candidate": 13, "got_prefix": 23, "review": 14},
        "got_prefix_passed": 23, "log_sha256": RUNTIME_REGRESSION_LOG_SHA,
    }, "runtime fixture regression summary mismatch")

    require(emit.get("schema") == 1
            and emit.get("type") == "team_task_runtime_emitter_provenance"
            and emit.get("status") == "COMPILED"
            and emit.get("boot_emit_sha256") == RUNTIME_STRICT_BOOT_EMIT
            and emit.get("build_sha256") == {
                "build1": RUNTIME_STRICT_BOOT_EMIT, "build2": RUNTIME_STRICT_BOOT_EMIT}
            and emit.get("deterministic_rebuild") is True
            and emit.get("old_relaxed_handle_rejected") is True
            and emit.get("old_relaxed_sha256") == RECORDED_OVERLAY_BOOT_EMIT
            and emit.get("input_log_sha256") == RUNTIME_INPUT_LOG_SHA
            and emit.get("pins_sha256") == RUNTIME_PINS_SHA
            and emit.get("stage_entries") == 255
            and emit.get("stage_manifest_sha256") == RUNTIME_STAGE_MANIFEST_SHA,
            "runtime emitter-provenance.json mismatch")
    require(emit["combined_overlay"]["startup_tail_patch"]["sha256"] == RUNTIME_PATCH_0004
            and emit["combined_overlay"]["integrated_patch"]["sha256"] == INTEGRATED_PATCH_SHA
            and emit["combined_overlay"]["frozen_integrated_patch"]["sha256"]
            == FROZEN_INTEGRATED_PATCH_SHA,
            "runtime emitter-provenance patch hashes mismatch")
    require(emit["decoder_runtime_provenance"].get("fresh_emitter_sha256")
            == RUNTIME_STRICT_BOOT_EMIT
            and emit["decoder_runtime_provenance"].get("fixed_x86_decode_tests_sha256")
            == FIXED_DECODER_TESTS
            and emit["decoder_runtime_provenance"].get("runtime_patch", {}).get("sha256")
            == RUNTIME_PATCH_0001
            and emit["decoder_runtime_provenance"].get("passing_boot_emit_sha256")
            == RUNTIME_STRICT_BOOT_EMIT,
            "runtime emitter decoder provenance mismatch")

    ev = prov["event_oracle"]
    require(ev.get("oracle_json_sha256") == RUNTIME_ORACLE_SHA
            and ev.get("qemu_reexecuted_by_oracle") is False
            and ev.get("semantic_model") == {
                k: EXPECTED["semantic_model"][k]
                for k in ("assertions", "events", "guest_anchors", "ipc_anchors",
                          "scheduler_anchors")
            }
            and ev.get("boot_emit_absent_in_historical_inputs") is True
            and ev.get("local_relaxation_patch_exact") is True
            and ev.get("tracked_scan_present") is True,
            "runtime event oracle provenance mismatch")

    require(oracle.get("status") == "PASS"
            and oracle.get("qemu_reexecuted_here") is False
            and "host-static" in oracle.get("scope", "")
            and oracle.get("semantic_model") == {
                k: EXPECTED["semantic_model"][k]
                for k in ("assertions", "events", "guest_anchors", "ipc_anchors",
                          "scheduler_anchors")
            }
            and oracle.get("artifacts") == {
                "guard": EXPECTED["artifact_geometry"]["guard"],
                "guest": EXPECTED["artifact_geometry"]["guest"],
            }
            and oracle.get("scans") == EXPECTED["scans"]
            and oracle.get("static_stack") == EXPECTED["oracle_static_stack"]
            and oracle.get("integration_patch_files") == 7
            and oracle.get("pinned_files") == 19
            and oracle.get("qemu_status_recorded") == EXPECTED["qemu_observable"]["statuses"]
            and oracle.get("stack") == {
                "runtime_headroom_upper_bound_bytes": 3568,
                "stack_bucket_bytes": 12800,
                "static_headroom_bytes": 4128,
            }
            and oracle.get("boot_emit_absent") is True
            and oracle.get("emitter") == {
                "local_patch_exact": True, "tracked_scan_present": True},
            "runtime oracle.json mismatch")
    oracle_log = _runtime_text(lane, "logs/oracle.log").strip()
    require(oracle_log.startswith("oracle: PASS "),
            "runtime oracle log missing PASS")
    require(json.loads(oracle_log[len("oracle: PASS "):]) == oracle,
            "runtime oracle log JSON differs from oracle.json")
    oracle_tests = _runtime_text(lane, "logs/oracle-tests.log")
    require("Ran 14 tests" in oracle_tests and "OK" in oracle_tests
            and "FAILED" not in oracle_tests,
            "runtime oracle negative tests log mismatch")

    qemu = parse_qemu_status_text(
        _runtime_text(lane, "logs/qemu-status.txt"), EXPECTED["qemu_observable"])
    require(prov["qemu"] == {
        "qemu_version": "qemu_version " + qemu["qemu_version"],
        "statuses": qemu["statuses"],
    }, "runtime provenance QEMU statuses mismatch")
    for label in ("guard64", "guest64a", "guest64b", "guest128"):
        require(read_safe(rt, f"logs/qemu-{label}.err",
                          label="runtime qemu stderr") == b"",
                f"runtime qemu stderr not empty: {label}")
        require(_runtime_text(lane, f"logs/qemu-{label}.err") == "",
                f"runtime qemu stderr text not empty: {label}")

    wx = _runtime_text(lane, "logs/wx-check.log")
    require(wx.count("emitted_wx_static_ok") == 2,
            "runtime W^X static log incomplete")
    require(_runtime_text(lane, "logs/check-emit.log").strip() == "ok: check"
            and _runtime_text(lane, "logs/check-guest.log").strip() == "ok: check"
            and _runtime_text(lane, "logs/check-guard.log").strip() == "ok: check",
            "runtime Blood check logs mismatch")
    require(_runtime_text(lane, "logs/test-emit.log").strip() == RUNTIME_PASSING_SUMMARY,
            "runtime decoder test log mismatch")
    require(sha256(safe_path(rt, "logs/test-emit.log", label="decoder test log"))
            == RUNTIME_DECODER_PASS_LOG_SHA,
            "runtime decoder test log hash mismatch")
    reg = _runtime_text(lane, "logs/code-validation-regressions.log")
    require("FAIL " not in reg
            and "got_prefix_cases: 23/23" in reg
            and "combined_fixture_regressions: 50/50" in reg,
            "runtime compiled emitter regression log mismatch")
    static_log = _runtime_text(lane, "logs/combined-static-check.log")
    require("FAIL" not in static_log
            and "combined_static_model_check: PASS fixtures=50/50" in static_log
            and static_log.count("PASS ") == 52,
            "runtime combined static model log mismatch")
    stack_log = _runtime_text(lane, "logs/stackcheck.log")
    require("UNKNOWN (unresolved_reachable_stack_or_call_unknown)" in stack_log
            and "max_stack_depth=12399 available=16360 headroom=3961" in stack_log
            and "unknowns: reachable=5" in stack_log,
            "runtime stackcheck UNKNOWN log mismatch")
    require("PRE-QEMU PASS boot_emit=" + RUNTIME_STRICT_BOOT_EMIT in
            _runtime_text(lane, "logs/verify-emitter-pre-qemu.log")
            and "fixtures=50/50 got_prefix=23/23" in
            _runtime_text(lane, "logs/verify-emitter-pre-qemu.log")
            and "provenance_sha256=" + RUNTIME_EMITTER_PROVENANCE_SHA in
            _runtime_text(lane, "logs/verify-emitter-pre-qemu.log"),
            "runtime pre-QEMU verify log mismatch")
    require("RECORDED boot_emit=" + RUNTIME_STRICT_BOOT_EMIT in
            _runtime_text(lane, "logs/record-emitter.log")
            and "stage=" + RUNTIME_STAGE_MANIFEST_SHA in
            _runtime_text(lane, "logs/record-emitter.log"),
            "runtime record-emitter log mismatch")
    require(_runtime_text(lane, "logs/verify-run.log").startswith("verify_run: PASS ")
            and "strict_emit=" + RUNTIME_STRICT_BOOT_EMIT in
            _runtime_text(lane, "logs/verify-run.log")
            and "static_stack=UNKNOWN runtime_bucket=12800" in
            _runtime_text(lane, "logs/verify-run.log"),
            "runtime verify-run log mismatch")
    build_hash_log = _runtime_text(lane, "logs/boot-emit-build-sha256.txt")
    require(build_hash_log == f"build1 {RUNTIME_STRICT_BOOT_EMIT}\n"
                              f"build2 {RUNTIME_STRICT_BOOT_EMIT}\n",
            "runtime emitter rebuild hash log mismatch")
    require(_runtime_text(lane, "logs/emit-guest.log") == ""
            and _runtime_text(lane, "logs/emit-guard.log") == "",
            "runtime emit logs not empty")
    require("entries=12" in _runtime_text(lane, "logs/record-inputs.log"),
            "runtime record-inputs log mismatch")

    stack_summary = verify_stack_unknown(
        stack, pins["overlay_files"]["guest/artifacts/guest-tasks-payload.elf"])
    require(stack.get("analysis", {}).get("status") == "UNKNOWN"
            and stack.get("analysis", {}).get("reason")
            == "unresolved_reachable_stack_or_call_unknown"
            and stack.get("bounds", {}).get("max_depth_bytes") == 12399
            and stack.get("bounds", {}).get("available_bytes") == 16360
            and stack.get("bounds", {}).get("headroom_bytes") == 3961
            and stack.get("bounds", {}).get("fits_mapped_stack") is True,
            "runtime stack.json UNKNOWN bounds mismatch")

    se = prov["stack_evidence"]
    require(se["static"]["status"] == "UNKNOWN"
            and se["static"]["full_stack_safety_pass"] is False
            and se["static"]["reason"] == "unresolved_reachable_stack_or_call_unknown"
            and se["static"]["known_allocation_lower_bound_bytes"] == 12399
            and se["static"]["max_stack_memory_reference_bytes"] == 12391
            and se["static"]["unknown_reachable_count"] == 5
            and se["static"]["available_bytes"] == 16360
            and se["static"]["headroom_bytes"] == 3961
            and se["static"]["accounting"]["path_total_depth_bytes"] == 12399
            and se["stack_json_sha256"] == RUNTIME_STACK_SHA,
            "runtime provenance static stack mismatch")
    canaries = se["runtime_canaries"]
    require(canaries["guest_status"] == 89
            and canaries["stack_bucket_bytes"] == 12800
            and canaries["stack_measured_bounds"] == [12289, 12800]
            and canaries["stack_headroom_upper_bound_bytes"] == 3568
            and canaries["qemu_status"] == qemu["statuses"]
            and canaries["separate_from_static_bounds"] is True,
            "runtime canary evidence mismatch")
    sep = se["separation"]
    require(sep["known_allocation_bound_within_runtime_bucket"] is True
            and sep["runtime_canary_resolves_static_unknowns"] is False
            and sep["runtime_canary_within_static_available_stack"] is True
            and sep["static_status"] == "UNKNOWN",
            "runtime canary/static separation mismatch")
    require(se["team_stack_fix_evidence"]["guest_status"] == "UNKNOWN"
            and se["team_stack_fix_evidence"]["guest_known_allocation_bound_bytes"] == 12399
            and se["team_stack_fix_evidence"]["guest_unknown_reachable_count"] == 5
            and se["team_stack_fix_evidence"]["layout_sha256"] == RUNTIME_LAYOUT_SHA,
            "runtime stack-fix evidence mismatch")

    require(prov["guest_payloads"]["geometry"] == EXPECTED["artifact_geometry"]
            and prov["guest_payloads"]["scans"] == EXPECTED["scans"]
            and prov["guest_payloads"]["oracle_static_frame_model"]
            == EXPECTED["oracle_static_stack"]
            and prov["guest_payloads"]["input_log_sha256"] == RUNTIME_INPUT_LOG_SHA,
            "runtime guest payload provenance mismatch")

    return {
        "source": "frozen sanitized team-task-runtime gated passing run (self-run)",
        "qemu_reexecuted_here": False,
        "strict_boot_emit_sha256": RUNTIME_STRICT_BOOT_EMIT,
        "recorded_overlay_boot_emit_sha256": RECORDED_OVERLAY_BOOT_EMIT,
        "strict_vs_recorded_emitter_distinct": True,
        "decoder_tests": {"passed": 13, "summary": RUNTIME_PASSING_SUMMARY},
        "fixture_regressions": {"combined": "50/50", "got_prefix": "23/23"},
        "qemu_observable": {
            **qemu,
            "runtime_headroom_upper_bound_bytes": 3568,
            "observes": EXPECTED["qemu_observable"]["observes"],
            "does_not_observe": EXPECTED["qemu_observable"]["does_not_observe"],
        },
        "model": {
            **{k: EXPECTED["semantic_model"][k]
               for k in ("events", "assertions", "scheduler_anchors",
                         "ipc_anchors", "guest_anchors")},
            "scope": EXPECTED["semantic_model"]["scope"],
            "qemu_reexecuted_by_oracle": False,
        },
        "static_stack": stack_summary,
        "canary_does_not_resolve_static_unknown": True,
    }


def verify_parity(root: Path, lane: Path, pins: dict) -> dict:
    """Verify startup-tail decoder, emitter, guest source and artifact parity
    between the portable overlay and the frozen runtime gated passing run."""
    root = Path(root).resolve()
    lane = Path(lane).resolve()
    overlay = overlay_dir(lane)
    rt = lane / "evidence/runtime"

    emit = _runtime_json(lane, "emitter-provenance.json")
    prov = _runtime_json(lane, "provenance.json")
    stack = _runtime_json(lane, "stack.json")

    overlay_sources = {
        "main.blood": ("overlay/toolchain/boot_emit/main.blood",
                       sha256(safe_path(overlay, "toolchain/boot_emit/main.blood",
                                        label="overlay emitter main"))),
        "package.blood": ("toolchain/boot_emit/package.blood",
                          sha256(safe_path(root, "toolchain/boot_emit/package.blood",
                                           label="published emitter package"))),
        "x86.blood": ("overlay/toolchain/boot_emit/x86.blood",
                      sha256(safe_path(overlay, "toolchain/boot_emit/x86.blood",
                                       label="overlay emitter x86"))),
        "x86_decode_tests.blood": (
            "overlay/toolchain/boot_emit/x86_decode_tests.blood",
            sha256(safe_path(overlay, "toolchain/boot_emit/x86_decode_tests.blood",
                             label="overlay decoder tests"))),
    }
    for name, (_, digest) in overlay_sources.items():
        require(emit["emitter_sources"][name]["sha256"] == digest,
                f"overlay emitter source differs from runtime provenance: {name}")
        require(prov["strict_emitter"]["sources"][name]["sha256"] == digest,
                f"overlay emitter source differs from runtime strict source: {name}")

    tests_path = overlay / "toolchain/boot_emit/x86_decode_tests.blood"
    require(sha256(tests_path) == FIXED_DECODER_TESTS,
            "corrected decoder tests hash differs from frozen runtime passing hash")
    require(sha256(tests_path) != PRE_FIX_DECODER_TESTS,
            "pre-fix decoder tests hash present in overlay")
    tests_text = tests_path.read_text()
    require(STARTUP_TAIL_FIXED in tests_text and STARTUP_TAIL_STALE not in tests_text,
            "decoder startup-tail count is not exactly corrected 3u64")

    patches = {
        "0001-fix-startup-tail-instruction-count.patch": {
            "sha256": sha256(overlay / "patches/0001-fix-startup-tail-instruction-count.patch"),
            "expected": RUNTIME_PATCH_0001,
        },
        "0004-startup-tail-instruction-count.patch": {
            "sha256": sha256(overlay / "patches/0004-startup-tail-instruction-count.patch"),
            "expected": RUNTIME_PATCH_0004,
        },
        "00-04-integrated.patch": {
            "sha256": sha256(overlay / "patches/00-04-integrated.patch"),
            "expected": INTEGRATED_PATCH_SHA,
        },
    }
    for name, info in patches.items():
        require(info["sha256"] == info["expected"],
                f"overlay patch hash differs from frozen runtime patch: {name}")
    require(emit["combined_overlay"]["startup_tail_patch"]["sha256"]
            == patches["0004-startup-tail-instruction-count.patch"]["sha256"]
            and emit["combined_overlay"]["integrated_patch"]["sha256"]
            == patches["00-04-integrated.patch"]["sha256"]
            and prov["decoder_runtime_provenance"]["runtime_patch"]["sha256"]
            == patches["0001-fix-startup-tail-instruction-count.patch"]["sha256"],
            "overlay startup-tail/integrated patches differ from runtime provenance")
    require(sha256(overlay / "stack/v3-guest.json") == RUNTIME_LAYOUT_SHA,
            "overlay stack layout hash differs from runtime layout anchor")

    input_log_rel = "logs/input-sha256.txt"
    input_log = parse_sha_lines_text(
        _runtime_text(lane, input_log_rel), "runtime input log")
    require(sha256(safe_path(rt, input_log_rel, label="runtime input log"))
            == RUNTIME_INPUT_LOG_SHA and len(input_log) == 12,
            "runtime input log entries/hash mismatch")
    source_map = {
        FROZEN_WORK + "guest-tasks/source/guard/guard.blood":
            ("overlay", "guest/source/guard/guard.blood"),
        FROZEN_WORK + "guest-tasks/source/guard/package.blood":
            ("overlay", "guest/source/guard/package.blood"),
        FROZEN_WORK + "guest-tasks/source/guest/ipc_guest.blood":
            ("overlay", "guest/source/guest/ipc_guest.blood"),
        FROZEN_WORK + "guest-tasks/source/guest/main.blood":
            ("overlay", "guest/source/guest/main.blood"),
        FROZEN_WORK + "guest-tasks/source/guest/package.blood":
            ("overlay", "guest/source/guest/package.blood"),
        FROZEN_WORK + "guest-tasks/source/guest/scheduler_guest.blood":
            ("overlay", "guest/source/guest/scheduler_guest.blood"),
        FROZEN_WORK + "team-task-runtime/overlay/toolchain/boot_emit/main.blood":
            ("overlay", "toolchain/boot_emit/main.blood"),
        FROZEN_WORK + "team-task-runtime/overlay/toolchain/boot_emit/x86.blood":
            ("overlay", "toolchain/boot_emit/x86.blood"),
        FROZEN_WORK + "team-task-runtime/overlay/toolchain/boot_emit/x86_decode_tests.blood":
            ("overlay", "toolchain/boot_emit/x86_decode_tests.blood"),
        "components/ipc/ipc.blood":
            ("published", "components/ipc/ipc.blood"),
        "components/scheduler/scheduler.blood":
            ("published", "components/scheduler/scheduler.blood"),
        "toolchain/boot_emit/package.blood":
            ("published", "toolchain/boot_emit/package.blood"),
    }
    require(set(input_log) == set(source_map),
            "runtime input log path set differs from parity map")
    source_hashes = {}
    for runtime_key, (kind, rel) in source_map.items():
        base = overlay if kind == "overlay" else root
        digest = sha256(safe_path(base, rel, label="parity source"))
        require(input_log[runtime_key] == digest,
                f"overlay/published source differs from runtime input log: {rel}")
        if kind == "published":
            require(pins["published_files"][rel] == digest,
                    f"published source differs from pins: {rel}")
        else:
            require(pins["overlay_files"][rel] == digest,
                    f"overlay source differs from pins: {rel}")
        source_hashes[rel] = digest

    artifact_rel = "logs/artifact-sha256.txt"
    artifact_log = parse_sha_lines_text(
        _runtime_text(lane, artifact_rel), "runtime artifact log")
    artifact_names = [
        "guest-tasks-payload.elf", "guest-tasks-image.elf",
        "guest-guard-payload.elf", "guest-guard-image.elf",
    ]
    expected_artifacts = {
        name: pins["overlay_files"]["guest/artifacts/" + name] for name in artifact_names
    }
    expected_artifact_log = dict(expected_artifacts)
    expected_artifact_log["boot-emit"] = RUNTIME_STRICT_BOOT_EMIT
    require(artifact_log == expected_artifact_log,
            "runtime artifact log differs from overlay artifacts/strict emitter")
    require(prov["guest_payloads"]["hashes"] == expected_artifacts,
            "runtime provenance guest artifact hashes differ from overlay artifacts")
    require(stack["input"]["sha256"] == expected_artifacts["guest-tasks-payload.elf"],
            "runtime stack payload hash differs from overlay guest payload")
    recorded_log = parse_sha_lines_text(
        text_safe(overlay, "guest/evidence/logs/artifact-sha256.txt",
                  label="recorded overlay artifact log"), "recorded overlay artifact log")
    require(recorded_log == {
        **expected_artifacts, "boot-emit": RECORDED_OVERLAY_BOOT_EMIT},
        "recorded overlay artifact log mismatch (must retain relaxed emitter hash)")
    require(recorded_log["boot-emit"] != artifact_log["boot-emit"],
            "recorded relaxed emitter hash must differ from strict runtime emitter")

    return {
        "startup_tail": {
            "decoder_tests_match_runtime": True,
            "fixed_x86_decode_tests_sha256": FIXED_DECODER_TESTS,
            "pre_fix_x86_decode_tests_sha256": PRE_FIX_DECODER_TESTS,
            "startup_tail_instructions": 3,
            "patches": {name: info["sha256"] for name, info in patches.items()},
            "runtime_passing_test_log_sha256": RUNTIME_DECODER_PASS_LOG_SHA,
            "passing_test_summary": RUNTIME_PASSING_SUMMARY,
        },
        "emitter": {
            "sources_match_runtime": True,
            "sources": {name: digest for name, (_, digest) in overlay_sources.items()},
            "runtime_strict_boot_emit_sha256": RUNTIME_STRICT_BOOT_EMIT,
            "recorded_overlay_relaxed_boot_emit_sha256": RECORDED_OVERLAY_BOOT_EMIT,
            "old_relaxed_handle_rejected": True,
        },
        "guest_sources": {
            "match_runtime_input_log": True,
            "count": len(source_hashes),
            "runtime_input_log_sha256": RUNTIME_INPUT_LOG_SHA,
            "hashes": source_hashes,
        },
        "guest_artifacts": {
            "match_runtime_artifact_log": True,
            "geometry_match": True,
            "scans_match": True,
            "hashes": expected_artifacts,
            "runtime_strict_boot_emit_sha256": RUNTIME_STRICT_BOOT_EMIT,
            "recorded_overlay_relaxed_boot_emit_sha256": RECORDED_OVERLAY_BOOT_EMIT,
        },
    }


def verify_stack_unknown(result: dict, payload_sha256: str) -> dict:
    expected = EXPECTED["static_stack_unknown"]
    require(result.get("schema") == 1, "stack result schema mismatch")
    require(result.get("tool") == "stackcheck", "stack result tool mismatch")
    require(result.get("status") == expected["status"],
            f"stack status must remain UNKNOWN, got {result.get('status')!r}")
    require(result.get("reason") == expected["reason"],
            "stack UNKNOWN reason stale/mismatch")
    require(result.get("full_stack_safety_pass", False) is False,
            "dishonest PASS: stack safety must remain UNKNOWN")
    require(result.get("input", {}).get("sha256") == payload_sha256,
            "stackcheck input payload sha mismatch")
    analysis = result.get("analysis", {})
    bounds = result.get("bounds", {})
    for key, field in (
        ("known_allocation_lower_bound_bytes", "max_stack_allocation_bytes"),
        ("max_stack_memory_reference_bytes", "max_stack_memory_reference_bytes"),
        ("unknown_reachable_count", "unknown_reachable_count"),
        ("available_bytes", "available_stack_bytes"),
        ("headroom_bytes", "headroom_bytes"),
    ):
        require(analysis.get(field) == expected[key],
                f"stack static bound {key} stale/mismatch: {analysis.get(field)!r}")
    require(bounds.get("available_bytes") == expected["available_bytes"],
            "stack layout available bytes mismatch")
    require(bounds.get("headroom_bytes") == expected["headroom_bytes"],
            "stack layout headroom mismatch")
    require(bounds.get("fits_mapped_stack") is True,
            "stack known bound does not fit mapped stack")
    return {
        "tool": "stackcheck",
        "status": result["status"],
        "reason": result["reason"],
        "full_stack_safety_pass": False,
        "known_allocation_lower_bound_bytes": analysis["max_stack_allocation_bytes"],
        "max_stack_memory_reference_bytes": analysis["max_stack_memory_reference_bytes"],
        "unknown_reachable_count": analysis["unknown_reachable_count"],
        "available_bytes": analysis["available_stack_bytes"],
        "headroom_bytes": analysis["headroom_bytes"],
        "runtime_canary_resolves_static_unknown": False,
    }


def run_exit_status(rc: int, expected: int, label: str):
    if rc < 0:
        raise ReleaseError(f"{label} terminated by signal {-rc} (refused)")
    if rc > 128:
        raise ReleaseError(f"{label} exit {rc} indicates signal-style status (refused)")
    require(rc == expected, f"{label} exited {rc}, expected {expected}")


def build_stage(root: Path, lane: Path, pins: dict) -> dict:
    root = Path(root).resolve()
    lane = Path(lane).resolve()
    stage = lane / "stage"
    require(stage == safe_path(lane, "stage", label="stage path"), "unsafe stage path")
    require(lane.is_relative_to(root), "lane must be under root")
    if stage.exists():
        require(stage.resolve().is_relative_to(lane.resolve()), "stage escape refused")
        shutil.rmtree(stage)
    stage.mkdir(mode=0o700)
    workspace = stage / "workspace"
    workspace.mkdir(mode=0o700)
    overlay = overlay_dir(lane)

    staged = {}
    for rel in PUBLISHED_FILES:
        data = read_safe(root, rel, label="published input")
        require(sha256_bytes(data) == pins["published_files"][rel],
                f"published input changed during staging: {rel}")
        dst = safe_path(workspace, rel, label="staged published path")
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(data)
        staged[rel] = sha256_bytes(data)

    for rel in OVERLAY_FILES:
        data = read_safe(overlay, rel, label="overlay input")
        require(sha256_bytes(data) == pins["overlay_files"][rel],
                f"overlay input changed during staging: {rel}")
        dst = safe_path(workspace, "overlay/" + rel, label="staged overlay path")
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(data)
        staged["overlay/" + rel] = sha256_bytes(data)

    for rel in OVERLAY_FILES:
        if rel in INSTALL_MAP:
            dst = safe_path(workspace, INSTALL_MAP[rel], label="installed overlay path")
            data = read_safe(overlay, rel, label="overlay input")
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(data)
            staged[INSTALL_MAP[rel]] = sha256_bytes(data)

    manifest_lines = [f"{staged[rel]}  {rel}" for rel in sorted(staged)]
    (stage / "MANIFEST.sha256").write_text("\n".join(manifest_lines) + "\n")
    info = {
        "schema": 1,
        "type": "task_guest_v1_stage",
        "scope": "portable opt-in host-static scheduler/IPC overlay staging; no build/QEMU",
        "root_mirror": "workspace",
        "published_inputs": {r: pins["published_files"][r] for r in PUBLISHED_FILES},
        "overlay_inputs": {r: pins["overlay_files"][r] for r in OVERLAY_FILES},
        "staged_files": {r: staged[r] for r in sorted(staged)},
        "installed_overlay": dict(INSTALL_MAP),
        "manifest_sha256": sha256(stage / "MANIFEST.sha256"),
        "strict_sources": validate_strict_sources(overlay),
    }
    (stage / "stage.json").write_text(json.dumps(info, indent=2, sort_keys=True) + "\n")
    return info


def verify_stage(root: Path, lane: Path, pins: dict) -> dict:
    root = Path(root).resolve()
    lane = Path(lane).resolve()
    stage = lane / "stage"
    require(stage.is_dir(), "stage directory missing")
    files = list_tree_files(stage, label="stage")
    require("stage.json" in files and "MANIFEST.sha256" in files,
            "stage metadata missing")
    info = load_json(safe_path(stage, "stage.json", label="stage metadata"))
    require(info.get("schema") == 1 and info.get("type") == "task_guest_v1_stage",
            "stage schema/type mismatch")
    require(info.get("manifest_sha256") == sha256(safe_path(stage, "MANIFEST.sha256",
                                                           label="stage manifest")),
            "stage manifest hash mismatch")
    expected_staged = {}
    for rel in PUBLISHED_FILES:
        expected_staged[rel] = pins["published_files"][rel]
    for rel in OVERLAY_FILES:
        expected_staged["overlay/" + rel] = pins["overlay_files"][rel]
    for rel in OVERLAY_FILES:
        if rel in INSTALL_MAP:
            expected_staged[INSTALL_MAP[rel]] = pins["overlay_files"][rel]
    require(info.get("staged_files") == expected_staged,
            "stage metadata staged-file set/hashes differ from pins")
    require(info.get("published_inputs") == {r: pins["published_files"][r] for r in PUBLISHED_FILES},
            "stage published-input metadata mismatch")
    require(info.get("overlay_inputs") == {r: pins["overlay_files"][r] for r in OVERLAY_FILES},
            "stage overlay-input metadata mismatch")
    require(info.get("installed_overlay") == INSTALL_MAP,
            "stage installed-overlay metadata mismatch")
    require(expected_staged.get("toolchain/boot_emit/main.blood")
            == pins["overlay_files"]["toolchain/boot_emit/main.blood"],
            "staged emitter main not from explicit overlay")
    for rel, digest in expected_staged.items():
        actual = sha256(safe_path(stage / "workspace", rel, label="staged file"))
        require(actual == digest, f"staged file stale/tampered: {rel}")
    actual_files = set(files) - {"stage.json", "MANIFEST.sha256"}
    expected_files = {"workspace/" + rel for rel in expected_staged}
    require(actual_files == expected_files, "stage has missing/extra/tampered files")
    manifest = parse_sha_lines_text(
        text_safe(stage, "MANIFEST.sha256", label="stage manifest"))
    require(manifest == expected_staged, "stage MANIFEST.sha256 mismatch")
    # Published mirror files must still equal pins except where overlay replaced them.
    for rel in PUBLISHED_FILES:
        want = pins["published_files"][rel]
        if rel in info.get("installed_overlay", {}):
            want = pins["overlay_files"][info["installed_overlay"][rel]]
        actual = sha256(safe_path(stage / "workspace", rel, label="staged published mirror"))
        require(actual == want, f"staged published mirror mismatch: {rel}")
    strict = validate_strict_sources(stage / "workspace/overlay")
    require(strict == info.get("strict_sources"), "stage strict-source summary mismatch")
    return {
        "entries": len(expected_staged),
        "manifest_sha256": info["manifest_sha256"],
        "strict_sources": strict,
    }
