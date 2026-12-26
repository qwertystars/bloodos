"""Blood payload smoke-test adapter (separate from fixture, serial readiness and OS claims).

This mode boots the **actual Blood-emitted multiboot ELF32 image** with QEMU
`-kernel` and observes the exact `isa-debug-exit` exit code on port 0x501.
Positive contract: compiled Blood `main` returns 42 -> QEMU exits
`(42 << 1) | 1 = 85`. Pinned artifacts come from checked-in `boot/out/` and are
never overwritten. Negative controls are rebuilt in an isolated scratch copy of
existing `boot/` + `toolchain/boot_emit` sources with an isolated Blood cache
(mode 0700) so the shared preserved cache is not touched:

* alternate Blood payload returning 41 -> exact exit 83
* emitter `--skip-call` -> exact exit 1
* emitter rejects non-ELF input -> exact exit 1 and no output
* raw ELF64 payload passed to QEMU -> QEMU rejects with exact exit 1 and the
  expected diagnostic (not 85)
* timeout classification (QEMU `-S`, expected timeout) and failure
  classification (wrong expected exit, tampered hash pin) are checked separately.

This is NOT the evaluation boot-sector fixture, NOT serial-readiness evidence,
and NOT an OS/kernel/userland boot claim. No serial output is read or claimed.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import signal
import stat
import struct
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import FRAMEWORK_NAME, FRAMEWORK_VERSION, RESULT_SCHEMA_VERSION
from . import x86_code_purity
from .publicize import publicize_evidence_dir
from .qemu_boot import QEMU_BINARY, _qemu_version
from .sandbox import build_command, effective_sandbox_mode, sandbox_availability
from .util import (
    EvalError,
    SafetyViolation,
    TempToolingRegistry,
    approved_scratch_base,
    canonical_json,
    resolve_workspace_paths,
    workspace_env,
    is_inside,
    is_under_approved_temp,
    remove_tree,
    sanitized_env,
    sha256_bytes,
    sha256_file,
    sha256_json,
    summarize_text,
    utc_now,
    write_json,
)

BLOOD_SMOKE_VERSION = 1
BLOOD_SMOKE_KIND = "blood_payload_smoke_evidence"
BLOOD_SMOKE_EVIDENCE_SCOPE = "blood-payload-smoke-not-os"

# Pinned from verification/boot/REPORT.md and checked-in boot/out/SHA256SUMS.
EXPECTED_BLOOD_IMAGE_SHA256 = "7d0b929708452763a9633f75fe48029721627c29780ed18889991143b698453c"
EXPECTED_BLOOD_PAYLOAD_SHA256 = "56c97a2eaeb48b2d3e894275c538a9907d215165ef52a03d75ed7e532c8a18ea"
# Pinned host emitter artifact from verification/boot/REPORT.md (rebuilt host boot-emit hash).
LEGACY_V1_EMITTER_SHA256 = "9e3aaf5af047274deddb9ac234374c2e94f2c7213648048774a967b6b8b61105"
EXPECTED_POSITIVE_EXIT = 85          # (42 << 1) | 1
EXPECTED_NEGATIVE_41_EXIT = 83       # (41 << 1) | 1
EXPECTED_SKIP_CALL_EXIT = 1          # value 0 -> (0 << 1) | 1
EXPECTED_EMITTER_INVALID_EXIT = 1
EXPECTED_RAW_ELF64_REJECT_EXIT = 1
EXPECTED_RAW_ELF64_STDERR = "Error loading uncompressed kernel without PVH ELF Note"
ISA_DEBUG_EXIT_IOSIZE = "0x04"
ISA_DEBUG_EXIT_PORT = "0x501"

# v2 freestanding boot milestone pins (boot/expected-sha256sums / boot/out).
V2_BOOT_IMAGE_SHA256 = "809ddf3f7e2dc13acb41e4512986f200c2268050e7662275bcabab2345994340"
V2_KERNEL_PAYLOAD_SHA256 = "fa6144fd4a1ea88d5c0f8ccfc8e589a21ccce31b76d389273c83f5d0dc04dc5a"
V2_EXPECTED_SHA256SUMS_SHA256 = "101e3b3b046b09c5eaaf6e1911b891bf732d42b42c9c14657efba507c57844f6"
V2_BOOT_TEST_SH_SHA256 = "d927192713d1bf6e3f256141415802a8bce38f25ced438003eafed782c296dbd"
V2_MEMORY_SOURCE_SHA256 = "8ec4dc1f604be66ed940e603aa453ed261751b9b42adafbef9d2ed28fc96e125"
V2_PATCH_SHA256 = "c2db3cd77746466da1dc0cbc3ac61bc13a0b77f99e3a80c8f4c6eb1a73c3e8e0"
V2_SOURCE_TARBALL_SHA256 = "18d244b5a0ae0c4ce81bee1432f41c2b8928bfb10f2713931ef7b0a049e77178"
V2_SEED_ARCHIVE_SHA256 = "22bc7b4896607dfc0d69dab91db54416b94367b81646e77d12054f682866ec9a"
V2_SEED_COMPILER_SHA256 = "94a976eface5c6d2aa6e47ecc67791e0efbd041c6cc01b56c430428855e3d654"
V2_COMPILER_SHA256 = "5b1a8e55c8954fa9ff90a10a3bd6ab758d785235d8f31c34a4ea1b9e2cc98749"
V2_STD_STORE_SHA256 = "d61d7221ffbdcd7d137019899f48aa71cc6eff8559faaeb5b0adb3a71d9216dc"
V2_PROVISIONED_KEY = "c2db3cd77746466d-18d244b5a0ae0c4c"
V2_PROVISION_SCRIPT_EVIDENCE_SHA256 = "899e469592d2f2765794480f9f37fe8f06829635b87a8375a21447ec0c61b3d1"
V2_EXPECTED_POSITIVE_EXIT = 85
V2_EXPECTED_NEGATIVE_41_EXIT = 83
V2_EXPECTED_OVERFLOW_EXIT = 3
V2_EXPECTED_SKIP_CALL_EXIT = 1
V2_EXPECTED_HANG_TIMEOUT = 124
V2_EXPECTED_RAW_ELF64_EXIT = 1
V2_CURRENT_SOURCE_EVIDENCE_SCOPE = "current-source-v2-integration-check-not-historical-artifact-proof"
V2_CURRENT_SOURCE_KIND = "blood_current_source_v2_check"
V2_EXPECTED_QEMU_PATTERNS = [
    ("positive_memory_64M", r"^PASS positive memory-handoff QEMU boot \(-m 64M\) \(exit 85\)$", 85),
    ("positive_memory_96M", r"^PASS positive memory-handoff QEMU boot \(-m 96M\) \(exit 85\)$", 85),
    ("positive_memory_128M", r"^PASS positive memory-handoff QEMU boot \(-m 128M\) \(exit 85\)$", 85),
    ("negative_blood_41", r"^PASS negative Blood payload QEMU boot \(exit 83\)$", 83),
    ("overflow_trap", r"^PASS overflow trap IDT handler QEMU boot \(integer_overflow=1 -> exit 3\) \(exit 3\)$", 3),
    ("skip_call", r"^PASS skip-call control QEMU boot \(exit 1\)$", 1),
    ("hang_timeout", r"^PASS emitter --hang control is bounded by timeout \(exit 124\)$", 124),
    ("raw_elf64_reject", r"^PASS QEMU rejects raw ELF64 payload \(exit 1\)$", 1),
]

V2_ARCHIVE_ROOT_REL = "boot/evidence/v2-source"
V2_ARCHIVE_MANIFEST_SHA256 = "bc5ec93e59e546adcf2ea72ace4c3cf00b262ef98757e2a07dfc8436468f642e"

# v3 tracked-source pins (current tracked v3 candidate; v2 stays archived).
V3_BOOT_IMAGE_SHA256 = "bd5be4d7888dc06d13a9ee994e9e6b7d8874f5bdc48e47e38d82fcaf73190988"
V3_KERNEL_PAYLOAD_SHA256 = "67550f54014bd9b912189f5d5e02e71f7fc4b770f88b7f0af40bbd8917ba99a6"
V3_EXPECTED_SHA256SUMS_SHA256 = "321f39c9804e4aa9f41e1f9ce32a5cfac2c793468242b38b2f8d936f58355790"
V3_BOOT_TEST_SH_SHA256 = "70dcd9f53b467179e51875d44bc136769932f2a6c51dd41d316bbdec67bf6f6e"
V3_MEMORY_SOURCE_SHA256 = "8ec4dc1f604be66ed940e603aa453ed261751b9b42adafbef9d2ed28fc96e125"
V3_PATCH_SHA256 = "c2db3cd77746466da1dc0cbc3ac61bc13a0b77f99e3a80c8f4c6eb1a73c3e8e0"
V3_PROVISION_SCRIPT_SHA256 = "899e469592d2f2765794480f9f37fe8f06829635b87a8375a21447ec0c61b3d1"
V3_TRACKED_SOURCE_CLOSURE_SHA256 = "e7ba82c1daf2abffce2e0919d3ffc535c023033926035abc2673bcd81069e1b4"
V3_EXPECTED_CHECK_COUNT = 88
V3_EARLY_MAP_CASE_COUNT = 15
V3_EXPECTED_POSITIVE_EXIT = 85
V3_EXPECTED_NEGATIVE_41_EXIT = 83
V3_EXPECTED_OVERFLOW_EXIT = 3
V3_EXPECTED_SKIP_CALL_EXIT = 1
V3_EXPECTED_HANG_TIMEOUT = 124
V3_EXPECTED_RAW_ELF64_EXIT = 1
V3_EXPECTED_HOST_NEGATIVE_EXIT = 41
V3_EXPECTED_SIGNAL_NUMBER = 15
V3_CURRENT_SOURCE_EVIDENCE_SCOPE = "current-source-v3-tracked-integration-check-not-os-or-v2-proof"
V3_CURRENT_SOURCE_KIND = "blood_current_source_v3_check"
V3_EXPECTED_QEMU_PATTERNS = [
    ("positive_memory_64M", r"^PASS positive memory-handoff QEMU boot \(-m 64M\) \(exit 85\)$", 85),
    ("positive_memory_96M", r"^PASS positive memory-handoff QEMU boot \(-m 96M\) \(exit 85\)$", 85),
    ("positive_memory_128M", r"^PASS positive memory-handoff QEMU boot \(-m 128M\) \(exit 85\)$", 85),
    ("negative_blood_41", r"^PASS negative Blood payload QEMU boot \(exit 83\)$", 83),
    ("overflow_trap", r"^PASS overflow trap IDT handler QEMU boot \(integer_overflow=1 -> exit 3\) \(exit 3\)$", 3),
    ("skip_call", r"^PASS skip-call control QEMU boot \(exit 1\)$", 1),
    ("hang_timeout", r"^PASS emitter --hang control bounded timeout \(timeout\)$", "timeout"),
    ("raw_elf64_reject", r"^PASS QEMU rejects raw ELF64 payload \(exit 1\)$", 1),
]
V3_REQUIRED_BOOT_TEST_MARKERS = [
    ("qemu_version_pinned", r"^PASS QEMU version pinned \(QEMU emulator version 10\.2\.1"),
    ("provisioned_toolchain", r"^PASS provisioned patched freestanding compiler and std-store$"),
    ("hardening_fixtures_static", r"^PASS hardening fixtures static validation$"),
    ("early_map_offline_reference", r"^PASS early-map offline synthetic reference cases \(fixed maps/bytes; not booted guest\)$"),
    ("qemu_status_regression", r"^PASS QEMU subprocess status regression \(exit/signal/timeout distinct\)$"),
    ("memory_mirror_pin", r"^PASS guest memory\.blood matches pinned component source \(exit 8ec4dc1f604be66ed940e603aa453ed261751b9b42adafbef9d2ed28fc96e125\)$"),
    ("memory_mirror_byte_identical", r"^PASS guest memory\.blood is byte-identical to components/memory/memory\.blood$"),
    ("guest_payload_purity", r"^PASS guest payloads are ELF64 static with no syscall opcodes; overflow trap stub present$"),
    ("host_negative_positive_exit", r"^PASS host Linux standalone negative control return \(exit 41\)$"),
    ("static_wx_fixture_check", r"^PASS static full-W\^X/page-table/GDT-TSS-IDT/handoff fixture check$"),
    ("generated_probe_payloads", r"^PASS generated fixed hardening probe payloads$"),
    ("raw_elf64_diagnostic", r"^PASS raw ELF64 rejection diagnostic matches QEMU loader$"),
    ("image_structure_bytecopy", r"^PASS image multiboot header/checksum, PT_LOAD alignment and payload byte-copy verified$"),
    ("image_elf32", r"^PASS image is ELF32$"),
    ("artifact_hashes_v3", r"^PASS artifact hashes match pinned boot/expected-sha256sums\.v3$"),
    ("published_artifacts_v3", r"^PASS published boot/out/v3/boot-image\.elf, kernel-payload\.elf and SHA256SUMS$"),
]
V3_EXPECTED_PROBE_EXITS = {
    "FAULT-DF": 147,
    "FAULT-EXC-GUARD": 135,
    "FAULT-GP": 145,
    "FAULT-NP": 141,
    "FAULT-PF-EXEC": 133,
    "FAULT-PF-NOTPRESENT": 129,
    "FAULT-PF-WRITE": 131,
    "FAULT-RESERVED-PTE": 137,
    "FAULT-STACK-OVERFLOW": 135,
    "FAULT-UD-UNEXPECTED": 255,
    "WX-ALLOWED-SMOKE": 97,
    "WX-BITMAP-EXEC": 133,
    "WX-BOOT-WRITE": 131,
    "WX-EXCSTACK-EXEC": 133,
    "WX-GDT-EXEC": 133,
    "WX-GUARD-EXC-READ": 135,
    "WX-GUARD-NORMAL-READ": 135,
    "WX-HANDOFF-EXEC": 133,
    "WX-HIGH-DATA-EXEC": 133,
    "WX-IDT-EXEC": 133,
    "WX-IDT-WRITE": 131,
    "WX-LOW-EXEC": 133,
    "WX-LOW-WRITE": 131,
    "WX-PAYLOAD-HOLE-READ": 129,
    "WX-PT-EXEC": 133,
    "WX-RODATA-EXEC": 133,
    "WX-RODATA-WRITE": 131,
    "WX-STACK-EXEC": 133,
    "WX-STACK-WRITE": 97,
    "WX-TEXT-WRITE": 131,
}

LAYOUT_CANDIDATES = [
    ("primary", "boot/out/boot-image.elf"),
    ("legacy-v1", "boot/out/legacy-v1/boot-image.elf"),
]
DEFAULT_TOOLCHAIN_ROOT = Path(__file__).resolve().parents[2] / ".bloodos" / "toolchains" / "bloodos-toolchain"


def _resolve_toolchain_root_for(eval_dir: Path, explicit: Optional[Path] = None) -> Path:
    if explicit is not None:
        env = os.environ.copy()
        env["BLOODOS_TOOLCHAIN"] = str(Path(explicit).resolve())
        return resolve_workspace_paths(evaluation_dir=eval_dir, env=env, create=False)["toolchain_root"]
    return resolve_workspace_paths(evaluation_dir=eval_dir, create=False)["toolchain_root"]


def _v2_copied_boot_test_paths(scratch_root: Path | str) -> Dict[str, Path]:
    """Path contract for the isolated copied checkout run by copied boot/test.sh."""
    root = Path(scratch_root).resolve()
    if root.name == ".bloodos":
        raise SafetyViolation("copied boot/test.sh root must be its checkout root, not .bloodos")
    return {
        "workspace_checkout_root": root,
        "boot_work": root / ".bloodos" / "tmp" / "boot-work",
    }


def _v2_copied_boot_test_env(
    *,
    scratch_root: Path | str,
    toolchain: Path | str,
    patched_toolchain_base: Path | str,
    stage_home: Path | str,
    stage_tmp: Path | str,
) -> Dict[str, str]:
    paths = _v2_copied_boot_test_paths(scratch_root)
    return {
        "PATH": os.environ.get("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"),
        "HOME": str(stage_home),
        "TMPDIR": str(stage_tmp),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PYTHONDONTWRITEBYTECODE": "1",
        "BLOODOS_WORKSPACE_ROOT": str(paths["workspace_checkout_root"]),
        "BLOODOS_TOOLCHAIN": str(toolchain),
        "BLOODOS_PATCHED_TOOLCHAIN": str(patched_toolchain_base),
        "BLOODOS_BOOT_WORK": str(paths["boot_work"]),
        "BLOODOS_BOOT_KEEP_WORK": "1",
        "BLOOD_JOBS": "1",
        "BLOOD_THREADS": "1",
    }

BOUNDS = {
    "min_timeout_s": 0.2,
    "max_timeout_s": 30.0,
    "min_memory_mb": 16,
    "max_memory_mb": 256,
    "min_build_timeout_s": 10.0,
    "max_build_timeout_s": 180.0,
    "default_timeout_s": 8.0,
    "default_memory_mb": 64,
    "default_build_timeout_s": 90.0,
}


def _sha(path: Path) -> Optional[str]:
    return sha256_file(path) if path.is_file() else None


def parse_elf_structure(image_bytes: bytes, *, expected_class: int, expected_machine: int, expected_entry: Optional[int] = None) -> Dict[str, Any]:
    """Minimal ELF structure summary (no external readelf dependency)."""
    out: Dict[str, Any] = {"size": len(image_bytes), "valid_header": False, "issues": []}
    if len(image_bytes) < 52:
        out["issues"].append("shorter_than_ELF_header")
        return out
    ei_class = image_bytes[4]
    ei_data = image_bytes[5]
    e_type, e_machine, _e_version = struct.unpack_from("<HHI", image_bytes, 16)
    if ei_class == 2:
        if len(image_bytes) < 64:
            out["issues"].append("shorter_than_ELF64_header")
            return out
        e_entry = struct.unpack_from("<Q", image_bytes, 24)[0]
        e_phoff = struct.unpack_from("<Q", image_bytes, 32)[0]
        e_phentsize, e_phnum = struct.unpack_from("<HH", image_bytes, 54)
    else:
        e_entry = struct.unpack_from("<I", image_bytes, 24)[0]
        e_phoff = struct.unpack_from("<I", image_bytes, 28)[0]
        e_phentsize, e_phnum = struct.unpack_from("<HH", image_bytes, 42)
    out.update(
        {
            "ei_class": ei_class,
            "ei_data": ei_data,
            "e_type": e_type,
            "e_machine": e_machine,
            "e_entry": e_entry,
            "e_phoff": e_phoff,
            "e_phentsize": e_phentsize,
            "e_phnum": e_phnum,
        }
    )
    if ei_class != expected_class:
        out["issues"].append(f"elf_class_{ei_class}_expected_{expected_class}")
    if ei_data != 1:
        out["issues"].append("not_little_endian")
    if e_type != 2:
        out["issues"].append(f"e_type_{e_type}_expected_ET_EXEC")
    if e_machine != expected_machine:
        out["issues"].append(f"e_machine_{e_machine}_expected_{expected_machine}")
    if expected_entry is not None and e_entry != expected_entry:
        out["issues"].append(f"entry_{hex(e_entry)}_expected_{hex(expected_entry)}")
    ph_types: List[int] = []
    if e_phnum > 64 or e_phoff + e_phentsize * e_phnum > len(image_bytes):
        out["issues"].append("program_headers_out_of_range")
    else:
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            if e_phentsize < 4:
                break
            p_type = struct.unpack_from("<I", image_bytes, off)[0]
            ph_types.append(p_type)
            if p_type in (2, 3):  # PT_DYNAMIC, PT_INTERP
                out["issues"].append(f"forbidden_phdr_type_{p_type}")
    out["program_header_types"] = ph_types
    out["has_dynamic_or_interp"] = any(t in (2, 3) for t in ph_types)
    out["valid_header"] = len(out["issues"]) == 0
    return out


def parse_blood_multiboot_structure(image_bytes: bytes) -> Dict[str, Any]:
    summary = parse_elf_structure(image_bytes, expected_class=1, expected_machine=3, expected_entry=0x100010)
    mb_at = image_bytes.find(struct.pack("<I", 0x1BADB002))
    summary["multiboot_header_offset"] = mb_at if mb_at >= 0 else None
    summary["multiboot_header_within_8k"] = bool(0 <= mb_at < 8192)
    if mb_at >= 0 and mb_at + 12 <= len(image_bytes):
        magic, flags, checksum = struct.unpack_from("<III", image_bytes, mb_at)
        total = (magic + flags + checksum) & 0xFFFFFFFF
        summary["multiboot_magic"] = hex(magic)
        summary["multiboot_flags"] = flags
        summary["multiboot_checksum"] = hex(checksum)
        summary["multiboot_checksum_zero_mod_2_32"] = total == 0
        if total != 0:
            summary["issues"].append("multiboot_checksum_nonzero")
        if flags not in (0, 2):
            summary["issues"].append(f"multiboot_flags_{flags}_expected_0_or_2")
        elif flags == 2 and checksum != 0xE4524FFC:
            summary["issues"].append(f"multiboot_flags2_checksum_{hex(checksum)}_expected_0xe4524ffc")
    else:
        summary["multiboot_header_within_8k"] = False
        summary["issues"].append("multiboot_header_missing")
    lowered = image_bytes.lower()
    summary["foreign_libc_strings_present"] = any(s in lowered for s in [b"libc.so", b"ld-linux", b"glibc"])
    if summary["foreign_libc_strings_present"]:
        summary["issues"].append("foreign_libc_strings_present")
    summary["valid_header"] = len(summary["issues"]) == 0
    return summary


def parse_blood_payload_structure(payload_bytes: bytes, *, expected_entry: int = 0x401000) -> Dict[str, Any]:
    summary = parse_elf_structure(payload_bytes, expected_class=2, expected_machine=62, expected_entry=expected_entry)
    lowered = payload_bytes.lower()
    summary["foreign_libc_strings_present"] = any(s in lowered for s in [b"libc.so", b"ld-linux", b"glibc"])
    if summary["foreign_libc_strings_present"]:
        summary["issues"].append("foreign_libc_strings_present")
    summary["valid_header"] = len(summary["issues"]) == 0
    return summary


def classify_qemu_exit(
    *,
    observed_exit: Optional[int],
    timed_out: bool,
    expected_exit: Optional[int],
    expect_timeout: bool = False,
    stderr_text: str = "",
    expected_stderr_substring: Optional[str] = None,
) -> Dict[str, Any]:
    """Separate timeout from exit-code failure classification (pure helper)."""
    if expect_timeout:
        if timed_out:
            return {"status": "timeout", "failure_reason": None, "timeout_expected": True, "exit_matches_expected": None}
        return {"status": "failure", "failure_reason": "exited_despite_expected_timeout", "timeout_expected": True, "exit_matches_expected": None}
    if timed_out:
        return {"status": "timeout", "failure_reason": "timeout_before_exit", "timeout_expected": False, "exit_matches_expected": False}
    if observed_exit is None:
        return {"status": "failure", "failure_reason": "no_exit_code_observed", "timeout_expected": False, "exit_matches_expected": False}
    if expected_exit is None:
        return {"status": "pass", "failure_reason": None, "timeout_expected": False, "exit_matches_expected": None}
    if observed_exit != expected_exit:
        reason = "signal_or_negative_exit" if observed_exit < 0 else "exit_code_mismatch"
        return {"status": "failure", "failure_reason": reason, "timeout_expected": False, "exit_matches_expected": False}
    if expected_stderr_substring is not None and expected_stderr_substring not in stderr_text:
        return {"status": "failure", "failure_reason": "stderr_substring_mismatch", "timeout_expected": False, "exit_matches_expected": True}
    return {"status": "pass", "failure_reason": None, "timeout_expected": False, "exit_matches_expected": True}


def _make_smoke_preexec(timeout_s: float, *, fsize_mb: int = 32, as_mb: int = 2048, nofile: int = 256):
    cpu_int = max(1, int(timeout_s) + 2)

    def _limits() -> None:
        import resource

        try:
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        except (OSError, ValueError):
            pass
        for lim, vals in [
            (resource.RLIMIT_CPU, (cpu_int, cpu_int + 1)),
            (resource.RLIMIT_FSIZE, (fsize_mb * 1024 * 1024, fsize_mb * 1024 * 1024)),
            (resource.RLIMIT_NOFILE, (nofile, nofile)),
            (resource.RLIMIT_AS, (as_mb * 1024 * 1024, as_mb * 1024 * 1024)),
        ]:
            try:
                resource.setrlimit(lim, vals)
            except (OSError, ValueError):
                pass

    return _limits


def _run_bounded_qemu(
    *,
    case_id: str,
    image_path: Path,
    work_root: Path,
    timeout_s: float,
    memory_mb: int,
    accel: str,
    stopped: bool = False,
    captures_dir: Path,
) -> Dict[str, Any]:
    """Stage image into a disposable workdir and run sandboxed bounded QEMU."""
    case_root = work_root / "cases" / case_id
    workdir = case_root / "work"
    workdir.mkdir(parents=True)
    staged = workdir / "boot-image.elf"
    shutil.copyfile(image_path, staged)
    int_argv = [
        QEMU_BINARY,
        "-accel", accel,
        "-machine", "pc",
        "-cpu", "qemu64",
        "-m", f"{memory_mb}M",
        "-smp", "1",
        "-nodefaults",
        "-display", "none",
        "-vga", "none",
        "-monitor", "none",
        "-nic", "none",
        "-no-reboot",
        "-serial", "none",
        "-device", f"isa-debug-exit,iobase={ISA_DEBUG_EXIT_PORT},iosize={ISA_DEBUG_EXIT_IOSIZE}",
    ]
    if stopped:
        int_argv.append("-S")
    int_argv.extend(["-kernel", "/tmp/work/boot-image.elf"])
    sandbox_mode = effective_sandbox_mode("auto")
    launch_argv, manifest = build_command(mode=sandbox_mode, workdir=workdir, argv=int_argv, read_only_binds=None)
    env = sanitized_env(home="/tmp/work/home" if sandbox_mode == "bwrap" else str(workdir), tmpdir="/tmp" if sandbox_mode == "bwrap" else str(workdir))
    stdout_path = captures_dir / f"{case_id}.stdout.log"
    stderr_path = captures_dir / f"{case_id}.stderr.log"
    start = time.monotonic()
    start_utc = utc_now()
    timed_out = False
    status_wait = None
    rusage = None
    with open(stdout_path, "wb") as fo, open(stderr_path, "wb") as fe:
        proc = subprocess.Popen(
            launch_argv,
            cwd=str(Path("/") if sandbox_mode == "bwrap" else workdir),
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=fo,
            stderr=fe,
            start_new_session=True,
            preexec_fn=_make_smoke_preexec(timeout_s),
        )
        deadline = start + timeout_s
        while True:
            try:
                pid, st, ru = os.wait4(proc.pid, os.WNOHANG)
            except ChildProcessError:
                pid, st, ru = proc.pid, None, None
            if pid:
                status_wait = st
                rusage = ru
                break
            now = time.monotonic()
            if now >= deadline:
                timed_out = True
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    try:
                        proc.kill()
                    except ProcessLookupError:
                        pass
                grace = time.monotonic() + 1.0
                while time.monotonic() < grace:
                    try:
                        pid2, st2, ru2 = os.wait4(proc.pid, os.WNOHANG)
                    except ChildProcessError:
                        pid2, st2, ru2 = proc.pid, None, None
                    if pid2:
                        status_wait = st2
                        rusage = ru2
                        break
                    time.sleep(0.01)
                break
            time.sleep(0.01)
        if status_wait is not None:
            rc = os.waitstatus_to_exitcode(status_wait)
        else:
            rc = None
        proc.returncode = rc if rc is not None else -9
        proc._child_created = False
    wall = time.monotonic() - start
    stdout_text = stdout_path.read_text(encoding="utf-8", errors="replace") if stdout_path.exists() else ""
    stderr_text = stderr_path.read_text(encoding="utf-8", errors="replace") if stderr_path.exists() else ""
    return {
        "qemu_argv_sandbox": int_argv,
        "qemu_argv_launch": launch_argv,
        "sandbox_mode": sandbox_mode,
        "mount_policy": manifest.get("mount_policy"),
        "mount_manifest": manifest.get("mounts"),
        "expected_exit_port": ISA_DEBUG_EXIT_PORT,
        "isa_debug_exit_device": f"isa-debug-exit,iobase={ISA_DEBUG_EXIT_PORT},iosize={ISA_DEBUG_EXIT_IOSIZE}",
        "started_utc": start_utc,
        "wall_s": round(wall, 6),
        "timed_out": timed_out,
        "observed_exit": rc,
        "rusage": {
            "user_s": round(rusage.ru_utime, 6) if rusage else None,
            "sys_s": round(rusage.ru_stime, 6) if rusage else None,
            "maxrss_kb": rusage.ru_maxrss if rusage else None,
        },
        "stdout_text": stdout_text,
        "stderr_text": stderr_text,
        "stdout_artifact_source": str(stdout_path),
        "stderr_artifact_source": str(stderr_path),
        "sandbox_facts": {
            "network": "-nic none",
            "nodefaults": True,
            "serial": "none (no serial readiness measured)",
            "guest_memory_mb": memory_mb,
            "guest_vcpus": 1,
            "guest_cpu": "qemu64",
            "accel": accel,
            "timeout_s": timeout_s,
            "rlimits": {"cpu_s": max(1, int(timeout_s) + 2), "fsize_mb": 32, "as_mb": 2048, "nofile": 256, "core": 0},
            "host_shares": [],
            "stopped_flag": stopped,
        },
    }


def _run_build_command(argv: List[str], *, cwd: Path, env: Dict[str, str], timeout_s: float, log_path: Path) -> Dict[str, Any]:
    start = time.monotonic()
    timed_out = False
    proc = subprocess.Popen(
        argv,
        cwd=str(cwd),
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    try:
        out, err = proc.communicate(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            try:
                proc.kill()
            except ProcessLookupError:
                pass
        out, err = proc.communicate(timeout=2.0)
    except BaseException:
        # Signal/interrupt-safe: never orphan an in-flight build/test child group.
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            try:
                proc.kill()
            except ProcessLookupError:
                pass
        raise
    text = (out or b"").decode("utf-8", errors="replace")
    log_path.write_text(text, encoding="utf-8")
    return {
        "argv": argv,
        "cwd": str(cwd),
        "returncode": proc.returncode,
        "timed_out": timed_out,
        "wall_s": round(time.monotonic() - start, 6),
        "output_preview": summarize_text(text, 1000),
        "log_source": str(log_path),
    }


def _classify_process_status(returncode: Optional[int], *, expected_exit: int, timed_out: bool) -> Dict[str, Any]:
    """Signal-safe classification: negative return codes are signals, never QEMU exits."""
    if timed_out:
        return {"status": "timeout", "classified_positive_exit": None, "signal_number": None, "pass": False, "failure_reason": "process_timeout"}
    if returncode is None:
        return {"status": "unknown", "classified_positive_exit": None, "signal_number": None, "pass": False, "failure_reason": "process_exit_unknown"}
    if returncode < 0:
        return {
            "status": "signaled",
            "classified_positive_exit": None,
            "signal_number": -returncode,
            "pass": False,
            "failure_reason": f"process_terminated_by_signal:{-returncode}",
        }
    ok = returncode == expected_exit
    return {
        "status": "pass" if ok else "failure",
        "classified_positive_exit": returncode,
        "signal_number": None,
        "pass": ok,
        "failure_reason": None if ok else "positive_exit_code_mismatch",
    }


def _run_process_control(
    argv: List[str],
    *,
    cwd: Path,
    env: Dict[str, str],
    timeout_s: float,
    expected_exit: int,
) -> Dict[str, Any]:
    start = time.monotonic()
    timed_out = False
    proc = subprocess.Popen(
        argv,
        cwd=str(cwd),
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    try:
        out, _err = proc.communicate(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            try:
                proc.kill()
            except ProcessLookupError:
                pass
        out, _err = proc.communicate(timeout=2.0)
    except BaseException:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            try:
                proc.kill()
            except ProcessLookupError:
                pass
        raise
    text = (out or b"").decode("utf-8", errors="replace")
    classification = _classify_process_status(proc.returncode, expected_exit=expected_exit, timed_out=timed_out)
    return {
        "argv": list(argv),
        "returncode": proc.returncode,
        "timed_out": timed_out,
        "wall_s": round(time.monotonic() - start, 6),
        "output_preview": summarize_text(text, 400),
        "expected_exit": expected_exit,
        **classification,
    }


def _copy_artifact(src: Path, artifacts_dir: Path, name: str, role: str) -> Dict[str, Any]:
    dest = artifacts_dir / name
    shutil.copyfile(src, dest)
    return {"path": f"artifacts/{name}", "sha256": sha256_file(dest), "bytes": dest.stat().st_size, "role": role}


def _resolve_blood_image_layout(repo_root: Path) -> Dict[str, Any]:
    variants = []
    for label, rel in LAYOUT_CANDIDATES:
        p = repo_root / rel
        variants.append(
            {
                "layout": label,
                "path": rel,
                "exists": p.is_file(),
                "sha256": _sha(p),
                "sha256_matches_pin": bool(p.is_file() and _sha(p) == EXPECTED_BLOOD_IMAGE_SHA256),
            }
        )
    primary = next(v for v in variants if v["layout"] == "primary")
    legacy = next(v for v in variants if v["layout"] == "legacy-v1")
    mismatches = []
    if primary["exists"] and not primary["sha256_matches_pin"]:
        mismatches.append("primary_image_hash_differs_from_pin")
    if legacy["exists"] and not legacy["sha256_matches_pin"]:
        mismatches.append("legacy_image_hash_differs_from_pin")
    if primary["exists"] and legacy["exists"] and primary["sha256"] != legacy["sha256"]:
        mismatches.append("primary_and_legacy_byte_differ")
    return {"variants": variants, "mismatches": mismatches, "primary_and_legacy_identical": bool(primary["exists"] and legacy["exists"] and primary["sha256"] == legacy["sha256"])}


def _run_smoke_case(
    *,
    case_id: str,
    description: str,
    image_path: Path,
    expected_exit: Optional[int],
    expected_hash: Optional[str],
    expect_timeout: bool = False,
    expected_stderr_substring: Optional[str] = None,
    timeout_s: float,
    memory_mb: int,
    accel: str,
    stopped: bool = False,
    work_root: Path,
    captures_dir: Path,
    artifacts_dir: Path,
) -> Dict[str, Any]:
    observed_hash = sha256_file(image_path) if image_path.is_file() else None
    base: Dict[str, Any] = {
        "case_id": case_id,
        "description": description,
        "image_source_name": image_path.name,
        "image_sha256": observed_hash,
        "expected_hash_pin": expected_hash,
        "hash_pin_matches": bool(expected_hash is not None and observed_hash == expected_hash) if expected_hash is not None else None,
        "expected_exit": expected_exit,
        "expected_timeout": expect_timeout,
        "expected_stderr_substring": expected_stderr_substring,
        "qemu_launched": False,
        "observed_exit": None,
        "exit_matches_expected": None,
        "timed_out": False,
        "wall_s": None,
        "rusage": None,
        "stdout_preview": "",
        "stderr_preview": "",
        "stderr_matches_expected": None,
    }
    if expected_hash is not None and observed_hash != expected_hash:
        base.update(
            {
                "status": "failure",
                "failure_reason": "hash_pin_mismatch",
                "qemu_launched": False,
                "hash_pin_matches": False,
            }
        )
        return base
    if not image_path.is_file():
        base.update({"status": "failure", "failure_reason": "image_missing", "qemu_launched": False})
        return base
    run = _run_bounded_qemu(
        case_id=case_id,
        image_path=image_path,
        work_root=work_root,
        timeout_s=timeout_s,
        memory_mb=memory_mb,
        accel=accel,
        stopped=stopped,
        captures_dir=captures_dir,
    )
    cls = classify_qemu_exit(
        observed_exit=run["observed_exit"],
        timed_out=run["timed_out"],
        expected_exit=expected_exit,
        expect_timeout=expect_timeout,
        stderr_text=run["stderr_text"],
        expected_stderr_substring=expected_stderr_substring,
    )
    stderr_matches = None
    if expected_stderr_substring is not None:
        stderr_matches = expected_stderr_substring in run["stderr_text"]
    stdout_art = _copy_artifact(Path(run["stdout_artifact_source"]), artifacts_dir, f"{case_id}.stdout.log", f"{case_id}_qemu_stdout")
    stderr_art = _copy_artifact(Path(run["stderr_artifact_source"]), artifacts_dir, f"{case_id}.stderr.log", f"{case_id}_qemu_stderr")
    base.update(
        {
            "status": cls["status"],
            "failure_reason": cls["failure_reason"],
            "qemu_launched": True,
            "observed_exit": run["observed_exit"],
            "exit_matches_expected": cls["exit_matches_expected"],
            "timed_out": run["timed_out"],
            "wall_s": run["wall_s"],
            "rusage": run["rusage"],
            "stdout_preview": summarize_text(run["stdout_text"], 500),
            "stderr_preview": summarize_text(run["stderr_text"], 800),
            "stderr_matches_expected": stderr_matches,
            "artifact_hashes": [stdout_art, stderr_art],
            "sandbox": {
                "mode": run["sandbox_mode"],
                "mount_policy": run["mount_policy"],
                "mount_manifest": run["mount_manifest"],
            },
            "qemu": {
                "argv_sandbox": run["qemu_argv_sandbox"],
                "expected_exit_port": run["expected_exit_port"],
                "isa_debug_exit_device": run["isa_debug_exit_device"],
                "serial": "none",
                "sandbox_facts": run["sandbox_facts"],
            },
            "started_utc": run["started_utc"],
        }
    )
    return base


def _build_isolated_controls(
    *,
    repo_root: Path,
    work_root: Path,
    artifacts_dir: Path,
    toolchain_root: Path,
    build_timeout_s: float,
) -> Dict[str, Any]:
    rebuild_root = work_root / "rebuild"
    rebuild_root.mkdir(parents=True)
    cache_dir = rebuild_root / "cache"
    cache_dir.mkdir(mode=0o700)
    os.chmod(cache_dir, 0o700)
    home_dir = rebuild_root / "home"
    home_dir.mkdir()
    tmp_dir = rebuild_root / "tmp"
    tmp_dir.mkdir()
    src_root = rebuild_root / "src"
    for rel in ["boot/kernel", "boot/tests/negative", "toolchain/boot_emit"]:
        src_src = repo_root / rel
        if not src_src.is_dir():
            raise EvalError(f"source directory missing for isolated Blood rebuild: {rel}")
        dest = src_root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(src_src, dest)
    blood = Path(os.environ.get("BLOOD") or (toolchain_root / "v0.0.23" / "blood"))
    boot_test_script = repo_root / "boot/test.sh"
    script_text = boot_test_script.read_text(encoding="utf-8", errors="replace") if boot_test_script.is_file() else ""
    emitter_text = (repo_root / "toolchain/boot_emit/main.blood").read_text(encoding="utf-8", errors="replace")
    standalone_values = sorted(set(re.findall(r"BLOOD_DEV_STANDALONE=([A-Za-z0-9_]+)", script_text)))
    payload_build_mode = standalone_values[0] if standalone_values else "1"
    result: Dict[str, Any] = {
        "performed": True,
        "scope": "isolated_scratch_host_build_not_sandboxed",
        "isolated_cache_used": True,
        "cache_mode": oct(stat.S_IMODE(cache_dir.stat().st_mode)),
        "shared_cache_untouched_by_env": True,
        "toolchain_root": str(toolchain_root),
        "blood_path": str(blood),
        "blood_available": blood.is_file() and os.access(blood, os.X_OK),
        "blood_sha256": _sha(blood),
        "boot_test_sh_path": "boot/test.sh",
        "boot_test_sh_sha256": _sha(boot_test_script),
        "boot_test_sh_standalone_values": standalone_values,
        "payload_build_standalone_mode": payload_build_mode,
        "source_hashes": {
            rel: _sha(repo_root / rel)
            for rel in [
                "boot/kernel/main.blood",
                "boot/kernel/package.blood",
                "boot/tests/negative/main.blood",
                "boot/tests/negative/package.blood",
                "toolchain/boot_emit/main.blood",
                "toolchain/boot_emit/package.blood",
                "boot/test.sh",
            ]
        },
        "commands": [],
        "build_status": "failure",
        "failure_reason": None,
        "version_match": False,
        "version_mismatch_notes": [],
        "emitter_rebuild": {
            "current_source_build_status": "not_run",
            "current_source_emit_probe_status": "not_run",
            "current_source_emitter_matches_pin": False,
            "emitter_selected": None,
            "emitter_selected_sha256": None,
            "fallback_pinned_legacy_emitter_used": False,
        },
        "emitter_negative_controls": [],
        "artifacts": [],
        "deterministic_positive_emit": False,
        "rebuild_root": str(rebuild_root),
    }
    if not result["blood_available"]:
        result["failure_reason"] = "blood_compiler_missing"
        return result
    if "BLOOD_DEV_STANDALONE=freestanding" in emitter_text and standalone_values and standalone_values[0] == "1":
        result["version_mismatch_notes"].append(
            "toolchain/boot_emit/main.blood now references BLOOD_DEV_STANDALONE=freestanding while boot/test.sh still sets BLOOD_DEV_STANDALONE=1"
        )
    temp_deps_llvm = toolchain_root / "temp-deps" / "root" / "usr" / "lib" / "llvm-21" / "bin"
    path_parts = []
    if temp_deps_llvm.is_dir():
        path_parts.append(str(temp_deps_llvm))
    path_parts.append("/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
    base_env = {
        "PATH": ":".join(path_parts),
        "HOME": str(home_dir),
        "TMPDIR": str(tmp_dir),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "BLOODOS_TOOLCHAIN": str(toolchain_root),
        "BLOODOS_WORKSPACE_ROOT": workspace_env(evaluation_dir=repo_root / "evaluation")["BLOODOS_WORKSPACE_ROOT"],
        "BLOOD": str(blood),
        "BLOOD_CACHE_DIR": str(cache_dir),
    }
    logs_dir = rebuild_root / "logs"
    logs_dir.mkdir()
    captured_logs: List[Tuple[str, Path, str]] = []

    def bcmd(label: str, argv: List[str], cwd: Path, *, payload_backend_mode: Optional[str] = None) -> Dict[str, Any]:
        env = dict(base_env)
        if payload_backend_mode is not None:
            env["BLOOD_DEV_BACKEND"] = "x64"
            env["BLOOD_DEV_STANDALONE"] = payload_backend_mode
        log_path = logs_dir / f"{label}.log"
        res = _run_build_command(argv, cwd=cwd, env=env, timeout_s=build_timeout_s, log_path=log_path)
        res["label"] = label
        res["env_payload_backend_mode"] = payload_backend_mode
        res["env_keys"] = sorted(env.keys())
        result["commands"].append(res)
        captured_logs.append((label, log_path, "isolated_rebuild_log"))
        return res

    def persist_logs() -> None:
        existing = {a.get("path") for a in result.get("artifacts", [])}
        for label, log_path, role in captured_logs:
            if log_path.exists():
                name = f"rebuild-{label}.log"
                if f"artifacts/{name}" not in existing:
                    result["artifacts"].append(_copy_artifact(log_path, artifacts_dir, name, role))

    kernel_dir = src_root / "boot/kernel"
    negative_dir = src_root / "boot/tests/negative"
    emitter_dir = src_root / "toolchain/boot_emit"
    work = rebuild_root / "work"
    work.mkdir()
    checks = [
        ("blood_check_kernel", [str(blood), "check", "."], kernel_dir, None),
        ("build_kernel_payload", [str(blood), "build", "--dev", "boot.kernel.main", "-o", str(work / "kernel-payload.elf")], kernel_dir, payload_build_mode),
        ("blood_check_negative", [str(blood), "check", "."], negative_dir, None),
        ("build_negative_payload", [str(blood), "build", "--dev", "boot.negative.main", "-o", str(work / "negative-payload.elf")], negative_dir, payload_build_mode),
    ]
    for label, argv, cwd, backend_mode in checks:
        res = bcmd(label, argv, cwd, payload_backend_mode=backend_mode)
        if res["timed_out"] or res["returncode"] != 0:
            result["failure_reason"] = f"build_command_failed:{label}:rc={res['returncode']}:timeout={res['timed_out']}"
            persist_logs()
            return result
    for p in [work / "kernel-payload.elf", work / "negative-payload.elf"]:
        if not p.is_file():
            result["failure_reason"] = f"build_output_missing:{p.name}"
            persist_logs()
            return result

    payload = work / "kernel-payload.elf"
    neg_payload = work / "negative-payload.elf"
    positive_image = work / "boot-image.elf"
    positive_image_2 = work / "boot-image-2.elf"
    negative_image = work / "negative-image.elf"
    skip_image = work / "skip-image.elf"
    current_emitter = work / "boot-emit-current"

    # 1) Try isolated rebuild of the current emitter source, per existing source contract.
    current_emitter_ok = False
    ce_check = bcmd("blood_check_emitter_current", [str(blood), "check", "."], emitter_dir)
    if ce_check["timed_out"] or ce_check["returncode"] != 0:
        result["emitter_rebuild"]["current_source_build_status"] = "check_failed"
    else:
        ce_build = bcmd("build_boot_emit_current", [str(blood), "build", "--dev", "boot.emit.main", "-o", str(current_emitter)], emitter_dir)
        if ce_build["timed_out"] or ce_build["returncode"] != 0 or not current_emitter.is_file():
            result["emitter_rebuild"]["current_source_build_status"] = "build_failed"
        else:
            os.chmod(current_emitter, 0o700)
            result["emitter_rebuild"]["current_source_build_status"] = "built"
            probe_out = work / "probe-current-image.elf"
            if probe_out.exists():
                probe_out.unlink()
            probe = bcmd("emit_positive_current_source_probe", [str(current_emitter), str(payload), str(probe_out)], emitter_dir)
            if probe["timed_out"]:
                result["emitter_rebuild"]["current_source_emit_probe_status"] = "timeout"
            elif probe["returncode"] != 0 or not probe_out.is_file():
                result["emitter_rebuild"]["current_source_emit_probe_status"] = f"failed_rc_{probe['returncode']}"
                reason_line = (probe.get("output_preview") or "").strip().splitlines()
                if reason_line:
                    result["version_mismatch_notes"].append(
                        f"isolated current-source emitter cannot emit the legacy-era payload built from current boot/kernel ({reason_line[-1]})"
                    )
            else:
                result["emitter_rebuild"]["current_source_emit_probe_status"] = "emitted"
                probe_sha = sha256_file(probe_out)
                result["emitter_rebuild"]["current_source_emitter_sha256"] = _sha(current_emitter)
                result["emitter_rebuild"]["current_source_emitted_positive_sha256"] = probe_sha
                result["emitter_rebuild"]["current_source_emitter_matches_pin"] = probe_sha == EXPECTED_BLOOD_IMAGE_SHA256
                if probe_sha != EXPECTED_BLOOD_IMAGE_SHA256:
                    result["version_mismatch_notes"].append(
                        f"isolated current-source emitter produced positive image {probe_sha} != checked-in pin {EXPECTED_BLOOD_IMAGE_SHA256}"
                    )
                current_emitter_ok = True
    emitter_selected: Optional[Path] = None
    if current_emitter_ok:
        emitter_selected = current_emitter
        result["emitter_rebuild"]["emitter_selected"] = "current_source_rebuild"
        result["emitter_rebuild"]["emitter_selected_sha256"] = _sha(current_emitter)
    else:
        # 2) Fallback: pinned prebuilt legacy-v1 emitter verified by verification/boot/REPORT.md.
        fallback = toolchain_root / "boot-emit"
        fallback_sha = _sha(fallback)
        if fallback.is_file() and os.access(fallback, os.X_OK) and fallback_sha == LEGACY_V1_EMITTER_SHA256:
            emitter_selected = fallback
            result["emitter_rebuild"]["emitter_selected"] = "pinned_prebuilt_legacy_v1_fallback"
            result["emitter_rebuild"]["emitter_selected_sha256"] = fallback_sha
            result["emitter_rebuild"]["fallback_pinned_legacy_emitter_used"] = True
            result["version_mismatch_notes"].append(
                "pinned prebuilt legacy-v1 emitter artifact used for negative controls because isolated current-source emitter rebuild/emit did not match legacy payload contract (emitter sha256 matches verification/boot/REPORT.md)"
            )
        else:
            result["version_mismatch_notes"].append(
                "isolated current-source emitter rebuild/emit failed and pinned legacy prebuilt emitter fallback is unavailable or hash-mismatched"
            )
            result["failure_reason"] = "emitter_source_and_pinned_fallback_unavailable"
            persist_logs()
            return result

    assert emitter_selected is not None
    emitter_ok = True
    emit_cmds = [
        ("emit_positive", [str(emitter_selected), str(payload), str(positive_image)]),
        ("emit_positive_again", [str(emitter_selected), str(payload), str(positive_image_2)]),
        ("emit_negative", [str(emitter_selected), str(neg_payload), str(negative_image)]),
        ("emit_skip_call", [str(emitter_selected), str(payload), str(skip_image), "--skip-call"]),
    ]
    for label, argv in emit_cmds:
        res = bcmd(label, argv, emitter_dir)
        if res["timed_out"] or res["returncode"] != 0:
            emitter_ok = False
            result["failure_reason"] = f"emitter_command_failed:{label}:rc={res['returncode']}:timeout={res['timed_out']}"
            break
    if emitter_ok:
        result["deterministic_positive_emit"] = positive_image.is_file() and positive_image_2.is_file() and positive_image.read_bytes() == positive_image_2.read_bytes()
        if not result["deterministic_positive_emit"]:
            result["failure_reason"] = "positive_emit_not_deterministic"
            emitter_ok = False
    # Emitter malformed-input controls with the selected emitter: exact exit 1, no output.
    bad_short = work / "bad-short.bin"
    bad_short.write_text("not an elf\n", encoding="utf-8")
    bad_long = work / "bad-long.bin"
    bad_long.write_bytes(b"not an elf " + b"x" * 128 + b"\n")
    for label, inp in [("emitter_invalid_short", bad_short), ("emitter_invalid_long_nonelf", bad_long)]:
        out_path = work / f"{label}-out.elf"
        if out_path.exists():
            out_path.unlink()
        res = bcmd(label, [str(emitter_selected), str(inp), str(out_path)], emitter_dir)
        created = out_path.exists()
        if res["timed_out"]:
            status, reason = "timeout", "emitter_timeout"
        elif res["returncode"] != EXPECTED_EMITTER_INVALID_EXIT:
            status, reason = "failure", "exit_code_mismatch"
        elif created:
            status, reason = "failure", "output_created_for_invalid_input"
        else:
            status, reason = "pass", None
        result["emitter_negative_controls"].append(
            {
                "case_id": label,
                "description": "selected emitter rejects non-ELF input with exact exit 1 and creates no output",
                "input_bytes": inp.stat().st_size,
                "expected_exit": EXPECTED_EMITTER_INVALID_EXIT,
                "observed_exit": res["returncode"],
                "exit_matches_expected": res["returncode"] == EXPECTED_EMITTER_INVALID_EXIT and not res["timed_out"],
                "output_created": created,
                "timed_out": res["timed_out"],
                "status": status,
                "failure_reason": reason,
                "wall_s": res["wall_s"],
                "output_preview": res["output_preview"],
            }
        )
    if emitter_ok:
        rebuilt_payload_sha = sha256_file(payload)
        rebuilt_image_sha = sha256_file(positive_image)
        rebuilt_neg_sha = sha256_file(negative_image)
        rebuilt_skip_sha = sha256_file(skip_image)
        result.update(
            {
                "rebuilt_kernel_payload_sha256": rebuilt_payload_sha,
                "rebuilt_boot_image_sha256": rebuilt_image_sha,
                "rebuilt_negative_image_sha256": rebuilt_neg_sha,
                "rebuilt_skip_call_image_sha256": rebuilt_skip_sha,
                "rebuild_positive_image_matches_pin": rebuilt_image_sha == EXPECTED_BLOOD_IMAGE_SHA256,
                "rebuild_positive_payload_matches_pin": rebuilt_payload_sha == EXPECTED_BLOOD_PAYLOAD_SHA256,
                "emitter_sha256": _sha(emitter_selected),
                "emitter_selected_path_recorded": str(emitter_selected),
                "emitter_bytes": emitter_selected.stat().st_size,
            }
        )
        if rebuilt_image_sha != EXPECTED_BLOOD_IMAGE_SHA256:
            result["version_mismatch_notes"].append(
                f"rebuilt boot-image.elf hash {rebuilt_image_sha} differs from checked-in pin {EXPECTED_BLOOD_IMAGE_SHA256}"
            )
        if rebuilt_payload_sha != EXPECTED_BLOOD_PAYLOAD_SHA256:
            result["version_mismatch_notes"].append(
                f"rebuilt kernel-payload.elf hash {rebuilt_payload_sha} differs from checked-in pin {EXPECTED_BLOOD_PAYLOAD_SHA256}"
            )
        result["version_match"] = bool(
            rebuilt_image_sha == EXPECTED_BLOOD_IMAGE_SHA256
            and rebuilt_payload_sha == EXPECTED_BLOOD_PAYLOAD_SHA256
            and result["deterministic_positive_emit"]
        )
        result["artifacts"].extend(
            [
                _copy_artifact(payload, artifacts_dir, "rebuilt-kernel-payload.elf", "isolated_rebuild_kernel_payload"),
                _copy_artifact(positive_image, artifacts_dir, "rebuilt-boot-image.elf", "isolated_rebuild_boot_image"),
                _copy_artifact(negative_image, artifacts_dir, "rebuilt-negative-image.elf", "isolated_rebuild_negative_image"),
                _copy_artifact(skip_image, artifacts_dir, "rebuilt-skip-call-image.elf", "isolated_rebuild_skip_call_image"),
            ]
        )
        persist_logs()
        result["_control_work_images"] = {
            "positive_image": str(positive_image),
            "negative_image": str(negative_image),
            "skip_image": str(skip_image),
            "payload": str(payload),
            "artifact_positive_image": "artifacts/rebuilt-boot-image.elf",
            "artifact_negative_image": "artifacts/rebuilt-negative-image.elf",
            "artifact_skip_image": "artifacts/rebuilt-skip-call-image.elf",
            "artifact_payload": "artifacts/rebuilt-kernel-payload.elf",
        }
        emitter_neg_ok = all(e["status"] == "pass" for e in result["emitter_negative_controls"])
        if not emitter_neg_ok:
            result["build_status"] = "failure"
            result["failure_reason"] = "emitter_negative_control_failed"
        else:
            result["build_status"] = "pass" if result["version_match"] else "failure"
            if not result["version_match"]:
                result["failure_reason"] = "version_mismatch_rebuilt_vs_pinned"
    else:
        result["build_status"] = "failure"
        persist_logs()
    if result["build_status"] == "failure" and result["failure_reason"] is None:
        result["failure_reason"] = "emitter_negative_control_failed"
    return result

def run_blood_smoke(
    *,
    eval_dir: Path,
    out_dir: Path,
    image_path: Optional[Path] = None,
    payload_path: Optional[Path] = None,
    expected_image_sha256: Optional[str] = None,
    expected_payload_sha256: Optional[str] = None,
    expected_positive_exit: int = EXPECTED_POSITIVE_EXIT,
    timeout_s: float = BOUNDS["default_timeout_s"],
    memory_mb: int = BOUNDS["default_memory_mb"],
    accel: str = "tcg",
    controls: bool = True,
    toolchain_root: Optional[Path] = None,
    build_timeout_s: float = BOUNDS["default_build_timeout_s"],
) -> Dict[str, Any]:
    repo_root = eval_dir.resolve().parent
    if not (is_inside(out_dir, eval_dir) or is_under_approved_temp(out_dir)):
        raise SafetyViolation(f"blood smoke output must stay inside evaluation/ or approved scratch: {out_dir}")
    if out_dir.exists():
        raise SafetyViolation(f"blood smoke output directory already exists: {out_dir}")
    if timeout_s < BOUNDS["min_timeout_s"] or timeout_s > BOUNDS["max_timeout_s"]:
        raise EvalError(f"timeout_s must be within [{BOUNDS['min_timeout_s']}, {BOUNDS['max_timeout_s']}]")
    if memory_mb < BOUNDS["min_memory_mb"] or memory_mb > BOUNDS["max_memory_mb"]:
        raise EvalError(f"memory_mb must be within [{BOUNDS['min_memory_mb']}, {BOUNDS['max_memory_mb']}]")
    if accel != "tcg":
        raise EvalError("blood payload smoke adapter currently supports accel=tcg only")
    if build_timeout_s < BOUNDS["min_build_timeout_s"] or build_timeout_s > BOUNDS["max_build_timeout_s"]:
        raise EvalError(f"build_timeout_s must be within [{BOUNDS['min_build_timeout_s']}, {BOUNDS['max_build_timeout_s']}]")
    expected_image_sha = expected_image_sha256 or EXPECTED_BLOOD_IMAGE_SHA256
    expected_payload_sha = expected_payload_sha256 or EXPECTED_BLOOD_PAYLOAD_SHA256
    pin_source = "cli_explicit" if (expected_image_sha256 or expected_payload_sha256) else "evaluation_pinned_constants"
    qemu_version = _qemu_version()
    if not qemu_version:
        raise EvalError(f"{QEMU_BINARY} is not available on PATH")
    layout = _resolve_blood_image_layout(repo_root)
    if image_path is None:
        primary = repo_root / "boot/out/boot-image.elf"
        legacy = repo_root / "boot/out/legacy-v1/boot-image.elf"
        if primary.is_file():
            resolved_image = primary
            resolved_layout = "boot/out"
        elif legacy.is_file():
            resolved_image = legacy
            resolved_layout = "boot/out/legacy-v1 (fallback because primary missing)"
        else:
            raise EvalError("checked-in Blood boot image not found in boot/out or boot/out/legacy-v1")
    else:
        resolved_image = image_path
        resolved_layout = "explicit_path"
    if payload_path is None:
        sibling = resolved_image.parent / "kernel-payload.elf"
        resolved_payload = sibling if sibling.is_file() else None
    else:
        resolved_payload = payload_path
    observed_image_sha = sha256_file(resolved_image) if resolved_image.is_file() else None
    observed_payload_sha = sha256_file(resolved_payload) if resolved_payload and resolved_payload.is_file() else None
    image_pin_matches = bool(observed_image_sha == expected_image_sha)
    payload_pin_required = resolved_payload is not None
    payload_pin_matches = bool(observed_payload_sha == expected_payload_sha) if payload_pin_required else None
    pin_checks = {
        "pin_source": pin_source,
        "expected_image_sha256": expected_image_sha,
        "observed_image_sha256": observed_image_sha,
        "image_pin_matches": image_pin_matches,
        "expected_payload_sha256": expected_payload_sha,
        "observed_payload_sha256": observed_payload_sha,
        "payload_pin_required": payload_pin_required,
        "payload_pin_matches": payload_pin_matches,
        "both_pins_match": bool(image_pin_matches and (payload_pin_matches is not False)),
    }

    out_dir.mkdir(parents=True, exist_ok=False)
    artifacts_dir = out_dir / "artifacts"
    artifacts_dir.mkdir()
    run_id = f"blood-smoke-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}-{secrets.token_hex(3)}"
    work_root = (approved_scratch_base() / run_id).resolve()
    if not is_under_approved_temp(work_root):
        raise SafetyViolation(f"blood smoke work root outside approved scratch: {work_root}")
    work_root.mkdir(parents=True, exist_ok=False)
    registry = TempToolingRegistry(evaluation_dir=eval_dir, work_root=work_root)
    registry.register(work_root, kind="blood_smoke_work_root", note=run_id)
    captures_dir = work_root / "captures"
    captures_dir.mkdir()
    cleanup_summary: Dict[str, Any] = {}
    try:
        # Persist hash-pinned checked-in input artifacts (copies, not modifications).
        input_artifacts: List[Dict[str, Any]] = []
        if resolved_image.is_file():
            input_artifacts.append(_copy_artifact(resolved_image, artifacts_dir, "input-boot-image.elf", "pinned_blood_boot_image"))
        if resolved_payload and resolved_payload.is_file():
            input_artifacts.append(_copy_artifact(resolved_payload, artifacts_dir, "input-kernel-payload.elf", "pinned_blood_kernel_payload"))
        image_structure = parse_blood_multiboot_structure(resolved_image.read_bytes()) if resolved_image.is_file() else {"valid_header": False, "issues": ["image_missing"]}
        payload_structure = parse_blood_payload_structure(resolved_payload.read_bytes()) if resolved_payload and resolved_payload.is_file() else {"valid_header": False, "issues": ["payload_missing"]}

        pin_preflight_ok = bool(pin_checks["both_pins_match"])
        if pin_preflight_ok:
            positive_case = _run_smoke_case(
                case_id="positive_blood_payload",
                description="Actual Blood-emitted multiboot ELF32 booted with QEMU -kernel; compiled Blood main returns 42 -> exact exit 85",
                image_path=resolved_image,
                expected_exit=expected_positive_exit,
                expected_hash=expected_image_sha,
                timeout_s=timeout_s,
                memory_mb=memory_mb,
                accel=accel,
                work_root=work_root,
                captures_dir=captures_dir,
                artifacts_dir=artifacts_dir,
            )
        else:
            positive_case = {
                "case_id": "positive_blood_payload",
                "description": "Actual Blood-emitted multiboot ELF32 booted with QEMU -kernel; compiled Blood main returns 42 -> exact exit 85",
                "image_source_name": resolved_image.name,
                "image_sha256": observed_image_sha,
                "expected_hash_pin": expected_image_sha,
                "hash_pin_matches": image_pin_matches,
                "expected_exit": expected_positive_exit,
                "expected_timeout": False,
                "expected_stderr_substring": None,
                "qemu_launched": False,
                "observed_exit": None,
                "exit_matches_expected": None,
                "timed_out": False,
                "wall_s": None,
                "rusage": None,
                "stdout_preview": "",
                "stderr_preview": "",
                "stderr_matches_expected": None,
                "status": "failure",
                "failure_reason": "hash_pin_mismatch_or_payload_pin_mismatch",
                "qemu_suppressed_by_pin": True,
                "artifact_hashes": [],
                "sandbox": {"mode": None, "mount_policy": None},
                "qemu": {"expected_exit_port": ISA_DEBUG_EXIT_PORT, "serial": "none"},
            }
        positive_required_ok = positive_case["status"] == "pass" and bool(pin_checks["both_pins_match"]) and bool(image_structure.get("valid_header")) and bool(payload_structure.get("valid_header"))

        rebuild: Optional[Dict[str, Any]] = None
        negative_controls: List[Dict[str, Any]] = []
        classification_controls: List[Dict[str, Any]] = []
        controls_executed = False
        if controls:
            controls_executed = True
            toolchain = _resolve_toolchain_root_for(eval_dir, toolchain_root)
            rebuild = _build_isolated_controls(
                repo_root=repo_root,
                work_root=work_root,
                artifacts_dir=artifacts_dir,
                toolchain_root=toolchain,
                build_timeout_s=build_timeout_s,
            )
            # Password/token-free build compiler version (best effort).
            blood_path = Path(rebuild.get("blood_path", ""))
            if rebuild.get("blood_available") and blood_path.is_file():
                try:
                    vproc = subprocess.run([str(blood_path), "--version"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=5, check=False, text=True)
                    rebuild["blood_version"] = (vproc.stdout or "").strip().splitlines()[:2]
                except (OSError, subprocess.SubprocessError):
                    rebuild["blood_version"] = None
            # Rebuild root is scratch; copy needed images to main work root before cleanup.
            control_images_dir = work_root / "control-images"
            control_images_dir.mkdir()
            control_work = dict(rebuild.get("_control_work_images") or {})
            rebuilt_sources: Dict[str, Path] = {}
            for key in ["positive_image", "negative_image", "skip_image", "payload"]:
                if key in control_work and Path(control_work[key]).is_file():
                    dest = control_images_dir / f"{key}.elf"
                    shutil.copyfile(control_work[key], dest)
                    rebuilt_sources[key] = dest
            # Cleanup isolated rebuild cache immediately (large scratch) and verify.
            rebuild_cleanup = registry.cleanup(work_root / "rebuild")
            rebuild["scratch_cleanup"] = {
                "path": rebuild_cleanup["path"],
                "removed": rebuild_cleanup["removed"],
                "error": rebuild_cleanup.get("error"),
            }
            rebuild.pop("_control_work_images", None)
            rebuild["emitter_negative_controls"] = rebuild.get("emitter_negative_controls", [])
            for ec in rebuild["emitter_negative_controls"]:
                ec["qemu_launched"] = False
            # QEMU negative controls from isolated rebuilt images.
            neg_artifacts = {a["role"]: a for a in rebuild.get("artifacts", [])}
            if rebuild.get("build_status") == "pass" and "negative_image" in rebuilt_sources:
                neg_case = _run_smoke_case(
                    case_id="negative_blood_payload_41",
                    description="Alternate compiled Blood payload returning 41 -> exact QEMU exit 83 (not 85)",
                    image_path=rebuilt_sources["negative_image"],
                    expected_exit=EXPECTED_NEGATIVE_41_EXIT,
                    expected_hash=rebuild.get("rebuilt_negative_image_sha256"),
                    timeout_s=timeout_s,
                    memory_mb=memory_mb,
                    accel=accel,
                    work_root=work_root,
                    captures_dir=captures_dir,
                    artifacts_dir=artifacts_dir,
                )
                neg_case["negative_control"] = True
                neg_case["exact_expected_exit"] = EXPECTED_NEGATIVE_41_EXIT
                negative_controls.append(neg_case)
                if "skip_image" in rebuilt_sources:
                    skip_case = _run_smoke_case(
                        case_id="skip_call_control",
                        description="Emitter --skip-call trampoline (no main call) -> exact QEMU exit 1 (value 0), not 85",
                        image_path=rebuilt_sources["skip_image"],
                        expected_exit=EXPECTED_SKIP_CALL_EXIT,
                        expected_hash=rebuild.get("rebuilt_skip_call_image_sha256"),
                        timeout_s=timeout_s,
                        memory_mb=memory_mb,
                        accel=accel,
                        work_root=work_root,
                        captures_dir=captures_dir,
                        artifacts_dir=artifacts_dir,
                    )
                    skip_case["negative_control"] = True
                    skip_case["exact_expected_exit"] = EXPECTED_SKIP_CALL_EXIT
                    negative_controls.append(skip_case)
                if "payload" in rebuilt_sources:
                    raw_case = _run_smoke_case(
                        case_id="raw_elf64_payload_rejected",
                        description="Raw ELF64 Blood payload passed directly to QEMU -kernel -> QEMU refuses with exact exit 1 and expected diagnostic (not 85)",
                        image_path=rebuilt_sources["payload"],
                        expected_exit=EXPECTED_RAW_ELF64_REJECT_EXIT,
                        expected_hash=None,
                        expected_stderr_substring=EXPECTED_RAW_ELF64_STDERR,
                        timeout_s=timeout_s,
                        memory_mb=memory_mb,
                        accel=accel,
                        work_root=work_root,
                        captures_dir=captures_dir,
                        artifacts_dir=artifacts_dir,
                    )
                    raw_case["negative_control"] = True
                    raw_case["exact_expected_exit"] = EXPECTED_RAW_ELF64_REJECT_EXIT
                    raw_case["stderr_expected_substring"] = EXPECTED_RAW_ELF64_STDERR
                    negative_controls.append(raw_case)
                # Classification controls.
                timeout_ctrl = _run_smoke_case(
                    case_id="classification_timeout_control",
                    description="QEMU started with -S (CPU stopped) must classify as timeout, not failure or pass",
                    image_path=resolved_image,
                    expected_exit=None,
                    expected_hash=None,
                    expect_timeout=True,
                    timeout_s=min(0.4, max(BOUNDS["min_timeout_s"], timeout_s)),
                    memory_mb=memory_mb,
                    accel=accel,
                    stopped=True,
                    work_root=work_root,
                    captures_dir=captures_dir,
                    artifacts_dir=artifacts_dir,
                )
                timeout_ctrl["classification_control"] = True
                timeout_ctrl["control_pass"] = timeout_ctrl["status"] == "timeout" and timeout_ctrl["timed_out"] is True
                timeout_ctrl["failure_reason"] = None if timeout_ctrl["control_pass"] else "timeout_classification_failed"
                classification_controls.append(timeout_ctrl)
                mismatch_ctrl = _run_smoke_case(
                    case_id="classification_exit_mismatch_control",
                    description="skip-call image observed exit 1 against expected 85 must classify as failure exit_code_mismatch",
                    image_path=rebuilt_sources["skip_image"],
                    expected_exit=EXPECTED_POSITIVE_EXIT,
                    expected_hash=None,
                    timeout_s=timeout_s,
                    memory_mb=memory_mb,
                    accel=accel,
                    work_root=work_root,
                    captures_dir=captures_dir,
                    artifacts_dir=artifacts_dir,
                )
                mismatch_ctrl["classification_control"] = True
                mismatch_ctrl["control_pass"] = mismatch_ctrl["status"] == "failure" and mismatch_ctrl["failure_reason"] == "exit_code_mismatch" and mismatch_ctrl["observed_exit"] == EXPECTED_SKIP_CALL_EXIT
                mismatch_ctrl["failure_reason"] = None if mismatch_ctrl["control_pass"] else f"failure_classification_failed:raw_{mismatch_ctrl.get('failure_reason')}"
                classification_controls.append(mismatch_ctrl)
            else:
                for neg in ["negative_blood_payload_41", "skip_call_control", "raw_elf64_payload_rejected"]:
                    negative_controls.append(
                        {"case_id": neg, "status": "failure", "failure_reason": "blocked_by_rebuild_failure", "negative_control": True, "qemu_launched": False}
                    )
            # Hash pin mismatch classification control (no QEMU launch).
            tampered_root = work_root / "tampered-pin-control"
            tampered_root.mkdir()
            tampered_image = tampered_root / "boot-image.elf"
            if resolved_image.is_file():
                data = bytearray(resolved_image.read_bytes())
                data[-1] = data[-1] ^ 0x01
                tampered_image.write_bytes(bytes(data))
                pin_ctrl = _run_smoke_case(
                    case_id="classification_hash_pin_mismatch_control",
                    description="Tampered image byte against pinned hash must classify as failure hash_pin_mismatch without QEMU launch",
                    image_path=tampered_image,
                    expected_exit=expected_positive_exit,
                    expected_hash=expected_image_sha,
                    timeout_s=timeout_s,
                    memory_mb=memory_mb,
                    accel=accel,
                    work_root=work_root,
                    captures_dir=captures_dir,
                    artifacts_dir=artifacts_dir,
                )
                pin_ctrl["classification_control"] = True
                pin_ctrl["control_pass"] = pin_ctrl["status"] == "failure" and pin_ctrl["failure_reason"] == "hash_pin_mismatch" and pin_ctrl["qemu_launched"] is False
                pin_ctrl["failure_reason"] = None if pin_ctrl["control_pass"] else f"pin_mismatch_classification_failed:raw_{pin_ctrl.get('failure_reason')}"
                classification_controls.append(pin_ctrl)
        # Persist positive case artifact hashes, structure, and overall status.
        positive_required_timeout = positive_case.get("status") == "timeout"
        controls_ok = True
        if controls:
            assert rebuild is not None
            controls_ok = (
                rebuild.get("build_status") == "pass"
                and rebuild.get("version_match") is True
                and all(n.get("status") == "pass" for n in negative_controls)
                and all(e.get("status") == "pass" for e in rebuild.get("emitter_negative_controls", []))
                and all(c.get("control_pass") is True for c in classification_controls)
            )
        required_ok = bool(positive_required_ok and controls_ok)
        negative_timeouts = [n for n in negative_controls if n.get("status") == "timeout"]
        if required_ok:
            overall_status = "blood_smoke_pass"
            overall_failure_reason = None
        elif positive_required_timeout and not negative_timeouts:
            overall_status = "blood_smoke_timeout"
            overall_failure_reason = "positive_blood_payload_timeout"
        else:
            overall_status = "blood_smoke_failure"
            reasons = []
            if not pin_checks["both_pins_match"]:
                reasons.append("hash_pin_mismatch")
            if not image_structure.get("valid_header"):
                reasons.append("blood_boot_image_structure_invalid")
            if not payload_structure.get("valid_header"):
                reasons.append("blood_payload_structure_invalid")
            if positive_case.get("status") != "pass":
                reasons.append(f"positive_case:{positive_case.get('status')}:{positive_case.get('failure_reason')}")
            if controls:
                if rebuild and rebuild.get("build_status") != "pass":
                    reasons.append(f"rebuild:{rebuild.get('failure_reason')}")
                if rebuild and rebuild.get("version_match") is not True:
                    reasons.append("rebuild_version_mismatch")
                for n in negative_controls:
                    if n.get("status") != "pass":
                        reasons.append(f"negative:{n.get('case_id')}:{n.get('status')}:{n.get('failure_reason')}")
                for e in (rebuild.get("emitter_negative_controls", []) if rebuild else []):
                    if e.get("status") != "pass":
                        reasons.append(f"emitter_negative:{e.get('case_id')}:{e.get('status')}:{e.get('failure_reason')}")
                for c in classification_controls:
                    if c.get("control_pass") is not True:
                        reasons.append(f"classification:{c.get('case_id')}:{c.get('failure_reason')}")
            overall_failure_reason = ",".join(reasons) if reasons else "unknown_smoke_failure"

        version_mismatch_notes = list(layout.get("mismatches", []))
        if not image_pin_matches:
            version_mismatch_notes.append(f"checked-in image hash {observed_image_sha} != pinned {expected_image_sha}")
        if payload_pin_required and not payload_pin_matches:
            version_mismatch_notes.append(f"checked-in payload hash {observed_payload_sha} != pinned {expected_payload_sha}")
        if rebuild and rebuild.get("version_mismatch_notes"):
            version_mismatch_notes.extend(rebuild["version_mismatch_notes"])
        version_mismatch = {
            "present": bool(version_mismatch_notes),
            "notes": version_mismatch_notes,
            "layout": resolved_layout,
            "layout_variants": layout.get("variants"),
            "primary_and_legacy_identical": layout.get("primary_and_legacy_identical"),
            "checked_in_image_matches_pin": image_pin_matches,
            "checked_in_payload_matches_pin": payload_pin_matches,
            "rebuild_matches_pin": rebuild.get("version_match") if rebuild else None,
            "documented_requirement": "Any layout/pin/source rebuild hash mismatch must be documented and prevents pass until pins/artifacts are reconciled.",
        }
        # Also copy positive QEMU log artifacts already done. Gather artifact list from dir.
        artifact_files = []
        for p in sorted(artifacts_dir.iterdir()):
            if p.is_file():
                artifact_files.append({"path": f"artifacts/{p.name}", "sha256": sha256_file(p), "bytes": p.stat().st_size})
        # Cleanup main scratch and snapshot removal ledger.
        cleanup_work = registry.cleanup(work_root)
        try:
            work_root.parent.rmdir()
        except OSError:
            pass
        ledger = registry.snapshot()
        ledger["work_root_cleanup"] = cleanup_work
        if not cleanup_work.get("removed", False):
            ledger["all_removed"] = False
            ledger["removal_verified"] = False
            ledger.setdefault("leftovers", []).append(str(work_root))
        write_json(out_dir / "removal_ledger.json", ledger)
        deterministic_basis = {
            "blood_smoke_version": BLOOD_SMOKE_VERSION,
            "pins": {"image": expected_image_sha, "payload": expected_payload_sha},
            "source_hashes": (rebuild or {}).get("source_hashes"),
            "blood_compiler_sha256": (rebuild or {}).get("blood_sha256"),
            "qemu_version": qemu_version,
            "qemu_args_template": [
                a.replace(str(work_root), "{WORKROOT}") for a in positive_case.get("qemu", {}).get("argv_sandbox", [])
            ],
            "sandbox_mount_policy": positive_case.get("sandbox", {}).get("mount_policy"),
        }
        result: Dict[str, Any] = {
            "schema_version": RESULT_SCHEMA_VERSION,
            "framework": {"name": FRAMEWORK_NAME, "version": FRAMEWORK_VERSION},
            "run_id": run_id,
            "generated_utc": utc_now(),
            "kind": BLOOD_SMOKE_KIND,
            "blood_smoke_version": BLOOD_SMOKE_VERSION,
            "status": overall_status,
            "failure_reason": overall_failure_reason,
            "labels": {
                "evidence_scope": BLOOD_SMOKE_EVIDENCE_SCOPE,
                "is_blood_payload_smoke": True,
                "is_evaluation_boot_fixture": False,
                "is_qemu_boot_fixture": False,
                "serial_readiness_verified": False,
                "serial_readiness_claimed": False,
                "os_boot_measured": False,
                "os_image_booted": False,
                "guest_os_claim": False,
                "host_process_baseline": False,
                "comparative_claim_allowed": False,
                "observation_channel": "exact QEMU isa-debug-exit code on port 0x501 (no serial output)",
                "interpretation": "Actual Blood-emitted multiboot ELF payload smoke test: QEMU -kernel runs compiled Blood main returning 42 -> exact exit 85. Separate from the evaluation boot fixture, serial readiness, and any OS/kernel/userland boot or equivalence claim.",
            },
            "pins": pin_checks,
            "image_layout": {
                "resolved_layout": resolved_layout,
                "resolved_image_path": str(resolved_image),
                "resolved_payload_path": str(resolved_payload) if resolved_payload else None,
                "variants": layout.get("variants"),
                "primary_and_legacy_identical": layout.get("primary_and_legacy_identical"),
            },
            "version_mismatch": version_mismatch,
            "positive_control": positive_case,
            "blood_boot_image_structure": image_structure,
            "blood_payload_structure": payload_structure,
            "controls_executed": controls_executed,
            "isolated_rebuild": rebuild,
            "negative_controls": negative_controls,
            "emitter_negative_controls": (rebuild or {}).get("emitter_negative_controls", []) if rebuild else [],
            "classification_controls": classification_controls,
            "artifacts": {
                "input_artifacts": input_artifacts,
                "files": artifact_files,
                "hash_pin_anchor": {"boot_image_sha256": EXPECTED_BLOOD_IMAGE_SHA256, "kernel_payload_sha256": EXPECTED_BLOOD_PAYLOAD_SHA256},
                "source_reference": "verification/boot/REPORT.md and boot/out/SHA256SUMS (hashes only; boot/ not modified)",
            },
            "resource_limits_and_sandbox": {
                "qemu_timeout_s": timeout_s,
                "qemu_memory_mb": memory_mb,
                "qemu_vcpus": 1,
                "qemu_cpu": "qemu64",
                "qemu_accel": accel,
                "qemu_network": "-nic none",
                "qemu_nodefaults": True,
                "qemu_serial": "none",
                "qemu_device": f"isa-debug-exit,iobase={ISA_DEBUG_EXIT_PORT},iosize={ISA_DEBUG_EXIT_IOSIZE}",
                "sandbox_available": sandbox_availability().get("usable"),
                "sandbox_policy": positive_case.get("sandbox", {}).get("mount_policy"),
                "host_shares": [],
                "rlimits_per_qemu_run": {"cpu_s": max(1, int(timeout_s) + 2), "fsize_mb": 32, "as_mb": 2048, "nofile": 256, "core": 0},
                "build_timeout_s": build_timeout_s,
                "scratch_root": str(approved_scratch_base()),
                "scratch_isolated_cache_used": bool(rebuild.get("isolated_cache_used")) if rebuild else None,
                "shared_blood_cache_used_by_env": False,
            },
            "reproducibility": {
                "deterministic_inputs_sha256": sha256_json(deterministic_basis),
                "qemu_version": qemu_version,
                "qemu_args_template": deterministic_basis["qemu_args_template"],
                "blood_compiler_path": (rebuild or {}).get("blood_path") if rebuild else None,
                "blood_compiler_sha256": (rebuild or {}).get("blood_sha256") if rebuild else None,
                "blood_compiler_version": (rebuild or {}).get("blood_version") if rebuild else None,
                "isolated_rebuild_command_contract": "blood check/build in copied boot/kernel, boot/tests/negative, toolchain/boot_emit; isolated BLOOD_CACHE_DIR mode 0700; no shared cache; scratch removed",
                "checked_in_artifact_hashes": {"boot_image": observed_image_sha, "kernel_payload": observed_payload_sha},
                "qemu_observation_contract": f"QEMU -kernel isa-debug-exit port 0x501; positive expected exit {expected_positive_exit}; negative controls expected exits 83, 1, 1",
            },
            "temporary_tooling": {
                "ledger_path": "removal_ledger.json",
                "tracked_paths_created": ledger["temporary_paths_created_count"],
                "outside_repo_scratch_count": ledger["outside_repo_scratch_count"],
                "outside_repo_scratch_removed": ledger["outside_repo_scratch_removed"],
                "all_removed": ledger["all_removed"],
                "leftovers": ledger["leftovers"],
                "external_tooling_created": ledger["external_tooling_created"],
                "approved_scratch_parent": ledger.get("approved_scratch_parent"),
                "shared_blood_cache_untouched_by_env": True,
                "note": "QEMU workdirs and isolated rebuild/cache live under approved outside-repo scratch and are removed/verified; evidence artifacts persist under output dir.",
            },
            "gaps": [
                "Blood payload smoke only: proves the actual Blood-emitted multiboot image enters QEMU, runs compiled Blood main returning 42, and exits exactly 85; it does not prove a BloodOS kernel/OS/userland/scheduler/syscall ABI/driver/filesystem/init/display/serial boot.",
                "Strictly separate from the evaluation boot-sector fixture (nonce/checksum), serial readiness, and OS-boot claims; no serial output is produced or verified here.",
                "QEMU-specific isa-debug-exit port 0x501 and QEMU 10.2.1 multiboot loader; TCG only, no KVM/hardware/non-QEMU claim.",
                "Payload retains unreachable Linux syscall machine code (startup exit_group and compiler trap helper) and the candidate boot bridge uses a RWX 1 GiB identity map with no IDT, per verification/boot/REPORT.md; this smoke test does not remediate those risks.",
                "Isolated scratch rebuild controls execute the pinned host Blood compiler and host LLVM/LLD temp-deps as host processes (not sandboxed); only QEMU smoke runs are sandboxed.",
                "No OS equivalence, independence, security, or release-criteria claim; see coordination/release-criteria.json.",
            ],
        }
        if rebuild:
            rebuild["scratch_cleanup_verified"] = rebuild.get("scratch_cleanup", {}).get("removed")
            result["isolated_rebuild"] = rebuild
        write_json(out_dir / "evidence.json", result)
        (out_dir / "report.md").write_text(_render_blood_smoke_report(result), encoding="utf-8")
        return _publicize_and_reload(eval_dir, out_dir)
    except Exception:
        cleanup_work = registry.cleanup(work_root)
        try:
            work_root.parent.rmdir()
        except OSError:
            pass
        raise


def _render_blood_smoke_report(result: Dict[str, Any]) -> str:
    labels = result["labels"]
    lines = [
        "# Blood Payload Smoke-Test Evidence Report",
        "",
        f"- Run ID: `{result['run_id']}`",
        f"- Status: **{result['status']}**",
        f"- Failure reason: `{result.get('failure_reason')}`",
        f"- Evidence scope: **{labels['evidence_scope']}**",
        f"- Labels: is_blood_payload_smoke={labels['is_blood_payload_smoke']}; is_evaluation_boot_fixture={labels['is_evaluation_boot_fixture']}; serial_readiness_verified={labels['serial_readiness_verified']}; os_boot_measured={labels['os_boot_measured']}; os_image_booted={labels['os_image_booted']}; host_process_baseline={labels['host_process_baseline']}",
        f"- Interpretation: {labels['interpretation']}",
        "",
        "## Hash pins and layout",
        "",
    ]
    pins = result["pins"]
    lines.append(f"- Expected image SHA-256 `{pins['expected_image_sha256']}`; observed `{pins['observed_image_sha256']}`; match **{pins['image_pin_matches']}**")
    lines.append(f"- Expected payload SHA-256 `{pins['expected_payload_sha256']}`; observed `{pins['observed_payload_sha256']}`; match **{pins['payload_pin_matches']}**")
    lines.append(f"- Resolved layout: {result['image_layout']['resolved_layout']}; path `{result['image_layout']['resolved_image_path']}`")
    vm = result["version_mismatch"]
    lines.append(f"- Version mismatch present: **{vm['present']}**; notes: {vm['notes'] or 'none'}")
    lines.append(f"- Layout variants: `{json.dumps(vm.get('layout_variants'), sort_keys=True)}`")
    lines += ["", "## Positive control (actual Blood multiboot payload)", ""]
    pc = result["positive_control"]
    lines.append(f"- Status **{pc['status']}**; failure_reason `{pc.get('failure_reason')}`; expected exit **{pc.get('expected_exit')}**; observed exit **{pc.get('observed_exit')}**; exact match **{pc.get('exit_matches_expected')}**; timed_out **{pc.get('timed_out')}**")
    lines.append(f"- QEMU launched {pc.get('qemu_launched')}; wall {pc.get('wall_s')}s; sandbox mode `{pc.get('sandbox', {}).get('mode')}`; mount policy `{pc.get('sandbox', {}).get('mount_policy')}`; port `{pc.get('qemu', {}).get('expected_exit_port')}`; serial `{pc.get('qemu', {}).get('serial')}`")
    lines += ["", "## Negative and classification controls", ""]
    for c in result["negative_controls"] + result["emitter_negative_controls"] + result["classification_controls"]:
        extra = " classification_control=True control_pass=%s" % c.get("control_pass") if c.get("classification_control") else ""
        lines.append(f"- `{c.get('case_id')}` status **{c.get('status')}**{extra}; expected_exit={c.get('expected_exit')}; observed_exit={c.get('observed_exit')}; exit_match={c.get('exit_matches_expected')}; timed_out={c.get('timed_out')}; failure_reason={c.get('failure_reason')}")
    lines += ["", "## Isolated scratch rebuild", ""]
    rb = result.get("isolated_rebuild")
    if rb:
        lines.append(f"- Performed: {rb.get('performed')} scope={rb.get('scope')} build_status={rb.get('build_status')} version_match={rb.get('version_match')} isolated_cache_used={rb.get('isolated_cache_used')} cache_mode={rb.get('cache_mode')} scratch_cleanup={rb.get('scratch_cleanup')}")
        lines.append(f"- Blood compiler `{rb.get('blood_path')}` sha256 `{rb.get('blood_sha256')}` version {rb.get('blood_version')}")
        lines.append(f"- Rebuilt image sha `{rb.get('rebuilt_boot_image_sha256')}`; rebuilt payload sha `{rb.get('rebuilt_kernel_payload_sha256')}`; emitter sha `{rb.get('emitter_sha256')}`; deterministic positive emit {rb.get('deterministic_positive_emit')}")
        for c in rb.get("commands", []):
            lines.append(f"  - `{c.get('label')}` rc={c.get('returncode')} timed_out={c.get('timed_out')} wall={c.get('wall_s')}s")
    else:
        lines.append("- Controls/rebuild not executed in this run (--no-controls).")
    lines += ["", "## Artifacts and hashes", ""]
    for a in result["artifacts"]["files"]:
        lines.append(f"- `{a['path']}` sha256 `{a['sha256']}` bytes {a['bytes']}")
    lines += ["", "## Temporary tooling removal", ""]
    tt = result["temporary_tooling"]
    lines.append(f"- Tracked paths {tt['tracked_paths_created']}; outside-repo scratch {tt['outside_repo_scratch_count']}; removed verified **{tt['outside_repo_scratch_removed']}**; leftovers {tt['leftovers']}; external tooling {tt['external_tooling_created']}")
    lines.append(f"- Shared Blood cache untouched by env: {tt['shared_blood_cache_untouched_by_env']}; ledger `{tt['ledger_path']}`.")
    lines += ["", "## Reproducibility", ""]
    for k, v in result["reproducibility"].items():
        lines.append(f"- {k}: `{v}`")
    lines += ["", "## Gaps / non-claims", ""]
    for g in result["gaps"]:
        lines.append(f"- {g}")
    lines.append("")
    return "\n".join(lines)


def blood_smoke_capability_probe(repo_root: Path) -> Dict[str, Any]:
    layout = _resolve_blood_image_layout(repo_root)
    try:
        toolchain = resolve_workspace_paths(evaluation_dir=repo_root / "evaluation", create=False)["toolchain_root"]
        workspace_error = None
    except Exception as exc:
        toolchain = Path(DEFAULT_TOOLCHAIN_ROOT)
        workspace_error = f"{type(exc).__name__}: {exc}"
    blood = Path(os.environ.get("BLOOD") or (toolchain / "v0.0.23" / "blood"))
    return {
        "mode": "blood_payload_smoke",
        "evidence_scope": BLOOD_SMOKE_EVIDENCE_SCOPE,
        "pinned": {
            "boot_image_sha256": EXPECTED_BLOOD_IMAGE_SHA256,
            "kernel_payload_sha256": EXPECTED_BLOOD_PAYLOAD_SHA256,
            "positive_exit": EXPECTED_POSITIVE_EXIT,
            "negative_41_exit": EXPECTED_NEGATIVE_41_EXIT,
            "skip_call_exit": EXPECTED_SKIP_CALL_EXIT,
            "raw_elf64_reject_exit": EXPECTED_RAW_ELF64_REJECT_EXIT,
        },
        "layout": layout,
        "qemu_available": bool(_qemu_version()),
        "blood_compiler_available": blood.is_file() and os.access(blood, os.X_OK),
        "blood_compiler_path": "<repo>/.bloodos/toolchains/bloodos-toolchain/v0.0.23/blood",
        "workspace_error": workspace_error,
        "workspace_root": "<repo>",
        "workspace_bloodos": "<repo>/.bloodos",
        "workspace_toolchain": "<repo>/.bloodos/toolchains/bloodos-toolchain",
        "workspace_env_contract": "BLOODOS_WORKSPACE_ROOT=<checkout root>; BLOODOS_TOOLCHAIN=<resolved checkout anchor>/.bloodos/toolchains/bloodos-toolchain",
        "scratch_policy": "repo-local .bloodos/{tmp,cache,work,toolchains/bloodos-toolchain}; private excluded",
        "bounds": dict(BOUNDS),
        "labels": {
            "separate_from_boot_fixture": True,
            "separate_from_serial_readiness": True,
            "separate_from_os_claims": True,
        },
        "modes": {
            "default": "historical_legacy_v1_artifact_only",
            "historical_legacy_v1_artifact_only": {
                "flag": "--artifact-only",
                "manifest": "evaluation/historical/legacy-v1-manifest.json",
                "blood_compiler_required": False,
                "current_source_rebuild_attempted": False,
                "missing_artifact_behaviour": "fail_closed",
            },
            "current_source_check": {
                "flag": "--current-source-check",
                "version": "v2",
                "source_origin": "pinned_archived_v2_snapshot",
                "archive_manifest": V2_ARCHIVE_ROOT_REL + "/SHA256SUMS",
                "archive_manifest_sha256": V2_ARCHIVE_MANIFEST_SHA256,
                "blood_compiler_required": True,
                "current_tracked_source_used": False,
                "historical_artifact_substitution_used": False,
                "legacy_emitter_fallback_used": False,
                "skipped": False,
                "failure_behaviour": "fail_closed_nonzero_with_exact_dependency_and_failure_report",
            },
            "v3_current_source_check": {
                "flag": "--v3-current-source-check",
                "version": "v3",
                "source_origin": "tracked_v3_source",
                "tracked_source_closure_sha256": V3_TRACKED_SOURCE_CLOSURE_SHA256,
                "expected_controls": V3_EXPECTED_CHECK_COUNT,
                "expected_probe_controls": len(V3_EXPECTED_PROBE_EXITS),
                "signal_safe_process_controls": True,
                "blood_compiler_required": True,
                "v2_or_legacy_substitution_used": False,
                "skipped": False,
                "failure_behaviour": "fail_closed_nonzero_with_exact_dependency_and_failure_report",
            },
        },
    }


# ---------------------------------------------------------------------------
# Decoupled historical legacy-v1 artifact-only QEMU mode
# and explicit fail-closed current-source integration check
# ---------------------------------------------------------------------------

HISTORICAL_MANIFEST_RELPATH = "historical/legacy-v1-manifest.json"
CURRENT_SOURCE_EVIDENCE_SCOPE = "current-source-integration-check-not-historical-artifact-proof"


def _historical_manifest_path(eval_dir: Path, manifest_path: Optional[Path] = None) -> Path:
    if manifest_path is not None:
        return Path(manifest_path).resolve()
    return (Path(eval_dir).resolve() / HISTORICAL_MANIFEST_RELPATH).resolve()


def verify_historical_artifact_dependencies(
    *,
    eval_dir: Path,
    repo_root: Path,
    manifest_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Verify the pinned preserved historical artifacts without touching current sources."""
    path = _historical_manifest_path(eval_dir, manifest_path)
    report: Dict[str, Any] = {
        "manifest_path": str(path),
        "manifest_exists": path.is_file(),
        "manifest_sha256": _sha(path),
        "manifest_valid": False,
        "schema_version": None,
        "manifest_id": None,
        "entries": [],
        "missing": [],
        "mismatched": [],
        "unverified": [],
        "all_verified": False,
        "current_source_rebuild_used": False,
        "current_code_substitution_used": False,
        "legacy_source_required": False,
        "historical_artifacts_required": True,
        "blood_compiler_required": False,
        "exact_dependency_report": [],
        "failure_reason": None,
    }
    if not path.is_file():
        report["failure_reason"] = "legacy_v1_manifest_missing"
        return report
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        report["failure_reason"] = f"legacy_v1_manifest_invalid:{type(exc).__name__}"
        return report
    if not isinstance(manifest, dict) or manifest.get("schema_version") != 1 or not isinstance(manifest.get("artifacts"), dict):
        report["failure_reason"] = "legacy_v1_manifest_schema_invalid"
        return report
    report["schema_version"] = manifest.get("schema_version")
    report["manifest_id"] = manifest.get("id")
    report["historical_evidence_reference"] = manifest.get("historical_evidence_reference")
    report["manifest_valid"] = True
    report["expected_exits"] = manifest.get("expected_exits", {})
    artifacts = manifest["artifacts"]
    if not artifacts:
        report["failure_reason"] = "legacy_v1_manifest_has_no_artifacts"
        return report
    for artifact_id, spec in sorted(artifacts.items()):
        if not isinstance(spec, dict) or not isinstance(spec.get("path"), str) or not isinstance(spec.get("sha256"), str):
            report["unverified"].append(artifact_id)
            report["entries"].append(
                {
                    "id": artifact_id,
                    "path": spec.get("path") if isinstance(spec, dict) else None,
                    "expected_sha256": spec.get("sha256") if isinstance(spec, dict) else None,
                    "verified": False,
                    "error": "malformed_manifest_entry",
                }
            )
            continue
        rel = spec["path"]
        expected_sha = spec["sha256"]
        expected_bytes = spec.get("bytes")
        candidate = Path(rel)
        if candidate.is_absolute():
            unverified_reason = "absolute_path_not_allowed"
            resolved = candidate
        else:
            resolved = (repo_root / rel).resolve()
            if not is_inside(resolved, repo_root):
                unverified_reason = "path_escapes_repository"
            else:
                unverified_reason = None
        exists = resolved.is_file()
        is_symlink = resolved.is_symlink()
        observed_sha = _sha(resolved) if exists else None
        observed_bytes = resolved.stat().st_size if exists else None
        verified = bool(
            unverified_reason is None
            and exists
            and not is_symlink
            and observed_sha == expected_sha
            and (expected_bytes is None or observed_bytes == expected_bytes)
        )
        entry = {
            "id": artifact_id,
            "role": spec.get("role"),
            "path": rel,
            "resolved_path": str(resolved),
            "expected_sha256": expected_sha,
            "observed_sha256": observed_sha,
            "expected_bytes": expected_bytes,
            "observed_bytes": observed_bytes,
            "exists": exists,
            "is_symlink": is_symlink,
            "hash_matches": observed_sha == expected_sha,
            "verified": verified,
            "unverified_reason": unverified_reason,
        }
        report["entries"].append(entry)
        if unverified_reason or not exists:
            report["missing"].append(artifact_id)
        elif observed_sha != expected_sha or (expected_bytes is not None and observed_bytes != expected_bytes):
            report["mismatched"].append(artifact_id)
        elif not verified:
            report["unverified"].append(artifact_id)
        report["exact_dependency_report"].append(
            f"artifact:{artifact_id} path={rel} sha256={expected_sha} verified={verified}"
        )
    report["all_verified"] = bool(
        report["manifest_valid"]
        and report["entries"]
        and not report["missing"]
        and not report["mismatched"]
        and not report["unverified"]
    )
    if not report["all_verified"]:
        parts = []
        if report["missing"]:
            parts.append("missing=" + ",".join(report["missing"]))
        if report["mismatched"]:
            parts.append("pin_mismatch=" + ",".join(report["mismatched"]))
        if report["unverified"]:
            parts.append("unverified=" + ",".join(report["unverified"]))
        report["failure_reason"] = "legacy_v1_artifact_dependencies_failed:" + (";".join(parts) or "unknown")
    return report


def _artifact_entry_by_id(deps: Dict[str, Any], artifact_id: str) -> Optional[Dict[str, Any]]:
    return next((e for e in deps.get("entries", []) if e.get("id") == artifact_id), None)


def _publicize_and_reload(eval_dir: Path, out_dir: Path) -> Dict[str, Any]:
    publicize_evidence_dir(eval_dir, out_dir)
    return json.loads((out_dir / "evidence.json").read_text(encoding="utf-8"))


def _finalize_tooling(out_dir: Path, registry: TempToolingRegistry, work_root: Path) -> Dict[str, Any]:
    cleanup_work = registry.cleanup(work_root)
    try:
        work_root.parent.rmdir()
    except OSError:
        pass
    ledger = registry.snapshot()
    ledger["work_root_cleanup"] = cleanup_work
    if not cleanup_work.get("removed", False):
        ledger["all_removed"] = False
        ledger["removal_verified"] = False
        ledger.setdefault("leftovers", []).append(str(work_root))
    write_json(out_dir / "removal_ledger.json", ledger)
    return {
        "schema_version": ledger["schema_version"],
        "generated_utc": ledger["generated_utc"],
        "evaluation_dir": ledger["evaluation_dir"],
        "work_root": ledger["work_root"],
        "approved_scratch_parent": ledger["approved_scratch_parent"],
        "temporary_paths_created": ledger["temporary_paths_created"],
        "temporary_paths_created_count": ledger["temporary_paths_created_count"],
        "tracked_paths_created": ledger["temporary_paths_created_count"],
        "outside_repo_scratch_paths": ledger["outside_repo_scratch_paths"],
        "outside_repo_scratch_count": ledger["outside_repo_scratch_count"],
        "external_tooling_created": ledger["external_tooling_created"],
        "external_tooling_created_count": ledger["external_tooling_created_count"],
        "leftovers": ledger["leftovers"],
        "all_removed": ledger["all_removed"],
        "removal_verified": ledger["removal_verified"],
        "outside_repo_scratch_removed": ledger["outside_repo_scratch_removed"],
        "work_root_cleanup": ledger["work_root_cleanup"],
        "ledger_path": "removal_ledger.json",
        "shared_blood_cache_untouched_by_env": True,
        "notes": ledger["notes"],
        "note": "Scratch work roots live under approved outside-repo temp and are removed/verified; evidence artifacts persist under output dir.",
    }


def run_blood_smoke_artifact_only(
    *,
    eval_dir: Path,
    out_dir: Path,
    manifest_path: Optional[Path] = None,
    timeout_s: float = BOUNDS["default_timeout_s"],
    memory_mb: int = BOUNDS["default_memory_mb"],
    accel: str = "tcg",
) -> Dict[str, Any]:
    """Historical legacy-v1 artifact-only QEMU tests.

    Uses ONLY the preserved pinned artifacts from the historical manifest.
    Does not invoke the Blood compiler, does not read current boot/kernel or
    toolchain/boot_emit sources, never substitutes current code for missing
    legacy source, and fails closed on missing/tampered artifacts.
    """
    repo_root = eval_dir.resolve().parent
    if not (is_inside(out_dir, eval_dir) or is_under_approved_temp(out_dir)):
        raise SafetyViolation(f"blood artifact-only output must stay inside evaluation/ or approved scratch: {out_dir}")
    if out_dir.exists():
        raise SafetyViolation(f"blood artifact-only output directory already exists: {out_dir}")
    if timeout_s < BOUNDS["min_timeout_s"] or timeout_s > BOUNDS["max_timeout_s"]:
        raise EvalError(f"timeout_s must be within [{BOUNDS['min_timeout_s']}, {BOUNDS['max_timeout_s']}]")
    if memory_mb < BOUNDS["min_memory_mb"] or memory_mb > BOUNDS["max_memory_mb"]:
        raise EvalError(f"memory_mb must be within [{BOUNDS['min_memory_mb']}, {BOUNDS['max_memory_mb']}]")
    if accel != "tcg":
        raise EvalError("artifact-only blood smoke supports accel=tcg only")
    out_dir.mkdir(parents=True, exist_ok=False)
    artifacts_dir = out_dir / "artifacts"
    artifacts_dir.mkdir()
    run_id = f"blood-legacy-v1-artifact-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}-{secrets.token_hex(3)}"
    work_root = (approved_scratch_base() / run_id).resolve()
    if not is_under_approved_temp(work_root):
        raise SafetyViolation(f"artifact-only work root outside approved scratch: {work_root}")
    work_root.mkdir(parents=True, exist_ok=False)
    registry = TempToolingRegistry(evaluation_dir=eval_dir, work_root=work_root)
    registry.register(work_root, kind="blood_artifact_only_work_root", note=run_id)
    captures_dir = work_root / "captures"
    captures_dir.mkdir()
    try:
        deps = verify_historical_artifact_dependencies(eval_dir=eval_dir, repo_root=repo_root, manifest_path=manifest_path)
        qemu_version = _qemu_version()
        sandbox_info = sandbox_availability()
        manifest_copy = None
        mp = Path(deps["manifest_path"])
        if mp.is_file():
            manifest_copy = _copy_artifact(mp, artifacts_dir, "historical-legacy-v1-manifest.json", "historical_artifact_manifest_used")
        dependency_exact = list(deps.get("exact_dependency_report", []))
        dependency_exact.append(f"tool:qemu-system-x86_64 path={QEMU_BINARY} version={qemu_version} available={bool(qemu_version)}")
        dependency_exact.append(
            f"tool:bwrap path={sandbox_info.get('bwrap_path')} version={sandbox_info.get('bwrap_version')} usable={sandbox_info.get('usable')}"
        )
        dependency_exact.append("tool:python3 stdlib-only runner; no Blood compiler or current source dependency")
        resource_block = {
            "qemu_timeout_s": timeout_s,
            "qemu_memory_mb": memory_mb,
            "qemu_vcpus": 1,
            "qemu_cpu": "qemu64",
            "qemu_accel": accel,
            "qemu_network": "-nic none",
            "qemu_nodefaults": True,
            "qemu_serial": "none",
            "qemu_device": f"isa-debug-exit,iobase={ISA_DEBUG_EXIT_PORT},iosize={ISA_DEBUG_EXIT_IOSIZE}",
            "sandbox_available": sandbox_info.get("usable"),
            "host_shares": [],
            "rlimits_per_qemu_run": {"cpu_s": max(1, int(timeout_s) + 2), "fsize_mb": 32, "as_mb": 2048, "nofile": 256, "core": 0},
            "scratch_root": str(approved_scratch_base()),
            "blood_compiler_used": False,
            "current_sources_used": False,
            "emitter_executed": False,
        }
        labels = {
            "evidence_scope": BLOOD_SMOKE_EVIDENCE_SCOPE,
            "is_blood_payload_smoke": True,
            "is_evaluation_boot_fixture": False,
            "is_qemu_boot_fixture": False,
            "serial_readiness_verified": False,
            "serial_readiness_claimed": False,
            "os_boot_measured": False,
            "os_image_booted": False,
            "guest_os_claim": False,
            "host_process_baseline": False,
            "comparative_claim_allowed": False,
            "historical_legacy_v1_artifact_only": True,
            "current_source_rebuild_attempted": False,
            "current_code_substitution_used": False,
            "legacy_source_required": False,
            "silent_skip": False,
            "observation_channel": "exact QEMU isa-debug-exit code on port 0x501 using preserved historical images only (no serial output)",
            "interpretation": "Historical legacy-v1 artifact-only QEMU smoke: preserved pinned Blood multiboot/payload/negative/skip images run in QEMU; no Blood compiler or current source rebuild is used and missing artifacts fail closed without current-code substitution. Not a booted OS, kernel, userland, fixture, or serial-readiness claim.",
        }
        artifacts_files: List[Dict[str, Any]] = []
        if manifest_copy:
            artifacts_files.append(manifest_copy)

        if not qemu_version or not deps.get("all_verified"):
            if not qemu_version:
                reasons = ["dependency_missing:qemu-system-x86_64"]
            else:
                reasons = [deps.get("failure_reason") or "legacy_v1_artifact_dependencies_failed"]
            blocked_positive = {
                "case_id": "positive_blood_payload",
                "description": "Historical legacy-v1 multiboot ELF booted with QEMU -kernel; exact exit 85",
                "status": "failure",
                "failure_reason": "blocked_by_artifact_dependency_or_tool_failure",
                "expected_exit": EXPECTED_POSITIVE_EXIT,
                "observed_exit": None,
                "exit_matches_expected": None,
                "timed_out": False,
                "qemu_launched": False,
                "image_sha256": (_artifact_entry_by_id(deps, "boot_image") or {}).get("observed_sha256"),
                "sandbox": {"mode": None, "mount_policy": None},
                "qemu": {"expected_exit_port": ISA_DEBUG_EXIT_PORT, "serial": "none"},
            }
            result: Dict[str, Any] = {
                "schema_version": RESULT_SCHEMA_VERSION,
                "framework": {"name": FRAMEWORK_NAME, "version": FRAMEWORK_VERSION},
                "run_id": run_id,
                "generated_utc": utc_now(),
                "kind": BLOOD_SMOKE_KIND,
                "mode": "historical_legacy_v1_artifact_only",
                "blood_smoke_version": BLOOD_SMOKE_VERSION,
                "status": "blood_smoke_failure",
                "failure_reason": ",".join(reasons),
                "failure_closed": True,
                "skipped": False,
                "current_source_rebuild_attempted": False,
                "current_code_substitution_used": False,
                "labels": labels,
                "dependencies": {
                    "mode": "historical_legacy_v1_artifact_only",
                    "exact_dependency_report": dependency_exact,
                    "blood_compiler_required": False,
                    "current_sources_required": False,
                    "legacy_source_required": False,
                    "historical_artifacts_required": True,
                    "qemu": {"binary": QEMU_BINARY, "version": qemu_version, "available": bool(qemu_version)},
                    "bwrap": sandbox_info,
                    "historical_artifacts": deps,
                    "legacy_source_missing_not_replaced_by_current_code": True,
                },
                "artifact_dependencies": deps,
                "pins": {
                    "pin_source": "historical_legacy_v1_manifest",
                    "expected_image_sha256": (_artifact_entry_by_id(deps, "boot_image") or {}).get("expected_sha256"),
                    "observed_image_sha256": (_artifact_entry_by_id(deps, "boot_image") or {}).get("observed_sha256"),
                    "image_pin_matches": bool((_artifact_entry_by_id(deps, "boot_image") or {}).get("verified")),
                    "expected_payload_sha256": (_artifact_entry_by_id(deps, "kernel_payload") or {}).get("expected_sha256"),
                    "observed_payload_sha256": (_artifact_entry_by_id(deps, "kernel_payload") or {}).get("observed_sha256"),
                    "payload_pin_matches": bool((_artifact_entry_by_id(deps, "kernel_payload") or {}).get("verified")),
                    "payload_pin_required": True,
                    "both_pins_match": bool(deps.get("all_verified")),
                },
                "image_layout": {
                    "resolved_layout": "preserved-historical-legacy-v1-artifacts",
                    "resolved_image_path": (_artifact_entry_by_id(deps, "boot_image") or {}).get("path"),
                    "resolved_payload_path": (_artifact_entry_by_id(deps, "kernel_payload") or {}).get("path"),
                    "manifest_path": deps.get("manifest_path"),
                    "primary_and_legacy_identical": None,
                },
                "version_mismatch": {
                    "present": False,
                    "notes": [],
                    "scope": "historical artifact-only mode does not inspect or rebuild current sources",
                    "current_sources_checked": False,
                    "layout": "preserved-historical-legacy-v1-artifacts",
                    "layout_variants": deps.get("entries", []),
                },
                "positive_control": blocked_positive,
                "blood_boot_image_structure": {"valid_header": False, "issues": ["blocked_by_dependency_failure"]},
                "blood_payload_structure": {"valid_header": False, "issues": ["blocked_by_dependency_failure"]},
                "controls_executed": False,
                "blocked_by_dependency_failure": True,
                "isolated_rebuild": {
                    "performed": False,
                    "reason": "historical legacy-v1 artifact-only mode; no current Blood rebuild and no current-code substitution",
                    "current_code_substitution_used": False,
                },
                "negative_controls": [],
                "emitter_negative_controls": [],
                "emitter_execution_attempted": False,
                "classification_controls": [],
                "artifacts": {
                    "files": artifacts_files,
                    "hash_pin_anchor": {"boot_image_sha256": EXPECTED_BLOOD_IMAGE_SHA256, "kernel_payload_sha256": EXPECTED_BLOOD_PAYLOAD_SHA256},
                    "historical_dependency_artifacts": deps.get("entries", []),
                },
                "resource_limits_and_sandbox": resource_block,
                "reproducibility": {
                    "historical_manifest_sha256": deps.get("manifest_sha256"),
                    "deterministic_inputs_sha256": sha256_json({"manifest_sha256": deps.get("manifest_sha256"), "qemu_version": qemu_version}),
                    "qemu_version": qemu_version,
                    "qemu_observation_contract": "QEMU -kernel isa-debug-exit port 0x501; positive 85; negative 83/1/1; no serial",
                    "blood_compiler_dependency": None,
                    "current_source_dependency": None,
                },
                "temporary_tooling": _finalize_tooling(out_dir, registry, work_root),
                "gaps": [
                    "Historical legacy-v1 artifact-only evidence: preserved images are tested; no current Blood source rebuild or emitter execution is performed or claimed.",
                    "Missing/tampered historical artifacts fail closed; current code is never substituted for missing legacy source.",
                    "Not a fixture, serial-readiness, OS/kernel/userland boot, or equivalence result.",
                ],
            }
            write_json(out_dir / "evidence.json", result)
            (out_dir / "report.md").write_text(_render_artifact_only_report(result), encoding="utf-8")
            return _publicize_and_reload(eval_dir, out_dir)

        boot_entry = _artifact_entry_by_id(deps, "boot_image")
        payload_entry = _artifact_entry_by_id(deps, "kernel_payload")
        neg_entry = _artifact_entry_by_id(deps, "negative_41_image")
        skip_entry = _artifact_entry_by_id(deps, "skip_call_image")
        assert boot_entry and payload_entry and neg_entry and skip_entry
        boot_path = Path(boot_entry["resolved_path"])
        payload_path = Path(payload_entry["resolved_path"])
        neg_path = Path(neg_entry["resolved_path"])
        skip_path = Path(skip_entry["resolved_path"])
        image_structure = parse_blood_multiboot_structure(boot_path.read_bytes())
        payload_structure = parse_blood_payload_structure(payload_path.read_bytes())
        expected_exits = deps.get("expected_exits") or {}
        positive_exit = int(expected_exits.get("positive_exit", EXPECTED_POSITIVE_EXIT))
        neg_exit = int(expected_exits.get("negative_41_exit", EXPECTED_NEGATIVE_41_EXIT))
        skip_exit = int(expected_exits.get("skip_call_exit", EXPECTED_SKIP_CALL_EXIT))
        raw_exit = int(expected_exits.get("raw_elf64_reject_exit", EXPECTED_RAW_ELF64_REJECT_EXIT))
        raw_stderr = expected_exits.get("raw_elf64_reject_stderr", EXPECTED_RAW_ELF64_STDERR)

        positive_case = _run_smoke_case(
            case_id="positive_blood_payload",
            description="Historical legacy-v1 multiboot ELF booted with QEMU -kernel; compiled Blood main returns 42 -> exact exit 85",
            image_path=boot_path,
            expected_exit=positive_exit,
            expected_hash=boot_entry["expected_sha256"],
            timeout_s=timeout_s,
            memory_mb=memory_mb,
            accel=accel,
            work_root=work_root,
            captures_dir=captures_dir,
            artifacts_dir=artifacts_dir,
        )
        neg_case = _run_smoke_case(
            case_id="negative_blood_payload_41",
            description="Preserved historical alternate payload returning 41 -> exact QEMU exit 83 (not 85)",
            image_path=neg_path,
            expected_exit=neg_exit,
            expected_hash=neg_entry["expected_sha256"],
            timeout_s=timeout_s,
            memory_mb=memory_mb,
            accel=accel,
            work_root=work_root,
            captures_dir=captures_dir,
            artifacts_dir=artifacts_dir,
        )
        neg_case["negative_control"] = True
        neg_case["exact_expected_exit"] = neg_exit
        skip_case = _run_smoke_case(
            case_id="skip_call_control",
            description="Preserved historical --skip-call trampoline image -> exact QEMU exit 1 (value 0), not 85",
            image_path=skip_path,
            expected_exit=skip_exit,
            expected_hash=skip_entry["expected_sha256"],
            timeout_s=timeout_s,
            memory_mb=memory_mb,
            accel=accel,
            work_root=work_root,
            captures_dir=captures_dir,
            artifacts_dir=artifacts_dir,
        )
        skip_case["negative_control"] = True
        skip_case["exact_expected_exit"] = skip_exit
        raw_case = _run_smoke_case(
            case_id="raw_elf64_payload_rejected",
            description="Preserved raw ELF64 Blood payload passed to QEMU -kernel -> rejects with exact exit 1 and expected diagnostic (not 85)",
            image_path=payload_path,
            expected_exit=raw_exit,
            expected_hash=payload_entry["expected_sha256"],
            expected_stderr_substring=raw_stderr,
            timeout_s=timeout_s,
            memory_mb=memory_mb,
            accel=accel,
            work_root=work_root,
            captures_dir=captures_dir,
            artifacts_dir=artifacts_dir,
        )
        raw_case["negative_control"] = True
        raw_case["exact_expected_exit"] = raw_exit
        raw_case["stderr_expected_substring"] = raw_stderr
        negative_controls = [neg_case, skip_case, raw_case]
        timeout_ctrl = _run_smoke_case(
            case_id="classification_timeout_control",
            description="QEMU started with -S must classify as timeout, not failure or pass",
            image_path=boot_path,
            expected_exit=None,
            expected_hash=None,
            expect_timeout=True,
            timeout_s=min(0.4, max(BOUNDS["min_timeout_s"], timeout_s)),
            memory_mb=memory_mb,
            accel=accel,
            stopped=True,
            work_root=work_root,
            captures_dir=captures_dir,
            artifacts_dir=artifacts_dir,
        )
        timeout_ctrl["classification_control"] = True
        timeout_ctrl["control_pass"] = timeout_ctrl["status"] == "timeout" and timeout_ctrl["timed_out"] is True
        timeout_ctrl["failure_reason"] = None if timeout_ctrl["control_pass"] else "timeout_classification_failed"
        mismatch_ctrl = _run_smoke_case(
            case_id="classification_exit_mismatch_control",
            description="skip-call image observed exit 1 against expected 85 must classify as failure exit_code_mismatch",
            image_path=skip_path,
            expected_exit=positive_exit,
            expected_hash=None,
            timeout_s=timeout_s,
            memory_mb=memory_mb,
            accel=accel,
            work_root=work_root,
            captures_dir=captures_dir,
            artifacts_dir=artifacts_dir,
        )
        mismatch_ctrl["classification_control"] = True
        mismatch_ctrl["control_pass"] = (
            mismatch_ctrl["status"] == "failure"
            and mismatch_ctrl["failure_reason"] == "exit_code_mismatch"
            and mismatch_ctrl["observed_exit"] == skip_exit
        )
        mismatch_ctrl["failure_reason"] = None if mismatch_ctrl["control_pass"] else f"failure_classification_failed:raw_{mismatch_ctrl.get('failure_reason')}"
        tampered_root = work_root / "tampered-pin-control"
        tampered_root.mkdir()
        tampered_image = tampered_root / "boot-image.elf"
        data = bytearray(boot_path.read_bytes())
        data[-1] = data[-1] ^ 0x01
        tampered_image.write_bytes(bytes(data))
        pin_ctrl = _run_smoke_case(
            case_id="classification_hash_pin_mismatch_control",
            description="Tampered image byte against pinned hash must classify failure hash_pin_mismatch without QEMU launch",
            image_path=tampered_image,
            expected_exit=positive_exit,
            expected_hash=boot_entry["expected_sha256"],
            timeout_s=timeout_s,
            memory_mb=memory_mb,
            accel=accel,
            work_root=work_root,
            captures_dir=captures_dir,
            artifacts_dir=artifacts_dir,
        )
        pin_ctrl["classification_control"] = True
        pin_ctrl["control_pass"] = pin_ctrl["status"] == "failure" and pin_ctrl["failure_reason"] == "hash_pin_mismatch" and pin_ctrl["qemu_launched"] is False
        pin_ctrl["failure_reason"] = None if pin_ctrl["control_pass"] else f"pin_mismatch_classification_failed:raw_{pin_ctrl.get('failure_reason')}"
        classification_controls = [timeout_ctrl, mismatch_ctrl, pin_ctrl]
        cases_ok = (
            positive_case["status"] == "pass"
            and all(n.get("status") == "pass" for n in negative_controls)
            and all(c.get("control_pass") is True for c in classification_controls)
            and bool(image_structure.get("valid_header"))
            and bool(payload_structure.get("valid_header"))
            and bool(deps.get("all_verified"))
        )
        if cases_ok:
            overall_status = "blood_smoke_pass"
            overall_failure_reason = None
        elif positive_case.get("status") == "timeout" and not any(n.get("status") == "timeout" for n in negative_controls):
            overall_status = "blood_smoke_timeout"
            overall_failure_reason = "positive_blood_payload_timeout"
        else:
            overall_status = "blood_smoke_failure"
            reasons = []
            if not image_structure.get("valid_header"):
                reasons.append("blood_boot_image_structure_invalid")
            if not payload_structure.get("valid_header"):
                reasons.append("blood_payload_structure_invalid")
            if positive_case.get("status") != "pass":
                reasons.append(f"positive_case:{positive_case.get('status')}:{positive_case.get('failure_reason')}")
            for n in negative_controls:
                if n.get("status") != "pass":
                    reasons.append(f"negative:{n.get('case_id')}:{n.get('status')}:{n.get('failure_reason')}")
            for c in classification_controls:
                if c.get("control_pass") is not True:
                    reasons.append(f"classification:{c.get('case_id')}:{c.get('failure_reason')}")
            overall_failure_reason = ",".join(reasons) or "unknown_smoke_failure"

        for p in sorted(artifacts_dir.iterdir()):
            if p.is_file():
                artifacts_files.append({"path": f"artifacts/{p.name}", "sha256": sha256_file(p), "bytes": p.stat().st_size})
        deterministic_basis = {
            "blood_smoke_version": BLOOD_SMOKE_VERSION,
            "mode": "historical_legacy_v1_artifact_only",
            "historical_manifest_sha256": deps.get("manifest_sha256"),
            "artifact_pins": {e["id"]: e["expected_sha256"] for e in deps.get("entries", [])},
            "qemu_version": qemu_version,
            "qemu_args_template": [
                a.replace(str(work_root), "{WORKROOT}") for a in positive_case.get("qemu", {}).get("argv_sandbox", [])
            ],
            "sandbox_mount_policy": positive_case.get("sandbox", {}).get("mount_policy"),
        }
        result = {
            "schema_version": RESULT_SCHEMA_VERSION,
            "framework": {"name": FRAMEWORK_NAME, "version": FRAMEWORK_VERSION},
            "run_id": run_id,
            "generated_utc": utc_now(),
            "kind": BLOOD_SMOKE_KIND,
            "mode": "historical_legacy_v1_artifact_only",
            "blood_smoke_version": BLOOD_SMOKE_VERSION,
            "status": overall_status,
            "failure_reason": overall_failure_reason,
            "failure_closed": bool(overall_status != "blood_smoke_pass"),
            "skipped": False,
            "current_source_rebuild_attempted": False,
            "current_code_substitution_used": False,
            "labels": labels,
            "dependencies": {
                "mode": "historical_legacy_v1_artifact_only",
                "exact_dependency_report": dependency_exact,
                "blood_compiler_required": False,
                "blood_compiler_used": False,
                "current_sources_required": False,
                "current_sources_used": False,
                "legacy_source_required": False,
                "historical_artifacts_required": True,
                "qemu": {"binary": QEMU_BINARY, "version": qemu_version, "available": True},
                "bwrap": sandbox_info,
                "historical_artifacts": deps,
                "historical_evidence_reference": deps.get("historical_evidence_reference"),
                "legacy_source_missing_not_replaced_by_current_code": True,
                "emitter_execution_required": False,
            },
            "artifact_dependencies": deps,
            "pins": {
                "pin_source": "historical_legacy_v1_manifest",
                "expected_image_sha256": boot_entry["expected_sha256"],
                "observed_image_sha256": boot_entry["observed_sha256"],
                "image_pin_matches": True,
                "expected_payload_sha256": payload_entry["expected_sha256"],
                "observed_payload_sha256": payload_entry["observed_sha256"],
                "payload_pin_matches": True,
                "payload_pin_required": True,
                "both_pins_match": True,
            },
            "image_layout": {
                "resolved_layout": "preserved-historical-legacy-v1-artifacts",
                "resolved_image_path": boot_entry["path"],
                "resolved_payload_path": payload_entry["path"],
                "manifest_path": deps.get("manifest_path"),
                "primary_and_legacy_identical": None,
            },
            "version_mismatch": {
                "present": False,
                "notes": [],
                "scope": "historical artifact-only mode does not inspect or rebuild current sources; current-source drift is reported only by the explicit current-source integration check",
                "current_sources_checked": False,
                "layout": "preserved-historical-legacy-v1-artifacts",
                "layout_variants": deps.get("entries", []),
            },
            "positive_control": positive_case,
            "blood_boot_image_structure": image_structure,
            "blood_payload_structure": payload_structure,
            "controls_executed": True,
            "isolated_rebuild": {
                "performed": False,
                "reason": "historical legacy-v1 artifact-only mode; no current Blood rebuild and no current-code substitution",
                "current_code_substitution_used": False,
                "emitter_execution_attempted": False,
            },
            "negative_controls": negative_controls,
            "emitter_negative_controls": [],
            "emitter_execution_attempted": False,
            "classification_controls": classification_controls,
            "artifacts": {
                "files": artifacts_files,
                "hash_pin_anchor": {"boot_image_sha256": boot_entry["expected_sha256"], "kernel_payload_sha256": payload_entry["expected_sha256"]},
                "historical_dependency_artifacts": deps.get("entries", []),
            },
            "resource_limits_and_sandbox": resource_block,
            "reproducibility": {
                "historical_manifest_sha256": deps.get("manifest_sha256"),
                "deterministic_inputs_sha256": sha256_json(deterministic_basis),
                "qemu_version": qemu_version,
                "qemu_args_template": deterministic_basis["qemu_args_template"],
                "blood_compiler_dependency": None,
                "current_source_dependency": None,
                "artifact_only_pin_contract": "preserved historical manifest hashes; no current rebuild",
            },
            "temporary_tooling": _finalize_tooling(out_dir, registry, work_root),
            "gaps": [
                "Historical legacy-v1 artifact-only QEMU evaluation: tests preserved pinned positive/negative/skip/raw artifacts only; does not rebuild or claim current Blood sources.",
                "Legacy source is not required or used; current code is never substituted for missing legacy source; missing/tampered artifacts fail closed.",
                "Strictly separate from the boot-sector fixture, serial readiness, and any OS/kernel/userland boot or equivalence claim.",
                "Current-source rebuild failure/drift is reported separately by `blood-smoke --current-source-check`; this artifact-only result must not be read as current-source success.",
            ],
        }
        write_json(out_dir / "evidence.json", result)
        (out_dir / "report.md").write_text(_render_artifact_only_report(result), encoding="utf-8")
        return _publicize_and_reload(eval_dir, out_dir)
    except Exception:
        registry.cleanup(work_root)
        try:
            work_root.parent.rmdir()
        except OSError:
            pass
        raise


def _render_artifact_only_report(result: Dict[str, Any]) -> str:
    labels = result["labels"]
    lines = [
        "# Historical Legacy-v1 Artifact-Only QEMU Smoke Report",
        "",
        f"- Run ID: `{result['run_id']}`",
        f"- Status: **{result['status']}**; failure_reason: `{result.get('failure_reason')}`",
        f"- Mode: `{result.get('mode')}`; evidence_scope: **{labels['evidence_scope']}**",
        f"- Labels: historical_artifact_only={labels['historical_legacy_v1_artifact_only']}; current_source_rebuild_attempted={labels['current_source_rebuild_attempted']}; current_code_substitution_used={labels['current_code_substitution_used']}; skipped={result.get('skipped')}; serial_readiness_verified={labels['serial_readiness_verified']}; os_boot_measured={labels['os_boot_measured']}",
        f"- Interpretation: {labels['interpretation']}",
        "",
        "## Exact artifact dependencies (preserved historical manifest)",
        "",
        f"- Manifest: `{result['artifact_dependencies'].get('manifest_path')}` sha256 `{result['artifact_dependencies'].get('manifest_sha256')}`",
    ]
    for e in result["artifact_dependencies"].get("entries", []):
        lines.append(f"- `{e['id']}` `{e['path']}` sha256 `{e['expected_sha256']}` verified={e['verified']} observed=`{e.get('observed_sha256')}`")
    for line in result["dependencies"].get("exact_dependency_report", []):
        lines.append(f"- {line}")
    lines.append(f"- Blood compiler required/used: {result['dependencies'].get('blood_compiler_required')} / {result['dependencies'].get('blood_compiler_used')}; current sources used: {result['dependencies'].get('current_sources_used')}; legacy source required: {result['dependencies'].get('legacy_source_required')}; current-code substitution used: {result.get('current_code_substitution_used')}")
    lines += ["", "## Controls", ""]
    pc = result.get("positive_control", {})
    lines.append(f"- Positive: status **{pc.get('status')}**, expected exit {pc.get('expected_exit')}, observed exit {pc.get('observed_exit')}, exact match {pc.get('exit_matches_expected')}, timed_out {pc.get('timed_out')}, qemu_launched {pc.get('qemu_launched')}")
    for c in result.get("negative_controls", []) + result.get("classification_controls", []):
        extra = f", control_pass={c.get('control_pass')}" if c.get("classification_control") else ""
        lines.append(f"- `{c.get('case_id')}`: status **{c.get('status')}**, expected exit {c.get('expected_exit')}, observed exit {c.get('observed_exit')}, timed_out {c.get('timed_out')}{extra}, failure_reason {c.get('failure_reason')}")
    lines += ["", "## Temporary tooling removal", ""]
    tt = result["temporary_tooling"]
    lines.append(f"- Tracked paths {tt['tracked_paths_created']}; outside-repo scratch {tt['outside_repo_scratch_count']}; removed verified **{tt['outside_repo_scratch_removed']}**; leftovers {tt['leftovers']}; external tooling {tt['external_tooling_created']}.")
    lines += ["", "## Gaps / non-claims", ""]
    for g in result.get("gaps", []):
        lines.append(f"- {g}")
    lines.append("")
    return "\n".join(lines)


def _source_tree_hashes(root: Path, repo_root: Path) -> Dict[str, Any]:
    files: Dict[str, str] = {}
    missing: List[str] = []
    if not root.is_dir():
        return {"root": str(root), "files": {}, "missing": [str(root)], "tree_sha256": None, "file_count": 0}
    for p in sorted(root.rglob("*")):
        if "__pycache__" in p.parts:
            continue
        if p.is_file():
            rel = str(p.relative_to(repo_root))
            files[rel] = sha256_file(p)
    return {
        "root": str(root),
        "files": files,
        "missing": missing,
        "tree_sha256": sha256_json(files),
        "file_count": len(files),
    }


def run_blood_current_source_check(
    *,
    eval_dir: Path,
    out_dir: Path,
    toolchain_root: Optional[Path] = None,
    build_timeout_s: float = BOUNDS["default_build_timeout_s"],
    timeout_s: float = BOUNDS["default_timeout_s"],
    memory_mb: int = BOUNDS["default_memory_mb"],
    accel: str = "tcg",
) -> Dict[str, Any]:
    """Explicit fail-closed integration check of CURRENT Blood sources.

    Never skips, never substitutes historical artifacts, and never falls back to
    a legacy emitter. Reports exact dependencies and the first current failure.
    """
    eval_dir = eval_dir.resolve()
    repo_root = eval_dir.parent.resolve()
    if not (is_inside(out_dir, eval_dir) or is_under_approved_temp(out_dir)):
        raise SafetyViolation(f"current-source check output must stay inside evaluation/ or approved scratch: {out_dir}")
    if out_dir.exists():
        raise SafetyViolation(f"current-source check output directory already exists: {out_dir}")
    if timeout_s < BOUNDS["min_timeout_s"] or timeout_s > BOUNDS["max_timeout_s"]:
        raise EvalError(f"timeout_s must be within [{BOUNDS['min_timeout_s']}, {BOUNDS['max_timeout_s']}]")
    if memory_mb < BOUNDS["min_memory_mb"] or memory_mb > BOUNDS["max_memory_mb"]:
        raise EvalError(f"memory_mb must be within [{BOUNDS['min_memory_mb']}, {BOUNDS['max_memory_mb']}]")
    if accel != "tcg":
        raise EvalError("current-source check supports accel=tcg only")
    if build_timeout_s < BOUNDS["min_build_timeout_s"] or build_timeout_s > BOUNDS["max_build_timeout_s"]:
        raise EvalError(f"build_timeout_s must be within [{BOUNDS['min_build_timeout_s']}, {BOUNDS['max_build_timeout_s']}]")
    out_dir.mkdir(parents=True, exist_ok=False)
    artifacts_dir = out_dir / "artifacts"
    artifacts_dir.mkdir()
    run_id = f"blood-current-source-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}-{secrets.token_hex(3)}"
    work_root = (approved_scratch_base() / run_id).resolve()
    if not is_under_approved_temp(work_root):
        raise SafetyViolation(f"current-source work root outside approved scratch: {work_root}")
    work_root.mkdir(parents=True, exist_ok=False)
    registry = TempToolingRegistry(evaluation_dir=eval_dir, work_root=work_root)
    registry.register(work_root, kind="blood_current_source_work_root", note=run_id)
    captures_dir = work_root / "captures"
    captures_dir.mkdir()
    try:
        toolchain = _resolve_toolchain_root_for(eval_dir, toolchain_root)
        blood = Path(os.environ.get("BLOOD") or (toolchain / "v0.0.23" / "blood"))
        qemu_version = _qemu_version()
        sandbox_info = sandbox_availability()
        boot_test_script = repo_root / "boot/test.sh"
        script_text = boot_test_script.read_text(encoding="utf-8", errors="replace") if boot_test_script.is_file() else ""
        standalone_values = sorted(set(re.findall(r"BLOOD_DEV_STANDALONE=([A-Za-z0-9_]+)", script_text)))
        payload_build_mode = standalone_values[0] if standalone_values else "1"
        source_roots = {
            "boot/kernel": repo_root / "boot/kernel",
            "boot/tests/negative": repo_root / "boot/tests/negative",
            "toolchain/boot_emit": repo_root / "toolchain/boot_emit",
        }
        source_trees = {name: _source_tree_hashes(path, repo_root) for name, path in source_roots.items()}
        missing_sources = [name for name, st in source_trees.items() if st["file_count"] == 0]
        temp_deps_llvm = toolchain / "temp-deps" / "root" / "usr" / "lib" / "llvm-21" / "bin"
        blood_available = blood.is_file() and os.access(blood, os.X_OK)
        blood_version = None
        if blood_available:
            try:
                vp = subprocess.run([str(blood), "--version"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=5, check=False, text=True)
                blood_version = (vp.stdout or "").strip().splitlines()[:2]
            except (OSError, subprocess.SubprocessError):
                blood_version = None
        dependencies = {
            "blood_compiler": {
                "path": str(blood),
                "available": blood_available,
                "sha256": _sha(blood),
                "version": blood_version,
                "required": True,
                "fallback_allowed": False,
            },
            "toolchain_root": str(toolchain),
            "llvm_bin": {"path": str(temp_deps_llvm), "exists": temp_deps_llvm.is_dir(), "prepended_to_path": temp_deps_llvm.is_dir()},
            "qemu": {"binary": QEMU_BINARY, "version": qemu_version, "available": bool(qemu_version)},
            "bwrap": sandbox_info,
            "sources": {
                "trees": source_trees,
                "missing": missing_sources,
                "boot_test_sh": {
                    "path": "boot/test.sh",
                    "exists": boot_test_script.is_file(),
                    "sha256": _sha(boot_test_script),
                    "standalone_values": standalone_values,
                    "payload_build_mode": payload_build_mode,
                },
            },
            "current_source_rebuild_attempted": True,
            "historical_artifacts_used": False,
            "legacy_emitter_fallback_used": False,
            "skipped": False,
            "exact_dependency_report": [
                f"tool:python3 stdlib runner",
                f"tool:qemu-system-x86_64 path={QEMU_BINARY} version={qemu_version}",
                f"tool:blood path={blood} sha256={_sha(blood)} version={blood_version} available={blood_available}",
                f"toolchain_root path={toolchain} llvm_bin={temp_deps_llvm} llvm_bin_exists={temp_deps_llvm.is_dir()}",
                f"source_tree:boot/kernel files={source_trees['boot/kernel']['file_count']} tree_sha256={source_trees['boot/kernel']['tree_sha256']}",
                f"source_tree:boot/tests/negative files={source_trees['boot/tests/negative']['file_count']} tree_sha256={source_trees['boot/tests/negative']['tree_sha256']}",
                f"source_tree:toolchain/boot_emit files={source_trees['toolchain/boot_emit']['file_count']} tree_sha256={source_trees['toolchain/boot_emit']['tree_sha256']}",
                f"script:boot/test.sh sha256={_sha(boot_test_script)} standalone_values={standalone_values}",
            ],
        }
        base_result: Dict[str, Any] = {
            "schema_version": RESULT_SCHEMA_VERSION,
            "framework": {"name": FRAMEWORK_NAME, "version": FRAMEWORK_VERSION},
            "run_id": run_id,
            "generated_utc": utc_now(),
            "kind": "blood_current_source_check",
            "blood_smoke_version": BLOOD_SMOKE_VERSION,
            "status": "current_source_failure",
            "failure_closed": True,
            "skipped": False,
            "failure_reason": None,
            "current_source_rebuild_attempted": True,
            "historical_artifact_substitution_used": False,
            "legacy_emitter_fallback_used": False,
            "legacy_source_replacement_attempted": False,
            "labels": {
                "evidence_scope": CURRENT_SOURCE_EVIDENCE_SCOPE,
                "current_source_integration_check": True,
                "current_source_rebuild_attempted": True,
                "historical_artifact_substitution_used": False,
                "legacy_emitter_fallback_used": False,
                "skipped": False,
                "is_historical_artifact_only": False,
                "is_blood_payload_smoke_result": False,
                "serial_readiness_verified": False,
                "os_boot_measured": False,
                "os_image_booted": False,
                "host_process_baseline": False,
                "comparative_claim_allowed": False,
                "interpretation": "Explicit fail-closed integration check of CURRENT boot/toolchain sources with pinned Blood compiler in isolated scratch; failures are reported, never skipped, and never masked by historical artifacts or legacy emitters.",
            },
            "dependencies": dependencies,
            "commands_executed": [],
            "current_failure": None,
            "qemu_smoke_cases": [],
            "historical_artifacts_used": False,
            "rebuild_scope": "isolated_scratch_host_build_not_sandboxed",
            "artifacts": {"files": [], "historical_artifact_references_used": []},
            "resource_limits_and_sandbox": {
                "qemu_timeout_s": timeout_s,
                "qemu_memory_mb": memory_mb,
                "qemu_vcpus": 1,
                "qemu_cpu": "qemu64",
                "qemu_accel": accel,
                "qemu_network": "-nic none",
                "qemu_nodefaults": True,
                "qemu_serial": "none",
                "sandbox_available": sandbox_info.get("usable"),
                "build_timeout_s": build_timeout_s,
                "scratch_root": str(approved_scratch_base()),
                "isolated_cache_required": True,
                "host_shares": [],
            },
            "reproducibility": {
                "current_source_dependency": True,
                "command_contract": "copied current boot/kernel, boot/tests/negative, toolchain/boot_emit; check/build with pinned Blood compiler; isolated BLOOD_CACHE_DIR mode 0700; emit + sandboxed QEMU exact exits; no fallback",
                "blood_compiler_sha256": _sha(blood),
                "blood_compiler_version": blood_version,
                "qemu_version": qemu_version,
                "source_tree_hashes": {k: v["tree_sha256"] for k, v in source_trees.items()},
                "boot_test_sh_sha256": _sha(boot_test_script),
            },
            "gaps": [
                "Current-source integration check is NOT historical artifact verification and NOT an OS/kernel/userland boot or equivalence claim.",
                "No fallback: historical artifacts and legacy emitter are never used to mask current-source failure; missing dependencies/source fail closed rather than skip.",
                "Build steps execute pinned host Blood compiler and host LLVM/LLD temp-deps outside the QEMU sandbox; QEMU cases are sandboxed; scratch is removed.",
            ],
        }

        def finish(result: Dict[str, Any]) -> Dict[str, Any]:
            for p in sorted(artifacts_dir.iterdir()):
                if p.is_file():
                    result["artifacts"]["files"].append({"path": f"artifacts/{p.name}", "sha256": sha256_file(p), "bytes": p.stat().st_size})
            result["temporary_tooling"] = _finalize_tooling(out_dir, registry, work_root)
            write_json(out_dir / "evidence.json", result)
            (out_dir / "report.md").write_text(_render_current_source_report(result), encoding="utf-8")
            return _publicize_and_reload(eval_dir, out_dir)

        def record_command(label: str, argv: List[str], cwd: Path, *, env: Dict[str, str], log_path: Path) -> Dict[str, Any]:
            res = _run_build_command(argv, cwd=cwd, env=env, timeout_s=build_timeout_s, log_path=log_path)
            artifact = _copy_artifact(log_path, artifacts_dir, f"current-source-{label}.log", f"current_source_{label}_log")
            full_text = log_path.read_text(encoding="utf-8", errors="replace") if log_path.exists() else ""
            entry = {
                "label": label,
                "argv": argv,
                "cwd": str(cwd),
                "returncode": res["returncode"],
                "timed_out": res["timed_out"],
                "wall_s": res["wall_s"],
                "output_preview": res["output_preview"],
                "diagnostic_excerpt": summarize_text(full_text.strip(), 4000),
                "log_artifact": artifact["path"],
                "log_sha256": artifact["sha256"],
            }
            base_result["commands_executed"].append(entry)
            return entry

        # Fail-closed dependency checks (never skip, never fallback).
        dependency_failure = None
        if not blood_available:
            dependency_failure = "dependency_missing:blood_compiler"
        elif not qemu_version:
            dependency_failure = "dependency_missing:qemu-system-x86_64"
        elif missing_sources:
            dependency_failure = "dependency_missing:source:" + ",".join(missing_sources)
        if dependency_failure:
            base_result["status"] = "current_source_failure"
            base_result["failure_reason"] = dependency_failure
            base_result["failure_closed"] = True
            base_result["skipped"] = False
            base_result["current_failure"] = {
                "stage": "dependency_preflight",
                "command": None,
                "failure_reason": dependency_failure,
                "exit_code": None,
                "timed_out": False,
                "diagnostic_excerpt": dependency_failure,
            }
            return finish(base_result)

        # Copy current sources into isolated scratch; historical artifacts not copied/used.
        rebuild_root = work_root / "rebuild"
        rebuild_root.mkdir(parents=True)
        cache_dir = rebuild_root / "cache"
        cache_dir.mkdir(mode=0o700)
        os.chmod(cache_dir, 0o700)
        home_dir = rebuild_root / "home"
        home_dir.mkdir()
        tmp_dir = rebuild_root / "tmp"
        tmp_dir.mkdir()
        src_root = rebuild_root / "src"
        for name, src in source_roots.items():
            dest = src_root / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copytree(src, dest)
        work = rebuild_root / "work"
        work.mkdir()
        path_parts = []
        if temp_deps_llvm.is_dir():
            path_parts.append(str(temp_deps_llvm))
        path_parts.append("/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
        base_env = {
            "PATH": ":".join(path_parts),
            "HOME": str(home_dir),
            "TMPDIR": str(tmp_dir),
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "BLOODOS_WORKSPACE_ROOT": workspace_env(evaluation_dir=repo_root / "evaluation")["BLOODOS_WORKSPACE_ROOT"],
            "BLOODOS_TOOLCHAIN": str(toolchain),
            "BLOOD": str(blood),
            "BLOOD_CACHE_DIR": str(cache_dir),
        }
        logs_dir = rebuild_root / "logs"
        logs_dir.mkdir()
        base_result["isolated_cache"] = {"path_created_in_scratch_mode": oct(stat.S_IMODE(cache_dir.stat().st_mode)), "shared_cache_untouched_by_env": True}
        base_result["copied_sources"] = {"source_roots": list(source_roots), "copied_into_scratch": True, "historical_artifacts_substituted": False}

        kernel_dir = src_root / "boot/kernel"
        negative_dir = src_root / "boot/tests/negative"
        emitter_dir = src_root / "toolchain/boot_emit"
        payload = work / "kernel-payload.elf"
        neg_payload = work / "negative-payload.elf"
        boot_emit = work / "boot-emit"
        positive_image = work / "boot-image.elf"
        negative_image = work / "negative-image.elf"
        skip_image = work / "skip-image.elf"
        build_plan = [
            ("blood_check_kernel", [str(blood), "check", "."], kernel_dir, None),
            ("build_kernel_payload", [str(blood), "build", "--dev", "boot.kernel.main", "-o", str(payload)], kernel_dir, payload_build_mode),
            ("blood_check_negative", [str(blood), "check", "."], negative_dir, None),
            ("build_negative_payload", [str(blood), "build", "--dev", "boot.negative.main", "-o", str(neg_payload)], negative_dir, payload_build_mode),
            ("blood_check_emitter", [str(blood), "check", "."], emitter_dir, None),
            ("build_boot_emit", [str(blood), "build", "--dev", "boot.emit.main", "-o", str(boot_emit)], emitter_dir, None),
        ]
        for label, argv, cwd, backend_mode in build_plan:
            env = dict(base_env)
            if backend_mode is not None:
                env["BLOOD_DEV_BACKEND"] = "x64"
                env["BLOOD_DEV_STANDALONE"] = backend_mode
            entry = record_command(label, argv, cwd, env=env, log_path=logs_dir / f"{label}.log")
            if entry["timed_out"] or entry["returncode"] != 0:
                base_result["status"] = "current_source_timeout" if entry["timed_out"] else "current_source_failure"
                base_result["failure_closed"] = True
                base_result["failure_reason"] = f"current_source_command_failed:{label}:rc={entry['returncode']}:timeout={entry['timed_out']}"
                base_result["current_failure"] = {
                    "stage": "current_source_build",
                    "command": label,
                    "argv": argv,
                    "exit_code": entry["returncode"],
                    "timed_out": entry["timed_out"],
                    "diagnostic_excerpt": entry["diagnostic_excerpt"],
                    "log_artifact": entry["log_artifact"],
                    "log_sha256": entry["log_sha256"],
                    "cwd_relative": str(cwd).replace(str(src_root), "{SCRATCH_SRC}"),
                }
                return finish(base_result)
        if not (payload.is_file() and neg_payload.is_file() and boot_emit.is_file()):
            base_result["status"] = "current_source_failure"
            base_result["failure_closed"] = True
            base_result["failure_reason"] = "current_source_build_output_missing"
            base_result["current_failure"] = {"stage": "current_source_build", "command": None, "failure_reason": "build_output_missing", "exit_code": None, "timed_out": False, "diagnostic_excerpt": "expected built payloads/emitter missing"}
            return finish(base_result)
        os.chmod(boot_emit, 0o700)
        emit_plan = [
            ("emit_positive_current", [str(boot_emit), str(payload), str(positive_image)]),
            ("emit_negative_current", [str(boot_emit), str(neg_payload), str(negative_image)]),
            ("emit_skip_call_current", [str(boot_emit), str(payload), str(skip_image), "--skip-call"]),
        ]
        for label, argv in emit_plan:
            entry = record_command(label, argv, emitter_dir, env=base_env, log_path=logs_dir / f"{label}.log")
            if entry["timed_out"] or entry["returncode"] != 0 or not Path(argv[2]).is_file():
                base_result["status"] = "current_source_timeout" if entry["timed_out"] else "current_source_failure"
                base_result["failure_closed"] = True
                base_result["failure_reason"] = f"current_source_emit_failed:{label}:rc={entry['returncode']}:timeout={entry['timed_out']}"
                base_result["current_failure"] = {
                    "stage": "current_source_emit",
                    "command": label,
                    "argv": argv,
                    "exit_code": entry["returncode"],
                    "timed_out": entry["timed_out"],
                    "diagnostic_excerpt": entry["diagnostic_excerpt"],
                    "log_artifact": entry["log_artifact"],
                    "log_sha256": entry["log_sha256"],
                }
                return finish(base_result)
        # Persist built artifact references (bounded; small ELF files) and check historical pins as info only.
        for path, name, role in [
            (payload, "current-source-kernel-payload.elf", "current_source_kernel_payload"),
            (positive_image, "current-source-boot-image.elf", "current_source_boot_image"),
            (negative_image, "current-source-negative-image.elf", "current_source_negative_image"),
            (skip_image, "current-source-skip-call-image.elf", "current_source_skip_call_image"),
        ]:
            base_result["artifacts"]["files"].append(_copy_artifact(path, artifacts_dir, name, role))
        base_result["current_built_artifact_hashes"] = {
            "kernel_payload_sha256": _sha(payload),
            "boot_image_sha256": _sha(positive_image),
            "negative_image_sha256": _sha(negative_image),
            "skip_call_image_sha256": _sha(skip_image),
            "boot_image_matches_historical_pin": _sha(positive_image) == EXPECTED_BLOOD_IMAGE_SHA256,
            "kernel_payload_matches_historical_pin": _sha(payload) == EXPECTED_BLOOD_PAYLOAD_SHA256,
        }
        # QEMU exact-exit smoke for current-built artifacts (sandboxed; no fallback).
        qemu_cases = [
            ("current_source_positive", positive_image, EXPECTED_POSITIVE_EXIT, None, "compiled Blood main returning 42 -> exact 85"),
            ("current_source_negative_41", negative_image, EXPECTED_NEGATIVE_41_EXIT, None, "alternate 41 -> exact 83"),
            ("current_source_skip_call", skip_image, EXPECTED_SKIP_CALL_EXIT, None, "--skip-call -> exact 1"),
            ("current_source_raw_elf64_rejected", payload, EXPECTED_RAW_ELF64_REJECT_EXIT, EXPECTED_RAW_ELF64_STDERR, "raw ELF64 rejected exact 1"),
        ]
        for case_id, image, expected_exit, stderr_sub, desc in qemu_cases:
            case = _run_smoke_case(
                case_id=case_id,
                description=desc,
                image_path=image,
                expected_exit=expected_exit,
                expected_hash=None,
                expected_stderr_substring=stderr_sub,
                timeout_s=timeout_s,
                memory_mb=memory_mb,
                accel=accel,
                work_root=work_root,
                captures_dir=captures_dir,
                artifacts_dir=artifacts_dir,
            )
            base_result["qemu_smoke_cases"].append(case)
        failed_cases = [c for c in base_result["qemu_smoke_cases"] if c.get("status") != "pass"]
        if failed_cases:
            timed_out = any(c.get("status") == "timeout" for c in failed_cases)
            base_result["status"] = "current_source_timeout" if timed_out else "current_source_failure"
            base_result["failure_closed"] = True
            base_result["failure_reason"] = "current_source_qemu_cases_failed:" + ",".join(
                f"{c['case_id']}:{c['status']}:{c.get('failure_reason')}" for c in failed_cases
            )
            base_result["current_failure"] = {
                "stage": "current_source_qemu",
                "command": failed_cases[0]["case_id"],
                "exit_code": failed_cases[0].get("observed_exit"),
                "timed_out": failed_cases[0].get("timed_out"),
                "diagnostic_excerpt": failed_cases[0].get("stderr_preview") or failed_cases[0].get("failure_reason"),
            }
            return finish(base_result)
        base_result["status"] = "current_source_pass"
        base_result["failure_closed"] = False
        base_result["failure_reason"] = None
        base_result["current_source_checks_passed"] = True
        return finish(base_result)
    except Exception:
        registry.cleanup(work_root)
        try:
            work_root.parent.rmdir()
        except OSError:
            pass
        raise


def _render_current_source_report(result: Dict[str, Any]) -> str:
    lines = [
        "# Current Blood Source Integration Check (fail-closed)",
        "",
        f"- Run ID: `{result['run_id']}`",
        f"- Status: **{result['status']}**; failure_closed: **{result.get('failure_closed')}**; skipped: **{result.get('skipped')}**",
        f"- Failure reason: `{result.get('failure_reason')}`",
        f"- Scope: `{result['labels']['evidence_scope']}`",
        f"- Interpretation: {result['labels']['interpretation']}",
        f"- Historical artifacts used: **{result.get('historical_artifacts_used')}**; legacy emitter fallback: **{result.get('legacy_emitter_fallback_used')}**; current source rebuild attempted: **{result.get('current_source_rebuild_attempted')}**",
        "",
        "## Exact dependencies",
        "",
    ]
    for line in result["dependencies"].get("exact_dependency_report", []):
        lines.append(f"- {line}")
    lines.append(f"- blood compiler available: {result['dependencies']['blood_compiler']['available']}; sha256: `{result['dependencies']['blood_compiler']['sha256']}`; version: {result['dependencies']['blood_compiler']['version']}")
    for name, tree in result["dependencies"]["sources"]["trees"].items():
        lines.append(f"- source tree `{name}`: files={tree['file_count']} tree_sha256=`{tree['tree_sha256']}`")
    lines += ["", "## Commands executed (bounded, isolated scratch)", ""]
    for c in result.get("commands_executed", []):
        lines.append(f"- `{c['label']}`: rc={c['returncode']} timed_out={c['timed_out']} wall={c['wall_s']}s log=`{c.get('log_artifact')}`")
        if c["returncode"] != 0 or c["timed_out"]:
            lines.append("  - diagnostic excerpt:")
            for dl in (c.get("diagnostic_excerpt") or "").splitlines()[:40]:
                lines.append(f"    - {dl}")
    cf = result.get("current_failure")
    if cf:
        lines += ["", "## Current failure (reported, not hidden)", ""]
        for k, v in cf.items():
            lines.append(f"- {k}: `{v}`")
    if result.get("qemu_smoke_cases"):
        lines += ["", "## Current-built QEMU smoke cases", ""]
        for c in result["qemu_smoke_cases"]:
            lines.append(f"- `{c.get('case_id')}` status={c.get('status')} expected_exit={c.get('expected_exit')} observed_exit={c.get('observed_exit')} timed_out={c.get('timed_out')} failure_reason={c.get('failure_reason')}")
    lines += ["", "## Artifacts and hashes", ""]
    for a in result.get("artifacts", {}).get("files", []):
        lines.append(f"- `{a['path']}` sha256 `{a['sha256']}` bytes {a['bytes']}")
    lines += ["", "## Temporary tooling removal", ""]
    tt = result.get("temporary_tooling", {})
    lines.append(f"- Tracked paths {tt.get('tracked_paths_created')}; outside-repo scratch {tt.get('outside_repo_scratch_count')}; removed verified **{tt.get('outside_repo_scratch_removed')}**; leftovers {tt.get('leftovers')}; external tooling {tt.get('external_tooling_created')}.")
    lines += ["", "## Gaps / non-claims", ""]
    for g in result.get("gaps", []):
        lines.append(f"- {g}")
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# v2 freestanding boot milestone current-source evaluation
# (provisioned warm toolchain + verified heavy scope + isolated boot/test.sh copy)
# ---------------------------------------------------------------------------

V2_SOURCE_DIR_CLOSURE = [
    "boot/kernel",
    "boot/tests/negative",
    "boot/tests/overflow",
    "toolchain/boot_emit",
    "toolchain/patches",
    "toolchain/scripts",
    "components/memory",
]
V2_SOURCE_FILE_CLOSURE = [
    "boot/test.sh",
    "boot/expected-sha256sums",
    "boot/MEMORY-HANDOFF.md",
    "boot/README.md",
    "toolchain/README.md",
    "toolchain/PROVENANCE.md",
]
V2_HEAVY_SERIAL_ENV = {
    "MAKEFLAGS": "-j1",
    "MFLAGS": "-j1",
    "CMAKE_BUILD_PARALLEL_LEVEL": "1",
    "CARGO_BUILD_JOBS": "1",
    "GOMAXPROCS": "1",
    "BLOODOS_BUILD_JOBS": "1",
    "BLOODOS_HEAVY_SERIAL": "1",
}
V2_REQUIRED_BOOT_TEST_MARKERS = [
    ("guest_payload_purity", r"^PASS guest payloads are ELF64 static with no syscall opcodes; overflow trap stub present$"),
    ("image_structure_bytecopy", r"^PASS image multiboot header/checksum, PT_LOAD alignment and payload byte-copy verified$"),
    ("pinned_artifact_hashes", r"^PASS artifact hashes match pinned boot/expected-sha256sums$"),
    ("published_artifacts", r"^PASS published boot/out/boot-image.elf, kernel-payload.elf and SHA256SUMS$"),
    ("raw_elf64_diagnostic", r"^PASS raw ELF64 rejection diagnostic matches QEMU loader$"),
    ("qemu_version_pinned", r"^PASS QEMU version pinned \(QEMU emulator version 10\.2\.1"),
    ("provisioned_toolchain", r"^PASS provisioned patched freestanding compiler and std-store$"),
    ("memory_mirror", r"^PASS guest memory.blood matches pinned component source"),
]


def _v2_heavy_gate_snapshot(env: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    """Verify the exact heavy_job.py child-scope env/cgroup contract (read-only)."""
    env = os.environ if env is None else env
    uid = os.getuid()
    expected_scope = f"bloodos-heavy-{uid}.scope"
    reasons: List[str] = []
    env_observed = {k: env.get(k) for k in V2_HEAVY_SERIAL_ENV}
    env_ok = True
    for k, want in V2_HEAVY_SERIAL_ENV.items():
        if env.get(k) != want:
            env_ok = False
            reasons.append(f"env:{k}={env.get(k)!r}_expected_{want!r}")
    if env.get("BLOODOS_BUILD_JOBS") != "1":
        env_ok = False
    cgroup_rel = None
    cgroup_base = None
    cgroup_ok = False
    limits_observed: Dict[str, Any] = {}
    limits_ok = False
    try:
        for line in Path("/proc/self/cgroup").read_text(encoding="utf-8").splitlines():
            if line.startswith("0::"):
                cgroup_rel = line[3:].strip() or "/"
                break
        if cgroup_rel:
            cgroup_base = Path(cgroup_rel).name
            if cgroup_base == expected_scope:
                cgroup_ok = True
            else:
                reasons.append(f"cgroup_basename={cgroup_base}_expected_{expected_scope}")
            cg_dir = Path("/sys/fs/cgroup") / cgroup_rel.lstrip("/")
            if cg_dir.is_dir():
                expected_limits = {
                    "memory.max": "4294967296",
                    "memory.high": "3221225472",
                    "memory.swap.max": "0",
                    "pids.max": "256",
                }
                for field, want in expected_limits.items():
                    fp = cg_dir / field
                    val = fp.read_text(encoding="utf-8").strip() if fp.is_file() else None
                    limits_observed[field] = val
                    if val != want:
                        reasons.append(f"limit:{field}={val!r}_expected_{want!r}")
                limits_ok = all(limits_observed.get(k) == v for k, v in expected_limits.items())
                limits_observed["cgroup_dir"] = str(cg_dir)
            else:
                reasons.append(f"cgroup_dir_missing:{cg_dir}")
        else:
            reasons.append("no_cgroup_v2_0::_entry")
    except OSError as exc:
        reasons.append(f"cgroup_read_error:{type(exc).__name__}:{exc}")
    verified = bool(env_ok and cgroup_ok and limits_ok and not reasons)
    return {
        "verified": verified,
        "expected_scope": expected_scope,
        "serial_env_expected": dict(V2_HEAVY_SERIAL_ENV),
        "serial_env_observed": env_observed,
        "serial_env_ok": env_ok,
        "cgroup_rel": cgroup_rel,
        "cgroup_basename": cgroup_base,
        "cgroup_ok": cgroup_ok,
        "limits_observed": limits_observed,
        "limits_ok": limits_ok,
        "reasons": reasons,
        "nested_scope_launched": False,
        "gate_requirement": "run the evaluation child under python3 -B coordination/scripts/heavy_job.py run -- <command> after preflight; inside the verified scope this check never launches a nested scope",
    }


def parse_blood_multiboot_structure_v2(image_bytes: bytes) -> Dict[str, Any]:
    """Validate v2 multiboot ELF32 structure/purity independent of exit code."""
    summary = parse_blood_multiboot_structure(image_bytes)
    summary["version_contract"] = "v2-freestanding"
    issues = list(summary.get("issues", []))
    # parse_blood_multiboot_structure already enforces flags in {0,2} and flags2 checksum.
    if summary.get("multiboot_flags") != 2:
        issues.append(f"multiboot_flags_{summary.get('multiboot_flags')}_expected_2_v2")
    if summary.get("e_entry") != 0x100010:
        issues.append(f"entry_{summary.get('e_entry')}_expected_0x100010")
    if summary.get("multiboot_header_offset") != 0x1000:
        issues.append(f"multiboot_offset_{summary.get('multiboot_header_offset')}_expected_0x1000")
    if len(image_bytes) < 52:
        summary["valid_header_v2"] = False
        summary["issues"] = issues
        return summary
    e_phoff = struct.unpack_from("<I", image_bytes, 28)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", image_bytes, 42)
    segments: List[Dict[str, int]] = []
    if e_phnum != 5:
        issues.append(f"phnum_{e_phnum}_expected_5")
    if e_phentsize != 32 or e_phoff + e_phnum * e_phentsize > len(image_bytes):
        issues.append("phdr_table_out_of_range")
    else:
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = struct.unpack_from("<IIIIIIII", image_bytes, off)
            if p_type != 1:
                issues.append(f"phdr_{i}_type_{p_type}_not_PT_LOAD")
                continue
            if p_offset % 4096 != 0 or p_vaddr % 4096 != 0:
                issues.append(f"phdr_{i}_unaligned")
            if p_vaddr != p_paddr:
                issues.append(f"phdr_{i}_paddr_ne_vaddr")
            if p_filesz != p_memsz:
                issues.append(f"phdr_{i}_filesz_ne_memsz")
            if p_flags not in (4, 5, 6):
                issues.append(f"phdr_{i}_flags_{p_flags}_not_R_RX_or_RW_NX")
            if (p_flags & 1) and (p_flags & 2):
                issues.append(f"phdr_{i}_WX_forbidden")
            if p_offset + p_filesz > len(image_bytes):
                issues.append(f"phdr_{i}_past_eof")
            segments.append({"index": i, "offset": p_offset, "vaddr": p_vaddr, "filesz": p_filesz, "memsz": p_memsz, "flags": p_flags, "align": p_align})
    if segments and segments[0]["offset"] != 0x1000:
        issues.append(f"first_segment_offset_{hex(segments[0]['offset'])}_expected_0x1000")
    # Compiler-generated payload-window executable segments use the independent
    # instruction-aware scanner so valid 0f05 bytes inside immediates/displacements are
    # data, not false-positive syscall opcodes. The fixed hand-encoded boot-bridge/table
    # segment is outside this payload decoder and remains a documented version-check boundary.
    for kind, seg_index in x86_code_purity.scan_segments(
        image_bytes, [s for s in segments if s["vaddr"] >= 0x400000]
    ):
        if kind == "syscall":
            issues.append(f"syscall_opcode_0f05_in_exec_segment_{seg_index}")
        else:
            issues.append(f"exec_code_{kind}_in_segment_{seg_index}")
    summary["segments"] = segments
    summary["valid_header_v2"] = len(issues) == 0
    summary["issues"] = issues
    # Keep legacy valid_header reflecting v2 contract too for callers.
    summary["valid_header"] = len(issues) == 0
    return summary


def parse_blood_payload_structure_v2(payload_bytes: bytes, *, payload_image_bytes: Optional[bytes] = None, image_segments: Optional[List[Dict[str, int]]] = None) -> Dict[str, Any]:
    summary = parse_blood_payload_structure(payload_bytes, expected_entry=0x402000)
    summary["version_contract"] = "v2-freestanding"
    issues = list(summary.get("issues", []))
    if summary.get("e_entry") != 0x402000:
        issues.append(f"entry_{summary.get('e_entry')}_expected_0x402000")
    code_segments: List[Dict[str, int]] = []
    if len(payload_bytes) >= 64:
        e_phoff = struct.unpack_from("<Q", payload_bytes, 32)[0]
        e_phentsize, e_phnum = struct.unpack_from("<HH", payload_bytes, 54)
        loads: List[Dict[str, int]] = []
        if e_phoff + e_phnum * e_phentsize > len(payload_bytes):
            issues.append("payload_phdr_out_of_range")
        else:
            for i in range(e_phnum):
                off = e_phoff + i * e_phentsize
                p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from("<IIQQQQQQ", payload_bytes, off)
                if p_type != 1:
                    if p_type in (2, 3):
                        issues.append(f"payload_forbidden_phdr_{p_type}")
                    continue
                if p_vaddr != p_paddr or p_filesz != p_memsz or p_align != 4096:
                    issues.append(f"payload_phdr_{i}_addr_size_align")
                if p_flags not in (4, 5):
                    issues.append(f"payload_phdr_{i}_flags_{p_flags}")
                if p_offset + p_filesz > len(payload_bytes):
                    issues.append(f"payload_phdr_{i}_past_eof")
                code_segments.append({"index": i, "offset": p_offset, "vaddr": p_vaddr, "filesz": p_filesz, "flags": p_flags})
                loads.append({"vaddr": p_vaddr, "filesz": p_filesz, "flags": p_flags, "offset": p_offset})
            for kind, seg_index in x86_code_purity.scan_segments(payload_bytes, code_segments):
                if kind == "syscall":
                    issues.append(f"payload_syscall_opcode_in_exec_segment_{seg_index}")
                else:
                    issues.append(f"payload_exec_code_{kind}_in_segment_{seg_index}")
        summary["load_segments"] = loads
        # Freestanding startup stub/tail and overflow trap stub bytes.
        if summary.get("e_entry") == 0x402000:
            entry_off = None
            for seg in loads:
                if seg["vaddr"] <= 0x402000 < seg["vaddr"] + seg["filesz"]:
                    entry_off = seg["offset"] + (0x402000 - seg["vaddr"])
                    break
            expected_tail = b"\x0f\x0b\xf4\xeb\xfe" + b"\xcc" * 7
            expected_prefix = bytes.fromhex("31ed4883e4f0e8")
            if entry_off is None or entry_off + 23 > len(payload_bytes):
                issues.append("freestanding_entry_stub_out_of_range")
            else:
                stub = payload_bytes[entry_off:entry_off + 23]
                if not stub.startswith(expected_prefix):
                    issues.append("freestanding_start_stub_mismatch")
                if stub[11:23] != expected_tail:
                    issues.append("freestanding_start_tail_mismatch")
        if b"\xbf\x01\x00\x00\x00\x0f\x0b" not in payload_bytes:
            issues.append("freestanding_integer_overflow_trap_stub_missing")
        if payload_image_bytes is not None and image_segments is not None:
            by_va = {s["vaddr"]: s for s in image_segments}
            copied = 0
            for seg in loads:
                imgseg = by_va.get(seg["vaddr"])
                if imgseg is None:
                    issues.append(f"payload_vaddr_{hex(seg['vaddr'])}_missing_in_image")
                    continue
                if imgseg["filesz"] != seg["filesz"] or imgseg["flags"] != seg["flags"]:
                    issues.append(f"payload_mapping_mismatch_{hex(seg['vaddr'])}")
                    continue
                if payload_image_bytes[imgseg["offset"]:imgseg["offset"] + imgseg["filesz"]] != payload_bytes[seg["offset"]:seg["offset"] + seg["filesz"]]:
                    issues.append(f"payload_bytes_not_copied_verbatim_{hex(seg['vaddr'])}")
                    continue
                copied += 1
            if copied < 2:
                issues.append(f"payload_copied_segments_{copied}_expected_at_least_2")
    summary["valid_header_v2"] = len(issues) == 0
    summary["issues"] = issues
    summary["valid_header"] = len(issues) == 0
    return summary


def _v2_source_closure_hashes(repo_root: Path) -> Dict[str, Any]:
    files: Dict[str, str] = {}
    missing: List[str] = []
    for rel in V2_SOURCE_DIR_CLOSURE:
        root = repo_root / rel
        if not root.is_dir():
            missing.append(rel)
            continue
        for p in sorted(root.rglob("*")):
            if "__pycache__" in p.parts:
                continue
            if p.is_symlink():
                missing.append(str(p.relative_to(repo_root)) + ":symlink")
                continue
            if p.is_file():
                files[str(p.relative_to(repo_root))] = sha256_file(p)
    for rel in V2_SOURCE_FILE_CLOSURE:
        p = repo_root / rel
        if p.is_symlink():
            missing.append(rel + ":symlink")
        elif p.is_file():
            files[rel] = sha256_file(p)
        elif rel in ("boot/test.sh", "boot/expected-sha256sums"):
            missing.append(rel)
    return {"files": files, "file_count": len(files), "missing": missing, "tree_sha256": sha256_json(files)}


V2_ARCHIVED_CLOSURE_FILES = [
    "boot/test.sh",
    "boot/expected-sha256sums",
    "boot/kernel/main.blood",
    "boot/kernel/memory.blood",
    "boot/kernel/package.blood",
    "boot/tests/negative/main.blood",
    "boot/tests/negative/package.blood",
    "boot/tests/overflow/main.blood",
    "boot/tests/overflow/package.blood",
    "toolchain/boot_emit/main.blood",
    "toolchain/boot_emit/package.blood",
    "toolchain/patches/blood-freestanding.patch",
    "toolchain/scripts/provision_patched_toolchain.sh",
]

V3_SOURCE_DIR_CLOSURE = [
    "boot/kernel",
    "boot/tests/negative",
    "boot/tests/overflow",
    "boot/tests/hardening",
    "boot/hardening-fixtures",
    "boot/hardening-specs",
    "toolchain/boot_emit",
    "toolchain/patches",
    "toolchain/scripts",
    "components/memory",
]
V3_SOURCE_FILE_CLOSURE = [
    "boot/test.sh",
    "boot/expected-sha256sums.v3",
    "boot/MEMORY-HANDOFF.md",
    "boot/README.md",
    "boot/V3-INTEGRATION-HANDOFF.md",
    "toolchain/README.md",
    "toolchain/PROVENANCE.md",
]


def _parse_sha256_manifest(manifest_path: Path, root: Path) -> Dict[str, str]:
    manifest_path = Path(manifest_path)
    root = Path(root).resolve()
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise SafetyViolation(f"manifest missing or symlink: {manifest_path}")
    entries: Dict[str, str] = {}
    for raw in manifest_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) != 2 or len(parts[0]) != 64:
            raise SafetyViolation(f"malformed manifest line: {raw!r}")
        digest, rel = parts[0].lower(), parts[1].strip()
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise SafetyViolation(f"malformed manifest hash: {raw!r}")
        rel_path = Path(rel)
        if rel_path.is_absolute() or ".." in rel_path.parts or rel in entries:
            raise SafetyViolation(f"unsafe/duplicate manifest path: {rel!r}")
        entries[rel] = digest
    if not entries:
        raise SafetyViolation("empty manifest")
    return entries


def _validate_sha256_manifest_snapshot(
    root: Path,
    *,
    manifest_rel: str,
    manifest_pin: str,
    required_rel: List[str],
) -> Dict[str, Any]:
    root = Path(root).resolve()
    manifest_path = root / manifest_rel
    result: Dict[str, Any] = {
        "root": str(root),
        "manifest_rel": manifest_rel,
        "manifest_path": str(manifest_path),
        "manifest_sha256": None,
        "manifest_pin": manifest_pin,
        "manifest_pin_matches": False,
        "files": {},
        "file_count": 0,
        "missing": [],
        "mismatched": [],
        "unsafe": [],
        "all_verified": False,
        "failure_reason": None,
    }
    try:
        if root.is_symlink() or not root.is_dir():
            raise SafetyViolation("snapshot root missing/symlink")
        manifest_sha = _sha(manifest_path)
        result["manifest_sha256"] = manifest_sha
        result["manifest_pin_matches"] = bool(manifest_sha == manifest_pin)
        if not result["manifest_pin_matches"]:
            result["failure_reason"] = "snapshot_manifest_pin_mismatch"
            return result
        entries = _parse_sha256_manifest(manifest_path, root)
    except (OSError, SafetyViolation) as exc:
        result["failure_reason"] = f"snapshot_manifest_invalid:{type(exc).__name__}"
        return result
    result["files"] = dict(sorted(entries.items()))
    result["file_count"] = len(entries)
    for rel, want in sorted(entries.items()):
        p = root / rel
        if any(part.is_symlink() for part in [p, *p.parents] if root in part.parents or part == root):
            result["unsafe"].append(rel)
            continue
        if not is_inside(p, root):
            result["unsafe"].append(rel)
            continue
        if not p.is_file():
            result["missing"].append(rel)
            continue
        got = _sha(p)
        if got != want:
            result["mismatched"].append(rel)
    for rel in required_rel:
        if rel not in entries:
            result["missing"].append(rel)
    ok = (
        result["manifest_pin_matches"]
        and not result["missing"]
        and not result["mismatched"]
        and not result["unsafe"]
    )
    result["all_verified"] = ok
    if not ok:
        result["failure_reason"] = "snapshot_verification_failed:" + ",".join(
            [x for x in [("manifest_pin_mismatch" if not result["manifest_pin_matches"] else ""),
                          ("unsafe:" + ",".join(result["unsafe"]) if result["unsafe"] else ""),
                          ("missing:" + ",".join(result["missing"]) if result["missing"] else ""),
                          ("mismatched:" + ",".join(result["mismatched"]) if result["mismatched"] else "")] if x]
        )
    return result


def _validate_v2_archived_snapshot(repo_root: Path, *, archive_root: Optional[Path] = None) -> Dict[str, Any]:
    repo_root = Path(repo_root).resolve()
    root = Path(archive_root).resolve() if archive_root is not None else (repo_root / V2_ARCHIVE_ROOT_REL).resolve()
    snapshot = _validate_sha256_manifest_snapshot(
        root,
        manifest_rel="SHA256SUMS",
        manifest_pin=V2_ARCHIVE_MANIFEST_SHA256,
        required_rel=V2_ARCHIVED_CLOSURE_FILES,
    )
    snapshot["archive_root_rel"] = V2_ARCHIVE_ROOT_REL
    snapshot["expected_pins"] = {
        "boot_test_sh": (snapshot["files"].get("boot/test.sh"), V2_BOOT_TEST_SH_SHA256),
        "expected_sha256sums": (snapshot["files"].get("boot/expected-sha256sums"), V2_EXPECTED_SHA256SUMS_SHA256),
        "memory_source": (snapshot["files"].get("boot/kernel/memory.blood"), V2_MEMORY_SOURCE_SHA256),
        "patch": (snapshot["files"].get("toolchain/patches/blood-freestanding.patch"), V2_PATCH_SHA256),
        "provision_script": (snapshot["files"].get("toolchain/scripts/provision_patched_toolchain.sh"), V2_PROVISION_SCRIPT_EVIDENCE_SHA256),
    }
    pin_failures = [
        name for name, (got, want) in snapshot["expected_pins"].items() if got != want
    ]
    snapshot["expected_pin_failures"] = pin_failures
    if pin_failures:
        snapshot["all_verified"] = False
        snapshot["failure_reason"] = (snapshot.get("failure_reason") or "") + "expected_pin_mismatch:" + ",".join(pin_failures)
    closure_rel = sorted(snapshot["files"].items())
    snapshot["snapshot_tree_sha256"] = sha256_json(dict(closure_rel)) if snapshot["files"] else None
    return snapshot


def _restore_v2_archived_sources(repo_root: Path, dest_root: Path, *, archive_root: Optional[Path] = None) -> Dict[str, Any]:
    repo_root = Path(repo_root).resolve()
    dest_root = Path(dest_root).resolve()
    snap = _validate_v2_archived_snapshot(repo_root, archive_root=archive_root)
    if not snap["all_verified"]:
        raise SafetyViolation(f"pinned archived v2 snapshot failed validation: {snap.get('failure_reason')}")
    src_root = Path(snap["root"])
    copied: Dict[str, str] = {}
    for rel, want in sorted(snap["files"].items()):
        src = src_root / rel
        dest = dest_root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dest)
        got = _sha(dest)
        if got != want:
            raise SafetyViolation(f"restored archived source hash mismatch: {rel}")
        copied[rel] = got
    # boot/test.sh v2 requires components/memory/memory.blood byte-identical to boot/kernel/memory.blood.
    mem_rel = "boot/kernel/memory.blood"
    mem_dest = dest_root / "components/memory/memory.blood"
    mem_dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src_root / mem_rel, mem_dest)
    if _sha(mem_dest) != V2_MEMORY_SOURCE_SHA256:
        raise SafetyViolation("restored v2 memory mirror hash mismatch")
    copied["components/memory/memory.blood"] = _sha(mem_dest)
    return {"copied_hashes": copied, "copied_file_count": len(copied), "snapshot": snap}


def _apply_v2_checkout_cache_compat_shim(scratch_root: Path) -> Dict[str, Any]:
    """Adapt restored pinned v2 boot/test.sh cache env to checkout-local compiler guard.

    The archived v2 script explicitly exports BLOOD_CACHE_DIR inside the copied checkout,
    which the pinned compiler rejects inside a git worktree. Replace only that cache
    environment line with the v3-supported unset + XDG_CACHE_HOME in the same allowed
    scratch; all other archived bytes remain unchanged. Archive bytes stay pinned.
    """
    script = Path(scratch_root).resolve() / "boot/test.sh"
    original = script.read_text(encoding="utf-8")
    old_line = 'export BLOOD_CACHE_DIR="$S/cache"'
    new_lines = 'unset BLOOD_CACHE_DIR\nexport XDG_CACHE_HOME="$S/cache"'
    if original.count(old_line) != 1:
        raise SafetyViolation("archived v2 boot/test.sh cache env line not uniquely found")
    original_sha = sha256_bytes(original.encode("utf-8"))
    patched = original.replace(old_line, new_lines, 1)
    script.write_text(patched, encoding="utf-8")
    patched_sha = sha256_bytes(patched.encode("utf-8"))
    return {
        "applied": True,
        "target": "boot/test.sh",
        "reason": "pinned_compiler_rejects_explicit_BLOOD_CACHE_DIR_inside_git_worktree",
        "compatibility_shim": "unset BLOOD_CACHE_DIR; export XDG_CACHE_HOME=$S/cache",
        "archived_boot_test_sh_sha256": original_sha,
        "runtime_boot_test_sh_sha256": patched_sha,
        "only_cache_env_line_changed": True,
        "archive_bytes_preserved_pinned": original_sha == V2_BOOT_TEST_SH_SHA256,
    }


def _v3_source_closure_hashes(repo_root: Path) -> Dict[str, Any]:
    files: Dict[str, str] = {}
    missing: List[str] = []
    for rel in V3_SOURCE_DIR_CLOSURE:
        root = repo_root / rel
        if not root.is_dir():
            missing.append(rel)
            continue
        for p in sorted(root.rglob("*")):
            if "__pycache__" in p.parts:
                continue
            if p.is_symlink():
                missing.append(str(p.relative_to(repo_root)) + ":symlink")
                continue
            if p.is_file():
                files[str(p.relative_to(repo_root))] = sha256_file(p)
    for rel in V3_SOURCE_FILE_CLOSURE:
        p = repo_root / rel
        if p.is_symlink():
            missing.append(rel + ":symlink")
        elif p.is_file():
            files[rel] = sha256_file(p)
        elif rel in ("boot/test.sh", "boot/expected-sha256sums.v3"):
            missing.append(rel)
    return {"files": files, "file_count": len(files), "missing": missing, "tree_sha256": sha256_json(files)}


def _validate_v3_tracked_source(repo_root: Path) -> Dict[str, Any]:
    closure = _v3_source_closure_hashes(repo_root)
    files = closure["files"]
    expected_pins = {
        "boot_test_sh": (files.get("boot/test.sh"), V3_BOOT_TEST_SH_SHA256),
        "expected_sha256sums_v3": (files.get("boot/expected-sha256sums.v3"), V3_EXPECTED_SHA256SUMS_SHA256),
        "memory_source": (files.get("boot/kernel/memory.blood"), V3_MEMORY_SOURCE_SHA256),
        "component_memory_source": (files.get("components/memory/memory.blood"), V3_MEMORY_SOURCE_SHA256),
        "patch": (files.get("toolchain/patches/blood-freestanding.patch"), V3_PATCH_SHA256),
        "provision_script": (files.get("toolchain/scripts/provision_patched_toolchain.sh"), V3_PROVISION_SCRIPT_SHA256),
    }
    pin_failures = [name for name, (got, want) in expected_pins.items() if got != want]
    tree_ok = closure["tree_sha256"] == V3_TRACKED_SOURCE_CLOSURE_SHA256
    result = {
        "source_origin": "tracked_v3_source",
        "closure": closure,
        "expected_source_closure_sha256": V3_TRACKED_SOURCE_CLOSURE_SHA256,
        "source_closure_pin_matches": tree_ok,
        "expected_pins": expected_pins,
        "expected_pin_failures": pin_failures,
        "all_verified": bool(not closure["missing"] and not pin_failures and tree_ok),
    }
    if not result["all_verified"]:
        reasons = []
        if closure["missing"]:
            reasons.append("missing:" + ",".join(closure["missing"]))
        if pin_failures:
            reasons.append("pin_mismatch:" + ",".join(pin_failures))
        if not tree_ok:
            reasons.append("source_closure_tree_pin_mismatch")
        result["failure_reason"] = ",".join(reasons)
    else:
        result["failure_reason"] = None
    return result


def _validate_v3_tracked_artifacts(repo_root: Path) -> Dict[str, Any]:
    expected = {
        "boot_image": ("boot/out/v3/boot-image.elf", V3_BOOT_IMAGE_SHA256),
        "kernel_payload": ("boot/out/v3/kernel-payload.elf", V3_KERNEL_PAYLOAD_SHA256),
        "sha256sums": ("boot/out/v3/SHA256SUMS", V3_EXPECTED_SHA256SUMS_SHA256),
        "expected_sha256sums_v3": ("boot/expected-sha256sums.v3", V3_EXPECTED_SHA256SUMS_SHA256),
    }
    entries = []
    failures = []
    for key, (rel, want) in expected.items():
        p = repo_root / rel
        got = _sha(p)
        ok = p.is_file() and got == want
        if not ok:
            failures.append(key)
        entries.append({"id": key, "path": rel, "expected_sha256": want, "observed_sha256": got, "exists": p.is_file(), "verified": ok})
    return {"entries": entries, "all_verified": not failures, "failures": failures}


def parse_blood_multiboot_structure_v3(image_bytes: bytes) -> Dict[str, Any]:
    """Validate v3 multiboot ELF32 layout/purity independent of exit code."""
    summary = parse_blood_multiboot_structure(image_bytes)
    summary["version_contract"] = "v3-freestanding-handoff-v2"
    issues = list(summary.get("issues", []))
    if summary.get("multiboot_flags") != 2:
        issues.append(f"multiboot_flags_{summary.get('multiboot_flags')}_expected_2_v3")
    if summary.get("e_entry") != 0x100010:
        issues.append(f"entry_{summary.get('e_entry')}_expected_0x100010")
    if summary.get("multiboot_header_offset") != 0x1000:
        issues.append(f"multiboot_offset_{summary.get('multiboot_header_offset')}_expected_0x1000")
    if len(image_bytes) < 52:
        summary["valid_header_v3"] = False
        summary["issues"] = issues
        return summary
    e_phoff = struct.unpack_from("<I", image_bytes, 28)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", image_bytes, 42)
    segments: List[Dict[str, int]] = []
    if e_phnum != 6:
        issues.append(f"phnum_{e_phnum}_expected_6")
    if e_phentsize != 32 or e_phoff + e_phnum * e_phentsize > len(image_bytes):
        issues.append("phdr_table_out_of_range")
    else:
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = struct.unpack_from("<IIIIIIII", image_bytes, off)
            if p_type != 1:
                issues.append(f"phdr_{i}_type_{p_type}_not_PT_LOAD")
                continue
            if p_offset % 4096 != 0 or p_vaddr % 4096 != 0:
                issues.append(f"phdr_{i}_unaligned")
            if p_vaddr != p_paddr:
                issues.append(f"phdr_{i}_paddr_ne_vaddr")
            if p_filesz != p_memsz:
                issues.append(f"phdr_{i}_filesz_ne_memsz")
            if p_flags not in (4, 5, 6):
                issues.append(f"phdr_{i}_flags_{p_flags}_not_R_RX_or_RW_NX")
            if (p_flags & 1) and (p_flags & 2):
                issues.append(f"phdr_{i}_WX_forbidden")
            if p_offset + p_filesz > len(image_bytes):
                issues.append(f"phdr_{i}_past_eof")
            segments.append({"index": i, "offset": p_offset, "vaddr": p_vaddr, "filesz": p_filesz, "memsz": p_memsz, "flags": p_flags, "align": p_align})
    if segments and segments[0]["offset"] != 0x1000:
        issues.append(f"first_segment_offset_{hex(segments[0]['offset'])}_expected_0x1000")
    for kind, seg_index in x86_code_purity.scan_segments(
        image_bytes, [s for s in segments if s["vaddr"] >= 0x400000]
    ):
        if kind == "syscall":
            issues.append(f"syscall_opcode_0f05_in_exec_segment_{seg_index}")
        else:
            issues.append(f"exec_code_{kind}_in_segment_{seg_index}")
    expected_layout = [
        (0x100000, 5),
        (0x1000000, 6),
        (0x2001000, 6),
        (0x2010000, 6),
        (0x400000, 4),
        (0x402000, 5),
    ]
    if [(s["vaddr"], s["flags"]) for s in segments] != expected_layout:
        issues.append("v3_segment_layout_mismatch_expected_6_fixed_pt_loads")
    summary["segments"] = segments
    summary["valid_header_v3"] = len(issues) == 0
    summary["issues"] = issues
    summary["valid_header"] = len(issues) == 0
    return summary


def parse_blood_payload_structure_v3(payload_bytes: bytes, *, payload_image_bytes: Optional[bytes] = None, image_segments: Optional[List[Dict[str, int]]] = None) -> Dict[str, Any]:
    summary = parse_blood_payload_structure_v2(payload_bytes, payload_image_bytes=payload_image_bytes, image_segments=image_segments)
    summary["version_contract"] = "v3-freestanding-handoff-v2"
    summary["valid_header_v3"] = summary.get("valid_header", False)
    return summary


def _parse_boot_test_log_v3(text: str, *, expected_probe_exits: Optional[Dict[str, int]] = None) -> Dict[str, Any]:
    expected_probes = dict(V3_EXPECTED_PROBE_EXITS if expected_probe_exits is None else expected_probe_exits)
    lines = [ln.rstrip("\n") for ln in text.splitlines()]
    pass_lines = [ln for ln in lines if ln.startswith("PASS ")]
    fail_lines = [ln for ln in lines if ln.startswith("FAIL ")]
    summary_match = re.search(r"^boot/test: (\d+) passed, (\d+) failed$", "\n".join(lines), flags=re.MULTILINE)
    passed = int(summary_match.group(1)) if summary_match else None
    failed = int(summary_match.group(2)) if summary_match else None
    qemu_outcomes: List[Dict[str, Any]] = []
    for label, pattern, expected_exit in V3_EXPECTED_QEMU_PATTERNS:
        matched_line = next((ln for ln in lines if re.match(pattern, ln)), None)
        observed_exit = None
        if matched_line and expected_exit != "timeout":
            m = re.search(r"\(exit (-?\d+)\)$", matched_line)
            if m:
                observed_exit = int(m.group(1))
        if expected_exit == "timeout":
            qpass = bool(matched_line)
            expected_field = None
            observed_status = "timeout" if matched_line else None
        else:
            qpass = bool(matched_line and observed_exit == expected_exit)
            expected_field = expected_exit
            observed_status = f"exit:{observed_exit}" if observed_exit is not None else None
        qemu_outcomes.append(
            {
                "label": label,
                "expected_exit": expected_field,
                "observed_exit": observed_exit,
                "expected_status": expected_exit if expected_exit == "timeout" else f"exit:{expected_exit}",
                "observed_status": observed_status,
                "exit_matches_expected": qpass,
                "pass": qpass,
                "pass_line": matched_line,
            }
        )
    required_markers: List[Dict[str, Any]] = []
    for label, pattern in V3_REQUIRED_BOOT_TEST_MARKERS:
        matched_line = next((ln for ln in lines if re.match(pattern, ln)), None)
        required_markers.append({"label": label, "pass": matched_line is not None, "pass_line": matched_line})
    probe_outcomes: List[Dict[str, Any]] = []
    seen_probes: Dict[str, int] = {}
    for ln in lines:
        m = re.match(r"^PASS synthetic guest hardening control ([A-Z0-9-]+) \(exit (\d+)\)$", ln)
        if m:
            pid, ex = m.group(1), int(m.group(2))
            if pid in seen_probes:
                probe_outcomes.append({"id": pid, "expected_exit": expected_probes.get(pid), "observed_exit": ex, "pass": False, "duplicate": True, "pass_line": ln})
                continue
            seen_probes[pid] = ex
    for pid in sorted(expected_probes):
        want = expected_probes[pid]
        got = seen_probes.get(pid)
        probe_outcomes.append({"id": pid, "expected_exit": want, "observed_exit": got, "pass": got == want, "duplicate": False, "pass_line": next((ln for ln in lines if ln.startswith(f"PASS synthetic guest hardening control {pid} ")), None)})
    unexpected_probes = sorted(set(seen_probes) - set(expected_probes))
    all_probes_pass = (
        not unexpected_probes
        and len(probe_outcomes) == len(expected_probes)
        and all(p["pass"] for p in probe_outcomes)
    )
    expected_count = V3_EXPECTED_CHECK_COUNT
    return {
        "pass_line_count": len(pass_lines),
        "fail_line_count": len(fail_lines),
        "fail_lines": fail_lines,
        "summary_passed": passed,
        "summary_failed": failed,
        "summary_present": summary_match is not None,
        "expected_check_count": expected_count,
        "exact_check_count_matches": bool(passed == expected_count and len(pass_lines) == expected_count and failed == 0),
        "qemu_outcomes": qemu_outcomes,
        "required_markers": required_markers,
        "probe_outcomes": probe_outcomes,
        "unexpected_probes": unexpected_probes,
        "all_qemu_outcomes_pass": bool(qemu_outcomes) and all(q["pass"] for q in qemu_outcomes),
        "all_required_markers_pass": bool(required_markers) and all(m["pass"] for m in required_markers),
        "all_probe_outcomes_pass": all_probes_pass,
        "all_controls_pass": bool(
            summary_match
            and failed == 0
            and passed == expected_count
            and len(pass_lines) == expected_count
            and not fail_lines
            and all(q["pass"] for q in qemu_outcomes)
            and all(m["pass"] for m in required_markers)
            and all_probes_pass
        ),
    }


def _validate_warm_provisioned_toolchain(toolchain_root: Path) -> Dict[str, Any]:
    base = (toolchain_root / "freestanding-toolchain" / V2_PROVISIONED_KEY).resolve()
    compiler = base / "blood"
    std_store = base / "std-store"
    sysroot = std_store / "sysroot.k2"
    stamp = base / "stamp"
    info: Dict[str, Any] = {
        "required": True,
        "warm_only": True,
        "cold_provisioning_invoked": False,
        "toolchain_root": str(toolchain_root),
        "cache_key": V2_PROVISIONED_KEY,
        "path": str(base),
        "exists": base.is_dir(),
        "compiler_path": str(compiler),
        "std_store_path": str(std_store),
        "stamp_path": str(stamp),
        "stamp_exists": stamp.is_file(),
        "compiler_exists": compiler.is_file(),
        "std_store_exists": sysroot.is_file(),
        "compiler_sha256": _sha(compiler),
        "std_store_sysroot_sha256": _sha(sysroot),
        "stamp_sha256": _sha(stamp),
        "stamp_fields": {},
        "compiler_matches_pin": False,
        "std_store_matches_pin": False,
        "valid": False,
        "failure_reason": None,
    }
    if not (info["exists"] and info["stamp_exists"] and info["compiler_exists"] and info["std_store_exists"]):
        info["failure_reason"] = "dependency_missing:warm_provisioned_toolchain"
        return info
    fields: Dict[str, str] = {}
    try:
        for line in stamp.read_text(encoding="utf-8").splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                fields[k.strip()] = v.strip()
    except OSError as exc:
        info["failure_reason"] = f"warm_toolchain_stamp_unreadable:{type(exc).__name__}"
        return info
    info["stamp_fields"] = fields
    expected_fields = {
        "patch_sha256": V2_PATCH_SHA256,
        "source_tarball_sha256": V2_SOURCE_TARBALL_SHA256,
        "seed_archive_sha256": V2_SEED_ARCHIVE_SHA256,
        "seed_compiler_sha256": V2_SEED_COMPILER_SHA256,
        "compiler_sha256": V2_COMPILER_SHA256,
    }
    problems = []
    for k, want in expected_fields.items():
        if fields.get(k) != want:
            problems.append(f"stamp:{k}={fields.get(k)!r}_expected_{want!r}")
    if "std_store_sysroot_sha256" in fields and fields["std_store_sysroot_sha256"] != V2_STD_STORE_SHA256:
        problems.append("stamp:std_store_sysroot_sha256_mismatch")
    info["compiler_matches_pin"] = info["compiler_sha256"] == V2_COMPILER_SHA256
    info["std_store_matches_pin"] = info["std_store_sysroot_sha256"] == V2_STD_STORE_SHA256
    if not info["compiler_matches_pin"]:
        problems.append("compiler_hash_mismatch")
    if not info["std_store_matches_pin"]:
        problems.append("std_store_hash_mismatch")
    if problems:
        info["failure_reason"] = "warm_toolchain_pin_mismatch:" + ",".join(problems)
        return info
    info["valid"] = True
    return info


def _validate_external_toolchain_inputs(toolchain_root: Path) -> Dict[str, Any]:
    expected = {
        "source_tarball": ("source/blood-main-full.tar.gz", V2_SOURCE_TARBALL_SHA256),
        "seed_archive": ("blood-0.0.23-linux-x86_64.tar.gz", V2_SEED_ARCHIVE_SHA256),
        "seed_compiler": ("v0.0.23/blood", V2_SEED_COMPILER_SHA256),
        "clang": ("temp-deps/root/usr/lib/llvm-21/bin/clang", "412bbe8c60571a1eb06f48fde89635033621caeb01a9b4ee76d46711bae8e932"),
        "lld": ("temp-deps/root/usr/lib/llvm-21/bin/lld", "6a65863a9eba1af6b6e8969f8e96a5ad4df0e8b705f98491a28b1790ce35718c"),
        "ld_lld": ("temp-deps/root/usr/lib/llvm-21/bin/ld.lld", "6a65863a9eba1af6b6e8969f8e96a5ad4df0e8b705f98491a28b1790ce35718c"),
        "clang_deb": ("temp-deps/debs/clang-21_1%3a21.1.8-6ubuntu1_amd64.deb", "792701d9c82e5f237879cc0bda552d8a127ea24b0c7d520e815aff14bd314b03"),
        "lld_deb": ("temp-deps/debs/lld-21_1%3a21.1.8-6ubuntu1_amd64.deb", "eb4f4208329364938c91d958fcdc3226db032c88ae3529adce13c4f3983c0603"),
    }
    entries = []
    all_ok = True
    for key, (rel, want) in expected.items():
        p = toolchain_root / rel
        observed = _sha(p)
        ok = p.is_file() and observed == want
        all_ok = all_ok and ok
        entries.append({"id": key, "path": str(p), "expected_sha256": want, "observed_sha256": observed, "exists": p.is_file(), "hash_matches": ok, "verified": ok})
    return {"entries": entries, "all_verified": all_ok, "failure_reason": None if all_ok else "external_toolchain_input_pin_mismatch"}


def _parse_boot_test_log(text: str) -> Dict[str, Any]:
    lines = [ln.rstrip("\n") for ln in text.splitlines()]
    pass_lines = [ln for ln in lines if ln.startswith("PASS ")]
    fail_lines = [ln for ln in lines if ln.startswith("FAIL ")]
    summary_match = re.search(r"^boot/test: (\d+) passed, (\d+) failed$", "\n".join(lines), flags=re.MULTILINE)
    passed = int(summary_match.group(1)) if summary_match else None
    failed = int(summary_match.group(2)) if summary_match else None
    qemu_outcomes: List[Dict[str, Any]] = []
    for label, pattern, expected_exit in V2_EXPECTED_QEMU_PATTERNS:
        matched_line = next((ln for ln in lines if re.match(pattern, ln)), None)
        observed_exit = None
        if matched_line:
            m = re.search(r"\(exit (-?\d+)\)$", matched_line)
            if m:
                observed_exit = int(m.group(1))
        qemu_outcomes.append(
            {
                "label": label,
                "expected_exit": expected_exit,
                "observed_exit": observed_exit,
                "exit_matches_expected": observed_exit == expected_exit,
                "pass": bool(matched_line and observed_exit == expected_exit and not any(ln == matched_line.replace("PASS ", "FAIL ") for ln in fail_lines)),
                "pass_line": matched_line,
            }
        )
    required_markers: List[Dict[str, Any]] = []
    for label, pattern in V2_REQUIRED_BOOT_TEST_MARKERS:
        matched_line = next((ln for ln in lines if re.match(pattern, ln)), None)
        required_markers.append({"label": label, "pass": matched_line is not None, "pass_line": matched_line})
    return {
        "pass_line_count": len(pass_lines),
        "fail_line_count": len(fail_lines),
        "fail_lines": fail_lines,
        "summary_passed": passed,
        "summary_failed": failed,
        "summary_present": summary_match is not None,
        "qemu_outcomes": qemu_outcomes,
        "required_markers": required_markers,
        "all_qemu_outcomes_pass": bool(qemu_outcomes) and all(q["pass"] for q in qemu_outcomes),
        "all_required_markers_pass": bool(required_markers) and all(m["pass"] for m in required_markers),
    }


def run_blood_current_source_v2_check(
    *,
    eval_dir: Path,
    out_dir: Path,
    toolchain_root: Optional[Path] = None,
    build_timeout_s: float = 180.0,
    timeout_s: float = 8.0,
    memory_mb: int = 64,
    accel: str = "tcg",
) -> Dict[str, Any]:
    """v2 current-source evaluation: warm provisioned toolchain, verified heavy scope only.

    Requires an already-verified heavy_job.py child scope; never launches a nested
    scope, never cold-provisions, never uses legacy-v1 artifacts/pins/emitter, and
    never silently skips. Copies the v2 source closure into isolated scratch and
    reuses the copied boot/test.sh plus independent sandboxed QEMU outcome checks.
    """
    eval_dir = eval_dir.resolve()
    repo_root = eval_dir.parent.resolve()
    if not (is_inside(out_dir, eval_dir) or is_under_approved_temp(out_dir)):
        raise SafetyViolation(f"v2 current-source output must stay inside evaluation/ or approved scratch: {out_dir}")
    if out_dir.exists():
        raise SafetyViolation(f"v2 current-source output directory already exists: {out_dir}")
    if timeout_s < BOUNDS["min_timeout_s"] or timeout_s > BOUNDS["max_timeout_s"]:
        raise EvalError(f"timeout_s must be within [{BOUNDS['min_timeout_s']}, {BOUNDS['max_timeout_s']}]")
    if memory_mb < BOUNDS["min_memory_mb"] or memory_mb > BOUNDS["max_memory_mb"]:
        raise EvalError(f"memory_mb must be within [{BOUNDS['min_memory_mb']}, {BOUNDS['max_memory_mb']}]")
    if accel != "tcg":
        raise EvalError("v2 current-source check supports accel=tcg only")
    if build_timeout_s < 10.0 or build_timeout_s > 300.0:
        raise EvalError("build_timeout_s must be within [10, 300] for the bounded warm heavy job")
    out_dir.mkdir(parents=True, exist_ok=False)
    artifacts_dir = out_dir / "artifacts"
    artifacts_dir.mkdir()
    run_id = f"blood-current-source-v2-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}-{secrets.token_hex(3)}"
    gate = _v2_heavy_gate_snapshot()
    qemu_version = _qemu_version()
    sandbox_info = sandbox_availability()

    def minimal_temp_summary() -> Dict[str, Any]:
        return {
            "tracked_paths_created": 0,
            "outside_repo_scratch_count": 0,
            "outside_repo_scratch_removed": True,
            "all_removed": True,
            "removal_verified": True,
            "leftovers": [],
            "external_tooling_created": [],
            "external_tooling_created_count": 0,
            "ledger_path": "removal_ledger.json",
            "shared_blood_cache_untouched_by_env": True,
            "note": "No scratch work root created for this result.",
        }

    # Heavy gate is mandatory and fail-closed; no nested scope is ever launched.
    if not gate["verified"]:
        ledger = {
            "schema_version": 1,
            "generated_utc": utc_now(),
            "evaluation_dir": str(eval_dir),
            "work_root": None,
            "approved_scratch_parent": str(approved_scratch_base().parent),
            "temporary_paths_created": [],
            "temporary_paths_created_count": 0,
            "outside_repo_scratch_paths": [],
            "outside_repo_scratch_count": 0,
            "external_tooling_created": [],
            "external_tooling_created_count": 0,
            "leftovers": [],
            "all_removed": True,
            "removal_verified": True,
            "outside_repo_scratch_removed": True,
            "notes": ["Gate refusal created no temporary work root."],
        }
        write_json(out_dir / "removal_ledger.json", ledger)
        deps = {
            "heavy_gate": gate,
            "toolchain_root": "<repo>/.bloodos/toolchains/bloodos-toolchain",
            "warm_toolchain_required": True,
            "cold_provisioning_allowed": False,
            "cold_provisioning_invoked": False,
            "historical_artifacts_used": False,
            "legacy_emitter_fallback_used": False,
            "skipped": False,
            "exact_dependency_report": [
                "heavy gate: coordination/scripts/heavy_job.py run (post-preflight verified scope)",
                "pinned archived v2 source snapshot: " + V2_ARCHIVE_ROOT_REL + "/SHA256SUMS (sha256 " + V2_ARCHIVE_MANIFEST_SHA256 + ")",
                "warm provisioned toolchain: toolchain_root/freestanding-toolchain/" + V2_PROVISIONED_KEY,
                "qemu-system-x86_64: " + str(qemu_version),
                "archived v2 source closure restored only inside verified heavy scope",
            ],
        }
        result = {
            "schema_version": RESULT_SCHEMA_VERSION,
            "framework": {"name": FRAMEWORK_NAME, "version": FRAMEWORK_VERSION},
            "run_id": run_id,
            "generated_utc": utc_now(),
            "kind": V2_CURRENT_SOURCE_KIND,
            "status": "current_source_v2_gate_required",
            "failure_closed": True,
            "skipped": False,
            "failure_reason": "heavy_gate_required:run_under_default_heavy_job_py_after_preflight:" + ";".join(gate["reasons"]),
            "labels": {
                "evidence_scope": V2_CURRENT_SOURCE_EVIDENCE_SCOPE,
                "current_source_integration_check": True,
                "current_source_version": "v2",
                "current_source_rebuild_attempted": False,
                "heavy_gate_verified": False,
                "nested_scope_launched": False,
                "historical_artifact_substitution_used": False,
                "legacy_emitter_fallback_used": False,
                "skipped": False,
                "is_historical_artifact_only": False,
                "serial_readiness_verified": False,
                "os_boot_measured": False,
                "os_image_booted": False,
                "host_process_baseline": False,
                "comparative_claim_allowed": False,
                "interpretation": "v2 current-source evaluation requires an already-verified heavy_job.py child scope; refused closed without launching heavy work or a nested scope.",
            },
            "heavy_gate": gate,
            "dependencies": deps,
            "source_copy": {"copied": False, "reason": "heavy_gate_not_verified"},
            "commands_executed": [],
            "current_failure": {
                "stage": "heavy_gate_preflight",
                "command": None,
                "failure_reason": "heavy_gate_required",
                "exit_code": None,
                "timed_out": False,
                "diagnostic_excerpt": "; ".join(gate["reasons"]),
            },
            "boot_test_sh_run": None,
            "boot_test_parsed": None,
            "independent_sandboxed_qemu_outcomes": [],
            "rebuilt_artifacts": None,
            "legacy_substitution_checks": {
                "legacy_v1_artifacts_used": [],
                "legacy_v1_pins_compared_as_pass": False,
                "legacy_emitter_used": False,
                "current_code_substitution_used": False,
            },
            "artifacts": {"files": []},
            "resource_limits_and_sandbox": {
                "heavy_gate_required": True,
                "heavy_gate_verified": False,
                "nested_scope_launched": False,
                "build_timeout_s": build_timeout_s,
            },
            "reproducibility": {
                "v2_pins": {"boot_image_sha256": V2_BOOT_IMAGE_SHA256, "kernel_payload_sha256": V2_KERNEL_PAYLOAD_SHA256},
                "heavy_scope": gate["expected_scope"],
                "nested_scope_launched": False,
            },
            "temporary_tooling": minimal_temp_summary(),
            "gaps": [
                "v2 current-source evaluation is heavy and must run under coordination/scripts/heavy_job.py run after preflight in the verified transient scope; this invocation refused closed.",
                "Not a historical-artifact verification, fixture, serial-readiness, or OS/kernel boot/equivalence claim.",
            ],
            "owner_profile_refresh_documented": "evaluation/V2_HANDOFF.md",
        }
        write_json(out_dir / "evidence.json", result)
        (out_dir / "report.md").write_text(_render_current_source_v2_report(result), encoding="utf-8")
        return _publicize_and_reload(eval_dir, out_dir)

    work_root = (approved_scratch_base() / run_id).resolve()
    if not is_under_approved_temp(work_root):
        raise SafetyViolation(f"v2 work root outside approved scratch: {work_root}")
    work_root.mkdir(parents=True, exist_ok=False)
    registry = TempToolingRegistry(evaluation_dir=eval_dir, work_root=work_root)
    registry.register(work_root, kind="blood_v2_current_source_work_root", note=run_id)

    toolchain = _resolve_toolchain_root_for(eval_dir, toolchain_root)
    warnings: List[str] = []
    failures: List[str] = []

    def finish(result: Dict[str, Any]) -> Dict[str, Any]:
        files = []
        for p in sorted(artifacts_dir.iterdir()):
            if p.is_file():
                files.append({"path": f"artifacts/{p.name}", "sha256": sha256_file(p), "bytes": p.stat().st_size})
        result["artifacts"] = {"files": files, **{k: v for k, v in result.get("artifacts", {}).items() if k != "files"}}
        result["temporary_tooling"] = _finalize_tooling(out_dir, registry, work_root)
        write_json(out_dir / "evidence.json", result)
        (out_dir / "report.md").write_text(_render_current_source_v2_report(result), encoding="utf-8")
        return _publicize_and_reload(eval_dir, out_dir)

    base_result: Dict[str, Any] = {
        "schema_version": RESULT_SCHEMA_VERSION,
        "framework": {"name": FRAMEWORK_NAME, "version": FRAMEWORK_VERSION},
        "run_id": run_id,
        "generated_utc": utc_now(),
        "kind": V2_CURRENT_SOURCE_KIND,
        "status": "current_source_v2_failure",
        "failure_closed": True,
        "skipped": False,
        "failure_reason": None,
        "labels": {
            "evidence_scope": V2_CURRENT_SOURCE_EVIDENCE_SCOPE,
            "current_source_integration_check": True,
            "current_source_version": "v2",
            "current_source_rebuild_attempted": True,
            "heavy_gate_verified": True,
            "nested_scope_launched": False,
            "historical_artifact_substitution_used": False,
            "legacy_emitter_fallback_used": False,
            "skipped": False,
            "is_historical_artifact_only": False,
            "is_blood_payload_smoke_result": False,
            "serial_readiness_verified": False,
            "os_boot_measured": False,
            "os_image_booted": False,
            "host_process_baseline": False,
            "comparative_claim_allowed": False,
            "interpretation": "Explicit v2 current-source evaluation in a verified heavy-job scope: warm provisioned toolchain only, isolated copied boot/test.sh and source closure, real QEMU outcomes verified, no legacy-v1 substitution or fallback.",
        },
        "heavy_gate": gate,
        "dependencies": {
            "heavy_gate": gate,
            "toolchain_root": str(toolchain),
            "warm_toolchain_required": True,
            "cold_provisioning_allowed": False,
            "cold_provisioning_invoked": False,
            "warm_toolchain": None,
            "external_readonly_toolchain_inputs": None,
            "source_closure": None,
            "expected_v2_pins": {
                "boot_image_sha256": V2_BOOT_IMAGE_SHA256,
                "kernel_payload_sha256": V2_KERNEL_PAYLOAD_SHA256,
                "expected_sha256sums_sha256": V2_EXPECTED_SHA256SUMS_SHA256,
                "boot_test_sh_sha256_pin": V2_BOOT_TEST_SH_SHA256,
                "memory_source_sha256": V2_MEMORY_SOURCE_SHA256,
                "patch_sha256": V2_PATCH_SHA256,
                "provisioned_compiler_sha256": V2_COMPILER_SHA256,
                "provisioned_std_store_sha256": V2_STD_STORE_SHA256,
                "archived_v2_manifest_sha256": V2_ARCHIVE_MANIFEST_SHA256,
            },
            "legacy_v1_excluded_pins": {
                "boot_image_sha256": EXPECTED_BLOOD_IMAGE_SHA256,
                "kernel_payload_sha256": EXPECTED_BLOOD_PAYLOAD_SHA256,
                "legacy_emitter_sha256": LEGACY_V1_EMITTER_SHA256,
            },
            "cold_provisioning_invoked": False,
            "historical_artifacts_used": False,
            "legacy_emitter_fallback_used": False,
            "skipped": False,
            "exact_dependency_report": [
                "heavy gate: verified already-inside bloodos-heavy-<uid>.scope; no nested scope launched",
                "pinned archived v2 source snapshot: " + V2_ARCHIVE_ROOT_REL + "/SHA256SUMS (sha256 " + V2_ARCHIVE_MANIFEST_SHA256 + ")",
                "warm provisioned toolchain required: " + str(toolchain) + "/freestanding-toolchain/" + V2_PROVISIONED_KEY,
                "qemu-system-x86_64: " + str(qemu_version),
                "python3 stdlib evaluation runner",
                "archived v2 source closure restored to isolated scratch: " + ", ".join(V2_SOURCE_DIR_CLOSURE + V2_SOURCE_FILE_CLOSURE),
            ],
        },
        "source_copy": {
            "copied": False,
            "source_origin": "pinned_archived_v2_snapshot",
            "archive_root_rel": V2_ARCHIVE_ROOT_REL,
            "archive_manifest_rel": V2_ARCHIVE_ROOT_REL + "/SHA256SUMS",
            "archive_manifest_pin": V2_ARCHIVE_MANIFEST_SHA256,
            "current_tracked_source_used": False,
            "scratch_closure_roots": V2_SOURCE_DIR_CLOSURE + V2_SOURCE_FILE_CLOSURE,
            "memory_mirror_verified": False,
            "expected_sha_file_verified": False,
            "boot_test_sh_pin_matches": False,
            "provenance_drift_notes": [],
        },
        "commands_executed": [],
        "current_failure": None,
        "boot_test_sh_run": None,
        "boot_test_parsed": None,
        "independent_sandboxed_qemu_outcomes": [],
        "rebuilt_artifacts": None,
        "legacy_substitution_checks": {
            "legacy_v1_artifacts_used": [],
            "legacy_v1_pins_compared_as_pass": False,
            "legacy_emitter_used": False,
            "historical_manifest_used": False,
            "current_code_substitution_used": False,
            "built_artifacts_equal_legacy_v1": False,
        },
        "artifacts": {"files": []},
        "resource_limits_and_sandbox": {
            "heavy_gate_required": True,
            "heavy_gate_verified": True,
            "nested_scope_launched": False,
            "heavy_scope_limits": gate.get("limits_observed"),
            "qemu_timeout_s": timeout_s,
            "qemu_memory_mb": memory_mb,
            "qemu_vcpus": 1,
            "qemu_cpu": "qemu64",
            "qemu_accel": accel,
            "qemu_network": "-nic none",
            "qemu_nodefaults": True,
            "qemu_serial": "none",
            "build_timeout_s": build_timeout_s,
            "scratch_root": str(approved_scratch_base()),
            "isolated_copied_boot_test_sh": True,
            "warm_compiler_only": True,
        },
        "reproducibility": {
            "v2_pins": {
                "boot_image_sha256": V2_BOOT_IMAGE_SHA256,
                "kernel_payload_sha256": V2_KERNEL_PAYLOAD_SHA256,
            },
            "boot_test_sh_sha256_pin": V2_BOOT_TEST_SH_SHA256,
            "expected_sha256sums_sha256": V2_EXPECTED_SHA256SUMS_SHA256,
            "memory_source_sha256": V2_MEMORY_SOURCE_SHA256,
            "patch_sha256": V2_PATCH_SHA256,
            "source_tarball_sha256": V2_SOURCE_TARBALL_SHA256,
            "seed_archive_sha256": V2_SEED_ARCHIVE_SHA256,
            "warm_compiler_sha256": V2_COMPILER_SHA256,
            "warm_std_store_sha256": V2_STD_STORE_SHA256,
            "qemu_version": qemu_version,
            "provision_script_evidence_sha256": V2_PROVISION_SCRIPT_EVIDENCE_SHA256,
        },
        "gaps": [
            "v2 current-source evaluation proves the current copied boot/test.sh and source closure against warm provisioned v2 pins; it is not an OS/kernel/userspace boot, fixture, serial-readiness, or equivalence claim.",
            "It never uses legacy-v1 artifacts, legacy v1 pins as pass criteria, legacy emitter fallback, or historical manifest substitution.",
            "Heavy builds/tests run only in the verified default heavy_job.py scope after preflight; nested scopes are forbidden and a missing/failed gate fails closed.",
            "Warm provisioned toolchain only; cold provisioning is not attempted by evaluation and must be handled separately under the heavy gate if the validated cache is absent.",
        ],
        "owner_profile_refresh_documented": "evaluation/V2_HANDOFF.md",
    }

    try:
        # 1) Fail-closed dependency validation before any heavy build.
        snapshot_before = _validate_v2_archived_snapshot(repo_root)
        base_result["dependencies"]["archived_v2_source_snapshot"] = snapshot_before
        base_result["source_copy"]["archived_snapshot_manifest_sha256"] = snapshot_before.get("manifest_sha256")
        base_result["source_copy"]["archived_snapshot_manifest_matches_pin"] = snapshot_before.get("manifest_pin_matches")
        base_result["source_copy"]["archived_snapshot_file_count"] = snapshot_before.get("file_count")
        base_result["source_copy"]["archived_snapshot_all_verified"] = snapshot_before.get("all_verified")
        base_result["source_copy"]["source_closure_hashes_before"] = {
            "file_count": snapshot_before["file_count"],
            "tree_sha256": snapshot_before.get("snapshot_tree_sha256"),
            "files": snapshot_before["files"],
        }
        if not snapshot_before["all_verified"]:
            failures.append("dependency_missing:archived_v2_snapshot:" + str(snapshot_before.get("failure_reason")))
        warm = _validate_warm_provisioned_toolchain(toolchain)
        base_result["dependencies"]["warm_toolchain"] = warm
        if not warm["valid"]:
            failures.append(warm.get("failure_reason") or "warm_provisioned_toolchain_invalid")
        external = _validate_external_toolchain_inputs(toolchain)
        base_result["dependencies"]["external_readonly_toolchain_inputs"] = external
        if not external["all_verified"]:
            failures.append(external.get("failure_reason") or "external_toolchain_inputs_invalid")
        if not qemu_version:
            failures.append("dependency_missing:qemu-system-x86_64")
        if failures:
            base_result["status"] = "current_source_v2_failure"
            base_result["failure_closed"] = True
            base_result["failure_reason"] = ",".join(failures)
            base_result["current_failure"] = {
                "stage": "dependency_preflight",
                "command": None,
                "failure_reason": base_result["failure_reason"],
                "exit_code": None,
                "timed_out": False,
                "diagnostic_excerpt": base_result["failure_reason"],
            }
            return finish(base_result)

        # 2) Restore the pinned archived v2 source closure into isolated scratch.
        # Tracked boot/toolchain sources are now v3; v2 evaluation must never read them
        # as v2 source. The archived snapshot is verified by manifest pin + file hashes.
        scratch_root = work_root / "repo"
        scratch_root.mkdir()
        restored = _restore_v2_archived_sources(
            repo_root,
            scratch_root,
            archive_root=Path(snapshot_before["root"]),
        )
        copied_hashes = restored["copied_hashes"]
        boot_test_hash = copied_hashes.get("boot/test.sh")
        expected_sha_hash = copied_hashes.get("boot/expected-sha256sums")
        memory_guest_hash = copied_hashes.get("boot/kernel/memory.blood")
        memory_component_hash = copied_hashes.get("components/memory/memory.blood")
        boot_test_pin_ok = boot_test_hash == V2_BOOT_TEST_SH_SHA256
        expected_sha_pin_ok = expected_sha_hash == V2_EXPECTED_SHA256SUMS_SHA256
        memory_mirror_ok = memory_guest_hash == memory_component_hash == V2_MEMORY_SOURCE_SHA256
        expected_sha_content = (scratch_root / "boot/expected-sha256sums").read_text(encoding="utf-8") if (scratch_root / "boot/expected-sha256sums").is_file() else ""
        expected_sha_content_pins_ok = (
            f"{V2_BOOT_IMAGE_SHA256}  boot-image.elf" in expected_sha_content
            and f"{V2_KERNEL_PAYLOAD_SHA256}  kernel-payload.elf" in expected_sha_content
        )
        patch_hash = copied_hashes.get("toolchain/patches/blood-freestanding.patch")
        patch_ok = patch_hash == V2_PATCH_SHA256
        provision_script_rel = "toolchain/scripts/provision_patched_toolchain.sh"
        provision_script_hash = copied_hashes.get(provision_script_rel)
        if provision_script_hash != V2_PROVISION_SCRIPT_EVIDENCE_SHA256:
            base_result["source_copy"]["provenance_drift_notes"].append(
                f"live provision script sha256 {provision_script_hash} differs from v2 provenance evidence {V2_PROVISION_SCRIPT_EVIDENCE_SHA256}; recorded drift, script pins still validated by warm cache/stamp"
            )
        base_result["source_copy"].update(
            {
                "copied": True,
                "source_origin": "pinned_archived_v2_snapshot",
                "archived_snapshot_used": True,
                "current_tracked_source_used": False,
                "scratch_root_relative": "repo",
                "copied_file_count": len(copied_hashes),
                "copied_tree_sha256": sha256_json(copied_hashes),
                "copied_hashes": copied_hashes,
                "memory_mirror_verified": memory_mirror_ok,
                "memory_guest_sha256": memory_guest_hash,
                "memory_component_sha256": memory_component_hash,
                "expected_sha_file_verified": expected_sha_pin_ok and expected_sha_content_pins_ok,
                "expected_sha_content_pins_match_v2": expected_sha_content_pins_ok,
                "boot_test_sh_pin_matches": boot_test_pin_ok,
                "boot_test_sh_sha256_observed": boot_test_hash,
                "patch_pin_matches": patch_ok,
                "patch_sha256_observed": patch_hash,
                "provision_script_sha256_observed": provision_script_hash,
            }
        )
        copy_failures = []
        if not boot_test_pin_ok:
            copy_failures.append("boot_test_sh_pin_mismatch")
        if not expected_sha_pin_ok or not expected_sha_content_pins_ok:
            copy_failures.append("expected_sha256sums_pin_mismatch")
        if not memory_mirror_ok:
            copy_failures.append("memory_mirror_or_pin_mismatch")
        if not patch_ok:
            copy_failures.append("blood_freestanding_patch_pin_mismatch")
        if copy_failures:
            base_result["status"] = "current_source_v2_failure"
            base_result["failure_closed"] = True
            base_result["failure_reason"] = ",".join(copy_failures)
            base_result["current_failure"] = {
                "stage": "source_copy_validation",
                "command": None,
                "failure_reason": base_result["failure_reason"],
                "exit_code": None,
                "timed_out": False,
                "diagnostic_excerpt": base_result["failure_reason"],
            }
            return finish(base_result)

        cache_shim = _apply_v2_checkout_cache_compat_shim(scratch_root)
        base_result["source_copy"]["v2_checkout_cache_compat_shim"] = cache_shim
        if not cache_shim.get("archive_bytes_preserved_pinned"):
            failures.append("v2_archived_boot_test_pin_changed_before_compat_shim")
            base_result["status"] = "current_source_v2_failure"
            base_result["failure_closed"] = True
            base_result["failure_reason"] = ",".join(failures)
            return finish(base_result)

        # 3) Copy validated warm provisioned toolchain into scratch (warm only; no provisioning build).
        scratch_patched_base = scratch_root / ".bloodos" / "toolchains" / "bloodos-toolchain" / "freestanding-toolchain"
        warm_source = Path(warm["path"])
        warm_dest = scratch_patched_base / V2_PROVISIONED_KEY
        warm_dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(warm_source, warm_dest, symlinks=False)
        copied_compiler = warm_dest / "blood"
        copied_sysroot = warm_dest / "std-store" / "sysroot.k2"
        os.chmod(copied_compiler, 0o700)
        copied_warm_ok = (
            _sha(copied_compiler) == V2_COMPILER_SHA256
            and _sha(copied_sysroot) == V2_STD_STORE_SHA256
            and (warm_dest / "stamp").is_file()
            and _sha(warm_dest / "stamp") == warm["stamp_sha256"]
        )
        base_result["dependencies"]["warm_toolchain"]["copied_into_scratch"] = True
        base_result["dependencies"]["warm_toolchain"]["copied_path_relative"] = "repo/.bloodos/toolchains/bloodos-toolchain/freestanding-toolchain/" + V2_PROVISIONED_KEY
        base_result["dependencies"]["warm_toolchain"]["copied_hashes_verified"] = copied_warm_ok
        if not copied_warm_ok:
            base_result["status"] = "current_source_v2_failure"
            base_result["failure_closed"] = True
            base_result["failure_reason"] = "warm_toolchain_copy_hash_mismatch"
            base_result["current_failure"] = {
                "stage": "warm_toolchain_copy",
                "command": None,
                "failure_reason": "warm_toolchain_copy_hash_mismatch",
                "exit_code": None,
                "timed_out": False,
                "diagnostic_excerpt": "copied warm compiler/std-store/stamp hashes did not match pins",
            }
            return finish(base_result)

        # Persist copy manifest for auditability.
        copy_manifest = {
            "source_origin": "pinned_archived_v2_snapshot",
            "archive_root_rel": V2_ARCHIVE_ROOT_REL,
            "archive_manifest_sha256": snapshot_before.get("manifest_sha256"),
            "archive_manifest_pin": V2_ARCHIVE_MANIFEST_SHA256,
            "current_tracked_source_used": False,
            "copied_files": copied_hashes,
            "copied_tree_sha256": base_result["source_copy"]["copied_tree_sha256"],
            "memory_mirror_verified": memory_mirror_ok,
            "warm_toolchain_copied_path": base_result["dependencies"]["warm_toolchain"]["copied_path_relative"],
            "warm_compiler_sha256": V2_COMPILER_SHA256,
            "warm_std_store_sha256": V2_STD_STORE_SHA256,
            "external_readonly_inputs": external["entries"],
            "v2_pins": base_result["dependencies"]["expected_v2_pins"],
            "legacy_v1_excluded_pins": base_result["dependencies"]["legacy_v1_excluded_pins"],
            "v2_checkout_cache_compat_shim": base_result["source_copy"].get("v2_checkout_cache_compat_shim"),
        }
        write_json(artifacts_dir / "v2-input-copy-manifest.json", copy_manifest)

        # 4) Run isolated copied boot/test.sh inside this verified heavy scope (no nested scope).
        stage_home = work_root / "home"
        stage_tmp = work_root / "tmp"
        stage_home.mkdir()
        stage_tmp.mkdir()
        boot_test_log = work_root / "isolated-boot-test.run.log"
        child_paths = _v2_copied_boot_test_paths(scratch_root)
        env = _v2_copied_boot_test_env(
            scratch_root=scratch_root,
            toolchain=toolchain,
            patched_toolchain_base=scratch_patched_base,
            stage_home=stage_home,
            stage_tmp=stage_tmp,
        )
        env.update({k: os.environ.get(k, v) for k, v in V2_HEAVY_SERIAL_ENV.items()})
        env.update(V2_HEAVY_SERIAL_ENV)
        cmd_argv = ["bash", "boot/test.sh"]
        start = time.monotonic()
        run_res = _run_build_command(cmd_argv, cwd=scratch_root, env=env, timeout_s=build_timeout_s, log_path=boot_test_log)
        log_text = boot_test_log.read_text(encoding="utf-8", errors="replace") if boot_test_log.is_file() else ""
        log_art = _copy_artifact(boot_test_log, artifacts_dir, "isolated-boot-test.log", "isolated_copied_boot_test_log")
        boot_run_entry = {
            "label": "isolated_copied_boot_test_sh",
            "argv": cmd_argv,
            "cwd_relative": "repo",
            "child_workspace_root": str(child_paths["workspace_checkout_root"]),
            "child_workspace_root_form": "isolated_copied_checkout_root",
            "child_boot_work": str(child_paths["boot_work"]),
            "returncode": run_res["returncode"],
            "timed_out": run_res["timed_out"],
            "wall_s": run_res["wall_s"],
            "log_artifact": log_art["path"],
            "log_sha256": log_art["sha256"],
            "output_preview": run_res["output_preview"],
            "diagnostic_excerpt": summarize_text(log_text, 6000),
            "env_heavy_serial_verified": {k: env.get(k) for k in V2_HEAVY_SERIAL_ENV},
            "nested_scope_launched": False,
        }
        base_result["commands_executed"].append(boot_run_entry)
        base_result["boot_test_sh_run"] = boot_run_entry
        parsed = _parse_boot_test_log(log_text)
        base_result["boot_test_parsed"] = parsed
        if run_res["timed_out"] or run_res["returncode"] != 0:
            failures.append(f"boot_test_sh_failed:rc={run_res['returncode']}:timeout={run_res['timed_out']}")
        if not parsed["summary_present"] or parsed["summary_failed"] != 0 or parsed["fail_line_count"] != 0:
            failures.append("boot_test_summary_or_fail_lines_indicate_failure")
        if not parsed["all_qemu_outcomes_pass"]:
            failures.append("boot_test_required_qemu_outcomes_missing_or_mismatch")
        if not parsed["all_required_markers_pass"]:
            failures.append("boot_test_required_markers_missing")

        # 5) Verify published v2 artifacts and structure; reject legacy substitution.
        out_image = scratch_root / "boot/out/boot-image.elf"
        out_payload = scratch_root / "boot/out/kernel-payload.elf"
        out_sums = scratch_root / "boot/out/SHA256SUMS"
        built_image_sha = _sha(out_image)
        built_payload_sha = _sha(out_payload)
        legacy_equal = built_image_sha in {EXPECTED_BLOOD_IMAGE_SHA256} or built_payload_sha in {EXPECTED_BLOOD_PAYLOAD_SHA256}
        v2_pins_ok = built_image_sha == V2_BOOT_IMAGE_SHA256 and built_payload_sha == V2_KERNEL_PAYLOAD_SHA256
        sums_content_ok = False
        sums_match_expected_file = False
        if out_image.is_file() and out_payload.is_file() and out_sums.is_file():
            sums_text = out_sums.read_text(encoding="utf-8", errors="replace")
            sums_content_ok = (
                f"{V2_BOOT_IMAGE_SHA256}  boot-image.elf" in sums_text
                and f"{V2_KERNEL_PAYLOAD_SHA256}  kernel-payload.elf" in sums_text
            )
            sums_match_expected_file = out_sums.read_bytes() == (scratch_root / "boot/expected-sha256sums").read_bytes()
            base_result["artifacts"]["built_boot_image"] = _copy_artifact(out_image, artifacts_dir, "v2-built-boot-image.elf", "current_source_v2_built_boot_image")
            base_result["artifacts"]["built_kernel_payload"] = _copy_artifact(out_payload, artifacts_dir, "v2-built-kernel-payload.elf", "current_source_v2_built_kernel_payload")
            base_result["artifacts"]["built_sha256sums"] = _copy_artifact(out_sums, artifacts_dir, "v2-built-SHA256SUMS", "current_source_v2_built_sha256sums")
        v2_structure = parse_blood_multiboot_structure_v2(out_image.read_bytes()) if out_image.is_file() else {"valid_header": False, "issues": ["boot_image_missing"]}
        v2_payload_structure = (
            parse_blood_payload_structure_v2(out_payload.read_bytes(), payload_image_bytes=out_image.read_bytes() if out_image.is_file() else None, image_segments=v2_structure.get("segments"))
            if out_payload.is_file()
            else {"valid_header": False, "issues": ["kernel_payload_missing"]}
        )
        base_result["rebuilt_artifacts"] = {
            "boot_image_sha256": built_image_sha,
            "kernel_payload_sha256": built_payload_sha,
            "matches_v2_pins": v2_pins_ok,
            "equals_legacy_v1_target": legacy_equal,
            "sha256sums_matches_v2_pins": sums_content_ok and sums_match_expected_file,
            "boot_image_structure": v2_structure,
            "kernel_payload_structure": v2_payload_structure,
        }
        base_result["legacy_substitution_checks"]["built_artifacts_equal_legacy_v1"] = legacy_equal
        if not v2_pins_ok:
            failures.append("published_artifacts_do_not_match_v2_pins")
        if legacy_equal:
            failures.append("legacy_v1_artifact_substitution_detected")
        if not (sums_content_ok and sums_match_expected_file):
            failures.append("published_SHA256SUMS_mismatch")
        if not v2_structure.get("valid_header"):
            failures.append("v2_boot_image_structure_invalid:" + ",".join(v2_structure.get("issues", [])[:5]))
        if not v2_payload_structure.get("valid_header"):
            failures.append("v2_kernel_payload_structure_invalid:" + ",".join(v2_payload_structure.get("issues", [])[:5]))

        # 6) Independent sandboxed QEMU outcomes on real copied v2 artifacts.
        boot_work_dir = child_paths["boot_work"]
        work_dirs = sorted(boot_work_dir.glob("run-*")) if boot_work_dir.is_dir() else []
        work_dir = next((d for d in work_dirs if (d / "negative-image.elf").is_file() and (d / "overflow-image.elf").is_file()), None)
        qemu_cases: List[Dict[str, Any]] = []
        captures_dir = work_root / "captures"
        captures_dir.mkdir()
        if out_image.is_file():
            for mem in (64, 96, 128):
                qemu_cases.append(
                    _run_smoke_case(
                        case_id=f"v2_independent_positive_{mem}M",
                        description=f"Independent sandboxed QEMU v2 positive memory-handoff image at -m {mem}M; exact exit 85",
                        image_path=out_image,
                        expected_exit=V2_EXPECTED_POSITIVE_EXIT,
                        expected_hash=V2_BOOT_IMAGE_SHA256,
                        timeout_s=timeout_s,
                        memory_mb=mem,
                        accel=accel,
                        work_root=work_root,
                        captures_dir=captures_dir,
                        artifacts_dir=artifacts_dir,
                    )
                )
        if work_dir is not None:
            for case_id, fname, expected_exit in [
                ("v2_independent_negative_41", "negative-image.elf", V2_EXPECTED_NEGATIVE_41_EXIT),
                ("v2_independent_overflow_trap", "overflow-image.elf", V2_EXPECTED_OVERFLOW_EXIT),
                ("v2_independent_skip_call", "skip-image.elf", V2_EXPECTED_SKIP_CALL_EXIT),
            ]:
                p = work_dir / fname
                qemu_cases.append(
                    _run_smoke_case(
                        case_id=case_id,
                        description=f"Independent sandboxed QEMU v2 {fname} exact exit {expected_exit}",
                        image_path=p,
                        expected_exit=expected_exit,
                        expected_hash=None,
                        timeout_s=timeout_s,
                        memory_mb=memory_mb,
                        accel=accel,
                        work_root=work_root,
                        captures_dir=captures_dir,
                        artifacts_dir=artifacts_dir,
                    )
                )
            hang = work_dir / "hang-image.elf"
            if hang.is_file():
                hang_case = _run_smoke_case(
                    case_id="v2_independent_hang_timeout",
                    description="Independent sandboxed QEMU v2 --hang image must be bounded as timeout (not pass/failure)",
                    image_path=hang,
                    expected_exit=None,
                    expected_hash=None,
                    expect_timeout=True,
                    timeout_s=min(2.0, max(BOUNDS["min_timeout_s"], timeout_s)),
                    memory_mb=memory_mb,
                    accel=accel,
                    work_root=work_root,
                    captures_dir=captures_dir,
                    artifacts_dir=artifacts_dir,
                )
                hang_case["classification_control"] = True
                hang_case["control_pass"] = hang_case["status"] == "timeout" and hang_case["timed_out"] is True
                hang_case["expected_timeout"] = True
                hang_case["failure_reason"] = None if hang_case["control_pass"] else "hang_timeout_not_classified"
                qemu_cases.append(hang_case)
        if out_payload.is_file():
            qemu_cases.append(
                _run_smoke_case(
                    case_id="v2_independent_raw_elf64_rejected",
                    description="Independent sandboxed QEMU rejects raw v2 ELF64 payload with exact exit 1 and expected diagnostic",
                    image_path=out_payload,
                    expected_exit=V2_EXPECTED_RAW_ELF64_EXIT,
                    expected_hash=V2_KERNEL_PAYLOAD_SHA256,
                    expected_stderr_substring=EXPECTED_RAW_ELF64_STDERR,
                    timeout_s=timeout_s,
                    memory_mb=memory_mb,
                    accel=accel,
                    work_root=work_root,
                    captures_dir=captures_dir,
                    artifacts_dir=artifacts_dir,
                )
            )
        base_result["independent_sandboxed_qemu_outcomes"] = qemu_cases
        expected_case_ids = [
            "v2_independent_positive_64M",
            "v2_independent_positive_96M",
            "v2_independent_positive_128M",
            "v2_independent_negative_41",
            "v2_independent_overflow_trap",
            "v2_independent_skip_call",
            "v2_independent_hang_timeout",
            "v2_independent_raw_elf64_rejected",
        ]
        by_id = {c["case_id"]: c for c in qemu_cases}
        for cid in expected_case_ids:
            c = by_id.get(cid)
            if c is None:
                failures.append(f"independent_qemu_case_missing:{cid}")
            elif cid == "v2_independent_hang_timeout":
                if c.get("control_pass") is not True:
                    failures.append("independent_qemu_case_failed:v2_independent_hang_timeout")
            elif c.get("status") != "pass":
                failures.append(f"independent_qemu_case_failed:{cid}:{c.get('status')}:{c.get('failure_reason')}")

        # 7) Verify archived source snapshot/external inputs unchanged after run.
        snapshot_after = _validate_v2_archived_snapshot(repo_root)
        source_unchanged = bool(
            snapshot_after["all_verified"]
            and snapshot_before["manifest_sha256"] == snapshot_after.get("manifest_sha256")
            and snapshot_before["files"] == snapshot_after["files"]
        )
        base_result["dependencies"]["archived_v2_source_snapshot_after"] = {
            "manifest_sha256": snapshot_after.get("manifest_sha256"),
            "all_verified": snapshot_after.get("all_verified"),
            "files_unchanged": snapshot_before["files"] == snapshot_after["files"],
        }
        base_result["source_copy"]["source_closure_unchanged_during_run"] = source_unchanged
        base_result["source_copy"]["source_closure_hashes_after_tree_sha256"] = snapshot_after.get("snapshot_tree_sha256")
        if not source_unchanged:
            failures.append("archived_source_snapshot_or_external_modified_during_run")
        external_after = _validate_external_toolchain_inputs(toolchain)
        external_unchanged = external_after["all_verified"] and {
            e["id"]: e["observed_sha256"] for e in external_after["entries"]
        } == {e["id"]: e["observed_sha256"] for e in external["entries"]}
        base_result["dependencies"]["external_readonly_toolchain_inputs"]["unchanged_after_run"] = external_unchanged
        if not external_unchanged:
            failures.append("external_toolchain_inputs_changed_during_run")

        # Overall classification: differentiate bounded timeout from other failures.
        timed_out_boot = bool(run_res.get("timed_out"))
        timed_out_independent = any(c.get("status") == "timeout" and c.get("case_id") != "v2_independent_hang_timeout" for c in qemu_cases)
        if not failures:
            overall = "current_source_v2_pass"
            failure_reason = None
            failure_closed = False
        elif timed_out_boot or timed_out_independent:
            overall = "current_source_v2_timeout"
            failure_reason = ",".join(failures + ["timeout"])
            failure_closed = True
        else:
            overall = "current_source_v2_failure"
            failure_reason = ",".join(failures)
            failure_closed = True
        base_result["status"] = overall
        base_result["failure_closed"] = failure_closed
        base_result["failure_reason"] = failure_reason
        if failure_closed:
            base_result["current_failure"] = {
                "stage": "boot_test_or_independent_qemu_or_artifact_validation",
                "command": "isolated_copied_boot_test_sh",
                "exit_code": run_res.get("returncode"),
                "timed_out": run_res.get("timed_out"),
                "failure_reason": failure_reason,
                "diagnostic_excerpt": summarize_text(log_text, 6000),
                "log_artifact": log_art["path"],
                "log_sha256": log_art["sha256"],
            }
        return finish(base_result)
    except Exception as exc:
        try:
            cleanup = registry.cleanup(work_root)
        except Exception:
            cleanup = {"removed": False}
        base_result["status"] = "current_source_v2_failure"
        base_result["failure_closed"] = True
        base_result["failure_reason"] = f"v2_runner_exception:{type(exc).__name__}:{exc}"
        base_result["current_failure"] = {
            "stage": "v2_runner_exception",
            "command": None,
            "failure_reason": base_result["failure_reason"],
            "exit_code": None,
            "timed_out": False,
            "diagnostic_excerpt": f"{type(exc).__name__}: {exc}",
        }
        base_result["temporary_tooling"] = minimal_temp_summary()
        base_result["temporary_tooling"]["work_root_cleanup"] = cleanup
        write_json(out_dir / "evidence.json", base_result)
        (out_dir / "report.md").write_text(_render_current_source_v2_report(base_result), encoding="utf-8")
        return _publicize_and_reload(eval_dir, out_dir)


def _render_current_source_v2_report(result: Dict[str, Any]) -> str:
    lines = [
        "# Current Blood Source v2 Integration Evaluation (fail-closed, heavy-gated)",
        "",
        f"- Run ID: `{result['run_id']}`",
        f"- Status: **{result['status']}**; failure_closed: **{result.get('failure_closed')}**; skipped: **{result.get('skipped')}**",
        f"- Failure reason: `{result.get('failure_reason')}`",
        f"- Scope: `{result['labels']['evidence_scope']}`",
        f"- Interpretation: {result['labels']['interpretation']}",
        f"- Heavy gate verified: **{result['labels'].get('heavy_gate_verified')}**; nested scope launched: **{result['labels'].get('nested_scope_launched')}**; warm compiler only: **{result.get('resource_limits_and_sandbox', {}).get('warm_compiler_only')}**",
        "",
        "## Heavy gate / scope contract",
        "",
    ]
    gate = result.get("heavy_gate", {})
    lines.append(f"- verified={gate.get('verified')}; expected_scope=`{gate.get('expected_scope')}`; cgroup=`{gate.get('cgroup_rel')}`; limits=`{gate.get('limits_observed')}`")
    if gate.get("reasons"):
        lines.append(f"- reasons: `{gate.get('reasons')}`")
    lines += ["", "## Dependencies and pins", ""]
    deps = result.get("dependencies", {})
    for line in deps.get("exact_dependency_report", []):
        lines.append(f"- {line}")
    for k in ["expected_v2_pins", "legacy_v1_excluded_pins"]:
        lines.append(f"- {k}: `{deps.get(k)}`")
    wt = deps.get("warm_toolchain") or {}
    lines.append(f"- warm toolchain valid={wt.get('valid')} compiled_copied={wt.get('copied_into_scratch')} compiler_sha256=`{wt.get('compiler_sha256')}` std_store_sha256=`{wt.get('std_store_sysroot_sha256')}`")
    ext = deps.get("external_readonly_toolchain_inputs") or {}
    lines.append(f"- external readonly inputs all_verified={ext.get('all_verified')} unchanged_after_run={ext.get('unchanged_after_run')}")
    sc = result.get("source_copy", {})
    lines.append(f"- source_origin=`{sc.get('source_origin')}` archived_snapshot_used={sc.get('archived_snapshot_used')} archived_manifest_sha256=`{sc.get('archived_snapshot_manifest_sha256')}` manifest_pin={sc.get('archived_snapshot_manifest_matches_pin')} archived_files={sc.get('archived_snapshot_file_count')} current_tracked_source_used={sc.get('current_tracked_source_used')}")
    lines.append(f"- isolated source copy copied={sc.get('copied')} files={sc.get('copied_file_count')} tree_sha256=`{sc.get('copied_tree_sha256')}` memory_mirror={sc.get('memory_mirror_verified')} boot_test_sh_pin={sc.get('boot_test_sh_pin_matches')} source_unchanged={sc.get('source_closure_unchanged_during_run')}")
    for note in sc.get("provenance_drift_notes", []):
        lines.append(f"- provenance drift: {note}")
    shim = sc.get("v2_checkout_cache_compat_shim") or {}
    if shim:
        lines.append(f"- v2 checkout-cache compatibility shim: applied={shim.get('applied')} target={shim.get('target')} reason={shim.get('reason')} archived_sha256={shim.get('archived_boot_test_sh_sha256')} runtime_sha256={shim.get('runtime_boot_test_sh_sha256')} only_cache_env_line_changed={shim.get('only_cache_env_line_changed')}")
    lines += ["", "## Isolated copied boot/test.sh run", ""]
    br = result.get("boot_test_sh_run")
    if br:
        lines.append(f"- rc={br.get('returncode')} timed_out={br.get('timed_out')} wall={br.get('wall_s')}s log=`{br.get('log_artifact')}` sha256=`{br.get('log_sha256')}`")
        lines.append(f"- serial env used: `{br.get('env_heavy_serial_verified')}`; nested scope launched={br.get('nested_scope_launched')}")
    bp = result.get("boot_test_parsed") or {}
    if bp:
        lines.append(f"- parsed: passed={bp.get('summary_passed')} failed={bp.get('summary_failed')} pass_lines={bp.get('pass_line_count')} fail_lines={bp.get('fail_line_count')} qemu_outcomes_pass={bp.get('all_qemu_outcomes_pass')} required_markers_pass={bp.get('all_required_markers_pass')}")
        for q in bp.get("qemu_outcomes", []):
            lines.append(f"  - {q['label']}: expected={q['expected_exit']} observed={q['observed_exit']} pass={q['pass']} line=`{q.get('pass_line')}`")
    lines += ["", "## Independent sandboxed QEMU outcomes", ""]
    for c in result.get("independent_sandboxed_qemu_outcomes", []):
        lines.append(f"- `{c.get('case_id')}` status={c.get('status')} expected_exit={c.get('expected_exit')} observed_exit={c.get('observed_exit')} timed_out={c.get('timed_out')} control_pass={c.get('control_pass')} failure_reason={c.get('failure_reason')}")
    ra = result.get("rebuilt_artifacts")
    if ra:
        lines += ["", "## Rebuilt v2 artifacts", ""]
        lines.append(f"- boot_image_sha256=`{ra.get('boot_image_sha256')}` payload_sha256=`{ra.get('kernel_payload_sha256')}` matches_v2_pins={ra.get('matches_v2_pins')} equals_legacy_v1={ra.get('equals_legacy_v1_target')} sums_match={ra.get('sha256sums_matches_v2_pins')}")
        lines.append(f"- boot image structure valid={ra.get('boot_image_structure', {}).get('valid_header')} issues={ra.get('boot_image_structure', {}).get('issues')}")
        lines.append(f"- payload structure valid={ra.get('kernel_payload_structure', {}).get('valid_header')} issues={ra.get('kernel_payload_structure', {}).get('issues')}")
    lines += ["", "## Legacy substitution checks", ""]
    for k, v in (result.get("legacy_substitution_checks") or {}).items():
        lines.append(f"- {k}: `{v}`")
    lines += ["", "## Artifacts and hashes", ""]
    for a in result.get("artifacts", {}).get("files", []):
        lines.append(f"- `{a['path']}` sha256 `{a['sha256']}` bytes {a['bytes']}")
    lines += ["", "## Temporary tooling removal", ""]
    tt = result.get("temporary_tooling", {})
    lines.append(f"- tracked paths={tt.get('tracked_paths_created')} outside_scratch={tt.get('outside_repo_scratch_count')} removed={tt.get('outside_repo_scratch_removed')} leftovers={tt.get('leftovers')} external={tt.get('external_tooling_created')}")
    lines += ["", "## Gaps / non-claims / owner handoff", ""]
    for g in result.get("gaps", []):
        lines.append(f"- {g}")
    lines.append(f"- Required owner profile refresh and copy list documented in `{result.get('owner_profile_refresh_documented', 'evaluation/V2_HANDOFF.md')}`.")
    lines.append("")
    return "\n".join(lines)


def run_blood_current_source_v3_check(
    *,
    eval_dir: Path,
    out_dir: Path,
    toolchain_root: Optional[Path] = None,
    build_timeout_s: float = 180.0,
    timeout_s: float = 8.0,
    memory_mb: int = 64,
    accel: str = "tcg",
) -> Dict[str, Any]:
    """v3 tracked-source evaluation: distinct from archived v2; fail-closed heavy scope only.

    Uses the tracked v3 source closure (pinned tree/current scripts/artifacts), copies
    it with the warm provisioned toolchain into isolated scratch, runs copied v3
    boot/test.sh, and checks exact 88 controls + independent QEMU/synthetic probes,
    process-status/signal calibration, and offline early-map reference checks.
    """
    eval_dir = eval_dir.resolve()
    repo_root = eval_dir.parent.resolve()
    if not (is_inside(out_dir, eval_dir) or is_under_approved_temp(out_dir)):
        raise SafetyViolation(f"v3 current-source output must stay inside evaluation/ or approved scratch: {out_dir}")
    if out_dir.exists():
        raise SafetyViolation(f"v3 current-source output directory already exists: {out_dir}")
    if timeout_s < BOUNDS["min_timeout_s"] or timeout_s > BOUNDS["max_timeout_s"]:
        raise EvalError(f"timeout_s must be within [{BOUNDS['min_timeout_s']}, {BOUNDS['max_timeout_s']}]")
    if memory_mb < BOUNDS["min_memory_mb"] or memory_mb > BOUNDS["max_memory_mb"]:
        raise EvalError(f"memory_mb must be within [{BOUNDS['min_memory_mb']}, {BOUNDS['max_memory_mb']}]")
    if accel != "tcg":
        raise EvalError("v3 current-source check supports accel=tcg only")
    if build_timeout_s < 10.0 or build_timeout_s > 300.0:
        raise EvalError("build_timeout_s must be within [10, 300] for the bounded warm heavy job")
    out_dir.mkdir(parents=True, exist_ok=False)
    artifacts_dir = out_dir / "artifacts"
    artifacts_dir.mkdir()
    run_id = f"blood-current-source-v3-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}-{secrets.token_hex(3)}"
    gate = _v2_heavy_gate_snapshot()
    qemu_version = _qemu_version()
    sandbox_info = sandbox_availability()

    def minimal_temp_summary() -> Dict[str, Any]:
        return {
            "tracked_paths_created": 0,
            "outside_repo_scratch_count": 0,
            "outside_repo_scratch_removed": True,
            "all_removed": True,
            "removal_verified": True,
            "leftovers": [],
            "external_tooling_created": [],
            "external_tooling_created_count": 0,
            "ledger_path": "removal_ledger.json",
            "shared_blood_cache_untouched_by_env": True,
            "note": "No scratch work root created for this result.",
        }

    if not gate["verified"]:
        ledger = {
            "schema_version": 1,
            "generated_utc": utc_now(),
            "evaluation_dir": str(eval_dir),
            "work_root": None,
            "approved_scratch_parent": str(approved_scratch_base().parent),
            "temporary_paths_created": [],
            "temporary_paths_created_count": 0,
            "outside_repo_scratch_paths": [],
            "outside_repo_scratch_count": 0,
            "external_tooling_created": [],
            "external_tooling_created_count": 0,
            "leftovers": [],
            "all_removed": True,
            "removal_verified": True,
            "outside_repo_scratch_removed": True,
            "notes": ["Gate refusal created no temporary work root."],
        }
        write_json(out_dir / "removal_ledger.json", ledger)
        deps = {
            "heavy_gate": gate,
            "toolchain_root": "<repo>/.bloodos/toolchains/bloodos-toolchain",
            "warm_toolchain_required": True,
            "cold_provisioning_allowed": False,
            "cold_provisioning_invoked": False,
            "source_origin": "tracked_v3_source",
            "tracked_v3_source": None,
            "expected_v3_pins": {
                "boot_image_sha256": V3_BOOT_IMAGE_SHA256,
                "kernel_payload_sha256": V3_KERNEL_PAYLOAD_SHA256,
                "expected_sha256sums_sha256": V3_EXPECTED_SHA256SUMS_SHA256,
                "boot_test_sh_sha256": V3_BOOT_TEST_SH_SHA256,
                "tracked_source_closure_tree_sha256": V3_TRACKED_SOURCE_CLOSURE_SHA256,
            },
            "excluded_v2_and_legacy_pins": {
                "v2_boot_image_sha256": V2_BOOT_IMAGE_SHA256,
                "v2_kernel_payload_sha256": V2_KERNEL_PAYLOAD_SHA256,
                "legacy_v1_boot_image_sha256": EXPECTED_BLOOD_IMAGE_SHA256,
                "legacy_v1_kernel_payload_sha256": EXPECTED_BLOOD_PAYLOAD_SHA256,
            },
            "historical_artifacts_used": False,
            "legacy_emitter_fallback_used": False,
            "skipped": False,
            "exact_dependency_report": [
                "heavy gate: coordination/scripts/heavy_job.py run (post-preflight verified scope)",
                "tracked v3 source closure pin: " + str(V3_TRACKED_SOURCE_CLOSURE_SHA256),
                "warm provisioned toolchain: toolchain_root/freestanding-toolchain/" + V2_PROVISIONED_KEY,
                "qemu-system-x86_64: " + str(qemu_version),
                "v3 source closure copied only inside verified heavy scope",
            ],
        }
        result = {
            "schema_version": RESULT_SCHEMA_VERSION,
            "framework": {"name": FRAMEWORK_NAME, "version": FRAMEWORK_VERSION},
            "run_id": run_id,
            "generated_utc": utc_now(),
            "kind": V3_CURRENT_SOURCE_KIND,
            "status": "current_source_v3_gate_required",
            "failure_closed": True,
            "skipped": False,
            "failure_reason": "heavy_gate_required:run_under_default_heavy_job_py_after_preflight:" + ";".join(gate["reasons"]),
            "labels": {
                "evidence_scope": V3_CURRENT_SOURCE_EVIDENCE_SCOPE,
                "current_source_integration_check": True,
                "current_source_version": "v3",
                "source_origin": "tracked_v3_source",
                "current_source_rebuild_attempted": False,
                "heavy_gate_verified": False,
                "nested_scope_launched": False,
                "historical_artifact_substitution_used": False,
                "v2_or_legacy_substitution_used": False,
                "legacy_emitter_fallback_used": False,
                "skipped": False,
                "is_historical_artifact_only": False,
                "signal_safe_process_controls": True,
                "serial_readiness_verified": False,
                "os_boot_measured": False,
                "os_image_booted": False,
                "host_process_baseline": False,
                "comparative_claim_allowed": False,
                "interpretation": "Explicit v3 tracked-source evaluation requires an already-verified heavy_job.py child scope; refused closed without launching heavy work or a nested scope.",
            },
            "heavy_gate": gate,
            "dependencies": deps,
            "source_copy": {"copied": False, "source_origin": "tracked_v3_source", "reason": "heavy_gate_not_verified"},
            "commands_executed": [],
            "current_failure": {
                "stage": "heavy_gate_preflight",
                "command": None,
                "failure_reason": "heavy_gate_required",
                "exit_code": None,
                "timed_out": False,
                "diagnostic_excerpt": "; ".join(gate["reasons"]),
            },
            "boot_test_sh_run": None,
            "boot_test_parsed": None,
            "independent_sandboxed_qemu_outcomes": [],
            "independent_process_controls": [],
            "independent_offline_controls": [],
            "rebuilt_artifacts": None,
            "v2_legacy_substitution_checks": {
                "v2_or_legacy_artifacts_used": [],
                "v2_or_legacy_pins_compared_as_pass": False,
                "legacy_emitter_used": False,
                "current_code_substitution_used": False,
            },
            "artifacts": {"files": []},
            "resource_limits_and_sandbox": {
                "heavy_gate_required": True,
                "heavy_gate_verified": False,
                "nested_scope_launched": False,
                "build_timeout_s": build_timeout_s,
            },
            "reproducibility": {
                "v3_pins": {"boot_image_sha256": V3_BOOT_IMAGE_SHA256, "kernel_payload_sha256": V3_KERNEL_PAYLOAD_SHA256},
                "heavy_scope": gate["expected_scope"],
                "nested_scope_launched": False,
            },
            "temporary_tooling": minimal_temp_summary(),
            "gaps": [
                "v3 current-source evaluation is heavy and must run under coordination/scripts/heavy_job.py run after preflight in the verified transient scope; this invocation refused closed.",
                "Not a historical-artifact verification, fixture, serial-readiness, OS/kernel boot, or equivalence claim; v3 is distinct from archived v2.",
            ],
            "owner_profile_refresh_documented": "evaluation/V3_HANDOFF.md",
        }
        write_json(out_dir / "evidence.json", result)
        (out_dir / "report.md").write_text(_render_current_source_v3_report(result), encoding="utf-8")
        return _publicize_and_reload(eval_dir, out_dir)

    work_root = (approved_scratch_base() / run_id).resolve()
    if not is_under_approved_temp(work_root):
        raise SafetyViolation(f"v3 work root outside approved scratch: {work_root}")
    work_root.mkdir(parents=True, exist_ok=False)
    registry = TempToolingRegistry(evaluation_dir=eval_dir, work_root=work_root)
    registry.register(work_root, kind="blood_v3_current_source_work_root", note=run_id)
    toolchain = _resolve_toolchain_root_for(eval_dir, toolchain_root)
    warnings: List[str] = []
    failures: List[str] = []

    def finish(result: Dict[str, Any]) -> Dict[str, Any]:
        files = []
        for p in sorted(artifacts_dir.iterdir()):
            if p.is_file():
                files.append({"path": f"artifacts/{p.name}", "sha256": sha256_file(p), "bytes": p.stat().st_size})
        result["artifacts"] = {"files": files, **{k: v for k, v in result.get("artifacts", {}).items() if k != "files"}}
        result["temporary_tooling"] = _finalize_tooling(out_dir, registry, work_root)
        write_json(out_dir / "evidence.json", result)
        (out_dir / "report.md").write_text(_render_current_source_v3_report(result), encoding="utf-8")
        return _publicize_and_reload(eval_dir, out_dir)

    base_result: Dict[str, Any] = {
        "schema_version": RESULT_SCHEMA_VERSION,
        "framework": {"name": FRAMEWORK_NAME, "version": FRAMEWORK_VERSION},
        "run_id": run_id,
        "generated_utc": utc_now(),
        "kind": V3_CURRENT_SOURCE_KIND,
        "status": "current_source_v3_failure",
        "failure_closed": True,
        "skipped": False,
        "failure_reason": None,
        "labels": {
            "evidence_scope": V3_CURRENT_SOURCE_EVIDENCE_SCOPE,
            "current_source_integration_check": True,
            "current_source_version": "v3",
            "source_origin": "tracked_v3_source",
            "current_source_rebuild_attempted": True,
            "heavy_gate_verified": True,
            "nested_scope_launched": False,
            "historical_artifact_substitution_used": False,
            "v2_or_legacy_substitution_used": False,
            "legacy_emitter_fallback_used": False,
            "skipped": False,
            "is_historical_artifact_only": False,
            "is_blood_payload_smoke_result": False,
            "signal_safe_process_controls": True,
            "serial_readiness_verified": False,
            "os_boot_measured": False,
            "os_image_booted": False,
            "host_process_baseline": False,
            "comparative_claim_allowed": False,
            "interpretation": "Explicit distinct v3 tracked-source evaluation in a verified heavy-job scope: tracked pinned v3 closure + copied boot/test.sh, exact 88 controls, independent QEMU/synthetic probes/process/early-map checks, signal-safe negative-status classification, no v2/legacy substitution.",
        },
        "heavy_gate": gate,
        "dependencies": {
            "heavy_gate": gate,
            "toolchain_root": str(toolchain),
            "warm_toolchain_required": True,
            "cold_provisioning_allowed": False,
            "cold_provisioning_invoked": False,
            "warm_toolchain": None,
            "external_readonly_toolchain_inputs": None,
            "tracked_v3_source": None,
            "tracked_v3_reference_artifacts": None,
            "expected_v3_pins": {
                "boot_image_sha256": V3_BOOT_IMAGE_SHA256,
                "kernel_payload_sha256": V3_KERNEL_PAYLOAD_SHA256,
                "expected_sha256sums_sha256": V3_EXPECTED_SHA256SUMS_SHA256,
                "boot_test_sh_sha256": V3_BOOT_TEST_SH_SHA256,
                "memory_source_sha256": V3_MEMORY_SOURCE_SHA256,
                "patch_sha256": V3_PATCH_SHA256,
                "provision_script_sha256": V3_PROVISION_SCRIPT_SHA256,
                "source_closure_tree_sha256": V3_TRACKED_SOURCE_CLOSURE_SHA256,
                "expected_check_count": V3_EXPECTED_CHECK_COUNT,
                "expected_early_map_cases": V3_EARLY_MAP_CASE_COUNT,
                "expected_probe_count": len(V3_EXPECTED_PROBE_EXITS),
            },
            "excluded_v2_and_legacy_pins": {
                "v2_boot_image_sha256": V2_BOOT_IMAGE_SHA256,
                "v2_kernel_payload_sha256": V2_KERNEL_PAYLOAD_SHA256,
                "legacy_v1_boot_image_sha256": EXPECTED_BLOOD_IMAGE_SHA256,
                "legacy_v1_kernel_payload_sha256": EXPECTED_BLOOD_PAYLOAD_SHA256,
            },
            "exact_dependency_report": [
                "heavy gate: verified already-inside bloodos-heavy-<uid>.scope; no nested scope launched",
                "tracked v3 source closure pin: " + V3_TRACKED_SOURCE_CLOSURE_SHA256,
                "warm provisioned toolchain required: " + str(toolchain) + "/freestanding-toolchain/" + V2_PROVISIONED_KEY,
                "qemu-system-x86_64: " + str(qemu_version),
                "python3 stdlib evaluation runner",
                "tracked v3 source closure copied to isolated scratch: " + ", ".join(V3_SOURCE_DIR_CLOSURE + V3_SOURCE_FILE_CLOSURE),
            ],
        },
        "source_copy": {
            "copied": False,
            "source_origin": "tracked_v3_source",
            "tracked_source_used": True,
            "archived_v2_source_used": False,
            "scratch_closure_roots": V3_SOURCE_DIR_CLOSURE + V3_SOURCE_FILE_CLOSURE,
            "memory_mirror_verified": False,
            "expected_sha_file_verified": False,
            "boot_test_sh_pin_matches": False,
            "tracked_source_closure_pin_matches": False,
        },
        "commands_executed": [],
        "current_failure": None,
        "boot_test_sh_run": None,
        "boot_test_parsed": None,
        "independent_sandboxed_qemu_outcomes": [],
        "independent_process_controls": [],
        "independent_offline_controls": [],
        "rebuilt_artifacts": None,
        "v2_legacy_substitution_checks": {
            "v2_or_legacy_artifacts_used": [],
            "v2_or_legacy_pins_compared_as_pass": False,
            "legacy_emitter_used": False,
            "historical_manifest_used": False,
            "current_code_substitution_used": False,
            "built_artifacts_equal_v2_or_legacy": False,
        },
        "artifacts": {"files": []},
        "resource_limits_and_sandbox": {
            "heavy_gate_required": True,
            "heavy_gate_verified": True,
            "nested_scope_launched": False,
            "heavy_scope_limits": gate.get("limits_observed"),
            "qemu_timeout_s": timeout_s,
            "qemu_memory_mb": memory_mb,
            "qemu_vcpus": 1,
            "qemu_cpu": "qemu64",
            "qemu_accel": accel,
            "qemu_network": "-nic none",
            "qemu_nodefaults": True,
            "qemu_serial": "none",
            "build_timeout_s": build_timeout_s,
            "scratch_root": str(approved_scratch_base()),
            "isolated_copied_boot_test_sh": True,
            "warm_compiler_only": True,
            "signal_safe_process_control_classifier": True,
        },
        "reproducibility": {
            "v3_pins": {
                "boot_image_sha256": V3_BOOT_IMAGE_SHA256,
                "kernel_payload_sha256": V3_KERNEL_PAYLOAD_SHA256,
            },
            "boot_test_sh_sha256": V3_BOOT_TEST_SH_SHA256,
            "expected_sha256sums_v3_sha256": V3_EXPECTED_SHA256SUMS_SHA256,
            "memory_source_sha256": V3_MEMORY_SOURCE_SHA256,
            "patch_sha256": V3_PATCH_SHA256,
            "provision_script_sha256": V3_PROVISION_SCRIPT_SHA256,
            "tracked_source_closure_tree_sha256": V3_TRACKED_SOURCE_CLOSURE_SHA256,
            "source_tarball_sha256": V2_SOURCE_TARBALL_SHA256,
            "seed_archive_sha256": V2_SEED_ARCHIVE_SHA256,
            "warm_compiler_sha256": V2_COMPILER_SHA256,
            "warm_std_store_sha256": V2_STD_STORE_SHA256,
            "qemu_version": qemu_version,
        },
        "gaps": [
            "v3 evaluation checks the tracked v3 candidate source and exact v3 controls; it is not an OS/kernel/userspace boot, fixture, serial-readiness, independent GDB replay, or equivalence claim.",
            "It never uses v2 archived source, legacy-v1 artifacts, v2/legacy pins as pass criteria, legacy emitter fallback, or historical manifest substitution.",
            "Heavy builds/tests run only in the verified default heavy_job.py scope after preflight; nested scopes are forbidden and missing/failed gate fails closed.",
            "Warm provisioned toolchain only; cold provisioning is not attempted by evaluation.",
            "Independent GDB harness checks from prior boot acceptance evidence are not replayed by this evaluation mode.",
        ],
        "owner_profile_refresh_documented": "evaluation/V3_HANDOFF.md",
    }

    try:
        # 1) Fail-closed dependency validation before any heavy build.
        tracked_before = _validate_v3_tracked_source(repo_root)
        base_result["dependencies"]["tracked_v3_source"] = tracked_before
        base_result["source_copy"]["tracked_source_closure_sha256_before"] = tracked_before["closure"]["tree_sha256"]
        base_result["source_copy"]["tracked_source_closure_sha256_expected"] = V3_TRACKED_SOURCE_CLOSURE_SHA256
        base_result["source_copy"]["tracked_source_closure_pin_matches"] = tracked_before["source_closure_pin_matches"]
        if not tracked_before["all_verified"]:
            failures.append("dependency_missing_or_drift:tracked_v3_source:" + str(tracked_before.get("failure_reason")))
        tracked_artifacts_before = _validate_v3_tracked_artifacts(repo_root)
        base_result["dependencies"]["tracked_v3_reference_artifacts"] = tracked_artifacts_before
        if not tracked_artifacts_before["all_verified"]:
            failures.append("dependency_drift:tracked_v3_reference_artifacts:" + ",".join(tracked_artifacts_before["failures"]))
        warm = _validate_warm_provisioned_toolchain(toolchain)
        base_result["dependencies"]["warm_toolchain"] = warm
        if not warm["valid"]:
            failures.append(warm.get("failure_reason") or "warm_provisioned_toolchain_invalid")
        external = _validate_external_toolchain_inputs(toolchain)
        base_result["dependencies"]["external_readonly_toolchain_inputs"] = external
        if not external["all_verified"]:
            failures.append(external.get("failure_reason") or "external_toolchain_inputs_invalid")
        if not qemu_version:
            failures.append("dependency_missing:qemu-system-x86_64")
        if failures:
            base_result["status"] = "current_source_v3_failure"
            base_result["failure_closed"] = True
            base_result["failure_reason"] = ",".join(failures)
            base_result["current_failure"] = {
                "stage": "dependency_preflight",
                "command": None,
                "failure_reason": base_result["failure_reason"],
                "exit_code": None,
                "timed_out": False,
                "diagnostic_excerpt": base_result["failure_reason"],
            }
            return finish(base_result)

        # 2) Copy tracked v3 source closure to isolated scratch.
        scratch_root = work_root / "repo"
        scratch_root.mkdir()
        copied_files: List[str] = []
        for rel in V3_SOURCE_DIR_CLOSURE:
            src = repo_root / rel
            dest = scratch_root / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copytree(src, dest, symlinks=False)
            for p in sorted(dest.rglob("*")):
                if p.is_file():
                    copied_files.append(str(p.relative_to(scratch_root)))
        for rel in V3_SOURCE_FILE_CLOSURE:
            src = repo_root / rel
            dest = scratch_root / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dest)
            copied_files.append(rel)
        copied_hashes = {rel: sha256_file(scratch_root / rel) for rel in sorted(copied_files)}
        copied_matches_tracked = copied_hashes == tracked_before["closure"]["files"]
        if not copied_matches_tracked:
            failures.append("copied_v3_source_closure_mismatch")
        boot_test_hash = copied_hashes.get("boot/test.sh")
        expected_sha_hash = copied_hashes.get("boot/expected-sha256sums.v3")
        memory_guest_hash = copied_hashes.get("boot/kernel/memory.blood")
        memory_component_hash = copied_hashes.get("components/memory/memory.blood")
        boot_test_pin_ok = boot_test_hash == V3_BOOT_TEST_SH_SHA256
        expected_sha_pin_ok = expected_sha_hash == V3_EXPECTED_SHA256SUMS_SHA256
        memory_mirror_ok = memory_guest_hash == memory_component_hash == V3_MEMORY_SOURCE_SHA256
        expected_sha_content = (scratch_root / "boot/expected-sha256sums.v3").read_text(encoding="utf-8") if (scratch_root / "boot/expected-sha256sums.v3").is_file() else ""
        expected_sha_content_pins_ok = (
            f"{V3_BOOT_IMAGE_SHA256}  boot-image.elf" in expected_sha_content
            and f"{V3_KERNEL_PAYLOAD_SHA256}  kernel-payload.elf" in expected_sha_content
        )
        patch_hash = copied_hashes.get("toolchain/patches/blood-freestanding.patch")
        patch_ok = patch_hash == V3_PATCH_SHA256
        provision_script_rel = "toolchain/scripts/provision_patched_toolchain.sh"
        provision_script_hash = copied_hashes.get(provision_script_rel)
        provision_ok = provision_script_hash == V3_PROVISION_SCRIPT_SHA256
        copied_tree_sha = sha256_json(copied_hashes)
        base_result["source_copy"].update(
            {
                "copied": True,
                "source_origin": "tracked_v3_source",
                "tracked_source_used": True,
                "archived_v2_source_used": False,
                "scratch_root_relative": "repo",
                "copied_file_count": len(copied_hashes),
                "copied_tree_sha256": copied_tree_sha,
                "copied_hashes": copied_hashes,
                "copied_matches_tracked_closure": copied_matches_tracked,
                "memory_mirror_verified": memory_mirror_ok,
                "memory_guest_sha256": memory_guest_hash,
                "memory_component_sha256": memory_component_hash,
                "expected_sha_file_verified": expected_sha_pin_ok and expected_sha_content_pins_ok,
                "expected_sha_content_pins_match_v3": expected_sha_content_pins_ok,
                "boot_test_sh_pin_matches": boot_test_pin_ok,
                "boot_test_sh_sha256_observed": boot_test_hash,
                "patch_pin_matches": patch_ok,
                "patch_sha256_observed": patch_hash,
                "provision_script_pin_matches": provision_ok,
                "provision_script_sha256_observed": provision_script_hash,
                "tracked_source_closure_pin_matches": copied_tree_sha == V3_TRACKED_SOURCE_CLOSURE_SHA256,
            }
        )
        copy_failures = []
        if not copied_matches_tracked:
            copy_failures.append("copied_v3_source_closure_mismatch")
        if copied_tree_sha != V3_TRACKED_SOURCE_CLOSURE_SHA256:
            copy_failures.append("tracked_v3_source_closure_pin_mismatch")
        if not boot_test_pin_ok:
            copy_failures.append("boot_test_sh_pin_mismatch")
        if not expected_sha_pin_ok or not expected_sha_content_pins_ok:
            copy_failures.append("expected_sha256sums_v3_pin_mismatch")
        if not memory_mirror_ok:
            copy_failures.append("memory_mirror_or_pin_mismatch")
        if not patch_ok:
            copy_failures.append("blood_freestanding_patch_pin_mismatch")
        if not provision_ok:
            copy_failures.append("provision_script_pin_mismatch")
        if copy_failures:
            base_result["status"] = "current_source_v3_failure"
            base_result["failure_closed"] = True
            base_result["failure_reason"] = ",".join(copy_failures)
            base_result["current_failure"] = {
                "stage": "source_copy_validation",
                "command": None,
                "failure_reason": base_result["failure_reason"],
                "exit_code": None,
                "timed_out": False,
                "diagnostic_excerpt": base_result["failure_reason"],
            }
            return finish(base_result)

        # 3) Copy validated warm provisioned toolchain into scratch (warm only).
        scratch_patched_base = scratch_root / ".bloodos" / "toolchains" / "bloodos-toolchain" / "freestanding-toolchain"
        warm_source = Path(warm["path"])
        warm_dest = scratch_patched_base / V2_PROVISIONED_KEY
        warm_dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(warm_source, warm_dest, symlinks=False)
        copied_compiler = warm_dest / "blood"
        copied_sysroot = warm_dest / "std-store" / "sysroot.k2"
        os.chmod(copied_compiler, 0o700)
        copied_warm_ok = (
            _sha(copied_compiler) == V2_COMPILER_SHA256
            and _sha(copied_sysroot) == V2_STD_STORE_SHA256
            and (warm_dest / "stamp").is_file()
            and _sha(warm_dest / "stamp") == warm["stamp_sha256"]
        )
        base_result["dependencies"]["warm_toolchain"]["copied_into_scratch"] = True
        base_result["dependencies"]["warm_toolchain"]["copied_path_relative"] = "repo/.bloodos/toolchains/bloodos-toolchain/freestanding-toolchain/" + V2_PROVISIONED_KEY
        base_result["dependencies"]["warm_toolchain"]["copied_hashes_verified"] = copied_warm_ok
        if not copied_warm_ok:
            base_result["status"] = "current_source_v3_failure"
            base_result["failure_closed"] = True
            base_result["failure_reason"] = "warm_toolchain_copy_hash_mismatch"
            base_result["current_failure"] = {
                "stage": "warm_toolchain_copy",
                "command": None,
                "failure_reason": "warm_toolchain_copy_hash_mismatch",
                "exit_code": None,
                "timed_out": False,
                "diagnostic_excerpt": "copied warm compiler/std-store/stamp hashes did not match pins",
            }
            return finish(base_result)

        copy_manifest = {
            "source_origin": "tracked_v3_source",
            "tracked_source_closure_sha256": V3_TRACKED_SOURCE_CLOSURE_SHA256,
            "tracked_source_files": tracked_before["closure"]["files"],
            "copied_files": copied_hashes,
            "copied_tree_sha256": copied_tree_sha,
            "memory_mirror_verified": memory_mirror_ok,
            "warm_toolchain_copied_path": base_result["dependencies"]["warm_toolchain"]["copied_path_relative"],
            "warm_compiler_sha256": V2_COMPILER_SHA256,
            "warm_std_store_sha256": V2_STD_STORE_SHA256,
            "external_readonly_inputs": external["entries"],
            "v3_pins": base_result["dependencies"]["expected_v3_pins"],
            "tracked_reference_artifacts": tracked_artifacts_before,
        }
        write_json(artifacts_dir / "v3-input-copy-manifest.json", copy_manifest)

        # 4) Run isolated copied v3 boot/test.sh inside verified heavy scope.
        stage_home = work_root / "home"
        stage_tmp = work_root / "tmp"
        stage_home.mkdir()
        stage_tmp.mkdir()
        boot_test_log = work_root / "isolated-boot-test.run.log"
        child_paths = _v2_copied_boot_test_paths(scratch_root)
        env = _v2_copied_boot_test_env(
            scratch_root=scratch_root,
            toolchain=toolchain,
            patched_toolchain_base=scratch_patched_base,
            stage_home=stage_home,
            stage_tmp=stage_tmp,
        )
        env.update({k: os.environ.get(k, v) for k, v in V2_HEAVY_SERIAL_ENV.items()})
        env.update(V2_HEAVY_SERIAL_ENV)
        cmd_argv = ["bash", "boot/test.sh"]
        run_res = _run_build_command(cmd_argv, cwd=scratch_root, env=env, timeout_s=build_timeout_s, log_path=boot_test_log)
        log_text = boot_test_log.read_text(encoding="utf-8", errors="replace") if boot_test_log.is_file() else ""
        log_art = _copy_artifact(boot_test_log, artifacts_dir, "v3-isolated-boot-test.log", "current_source_v3_isolated_boot_test_log")
        boot_run_entry = {
            "label": "isolated_copied_v3_boot_test_sh",
            "argv": cmd_argv,
            "cwd_relative": "repo",
            "child_workspace_root": str(child_paths["workspace_checkout_root"]),
            "child_workspace_root_form": "isolated_copied_checkout_root",
            "child_boot_work": str(child_paths["boot_work"]),
            "returncode": run_res["returncode"],
            "timed_out": run_res["timed_out"],
            "wall_s": run_res["wall_s"],
            "log_artifact": log_art["path"],
            "log_sha256": log_art["sha256"],
            "output_preview": run_res["output_preview"],
            "diagnostic_excerpt": summarize_text(log_text, 6000),
            "env_heavy_serial_verified": {k: env.get(k) for k in V2_HEAVY_SERIAL_ENV},
            "nested_scope_launched": False,
            "signal_safe_exit_classification": True,
        }
        base_result["commands_executed"].append(boot_run_entry)
        base_result["boot_test_sh_run"] = boot_run_entry
        parsed = _parse_boot_test_log_v3(log_text)
        base_result["boot_test_parsed"] = parsed
        if run_res["timed_out"] or run_res["returncode"] != 0:
            failures.append(f"boot_test_sh_failed:rc={run_res['returncode']}:timeout={run_res['timed_out']}")
        if not parsed["all_controls_pass"]:
            failures.append("v3_exact_boot_test_controls_failed")

        # 5) Verify built v3 artifacts/structure; reject v2 and legacy substitution.
        out_image = scratch_root / "boot/out/v3/boot-image.elf"
        out_payload = scratch_root / "boot/out/v3/kernel-payload.elf"
        out_sums = scratch_root / "boot/out/v3/SHA256SUMS"
        built_image_sha = _sha(out_image)
        built_payload_sha = _sha(out_payload)
        substituted = (
            built_image_sha in {V2_BOOT_IMAGE_SHA256, EXPECTED_BLOOD_IMAGE_SHA256}
            or built_payload_sha in {V2_KERNEL_PAYLOAD_SHA256, EXPECTED_BLOOD_PAYLOAD_SHA256}
        )
        v3_pins_ok = built_image_sha == V3_BOOT_IMAGE_SHA256 and built_payload_sha == V3_KERNEL_PAYLOAD_SHA256
        sums_content_ok = False
        sums_match_expected_file = False
        if out_image.is_file() and out_payload.is_file() and out_sums.is_file():
            sums_text = out_sums.read_text(encoding="utf-8", errors="replace")
            sums_content_ok = (
                f"{V3_BOOT_IMAGE_SHA256}  boot-image.elf" in sums_text
                and f"{V3_KERNEL_PAYLOAD_SHA256}  kernel-payload.elf" in sums_text
            )
            sums_match_expected_file = out_sums.read_bytes() == (scratch_root / "boot/expected-sha256sums.v3").read_bytes()
            base_result["artifacts"]["built_boot_image"] = _copy_artifact(out_image, artifacts_dir, "v3-built-boot-image.elf", "current_source_v3_built_boot_image")
            base_result["artifacts"]["built_kernel_payload"] = _copy_artifact(out_payload, artifacts_dir, "v3-built-kernel-payload.elf", "current_source_v3_built_kernel_payload")
            base_result["artifacts"]["built_sha256sums"] = _copy_artifact(out_sums, artifacts_dir, "v3-built-SHA256SUMS", "current_source_v3_built_sha256sums")
        v3_structure = parse_blood_multiboot_structure_v3(out_image.read_bytes()) if out_image.is_file() else {"valid_header": False, "issues": ["boot_image_missing"]}
        v3_payload_structure = (
            parse_blood_payload_structure_v3(out_payload.read_bytes(), payload_image_bytes=out_image.read_bytes() if out_image.is_file() else None, image_segments=v3_structure.get("segments"))
            if out_payload.is_file()
            else {"valid_header": False, "issues": ["kernel_payload_missing"]}
        )
        base_result["rebuilt_artifacts"] = {
            "boot_image_sha256": built_image_sha,
            "kernel_payload_sha256": built_payload_sha,
            "matches_v3_pins": v3_pins_ok,
            "equals_v2_or_legacy_target": substituted,
            "sha256sums_matches_v3_pins": sums_content_ok and sums_match_expected_file,
            "boot_image_structure": v3_structure,
            "kernel_payload_structure": v3_payload_structure,
        }
        base_result["v2_legacy_substitution_checks"]["built_artifacts_equal_v2_or_legacy"] = substituted
        if not v3_pins_ok:
            failures.append("published_artifacts_do_not_match_v3_pins")
        if substituted:
            failures.append("v2_or_legacy_artifact_substitution_detected")
        if not (sums_content_ok and sums_match_expected_file):
            failures.append("published_SHA256SUMS_v3_mismatch")
        if not v3_structure.get("valid_header"):
            failures.append("v3_boot_image_structure_invalid:" + ",".join(v3_structure.get("issues", [])[:5]))
        if not v3_payload_structure.get("valid_header"):
            failures.append("v3_kernel_payload_structure_invalid:" + ",".join(v3_payload_structure.get("issues", [])[:5]))

        # 6) Independent sandboxed QEMU controls on copied v3 artifacts + synthetic probes.
        boot_work_dir = child_paths["boot_work"]
        work_dirs = sorted(boot_work_dir.glob("run-*")) if boot_work_dir.is_dir() else []
        work_dir = next((d for d in work_dirs if (d / "negative-image.elf").is_file() and (d / "overflow-image.elf").is_file()), None)
        qemu_cases: List[Dict[str, Any]] = []
        captures_dir = work_root / "captures"
        captures_dir.mkdir()
        if out_image.is_file():
            for mem in (64, 96, 128):
                qemu_cases.append(
                    _run_smoke_case(
                        case_id=f"v3_independent_positive_{mem}M",
                        description=f"Independent sandboxed QEMU v3 tracked-source positive image at -m {mem}M; exact exit 85",
                        image_path=out_image,
                        expected_exit=V3_EXPECTED_POSITIVE_EXIT,
                        expected_hash=V3_BOOT_IMAGE_SHA256,
                        timeout_s=timeout_s,
                        memory_mb=mem,
                        accel=accel,
                        work_root=work_root,
                        captures_dir=captures_dir,
                        artifacts_dir=artifacts_dir,
                    )
                )
        if work_dir is not None:
            for case_id, fname, expected_exit in [
                ("v3_independent_negative_41", "negative-image.elf", V3_EXPECTED_NEGATIVE_41_EXIT),
                ("v3_independent_overflow_trap", "overflow-image.elf", V3_EXPECTED_OVERFLOW_EXIT),
                ("v3_independent_skip_call", "skip-image.elf", V3_EXPECTED_SKIP_CALL_EXIT),
            ]:
                p = work_dir / fname
                if p.is_file():
                    qemu_cases.append(
                        _run_smoke_case(
                            case_id=case_id,
                            description=f"Independent sandboxed QEMU v3 {fname} exact exit {expected_exit}",
                            image_path=p,
                            expected_exit=expected_exit,
                            expected_hash=None,
                            timeout_s=timeout_s,
                            memory_mb=memory_mb,
                            accel=accel,
                            work_root=work_root,
                            captures_dir=captures_dir,
                            artifacts_dir=artifacts_dir,
                        )
                    )
            hang = work_dir / "hang-image.elf"
            if hang.is_file():
                hang_case = _run_smoke_case(
                    case_id="v3_independent_hang_timeout",
                    description="Independent sandboxed QEMU v3 --hang image must be bounded as timeout (not pass/failure)",
                    image_path=hang,
                    expected_exit=None,
                    expected_hash=None,
                    expect_timeout=True,
                    timeout_s=min(2.0, max(BOUNDS["min_timeout_s"], timeout_s)),
                    memory_mb=memory_mb,
                    accel=accel,
                    work_root=work_root,
                    captures_dir=captures_dir,
                    artifacts_dir=artifacts_dir,
                )
                hang_case["classification_control"] = True
                hang_case["control_pass"] = hang_case["status"] == "timeout" and hang_case["timed_out"] is True
                hang_case["expected_timeout"] = True
                hang_case["failure_reason"] = None if hang_case["control_pass"] else "hang_timeout_not_classified"
                qemu_cases.append(hang_case)
            probes_dir = work_dir / "probes"
            for probe_id, probe_exit in sorted(V3_EXPECTED_PROBE_EXITS.items()):
                probe_image = probes_dir / f"{probe_id}-image.elf"
                if probe_image.is_file():
                    qemu_cases.append(
                        _run_smoke_case(
                            case_id=f"v3_independent_probe_{probe_id}",
                            description=f"Independent sandboxed QEMU v3 fixed synthetic probe {probe_id}; exact exit {probe_exit}",
                            image_path=probe_image,
                            expected_exit=probe_exit,
                            expected_hash=None,
                            timeout_s=timeout_s,
                            memory_mb=memory_mb,
                            accel=accel,
                            work_root=work_root,
                            captures_dir=captures_dir,
                            artifacts_dir=artifacts_dir,
                        )
                    )
        if out_payload.is_file():
            qemu_cases.append(
                _run_smoke_case(
                    case_id="v3_independent_raw_elf64_rejected",
                    description="Independent sandboxed QEMU rejects raw v3 ELF64 payload with exact exit 1 and expected diagnostic",
                    image_path=out_payload,
                    expected_exit=V3_EXPECTED_RAW_ELF64_EXIT,
                    expected_hash=V3_KERNEL_PAYLOAD_SHA256,
                    expected_stderr_substring=EXPECTED_RAW_ELF64_STDERR,
                    timeout_s=timeout_s,
                    memory_mb=memory_mb,
                    accel=accel,
                    work_root=work_root,
                    captures_dir=captures_dir,
                    artifacts_dir=artifacts_dir,
                )
            )
        base_result["independent_sandboxed_qemu_outcomes"] = qemu_cases
        expected_case_ids = [
            "v3_independent_positive_64M",
            "v3_independent_positive_96M",
            "v3_independent_positive_128M",
            "v3_independent_negative_41",
            "v3_independent_overflow_trap",
            "v3_independent_skip_call",
            "v3_independent_hang_timeout",
            "v3_independent_raw_elf64_rejected",
        ] + [f"v3_independent_probe_{pid}" for pid in sorted(V3_EXPECTED_PROBE_EXITS)]
        by_id = {c["case_id"]: c for c in qemu_cases}
        for cid in expected_case_ids:
            c = by_id.get(cid)
            if c is None:
                failures.append(f"independent_qemu_case_missing:{cid}")
            elif cid == "v3_independent_hang_timeout":
                if c.get("control_pass") is not True:
                    failures.append("independent_qemu_case_failed:v3_independent_hang_timeout")
            elif c.get("status") != "pass":
                failures.append(f"independent_qemu_case_failed:{cid}:{c.get('status')}:{c.get('failure_reason')}")

        # 7) Signal-safe host-process controls and offline early-map reference checks.
        process_cases: List[Dict[str, Any]] = []
        safe_env = sanitized_env(home=stage_home, tmpdir=stage_tmp)
        cal_argv = [sys.executable, "-B", "-c", "import os, signal; os.kill(os.getpid(), signal.SIGTERM)"]
        cal = _run_process_control(cal_argv, cwd=work_root, env=safe_env, timeout_s=min(5.0, timeout_s), expected_exit=V3_EXPECTED_HOST_NEGATIVE_EXIT)
        cal_pass = bool(
            cal["timed_out"] is False
            and cal["returncode"] == -V3_EXPECTED_SIGNAL_NUMBER
            and cal["signal_number"] == V3_EXPECTED_SIGNAL_NUMBER
            and cal["classified_positive_exit"] is None
            and cal["status"] == "signaled"
            and cal["pass"] is False
        )
        cal_record = {
            "case_id": "v3_independent_signal_calibration",
            "description": "signaled subprocess reports negative -15 status, never aliased to QEMU exit 0..255",
            **cal,
            "expected_signal_number": V3_EXPECTED_SIGNAL_NUMBER,
            "pass": cal_pass,
            "failure_reason": None if cal_pass else "signal_calibration_not_negative_15_or_alias_safe",
        }
        process_cases.append(cal_record)
        if not cal_pass:
            failures.append("independent_process_control_failed:v3_independent_signal_calibration")
        neg_host = (work_dir / "negative-host.elf") if work_dir is not None else None
        if neg_host is not None and neg_host.is_file():
            host_case = _run_process_control(
                [str(neg_host)],
                cwd=work_root,
                env=safe_env,
                timeout_s=timeout_s,
                expected_exit=V3_EXPECTED_HOST_NEGATIVE_EXIT,
            )
            host_case["case_id"] = "v3_independent_host_negative_41"
            host_case["description"] = "host Linux standalone negative control returns positive exit 41 (negative status rejected)"
            process_cases.append(host_case)
            if not host_case["pass"]:
                failures.append(f"independent_process_control_failed:v3_independent_host_negative_41:{host_case.get('failure_reason')}")
        else:
            process_cases.append({
                "case_id": "v3_independent_host_negative_41",
                "description": "host Linux standalone negative control returns positive exit 41 (negative status rejected)",
                "status": "failure",
                "returncode": None,
                "timed_out": False,
                "expected_exit": V3_EXPECTED_HOST_NEGATIVE_EXIT,
                "classified_positive_exit": None,
                "signal_number": None,
                "pass": False,
                "failure_reason": "host_control_binary_missing",
            })
            failures.append("independent_process_control_failed:v3_independent_host_negative_41:host_control_binary_missing")
        base_result["independent_process_controls"] = process_cases

        offline_cases: List[Dict[str, Any]] = []
        fixture_runner = scratch_root / "boot/hardening-fixtures/validate_fixtures.py"
        fixtures_res = _run_process_control([sys.executable, "-B", str(fixture_runner)], cwd=work_root, env=safe_env, timeout_s=min(30.0, max(5.0, timeout_s)), expected_exit=0)
        fixtures_res["case_id"] = "v3_independent_hardening_fixtures_static"
        the_fix_pass = bool(fixtures_res["pass"] and fixtures_res["timed_out"] is False)
        fixtures_res["pass"] = the_fix_pass
        fixtures_res["failure_reason"] = None if the_fix_pass else "hardening_fixture_static_validation_failed"
        offline_cases.append(fixtures_res)
        if not the_fix_pass:
            failures.append("independent_offline_control_failed:v3_independent_hardening_fixtures_static")
        early_runner = scratch_root / "boot/tests/hardening/early_map_fixture_tests.py"
        fixtures_dir = scratch_root / "boot/hardening-fixtures"
        early_res = _run_process_control([sys.executable, "-B", str(early_runner), str(fixtures_dir)], cwd=work_root, env=safe_env, timeout_s=min(30.0, max(5.0, timeout_s)), expected_exit=0)
        expected_early_text = f"early_map_fixture_tests_ok: {V3_EARLY_MAP_CASE_COUNT} cases, 17 status classes"
        early_pass = bool(early_res["pass"] and early_res["timed_out"] is False and expected_early_text in early_res.get("output_preview", ""))
        early_res["case_id"] = "v3_independent_early_map_offline_reference"
        early_res["expected_output_substring"] = expected_early_text
        early_res["pass"] = early_pass
        early_res["failure_reason"] = None if early_pass else "early_map_offline_reference_failed_or_mismatch"
        early_res["scope_label"] = "offline_synthetic_reference_not_booted_guest"
        offline_cases.append(early_res)
        if not early_pass:
            failures.append("independent_offline_control_failed:v3_independent_early_map_offline_reference")
        qemu_status_runner = scratch_root / "boot/tests/hardening/qemu_status_regression.py"
        status_res = _run_process_control([sys.executable, "-B", str(qemu_status_runner)], cwd=work_root, env=safe_env, timeout_s=min(30.0, max(10.0, timeout_s)), expected_exit=0)
        status_pass = bool(status_res["pass"] and status_res["timed_out"] is False and "qemu_status_regression_ok: exit/signal/timeout distinct" in status_res.get("output_preview", ""))
        status_res["case_id"] = "v3_independent_qemu_status_regression"
        status_res["expected_output_substring"] = "qemu_status_regression_ok: exit/signal/timeout distinct"
        status_res["pass"] = status_pass
        status_res["failure_reason"] = None if status_pass else "qemu_status_regression_failed_or_mismatch"
        status_res["scope_label"] = "offline_synthetic_process_status_regression_not_qemu_guest"
        offline_cases.append(status_res)
        if not status_pass:
            failures.append("independent_offline_control_failed:v3_independent_qemu_status_regression")
        base_result["independent_offline_controls"] = offline_cases

        # 8) Tracked source/artifact/external inputs unchanged after run.
        tracked_after = _validate_v3_tracked_source(repo_root)
        source_unchanged = bool(tracked_after["all_verified"] and tracked_before["closure"]["files"] == tracked_after["closure"]["files"])
        base_result["source_copy"]["source_closure_unchanged_during_run"] = source_unchanged
        base_result["source_copy"]["source_closure_hashes_after_tree_sha256"] = tracked_after["closure"]["tree_sha256"]
        base_result["dependencies"]["tracked_v3_source_after"] = {
            "all_verified": tracked_after["all_verified"],
            "tree_sha256": tracked_after["closure"]["tree_sha256"],
            "files_unchanged": tracked_before["closure"]["files"] == tracked_after["closure"]["files"],
        }
        if not source_unchanged:
            failures.append("tracked_v3_source_modified_during_run")
        tracked_artifacts_after = _validate_v3_tracked_artifacts(repo_root)
        artifacts_unchanged = bool(
            tracked_artifacts_after["all_verified"]
            and [{k: e.get(k) for k in ("id", "observed_sha256")} for e in tracked_artifacts_before["entries"]]
            == [{k: e.get(k) for k in ("id", "observed_sha256")} for e in tracked_artifacts_after["entries"]]
        )
        base_result["dependencies"]["tracked_v3_reference_artifacts_after"] = {
            "all_verified": tracked_artifacts_after["all_verified"],
            "unchanged": artifacts_unchanged,
        }
        if not artifacts_unchanged:
            failures.append("tracked_v3_reference_artifacts_modified_during_run")
        external_after = _validate_external_toolchain_inputs(toolchain)
        external_unchanged = external_after["all_verified"] and {
            e["id"]: e["observed_sha256"] for e in external_after["entries"]
        } == {e["id"]: e["observed_sha256"] for e in external["entries"]}
        base_result["dependencies"]["external_readonly_toolchain_inputs"]["unchanged_after_run"] = external_unchanged
        if not external_unchanged:
            failures.append("external_toolchain_inputs_changed_during_run")

        timed_out_boot = bool(run_res.get("timed_out"))
        timed_out_independent = any(
            c.get("status") == "timeout" and c.get("case_id") != "v3_independent_hang_timeout"
            for c in qemu_cases
        )
        if not failures:
            overall = "current_source_v3_pass"
            failure_reason = None
            failure_closed = False
        elif timed_out_boot or timed_out_independent:
            overall = "current_source_v3_timeout"
            failure_reason = ",".join(failures + ["timeout"])
            failure_closed = True
        else:
            overall = "current_source_v3_failure"
            failure_reason = ",".join(failures)
            failure_closed = True
        base_result["status"] = overall
        base_result["failure_closed"] = failure_closed
        base_result["failure_reason"] = failure_reason
        if failure_closed:
            base_result["current_failure"] = {
                "stage": "boot_test_or_independent_controls_or_artifact_validation",
                "command": "isolated_copied_v3_boot_test_sh",
                "exit_code": run_res.get("returncode"),
                "timed_out": run_res.get("timed_out"),
                "failure_reason": failure_reason,
                "diagnostic_excerpt": summarize_text(log_text, 6000),
                "log_artifact": log_art["path"],
                "log_sha256": log_art["sha256"],
            }
        return finish(base_result)
    except BaseException as exc:
        try:
            cleanup = registry.cleanup(work_root)
        except Exception:
            cleanup = {"removed": False}
        if not isinstance(exc, Exception):
            raise
        base_result["status"] = "current_source_v3_failure"
        base_result["failure_closed"] = True
        base_result["failure_reason"] = f"v3_runner_exception:{type(exc).__name__}:{exc}"
        base_result["current_failure"] = {
            "stage": "v3_runner_exception",
            "command": None,
            "failure_reason": base_result["failure_reason"],
            "exit_code": None,
            "timed_out": False,
            "diagnostic_excerpt": f"{type(exc).__name__}: {exc}",
        }
        base_result["temporary_tooling"] = minimal_temp_summary()
        base_result["temporary_tooling"]["work_root_cleanup"] = cleanup
        write_json(out_dir / "evidence.json", base_result)
        (out_dir / "report.md").write_text(_render_current_source_v3_report(base_result), encoding="utf-8")
        return _publicize_and_reload(eval_dir, out_dir)


def _render_current_source_v3_report(result: Dict[str, Any]) -> str:
    lines = [
        "# Current Blood Source v3 Tracked-Source Integration Evaluation (fail-closed, heavy-gated)",
        "",
        f"- Run ID: `{result['run_id']}`",
        f"- Status: **{result['status']}**; failure_closed: **{result.get('failure_closed')}**; skipped: **{result.get('skipped')}**",
        f"- Failure reason: `{result.get('failure_reason')}`",
        f"- Scope: `{result['labels']['evidence_scope']}`",
        f"- Source origin: `{result['labels'].get('source_origin')}` (tracked v3; v2 archived source excluded)",
        f"- Interpretation: {result['labels']['interpretation']}",
        f"- Heavy gate verified: **{result['labels'].get('heavy_gate_verified')}**; nested scope launched: **{result['labels'].get('nested_scope_launched')}**; signal-safe process controls: **{result['labels'].get('signal_safe_process_controls')}**",
        "",
        "## Heavy gate / scope contract",
        "",
    ]
    gate = result.get("heavy_gate", {})
    lines.append(f"- verified={gate.get('verified')}; expected_scope=`{gate.get('expected_scope')}`; cgroup=`{gate.get('cgroup_rel')}`; limits=`{gate.get('limits_observed')}`")
    if gate.get("reasons"):
        lines.append(f"- reasons: `{gate.get('reasons')}`")
    lines += ["", "## Dependencies and pins", ""]
    deps = result.get("dependencies", {})
    for line in deps.get("exact_dependency_report", []):
        lines.append(f"- {line}")
    lines.append(f"- expected_v3_pins: `{deps.get('expected_v3_pins')}`")
    lines.append(f"- excluded_v2_and_legacy_pins: `{deps.get('excluded_v2_and_legacy_pins')}`")
    wt = deps.get("warm_toolchain") or {}
    lines.append(f"- warm toolchain valid={wt.get('valid')} copied={wt.get('copied_into_scratch')} compiler_sha256=`{wt.get('compiler_sha256')}` std_store_sha256=`{wt.get('std_store_sysroot_sha256')}`")
    ext = deps.get("external_readonly_toolchain_inputs") or {}
    lines.append(f"- external readonly inputs all_verified={ext.get('all_verified')} unchanged_after_run={ext.get('unchanged_after_run')}")
    sc = result.get("source_copy", {})
    lines.append(f"- source_origin=`{sc.get('source_origin')}` tracked_used={sc.get('tracked_source_used')} archived_v2_used={sc.get('archived_v2_source_used')} copied={sc.get('copied')} files={sc.get('copied_file_count')} tree_sha256=`{sc.get('copied_tree_sha256')}` tracked_closure_pin={sc.get('tracked_source_closure_pin_matches')} source_unchanged={sc.get('source_closure_unchanged_during_run')}")
    lines.append(f"- pins: boot_test={sc.get('boot_test_sh_pin_matches')} expected_v3={sc.get('expected_sha_file_verified')} memory_mirror={sc.get('memory_mirror_verified')} patch={sc.get('patch_pin_matches')} provision={sc.get('provision_script_pin_matches')}")
    lines += ["", "## Isolated copied v3 boot/test.sh run", ""]
    br = result.get("boot_test_sh_run")
    if br:
        lines.append(f"- rc={br.get('returncode')} timed_out={br.get('timed_out')} wall={br.get('wall_s')}s log=`{br.get('log_artifact')}` sha256=`{br.get('log_sha256')}`")
        lines.append(f"- child_workspace_root=`{br.get('child_workspace_root')}` child_boot_work=`{br.get('child_boot_work')}` serial_env=`{br.get('env_heavy_serial_verified')}`")
    bp = result.get("boot_test_parsed") or {}
    if bp:
        lines.append(f"- parsed: passed={bp.get('summary_passed')}/{bp.get('expected_check_count')} failed={bp.get('summary_failed')} exact_count={bp.get('exact_check_count_matches')} all_controls={bp.get('all_controls_pass')} qemu_pass={bp.get('all_qemu_outcomes_pass')} markers_pass={bp.get('all_required_markers_pass')} probes_pass={bp.get('all_probe_outcomes_pass')}")
        for q in bp.get("qemu_outcomes", []):
            lines.append(f"  - {q['label']}: expected={q['expected_exit']} observed={q['observed_exit']} pass={q['pass']} line=`{q.get('pass_line')}`")
        for p in bp.get("probe_outcomes", []):
            lines.append(f"  - probe {p['id']}: expected={p['expected_exit']} observed={p['observed_exit']} pass={p['pass']}")
    lines += ["", "## Independent sandboxed QEMU + synthetic probe controls", ""]
    for c in result.get("independent_sandboxed_qemu_outcomes", []):
        lines.append(f"- `{c.get('case_id')}` status={c.get('status')} expected_exit={c.get('expected_exit')} observed_exit={c.get('observed_exit')} timed_out={c.get('timed_out')} control_pass={c.get('control_pass')} failure_reason={c.get('failure_reason')}")
    lines += ["", "## Signal-safe process controls", ""]
    for c in result.get("independent_process_controls", []):
        lines.append(f"- `{c.get('case_id')}` status={c.get('status')} returncode={c.get('returncode')} signal_number={c.get('signal_number')} classified_positive_exit={c.get('classified_positive_exit')} timed_out={c.get('timed_out')} pass={c.get('pass')} failure_reason={c.get('failure_reason')}")
    lines += ["", "## Independent offline early-map/fixture controls", ""]
    for c in result.get("independent_offline_controls", []):
        lines.append(f"- `{c.get('case_id')}` status={c.get('status')} returncode={c.get('returncode')} timed_out={c.get('timed_out')} pass={c.get('pass')} scope={c.get('scope_label', 'offline_static')} failure_reason={c.get('failure_reason')}")
    ra = result.get("rebuilt_artifacts")
    if ra:
        lines += ["", "## Rebuilt v3 artifacts", ""]
        lines.append(f"- boot_image_sha256=`{ra.get('boot_image_sha256')}` payload_sha256=`{ra.get('kernel_payload_sha256')}` matches_v3_pins={ra.get('matches_v3_pins')} equals_v2_or_legacy={ra.get('equals_v2_or_legacy_target')} sums_match={ra.get('sha256sums_matches_v3_pins')}")
        lines.append(f"- boot image structure valid={ra.get('boot_image_structure', {}).get('valid_header')} issues={ra.get('boot_image_structure', {}).get('issues')}")
        lines.append(f"- payload structure valid={ra.get('kernel_payload_structure', {}).get('valid_header')} issues={ra.get('kernel_payload_structure', {}).get('issues')}")
    lines += ["", "## Artifacts and hashes", ""]
    for a in result.get("artifacts", {}).get("files", []):
        lines.append(f"- `{a['path']}` sha256 `{a['sha256']}` bytes {a['bytes']}")
    lines += ["", "## Temporary tooling removal", ""]
    tt = result.get("temporary_tooling", {})
    lines.append(f"- tracked paths={tt.get('tracked_paths_created')} outside_scratch={tt.get('outside_repo_scratch_count')} removed={tt.get('outside_repo_scratch_removed')} leftovers={tt.get('leftovers')} external={tt.get('external_tooling_created')}")
    lines += ["", "## Gaps / non-claims / owner handoff", ""]
    for g in result.get("gaps", []):
        lines.append(f"- {g}")
    lines.append(f"- Required owner profile refresh and copy list documented in `{result.get('owner_profile_refresh_documented', 'evaluation/V3_HANDOFF.md')}`.")
    lines.append("")
    return "\n".join(lines)
