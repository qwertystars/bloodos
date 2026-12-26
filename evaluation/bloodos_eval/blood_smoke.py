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
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import FRAMEWORK_NAME, FRAMEWORK_VERSION, RESULT_SCHEMA_VERSION
from .qemu_boot import QEMU_BINARY, _qemu_version
from .sandbox import build_command, effective_sandbox_mode, sandbox_availability
from .util import (
    EvalError,
    SafetyViolation,
    TempToolingRegistry,
    approved_scratch_base,
    canonical_json,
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

LAYOUT_CANDIDATES = [
    ("primary", "boot/out/boot-image.elf"),
    ("legacy-v1", "boot/out/legacy-v1/boot-image.elf"),
]
DEFAULT_TOOLCHAIN_ROOT = Path.home() / ".cache" / "tmp" / "opencode" / "bloodos-toolchain"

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
        if not flags == 0:
            summary["issues"].append(f"multiboot_flags_{flags}_expected_0")
    else:
        summary["multiboot_header_within_8k"] = False
        summary["issues"].append("multiboot_header_missing")
    lowered = image_bytes.lower()
    summary["foreign_libc_strings_present"] = any(s in lowered for s in [b"libc.so", b"ld-linux", b"glibc"])
    if summary["foreign_libc_strings_present"]:
        summary["issues"].append("foreign_libc_strings_present")
    summary["valid_header"] = len(summary["issues"]) == 0
    return summary


def parse_blood_payload_structure(payload_bytes: bytes) -> Dict[str, Any]:
    summary = parse_elf_structure(payload_bytes, expected_class=2, expected_machine=62, expected_entry=0x401000)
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
            toolchain = toolchain_root or Path(os.environ.get("BLOODOS_TOOLCHAIN") or DEFAULT_TOOLCHAIN_ROOT)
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
        return result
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
    toolchain = Path(os.environ.get("BLOODOS_TOOLCHAIN") or DEFAULT_TOOLCHAIN_ROOT)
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
        "blood_compiler_path": str(blood),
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
                "blood_compiler_required": True,
                "historical_artifact_substitution_used": False,
                "legacy_emitter_fallback_used": False,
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
            return result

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
        return result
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
        toolchain = (toolchain_root or Path(os.environ.get("BLOODOS_TOOLCHAIN") or DEFAULT_TOOLCHAIN_ROOT)).resolve()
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
            return result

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
