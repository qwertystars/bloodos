"""Host fingerprinting and controlled-comparison covariates.

Everything here is read-only inspection of /proc, /sys, /etc/os-release and safe
tool version queries. The host fingerprint is recorded next to every result so a
result can never silently be presented as a different OS or hardware target.
"""

from __future__ import annotations

import os
import platform
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import FRAMEWORK_VERSION
from .util import sha256_json, utc_now


def _read_text(path: str, default: str = "") -> str:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return default


def parse_os_release(text: Optional[str] = None) -> Dict[str, str]:
    text = Path("/etc/os-release").read_text(encoding="utf-8", errors="replace") if text is None else text
    data: Dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        data[key.strip()] = value
    return data


def _mem_total_kb() -> Optional[int]:
    for line in _read_text("/proc/meminfo").splitlines():
        if line.startswith("MemTotal:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                return int(parts[1])
    return None


def _cpu_model() -> str:
    text = _read_text("/proc/cpuinfo")
    for line in text.splitlines():
        if line.lower().startswith("model name"):
            return line.split(":", 1)[1].strip()
        if line.lower().startswith("hardware") and ":" in line:
            return line.split(":", 1)[1].strip()
    return platform.processor() or "unknown"


def _memory_bucket_gib(mem_kb: Optional[int]) -> Optional[int]:
    if not mem_kb:
        return None
    # Round down to whole GiB to tolerate small kernel/VM memory accounting drift.
    return max(1, int(mem_kb // (1024 * 1024)))


def _tool_version(argv: List[str], timeout_s: float = 2.0) -> Optional[str]:
    try:
        proc = subprocess.run(
            argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=timeout_s,
            check=False,
            env={"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"},
            text=True,
        )
        out = (proc.stdout or "").strip().splitlines()
        return out[0][:200] if out else None
    except (OSError, subprocess.SubprocessError):
        return None


def _git_info(repo_root: Path) -> Dict[str, Any]:
    info: Dict[str, Any] = {"available": False, "commit": None, "dirty": None, "status_short": None}
    try:
        commit = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=2,
            check=False,
            text=True,
        )
        if commit.returncode != 0:
            return info
        status = subprocess.run(
            ["git", "-C", str(repo_root), "status", "--porcelain"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=2,
            check=False,
            text=True,
        )
        info.update(
            {
                "available": True,
                "commit": commit.stdout.strip() or None,
                "dirty": bool(status.stdout.strip()),
                "status_short": status.stdout.strip().splitlines()[:40],
            }
        )
    except (OSError, subprocess.SubprocessError):
        pass
    return info


def host_fingerprint(repo_root: Optional[Path] = None) -> Dict[str, Any]:
    mem_kb = _mem_total_kb()
    os_release = parse_os_release()
    cpu_count = os.cpu_count()
    load = os.getloadavg() if hasattr(os, "getloadavg") else (None, None, None)
    fingerprint: Dict[str, Any] = {
        "captured_utc": utc_now(),
        "framework_version": FRAMEWORK_VERSION,
        "hostname": platform.node(),
        "os_release": os_release,
        "distro": {
            "id": os_release.get("ID"),
            "version_id": os_release.get("VERSION_ID"),
            "pretty_name": os_release.get("PRETTY_NAME"),
            "codename": os_release.get("VERSION_CODENAME"),
            "ubuntu_codename": os_release.get("UBUNTU_CODENAME"),
        },
        "kernel": {
            "system": platform.system(),
            "release": platform.release(),
            "version": platform.version(),
            "machine": platform.machine(),
        },
        "cpu": {
            "model": _cpu_model(),
            "logical_count": cpu_count,
        },
        "memory": {
            "total_kb": mem_kb,
            "bucket_gib": _memory_bucket_gib(mem_kb),
        },
        "uid": os.getuid() if hasattr(os, "getuid") else None,
        "euid": os.geteuid() if hasattr(os, "geteuid") else None,
        "python": {
            "version": sys.version.split()[0],
            "implementation": platform.python_implementation(),
            "executable": sys.executable,
        },
        "clock": {
            "timezone": os.environ.get("TZ"),
            "utc_now": utc_now(),
        },
        "loadavg_at_start": list(load),
        "kvm_present": Path("/dev/kvm").exists(),
        "boot": {
            "boot_id": _read_text("/proc/sys/kernel/random/boot_id") or None,
            "uptime_s": _parse_uptime(),
            "os_boot_measured": False,
            "reason": "local adapter executes workloads as host processes; it does not boot an OS image",
        },
        "tools": {
            "bwrap": _tool_version(["bwrap", "--version"]),
            "bash": _tool_version(["bash", "--version"]),
            "sh": _tool_version(["sh", "-c", "echo $0"]),
            "python3": _tool_version(["python3", "--version"]),
            "git": _tool_version(["git", "--version"]),
        },
        "git": _git_info(repo_root) if repo_root is not None else None,
        "environment_label": "host-process-baseline",
    }
    profile_basis = {
        "arch": fingerprint["kernel"]["machine"],
        "cpu_model": fingerprint["cpu"]["model"],
        "logical_cpus": fingerprint["cpu"]["logical_count"],
        "memory_bucket_gib": fingerprint["memory"]["bucket_gib"],
    }
    fingerprint["hardware_profile"] = profile_basis
    fingerprint["hardware_profile_id"] = sha256_json(profile_basis)[:16]
    return fingerprint


def _parse_uptime() -> Optional[float]:
    try:
        first = Path("/proc/uptime").read_text(encoding="utf-8").split()[0]
        return round(float(first), 3)
    except (OSError, ValueError, IndexError):
        return None


def compare_hardware_profiles(a: Dict[str, Any], b: Dict[str, Any]) -> Dict[str, Any]:
    """Decide whether two runs are on the same controlled hardware allocation."""
    a_profile = a.get("hardware_profile") or {}
    b_profile = b.get("hardware_profile") or {}
    aid = a.get("hardware_profile_id")
    bid = b.get("hardware_profile_id")
    same = bool(aid and bid and aid == bid and a_profile == b_profile)
    diffs = {k: [a_profile.get(k), b_profile.get(k)] for k in sorted(set(a_profile) | set(b_profile)) if a_profile.get(k) != b_profile.get(k)}
    return {
        "same_hardware_profile": same,
        "left_id": aid,
        "right_id": bid,
        "left_profile": a_profile,
        "right_profile": b_profile,
        "differences": diffs,
        "controlled_rule": "same hardware_profile_id, same workload suite/instance set, same profile, same repeat count",
    }
