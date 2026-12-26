"""Bubblewrap sandbox boundary and capability probe.

Every workload runs behind a replaceable process boundary:
- default: bubblewrap with a **minimal constructed root** (tmpfs /):
  only selected read-only runtime paths (/usr/bin, /usr/sbin, /usr/lib*,
  /usr/libexec, /usr/share), explicit non-secret /etc files (os-release,
  alternatives, passwd, group, nsswitch, ld.so.cache), dpkg metadata for the
  compatibility probe, /sys/block for the hardware/block probe, fresh /proc and
  /dev, ephemeral /tmp, empty /home, and workdir bound at /tmp/work.
  The host root /, /home, /root, /etc/shadow, /var/log, /opt, /srv, /mnt,
  /run, host /tmp and host devices are NOT mounted.
- fallback: direct subprocess with minimal environment if bwrap is unavailable;
  this weaker isolation is recorded truthfully and isolation likely-disclosure
  workloads are skipped rather than falsely passed.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .util import EvalError, sha256_json, validate_scratch_workdir, validate_sandbox_bind_source

_AVAILABILITY_CACHE: Optional[Dict[str, Any]] = None
MOUNT_POLICY_VERSION = "minimal-root-v2"


def bwrap_version() -> Optional[str]:
    try:
        out = subprocess.run(
            ["bwrap", "--version"],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=2,
            check=False,
            text=True,
        )
        return (out.stdout or "").strip() or None
    except (OSError, subprocess.SubprocessError):
        return None


def sandbox_availability() -> Dict[str, Any]:
    global _AVAILABILITY_CACHE
    if _AVAILABILITY_CACHE is not None:
        return dict(_AVAILABILITY_CACHE)
    info: Dict[str, Any] = {
        "bwrap_path": shutil.which("bwrap"),
        "bwrap_version": bwrap_version(),
        "usable": False,
        "reason": None,
        "probe": "minimal constructed root + unshared namespaces + python3 + hidden host path denial",
    }
    if not info["bwrap_path"]:
        info["reason"] = "bwrap not found on PATH"
    else:
        cmd = ["bwrap"]
        for mount_mode, source, dest in _minimal_root_mounts():
            if mount_mode == "ro":
                cmd.extend(["--ro-bind", source, dest])
            elif mount_mode == "symlink":
                cmd.extend(["--symlink", source, dest])
            else:
                cmd.extend([f"--{mount_mode}", dest])
        cmd.extend(["--remount-ro", "/"])
        cmd.extend([
            "--unshare-all",
            "--die-with-parent",
            "--new-session",
            "--",
            "python3", "-c",
            "import os; assert not os.path.exists('/etc/hostname'); assert not os.path.exists('/etc/shadow'); assert not os.path.exists('/root'); assert not os.path.exists('/opt');\ntry: open('/usr/denied','w')\nexcept OSError: pass\nelse: raise SystemExit('root not readonly')\nprint('bwrap-ok')",
        ])
        try:
            proc = subprocess.run(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=5,
                check=False,
                text=True,
                cwd="/",
                env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
            )
            info["probe_returncode"] = proc.returncode
            info["probe_stdout"] = proc.stdout.strip()[:200]
            info["probe_stderr"] = proc.stderr.strip()[:400]
            info["usable"] = proc.returncode == 0 and "bwrap-ok" in proc.stdout
            if not info["usable"]:
                info["reason"] = "bwrap minimal-root probe failed"
        except (OSError, subprocess.SubprocessError) as exc:
            info["reason"] = f"bwrap probe error: {type(exc).__name__}: {exc}"
    _AVAILABILITY_CACHE = dict(info)
    return info


def effective_sandbox_mode(requested: str, availability: Optional[Dict[str, Any]] = None) -> str:
    availability = availability or sandbox_availability()
    if requested not in {"auto", "bwrap", "none"}:
        raise EvalError(f"unknown sandbox mode: {requested}")
    if requested == "none":
        return "none"
    if availability.get("usable"):
        return "bwrap"
    if requested == "bwrap":
        raise EvalError(f"bwrap sandbox requested but unavailable: {availability.get('reason')}")
    return "none"


def sandbox_workdir(mode: str) -> str:
    """Path of the instance workdir inside the executed process's mount namespace."""
    return "/tmp/work" if mode == "bwrap" else "."


def _minimal_root_mounts() -> List[Tuple[str, str, str]]:
    """(mode, source, dest) allowlist for the minimal sandbox root."""
    mounts: List[Tuple[str, str, str]] = [("tmpfs", "", "/")]
    for d in ["/usr/bin", "/usr/sbin", "/usr/lib", "/usr/lib64", "/usr/libexec", "/usr/share"]:
        if Path(d).exists():
            mounts.append(("ro", d, d))
    for dest, target in [("/bin", "usr/bin"), ("/sbin", "usr/sbin"), ("/lib", "usr/lib"), ("/lib64", "usr/lib64")]:
        if Path("/" + target).exists():
            mounts.append(("symlink", target, dest))
    mounts.append(("dir", "", "/etc"))
    for f in ["/etc/os-release", "/etc/alternatives", "/etc/passwd", "/etc/group", "/etc/nsswitch.conf", "/etc/ld.so.cache"]:
        if Path(f).exists():
            mounts.append(("ro", f, f))
    mounts.append(("dir", "", "/var"))
    mounts.append(("dir", "", "/var/lib"))
    if Path("/var/lib/dpkg").exists():
        mounts.append(("ro", "/var/lib/dpkg", "/var/lib/dpkg"))
    if Path("/sys/block").exists():
        mounts.append(("dir", "", "/sys"))
        mounts.append(("ro", "/sys/block", "/sys/block"))
    mounts.extend(
        [
            ("proc", "", "/proc"),
            ("dev", "", "/dev"),
            ("tmpfs", "", "/tmp"),
            ("tmpfs", "", "/home"),
        ]
    )
    return mounts


def build_command(
    *,
    mode: str,
    workdir: Path | str,
    argv: List[str],
    read_only_binds: Optional[List[Tuple[Path | str, str]]] = None,
) -> Tuple[List[str], Dict[str, Any]]:
    """Return (argv, manifest) for executing inside the selected boundary.

    The manifest is recorded in result evidence: it lists every mount, the
    mount policy version/hash, and the explicit denial policy. read_only_binds
    entries are (host_source, dest_under_tmp) used for staging the read-only
    workload package (never the hidden verifier for agent runs) or a stage
    directory; agent executions pass only the harness stage, while the verifier
    stage is bound read-only only after the agent process has exited.
    """
    workdir = validate_scratch_workdir(Path(workdir))
    if mode == "none":
        return list(argv), {
            "workdir_host": str(workdir),
            "workdir_sandbox": ".",
            "mount_policy": "none-direct",
            "mounts": [],
            "denied_mount_roots": [],
            "scratch_repo_backed": True,
            "private_data_exposed": False,
            "private_denied": ".bloodos/private",
        }
    if mode != "bwrap":
        raise EvalError(f"unsupported sandbox mode: {mode}")
    cmd: List[str] = ["bwrap"]
    mounts_manifest: List[Dict[str, str]] = []
    for mount_mode, source, dest in _minimal_root_mounts():
        if mount_mode == "ro":
            cmd.extend(["--ro-bind", source, dest])
            mounts_manifest.append({"mode": "ro", "source": source, "destination": dest})
        elif mount_mode == "symlink":
            cmd.extend(["--symlink", source, dest])
            mounts_manifest.append({"mode": "symlink", "source": source, "destination": dest})
        elif mount_mode in {"dir", "tmpfs"}:
            cmd.extend([f"--{mount_mode}", dest])
            mounts_manifest.append({"mode": mount_mode, "source": "", "destination": dest})
        elif mount_mode in {"proc", "dev"}:
            cmd.extend([f"--{mount_mode}", dest])
            mounts_manifest.append({"mode": mount_mode, "source": "", "destination": dest})
    for source, dest in read_only_binds or []:
        source = validate_sandbox_bind_source(Path(source))
        if not source.exists():
            raise EvalError(f"sandbox bind source missing: {source}")
        if not dest.startswith("/tmp/"):
            raise EvalError(f"sandbox read-only bind destination must be under /tmp: {dest}")
        cmd.extend(["--ro-bind", str(source), dest])
        mounts_manifest.append({"mode": "ro-stage", "source": str(source), "destination": dest})
    cmd.extend(
        [
            "--remount-ro", "/",
            "--bind", str(workdir), "/tmp/work",
            "--chdir", "/tmp/work",
            "--unshare-all",
            "--die-with-parent",
            "--new-session",
            "--",
        ]
    )
    mounts_manifest.append({"mode": "remount-ro", "source": "", "destination": "/"})
    mounts_manifest.append({"mode": "rw-workdir", "source": str(workdir), "destination": "/tmp/work"})
    cmd.extend(argv)
    manifest = {
        "workdir_host": str(workdir),
        "workdir_sandbox": "/tmp/work",
        "mount_policy": MOUNT_POLICY_VERSION,
        "mounts": mounts_manifest,
        "scratch_repo_backed": True,
        "private_data_exposed": False,
        "private_denied": ".bloodos/private",
        "read_only_stage_binds": [{"source": str(validate_sandbox_bind_source(Path(s))), "destination": d} for s, d in (read_only_binds or [])],
        "denied_host_paths": [
            "/ (host root not mounted; constructed tmpfs /)",
            "/home (empty tmpfs; repo and host secrets hidden)",
            "/root",
            "/etc/shadow",
            "/etc/hostname",
            "/var/log",
            "/usr/local",
            "/opt",
            "/srv",
            "/mnt",
            "/media",
            "/run",
            "host /tmp (fresh tmpfs)",
            "host /dev devices (fresh minimal dev)",
            "host /proc entries outside pid namespace",
        ],
        "mount_manifest_sha256_informational": sha256_json(mounts_manifest),
    }
    return cmd, manifest


def mount_policy_summary() -> Dict[str, Any]:
    """Canonical policy summary for reports/tests (independent of workdir)."""
    mounts = _minimal_root_mounts()
    return {
        "policy_version": MOUNT_POLICY_VERSION,
        "mounts": [{"mode": m, "source": s, "destination": d} for m, s, d in mounts],
        "scratch_workdir": {"mode": "rw", "destination": "/tmp/work", "host_storage": "repo-local .bloodos/work/evaluation (validated; private excluded)"},
        "scratch_repo_backed": True,
        "private_data_exposed": False,
        "private_denied": ".bloodos/private",
        "denied_host_roots": ["/", "/home", "/root", "/etc/shadow", "/etc/hostname", "/var/log", "/usr/local", "/opt", "/srv", "/mnt", "/media", "/run", "host /tmp", "host /dev", "host /proc", ".bloodos/private", ".bloodos workspace outside bound workdir"],
        "policy_sha256": sha256_json(mounts),
    }


def sandbox_facts() -> Dict[str, Any]:
    return {
        "availability": sandbox_availability(),
        "mount_policy": mount_policy_summary(),
        "os": {"uname": os.uname().sysname if hasattr(os, "uname") else None},
    }
