#!/usr/bin/env python3
"""Memory-bounded, serialized opt-in runner for heavy BloodOS build/test jobs.

The runner is intentionally opt-in and separate from the central orchestration
engine. A heavy job:

1. takes a user-wide nonblocking exclusive lock via an OS-runtime abstract UID
   Unix socket (no external lock-file writes; explicit test lock files are
   allowed only under checkout .bloodos/tmp and held with fcntl);
2. preflights host MemAvailable and finite cgroup-v2 ancestor memory headroom,
   admitting only when at least 5 GiB remains after the 4 GiB job budget
   (at least 9 GiB available/headroom at admission);
3. launches only the child command in a fixed per-user transient
   ``systemd-run --user --scope`` unit with MemoryHigh=3G, MemoryMax=4G,
   MemorySwapMax=0, TasksMax=256 (never the agent session);
4. verifies inside that child that the kernel-visible cgroup limits and serial
   build environment are actually in effect before ``exec`` of the heavy command,
   with the child (and inheriting descendants) holding the user-wide lock so
   parent exit/death cannot release exclusion while the scope is alive;
5. continuously observes real PSI (caller chain including user@<uid>.service and
   user slices, owned job cgroup memory.pressure, /proc/pressure/memory), host
   MemAvailable/swap, cgroup growth/headroom, and aggregate outside-owned-scope
   footprint relative to the caller's UID slice minus the pinned job cgroup;
   refuses unsafe initial pressure or missing observability, records newly
   appeared sibling cgroups as observations and attributes escape only to
   proven job-linked PIDs/ancestry, stops the owned job without signaling
   non-owned PIDs, acts conservatively on PSI averages and fast stall deltas,
   and stops only the pinned owned cgroup via validated pidfds after sustained
   unsafe conditions or loss of observability, with bounded diagnostics.

No host configuration or session state is changed and the transient scope uses
--collect so it does not persist. The 4 GiB cap is a single owned-scope budget,
not an aggregate user/process-tree cap: outside-scope protection is bounded
where observable via caller-UID-slice aggregate growth, broader slice/ancestor
headroom, host reserve and PSI, and its limits are distinguished in
baseline/diagnostics metadata. Failures are explicit and fail closed.
"""

from __future__ import annotations

import argparse
import contextlib
import dataclasses
import datetime as _dt
import errno
import fcntl
import json
import math
import os
import re
import select
import shutil
import signal
import socket
import stat
import subprocess
import sys
import time
from collections import deque
from pathlib import Path
from typing import Any, Callable, Iterator

MIN_RESERVE_GIB = 5
MIN_RESERVE_BYTES = MIN_RESERVE_GIB * 1024**3
SCOPE_MEMORY_HIGH_BYTES = 3 * 1024**3
SCOPE_MEMORY_MAX_BYTES = 4 * 1024**3
SCOPE_TASKS_MAX = 256
LOCK_BASENAME = "bloodos-coordination-heavy-job.lock"
ABSTRACT_LOCK_PREFIX = "bloodos-coordination-heavy-job-uid-"
EXIT_LOCK_BUSY = 75
EXIT_PREFLIGHT = 76
EXIT_SCOPE = 77
EXIT_CHILD_LIMITS = 78
EXIT_MONITOR_STOPPED = 79
EXIT_USAGE = 2

MONITOR_INTERVAL_SECONDS = 1.0
MONITOR_EXIT_GRACE_SECONDS = 0.5
MONITOR_UNSAFE_SAMPLES = 3
MONITOR_STOP_GRACE_SECONDS = 10.0
MONITOR_MAX_EVENTS = 12
MONITOR_MAX_REASONS = 8
MONITOR_DIAGNOSTICS_MAX_BYTES = 8192
CALLER_SESSION_GROWTH_LIMIT_BYTES = 1024**3
USER_SLICE_GROWTH_LIMIT_BYTES = SCOPE_MEMORY_MAX_BYTES + 1024**3
OUTSIDE_JOB_GROWTH_LIMIT_BYTES = 1024**3
MONITOR_SCOPE_TREE_MAX_DIRS = 4096
MONITOR_SCOPE_TREE_MAX_ENTRIES = 262144
MONITOR_SCOPE_TREE_MAX_DEPTH = 32
MONITOR_ESCAPE_ANCESTRY_MAX_DEPTH = 64
MIN_HOST_SWAP_FREE_BYTES = 512 * 1024**2
MAX_HOST_SWAP_GROWTH_BYTES = 512 * 1024**2

# Conservative PSI limits, intentionally far below systemd-oomd's 50%/20s kill.
PSI_AVG10_LIMIT_PERCENT = 10.0
PSI_AVG60_LIMIT_PERCENT = 10.0
PSI_AVG300_LIMIT_PERCENT = 5.0
PSI_FULL_AVG10_LIMIT_PERCENT = 5.0
PSI_FULL_AVG60_LIMIT_PERCENT = 5.0
PSI_FULL_AVG300_LIMIT_PERCENT = 5.0
PSI_FAST_STALL_DELTA_PERCENT = 10.0
PSI_FAST_STALL_MIN_DELTA_US = 100_000
PSI_CALLER_CHAIN_SUM_AVG10_PERCENT = 10.0
MONITOR_OWNED_CGROUP_TIMEOUT_SECONDS = 5.0
HEAVY_JOB_READY_TIMEOUT_SECONDS = 15.0
HEAVY_JOB_RELEASE_WAIT_SECONDS = 30.0
HEAVY_JOB_RELEASE_WRITE_TIMEOUT_SECONDS = 5.0
HEAVY_JOB_ABORT_REAP_TIMEOUT_SECONDS = 5.0
HEAVY_JOB_HANDSHAKE_MAX_BYTES = 1024
OWNED_PID_SCAN_MAX_DIRS = 1024
OWNED_PID_SCAN_MAX_ENTRIES = 65536
OWNED_PID_SCAN_MAX_DEPTH = 16

SERIAL_ENV = {
    "MAKEFLAGS": "-j1",
    "MFLAGS": "-j1",
    "CMAKE_BUILD_PARALLEL_LEVEL": "1",
    "CARGO_BUILD_JOBS": "1",
    "GOMAXPROCS": "1",
    "BLOODOS_BUILD_JOBS": "1",
    "BLOODOS_HEAVY_SERIAL": "1",
}

CHILD_STRIPPED_SYSTEMD_ENV_EXACT = ("DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR")
CHILD_STRIPPED_SYSTEMD_ENV_PREFIXES = ("DBUS_", "SYSTEMD_")


class HeavyJobError(RuntimeError):
    exit_code = 1


class LockBusyError(HeavyJobError):
    exit_code = EXIT_LOCK_BUSY


class MemoryPreflightError(HeavyJobError):
    exit_code = EXIT_PREFLIGHT


class ScopeUnavailableError(HeavyJobError):
    exit_code = EXIT_SCOPE


class ScopeHandshakeError(ScopeUnavailableError):
    """Parent/child readiness handshake failed or was stale; payload must not run."""


class ScopeChildExitError(ScopeHandshakeError):
    """Scope child exited before readiness; preserve its safe exit status."""

    def __init__(self, message: str, child_exit_code: int | None = None) -> None:
        super().__init__(message)
        self.child_exit_code = child_exit_code
        if isinstance(child_exit_code, int) and 1 <= child_exit_code <= 255:
            self.exit_code = child_exit_code


class ChildLimitError(HeavyJobError):
    exit_code = EXIT_CHILD_LIMITS


class MonitorObservabilityError(MemoryPreflightError):
    """Required continuous-monitoring input is missing or unreadable; fail closed."""


class OwnedCgroupDisappearedError(MonitorObservabilityError):
    """Pinned owned job cgroup path vanished; verified before tolerating teardown."""


class MonitorPressureError(MemoryPreflightError):
    """Initial memory pressure is already unsafe; refuse admission."""


def _utc_now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _gib(value: int | None) -> str:
    if value is None:
        return "unbounded"
    return f"{value / (1024 ** 3):.2f} GiB ({value} bytes)"


def _checkout_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _safe_bloodos_subdir(repo_root: Path, rel: str) -> Path:
    """Create a private dirtree only under checkout .bloodos with realpath checks."""
    root_real = Path(repo_root).resolve()
    bloodos = root_real / ".bloodos"
    if bloodos.is_symlink():
        raise HeavyJobError(f"checkout .bloodos must not be a symlink: {bloodos}")
    if bloodos.exists():
        resolved = bloodos.resolve()
        if root_real not in resolved.parents:
            raise HeavyJobError(f"checkout .bloodos escapes repository: {bloodos}")
        bloodos = resolved
    else:
        bloodos.mkdir(mode=0o700, parents=True, exist_ok=True)
    parts = Path(rel).parts
    if not parts or any(part in {"", ".", ".."} for part in parts):
        raise HeavyJobError(f"invalid .bloodos subpath: {rel!r}")
    current = bloodos
    for part in parts:
        current = current / part
        if current.is_symlink():
            raise HeavyJobError(f"refusing symlink escape in heavy-job child path: {current}")
        if current.exists() and not current.is_dir():
            raise HeavyJobError(f"heavy-job child path is not a directory: {current}")
        current.mkdir(mode=0o700, exist_ok=True)
        if current.is_symlink() or not current.resolve().is_dir():
            raise HeavyJobError(f"invalid heavy-job child path: {current}")
        try:
            current.resolve().relative_to(bloodos)
        except ValueError as exc:
            raise HeavyJobError(f"heavy-job child path escapes .bloodos: {current}") from exc
    return current.resolve()


def heavy_child_env_defaults(repo_root: Path | None = None) -> dict[str, str]:
    """Safe checkout-local default HOME/TMP/cache paths for heavy child commands."""
    root = Path(repo_root) if repo_root is not None else _checkout_root()
    home = _safe_bloodos_subdir(root, "work/heavy-job/home")
    tmp = _safe_bloodos_subdir(root, "tmp/heavy-job")
    cache = _safe_bloodos_subdir(root, "cache/heavy-job")
    return {
        "HOME": str(home),
        "TMPDIR": str(tmp),
        "TMP": str(tmp),
        "TEMP": str(tmp),
        "XDG_CACHE_HOME": str(cache),
    }


def heavy_child_runtime_dir(repo_root: Path | None = None) -> Path:
    """Private checkout-local XDG_RUNTIME_DIR for the heavy child command.

    The parent keeps the caller's real runtime variables for ``systemd-run
    --user``; the child gets a private mode-0700 directory so tools that require
    XDG_RUNTIME_DIR keep working without pointing at the user manager's socket.
    """
    root = Path(repo_root) if repo_root is not None else _checkout_root()
    runtime = _safe_bloodos_subdir(root, "work/heavy-job/run")
    try:
        st = os.lstat(runtime)
    except OSError as exc:
        raise HeavyJobError(f"cannot verify private heavy child runtime dir {runtime}: {exc}") from exc
    if not stat.S_ISDIR(st.st_mode) or stat.S_IMODE(st.st_mode) != 0o700:
        raise HeavyJobError(
            f"heavy child runtime dir {runtime} must be a private mode-0700 directory"
        )
    if hasattr(os, "getuid") and st.st_uid != os.getuid():
        raise HeavyJobError(f"heavy child runtime dir {runtime} is not owned by current uid")
    return runtime


def default_abstract_lock_name(uid: int | None = None) -> str:
    """User-wide lock identity in the Linux abstract Unix socket namespace."""
    uid_value = os.getuid() if uid is None else uid
    return f"{ABSTRACT_LOCK_PREFIX}{uid_value}"


def default_abstract_lock_address(uid: int | None = None) -> str:
    return "\0" + default_abstract_lock_name(uid)


def default_lock_path() -> Path:
    """Repo-local explicit lock path (default locking uses the abstract UID socket)."""
    return Path(__file__).resolve().parents[2] / ".bloodos" / "tmp" / LOCK_BASENAME


def scope_unit_name(unit_prefix: str = "bloodos-heavy") -> str:
    """Fixed per-user transient scope unit name (no random/alternate scope bypass)."""
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", unit_prefix or ""):
        raise HeavyJobError(f"invalid unit prefix: {unit_prefix!r}")
    return f"{unit_prefix}-{os.getuid()}"


def _read_text(path: Path, what: str) -> str:
    try:
        return path.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise MemoryPreflightError(f"cannot read {what} at {path}: {exc}") from exc


def _parse_cgroup_limit(raw: str, path: Path) -> int | None:
    if raw == "max":
        return None
    try:
        value = int(raw)
    except ValueError as exc:
        raise MemoryPreflightError(f"unparseable cgroup limit {path}={raw!r}") from exc
    if value < 0:
        raise MemoryPreflightError(f"negative cgroup limit {path}={raw!r}")
    return value


def _proc_self_cgroup_v2(self_cgroup_path: Path) -> str:
    text = _read_text(self_cgroup_path, "process cgroup membership")
    for line in text.splitlines():
        if line.startswith("0::"):
            rel = line[3:].strip()
            if not rel.startswith("/"):
                raise MemoryPreflightError(f"invalid cgroup v2 path in {self_cgroup_path}: {rel!r}")
            return rel
    raise MemoryPreflightError(f"no cgroup v2 entry in {self_cgroup_path}")


def _host_mem_available_bytes(meminfo_path: Path) -> int:
    text = _read_text(meminfo_path, "host memory info")
    match = re.search(r"^MemAvailable:\s+(\d+)\s+kB\s*$", text, flags=re.MULTILINE)
    if not match:
        raise MemoryPreflightError(f"MemAvailable field missing in {meminfo_path}")
    return int(match.group(1)) * 1024


def _parse_cgroup_current(raw: str, path: Path) -> int:
    try:
        value = int(raw)
    except ValueError as exc:
        raise MemoryPreflightError(f"unparseable memory.current at {path}: {raw!r}") from exc
    if value < 0:
        raise MemoryPreflightError(
            f"negative memory.current at {path}: {raw!r}; refusing heavy job"
        )
    return value


REQUIRED_NONROOT_CGROUP_CONTROLS = (
    "memory.max",
    "memory.current",
    "memory.high",
    "memory.swap.max",
    "pids.max",
)


def preflight_memory(
    reserve_bytes: int = MIN_RESERVE_BYTES,
    *,
    meminfo_path: Path = Path("/proc/meminfo"),
    cgroup_root: Path = Path("/sys/fs/cgroup"),
    self_cgroup_path: Path = Path("/proc/self/cgroup"),
) -> dict[str, Any]:
    """Fail closed unless 5 GiB reserve remains after the 4 GiB heavy-job budget."""
    if reserve_bytes < MIN_RESERVE_BYTES:
        raise MemoryPreflightError(
            f"reserve must be at least {MIN_RESERVE_GIB} GiB host memory ({MIN_RESERVE_BYTES} bytes)"
        )
    available = _host_mem_available_bytes(meminfo_path)
    budget = SCOPE_MEMORY_MAX_BYTES
    admission_required = reserve_bytes + budget
    if available < admission_required:
        raise MemoryPreflightError(
            f"insufficient host MemAvailable after {_gib(budget)} heavy-job budget: "
            f"{_gib(available)} available < required {_gib(admission_required)} "
            f"({_gib(budget)} budget + {_gib(reserve_bytes)} reserve remaining); refusing heavy job"
        )
    rel = _proc_self_cgroup_v2(self_cgroup_path)
    cgroup_root = cgroup_root.resolve()
    current = cgroup_root / rel.lstrip("/")
    if not current.is_dir():
        raise MemoryPreflightError(f"current cgroup directory missing: {current}")
    ancestors: list[dict[str, Any]] = []
    cursor = current
    while True:
        non_root = cursor != cgroup_root
        path_label = cursor.relative_to(cgroup_root).as_posix() if non_root else "."
        record: dict[str, Any] = {
            "path": path_label,
            "memory_max_bytes": None,
            "memory_current_bytes": None,
            "memory_high_bytes": None,
            "memory_swap_max_bytes": None,
            "pids_max": None,
            "finite_headroom": {},
        }
        raw_values: dict[str, str | None] = {}
        for field in REQUIRED_NONROOT_CGROUP_CONTROLS:
            fp = cursor / field
            if fp.is_file():
                raw_values[field] = _read_text(fp, field)
            else:
                raw_values[field] = None
                if non_root:
                    raise MemoryPreflightError(
                        f"missing cgroup control {field} at non-root ancestor {path_label}; "
                        "refusing heavy job"
                    )
        max_bytes = _parse_cgroup_limit(raw_values["memory.max"], cursor / "memory.max") if raw_values["memory.max"] is not None else None
        high_bytes = _parse_cgroup_limit(raw_values["memory.high"], cursor / "memory.high") if raw_values["memory.high"] is not None else None
        swap_bytes = _parse_cgroup_limit(raw_values["memory.swap.max"], cursor / "memory.swap.max") if raw_values["memory.swap.max"] is not None else None
        current_bytes: int | None = None
        if raw_values["memory.current"] is not None:
            current_bytes = _parse_cgroup_current(raw_values["memory.current"], cursor / "memory.current")
        record["memory_max_bytes"] = max_bytes
        record["memory_high_bytes"] = high_bytes
        record["memory_current_bytes"] = current_bytes
        record["memory_swap_max_bytes"] = swap_bytes
        record["pids_max"] = raw_values["pids.max"]
        for field, limit in (("memory.max", max_bytes), ("memory.high", high_bytes)):
            if limit is None:
                continue
            if current_bytes is None:
                raise MemoryPreflightError(
                    f"cgroup ancestor {path_label} has finite {field} but memory.current is unreadable; "
                    "cannot verify headroom"
                )
            headroom = limit - current_bytes
            record["finite_headroom"][field] = headroom
            if headroom < admission_required:
                raise MemoryPreflightError(
                    f"insufficient cgroup ancestor headroom after {_gib(budget)} heavy-job budget at {path_label}: "
                    f"{field} {_gib(limit)} - current {_gib(current_bytes)} = {_gib(headroom)} "
                    f"< required {_gib(admission_required)} "
                    f"({_gib(budget)} budget + {_gib(reserve_bytes)} reserve remaining); refusing heavy job"
                )
        ancestors.append(record)
        if cursor == cgroup_root:
            break
        if cgroup_root not in cursor.parents:
            raise MemoryPreflightError(f"cgroup path escapes cgroup root: {cursor}")
        cursor = cursor.parent
    return {
        "reserve_bytes": reserve_bytes,
        "scope_budget_bytes": budget,
        "admission_required_bytes": admission_required,
        "mem_available_bytes": available,
        "cgroup_ancestors": ancestors,
    }

REQUIRED_MEMINFO_FIELDS = ("MemAvailable", "SwapTotal", "SwapFree")
PSI_SECTIONS = ("some", "full")
PSI_FIELDS = ("avg10", "avg60", "avg300", "total")


def _read_monitor_text(path: Path, what: str) -> str:
    try:
        return path.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise MonitorObservabilityError(f"cannot read {what} at {path}: {exc}") from exc


def _host_meminfo(meminfo_path: Path) -> dict[str, int]:
    """Read and validate the host memory/swap observability fields."""
    text = _read_monitor_text(meminfo_path, "host memory info")
    values: dict[str, int] = {}
    for field in REQUIRED_MEMINFO_FIELDS:
        match = re.search(rf"^{field}:\s+(\d+)\s+kB\s*$", text, flags=re.MULTILINE)
        if not match:
            raise MonitorObservabilityError(
                f"monitoring field {field} missing in {meminfo_path}; refusing heavy job"
            )
        values[field] = int(match.group(1)) * 1024
    return {
        "mem_available_bytes": values["MemAvailable"],
        "swap_total_bytes": values["SwapTotal"],
        "swap_free_bytes": values["SwapFree"],
    }


def _parse_pressure_text(raw: str, path: Path | str) -> dict[str, dict[str, float | int]]:
    """Parse Linux PSI format strictly; missing/malformed data fails closed."""
    parsed: dict[str, dict[str, float | int]] = {}
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split()
        section = parts[0]
        if section not in PSI_SECTIONS or section in parsed:
            raise MonitorObservabilityError(
                f"invalid or duplicate PSI section {section!r} in {path}; refusing heavy job"
            )
        fields: dict[str, str] = {}
        for token in parts[1:]:
            key, sep, value = token.partition("=")
            if not sep or not key or key in fields:
                raise MonitorObservabilityError(
                    f"malformed PSI token {token!r} in {path}; refusing heavy job"
                )
            fields[key] = value
        if set(fields) != set(PSI_FIELDS):
            raise MonitorObservabilityError(
                f"PSI fields mismatch in {path}: got {sorted(fields)}; refusing heavy job"
            )
        entry: dict[str, float | int] = {}
        for key in ("avg10", "avg60", "avg300"):
            try:
                value_float = float(fields[key])
            except ValueError as exc:
                raise MonitorObservabilityError(
                    f"unparseable PSI {key}={fields[key]!r} in {path}; refusing heavy job"
                ) from exc
            if not math.isfinite(value_float) or value_float < 0:
                raise MonitorObservabilityError(
                    f"invalid PSI {key}={fields[key]!r} in {path}; refusing heavy job"
                )
            entry[key] = value_float
        try:
            total_value = int(fields["total"])
        except ValueError as exc:
            raise MonitorObservabilityError(
                f"unparseable PSI total={fields['total']!r} in {path}; refusing heavy job"
            ) from exc
        if total_value < 0:
            raise MonitorObservabilityError(
                f"negative PSI total={fields['total']!r} in {path}; refusing heavy job"
            )
        entry["total"] = total_value
        parsed[section] = entry
    if set(parsed) != set(PSI_SECTIONS):
        raise MonitorObservabilityError(
            f"PSI missing required sections {sorted(set(PSI_SECTIONS) - set(parsed))} in {path}; "
            "refusing heavy job"
        )
    return parsed


def _read_monitor_pressure(path: Path, what: str) -> dict[str, dict[str, float | int]]:
    return _parse_pressure_text(_read_monitor_text(path, what), path)


def _read_dirfd_text(
    dir_fd: int,
    name: str,
    what: str,
    *,
    limit: int = 65536,
    missing_is_disappeared: bool = False,
) -> str:
    try:
        file_fd = os.open(
            name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=dir_fd
        )
    except FileNotFoundError as exc:
        if missing_is_disappeared:
            raise OwnedCgroupDisappearedError(
                f"owned cgroup disappeared while opening {what}: {exc}"
            ) from exc
        raise MonitorObservabilityError(f"cannot open {what}: {exc}") from exc
    except OSError as exc:
        if missing_is_disappeared and exc.errno in (errno.ENOENT, errno.ENOTDIR):
            raise OwnedCgroupDisappearedError(
                f"owned cgroup disappeared while opening {what}: {exc}"
            ) from exc
        raise MonitorObservabilityError(f"cannot open {what}: {exc}") from exc
    try:
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(file_fd, min(8192, limit - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > limit:
                raise MonitorObservabilityError(f"{what} exceeds bounded read limit")
            chunks.append(chunk)
        return b"".join(chunks).decode("utf-8").strip()
    except (OSError, UnicodeDecodeError) as exc:
        raise MonitorObservabilityError(f"cannot read {what}: {exc}") from exc
    finally:
        try:
            os.close(file_fd)
        except OSError:
            pass


def _read_dirfd_pressure(
    dir_fd: int,
    rel_path: str,
    *,
    what: str,
    missing_is_disappeared: bool = False,
) -> dict[str, dict[str, float | int]]:
    raw = _read_dirfd_text(
        dir_fd,
        "memory.pressure",
        f"{what} memory.pressure at {rel_path}",
        missing_is_disappeared=missing_is_disappeared,
    )
    return _parse_pressure_text(raw, f"{what}:{rel_path}/memory.pressure")


def _cgroup_role(name: str, *, is_caller: bool, is_job: bool) -> str:
    if is_job:
        return "job_scope"
    if is_caller:
        return "caller_scope"
    if re.fullmatch(r"user@\d+\.service", name):
        return "user_service"
    if name.endswith(".slice"):
        return "user_slice" if name.startswith("user") else "slice"
    if name.endswith(".service"):
        return "service"
    if name.endswith(".scope"):
        return "ancestor_scope"
    return "ancestor"


def _read_monitor_cgroup(
    cgroup_root: Path,
    rel_path: str,
    name: str,
    *,
    is_caller: bool = False,
) -> dict[str, Any]:
    directory = cgroup_root / rel_path.lstrip("/")
    if not directory.is_dir():
        raise MonitorObservabilityError(
            f"monitored original caller cgroup missing: {directory}; refusing heavy job"
        )
    controls: dict[str, str] = {}
    for field in ("memory.current", "memory.max", "memory.high", "memory.pressure"):
        fp = directory / field
        if not fp.is_file():
            raise MonitorObservabilityError(
                f"missing monitoring observability {field} at original caller cgroup {rel_path}; "
                "refusing heavy job"
            )
        controls[field] = _read_monitor_text(fp, f"monitor {field} at {rel_path}")
    return {
        "path": rel_path,
        "name": name,
        "role": _cgroup_role(name, is_caller=is_caller, is_job=False),
        "is_slice": name.endswith(".slice"),
        "memory_current_bytes": _parse_cgroup_current(
            controls["memory.current"], directory / "memory.current"
        ),
        "memory_max_bytes": _parse_cgroup_limit(
            controls["memory.max"], directory / "memory.max"
        ),
        "memory_high_bytes": _parse_cgroup_limit(
            controls["memory.high"], directory / "memory.high"
        ),
        "memory_pressure": _parse_pressure_text(
            controls["memory.pressure"], directory / "memory.pressure"
        ),
    }


def _psi_absolute_reasons(label: str, psi: dict[str, Any]) -> list[str]:
    reasons: list[str] = []
    some = psi["some"]
    full = psi["full"]
    for metric, value, limit in (
        ("some_avg10", some["avg10"], PSI_AVG10_LIMIT_PERCENT),
        ("some_avg60", some["avg60"], PSI_AVG60_LIMIT_PERCENT),
        ("some_avg300", some["avg300"], PSI_AVG300_LIMIT_PERCENT),
        ("full_avg10", full["avg10"], PSI_FULL_AVG10_LIMIT_PERCENT),
        ("full_avg60", full["avg60"], PSI_FULL_AVG60_LIMIT_PERCENT),
        ("full_avg300", full["avg300"], PSI_FULL_AVG300_LIMIT_PERCENT),
    ):
        if float(value) >= limit:
            reasons.append(f"psi_{label}_{metric}:{float(value):.2f}>={limit:.2f}")
    return reasons


def _caller_chain_psi_reasons(cgroups: list[dict[str, Any]]) -> list[str]:
    """Conservative aggregate across the caller chain (nested values count too)."""
    if not cgroups:
        return []
    for record in cgroups:
        if "memory_pressure" not in record:
            raise MonitorObservabilityError(
                f"missing memory.pressure for cgroup {record.get('path')!r}; refusing heavy job"
            )
    total_some_avg10 = sum(float(record["memory_pressure"]["some"]["avg10"]) for record in cgroups)
    if total_some_avg10 >= PSI_CALLER_CHAIN_SUM_AVG10_PERCENT:
        return [
            f"caller_chain_psi_sum_some_avg10:{total_some_avg10:.2f}>={PSI_CALLER_CHAIN_SUM_AVG10_PERCENT:.2f}"
        ]
    return []


def _initial_pressure_reasons(baseline: dict[str, Any]) -> list[str]:
    reasons: list[str] = []
    host = baseline.get("host") or {}
    if "memory_pressure" not in host:
        raise MonitorObservabilityError("missing host /proc/pressure/memory in baseline; refusing heavy job")
    reasons.extend(_psi_absolute_reasons("host", host["memory_pressure"]))
    cgroups = baseline.get("cgroups") or []
    if not cgroups:
        raise MonitorObservabilityError("missing caller cgroups in baseline; refusing heavy job")
    for record in cgroups:
        if "memory_pressure" not in record:
            raise MonitorObservabilityError(
                f"missing memory.pressure for cgroup {record.get('path')!r}; refusing heavy job"
            )
        reasons.extend(_psi_absolute_reasons(f"cgroup:{record['path']}", record["memory_pressure"]))
    reasons.extend(_caller_chain_psi_reasons(cgroups))
    job = baseline.get("job_cgroup")
    if job is not None:
        if "memory_pressure" not in job:
            raise MonitorObservabilityError("missing job memory.pressure in baseline; refusing heavy job")
        reasons.extend(_psi_absolute_reasons("job_scope", job["memory_pressure"]))
    return reasons


def _top_user_slice_record(cgroups: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Return the shared top user slice (closest to root) from a caller chain."""
    candidates = [
        record
        for record in cgroups
        if record.get("role") == "user_slice"
        or (
            record.get("is_slice")
            and str(record.get("name", "")).startswith("user")
        )
    ]
    if not candidates:
        return None
    return min(
        candidates,
        key=lambda record: (str(record.get("path", "")).count("/"), str(record.get("path", ""))),
    )


def _path_within(path: str, base: str, *, allow_equal: bool = False) -> bool:
    clean_path = str(path).strip("/")
    clean_base = str(base).strip("/")
    if not clean_path or not clean_base:
        return False
    if clean_path == clean_base:
        return allow_equal
    return clean_path.startswith(clean_base + "/")


def _caller_uid_slice_record(
    cgroups: list[dict[str, Any]], caller_rel: str
) -> dict[str, Any]:
    """Validate real systemd user layout and return the caller's UID slice record."""
    rel = str(caller_rel).strip("/")
    parts = rel.split("/") if rel else []
    if len(parts) < 4 or parts[0] != "user.slice":
        raise MonitorObservabilityError(
            f"caller cgroup {caller_rel!r} is not under real systemd "
            "user.slice/user-<uid>.slice/user@<uid>.service layout; refusing heavy job"
        )
    uid_match = re.fullmatch(r"user-(\d+)\.slice", parts[1])
    if not uid_match:
        raise MonitorObservabilityError(
            f"caller cgroup {caller_rel!r} lacks a valid caller user-<uid>.slice; refusing heavy job"
        )
    uid_token = uid_match.group(1)
    if uid_token != str(os.getuid()):
        raise MonitorObservabilityError(
            f"caller cgroup {caller_rel!r} user-{uid_token}.slice does not match current uid "
            f"{os.getuid()}; refusing heavy job"
        )
    if parts[2] != f"user@{uid_token}.service":
        raise MonitorObservabilityError(
            f"caller cgroup {caller_rel!r} has mismatched user slice/service uid "
            f"({parts[2]!r} vs user-{uid_token}.slice); refusing heavy job"
        )
    if not parts[-1].endswith(".scope"):
        raise MonitorObservabilityError(
            f"caller cgroup {caller_rel!r} is not a scope; refusing heavy job"
        )
    slice_path = "/".join(parts[:2])
    matches = [
        record for record in cgroups if str(record.get("path", "")) == slice_path
    ]
    if len(matches) != 1:
        raise MonitorObservabilityError(
            f"caller UID slice {slice_path} is not uniquely observable in caller chain; refusing heavy job"
        )
    record = matches[0]
    if record.get("role") != "user_slice" or not record.get("is_slice"):
        raise MonitorObservabilityError(
            f"caller UID slice {slice_path} is not an observable user slice; refusing heavy job"
        )
    return record


def _monitored_slice_path(baseline: dict[str, Any]) -> str:
    cgroups = baseline.get("cgroups")
    caller = baseline.get("caller_cgroup")
    if not isinstance(cgroups, list) or not isinstance(caller, str):
        raise MonitorObservabilityError("baseline missing caller cgroup chain; refusing heavy job")
    record = _caller_uid_slice_record(cgroups, caller.lstrip("/"))
    slice_path = str(record["path"])
    scope_tree = baseline.get("scope_tree")
    if isinstance(scope_tree, dict):
        declared = scope_tree.get("user_slice_path")
        if isinstance(declared, str) and declared != slice_path:
            raise MonitorObservabilityError(
                f"baseline scope tree slice {declared!r} disagrees with caller UID slice "
                f"{slice_path!r}; refusing heavy job"
            )
    return slice_path


def _monitored_service_path(baseline: dict[str, Any]) -> str:
    _monitored_slice_path(baseline)
    caller = str(baseline.get("caller_cgroup", "")).lstrip("/")
    service_path = "/".join(caller.split("/")[:3])
    scope_tree = baseline.get("scope_tree")
    if isinstance(scope_tree, dict):
        declared = scope_tree.get("user_service_path")
        if isinstance(declared, str) and declared != service_path:
            raise MonitorObservabilityError(
                f"baseline scope tree service {declared!r} disagrees with caller service "
                f"{service_path!r}; refusing heavy job"
            )
    return service_path


def _scope_boundary_metadata(
    cgroups: list[dict[str, Any]],
    *,
    descendant_count: int = 0,
    outside_job_scope_path: str = "",
) -> dict[str, Any]:
    """Explicitly distinguish the owned-scope 4 GiB cap from outside-scope limits."""
    finite: list[dict[str, Any]] = []
    unbounded: list[str] = []
    for record in cgroups:
        path = str(record.get("path", ""))
        for field, key in (
            ("memory.max", "memory_max_bytes"),
            ("memory.high", "memory_high_bytes"),
        ):
            limit = record.get(key)
            if limit is None:
                unbounded.append(f"{path}:{field}")
            else:
                finite.append({"path": path, "field": field, "limit_bytes": int(limit)})
    warnings: list[str] = []
    if unbounded:
        warnings.append(
            "outside_scope_ancestors_unbounded:"
            + ",".join(unbounded[:MONITOR_MAX_REASONS])
            + "; 4 GiB cap covers only the owned scope; outside-scope protection is "
            "observation-based (aggregate growth, PSI, host reserve), not a hard ancestor cap"
        )
    return {
        "owned_scope_memory_high_bytes": SCOPE_MEMORY_HIGH_BYTES,
        "owned_scope_memory_max_bytes": SCOPE_MEMORY_MAX_BYTES,
        "owned_scope_swap_max_bytes": 0,
        "owned_scope_tasks_max": SCOPE_TASKS_MAX,
        "outside_job_growth_limit_bytes": OUTSIDE_JOB_GROWTH_LIMIT_BYTES,
        "outside_job_scope_path": outside_job_scope_path,
        "outside_job_accounting": (
            "caller_uid_slice_memory_current_minus_pinned_job_cgroup_memory_current"
        ),
        "outside_job_hard_capped": False,
        "outside_scope_hard_capped": not unbounded,
        "finite_ancestor_cap_observed": bool(finite),
        "baseline_descendant_cgroup_count": descendant_count,
        "finite_ancestor_limits": finite[:MONITOR_MAX_EVENTS * 4],
        "unbounded_ancestor_limits": unbounded[:MONITOR_MAX_EVENTS * 4],
        "warnings": warnings,
    }


def _validate_cgroup_base_within_root(
    base: Path,
    root: Path,
    error_cls: type[HeavyJobError],
    *,
    label: str,
) -> tuple[Path, Path]:
    try:
        root_lex = Path(os.path.abspath(root))
        base_lex = Path(os.path.abspath(base))
    except OSError as exc:
        raise error_cls(f"cannot resolve {label} root/base: {exc}; refusing heavy job") from exc
    try:
        rel_lex = base_lex.relative_to(root_lex)
    except ValueError as exc:
        raise error_cls(
            f"{label} escapes cgroup root: {base}; refusing heavy job"
        ) from exc
    try:
        root_stat = os.lstat(root_lex)
    except OSError as exc:
        raise error_cls(
            f"cannot resolve cgroup root {root}: {exc}; refusing heavy job"
        ) from exc
    if stat.S_ISLNK(root_stat.st_mode) or not stat.S_ISDIR(root_stat.st_mode):
        raise error_cls(f"cgroup root is not a real directory: {root}; refusing heavy job")
    cursor = root_lex
    for part in rel_lex.parts:
        cursor = cursor / part
        try:
            st = os.lstat(cursor)
        except OSError as exc:
            raise error_cls(
                f"cannot inspect {label} path component {cursor}: {exc}; refusing heavy job"
            ) from exc
        if stat.S_ISLNK(st.st_mode):
            raise error_cls(
                f"{label} path contains symlink {cursor}; refusing heavy job"
            )
        if not stat.S_ISDIR(st.st_mode):
            raise error_cls(
                f"{label} component is not a directory: {cursor}; refusing heavy job"
            )
    try:
        root_resolved = root_lex.resolve(strict=True)
        base_resolved = base_lex.resolve(strict=True)
    except OSError as exc:
        raise error_cls(f"cannot resolve {label} {base}: {exc}; refusing heavy job") from exc
    if base_resolved != root_resolved and root_resolved not in base_resolved.parents:
        raise error_cls(f"{label} escapes cgroup root: {base}; refusing heavy job")
    return root_resolved, base_resolved


def _scan_descendant_cgroup_paths(
    base: Path,
    root: Path,
    *,
    max_dirs: int = MONITOR_SCOPE_TREE_MAX_DIRS,
    max_entries: int = MONITOR_SCOPE_TREE_MAX_ENTRIES,
    max_depth: int = MONITOR_SCOPE_TREE_MAX_DEPTH,
) -> list[str]:
    """Boundedly enumerate cgroup directories under base relative to cgroup root."""
    root_resolved, base_resolved = _validate_cgroup_base_within_root(
        base,
        root,
        MonitorObservabilityError,
        label="monitored slice cgroup",
    )
    paths: list[str] = []
    stack: list[tuple[Path, int]] = [(base_resolved, 0)]
    seen_dirs = 0
    seen_entries = 0
    while stack:
        directory, depth = stack.pop()
        if depth > max_depth:
            raise MonitorObservabilityError(
                f"cgroup descendant scan exceeded depth bound {max_depth} under {base}; refusing heavy job"
            )
        try:
            with os.scandir(directory) as iterator:
                for entry in iterator:
                    seen_entries += 1
                    if seen_entries > max_entries:
                        raise MonitorObservabilityError(
                            f"cgroup descendant scan exceeded entry bound {max_entries} under {base}; "
                            "refusing heavy job"
                        )
                    try:
                        if not entry.is_dir(follow_symlinks=False):
                            continue
                    except OSError:
                        continue
                    seen_dirs += 1
                    if seen_dirs > max_dirs:
                        raise MonitorObservabilityError(
                            f"cgroup descendant scan exceeded bound {max_dirs} under {base}; "
                            "refusing heavy job"
                        )
                    entry_path = Path(entry.path)
                    try:
                        rel = entry_path.relative_to(root_resolved).as_posix()
                    except ValueError as exc:
                        raise MonitorObservabilityError(
                            f"cgroup descendant escapes cgroup root: {entry_path}; refusing heavy job"
                        ) from exc
                    paths.append(rel)
                    stack.append((entry_path, depth + 1))
        except OSError as exc:
            raise MonitorObservabilityError(
                f"cannot enumerate cgroups under {directory}: {exc}; refusing heavy job"
            ) from exc
    return sorted(paths)


def _proc_ppid(pid: int, proc_root: Path) -> int | None:
    try:
        text = (proc_root / str(pid) / "stat").read_text(encoding="utf-8")
    except OSError:
        return None
    end = text.rfind(")")
    if end < 0:
        return None
    rest = text[end + 1 :].strip().split()
    if len(rest) <= 1:
        return None
    try:
        return int(rest[1])
    except ValueError:
        return None


def _read_cgroup_procs_path(cgroup_root: Path, rel_path: str) -> list[int] | None:
    directory = cgroup_root / rel_path
    try:
        dir_fd = os.open(
            directory,
            os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
        )
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise MonitorObservabilityError(
            f"cannot open new cgroup {rel_path}: {exc}; refusing heavy job"
        ) from exc
    try:
        raw = _try_read_dirfd_file(
            dir_fd, "cgroup.procs", f"new cgroup cgroup.procs at {rel_path}"
        )
    finally:
        try:
            os.close(dir_fd)
        except OSError:
            pass
    if raw is None:
        return []
    pids: list[int] = []
    for line in raw.splitlines():
        token = line.strip()
        if not token:
            continue
        try:
            pid = int(token)
        except ValueError as exc:
            raise MonitorObservabilityError(
                f"unparseable pid {token!r} in new cgroup cgroup.procs at {rel_path}"
            ) from exc
        if pid <= 0:
            raise MonitorObservabilityError(
                f"non-positive pid {pid!r} in new cgroup cgroup.procs at {rel_path}"
            )
        pids.append(pid)
    return pids


def _cgroup_attributable_to_job(
    cgroup_root: Path,
    rel_path: str,
    *,
    owned_path: str,
    owned_pid_starts: dict[int, int],
    baseline_job_pids: dict[int, int],
    proc_root: Path,
) -> bool:
    """Prove a new cgroup contains a migrated or descended pinned-job process."""
    pids = _read_cgroup_procs_path(cgroup_root, rel_path)
    if not pids:
        return False
    for pid in pids:
        if pid in baseline_job_pids:
            try:
                if _proc_starttime(pid, proc_root) == baseline_job_pids[pid]:
                    return True
            except (OSError, ValueError):
                pass
        seen: set[int] = set()
        current = pid
        for _ in range(MONITOR_ESCAPE_ANCESTRY_MAX_DEPTH):
            if current in seen or current <= 1:
                break
            seen.add(current)
            ppid = _proc_ppid(current, proc_root)
            if ppid is None or ppid <= 1:
                break
            if ppid in owned_pid_starts:
                try:
                    if _proc_starttime(ppid, proc_root) != owned_pid_starts[ppid]:
                        # PID was reused by a non-job process; do not attribute.
                        break
                    if _proc_cgroup_rel(ppid, proc_root) == owned_path:
                        return True
                except (OSError, ValueError):
                    pass
            current = ppid
    return False


def _owned_pid_starttimes(
    owned: "OwnedScopeCgroup", proc_root: Path
) -> tuple[list[int], dict[int, int]]:
    pids = _collect_owned_pids(owned)
    starts: dict[int, int] = {}
    for pid in pids:
        try:
            starts[pid] = _proc_starttime(pid, proc_root)
        except (OSError, ValueError):
            continue
    return pids, starts


def _verify_pinned_job_identity(job: dict[str, Any], cgroup_root: Path) -> None:
    try:
        fd = int(job["fd"])
        path = str(job["path"])
        dev = int(job["dev"])
        ino = int(job["ino"])
    except (KeyError, TypeError, ValueError) as exc:
        raise MonitorObservabilityError(
            f"baseline job cgroup missing pinned identity: {type(exc).__name__}: {exc}; "
            "refusing heavy job"
        ) from exc
    owned = OwnedScopeCgroup(
        scope_unit=str(job.get("name", Path(path).name)),
        path=path,
        cgroup_root=Path(cgroup_root),
        fd=fd,
        dev=dev,
        ino=ino,
    )
    state = _owned_cgroup_path_state(owned)
    if state == "gone":
        raise OwnedCgroupDisappearedError(
            f"pinned owned cgroup disappeared during job: {path}; refusing heavy job"
        )
    if state != "present":
        raise MonitorObservabilityError(
            f"pinned owned cgroup identity changed/unavailable during job "
            f"(state={state}): {path}; refusing heavy job"
        )


def _job_path_under_user_slice(job_path: str, user_slice_path: str) -> bool:
    return _path_within(job_path, user_slice_path, allow_equal=False)


def _job_path_under_user_service(job_path: str, service_path: str) -> bool:
    return _path_within(job_path, service_path, allow_equal=False)


def capture_monitor_baseline(
    *,
    meminfo_path: Path = Path("/proc/meminfo"),
    pressure_path: Path = Path("/proc/pressure/memory"),
    cgroup_root: Path = Path("/sys/fs/cgroup"),
    self_cgroup_path: Path = Path("/proc/self/cgroup"),
    proc_root: Path = Path("/proc"),
) -> dict[str, Any]:
    """Capture ORIGINAL caller scope chain, job-host pressure and observability before launch.

    Fail closed if the caller is not in a cgroup-v2 scope with an observable
    slice ancestor, any required host/cgroup pressure/control is missing, or
    initial pressure is already unsafe.
    """
    host = _host_meminfo(meminfo_path)
    host["memory_pressure"] = _read_monitor_pressure(pressure_path, "host memory pressure")
    rel = _proc_self_cgroup_v2(self_cgroup_path)
    if not rel.strip("/"):
        raise MonitorObservabilityError(
            "original caller has no cgroup-v2 scope path; cannot monitor session growth; "
            "refusing heavy job"
        )
    root = cgroup_root.resolve()
    current = root / rel.lstrip("/")
    if current != root and root not in current.parents:
        raise MonitorObservabilityError(
            f"original caller cgroup escapes cgroup root: {rel}; refusing heavy job"
        )
    if not current.is_dir():
        raise MonitorObservabilityError(
            f"original caller cgroup directory missing: {current}; refusing heavy job"
        )
    caller_name = current.name
    if not caller_name.endswith(".scope"):
        raise MonitorObservabilityError(
            f"original caller cgroup {rel} is not a scope ({caller_name}); cannot monitor session growth; "
            "refusing heavy job"
        )
    records: list[dict[str, Any]] = []
    cursor = current
    while cursor != root:
        rel_path = cursor.relative_to(root).as_posix()
        records.append(
            _read_monitor_cgroup(
                root, rel_path, cursor.name, is_caller=(cursor == current)
            )
        )
        if root not in cursor.parents:
            raise MonitorObservabilityError(f"cgroup path escapes cgroup root: {cursor}")
        cursor = cursor.parent
    if not any(record["is_slice"] for record in records[1:]):
        raise MonitorObservabilityError(
            f"no user slice cgroup ancestor observable for {rel}; refusing heavy job"
        )
    top_slice = _top_user_slice_record(records)
    uid_slice = _caller_uid_slice_record(records, rel)
    if top_slice is None:
        raise MonitorObservabilityError(
            f"no observable top user slice ancestor for {rel}; cannot bound outside-scope aggregate; "
            "refusing heavy job"
        )
    if not _path_within(str(uid_slice["path"]), str(top_slice["path"]), allow_equal=True):
        raise MonitorObservabilityError(
            f"caller UID slice {uid_slice['path']!r} is not under top user slice "
            f"{top_slice['path']!r}; refusing heavy job"
        )
    scope_tree_paths = _scan_descendant_cgroup_paths(
        root / str(uid_slice["path"]), root
    )
    baseline: dict[str, Any] = {
        "schema": 1,
        "type": "heavy_job_monitor_baseline",
        "timestamp_utc": _utc_now(),
        "monotonic_s": time.monotonic(),
        "caller_cgroup": rel,
        "cgroup_root": str(root),
        "meminfo_path": str(meminfo_path),
        "pressure_path": str(pressure_path),
        "proc_root": str(proc_root),
        "host": host,
        "cgroups": records,
        "scope_tree": {
            "user_slice_path": str(uid_slice["path"]),
            "caller_uid_slice_path": str(uid_slice["path"]),
            "user_service_path": "/".join(rel.strip("/").split("/")[:3]),
            "top_user_slice_path": str(top_slice["path"]),
            "descendant_paths": scope_tree_paths,
            "descendant_count": len(scope_tree_paths),
        },
        "scope_boundary": _scope_boundary_metadata(
            records,
            descendant_count=len(scope_tree_paths),
            outside_job_scope_path=str(uid_slice["path"]),
        ),
    }
    initial_reasons = _initial_pressure_reasons(baseline)
    if initial_reasons:
        raise MonitorPressureError(
            "unsafe initial memory pressure: "
            + "; ".join(_bounded_reasons(initial_reasons))
            + "; refusing heavy job"
        )
    return baseline


def _read_job_cgroup_pressure(
    cgroup_fd: int, rel_path: str
) -> dict[str, dict[str, float | int]]:
    return _read_dirfd_pressure(
        cgroup_fd,
        rel_path,
        what="job owned cgroup",
        missing_is_disappeared=True,
    )


def _read_job_cgroup_current(cgroup_fd: int, rel_path: str) -> int:
    raw = _read_dirfd_text(
        cgroup_fd,
        "memory.current",
        f"job owned cgroup memory.current at {rel_path}",
        missing_is_disappeared=True,
    )
    return _parse_cgroup_current(raw, Path(rel_path) / "memory.current")


def attach_monitored_job_cgroup(
    baseline: dict[str, Any], owned: "OwnedScopeCgroup"
) -> dict[str, Any]:
    """Bind the pinned job cgroup memory.current/memory.pressure baseline for monitoring."""
    if not _owned_path_matches(owned):
        raise MonitorObservabilityError(
            "owned scope cgroup identity changed before attach; refusing heavy job"
        )
    scope_tree = baseline.get("scope_tree")
    if not isinstance(scope_tree, dict):
        raise MonitorObservabilityError(
            "baseline missing scope_tree for job attach; refusing heavy job"
        )
    monitored_slice = _monitored_slice_path(baseline)
    monitored_service = _monitored_service_path(baseline)
    if not _job_path_under_user_slice(
        owned.path, monitored_slice
    ) or not _job_path_under_user_service(owned.path, monitored_service):
        raise MonitorObservabilityError(
            f"owned scope cgroup {owned.path} is outside caller UID slice/service "
            f"{monitored_service}; refusing heavy job"
        )
    proc_root = Path(str(baseline.get("proc_root", "/proc")))
    pids, pid_starts = _owned_pid_starttimes(owned, proc_root)
    current = _read_job_cgroup_current(owned.fd, owned.path)
    pressure = _read_job_cgroup_pressure(owned.fd, owned.path)
    if not _owned_path_matches(owned):
        raise MonitorObservabilityError(
            "owned scope cgroup identity changed during attach; refusing heavy job"
        )
    updated = dict(baseline)
    updated["job_cgroup"] = {
        "path": owned.path,
        "name": owned.scope_unit,
        "role": "job_scope",
        "fd": owned.fd,
        "dev": owned.dev,
        "ino": owned.ino,
        "cgroup_root": str(owned.cgroup_root),
        "pids": pids,
        "pid_starttimes": {str(pid): start for pid, start in pid_starts.items()},
        "memory_current_bytes": current,
        "memory_pressure": pressure,
        "monotonic_s": time.monotonic(),
    }
    reasons = _psi_absolute_reasons("job_scope", pressure)
    if reasons:
        raise MonitorPressureError(
            "unsafe initial job memory pressure: "
            + "; ".join(_bounded_reasons(reasons))
            + "; refusing heavy job"
        )
    return updated


def collect_monitor_sample(baseline: dict[str, Any]) -> dict[str, Any]:
    """Read a fresh bounded sample for the ORIGINAL caller chain, job and host."""
    try:
        cgroup_root = Path(baseline["cgroup_root"])
        meminfo_path = Path(baseline["meminfo_path"])
        pressure_path = Path(baseline["pressure_path"])
        caller = baseline["caller_cgroup"]
        base_cgroups = baseline["cgroups"]
    except (KeyError, TypeError) as exc:
        raise MonitorObservabilityError(f"invalid monitor baseline: {type(exc).__name__}: {exc}") from exc
    if not base_cgroups or base_cgroups[0]["path"] != caller.lstrip("/"):
        raise MonitorObservabilityError(
            "monitor baseline does not start at the original caller scope; refusing heavy job"
        )
    scope_tree = baseline.get("scope_tree")
    if not isinstance(scope_tree, dict):
        raise MonitorObservabilityError("missing baseline scope_tree; refusing heavy job")
    user_slice_path = scope_tree.get("user_slice_path")
    baseline_paths = scope_tree.get("descendant_paths")
    if not isinstance(user_slice_path, str) or not isinstance(baseline_paths, list):
        raise MonitorObservabilityError("invalid baseline scope_tree; refusing heavy job")
    monitored_slice = _monitored_slice_path(baseline)
    monitored_service = _monitored_service_path(baseline)
    if monitored_slice != user_slice_path:
        raise MonitorObservabilityError(
            f"baseline scope tree slice {user_slice_path!r} disagrees with caller UID slice "
            f"{monitored_slice!r}; refusing heavy job"
        )
    proc_root = Path(str(baseline.get("proc_root", "/proc")))
    job = baseline.get("job_cgroup")
    job_fd: int | None = None
    job_path: str | None = None
    job_current_before: int | None = None
    if job is not None:
        try:
            job_fd = int(job["fd"])
            job_path = str(job["path"])
        except (KeyError, TypeError, ValueError) as exc:
            raise MonitorObservabilityError(
                f"invalid job cgroup monitor binding: {type(exc).__name__}: {exc}"
            ) from exc
        _verify_pinned_job_identity(job, cgroup_root)
        if not _job_path_under_user_slice(
            job_path, monitored_slice
        ) or not _job_path_under_user_service(job_path, monitored_service):
            raise MonitorObservabilityError(
                f"pinned job cgroup {job_path} is outside caller UID slice/service "
                f"{monitored_service}; refusing heavy job"
            )
        job_current_before = _read_job_cgroup_current(job_fd, job_path)
    host = _host_meminfo(meminfo_path)
    host["memory_pressure"] = _read_monitor_pressure(pressure_path, "host memory pressure")
    records = [
        _read_monitor_cgroup(
            cgroup_root,
            record["path"],
            record["name"],
            is_caller=(record["path"] == caller.lstrip("/")),
        )
        for record in base_cgroups
    ]
    sample: dict[str, Any] = {
        "timestamp_utc": _utc_now(),
        "monotonic_s": time.monotonic(),
        "host": host,
        "cgroups": records,
    }
    if job is not None and job_fd is not None and job_path is not None:
        job_current_after = _read_job_cgroup_current(job_fd, job_path)
        job_current_accounting = min(int(job_current_before), job_current_after)
        pressure = _read_job_cgroup_pressure(job_fd, job_path)
        _verify_pinned_job_identity(job, cgroup_root)
        sample["job_cgroup"] = {
            "path": job_path,
            "name": str(job.get("name", Path(job_path).name)),
            "role": "job_scope",
            "is_job": True,
            "memory_current_bytes": job_current_after,
            "memory_current_before_bytes": job_current_before,
            "memory_current_accounting_bytes": job_current_accounting,
            "memory_pressure": pressure,
        }
        sample["job_memory_race_bytes"] = abs(
            job_current_after - int(job_current_before)
        )
    current_paths = set(
        _scan_descendant_cgroup_paths(cgroup_root / monitored_slice, cgroup_root)
    )
    owned_pid_starts: dict[int, int] = {}
    baseline_job_pids: dict[int, int] = {}
    if job is not None and job_fd is not None and job_path is not None:
        owned = OwnedScopeCgroup(
            scope_unit=str(job.get("name", Path(job_path).name)),
            path=job_path,
            cgroup_root=cgroup_root,
            fd=job_fd,
            dev=int(job["dev"]),
            ino=int(job["ino"]),
        )
        _owned_pids, owned_pid_starts = _owned_pid_starttimes(owned, proc_root)
        raw_starttimes = job.get("pid_starttimes", {})
        if isinstance(raw_starttimes, dict):
            for key, value in raw_starttimes.items():
                try:
                    baseline_job_pids[int(key)] = int(value)
                except (TypeError, ValueError):
                    continue
    new_siblings: list[str] = []
    escaped: list[str] = []
    for rel_path in sorted(current_paths - set(str(item) for item in baseline_paths)):
        if job_path is not None and _path_within(
            rel_path, job_path, allow_equal=True
        ):
            continue
        if job_path is not None and _cgroup_attributable_to_job(
            cgroup_root,
            rel_path,
            owned_path=job_path,
            owned_pid_starts=owned_pid_starts,
            baseline_job_pids=baseline_job_pids,
            proc_root=proc_root,
        ):
            escaped.append(rel_path)
        else:
            new_siblings.append(rel_path)
    sample["new_sibling_cgroup_count"] = len(new_siblings)
    sample["new_sibling_cgroups"] = new_siblings[:MONITOR_MAX_REASONS]
    sample["escaped_scope_cgroup_count"] = len(escaped)
    sample["escaped_scope_cgroups"] = escaped[:MONITOR_MAX_REASONS]
    return sample


def _caller_growth_bytes(baseline: dict[str, Any], sample: dict[str, Any]) -> int:
    caller = baseline["caller_cgroup"].lstrip("/")
    base = next(record for record in baseline["cgroups"] if record["path"] == caller)
    sample_record = next(record for record in sample["cgroups"] if record["path"] == caller)
    return sample_record["memory_current_bytes"] - base["memory_current_bytes"]


def _max_cgroup_psi_value(sample: dict[str, Any], metric: str, section: str = "some") -> float:
    values = [
        float(record["memory_pressure"][section][metric])
        for record in sample.get("cgroups", [])
        if "memory_pressure" in record
    ]
    job = sample.get("job_cgroup")
    if job is not None and "memory_pressure" in job:
        values.append(float(job["memory_pressure"][section][metric]))
    return max(values) if values else 0.0


def _monitor_metrics(baseline: dict[str, Any], sample: dict[str, Any]) -> dict[str, float | int]:
    host = sample["host"]
    base_host = baseline["host"]
    job = sample.get("job_cgroup")
    return {
        "caller_growth_bytes": _caller_growth_bytes(baseline, sample),
        "host_mem_available_bytes": host["mem_available_bytes"],
        "host_swap_free_bytes": host["swap_free_bytes"],
        "host_swap_growth_bytes": base_host["swap_free_bytes"] - host["swap_free_bytes"],
        "host_psi_some_avg10": float(host["memory_pressure"]["some"]["avg10"]),
        "max_cgroup_psi_some_avg10": _max_cgroup_psi_value(sample, "avg10"),
        "job_psi_some_avg10": float(job["memory_pressure"]["some"]["avg10"])
        if job is not None and "memory_pressure" in job
        else 0.0,
    }


def _source_psi_delta_reason(
    label: str,
    sample_psi: dict[str, Any],
    prev_psi: dict[str, Any],
    elapsed_s: float | None,
) -> tuple[list[str], bool, float]:
    """Compare PSI total counters over the last interval for fast stall deltas."""
    if elapsed_s is None:
        return [], False, 0.0
    if elapsed_s <= 0:
        some_delta = int(sample_psi["some"]["total"]) - int(prev_psi["some"]["total"])
        full_delta = int(sample_psi["full"]["total"]) - int(prev_psi["full"]["total"])
        if some_delta < 0 or full_delta < 0:
            raise MonitorObservabilityError(
                f"PSI total decreased for {label}; refusing to rely on inconsistent observation"
            )
        reasons: list[str] = []
        if some_delta >= PSI_FAST_STALL_MIN_DELTA_US or full_delta >= PSI_FAST_STALL_MIN_DELTA_US:
            reasons.append(f"psi_fast_stall_nonpositive_interval:{label}")
        return reasons, bool(reasons), 0.0
    some_delta = int(sample_psi["some"]["total"]) - int(prev_psi["some"]["total"])
    full_delta = int(sample_psi["full"]["total"]) - int(prev_psi["full"]["total"])
    if some_delta < 0 or full_delta < 0:
        raise MonitorObservabilityError(
            f"PSI total decreased for {label}; refusing to rely on inconsistent observation"
        )
    elapsed_us = elapsed_s * 1_000_000.0
    some_pct = (some_delta / elapsed_us) * 100.0
    full_pct = (full_delta / elapsed_us) * 100.0
    reasons: list[str] = []
    immediate = False
    max_pct = max(some_pct, full_pct)
    if some_delta >= PSI_FAST_STALL_MIN_DELTA_US and some_pct >= PSI_FAST_STALL_DELTA_PERCENT:
        reasons.append(
            f"psi_fast_stall_some:{label}:{some_pct:.2f}>={PSI_FAST_STALL_DELTA_PERCENT:.2f}"
        )
        immediate = True
    if full_delta >= PSI_FAST_STALL_MIN_DELTA_US and full_pct >= PSI_FAST_STALL_DELTA_PERCENT:
        reasons.append(
            f"psi_fast_stall_full:{label}:{full_pct:.2f}>={PSI_FAST_STALL_DELTA_PERCENT:.2f}"
        )
        immediate = True
    return reasons, immediate, max_pct


def evaluate_monitor_sample(
    baseline: dict[str, Any],
    sample: dict[str, Any],
    reserve_bytes: int,
    *,
    previous_sample: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Evaluate one sample conservatively; return unsafe reasons without mutating state."""
    reasons: list[str] = []
    immediate = False
    max_fast_delta_pct = 0.0
    host = sample["host"]
    base_host = baseline["host"]
    if "memory_pressure" not in host:
        raise MonitorObservabilityError("sample missing host /proc/pressure/memory; refusing heavy job")
    if "memory_pressure" not in base_host:
        raise MonitorObservabilityError("baseline missing host /proc/pressure/memory; refusing heavy job")
    if host["mem_available_bytes"] < reserve_bytes:
        reasons.append(
            f"host_mem_available_below_reserve:{host['mem_available_bytes']}<{reserve_bytes}"
        )
    if host["swap_total_bytes"] > 0:
        if host["swap_free_bytes"] < MIN_HOST_SWAP_FREE_BYTES:
            reasons.append(
                f"host_swap_free_below_min:{host['swap_free_bytes']}<{MIN_HOST_SWAP_FREE_BYTES}"
            )
        swap_growth = base_host["swap_free_bytes"] - host["swap_free_bytes"]
        if swap_growth >= MAX_HOST_SWAP_GROWTH_BYTES:
            reasons.append(
                f"host_swap_growth:{swap_growth}>={MAX_HOST_SWAP_GROWTH_BYTES}"
            )
    reasons.extend(_psi_absolute_reasons("host", host["memory_pressure"]))

    monitored_slice_path = _monitored_slice_path(baseline)
    monitored_service_path = _monitored_service_path(baseline)
    base_by_path = {record["path"]: record for record in baseline["cgroups"]}
    sample_by_path = {record["path"]: record for record in sample["cgroups"]}
    if set(base_by_path) != set(sample_by_path):
        raise MonitorObservabilityError(
            "monitored original caller cgroup set changed during job; refusing to rely on partial observation"
        )
    if monitored_slice_path not in base_by_path or monitored_slice_path not in sample_by_path:
        raise MonitorObservabilityError(
            f"monitored caller UID slice {monitored_slice_path} missing from baseline/sample; "
            "refusing heavy job"
        )
    base_slice = base_by_path[monitored_slice_path]
    sample_slice = sample_by_path[monitored_slice_path]
    sample_job_for_accounting = sample.get("job_cgroup")
    if sample_job_for_accounting is not None:
        job_path = sample_job_for_accounting.get("path")
        if not isinstance(job_path, str) or not _job_path_under_user_slice(
            job_path, monitored_slice_path
        ) or not _job_path_under_user_service(job_path, monitored_service_path):
            raise MonitorObservabilityError(
                f"sample job cgroup {job_path!r} is outside caller UID slice/service "
                f"{monitored_service_path}; refusing heavy job"
            )
        if "memory_current_accounting_bytes" in sample_job_for_accounting:
            job_current = int(sample_job_for_accounting["memory_current_accounting_bytes"])
        elif "memory_current_bytes" in sample_job_for_accounting:
            job_current = int(sample_job_for_accounting["memory_current_bytes"])
        else:
            raise MonitorObservabilityError(
                "sample job cgroup missing memory.current for aggregate accounting; refusing heavy job"
            )
    else:
        if baseline.get("job_cgroup") is not None:
            raise MonitorObservabilityError(
                "sample missing job cgroup memory.current for aggregate accounting; refusing heavy job"
            )
        job_current = 0
    sample_slice_current = int(sample_slice["memory_current_bytes"])
    if sample_slice_current < job_current:
        raise MonitorObservabilityError(
            f"inconsistent aggregate observation: caller UID slice memory.current "
            f"{sample_slice_current} < pinned job cgroup memory.current {job_current}; "
            "refusing heavy job"
        )
    outside_job_current = sample_slice_current - job_current
    outside_job_growth = outside_job_current - int(base_slice["memory_current_bytes"])
    escaped_scope_cgroups = [str(path) for path in sample.get("escaped_scope_cgroups", [])]
    escaped_scope_cgroup_count = max(
        int(sample.get("escaped_scope_cgroup_count", 0)),
        len(escaped_scope_cgroups),
    )
    new_sibling_cgroups = [str(path) for path in sample.get("new_sibling_cgroups", [])]
    new_sibling_cgroup_count = max(
        int(sample.get("new_sibling_cgroup_count", 0)),
        len(new_sibling_cgroups),
    )
    job_memory_race_bytes = int(sample.get("job_memory_race_bytes", 0))
    escape_detected = escaped_scope_cgroup_count > 0
    for rel_path in escaped_scope_cgroups[:MONITOR_MAX_REASONS]:
        reasons.append(f"escaped_scope_cgroup:{rel_path}")
    if escape_detected and escaped_scope_cgroup_count > len(escaped_scope_cgroups):
        reasons.append(f"escaped_scope_cgroup_count:{escaped_scope_cgroup_count}")
    if escape_detected:
        immediate = True
    if outside_job_growth >= OUTSIDE_JOB_GROWTH_LIMIT_BYTES:
        reasons.append(
            f"outside_job_growth:{outside_job_growth}>={OUTSIDE_JOB_GROWTH_LIMIT_BYTES}"
        )
    prev_by_path: dict[str, dict[str, Any]] = {}
    if previous_sample is not None:
        prev_by_path = {
            record["path"]: record for record in previous_sample.get("cgroups", [])
        }
        if set(prev_by_path) != set(sample_by_path):
            raise MonitorObservabilityError(
                "previous monitored cgroup set differs; refusing to rely on partial observation"
            )
        prev_time = previous_sample.get("monotonic_s")
    else:
        prev_time = baseline.get("monotonic_s")
    if prev_time is None:
        raise MonitorObservabilityError("missing PSI sample timestamp; refusing heavy job")
    current_time = sample.get("monotonic_s")
    if current_time is None:
        raise MonitorObservabilityError("missing current PSI sample timestamp; refusing heavy job")
    elapsed = float(current_time) - float(prev_time)

    for record in sample["cgroups"]:
        if "memory_pressure" not in record:
            raise MonitorObservabilityError(
                f"sample missing memory.pressure for cgroup {record.get('path')!r}; refusing heavy job"
            )
    reasons.extend(_caller_chain_psi_reasons(sample["cgroups"]))

    # Host PSI fast delta.
    prev_host_psi = (
        previous_sample["host"]["memory_pressure"]
        if previous_sample is not None and "memory_pressure" in previous_sample.get("host", {})
        else base_host["memory_pressure"]
    )
    host_prev_time = (
        previous_sample.get("monotonic_s")
        if previous_sample is not None
        else baseline.get("monotonic_s")
    )
    host_elapsed = (
        None
        if host_prev_time is None or current_time is None
        else float(current_time) - float(host_prev_time)
    )
    delta_reasons, delta_immediate, delta_pct = _source_psi_delta_reason(
        "host", host["memory_pressure"], prev_host_psi, host_elapsed
    )
    reasons.extend(delta_reasons)
    immediate = immediate or delta_immediate
    max_fast_delta_pct = max(max_fast_delta_pct, delta_pct)

    caller = baseline["caller_cgroup"].lstrip("/")
    for path, base_record in base_by_path.items():
        record = sample_by_path[path]
        if "memory_pressure" not in record:
            raise MonitorObservabilityError(
                f"sample missing memory.pressure for cgroup {path}; refusing heavy job"
            )
        reasons.extend(_psi_absolute_reasons(f"cgroup:{path}", record["memory_pressure"]))
        if previous_sample is not None:
            prev_record = prev_by_path[path]
            if "memory_pressure" not in prev_record:
                raise MonitorObservabilityError(
                    f"previous sample missing memory.pressure for cgroup {path}; refusing heavy job"
                )
            prev_psi = prev_record["memory_pressure"]
        else:
            if "memory_pressure" not in base_record:
                raise MonitorObservabilityError(
                    f"baseline missing memory.pressure for cgroup {path}; refusing heavy job"
                )
            prev_psi = base_record["memory_pressure"]
        delta_reasons, delta_immediate, delta_pct = _source_psi_delta_reason(
            f"cgroup:{path}", record["memory_pressure"], prev_psi, elapsed
        )
        reasons.extend(delta_reasons)
        immediate = immediate or delta_immediate
        max_fast_delta_pct = max(max_fast_delta_pct, delta_pct)

        current = record["memory_current_bytes"]
        growth = current - base_record["memory_current_bytes"]
        if path == caller and growth >= CALLER_SESSION_GROWTH_LIMIT_BYTES:
            reasons.append(
                f"caller_session_growth:{growth}>={CALLER_SESSION_GROWTH_LIMIT_BYTES}"
            )
        if base_record["is_slice"] and growth >= USER_SLICE_GROWTH_LIMIT_BYTES:
            reasons.append(
                f"user_slice_growth:{path}:{growth}>={USER_SLICE_GROWTH_LIMIT_BYTES}"
            )
        for label in ("memory_max_bytes", "memory_high_bytes"):
            limit = record[label]
            if limit is None:
                continue
            headroom = limit - current
            if headroom < reserve_bytes:
                reasons.append(
                    f"{label}_headroom_below_reserve:{path}:{headroom}<{reserve_bytes}"
                )

    # Job cgroup PSI (pinned via owned cgroup fd when attached).
    base_job = baseline.get("job_cgroup")
    sample_job = sample.get("job_cgroup")
    if base_job is not None and sample_job is None:
        raise MonitorObservabilityError(
            "sample missing job cgroup memory.pressure; refusing heavy job"
        )
    if sample_job is not None:
        if "memory_pressure" not in sample_job:
            raise MonitorObservabilityError(
                "sample job cgroup missing memory.pressure; refusing heavy job"
            )
        reasons.extend(_psi_absolute_reasons("job_scope", sample_job["memory_pressure"]))
        if previous_sample is not None:
            prev_job = previous_sample.get("job_cgroup")
            if prev_job is None or "memory_pressure" not in prev_job:
                raise MonitorObservabilityError(
                    "previous sample missing job cgroup memory.pressure; refusing heavy job"
                )
            prev_job_psi = prev_job["memory_pressure"]
            prev_job_time = previous_sample.get("monotonic_s")
        elif base_job is not None:
            if "memory_pressure" not in base_job:
                raise MonitorObservabilityError(
                    "baseline missing job cgroup memory.pressure; refusing heavy job"
                )
            prev_job_psi = base_job["memory_pressure"]
            prev_job_time = base_job.get("monotonic_s")
        else:
            prev_job_psi = None
            prev_job_time = None
        if prev_job_psi is not None:
            job_elapsed = (
                None
                if prev_job_time is None or current_time is None
                else float(current_time) - float(prev_job_time)
            )
            delta_reasons, delta_immediate, delta_pct = _source_psi_delta_reason(
                "job_scope", sample_job["memory_pressure"], prev_job_psi, job_elapsed
            )
            reasons.extend(delta_reasons)
            immediate = immediate or delta_immediate
            max_fast_delta_pct = max(max_fast_delta_pct, delta_pct)
    return {
        "safe": not reasons,
        "unsafe": bool(reasons),
        "reasons": reasons,
        "immediate": immediate,
        "max_fast_delta_pct": max_fast_delta_pct,
        "outside_job_current_bytes": outside_job_current,
        "outside_job_growth_bytes": outside_job_growth,
        "escaped_scope_cgroups": escaped_scope_cgroups,
        "escaped_scope_cgroup_count": escaped_scope_cgroup_count,
        "new_sibling_cgroups": new_sibling_cgroups,
        "new_sibling_cgroup_count": new_sibling_cgroup_count,
        "job_memory_race_bytes": job_memory_race_bytes,
        "escape_detected": escape_detected,
    }


def _bounded_reasons(reasons: list[str]) -> list[str]:
    bounded = [reason[:160] for reason in reasons[:MONITOR_MAX_REASONS]]
    if len(reasons) > MONITOR_MAX_REASONS:
        bounded.append(f"...{len(reasons) - MONITOR_MAX_REASONS}_more")
    return bounded


def _monitor_event(
    sample: dict[str, Any] | None,
    reasons: list[str],
    unsafe_streak: int,
    evaluation: dict[str, Any] | None = None,
) -> dict[str, Any]:
    event: dict[str, Any] = {
        "timestamp_utc": _utc_now(),
        "unsafe_streak": unsafe_streak,
        "reasons": _bounded_reasons(reasons),
    }
    if sample is not None:
        host = sample["host"]
        event.update(
            {
                "host_mem_available_bytes": host["mem_available_bytes"],
                "host_swap_free_bytes": host["swap_free_bytes"],
                "host_psi_some_avg10": float(host["memory_pressure"]["some"]["avg10"]),
                "max_cgroup_psi_some_avg10": _max_cgroup_psi_value(sample, "avg10"),
            }
        )
    if evaluation is not None:
        event.update(
            {
                "outside_job_current_bytes": evaluation.get("outside_job_current_bytes"),
                "outside_job_growth_bytes": evaluation.get("outside_job_growth_bytes"),
                "escaped_scope_cgroup_count": evaluation.get(
                    "escaped_scope_cgroup_count", 0
                ),
                "new_sibling_cgroup_count": evaluation.get(
                    "new_sibling_cgroup_count", 0
                ),
                "job_memory_race_bytes": evaluation.get("job_memory_race_bytes", 0),
            }
        )
    return event


def _verified_normal_teardown(
    exc: BaseException, proc: Any, baseline: dict[str, Any]
) -> bool:
    """True only for proved job-cgroup disappearance after confirmed process exit."""
    if not isinstance(exc, OwnedCgroupDisappearedError):
        return False
    try:
        exit_code = proc.poll()
    except Exception:  # noqa: BLE001
        return False
    if exit_code is None:
        try:
            exit_code = proc.wait(timeout=MONITOR_EXIT_GRACE_SECONDS)
        except (subprocess.TimeoutExpired, OSError):
            try:
                exit_code = proc.poll()
            except Exception:  # noqa: BLE001
                return False
        except Exception:  # noqa: BLE001
            return False
    if exit_code is None:
        return False
    if not isinstance(baseline, dict):
        return False
    job = baseline.get("job_cgroup")
    scope_tree = baseline.get("scope_tree")
    if not isinstance(job, dict) or not isinstance(scope_tree, dict):
        return False
    user_slice = scope_tree.get("user_slice_path")
    service = scope_tree.get("user_service_path")
    if not isinstance(user_slice, str) or not isinstance(service, str):
        return False
    try:
        job_path = str(job["path"])
        fd = int(job["fd"])
        dev = int(job["dev"])
        ino = int(job["ino"])
        cgroup_root = Path(str(job.get("cgroup_root") or baseline.get("cgroup_root")))
    except (KeyError, TypeError, ValueError) as exc:
        return False
    if not _job_path_under_user_slice(job_path, user_slice) or not _job_path_under_user_service(
        job_path, service
    ):
        return False
    baseline_root = baseline.get("cgroup_root")
    if baseline_root is not None:
        try:
            if Path(str(baseline_root)).resolve() != cgroup_root.resolve():
                return False
        except OSError:
            return False
    owned = OwnedScopeCgroup(
        scope_unit=str(job.get("name", Path(job_path).name)),
        path=job_path,
        cgroup_root=cgroup_root,
        fd=fd,
        dev=dev,
        ino=ino,
    )
    try:
        return _owned_cgroup_path_state(owned) == "gone"
    except OSError:
        return False


def monitor_job_process(
    proc: Any,
    scope_unit: str,
    baseline: dict[str, Any],
    reserve_bytes: int,
    *,
    interval: float = MONITOR_INTERVAL_SECONDS,
    unsafe_samples: int = MONITOR_UNSAFE_SAMPLES,
    sample_fn: Callable[[dict[str, Any]], dict[str, Any]] = collect_monitor_sample,
) -> dict[str, Any]:
    """Continuously sample while the owned job runs; stop on sustained/unsafe PSI.

    Missing observability during the job fails closed immediately. Bounded
    diagnostics retain only aggregate extrema and the most recent events.
    """
    events: deque[dict[str, Any]] = deque(maxlen=MONITOR_MAX_EVENTS)
    stats: dict[str, Any] = {
        "min_host_mem_available_bytes": None,
        "min_host_swap_free_bytes": None,
        "max_caller_growth_bytes": None,
        "max_host_swap_growth_bytes": None,
        "max_outside_job_current_bytes": None,
        "max_outside_job_growth_bytes": None,
        "max_escaped_scope_cgroup_count": None,
        "max_new_sibling_cgroup_count": None,
        "max_job_memory_race_bytes": None,
        "max_host_psi_some_avg10": None,
        "max_cgroup_psi_some_avg10": None,
        "max_job_psi_some_avg10": None,
        "max_psi_fast_delta_pct": None,
        "max_unsafe_streak": 0,
    }
    sample_count = 0
    unsafe_streak = 0
    stop_reason: str | None = None
    first_unsafe: dict[str, Any] | None = None
    threshold = max(1, unsafe_samples)
    previous_sample: dict[str, Any] | None = None
    while proc.poll() is None:
        sample_count += 1
        try:
            sample = sample_fn(baseline)
            evaluation = evaluate_monitor_sample(
                baseline, sample, reserve_bytes, previous_sample=previous_sample
            )
        except (HeavyJobError, OSError, ValueError, KeyError, TypeError) as exc:
            if _verified_normal_teardown(exc, proc, baseline):
                break
            reason = f"observability_lost:{type(exc).__name__}:{str(exc)[:160]}"
            event = _monitor_event(None, [reason], unsafe_streak)
            event["sample_index"] = sample_count
            events.append(event)
            if first_unsafe is None:
                first_unsafe = dict(event)
            stop_reason = "observability_lost"
            break
        metrics = _monitor_metrics(baseline, sample)
        metrics["max_psi_fast_delta_pct"] = float(evaluation.get("max_fast_delta_pct", 0.0))
        metrics["outside_job_current_bytes"] = evaluation.get("outside_job_current_bytes", 0)
        metrics["outside_job_growth_bytes"] = evaluation.get("outside_job_growth_bytes", 0)
        metrics["escaped_scope_cgroup_count"] = evaluation.get(
            "escaped_scope_cgroup_count", 0
        )
        metrics["new_sibling_cgroup_count"] = evaluation.get(
            "new_sibling_cgroup_count", 0
        )
        metrics["job_memory_race_bytes"] = evaluation.get("job_memory_race_bytes", 0)
        for stat_key, metric_key in (
            ("min_host_mem_available_bytes", "host_mem_available_bytes"),
            ("min_host_swap_free_bytes", "host_swap_free_bytes"),
            ("max_caller_growth_bytes", "caller_growth_bytes"),
            ("max_host_swap_growth_bytes", "host_swap_growth_bytes"),
            ("max_outside_job_current_bytes", "outside_job_current_bytes"),
            ("max_outside_job_growth_bytes", "outside_job_growth_bytes"),
            ("max_escaped_scope_cgroup_count", "escaped_scope_cgroup_count"),
            ("max_new_sibling_cgroup_count", "new_sibling_cgroup_count"),
            ("max_job_memory_race_bytes", "job_memory_race_bytes"),
            ("max_host_psi_some_avg10", "host_psi_some_avg10"),
            ("max_cgroup_psi_some_avg10", "max_cgroup_psi_some_avg10"),
            ("max_job_psi_some_avg10", "job_psi_some_avg10"),
            ("max_psi_fast_delta_pct", "max_psi_fast_delta_pct"),
        ):
            value = metrics[metric_key]
            existing = stats[stat_key]
            if existing is None:
                stats[stat_key] = value
            elif stat_key.startswith("min_"):
                stats[stat_key] = min(existing, value)
            else:
                stats[stat_key] = max(existing, value)
        if evaluation["unsafe"]:
            unsafe_streak += 1
            stats["max_unsafe_streak"] = max(stats["max_unsafe_streak"], unsafe_streak)
            event = _monitor_event(
                sample, evaluation["reasons"], unsafe_streak, evaluation
            )
            event["sample_index"] = sample_count
            if first_unsafe is None:
                first_unsafe = dict(event)
            events.append(event)
            if evaluation.get("escape_detected"):
                stop_reason = "escaped_scope_detected"
                break
            if evaluation.get("immediate"):
                stop_reason = "fast_stall_delta"
                break
            if unsafe_streak >= threshold:
                stop_reason = "sustained_unsafe_conditions"
                break
        else:
            unsafe_streak = 0
        previous_sample = sample
        if proc.poll() is not None:
            break
        try:
            proc.wait(timeout=max(0.0, interval))
        except subprocess.TimeoutExpired:
            continue
    return {
        "stopped": stop_reason is not None,
        "stop_reason": stop_reason,
        "sample_count": sample_count,
        "unsafe_streak": unsafe_streak,
        "first_unsafe": first_unsafe,
        "events": list(events),
        "stats": stats,
        "process_exit_code": proc.poll(),
    }


def format_monitor_diagnostics(
    baseline: dict[str, Any],
    scope_unit: str,
    reserve_bytes: int,
    result: dict[str, Any],
    stop_result: dict[str, Any] | None = None,
) -> str:
    scope_boundary = baseline.get("scope_boundary")
    unbounded_limits: list[str] = []
    if isinstance(scope_boundary, dict) and isinstance(
        scope_boundary.get("unbounded_ancestor_limits"), list
    ):
        unbounded_limits = [str(item)[:96] for item in scope_boundary["unbounded_ancestor_limits"][:8]]
    payload: dict[str, Any] = {
        "schema": 1,
        "type": "heavy_job_monitor",
        "caller_cgroup": baseline.get("caller_cgroup"),
        "scope_unit": scope_unit,
        "reserve_bytes": reserve_bytes,
        "stopped": result.get("stopped"),
        "stop_reason": result.get("stop_reason"),
        "sample_count": result.get("sample_count"),
        "unsafe_streak": result.get("unsafe_streak"),
        "first_unsafe": result.get("first_unsafe"),
        "stats": result.get("stats", {}),
        "events": list(result.get("events", []))[-MONITOR_MAX_EVENTS:],
        "scope_boundary": {
            "owned_scope_memory_max_bytes": SCOPE_MEMORY_MAX_BYTES,
            "outside_job_growth_limit_bytes": OUTSIDE_JOB_GROWTH_LIMIT_BYTES,
            "outside_job_hard_capped": False,
            "outside_scope_hard_capped": bool(
                isinstance(scope_boundary, dict)
                and scope_boundary.get("outside_scope_hard_capped")
            ),
            "outside_job_accounting": (
                "caller_uid_slice_memory_current_minus_pinned_job_cgroup_memory_current"
            ),
            "outside_job_scope_path": (
                scope_boundary.get("outside_job_scope_path")
                if isinstance(scope_boundary, dict)
                else None
            ),
            "finite_ancestor_cap_observed": bool(
                isinstance(scope_boundary, dict)
                and scope_boundary.get("finite_ancestor_cap_observed")
            ),
            "baseline_descendant_cgroup_count": (
                int(scope_boundary.get("baseline_descendant_cgroup_count", 0))
                if isinstance(scope_boundary, dict)
                else 0
            ),
            "unbounded_ancestor_limits": unbounded_limits,
            "escaped_scope_policy": (
                "proven_job_link_only; stop owned job only; caller/systemd user manager owns escaped units"
            ),
            "new_sibling_policy": (
                "observe_only; unrelated sibling cgroups are not attributed as job escape"
            ),
        },
        "thresholds": {
            "caller_session_growth_bytes": CALLER_SESSION_GROWTH_LIMIT_BYTES,
            "user_slice_growth_bytes": USER_SLICE_GROWTH_LIMIT_BYTES,
            "outside_job_growth_bytes": OUTSIDE_JOB_GROWTH_LIMIT_BYTES,
            "min_host_swap_free_bytes": MIN_HOST_SWAP_FREE_BYTES,
            "max_host_swap_growth_bytes": MAX_HOST_SWAP_GROWTH_BYTES,
            "psi_avg10_percent": PSI_AVG10_LIMIT_PERCENT,
            "psi_avg60_percent": PSI_AVG60_LIMIT_PERCENT,
            "psi_avg300_percent": PSI_AVG300_LIMIT_PERCENT,
            "psi_full_avg10_percent": PSI_FULL_AVG10_LIMIT_PERCENT,
            "psi_full_avg60_percent": PSI_FULL_AVG60_LIMIT_PERCENT,
            "psi_full_avg300_percent": PSI_FULL_AVG300_LIMIT_PERCENT,
            "psi_fast_stall_delta_percent": PSI_FAST_STALL_DELTA_PERCENT,
            "psi_fast_stall_min_delta_us": PSI_FAST_STALL_MIN_DELTA_US,
            "psi_caller_chain_sum_avg10_percent": PSI_CALLER_CHAIN_SUM_AVG10_PERCENT,
            "unsafe_samples": MONITOR_UNSAFE_SAMPLES,
        },
    }
    if stop_result is not None:
        payload["stop_actions"] = stop_result.get("actions", [])[:MONITOR_MAX_REASONS]
    text = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    while len(text) > MONITOR_DIAGNOSTICS_MAX_BYTES and payload["events"]:
        payload["events"] = payload["events"][1:]
        payload["diagnostics_truncated"] = True
        text = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    if len(text) > MONITOR_DIAGNOSTICS_MAX_BYTES:
        payload = {
            "schema": 1,
            "type": "heavy_job_monitor",
            "caller_cgroup": payload.get("caller_cgroup"),
            "scope_unit": payload.get("scope_unit"),
            "stopped": payload.get("stopped"),
            "stop_reason": payload.get("stop_reason"),
            "diagnostics_truncated": True,
        }
        if isinstance(result.get("first_unsafe"), dict):
            payload["first_unsafe"] = result["first_unsafe"]
        text = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        if len(text) > MONITOR_DIAGNOSTICS_MAX_BYTES:
            payload.pop("first_unsafe", None)
            text = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return text


def _validate_owned_scope_name(scope_unit: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*\.scope", scope_unit or ""):
        raise HeavyJobError(f"refusing to signal non-scope unit {scope_unit!r}")
    return scope_unit


@dataclasses.dataclass
class OwnedScopeCgroup:
    scope_unit: str
    path: str
    cgroup_root: Path
    fd: int
    dev: int
    ino: int


def _scan_cgroup_tree(
    base: Path, root: Path, scope_unit: str, max_dirs: int
) -> tuple[list[str], bool]:
    root_resolved, base_resolved = _validate_cgroup_base_within_root(
        base, root, ScopeUnavailableError, label="cgroup scan base"
    )
    matches: list[str] = []
    stack: list[tuple[Path, int]] = [(base_resolved, 0)]
    seen = 0
    while stack:
        directory, depth = stack.pop()
        if depth > MONITOR_SCOPE_TREE_MAX_DEPTH:
            return matches, True
        try:
            with os.scandir(directory) as iterator:
                for entry in iterator:
                    try:
                        if not entry.is_dir(follow_symlinks=False):
                            continue
                    except OSError:
                        continue
                    seen += 1
                    if seen > max_dirs:
                        return matches, True
                    entry_path = Path(entry.path)
                    if entry.name == scope_unit:
                        try:
                            matches.append(entry_path.relative_to(root_resolved).as_posix())
                        except ValueError:
                            continue
                    else:
                        stack.append((entry_path, depth + 1))
        except OSError:
            continue
    return matches, False


def find_scope_cgroup_rel(
    cgroup_root: Path, scope_unit: str, *, max_dirs: int = 4096
) -> str | None:
    root_arg = Path(cgroup_root)
    if root_arg.is_symlink():
        raise ScopeUnavailableError(f"cgroup root symlink refused: {root_arg}")
    root = root_arg.resolve()
    if not root.is_dir():
        raise ScopeUnavailableError(f"cgroup root missing: {root}")
    _validate_cgroup_base_within_root(
        root, root, ScopeUnavailableError, label="cgroup root"
    )
    found: list[str] = []
    bases = []
    user_slice = root / "user.slice"
    if os.path.lexists(user_slice):
        bases.append(user_slice)
    bases.append(root)
    for base in bases:
        matches, exceeded = _scan_cgroup_tree(base, root, scope_unit, max_dirs)
        for match in matches:
            if match not in found:
                found.append(match)
        if exceeded and not found:
            raise ScopeUnavailableError(
                f"cgroup scan bound ({max_dirs}) exceeded locating owned scope {scope_unit}"
            )
        if found:
            break
    if len(found) > 1:
        raise ScopeUnavailableError(
            f"multiple cgroups match owned scope {scope_unit}: {sorted(found)}; refusing ambiguous ownership"
        )
    return found[0] if found else None


def _owned_cgroup_path_state(owned: OwnedScopeCgroup) -> str:
    """Classify pinned owned cgroup: present/gone/replaced/fd_mismatch/unavailable."""
    if not isinstance(owned.fd, int) or owned.fd < 1:
        return "unavailable"
    try:
        fd_stat = os.fstat(owned.fd)
    except OSError:
        return "unavailable"
    if not stat.S_ISDIR(fd_stat.st_mode):
        return "unavailable"
    stored_id = (owned.dev, owned.ino)
    if (fd_stat.st_dev, fd_stat.st_ino) != stored_id:
        return "fd_mismatch"
    root = Path(owned.cgroup_root)
    try:
        root_stat = os.stat(root, follow_symlinks=False)
        parent_stat = os.stat((root / owned.path).parent, follow_symlinks=False)
    except OSError:
        return "unavailable"
    if not stat.S_ISDIR(root_stat.st_mode) or not stat.S_ISDIR(parent_stat.st_mode):
        return "unavailable"
    abs_path = root / owned.path
    try:
        path_stat = os.stat(abs_path, follow_symlinks=False)
    except FileNotFoundError:
        return "gone"
    except OSError as exc:
        if exc.errno in (errno.ENOENT, errno.ENOTDIR):
            return "gone"
        return "unavailable"
    if not stat.S_ISDIR(path_stat.st_mode):
        return "unavailable"
    if (path_stat.st_dev, path_stat.st_ino) != stored_id:
        return "replaced"
    return "present"


def _owned_path_matches(owned: OwnedScopeCgroup) -> bool:
    return _owned_cgroup_path_state(owned) == "present"


def close_owned_scope_cgroup(owned: OwnedScopeCgroup | None) -> None:
    if owned is None:
        return
    try:
        os.close(owned.fd)
    except OSError:
        pass
    owned.fd = -1


def pin_owned_scope_cgroup(
    scope_unit: str,
    *,
    cgroup_root: Path = Path("/sys/fs/cgroup"),
    timeout: float = MONITOR_OWNED_CGROUP_TIMEOUT_SECONDS,
    finder: Callable[[Path, str], str | None] | None = None,
) -> OwnedScopeCgroup:
    """Pin the owned job cgroup directory fd before any monitoring/stop action.

    All later reads/signals use this fd and its inode identity, never a reused name.
    """
    scope_unit = _validate_owned_scope_name(scope_unit)
    root_arg = Path(cgroup_root)
    if root_arg.is_symlink():
        raise ScopeUnavailableError(f"cgroup root symlink refused: {root_arg}")
    root = root_arg.resolve()
    deadline = time.monotonic() + max(0.0, timeout)
    while True:
        rel = finder(root, scope_unit) if finder is not None else find_scope_cgroup_rel(root, scope_unit)
        if rel:
            abs_path = root / rel
            try:
                fd = os.open(
                    abs_path,
                    os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
                )
            except OSError:
                fd = None
            if fd is not None:
                try:
                    fd_stat = os.fstat(fd)
                    path_stat = os.stat(abs_path, follow_symlinks=False)
                    if (fd_stat.st_dev, fd_stat.st_ino) != (
                        path_stat.st_dev,
                        path_stat.st_ino,
                    ):
                        os.close(fd)
                        fd = None
                    else:
                        return OwnedScopeCgroup(
                            scope_unit=scope_unit,
                            path=rel,
                            cgroup_root=root,
                            fd=fd,
                            dev=fd_stat.st_dev,
                            ino=fd_stat.st_ino,
                        )
                except MonitorObservabilityError:
                    if fd is not None:
                        try:
                            os.close(fd)
                        except OSError:
                            pass
                    raise
                except OSError:
                    if fd is not None:
                        try:
                            os.close(fd)
                        except OSError:
                            pass
        if time.monotonic() >= deadline:
            raise ScopeUnavailableError(
                f"cannot locate/pin owned transient scope cgroup for {scope_unit} within {timeout:.1f}s"
            )
        time.sleep(0.02)


def _try_read_dirfd_file(dir_fd: int, name: str, what: str, *, limit: int = 262144) -> str | None:
    try:
        file_fd = os.open(
            name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=dir_fd
        )
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise MonitorObservabilityError(f"cannot open {what}: {exc}") from exc
    try:
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(file_fd, min(8192, limit - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > limit:
                raise MonitorObservabilityError(f"{what} exceeds bounded read limit")
            chunks.append(chunk)
        return b"".join(chunks).decode("utf-8").strip()
    except (OSError, UnicodeDecodeError) as exc:
        raise MonitorObservabilityError(f"cannot read {what}: {exc}") from exc
    finally:
        try:
            os.close(file_fd)
        except OSError:
            pass


def _collect_owned_pids(
    owned: OwnedScopeCgroup,
    *,
    max_dirs: int = OWNED_PID_SCAN_MAX_DIRS,
    max_entries: int = OWNED_PID_SCAN_MAX_ENTRIES,
    max_depth: int = OWNED_PID_SCAN_MAX_DEPTH,
) -> list[int]:
    """Enumerate processes through the pinned owned cgroup fd with bounded traversal."""
    pids: set[int] = set()
    seen_dirs = 0
    seen_entries = 0

    def walk(dir_fd: int, rel_path: str, depth: int) -> None:
        nonlocal seen_dirs, seen_entries
        if depth > max_depth:
            raise MonitorObservabilityError(
                f"pinned owned cgroup PID scan exceeded depth bound {max_depth} at {rel_path}"
            )
        raw = _try_read_dirfd_file(
            dir_fd, "cgroup.procs", f"pinned cgroup.procs at {rel_path}"
        )
        if raw is None:
            if depth == 0:
                state = _owned_cgroup_path_state(owned)
                if state == "gone":
                    raise OwnedCgroupDisappearedError(
                        f"pinned owned cgroup disappeared during PID scan at {rel_path}"
                    )
                raise MonitorObservabilityError(
                    f"pinned owned cgroup missing cgroup.procs at {rel_path} "
                    f"(state={state})"
                )
            return
        for line in raw.splitlines():
            token = line.strip()
            if not token:
                continue
            try:
                pid = int(token)
            except ValueError as exc:
                raise MonitorObservabilityError(
                    f"unparseable pid {token!r} in pinned cgroup.procs at {rel_path}"
                ) from exc
            if pid <= 0:
                raise MonitorObservabilityError(
                    f"negative pid {pid!r} in pinned cgroup.procs at {rel_path}"
                )
            pids.add(pid)
        subdirs: list[str] = []
        try:
            with os.scandir(dir_fd) as iterator:
                for entry in iterator:
                    seen_entries += 1
                    if seen_entries > max_entries:
                        raise MonitorObservabilityError(
                            f"pinned owned cgroup PID scan exceeded entry bound {max_entries} "
                            f"at {rel_path}"
                        )
                    try:
                        if not entry.is_dir(follow_symlinks=False):
                            continue
                    except OSError as exc:
                        raise MonitorObservabilityError(
                            f"cannot inspect pinned cgroup entry at {rel_path}: {exc}"
                        ) from exc
                    if entry.name in {".", ".."}:
                        continue
                    subdirs.append(entry.name)
                    seen_dirs += 1
                    if seen_dirs > max_dirs:
                        raise MonitorObservabilityError(
                            f"pinned owned cgroup PID scan exceeded directory bound {max_dirs}"
                        )
        except OSError as exc:
            raise MonitorObservabilityError(
                f"cannot list pinned cgroup directory {rel_path}: {exc}"
            ) from exc
        if depth >= max_depth and subdirs:
            raise MonitorObservabilityError(
                f"pinned owned cgroup PID scan exceeded depth bound {max_depth} at {rel_path}"
            )
        for name in subdirs:
            try:
                sub_fd = os.open(
                    name,
                    os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
                    dir_fd=dir_fd,
                )
            except FileNotFoundError:
                continue
            except OSError as exc:
                raise MonitorObservabilityError(
                    f"cannot open pinned cgroup subdir {rel_path}/{name}: {exc}"
                ) from exc
            try:
                walk(sub_fd, f"{rel_path}/{name}", depth + 1)
            finally:
                try:
                    os.close(sub_fd)
                except OSError:
                    pass

    state = _owned_cgroup_path_state(owned)
    if state == "gone":
        raise OwnedCgroupDisappearedError(
            "pinned owned cgroup disappeared during PID scan"
        )
    if state != "present":
        raise MonitorObservabilityError(
            "pinned owned cgroup identity changed during PID scan "
            f"(state={state})"
        )
    walk(owned.fd, owned.path, 0)
    post_state = _owned_cgroup_path_state(owned)
    if post_state == "gone":
        raise OwnedCgroupDisappearedError(
            "pinned owned cgroup disappeared during PID scan"
        )
    if post_state != "present":
        raise MonitorObservabilityError(
            "pinned owned cgroup identity changed during PID scan "
            f"(state={post_state})"
        )
    return sorted(pids)


def _proc_starttime(pid: int, proc_root: Path) -> int:
    text = (proc_root / str(pid) / "stat").read_text(encoding="utf-8")
    end = text.rfind(")")
    if end < 0:
        raise OSError(f"malformed stat for pid {pid}")
    rest = text[end + 1 :].strip().split()
    if len(rest) <= 19:
        raise OSError(f"short stat for pid {pid}")
    return int(rest[19])


def _proc_cgroup_rel(pid: int, proc_root: Path) -> str:
    text = (proc_root / str(pid) / "cgroup").read_text(encoding="utf-8")
    for line in text.splitlines():
        if line.startswith("0::"):
            rel = line[3:].strip()
            if not rel.startswith("/"):
                raise OSError(f"invalid cgroup path for pid {pid}: {rel!r}")
            return rel.lstrip("/")
    raise OSError(f"pid {pid} has no cgroup v2 membership")


def _validated_owned_pidfds(
    owned: OwnedScopeCgroup, proc_root: Path, actions: list[str]
) -> tuple[list[tuple[int, int, int]], bool]:
    """Return (pid, starttime, pidfd) only for processes proven in pinned owned cgroup."""
    if not _owned_path_matches(owned):
        actions.append("owned_identity_replaced_or_gone:refused_signal")
        return [], False
    try:
        pids = _collect_owned_pids(owned)
    except MonitorObservabilityError as exc:
        actions.append(f"pinned_cgroup_read_failed:{type(exc).__name__}")
        return [], False
    validated: list[tuple[int, int, int]] = []
    for pid in pids:
        try:
            before_start = _proc_starttime(pid, proc_root)
            before_cgroup = _proc_cgroup_rel(pid, proc_root)
        except (OSError, ValueError):
            continue
        if before_cgroup != owned.path:
            actions.append(f"pid_not_in_owned_cgroup:{pid}")
            continue
        if not _owned_path_matches(owned):
            actions.append("owned_identity_replaced_or_gone:refused_signal")
            return [item for item in validated], False
        try:
            pidfd = os.pidfd_open(pid)
        except OSError:
            continue
        try:
            after_start = _proc_starttime(pid, proc_root)
            after_cgroup = _proc_cgroup_rel(pid, proc_root)
        except (OSError, ValueError):
            try:
                os.close(pidfd)
            except OSError:
                pass
            continue
        if (
            after_start != before_start
            or after_cgroup != owned.path
            or not _owned_path_matches(owned)
        ):
            try:
                os.close(pidfd)
            except OSError:
                pass
            actions.append(f"pid_identity_changed:refused:{pid}")
            continue
        validated.append((pid, before_start, pidfd))
    if pids and not validated:
        actions.append("no_validated_owned_pidfds:refused_signal")
        return [], False
    return validated, True


def _pidfd_signal(pidfd: int, sig: int) -> bool:
    sender = getattr(signal, "pidfd_send_signal", None)
    if sender is None:
        raise HeavyJobError("pidfd_send_signal unavailable; refusing unsafe stop")
    try:
        sender(pidfd, sig)
        return True
    except ProcessLookupError:
        return False


def stop_owned_scope(
    scope_unit: str,
    proc: Any,
    *,
    owned_cgroup: OwnedScopeCgroup | None = None,
    grace_seconds: float = MONITOR_STOP_GRACE_SECONDS,
    proc_root: Path = Path("/proc"),
) -> dict[str, Any]:
    """Gracefully stop only the pinned owned cgroup via validated pidfds.

    Never kills by unit name, PID/PGID, or process group. If the pinned path
    identity changed (unit-name reuse/deletion) or cannot be verified, refuse
    without signaling anything.
    """
    scope_unit = _validate_owned_scope_name(scope_unit)
    actions: list[str] = []
    if owned_cgroup is None or owned_cgroup.scope_unit != scope_unit:
        actions.append("missing_matching_pinned_owned_cgroup:refused_signal")
        return {
            "actions": actions,
            "scope_unit": scope_unit,
            "refused": True,
            "identity_verified": False,
            "signaled": [],
        }
    if not _owned_path_matches(owned_cgroup):
        actions.append("owned_identity_replaced_or_gone:refused_signal")
        return {
            "actions": actions,
            "scope_unit": scope_unit,
            "refused": True,
            "identity_verified": False,
            "signaled": [],
        }
    signaled: list[dict[str, Any]] = []

    def send_to_validated(sig: int, phase: str) -> tuple[list[int], bool]:
        try:
            fds, identity_ok = _validated_owned_pidfds(owned_cgroup, proc_root, actions)
        except MonitorObservabilityError as exc:
            actions.append(f"{phase}:observability_error:{type(exc).__name__}")
            return [], False
        if not identity_ok:
            return [], False
        sent: list[int] = []
        for pid, starttime, pidfd in fds:
            try:
                delivered = _pidfd_signal(pidfd, sig)
            except (HeavyJobError, OSError) as exc:
                actions.append(f"{phase}:pidfd_signal_error:{type(exc).__name__}")
                delivered = False
            finally:
                try:
                    os.close(pidfd)
                except OSError:
                    pass
            if delivered:
                sent.append(pid)
                signaled.append(
                    {"pid": pid, "starttime": starttime, "signal": int(sig)}
                )
                actions.append(f"{phase}:pidfd_sig{int(sig)}:pid={pid}:ok")
            else:
                actions.append(f"{phase}:pidfd_sig{int(sig)}:pid={pid}:gone")
        return sent, True

    _, identity_ok = send_to_validated(signal.SIGTERM, "term")
    if not identity_ok:
        return {
            "actions": actions,
            "scope_unit": scope_unit,
            "refused": True,
            "identity_verified": False,
            "signaled": signaled,
        }
    deadline = time.monotonic() + max(0.0, grace_seconds)
    scan_error_reported = False
    stop_refused = False
    while True:
        if not _owned_path_matches(owned_cgroup):
            actions.append("owned_identity_replaced_or_gone:refused_after_term")
            return {
                "actions": actions,
                "scope_unit": scope_unit,
                "refused": True,
                "identity_verified": False,
                "signaled": signaled,
            }
        try:
            remaining: list[int] | None = _collect_owned_pids(owned_cgroup)
        except MonitorObservabilityError as exc:
            remaining = None
            if not scan_error_reported:
                actions.append(f"post_term_pid_scan_error:{type(exc).__name__}")
                scan_error_reported = True
        if remaining is not None and not remaining:
            break
        if time.monotonic() >= deadline:
            break
        time.sleep(0.05)
    if _owned_path_matches(owned_cgroup):
        try:
            remaining = _collect_owned_pids(owned_cgroup)
        except MonitorObservabilityError as exc:
            remaining = None
            actions.append(f"final_pid_scan_error:{type(exc).__name__}")
        if remaining is None or remaining:
            kill_sent, kill_ok = send_to_validated(signal.SIGKILL, "kill")
            if not kill_ok or (remaining and not kill_sent):
                actions.append("post_term_pid_scan_failed:refused_unverified_kill")
                stop_refused = True
    if proc.poll() is None:
        try:
            proc.wait(timeout=5)
        except (subprocess.TimeoutExpired, OSError):
            pass
    return {
        "actions": actions,
        "scope_unit": scope_unit,
        "refused": stop_refused,
        "identity_verified": not stop_refused,
        "signaled": signaled,
    }


def verify_child_limits(
    expected_scope: str,
    *,
    cgroup_root: Path = Path("/sys/fs/cgroup"),
    self_cgroup_path: Path = Path("/proc/self/cgroup"),
) -> dict[str, Any]:
    """Verify kernel-visible scope limits inside the actual child before heavy work."""
    expected = expected_scope if expected_scope.endswith(".scope") else f"{expected_scope}.scope"
    rel = _proc_self_cgroup_v2(self_cgroup_path)
    try:
        canonical_rel = _canonical_cgroup_rel(rel, "child cgroup path")
    except ScopeHandshakeError as exc:
        raise ChildLimitError(
            f"malformed child cgroup path {rel!r}: {exc}; refusing heavy work"
        ) from exc
    basename = Path(canonical_rel).name
    if basename != expected:
        raise ChildLimitError(
            f"child is not in the expected transient scope: cgroup={rel} expected basename={expected}; "
            "refusing heavy work"
        )
    directory = cgroup_root / canonical_rel
    if not directory.is_dir():
        raise ChildLimitError(f"child cgroup directory missing: {directory}")
    expected_limits = {
        "memory.max": str(SCOPE_MEMORY_MAX_BYTES),
        "memory.high": str(SCOPE_MEMORY_HIGH_BYTES),
        "memory.swap.max": "0",
        "pids.max": str(SCOPE_TASKS_MAX),
    }
    observed: dict[str, str] = {}
    for field, expected_value in expected_limits.items():
        fp = directory / field
        if not fp.is_file():
            raise ChildLimitError(f"child cgroup file missing: {fp}; refusing heavy work")
        actual = _read_text(fp, f"child {field}")
        observed[field] = actual
        if actual != expected_value:
            raise ChildLimitError(
                f"child cgroup limit mismatch for {field}: observed {actual!r}, expected {expected_value!r}; "
                "refusing heavy work"
            )
    return {
        "cgroup": rel,
        "scope": expected,
        "limits": observed,
        "memory_current": _read_text(directory / "memory.current", "child memory.current")
        if (directory / "memory.current").is_file()
        else None,
    }


def _write_lock_metadata(fd: int, metadata: dict[str, Any]) -> None:
    try:
        data = (json.dumps(metadata, sort_keys=True) + "\n").encode("utf-8")
        os.ftruncate(fd, 0)
        os.lseek(fd, 0, os.SEEK_SET)
        os.write(fd, data)
        os.fsync(fd)
    except OSError:
        pass


def _prepare_lock_path(lock_path: Path) -> Path:
    repo_root = Path(__file__).resolve().parents[2].resolve()
    bloodos = repo_root / ".bloodos"
    if bloodos.is_symlink():
        raise HeavyJobError(f"checkout .bloodos must not be a symlink: {bloodos}")
    if bloodos.exists():
        resolved_bloodos = bloodos.resolve()
        if repo_root not in resolved_bloodos.parents:
            raise HeavyJobError(f"checkout .bloodos escapes repository: {bloodos}")
        bloodos = resolved_bloodos
    allowed = bloodos / "tmp"
    if allowed.is_symlink():
        raise HeavyJobError(f"checkout .bloodos/tmp must not be a symlink: {allowed}")
    allowed = allowed.resolve(strict=False)
    raw = Path(lock_path)
    if str(raw).startswith("~"):
        raise HeavyJobError(f"heavy job lock path must not use ~ expansion: {lock_path}")
    resolved = raw.resolve(strict=False)
    if resolved == allowed or allowed not in resolved.parents:
        raise HeavyJobError(f"heavy job lock must be inside checkout .bloodos/tmp: {resolved}")
    current = allowed
    for part in resolved.relative_to(allowed).parts:
        current = current / part
        if current.is_symlink():
            raise HeavyJobError(f"heavy job lock symlink escape rejected: {resolved}")
    return resolved


def _acquire_abstract_lock(lock_name: str | None = None) -> int:
    name = lock_name or default_abstract_lock_name()
    if name != default_abstract_lock_name():
        raise HeavyJobError(
            f"abstract heavy job lock name must match fixed UID lock {default_abstract_lock_name()!r}: {name!r}"
        )
    address = "\0" + name
    if len(address.encode("utf-8")) > 107:
        raise HeavyJobError("abstract heavy job lock name too long")
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.bind(address)
    except OSError as exc:
        sock.close()
        if exc.errno == errno.EADDRINUSE:
            raise LockBusyError(
                f"heavy job lock busy: abstract user-wide lock {name} is held by another "
                "heavy build/test job; refusing to run concurrently"
            ) from exc
        raise HeavyJobError(f"cannot acquire abstract heavy job lock {name}: {exc}") from exc
    return sock.detach()


def _open_locked_fd(lock_path: Path | None, metadata: dict[str, Any]) -> int:
    if lock_path is None:
        return _acquire_abstract_lock()
    lock_path = _prepare_lock_path(lock_path)
    try:
        lock_path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise HeavyJobError(f"cannot create heavy job lock dir for {lock_path}: {exc}") from exc
    if lock_path.parent.is_symlink():
        raise HeavyJobError(f"heavy job lock parent symlink escape rejected: {lock_path}")
    try:
        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    except OSError as exc:
        raise HeavyJobError(f"cannot open heavy job lock {lock_path}: {exc}") from exc
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            if exc.errno in (errno.EACCES, errno.EAGAIN):
                raise LockBusyError(
                    f"heavy job lock busy: {lock_path} is held by another heavy build/test job; "
                    "refusing to run concurrently"
                ) from exc
            raise HeavyJobError(f"cannot acquire heavy job lock {lock_path}: {exc}") from exc
        _write_lock_metadata(fd, metadata)
        return fd
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


@contextlib.contextmanager
def exclusive_job_lock(lock_path: Path | None, metadata: dict[str, Any]) -> Iterator[Path | None]:
    resolved = None if lock_path is None else _prepare_lock_path(lock_path)
    fd = _open_locked_fd(resolved, metadata)
    try:
        yield resolved
    finally:
        if resolved is not None:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        try:
            os.close(fd)
        except OSError:
            pass


def acquire_child_held_lock(lock_path: Path | None, metadata: dict[str, Any]) -> Path | None:
    """Acquire the lock in the scope child and keep the inheritable fd open across exec."""
    resolved = None if lock_path is None else _prepare_lock_path(lock_path)
    fd = _open_locked_fd(resolved, metadata)
    try:
        os.set_inheritable(fd, True)
    except OSError as exc:
        try:
            os.close(fd)
        except OSError:
            pass
        raise HeavyJobError(f"cannot make heavy job lock inheritable: {exc}") from exc
    # Keep a module reference so linters/lifetimes do not obscure that fd stays open.
    _HELD_LOCK_FDS.append(fd)
    return resolved


_HELD_LOCK_FDS: list[int] = []

def check_systemd_user_scope() -> str:
    systemd_run = shutil.which("systemd-run")
    if not systemd_run:
        raise ScopeUnavailableError(
            "systemd-run not found on PATH; transient user scope unavailable; refusing heavy job"
        )
    systemctl = shutil.which("systemctl")
    if not systemctl:
        raise ScopeUnavailableError(
            "systemctl not found on PATH; cannot verify user systemd manager; refusing heavy job"
        )
    try:
        probe = subprocess.run(
            [systemctl, "--user", "show-environment"],
            capture_output=True,
            text=True,
            timeout=8,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ScopeUnavailableError(
            f"cannot verify systemd user manager: {type(exc).__name__}: {exc}; refusing heavy job"
        ) from exc
    if probe.returncode != 0:
        detail = (probe.stderr or probe.stdout).strip()
        raise ScopeUnavailableError(
            f"systemd user manager unavailable (systemctl --user show-environment rc={probe.returncode}): "
            f"{detail}; refusing heavy job"
        )
    return systemd_run


def check_fixed_scope_inactive(scope_unit: str) -> None:
    systemctl = shutil.which("systemctl")
    if not systemctl:
        raise ScopeUnavailableError(
            "systemctl not found on PATH; cannot verify fixed per-user scope; refusing heavy job"
        )
    try:
        probe = subprocess.run(
            [systemctl, "--user", "is-active", scope_unit],
            capture_output=True,
            text=True,
            timeout=8,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ScopeUnavailableError(
            f"cannot verify fixed per-user scope {scope_unit}: {type(exc).__name__}: {exc}; refusing heavy job"
        ) from exc
    state = (probe.stdout or "").strip()
    if probe.returncode == 0 or state in {"active", "activating", "deactivating", "reloading", "refreshing"}:
        raise LockBusyError(
            f"heavy job lock busy: fixed per-user transient scope {scope_unit} is already active; "
            "refusing to run concurrently"
        )
    if state in {"inactive", "failed", "unknown", ""} and probe.returncode in (0, 3, 4):
        return
    detail = (probe.stderr or probe.stdout).strip()
    raise ScopeUnavailableError(
        f"cannot verify fixed per-user scope {scope_unit} is inactive (rc={probe.returncode}): "
        f"{detail}; refusing heavy job"
    )


def strip_child_systemd_connection_env(environ: Any) -> list[str]:
    """Best-effort removal of user-systemd/D-Bus connection hints for the child command.

    The parent keeps these variables so ``systemd-run --user`` can launch the
    owned scope. Removing them before exec reduces accidental unit placement
    through inherited hints, but same-UID processes can still open the user
    manager's D-Bus socket directly; authoritative isolation needs a dedicated
    systemd unit/user/cgroup policy outside this checkout.
    """
    removed: list[str] = []
    for key in list(environ):
        if key in CHILD_STRIPPED_SYSTEMD_ENV_EXACT or key.startswith(
            CHILD_STRIPPED_SYSTEMD_ENV_PREFIXES
        ):
            removed.append(key)
            environ.pop(key, None)
    return sorted(removed)


def _canonical_cgroup_rel(value: Any, what: str) -> str:
    """Validate/normalize an absolute-or-relative cgroup path to canonical relative form."""
    if not isinstance(value, str):
        raise ScopeHandshakeError(f"{what} must be a string cgroup path; refusing heavy job")
    if not value or len(value) > 1024:
        raise ScopeHandshakeError(f"{what} is empty or too long; refusing heavy job")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in value):
        raise ScopeHandshakeError(
            f"{what} contains control/whitespace characters; refusing heavy job"
        )
    raw = value[1:] if value.startswith("/") else value
    if (
        not raw
        or raw.startswith("/")
        or raw.endswith("/")
        or "//" in raw
    ):
        raise ScopeHandshakeError(
            f"{what} is not a canonical cgroup path: {value!r}; refusing heavy job"
        )
    parts = raw.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise ScopeHandshakeError(
            f"{what} is not a canonical cgroup path: {value!r}; refusing heavy job"
        )
    return "/".join(parts)


def _close_fd_quiet(fd: int | None) -> None:
    if isinstance(fd, int) and fd >= 0:
        try:
            os.close(fd)
        except OSError:
            pass


def _observe_scope_child_exit(proc: Any | None) -> int | None:
    if proc is None:
        return None
    try:
        code = proc.poll()
    except Exception:  # noqa: BLE001 - observational only
        return None
    if code is None:
        try:
            code = proc.wait(timeout=0.2)
        except (subprocess.TimeoutExpired, OSError):
            try:
                code = proc.poll()
            except Exception:  # noqa: BLE001
                return None
        except Exception:  # noqa: BLE001
            return None
    return code if isinstance(code, int) else None


def _send_scope_handshake(
    fd: int, payload: dict[str, Any], timeout: float, what: str
) -> None:
    data = (
        json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n"
    ).encode("utf-8")
    if len(data) > HEAVY_JOB_HANDSHAKE_MAX_BYTES:
        raise ScopeHandshakeError(f"{what} exceeds handshake bound; refusing heavy job")
    deadline = time.monotonic() + max(0.0, timeout)
    remaining = max(0.0, deadline - time.monotonic())
    try:
        _, writable, _ = select.select([], [fd], [], remaining)
    except (OSError, ValueError) as exc:
        raise ScopeHandshakeError(
            f"{what} send select failed: {type(exc).__name__}: {exc}; refusing heavy job"
        ) from exc
    if not writable:
        raise ScopeHandshakeError(
            f"{what} timed out after {timeout:.1f}s; refusing heavy job"
        )
    try:
        written = os.write(fd, data)
    except OSError as exc:
        raise ScopeHandshakeError(
            f"{what} send failed: {type(exc).__name__}: {exc}; refusing heavy job"
        ) from exc
    if written != len(data):
        raise ScopeHandshakeError(
            f"{what} partial write {written}/{len(data)}; refusing heavy job"
        )


def _recv_scope_handshake(
    fd: int, timeout: float, what: str, *, proc: Any | None = None
) -> dict[str, Any]:
    deadline = time.monotonic() + max(0.0, timeout)
    buf = bytearray()
    while True:
        newline = buf.find(b"\n")
        if newline >= 0:
            if newline == 0 or len(buf) > newline + 1:
                raise ScopeHandshakeError(
                    f"{what} malformed/trailing handshake data; refusing heavy job"
                )
            line = bytes(buf[:newline])
            break
        if len(buf) > HEAVY_JOB_HANDSHAKE_MAX_BYTES:
            raise ScopeHandshakeError(
                f"{what} exceeds handshake bound {HEAVY_JOB_HANDSHAKE_MAX_BYTES}; "
                "refusing heavy job"
            )
        remaining = max(0.0, deadline - time.monotonic())
        if time.monotonic() > deadline:
            raise ScopeHandshakeError(
                f"{what} timed out after {timeout:.1f}s; refusing heavy job"
            )
        try:
            readable, _, _ = select.select([fd], [], [], remaining)
        except (OSError, ValueError) as exc:
            raise ScopeHandshakeError(
                f"{what} receive select failed: {type(exc).__name__}: {exc}; refusing heavy job"
            ) from exc
        if not readable:
            raise ScopeHandshakeError(
                f"{what} timed out after {timeout:.1f}s; refusing heavy job"
            )
        try:
            chunk = os.read(fd, min(256, HEAVY_JOB_HANDSHAKE_MAX_BYTES + 1 - len(buf)))
        except OSError as exc:
            raise ScopeHandshakeError(
                f"{what} receive failed: {type(exc).__name__}: {exc}; refusing heavy job"
            ) from exc
        if not chunk:
            if proc is not None:
                code = _observe_scope_child_exit(proc)
                detail = (
                    f" (scope child exited rc={code})"
                    if code is not None
                    else " (scope child exit status unobserved)"
                )
                raise ScopeChildExitError(
                    f"{what} peer closed before message{detail}; refusing heavy job",
                    code,
                )
            raise ScopeHandshakeError(
                f"{what} peer closed before message; refusing heavy job"
            )
        buf.extend(chunk)
        if len(buf) > HEAVY_JOB_HANDSHAKE_MAX_BYTES:
            raise ScopeHandshakeError(
                f"{what} exceeds handshake bound {HEAVY_JOB_HANDSHAKE_MAX_BYTES}; "
                "refusing heavy job"
            )
    try:
        payload = json.loads(line.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ScopeHandshakeError(
            f"{what} invalid JSON: {type(exc).__name__}: {exc}; refusing heavy job"
        ) from exc
    if not isinstance(payload, dict):
        raise ScopeHandshakeError(f"{what} payload must be an object; refusing heavy job")
    return payload


def _send_scope_ready(fd: int, nonce: str, cgroup: str, timeout: float) -> None:
    _send_scope_handshake(
        fd,
        {
            "schema": 1,
            "type": "heavy_job_scope_ready",
            "nonce": nonce,
            "cgroup": _canonical_cgroup_rel(cgroup, "scope ready cgroup"),
        },
        timeout,
        "scope ready handshake",
    )


def _await_scope_ready(
    fd: int, nonce: str, timeout: float, *, proc: Any | None = None
) -> str:
    payload = _recv_scope_handshake(fd, timeout, "scope ready handshake", proc=proc)
    if (
        payload.get("schema") != 1
        or payload.get("type") != "heavy_job_scope_ready"
        or payload.get("nonce") != nonce
    ):
        raise ScopeHandshakeError(
            "stale or invalid scope readiness token; refusing release"
        )
    return _canonical_cgroup_rel(payload.get("cgroup"), "scope readiness cgroup")


def _send_scope_release(fd: int, nonce: str, cgroup: str, timeout: float) -> None:
    _send_scope_handshake(
        fd,
        {
            "schema": 1,
            "type": "heavy_job_scope_release",
            "nonce": nonce,
            "cgroup": _canonical_cgroup_rel(cgroup, "scope release cgroup"),
        },
        timeout,
        "scope release handshake",
    )


def _await_scope_release(fd: int, nonce: str, cgroup: str, timeout: float) -> None:
    payload = _recv_scope_handshake(fd, timeout, "scope release handshake")
    if (
        payload.get("schema") != 1
        or payload.get("type") != "heavy_job_scope_release"
        or payload.get("nonce") != nonce
    ):
        raise ScopeHandshakeError(
            "stale or invalid scope release token; refusing to exec payload"
        )
    expected = _canonical_cgroup_rel(cgroup, "expected scope release cgroup")
    received = _canonical_cgroup_rel(payload.get("cgroup"), "scope release cgroup")
    if received != expected:
        raise ScopeHandshakeError(
            "stale or invalid scope release token; refusing to exec payload"
        )


def _run_inside_scope(
    scope_unit: str,
    command: list[str],
    *,
    lock_file: str | None = None,
    lock_name: str | None = None,
    ready_fd: int | None = None,
    release_fd: int | None = None,
    nonce: str | None = None,
) -> int:
    limits = verify_child_limits(scope_unit)
    if not isinstance(limits, dict):
        raise ScopeHandshakeError(
            "scope child limits result invalid; refusing heavy work"
        )
    child_cgroup = _canonical_cgroup_rel(
        limits.get("cgroup"), "scope child cgroup"
    )
    if (
        not isinstance(ready_fd, int)
        or not isinstance(release_fd, int)
        or ready_fd < 3
        or release_fd < 3
        or ready_fd == release_fd
    ):
        raise ScopeHandshakeError(
            "scope readiness handshake file descriptors missing/invalid; refusing heavy work"
        )
    if not isinstance(nonce, str) or not re.fullmatch(r"[0-9a-f]{32}", nonce):
        raise ScopeHandshakeError(
            "scope readiness handshake nonce missing/invalid; refusing heavy work"
        )
    if lock_file is not None and lock_name is not None:
        raise HeavyJobError("specify only one of --lock-file or --lock-name")
    if lock_file is None and lock_name is None:
        lock_name = default_abstract_lock_name()
    if lock_name is not None and lock_name != default_abstract_lock_name():
        raise HeavyJobError(f"unexpected abstract lock name {lock_name!r}")
    acquire_child_held_lock(
        Path(lock_file) if lock_file is not None else None,
        {
            "pid": os.getpid(),
            "role": "scope_child",
            "scope_unit": scope_unit,
            "lock_name": lock_name,
            "started_utc": _utc_now(),
            "command": command,
        },
    )
    # Keep the inherited systemd runtime connection variables only for the
    # parent's systemd-run launch; pin child HOME/TMP/cache defaults into
    # checkout .bloodos state, then drop best-effort systemd/D-Bus hints before
    # the heavy command execs and give it a private XDG_RUNTIME_DIR so tools
    # that require it work without pointing at the user manager's D-Bus socket.
    # Same-UID code can still reach /run/user/<uid>/bus directly: this is
    # defense-in-depth, not an isolation boundary.
    os.environ.update(heavy_child_env_defaults())
    mismatched_env = {
        key: (os.environ.get(key), value)
        for key, value in SERIAL_ENV.items()
        if os.environ.get(key) != value
    }
    if mismatched_env:
        raise ChildLimitError(
            f"serial build environment not verified: {mismatched_env}; refusing heavy work"
        )
    strip_child_systemd_connection_env(os.environ)
    os.environ["XDG_RUNTIME_DIR"] = str(heavy_child_runtime_dir())
    try:
        _send_scope_ready(
            ready_fd, nonce, child_cgroup, HEAVY_JOB_RELEASE_WRITE_TIMEOUT_SECONDS
        )
        _await_scope_release(
            release_fd, nonce, child_cgroup, HEAVY_JOB_RELEASE_WAIT_SECONDS
        )
    finally:
        _close_fd_quiet(ready_fd)
        _close_fd_quiet(release_fd)
    try:
        os.execvp(command[0], command)
    except OSError as exc:
        raise HeavyJobError(f"cannot execute heavy child command {command[0]!r}: {exc}") from exc
    return 127


def _verify_pinned_scope_limits(owned: OwnedScopeCgroup) -> dict[str, str]:
    if not _owned_path_matches(owned):
        raise ScopeUnavailableError(
            "pinned owned cgroup identity changed before release; refusing release"
        )
    expected = {
        "memory.max": str(SCOPE_MEMORY_MAX_BYTES),
        "memory.high": str(SCOPE_MEMORY_HIGH_BYTES),
        "memory.swap.max": "0",
        "pids.max": str(SCOPE_TASKS_MAX),
    }
    observed: dict[str, str] = {}
    for field, expected_value in expected.items():
        try:
            actual = _try_read_dirfd_file(
                owned.fd,
                field,
                f"pinned owned cgroup {field}",
                limit=4096,
            )
        except MonitorObservabilityError as exc:
            raise ScopeUnavailableError(
                f"cannot read pinned owned cgroup limit {field}: {exc}; refusing release"
            ) from exc
        if actual is None:
            raise ScopeUnavailableError(
                f"pinned owned cgroup missing {field}; refusing release"
            )
        if actual != expected_value:
            raise ScopeUnavailableError(
                f"pinned owned cgroup limit mismatch for {field}: observed {actual!r}, "
                f"expected {expected_value!r}; refusing release"
            )
        observed[field] = actual
    return observed


def _reap_unreleased_scope(proc: Any) -> int | None:
    """Reap/observe an unreleased scope without signaling unverified PIDs."""
    try:
        return proc.wait(timeout=HEAVY_JOB_ABORT_REAP_TIMEOUT_SECONDS)
    except (subprocess.TimeoutExpired, OSError):
        return None


def run_heavy_job(
    command: list[str],
    *,
    reserve_gib: float = float(MIN_RESERVE_GIB),
    lock_file: Path | None = None,
    unit_prefix: str = "bloodos-heavy",
) -> int:
    if not command:
        raise HeavyJobError("no child command specified (use -- <command> [args...])")
    if reserve_gib < MIN_RESERVE_GIB:
        raise HeavyJobError(
            f"--reserve-gib must be >= {MIN_RESERVE_GIB} GiB; refusing weaker reserve"
        )
    reserve_bytes = int(reserve_gib * 1024**3)
    lock_path = None if lock_file is None else _prepare_lock_path(lock_file)
    lock_name = None if lock_path is not None else default_abstract_lock_name()
    metadata = {
        "pid": os.getpid(),
        "started_utc": _utc_now(),
        "command": command,
        "reserve_bytes": reserve_bytes,
        "role": "runner_probe",
        "lock_name": lock_name,
        "lock_file": str(lock_path) if lock_path is not None else None,
    }
    # Probe lock/preflight/observability/user-manager in the parent, then release
    # so the scope child can acquire and hold the lock across exec and descendants.
    with exclusive_job_lock(lock_path, metadata):
        preflight_memory(reserve_bytes)
        monitor_baseline = capture_monitor_baseline()
        systemd_run = check_systemd_user_scope()
    unit_base = scope_unit_name(unit_prefix)
    expected_scope = f"{unit_base}.scope"
    check_fixed_scope_inactive(expected_scope)
    lock_args = (
        ["--lock-file", str(lock_path)]
        if lock_path is not None
        else ["--lock-name", str(lock_name)]
    )
    nonce = os.urandom(16).hex()
    ready_r = ready_w = release_r = release_w = -1
    try:
        ready_r, ready_w = os.pipe()
        release_r, release_w = os.pipe()
    except OSError as exc:
        _close_fd_quiet(ready_r)
        _close_fd_quiet(ready_w)
        _close_fd_quiet(release_r)
        _close_fd_quiet(release_w)
        raise ScopeUnavailableError(
            f"cannot create heavy-job readiness pipes: {type(exc).__name__}: {exc}; "
            "refusing heavy job"
        ) from exc
    scope_command = [
        systemd_run,
        "--user",
        "--scope",
        "--collect",
        "--quiet",
        f"--unit={unit_base}",
        "-p",
        "MemoryHigh=3G",
        "-p",
        "MemoryMax=4G",
        "-p",
        "MemorySwapMax=0",
        "-p",
        f"TasksMax={SCOPE_TASKS_MAX}",
        "--",
        sys.executable,
        "-B",
        str(Path(__file__).resolve()),
        "__scope-exec",
        *lock_args,
        "--scope-unit",
        expected_scope,
        "--ready-fd",
        str(ready_w),
        "--release-fd",
        str(release_r),
        "--nonce",
        nonce,
        "--",
        *command,
    ]
    env = os.environ.copy()
    env.update(SERIAL_ENV)
    # Pin arbitrary heavy child HOME/TMP/cache defaults into checkout .bloodos,
    # preserving XDG_RUNTIME_DIR/DBUS_SESSION_BUS_ADDRESS for systemd-run --user.
    env.update(heavy_child_env_defaults())
    try:
        proc = subprocess.Popen(
            scope_command, env=env, pass_fds=(ready_w, release_r)
        )
    except OSError as exc:
        _close_fd_quiet(ready_w)
        _close_fd_quiet(ready_r)
        _close_fd_quiet(release_r)
        _close_fd_quiet(release_w)
        raise ScopeUnavailableError(
            f"failed to launch transient user scope: {type(exc).__name__}: {exc}; refusing heavy job"
        ) from exc
    _close_fd_quiet(ready_w)
    ready_w = -1
    _close_fd_quiet(release_r)
    release_r = -1
    owned_cgroup: OwnedScopeCgroup | None = None
    released = False
    try:
        try:
            child_cgroup = _await_scope_ready(
                ready_r, nonce, HEAVY_JOB_READY_TIMEOUT_SECONDS, proc=proc
            )
        finally:
            _close_fd_quiet(ready_r)
            ready_r = -1
        owned_cgroup = pin_owned_scope_cgroup(expected_scope)
        pinned_cgroup = _canonical_cgroup_rel(
            owned_cgroup.path, "pinned owned cgroup path"
        )
        if pinned_cgroup != child_cgroup:
            raise ScopeUnavailableError(
                f"pinned owned scope cgroup {owned_cgroup.path!r} does not match ready "
                f"child cgroup {child_cgroup!r}; refusing release"
            )
        _verify_pinned_scope_limits(owned_cgroup)
        if not _owned_path_matches(owned_cgroup):
            raise ScopeUnavailableError(
                "pinned owned cgroup identity changed before monitoring attach; refusing release"
            )
        monitor_baseline = attach_monitored_job_cgroup(monitor_baseline, owned_cgroup)
        job_binding = (
            monitor_baseline.get("job_cgroup")
            if isinstance(monitor_baseline, dict)
            else None
        )
        job_pids = job_binding.get("pids") if isinstance(job_binding, dict) else None
        if not isinstance(job_pids, list) or not job_pids:
            raise ScopeUnavailableError(
                "pinned owned cgroup has no observed child PIDs before release; refusing release"
            )
        if not _owned_path_matches(owned_cgroup):
            raise ScopeUnavailableError(
                "pinned owned cgroup identity changed before release; refusing release"
            )
        _send_scope_release(
            release_w,
            nonce,
            owned_cgroup.path,
            HEAVY_JOB_RELEASE_WRITE_TIMEOUT_SECONDS,
        )
        released = True
        _close_fd_quiet(release_w)
        release_w = -1
        monitor_result = monitor_job_process(
            proc, expected_scope, monitor_baseline, reserve_bytes
        )
        if monitor_result["stopped"]:
            stop_result = stop_owned_scope(
                expected_scope, proc, owned_cgroup=owned_cgroup
            )
            diagnostics = format_monitor_diagnostics(
                monitor_baseline,
                expected_scope,
                reserve_bytes,
                monitor_result,
                stop_result,
            )
            print(f"heavy-job-monitor: {diagnostics}", file=sys.stderr)
            return EXIT_MONITOR_STOPPED
        return proc.wait()
    except BaseException:
        _close_fd_quiet(ready_r)
        ready_r = -1
        _close_fd_quiet(release_w)
        release_w = -1
        if not released:
            # Closing the release pipe makes the waiting child exit without
            # exec'ing the workload; never signal an unverified PID.
            _reap_unreleased_scope(proc)
        elif owned_cgroup is not None and proc.poll() is None:
            try:
                stop_owned_scope(expected_scope, proc, owned_cgroup=owned_cgroup)
            except Exception:
                pass
        raise
    finally:
        _close_fd_quiet(ready_r)
        _close_fd_quiet(ready_w)
        _close_fd_quiet(release_r)
        _close_fd_quiet(release_w)
        close_owned_scope_cgroup(owned_cgroup)

def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_pre = sub.add_parser("preflight", help="check memory reserve and systemd user-scope availability only")
    p_pre.add_argument("--reserve-gib", type=float, default=float(MIN_RESERVE_GIB))
    p_pre.add_argument("--json", action="store_true")

    p_run = sub.add_parser("run", help="run one heavy command under lock, memory preflight, and transient scope")
    p_run.add_argument("--reserve-gib", type=float, default=float(MIN_RESERVE_GIB))
    p_run.add_argument("--lock-file", type=Path, default=None)
    p_run.add_argument("--unit-prefix", default="bloodos-heavy")
    p_run.add_argument("child", nargs=argparse.REMAINDER, help="-- <command> [args...]")

    p_scope = sub.add_parser("__scope-exec", help=argparse.SUPPRESS)
    p_scope.add_argument("--lock-file", default=None)
    p_scope.add_argument("--lock-name", default=None)
    p_scope.add_argument("--scope-unit", required=True)
    p_scope.add_argument("--ready-fd", type=int, default=None)
    p_scope.add_argument("--release-fd", type=int, default=None)
    p_scope.add_argument("--nonce", default=None)
    p_scope.add_argument("child", nargs=argparse.REMAINDER)
    return parser


def _strip_separator(argv: list[str]) -> list[str]:
    return argv[1:] if argv and argv[0] == "--" else argv


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "preflight":
            if args.reserve_gib < MIN_RESERVE_GIB:
                raise HeavyJobError(
                    f"--reserve-gib must be >= {MIN_RESERVE_GIB} GiB; refusing weaker reserve"
                )
            preflight = preflight_memory(int(args.reserve_gib * 1024**3))
            monitor = capture_monitor_baseline()
            systemd_run = check_systemd_user_scope()
            payload = {
                "schema": 1,
                "type": "heavy_job_preflight",
                "timestamp_utc": _utc_now(),
                "mem_available_bytes": preflight["mem_available_bytes"],
                "reserve_bytes": preflight["reserve_bytes"],
                "scope_budget_bytes": preflight["scope_budget_bytes"],
                "admission_required_bytes": preflight["admission_required_bytes"],
                "cgroup_ancestors": preflight["cgroup_ancestors"],
                "systemd_run": systemd_run,
                "fixed_scope_unit": scope_unit_name(),
                "monitor": {
                    "caller_cgroup": monitor["caller_cgroup"],
                    "host": monitor["host"],
                    "cgroups": [
                        {
                            "path": record["path"],
                            "role": record["role"],
                            "memory_current_bytes": record["memory_current_bytes"],
                            "memory_max_bytes": record["memory_max_bytes"],
                            "memory_high_bytes": record["memory_high_bytes"],
                            "memory_pressure": record["memory_pressure"],
                        }
                        for record in monitor["cgroups"]
                    ],
                    "scope_boundary": monitor.get("scope_boundary", {}),
                    "thresholds": {
                        "caller_session_growth_bytes": CALLER_SESSION_GROWTH_LIMIT_BYTES,
                        "user_slice_growth_bytes": USER_SLICE_GROWTH_LIMIT_BYTES,
                        "outside_job_growth_bytes": OUTSIDE_JOB_GROWTH_LIMIT_BYTES,
                        "min_host_swap_free_bytes": MIN_HOST_SWAP_FREE_BYTES,
                        "max_host_swap_growth_bytes": MAX_HOST_SWAP_GROWTH_BYTES,
                        "psi_avg10_percent": PSI_AVG10_LIMIT_PERCENT,
                        "psi_avg60_percent": PSI_AVG60_LIMIT_PERCENT,
                        "psi_avg300_percent": PSI_AVG300_LIMIT_PERCENT,
                        "psi_full_avg10_percent": PSI_FULL_AVG10_LIMIT_PERCENT,
                        "psi_full_avg60_percent": PSI_FULL_AVG60_LIMIT_PERCENT,
                        "psi_full_avg300_percent": PSI_FULL_AVG300_LIMIT_PERCENT,
                        "psi_fast_stall_delta_percent": PSI_FAST_STALL_DELTA_PERCENT,
                        "psi_fast_stall_min_delta_us": PSI_FAST_STALL_MIN_DELTA_US,
                        "psi_caller_chain_sum_avg10_percent": PSI_CALLER_CHAIN_SUM_AVG10_PERCENT,
                        "unsafe_samples": MONITOR_UNSAFE_SAMPLES,
                        "interval_seconds": MONITOR_INTERVAL_SECONDS,
                    },
                },
                "scope_limits": {
                    "MemoryHigh": SCOPE_MEMORY_HIGH_BYTES,
                    "MemoryMax": SCOPE_MEMORY_MAX_BYTES,
                    "MemorySwapMax": 0,
                    "TasksMax": SCOPE_TASKS_MAX,
                },
            }
            if args.json:
                print(json.dumps(payload, indent=2, sort_keys=True))
            else:
                print(
                    f"heavy-job preflight OK: MemAvailable={_gib(preflight['mem_available_bytes'])} "
                    f"admission_required={_gib(preflight['admission_required_bytes'])} "
                    f"reserve_after_budget={_gib(preflight['reserve_bytes'])} systemd-run={systemd_run}"
                )
                print(
                    f"  original caller scope {monitor['caller_cgroup']}: "
                    f"host swap free={_gib(monitor['host']['swap_free_bytes'])}"
                )
                for anc in preflight["cgroup_ancestors"]:
                    print(
                        f"  cgroup {anc['path']}: memory.max={anc['memory_max_bytes']} "
                        f"headroom={anc['finite_headroom']}"
                    )
            return 0
        if args.command == "run":
            command = _strip_separator(args.child)
            return run_heavy_job(
                command,
                reserve_gib=args.reserve_gib,
                lock_file=args.lock_file,
                unit_prefix=args.unit_prefix,
            )
        if args.command == "__scope-exec":
            return _run_inside_scope(
                args.scope_unit,
                _strip_separator(args.child),
                lock_file=args.lock_file,
                lock_name=args.lock_name,
                ready_fd=args.ready_fd,
                release_fd=args.release_fd,
                nonce=args.nonce,
            )
    except HeavyJobError as exc:
        print(f"heavy-job: {exc}", file=sys.stderr)
        return exc.exit_code
    return EXIT_USAGE


if __name__ == "__main__":
    raise SystemExit(main())
