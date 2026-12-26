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
   MemAvailable/swap, and cgroup growth/headroom; refuses unsafe initial pressure
   or missing observability, acts conservatively on PSI averages and fast stall
   deltas, and stops only the pinned owned cgroup via validated pidfds after
   sustained unsafe conditions or loss of observability, with bounded diagnostics.

No host configuration or session state is changed and the transient scope uses
--collect so it does not persist. Failures are explicit and fail closed.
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
MONITOR_UNSAFE_SAMPLES = 3
MONITOR_STOP_GRACE_SECONDS = 10.0
MONITOR_MAX_EVENTS = 12
MONITOR_MAX_REASONS = 8
MONITOR_DIAGNOSTICS_MAX_BYTES = 8192
CALLER_SESSION_GROWTH_LIMIT_BYTES = 1024**3
USER_SLICE_GROWTH_LIMIT_BYTES = SCOPE_MEMORY_MAX_BYTES + 1024**3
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

SERIAL_ENV = {
    "MAKEFLAGS": "-j1",
    "MFLAGS": "-j1",
    "CMAKE_BUILD_PARALLEL_LEVEL": "1",
    "CARGO_BUILD_JOBS": "1",
    "GOMAXPROCS": "1",
    "BLOODOS_BUILD_JOBS": "1",
    "BLOODOS_HEAVY_SERIAL": "1",
}


class HeavyJobError(RuntimeError):
    exit_code = 1


class LockBusyError(HeavyJobError):
    exit_code = EXIT_LOCK_BUSY


class MemoryPreflightError(HeavyJobError):
    exit_code = EXIT_PREFLIGHT


class ScopeUnavailableError(HeavyJobError):
    exit_code = EXIT_SCOPE


class ChildLimitError(HeavyJobError):
    exit_code = EXIT_CHILD_LIMITS


class MonitorObservabilityError(MemoryPreflightError):
    """Required continuous-monitoring input is missing or unreadable; fail closed."""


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


def _read_dirfd_text(dir_fd: int, name: str, what: str, *, limit: int = 65536) -> str:
    try:
        file_fd = os.open(
            name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=dir_fd
        )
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


def _read_dirfd_pressure(dir_fd: int, rel_path: str, *, what: str) -> dict[str, dict[str, float | int]]:
    raw = _read_dirfd_text(
        dir_fd, "memory.pressure", f"{what} memory.pressure at {rel_path}"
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


def capture_monitor_baseline(
    *,
    meminfo_path: Path = Path("/proc/meminfo"),
    pressure_path: Path = Path("/proc/pressure/memory"),
    cgroup_root: Path = Path("/sys/fs/cgroup"),
    self_cgroup_path: Path = Path("/proc/self/cgroup"),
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
    baseline: dict[str, Any] = {
        "schema": 1,
        "type": "heavy_job_monitor_baseline",
        "timestamp_utc": _utc_now(),
        "monotonic_s": time.monotonic(),
        "caller_cgroup": rel,
        "cgroup_root": str(root),
        "meminfo_path": str(meminfo_path),
        "pressure_path": str(pressure_path),
        "host": host,
        "cgroups": records,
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
    return _read_dirfd_pressure(cgroup_fd, rel_path, what="job owned cgroup")


def attach_monitored_job_cgroup(
    baseline: dict[str, Any], owned: "OwnedScopeCgroup"
) -> dict[str, Any]:
    """Bind the pinned job cgroup memory.pressure baseline for monitoring."""
    pressure = _read_job_cgroup_pressure(owned.fd, owned.path)
    updated = dict(baseline)
    updated["job_cgroup"] = {
        "path": owned.path,
        "name": owned.scope_unit,
        "role": "job_scope",
        "fd": owned.fd,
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
    job = baseline.get("job_cgroup")
    if job is not None:
        try:
            job_fd = int(job["fd"])
            job_path = str(job["path"])
        except (KeyError, TypeError, ValueError) as exc:
            raise MonitorObservabilityError(
                f"invalid job cgroup monitor binding: {type(exc).__name__}: {exc}"
            ) from exc
        sample["job_cgroup"] = {
            "path": job_path,
            "name": str(job.get("name", Path(job_path).name)),
            "role": "job_scope",
            "is_job": True,
            "memory_pressure": _read_job_cgroup_pressure(job_fd, job_path),
        }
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

    base_by_path = {record["path"]: record for record in baseline["cgroups"]}
    sample_by_path = {record["path"]: record for record in sample["cgroups"]}
    if set(base_by_path) != set(sample_by_path):
        raise MonitorObservabilityError(
            "monitored original caller cgroup set changed during job; refusing to rely on partial observation"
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
    return event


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
        "max_host_psi_some_avg10": None,
        "max_cgroup_psi_some_avg10": None,
        "max_job_psi_some_avg10": None,
        "max_psi_fast_delta_pct": None,
        "max_unsafe_streak": 0,
    }
    sample_count = 0
    unsafe_streak = 0
    stop_reason: str | None = None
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
            reason = f"observability_lost:{type(exc).__name__}:{str(exc)[:160]}"
            events.append(_monitor_event(None, [reason], unsafe_streak))
            stop_reason = "observability_lost"
            break
        metrics = _monitor_metrics(baseline, sample)
        metrics["max_psi_fast_delta_pct"] = float(evaluation.get("max_fast_delta_pct", 0.0))
        for stat_key, metric_key in (
            ("min_host_mem_available_bytes", "host_mem_available_bytes"),
            ("min_host_swap_free_bytes", "host_swap_free_bytes"),
            ("max_caller_growth_bytes", "caller_growth_bytes"),
            ("max_host_swap_growth_bytes", "host_swap_growth_bytes"),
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
            events.append(_monitor_event(sample, evaluation["reasons"], unsafe_streak))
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
        "events": list(events),
        "stats": stats,
    }


def format_monitor_diagnostics(
    baseline: dict[str, Any],
    scope_unit: str,
    reserve_bytes: int,
    result: dict[str, Any],
    stop_result: dict[str, Any] | None = None,
) -> str:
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
        "stats": result.get("stats", {}),
        "events": list(result.get("events", []))[-MONITOR_MAX_EVENTS:],
        "thresholds": {
            "caller_session_growth_bytes": CALLER_SESSION_GROWTH_LIMIT_BYTES,
            "user_slice_growth_bytes": USER_SLICE_GROWTH_LIMIT_BYTES,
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
    matches: list[str] = []
    stack: list[Path] = [base]
    seen = 0
    while stack:
        directory = stack.pop()
        try:
            entries = list(os.scandir(directory))
        except OSError:
            continue
        for entry in entries:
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
                    matches.append(entry_path.relative_to(root).as_posix())
                except ValueError:
                    continue
            else:
                stack.append(entry_path)
    return matches, False


def find_scope_cgroup_rel(
    cgroup_root: Path, scope_unit: str, *, max_dirs: int = 4096
) -> str | None:
    root = Path(cgroup_root).resolve()
    if not root.is_dir():
        raise ScopeUnavailableError(f"cgroup root missing: {root}")
    found: list[str] = []
    bases = []
    user_slice = root / "user.slice"
    if user_slice.is_dir():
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


def _owned_path_matches(owned: OwnedScopeCgroup) -> bool:
    if not isinstance(owned.fd, int) or owned.fd < 1:
        return False
    try:
        fd_stat = os.fstat(owned.fd)
        path_stat = os.stat(
            Path(owned.cgroup_root) / owned.path, follow_symlinks=False
        )
    except OSError:
        return False
    if not stat.S_ISDIR(fd_stat.st_mode) or not stat.S_ISDIR(path_stat.st_mode):
        return False
    fd_id = (fd_stat.st_dev, fd_stat.st_ino)
    path_id = (path_stat.st_dev, path_stat.st_ino)
    return fd_id == path_id == (owned.dev, owned.ino)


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
    root = Path(cgroup_root).resolve()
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


def _collect_owned_pids(owned: OwnedScopeCgroup) -> list[int]:
    """Enumerate processes only through the pinned owned cgroup fd subtree."""
    pids: set[int] = set()

    def walk(dir_fd: int, rel_path: str, depth: int) -> None:
        raw = _try_read_dirfd_file(
            dir_fd, "cgroup.procs", f"pinned cgroup.procs at {rel_path}"
        )
        if raw is None:
            if depth == 0:
                raise MonitorObservabilityError(
                    f"pinned owned cgroup missing cgroup.procs at {rel_path}"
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
        if depth >= 16:
            return
        try:
            entries = sorted(os.listdir(dir_fd))
        except OSError as exc:
            raise MonitorObservabilityError(
                f"cannot list pinned cgroup directory {rel_path}: {exc}"
            ) from exc
        for name in entries:
            if name in {".", ".."}:
                continue
            try:
                sub_fd = os.open(
                    name,
                    os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
                    dir_fd=dir_fd,
                )
            except OSError:
                continue
            try:
                walk(sub_fd, f"{rel_path}/{name}", depth + 1)
            finally:
                try:
                    os.close(sub_fd)
                except OSError:
                    pass

    walk(owned.fd, owned.path, 0)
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
            remaining = _collect_owned_pids(owned_cgroup)
        except MonitorObservabilityError:
            remaining = []
        if not remaining:
            break
        if time.monotonic() >= deadline:
            break
        time.sleep(0.05)
    if _owned_path_matches(owned_cgroup):
        try:
            remaining = _collect_owned_pids(owned_cgroup)
        except MonitorObservabilityError:
            remaining = []
        if remaining:
            send_to_validated(signal.SIGKILL, "kill")
    if proc.poll() is None:
        try:
            proc.wait(timeout=5)
        except (subprocess.TimeoutExpired, OSError):
            pass
    return {
        "actions": actions,
        "scope_unit": scope_unit,
        "refused": False,
        "identity_verified": True,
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
    basename = Path(rel).name
    if basename != expected:
        raise ChildLimitError(
            f"child is not in the expected transient scope: cgroup={rel} expected basename={expected}; "
            "refusing heavy work"
        )
    directory = cgroup_root / rel.lstrip("/")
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


def _run_inside_scope(
    scope_unit: str,
    command: list[str],
    *,
    lock_file: str | None = None,
    lock_name: str | None = None,
) -> int:
    verify_child_limits(scope_unit)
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
    # Keep the inherited systemd runtime connection variables untouched while
    # pinning child HOME/TMP/cache defaults into checkout .bloodos state.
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
    try:
        os.execvp(command[0], command)
    except OSError as exc:
        raise HeavyJobError(f"cannot execute heavy child command {command[0]!r}: {exc}") from exc
    return 127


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
        "--",
        *command,
    ]
    env = os.environ.copy()
    env.update(SERIAL_ENV)
    # Pin arbitrary heavy child HOME/TMP/cache defaults into checkout .bloodos,
    # preserving XDG_RUNTIME_DIR/DBUS_SESSION_BUS_ADDRESS for systemd-run --user.
    env.update(heavy_child_env_defaults())
    try:
        proc = subprocess.Popen(scope_command, env=env)
    except OSError as exc:
        raise ScopeUnavailableError(
            f"failed to launch transient user scope: {type(exc).__name__}: {exc}; refusing heavy job"
        ) from exc
    owned_cgroup: OwnedScopeCgroup | None = None
    try:
        owned_cgroup = pin_owned_scope_cgroup(expected_scope)
        monitor_baseline = attach_monitored_job_cgroup(monitor_baseline, owned_cgroup)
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
        if proc.poll() is None:
            try:
                stop_owned_scope(expected_scope, proc, owned_cgroup=owned_cgroup)
            except Exception:
                pass
        raise
    finally:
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
                    "thresholds": {
                        "caller_session_growth_bytes": CALLER_SESSION_GROWTH_LIMIT_BYTES,
                        "user_slice_growth_bytes": USER_SLICE_GROWTH_LIMIT_BYTES,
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
            )
    except HeavyJobError as exc:
        print(f"heavy-job: {exc}", file=sys.stderr)
        return exc.exit_code
    return EXIT_USAGE


if __name__ == "__main__":
    raise SystemExit(main())
