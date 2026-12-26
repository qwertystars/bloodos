#!/usr/bin/env python3
"""Memory-bounded, serialized opt-in runner for heavy BloodOS build/test jobs.

The runner is intentionally opt-in and separate from the central orchestration
engine. A heavy job:

1. takes a user-wide nonblocking exclusive file lock;
2. preflights host MemAvailable and finite cgroup-v2 ancestor memory headroom,
   admitting only when at least 5 GiB remains after the 4 GiB job budget
   (at least 9 GiB available/headroom at admission);
3. launches only the child command in a fixed per-user transient
   ``systemd-run --user --scope`` unit with MemoryHigh=3G, MemoryMax=4G,
   MemorySwapMax=0, TasksMax=256 (never the agent session);
4. verifies inside that child that the kernel-visible cgroup limits and serial
   build environment are actually in effect before ``exec`` of the heavy command,
   with the child (and inheriting descendants) holding the user-wide lock so
   parent exit/death cannot release exclusion while the scope is alive.

No host configuration is changed and the transient scope uses --collect so it
does not persist. Failures are explicit and fail closed.
"""

from __future__ import annotations

import argparse
import contextlib
import datetime as _dt
import errno
import fcntl
import json
import os
import pwd
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Iterator

MIN_RESERVE_GIB = 5
MIN_RESERVE_BYTES = MIN_RESERVE_GIB * 1024**3
SCOPE_MEMORY_HIGH_BYTES = 3 * 1024**3
SCOPE_MEMORY_MAX_BYTES = 4 * 1024**3
SCOPE_TASKS_MAX = 256
LOCK_BASENAME = "bloodos-coordination-heavy-job.lock"
EXIT_LOCK_BUSY = 75
EXIT_PREFLIGHT = 76
EXIT_SCOPE = 77
EXIT_CHILD_LIMITS = 78
EXIT_USAGE = 2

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


def _utc_now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _gib(value: int | None) -> str:
    if value is None:
        return "unbounded"
    return f"{value / (1024 ** 3):.2f} GiB ({value} bytes)"


def default_lock_path() -> Path:
    """Stable UID-based per-user lock path independent of HOME/XDG environment."""
    uid = os.getuid()
    runtime = Path("/run/user") / str(uid)
    if runtime.is_dir() and os.access(runtime, os.W_OK):
        return runtime / LOCK_BASENAME
    try:
        passwd_home = Path(pwd.getpwuid(uid).pw_dir)
    except KeyError as exc:
        raise HeavyJobError(
            f"cannot resolve stable passwd home for uid {uid}; refusing alternate lock path"
        ) from exc
    if not passwd_home.is_absolute():
        raise HeavyJobError(
            f"passwd home for uid {uid} is not absolute ({passwd_home!s}); refusing lock path"
        )
    return passwd_home / ".cache" / "tmp" / "opencode" / LOCK_BASENAME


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
    repo_root = Path(__file__).resolve().parents[2]
    lock_path = Path(lock_path).expanduser().resolve()
    if lock_path == repo_root or repo_root in lock_path.parents:
        raise HeavyJobError(f"heavy job lock must be outside the repository: {lock_path}")
    return lock_path


def _open_locked_fd(lock_path: Path, metadata: dict[str, Any]) -> int:
    lock_path = _prepare_lock_path(lock_path)
    try:
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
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
def exclusive_job_lock(lock_path: Path, metadata: dict[str, Any]) -> Iterator[Path]:
    resolved = _prepare_lock_path(lock_path)
    fd = _open_locked_fd(resolved, metadata)
    try:
        yield resolved
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        try:
            os.close(fd)
        except OSError:
            pass


def acquire_child_held_lock(lock_path: Path, metadata: dict[str, Any]) -> Path:
    """Acquire the lock in the scope child and keep the inheritable fd open across exec."""
    resolved = _prepare_lock_path(lock_path)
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


def _run_inside_scope(lock_file: str, scope_unit: str, command: list[str]) -> int:
    verify_child_limits(scope_unit)
    acquire_child_held_lock(
        Path(lock_file),
        {
            "pid": os.getpid(),
            "role": "scope_child",
            "scope_unit": scope_unit,
            "started_utc": _utc_now(),
            "command": command,
        },
    )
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
    lock_path = _prepare_lock_path(lock_file if lock_file is not None else default_lock_path())
    metadata = {
        "pid": os.getpid(),
        "started_utc": _utc_now(),
        "command": command,
        "reserve_bytes": reserve_bytes,
        "role": "runner_probe",
    }
    # Probe lock/preflight/user-manager in the parent, then release so the scope
    # child can acquire and hold the lock across exec and descendants.
    with exclusive_job_lock(lock_path, metadata):
        preflight_memory(reserve_bytes)
        systemd_run = check_systemd_user_scope()
    unit_base = scope_unit_name(unit_prefix)
    expected_scope = f"{unit_base}.scope"
    check_fixed_scope_inactive(expected_scope)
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
        "--lock-file",
        str(lock_path),
        "--scope-unit",
        expected_scope,
        "--",
        *command,
    ]
    env = os.environ.copy()
    env.update(SERIAL_ENV)
    try:
        proc = subprocess.run(scope_command, env=env)
    except OSError as exc:
        raise ScopeUnavailableError(
            f"failed to launch transient user scope: {type(exc).__name__}: {exc}; refusing heavy job"
        ) from exc
    return proc.returncode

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
    p_scope.add_argument("--lock-file", required=True)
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
            return _run_inside_scope(args.lock_file, args.scope_unit, _strip_separator(args.child))
    except HeavyJobError as exc:
        print(f"heavy-job: {exc}", file=sys.stderr)
        return exc.exit_code
    return EXIT_USAGE


if __name__ == "__main__":
    raise SystemExit(main())
