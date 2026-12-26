#!/usr/bin/env python3
"""Lightweight recheck of updated coordination/scripts/heavy_job.py.

Uses mocked cgroup/systemd inputs and harmless process/lock tests only.
Never touches the default per-user lock or the reported active boot scope:
all CLI runs use explicit scratch --lock-file paths; real-scope validation is
performed separately with an isolated alternate --unit-prefix.

Run: python3 -B verification/orchestration/reproduce_heavy_job_recheck.py
"""

from __future__ import annotations

import json
import os
import pwd
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from unittest import mock

def _bloodos_checkout_root(script_file):
    start = Path(script_file).resolve().parent
    best = None
    for parent in (start, *start.parents):
        if (parent / ".bloodos").is_dir():
            best = parent
    if best is None:
        raise SystemExit(f"cannot locate checkout .bloodos root from {script_file}")
    return best


def _bloodos_validate_path(value, root, checkout, label):
    raw = Path(value)
    if not raw.is_absolute():
        if any(part in ("", ".", "..") for part in raw.parts):
            raise SystemExit(f"invalid {label}: traversal/relative path: {raw}")
        raw = root / raw
    if any(part in ("", ".", "..") for part in raw.parts[1:]):
        raise SystemExit(f"invalid {label}: traversal path: {raw}")
    if raw.is_symlink():
        raise SystemExit(f"invalid {label}: symlink path: {raw}")
    resolved = raw.resolve(strict=False)
    if resolved != raw:
        raise SystemExit(f"invalid {label}: symlink/non-canonical path: {raw}")
    bloodos = checkout / ".bloodos"
    private = bloodos / "private"
    if resolved == bloodos or resolved == private or resolved.is_relative_to(private):
        raise SystemExit(f"invalid {label}: private/root .bloodos path: {raw}")
    if not resolved.is_relative_to(bloodos):
        raise SystemExit(f"invalid {label}: outside checkout .bloodos: {raw}")
    return resolved


def _bloodos_workspace_root(default_root, checkout):
    raw_value = os.environ.get("BLOODOS_WORKSPACE_ROOT")
    cand = Path(raw_value) if raw_value is not None else Path(default_root)
    if not cand.is_absolute():
        raise SystemExit(f"invalid BLOODOS_WORKSPACE_ROOT: must be absolute: {cand}")
    if any(part in ("", ".", "..") for part in cand.parts[1:]):
        raise SystemExit(f"invalid BLOODOS_WORKSPACE_ROOT: traversal: {cand}")
    if not cand.is_dir() or cand.is_symlink():
        raise SystemExit(f"invalid BLOODOS_WORKSPACE_ROOT: missing/symlink: {cand}")
    if cand.resolve(strict=True) != cand:
        raise SystemExit(f"invalid BLOODOS_WORKSPACE_ROOT: symlink/non-canonical: {cand}")
    if cand == checkout:
        return cand
    bloodos = checkout / ".bloodos"
    private = bloodos / "private"
    if cand == bloodos or cand == private or cand.is_relative_to(private):
        raise SystemExit(f"invalid BLOODOS_WORKSPACE_ROOT: private/root .bloodos: {cand}")
    if not cand.is_relative_to(bloodos):
        raise SystemExit(f"invalid BLOODOS_WORKSPACE_ROOT: must be checkout root or isolated copy under .bloodos: {cand}")
    return cand


def _bloodos_ensure_dir(path, label):
    if path.is_symlink():
        raise SystemExit(f"invalid {label}: symlink path: {path}")
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    resolved = path.resolve(strict=True)
    if resolved != path:
        raise SystemExit(f"invalid {label}: symlink/non-canonical dir: {path}")
    return resolved


def _bloodos_private_dir(root, checkout, subdir, label):
    path = _bloodos_validate_path(Path(root) / ".bloodos" / subdir, root, checkout, label)
    return _bloodos_ensure_dir(path, label)


def _bloodos_tmp_base(root, checkout, env_name=None):
    if env_name is not None and env_name in os.environ:
        base = _bloodos_validate_path(os.environ[env_name], root, checkout, env_name)
        return _bloodos_ensure_dir(base, env_name)
    return _bloodos_private_dir(root, checkout, "tmp", "tmp")

_DEFAULT_REPO = Path(__file__).resolve().parents[2]
_BLOODOS_CHECKOUT_ROOT = _bloodos_checkout_root(Path(__file__))
REPO = _bloodos_workspace_root(_DEFAULT_REPO, _BLOODOS_CHECKOUT_ROOT)
REPO = Path(os.environ["BLOODOS_WORKSPACE_ROOT"]).resolve(strict=True) if os.environ.get("BLOODOS_WORKSPACE_ROOT") else _DEFAULT_REPO
HEAVY = REPO / "coordination/scripts/heavy_job.py"
EVID = REPO / "verification/orchestration/heavy-job-recheck-evidence"
WORK = REPO / ".bloodos/tmp/heavy-job-recheck-20261226"
def _private_tmp_base() -> Path:
    _bloodos_private_dir(REPO, _BLOODOS_CHECKOUT_ROOT, "cache", "cache")
    tmp = _bloodos_private_dir(REPO, _BLOODOS_CHECKOUT_ROOT, "tmp", "tmp")
    for key in ("TMPDIR", "TMP", "TEMP"):
        os.environ[key] = str(tmp)
    tempfile.tempdir = str(tmp)
    return tmp


def write_cgroup_tree(root: Path, self_rel: str, values: dict[str, dict[str, str]]) -> tuple[Path, Path]:
    self_file = root.parent / "proc-self-cgroup"
    self_file.write_text(f"0::{self_rel}\n", encoding="utf-8")
    for rel, files in values.items():
        d = root if rel == "." else root / rel.lstrip("/")
        d.mkdir(parents=True, exist_ok=True)
        for name, value in files.items():
            (d / name).write_text(value + "\n", encoding="utf-8")
    return root, self_file


def base_values(**overrides: dict[str, str]) -> dict[str, dict[str, str]]:
    full = {
        "memory.max": "max",
        "memory.high": "max",
        "memory.current": "1000",
        "memory.swap.max": "max",
        "pids.max": "max",
    }
    d = {
        ".": {},  # root controls may be omitted (host root omission exception)
        "test.slice": dict(full),
        "test.slice/job.scope": dict(full),
    }
    for rel_key, changes in overrides.items():
        rel = "." if rel_key == "root" else rel_key.replace("__", "/")
        d.setdefault(rel, {}).update(changes)
    return d


def preflight_case(name: str, *, mem_gib: float | None, reserve_gib: float = 5,
                   cgroup_values: dict[str, dict[str, str]] | None = None,
                   self_rel: str = "/test.slice/job.scope") -> tuple[str, str]:
    case_dir = WORK / "preflight" / name
    case_dir.mkdir(parents=True, exist_ok=True)
    mem = case_dir / "meminfo"
    if mem_gib is None:
        mem.write_text("MemTotal: 16384 kB\n", encoding="utf-8")
    else:
        # Meminfo is kB (1024-byte units); floor intentionally like the kernel.
        mem.write_text(
            "MemTotal:       16777216 kB\n"
            f"MemAvailable:   {int(mem_gib * 1024 * 1024)} kB\n",
            encoding="utf-8",
        )
    root = case_dir / "cgroup"
    if cgroup_values is None:
        cgroup_values = base_values()
    root, self_file = write_cgroup_tree(root, self_rel, cgroup_values)
    try:
        res = hj.preflight_memory(
            int(reserve_gib * 1024**3),
            meminfo_path=mem,
            cgroup_root=root,
            self_cgroup_path=self_file,
        )
    except hj.HeavyJobError as exc:
        return type(exc).__name__, str(exc)
    return "ok", json.dumps(res, sort_keys=True)


def process_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    try:
        stat_fields = Path(f"/proc/{pid}/stat").read_text().split()
        if len(stat_fields) > 2 and stat_fields[2] == "Z":
            return False
    except OSError:
        return False
    return True


def fixed_scope_case(name: str, *, state: str, rc: int, stderr: str = "") -> tuple[str, str]:
    with mock.patch.object(hj.shutil, "which", return_value="/usr/bin/systemctl"), \
         mock.patch.object(hj.subprocess, "run", return_value=subprocess.CompletedProcess(["systemctl"], rc, state + ("\n" if state else ""), stderr)):
        try:
            hj.check_fixed_scope_inactive("bloodos-heavy-1000.scope")
        except hj.HeavyJobError as exc:
            return type(exc).__name__, f"exit={exc.exit_code}: {exc}"
        return "ok", "inactive"


def main() -> int:
    _private_tmp_base()
    if WORK.exists():
        shutil.rmtree(WORK)
    WORK.mkdir(parents=True)
    EVID.mkdir(parents=True, exist_ok=True)
    out: dict = {"cases": {}, "assertions": {}}
    uid = os.getuid()
    passwd_home = Path(pwd.getpwuid(uid).pw_dir)

    # 1) UID-based default lock path and environment independence.
    saved_env = os.environ.copy()
    try:
        env_override = {
            "HOME": str(WORK / "evil-home"),
            "XDG_RUNTIME_DIR": str(WORK / "evil-xdg"),
            "BLOODOS_HEAVY_LOCK": str(WORK / "evil-env-lock"),
            "BLOODOS_HEAVY_JOB_LOCK": str(WORK / "evil-env-lock2"),
            "USER": "someone-else",
        }
        os.environ.update(env_override)
        actual_default = str(hj.default_lock_path())
        os.environ.clear(); os.environ.update(saved_env)
        with mock.patch.object(hj.os, "access", return_value=False):
            # Existing runtime dir not writable -> passwd-home fallback.
            fallback_a = os.environ.copy()
            try:
                os.environ.update({"HOME": str(WORK / "home-a"), "XDG_RUNTIME_DIR": str(WORK / "xdg-a"),
                                   "BLOODOS_HEAVY_LOCK": str(WORK / "evil-a")})
                path_a = str(hj.default_lock_path())
                os.environ.update({"HOME": str(WORK / "home-b"), "XDG_RUNTIME_DIR": str(WORK / "xdg-b"),
                                   "BLOODOS_HEAVY_LOCK": str(WORK / "evil-b")})
                path_b = str(hj.default_lock_path())
            finally:
                os.environ.clear(); os.environ.update(fallback_a)
        with mock.patch.object(hj.pwd, "getpwuid", side_effect=KeyError("no passwd entry")), \
             mock.patch.object(hj.os, "access", return_value=False):
            try:
                hj.default_lock_path()
                missing_passwd = "unexpected-success"
            except hj.HeavyJobError as exc:
                missing_passwd = f"{type(exc).__name__}: {exc}"
        with mock.patch.object(hj.pwd, "getpwuid") as pw, \
             mock.patch.object(hj.os, "access", return_value=False):
            pw.return_value = type("PW", (), {"pw_dir": "relative/home"})()
            try:
                hj.default_lock_path()
                relative_passwd = "unexpected-success"
            except hj.HeavyJobError as exc:
                relative_passwd = f"{type(exc).__name__}: {exc}"
        scope_default = hj.scope_unit_name()
        with mock.patch.object(hj.os, "getuid", return_value=uid):
            scope_default = hj.scope_unit_name()
        try:
            hj.scope_unit_name("../bad")
            bad_unit = "unexpected-success"
        except hj.HeavyJobError as exc:
            bad_unit = f"{type(exc).__name__}: {exc}"
        out["cases"]["uid_lock_and_scope_name"] = {
            "default_path_with_env_overrides": actual_default,
            "expected_runtime_path": f"/run/user/{uid}/{hj.LOCK_BASENAME}",
            "passwd_home": str(passwd_home),
            "fallback_path_a": path_a,
            "fallback_path_b": path_b,
            "missing_passwd_error": missing_passwd,
            "relative_passwd_error": relative_passwd,
            "scope_unit_default": scope_default,
            "invalid_unit_prefix_error": bad_unit,
        }
        out["assertions"]["default_lock_uid_based_not_env_redirectable"] = (
            actual_default == f"/run/user/{uid}/{hj.LOCK_BASENAME}"
            and "evil-home" not in actual_default and "evil-env" not in actual_default
        )
        out["assertions"]["default_lock_fallback_passwd_home_env_independent"] = (
            path_a == path_b == str(passwd_home / ".cache/tmp/opencode" / hj.LOCK_BASENAME)
            and "home-a" not in path_a and "evil-a" not in path_a
        )
        out["assertions"]["default_lock_fail_closed_without_stable_home"] = (
            missing_passwd.startswith("HeavyJobError:")
            and relative_passwd.startswith("HeavyJobError:")
        )
        out["assertions"]["fixed_unit_name_default_and_validation"] = (
            scope_default == f"bloodos-heavy-{uid}" and bad_unit.startswith("HeavyJobError:")
        )
    finally:
        os.environ.clear(); os.environ.update(saved_env)

    # 2) 9 GiB admission threshold and cgroup ancestor arithmetic (mocked files).
    g = 1024**3
    nine = 9 * g
    cases = {
        "host_below_old_5gib_would_pass": preflight_case("host-8p5", mem_gib=8.5),
        "host_9gib_minus_1kib": preflight_case("host-9-minus", mem_gib=9 - 1 / 1024**2),
        "host_exact_9gib": preflight_case("host-9-exact", mem_gib=9),
        "host_missing": preflight_case("host-missing", mem_gib=None),
        "reserve_6gib_needs_10gib_host_9gib_fails": preflight_case("reserve6-host9", mem_gib=9, reserve_gib=6),
        "reserve_6gib_host_10gib_pass": preflight_case("reserve6-host10", mem_gib=10, reserve_gib=6),
        "current_max_headroom_9gib_exact": preflight_case(
            "cur-exact", mem_gib=12,
            cgroup_values=base_values(**{"test.slice__job.scope": {"memory.max": str(20 * g), "memory.current": str(11 * g)}}),
        ),
        "current_max_headroom_9gib_minus_1": preflight_case(
            "cur-short", mem_gib=12,
            cgroup_values=base_values(**{"test.slice__job.scope": {"memory.max": str(20 * g), "memory.current": str(11 * g + 1)}}),
        ),
        "ancestor_headroom_9gib_exact": preflight_case(
            "anc-exact", mem_gib=12,
            cgroup_values=base_values(**{"test.slice": {"memory.max": str(20 * g), "memory.current": str(11 * g)}}),
        ),
        "ancestor_headroom_9gib_minus_1": preflight_case(
            "anc-short", mem_gib=12,
            cgroup_values=base_values(**{"test.slice": {"memory.max": str(20 * g), "memory.current": str(11 * g + 1)}}),
        ),
        "root_headroom_short": preflight_case(
            "root-short", mem_gib=12,
            cgroup_values=base_values(**{"root": {"memory.max": str(20 * g), "memory.current": str(11 * g + 1)}}),
        ),
        "memory_high_short": preflight_case(
            "high-short", mem_gib=12,
            cgroup_values=base_values(**{"test.slice__job.scope": {"memory.high": str(20 * g), "memory.current": str(11 * g + 1)}}),
        ),
        "finite_root_max_without_current": preflight_case(
            "root-no-current", mem_gib=12,
            cgroup_values=base_values(**{"root": {"memory.max": str(20 * g)}}),
        ),
        "negative_memory_current": preflight_case(
            "neg-current", mem_gib=12,
            cgroup_values=base_values(**{"test.slice__job.scope": {"memory.current": "-1"}}),
        ),
        "malformed_memory_current": preflight_case(
            "bad-current", mem_gib=12,
            cgroup_values=base_values(**{"test.slice__job.scope": {"memory.current": "oops"}}),
        ),
        "negative_memory_max": preflight_case(
            "neg-max", mem_gib=12,
            cgroup_values=base_values(**{"test.slice__job.scope": {"memory.max": "-1"}}),
        ),
        "missing_nonroot_memory_max": preflight_case(
            "missing-cur-max", mem_gib=12,
            cgroup_values={
                "test.slice": {k: "max" for k in ("memory.max", "memory.high", "memory.current", "memory.swap.max", "pids.max")},
                "test.slice/job.scope": {"memory.high": "max", "memory.current": "1", "memory.swap.max": "max", "pids.max": "max"},
            },
        ),
        "missing_ancestor_pids_max": preflight_case(
            "missing-anc-pids", mem_gib=12,
            cgroup_values={
                "test.slice": {"memory.max": "max", "memory.high": "max", "memory.current": "1", "memory.swap.max": "max"},
                "test.slice/job.scope": {"memory.max": "max", "memory.high": "max", "memory.current": "1", "memory.swap.max": "max", "pids.max": "max"},
            },
        ),
        "root_controls_omitted_allowed": preflight_case(
            "root-omitted", mem_gib=12, cgroup_values=base_values(),
        ),
    }
    out["cases"]["preflight_memory"] = {k: {"result": v[0], "detail": v[1]} for k, v in cases.items()}
    out["assertions"]["preflight_host_9gib_threshold"] = (
        cases["host_below_old_5gib_would_pass"][0] == "MemoryPreflightError"
        and "4.00 GiB" in cases["host_below_old_5gib_would_pass"][1]
        and "heavy-job budget" in cases["host_below_old_5gib_would_pass"][1]
        and cases["host_9gib_minus_1kib"][0] == "MemoryPreflightError"
        and cases["host_exact_9gib"][0] == "ok"
    )
    exact_detail = json.loads(cases["host_exact_9gib"][1])
    out["assertions"]["preflight_exact_9gib_fields"] = (
        exact_detail["admission_required_bytes"] == nine
        and exact_detail["scope_budget_bytes"] == 4 * g
        and exact_detail["reserve_bytes"] == 5 * g
        and exact_detail["mem_available_bytes"] == nine
    )
    out["assertions"]["preflight_host_missing_fails"] = cases["host_missing"][0] == "MemoryPreflightError"
    out["assertions"]["preflight_reserve_above_min_adds_to_admission"] = (
        cases["reserve_6gib_needs_10gib_host_9gib_fails"][0] == "MemoryPreflightError"
        and cases["reserve_6gib_host_10gib_pass"][0] == "ok"
    )
    out["assertions"]["preflight_cgroup_9gib_boundaries"] = (
        cases["current_max_headroom_9gib_exact"][0] == "ok"
        and cases["current_max_headroom_9gib_minus_1"][0] == "MemoryPreflightError"
        and cases["ancestor_headroom_9gib_exact"][0] == "ok"
        and cases["ancestor_headroom_9gib_minus_1"][0] == "MemoryPreflightError"
        and cases["root_headroom_short"][0] == "MemoryPreflightError"
        and cases["memory_high_short"][0] == "MemoryPreflightError"
    )
    out["assertions"]["preflight_negative_or_bad_current_fails"] = (
        cases["negative_memory_current"][0] == "MemoryPreflightError"
        and "negative memory.current" in cases["negative_memory_current"][1]
        and cases["malformed_memory_current"][0] == "MemoryPreflightError"
        and cases["negative_memory_max"][0] == "MemoryPreflightError"
    )
    out["assertions"]["preflight_missing_nonroot_controls_fail"] = (
        cases["missing_nonroot_memory_max"][0] == "MemoryPreflightError"
        and "missing cgroup control memory.max at non-root ancestor" in cases["missing_nonroot_memory_max"][1]
        and cases["missing_ancestor_pids_max"][0] == "MemoryPreflightError"
        and "missing cgroup control pids.max at non-root ancestor" in cases["missing_ancestor_pids_max"][1]
    )
    out["assertions"]["preflight_root_omission_allowed"] = (
        cases["root_controls_omitted_allowed"][0] == "ok"
        and cases["finite_root_max_without_current"][0] == "MemoryPreflightError"
    )

    # 3) Fixed scope inactivity check fail-closed cases (mocked systemctl).
    scope_cases = {
        "active": fixed_scope_case("active", state="active", rc=0),
        "activating": fixed_scope_case("activating", state="activating", rc=0),
        "inactive": fixed_scope_case("inactive", state="inactive", rc=3),
        "failed": fixed_scope_case("failed", state="failed", rc=3),
        "unknown": fixed_scope_case("unknown", state="unknown", rc=4),
        "error": fixed_scope_case("error", state="", rc=1, stderr="manager error"),
    }
    with mock.patch.object(hj.shutil, "which", return_value=None):
        try:
            hj.check_fixed_scope_inactive("bloodos-heavy-1000.scope")
            scope_cases["missing_systemctl"] = ("unexpected", "ok")
        except hj.HeavyJobError as exc:
            scope_cases["missing_systemctl"] = (type(exc).__name__, f"exit={exc.exit_code}: {exc}")
    with mock.patch.object(hj.shutil, "which", return_value="/usr/bin/systemctl"), \
         mock.patch.object(hj.subprocess, "run", side_effect=subprocess.TimeoutExpired(["systemctl"], 8)):
        try:
            hj.check_fixed_scope_inactive("bloodos-heavy-1000.scope")
            scope_cases["timeout"] = ("unexpected", "ok")
        except hj.HeavyJobError as exc:
            scope_cases["timeout"] = (type(exc).__name__, f"exit={exc.exit_code}: {exc}")
    out["cases"]["fixed_scope_inactive"] = {k: {"result": v[0], "detail": v[1]} for k, v in scope_cases.items()}
    out["assertions"]["fixed_scope_active_fails_closed_busy"] = (
        scope_cases["active"][0] == "LockBusyError" and "exit=75" in scope_cases["active"][1]
        and scope_cases["activating"][0] == "LockBusyError"
    )
    out["assertions"]["fixed_scope_inactive_states_allowed"] = all(
        scope_cases[k][0] == "ok" for k in ("inactive", "failed", "unknown")
    )
    out["assertions"]["fixed_scope_unverifiable_fails_closed"] = all(
        scope_cases[k][0] == "ScopeUnavailableError" for k in ("error", "missing_systemctl", "timeout")
    )

    # 4) Child-held lock inherited across exec and surviving descendant.
    desc_lock = WORK / "descendant.lock"
    pidfile = WORK / "child.pid"
    gpidfile = WORK / "grandchild.pid"
    resultfile = WORK / "descendant-result.json"
    script2 = (
        "import errno, fcntl, json, os, sys, time\n"
        "lock, pidfile, gpidfile, resultfile = sys.argv[1:5]\n"
        "fd = os.open(lock, os.O_RDWR)\n"
        "blocked = False\n"
        "try:\n"
        "    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)\n"
        "except OSError as e:\n"
        "    blocked = e.errno in (errno.EAGAIN, errno.EACCES)\n"
        "os.close(fd)\n"
        "open(pidfile, 'w').write(str(os.getpid()))\n"
        "g = os.fork()\n"
        "if g == 0:\n"
        "    open(gpidfile, 'w').write(str(os.getpid()))\n"
        "    time.sleep(1.2)\n"
        "    os._exit(0)\n"
        "open(resultfile, 'w').write(json.dumps({'inherited_lock_blocked': blocked, 'child_pid': os.getpid(), 'grandchild_pid': g}))\n"
        "for _ in range(100):\n"
        "    if os.path.exists(gpidfile):\n"
        "        break\n"
        "    time.sleep(0.01)\n"
        "os._exit(0)\n"
    )
    script1 = (
        "import os, sys\n"
        "sys.path.insert(0, %r)\n"
        "import heavy_job as hj\n"
        "from pathlib import Path\n"
        "lock = sys.argv[1]\n"
        "hj.acquire_child_held_lock(Path(lock), {'role': 'scope_child', 'pid': os.getpid()})\n"
        "script2 = sys.argv[2]\n"
        "os.execv(sys.executable, [sys.executable, '-B', '-c', script2, lock, sys.argv[3], sys.argv[4], sys.argv[5]])\n"
    ) % str(REPO / "coordination/scripts")
    proc = subprocess.Popen(
        [sys.executable, "-B", "-c", script1, str(desc_lock), script2,
         str(pidfile), str(gpidfile), str(resultfile)],
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
    )
    try:
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and not (pidfile.exists() and resultfile.exists()):
            time.sleep(0.02)
        proc.wait(timeout=5)
        gpid = int(gpidfile.read_text().strip())
        desc_info = json.loads(resultfile.read_text())
        grandchild_alive_before_probe = process_alive(gpid)
        try:
            with hj.exclusive_job_lock(desc_lock, {"probe": "descendant"}):
                busy_while_grandchild = False
        except hj.LockBusyError:
            busy_while_grandchild = True
        grandchild_alive_at_probe = process_alive(gpid)
        # Wait for the reparented grandchild to exit/reap.
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and process_alive(gpid):
            time.sleep(0.05)
        try:
            with hj.exclusive_job_lock(desc_lock, {"probe": "after-descendant"}):
                free_after_descendant = True
        except hj.HeavyJobError:
            free_after_descendant = False
    finally:
        try:
            if gpidfile.exists():
                os.kill(int(gpidfile.read_text().strip()), signal.SIGKILL)
        except (ProcessLookupError, ValueError):
            pass
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
    out["cases"]["child_lock_exec_descendant"] = {
        "child_result": desc_info,
        "parent_exit_rc": proc.returncode,
        "grandchild_alive_before_probe": grandchild_alive_before_probe,
        "lock_busy_while_grandchild_alive": busy_while_grandchild,
        "grandchild_alive_at_probe": grandchild_alive_at_probe,
        "lock_free_after_descendant_exit": free_after_descendant,
    }
    out["assertions"]["child_lock_inherited_across_exec_and_descendants"] = (
        desc_info.get("inherited_lock_blocked") is True
        and busy_while_grandchild is True
        and grandchild_alive_before_probe is True
        and grandchild_alive_at_probe is True
        and free_after_descendant is True
    )

    # 5) Mocked runner parent death + fixed scope unit args, using scratch lock only.
    fakebin = WORK / "fakebin"
    fakebin.mkdir()
    helper = WORK / "fake_scope_helper.py"
    scripts_path = repr(str(REPO / "coordination/scripts"))
    helper.write_text(
        "import os, sys, time\n"
        "sys.path.insert(0, " + scripts_path + ")\n"
        "import heavy_job as hj\n"
        "from pathlib import Path\n"
        "delay = float(os.environ.get('FAKE_ACQUIRE_DELAY', '0'))\n"
        "if delay:\n"
        "    time.sleep(delay)\n"
        "open(os.environ['FAKE_STARTED_FILE'], 'w').write(str(os.getpid()))\n"
        "hj.acquire_child_held_lock(Path(os.environ['FAKE_LOCK']), {'role': 'scope_child', 'pid': os.getpid()})\n"
        "open(os.environ['FAKE_LOCKED_FILE'], 'w').write(str(os.getpid()))\n"
        "time.sleep(float(os.environ.get('FAKE_SLEEP', '0')))\n"
    )
    fake_systemd = fakebin / "systemd-run"
    fake_systemd.write_text(
        "#!/bin/sh\n"
        "printf '%s\\n' \"$@\" > \"${FAKE_ARGS_FILE:-/dev/null}\"\n"
        "exec /usr/bin/python3 -B \"$FAKE_HELPER\"\n",
        encoding="utf-8",
    )
    fake_systemctl = fakebin / "systemctl"
    fake_systemctl.write_text(
        "#!/bin/sh\n"
        "if [ \"$1\" = \"--user\" ] && [ \"$2\" = \"show-environment\" ]; then exit 0; fi\n"
        "if [ \"$1\" = \"--user\" ] && [ \"$2\" = \"is-active\" ]; then echo inactive; exit 3; fi\n"
        "exit 1\n",
        encoding="utf-8",
    )
    os.chmod(fake_systemd, 0o755)
    os.chmod(fake_systemctl, 0o755)
    base_env = os.environ.copy()
    base_env["PATH"] = f"{fakebin}:/usr/bin:/bin"
    base_env["FAKE_HELPER"] = str(helper)
    base_env["FAKE_ARGS_FILE"] = str(WORK / "scope-args.txt")

    parent_lock = WORK / "parent-death.lock"
    locked_file = WORK / "parent-locked.txt"
    started_file = WORK / "parent-started.txt"
    child_pid_file = WORK / "parent-fake-child.pid"
    env = dict(base_env)
    env.update({
        "FAKE_LOCK": str(parent_lock),
        "FAKE_LOCKED_FILE": str(locked_file),
        "FAKE_STARTED_FILE": str(started_file),
        "FAKE_PID_FILE": str(child_pid_file),
        "FAKE_SLEEP": "3",
        "FAKE_ACQUIRE_DELAY": "0",
    })
    driver = WORK / "mock_runner_driver.py"
    driver.write_text(
        "import sys\n"
        "sys.path.insert(0, " + scripts_path + ")\n"
        "from pathlib import Path\n"
        "import heavy_job as hj\n"
        "hj.preflight_memory = lambda reserve_bytes: {'mocked': True, 'reserve_bytes': reserve_bytes}\n"
        "raise SystemExit(hj.run_heavy_job([sys.executable, '-B', '-c', 'pass'], lock_file=Path(sys.argv[1])))\n",
        encoding="utf-8",
    )
    parent = subprocess.Popen(
        [sys.executable, "-B", str(driver), str(parent_lock)],
        env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    fake_child_pid = None
    try:
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and not locked_file.exists():
            time.sleep(0.02)
        fake_child_pid = int(locked_file.read_text().strip()) if locked_file.exists() else None
        try:
            with hj.exclusive_job_lock(parent_lock, {"probe": "parent-alive"}):
                busy_while_parent = False
        except hj.LockBusyError:
            busy_while_parent = True
        lock_metadata = parent_lock.read_text(encoding="utf-8", errors="replace").strip() if parent_lock.exists() else ""
        parent.kill()
        parent.wait(timeout=5)
        time.sleep(0.15)
        child_alive = False
        if fake_child_pid is not None:
            try:
                os.kill(fake_child_pid, 0)
                child_alive = True
            except ProcessLookupError:
                pass
        try:
            with hj.exclusive_job_lock(parent_lock, {"probe": "parent-dead"}):
                busy_after_parent_death = False
        except hj.LockBusyError:
            busy_after_parent_death = True
        if fake_child_pid is not None:
            try:
                os.kill(fake_child_pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline and process_alive(fake_child_pid):
                time.sleep(0.02)
        try:
            with hj.exclusive_job_lock(parent_lock, {"probe": "child-dead"}):
                free_after_child_death = True
        except hj.HeavyJobError:
            free_after_child_death = False
        args_text = (WORK / "scope-args.txt").read_text(encoding="utf-8") if (WORK / "scope-args.txt").exists() else ""
    finally:
        if parent.poll() is None:
            parent.kill(); parent.wait(timeout=5)
        if fake_child_pid is not None:
            try:
                os.kill(fake_child_pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
    out["cases"]["parent_death_with_child_lock"] = {
        "parent_pid": parent.pid,
        "fake_scope_child_pid": fake_child_pid,
        "busy_while_parent_alive": busy_while_parent,
        "lock_metadata_while_child_runs": lock_metadata,
        "parent_killed_rc": parent.returncode,
        "child_alive_after_parent_death": child_alive,
        "busy_after_parent_death": busy_after_parent_death,
        "free_after_child_death": free_after_child_death,
        "scope_args": args_text.splitlines(),
    }
    out["assertions"]["lock_held_by_scope_child_across_parent_death"] = (
        busy_while_parent is True and child_alive is True
        and busy_after_parent_death is True and free_after_child_death is True
    )
    arg_lines = args_text.splitlines()
    out["assertions"]["fixed_scope_unit_used_in_scope_command"] = (
        f"--unit=bloodos-heavy-{uid}" in arg_lines
        and "--scope-unit" in arg_lines
        and f"bloodos-heavy-{uid}.scope" in arg_lines
    )
    out["assertions"]["child_lock_metadata_role_scope_child"] = '"role": "scope_child"' in lock_metadata

    out["all_assertions_passed"] = all(out["assertions"].values())
    (EVID / "checks.json").write_text(json.dumps(out, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    shutil.rmtree(WORK)
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0 if out["all_assertions_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
