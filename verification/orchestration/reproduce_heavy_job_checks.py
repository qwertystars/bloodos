#!/usr/bin/env python3
"""Lightweight mocked/minimal checks for coordination/scripts/heavy_job.py.

Writes evidence under verification/orchestration/heavy-job-evidence/ and uses a
private scratch directory repo-local .bloodos/tmp/heavy-job-review-20261226/checks
removed before exit. No heavy commands, no system changes, no repository edits.
Run with: python3 -B verification/orchestration/reproduce_heavy_job_checks.py
"""

from __future__ import annotations

import json
import os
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
EVID = REPO / "verification/orchestration/heavy-job-evidence"
WORK = REPO / ".bloodos/tmp/heavy-job-review-20261226/checks"
def _private_tmp_base() -> Path:
    _bloodos_private_dir(REPO, _BLOODOS_CHECKOUT_ROOT, "cache", "cache")
    tmp = _bloodos_private_dir(REPO, _BLOODOS_CHECKOUT_ROOT, "tmp", "tmp")
    for key in ("TMPDIR", "TMP", "TEMP"):
        os.environ[key] = str(tmp)
    tempfile.tempdir = str(tmp)
    return tmp


def write_cgroup_tree(root: Path, self_rel: str, values: dict[str, dict[str, str]]) -> tuple[Path, Path]:
    """Create fake cgroup root and /proc/self/cgroup with per-relative-path files."""
    self_file = root.parent / "proc-self-cgroup"
    self_file.write_text(f"0::{self_rel}\n", encoding="utf-8")
    for rel, files in values.items():
        d = root if rel == "." else root / rel.lstrip("/")
        d.mkdir(parents=True, exist_ok=True)
        for name, value in files.items():
            (d / name).write_text(value + "\n", encoding="utf-8")
    return root, self_file


def preflight_case(name: str, *, mem_available_gib: float | None, reserve_gib: float,
                   cgroup_values: dict[str, dict[str, str]] | None = None,
                   self_rel: str = "/test.slice/job.scope") -> tuple[str, str | None]:
    case_dir = WORK / "preflight" / name
    case_dir.mkdir(parents=True, exist_ok=True)
    mem = case_dir / "meminfo"
    if mem_available_gib is None:
        mem.write_text("MemTotal: 16384 kB\n", encoding="utf-8")
    else:
        mem.write_text(
            f"MemTotal:       16777216 kB\nMemAvailable:   {int(mem_available_gib * 1024 * 1024)} kB\n",
            encoding="utf-8",
        )
    root = case_dir / "cgroup"
    if cgroup_values is None:
        cgroup_values = {
            ".": {"memory.max": "max", "memory.high": "max", "memory.current": "1000", "memory.swap.max": "max", "pids.max": "max"},
            "test.slice": {"memory.max": "max", "memory.high": "max", "memory.current": "1000", "memory.swap.max": "max", "pids.max": "max"},
            "test.slice/job.scope": {"memory.max": "max", "memory.high": "max", "memory.current": "1000", "memory.swap.max": "max", "pids.max": "max"},
        }
    root, self_file = write_cgroup_tree(root, self_rel, cgroup_values)
    try:
        result = hj.preflight_memory(
            int(reserve_gib * 1024**3),
            meminfo_path=mem,
            cgroup_root=root,
            self_cgroup_path=self_file,
        )
    except hj.HeavyJobError as exc:
        return type(exc).__name__, str(exc)
    return "ok", json.dumps(result, sort_keys=True)


def verify_child_case(name: str, *, rel: str, files: dict[str, str] | None,
                      expected_scope: str = "job", create_target: bool = True) -> tuple[str, str]:
    case_dir = WORK / "child-limits" / name
    case_dir.mkdir(parents=True, exist_ok=True)
    root = case_dir / "cgroup"
    if files is None:
        files = {
            "memory.max": str(hj.SCOPE_MEMORY_MAX_BYTES),
            "memory.high": str(hj.SCOPE_MEMORY_HIGH_BYTES),
            "memory.swap.max": "0",
            "pids.max": str(hj.SCOPE_TASKS_MAX),
            "memory.current": "12345",
        }
    # The target cgroup directory must exist even when a file is intentionally absent.
    values = {".": {}, rel: files} if create_target else {".": {}}
    root, self_file = write_cgroup_tree(root, f"/{rel}", values)
    try:
        result = hj.verify_child_limits(
            expected_scope, cgroup_root=root, self_cgroup_path=self_file
        )
    except hj.HeavyJobError as exc:
        return type(exc).__name__, str(exc)
    return "ok", json.dumps(result, sort_keys=True)


def main() -> int:
    _private_tmp_base()
    if WORK.exists():
        shutil.rmtree(WORK)
    WORK.mkdir(parents=True)
    EVID.mkdir(parents=True, exist_ok=True)
    out: dict = {"cases": {}, "assertions": {}}

    # --- default_lock_path across HOME/XDG differences ---
    home_a, home_b, xdg_a, xdg_b = WORK / "home-a", WORK / "home-b", WORK / "xdg-a", WORK / "xdg-b"
    home_a.mkdir(); home_b.mkdir(); xdg_a.mkdir(); xdg_b.mkdir()
    xdg_file = WORK / "xdg-not-dir"
    xdg_file.write_text("not a dir", encoding="utf-8")
    original_env = os.environ.copy()
    try:
        def lock_path_with(**env: str) -> str:
            saved = os.environ.copy()
            try:
                os.environ.pop("XDG_RUNTIME_DIR", None)
                os.environ.update(env)
                return str(hj.default_lock_path())
            finally:
                os.environ.clear(); os.environ.update(saved)
        base = {"HOME": str(home_a), "XDG_RUNTIME_DIR": ""}
        p_home_a = lock_path_with(HOME=str(home_a), XDG_RUNTIME_DIR=str(WORK / "missing-xdg"))
        p_home_b = lock_path_with(HOME=str(home_b), XDG_RUNTIME_DIR=str(WORK / "missing-xdg"))
        p_same_xdg_a = lock_path_with(HOME=str(home_a), XDG_RUNTIME_DIR=str(xdg_a))
        p_same_xdg_b = lock_path_with(HOME=str(home_b), XDG_RUNTIME_DIR=str(xdg_a))
        p_xdg_file_a = lock_path_with(HOME=str(home_a), XDG_RUNTIME_DIR=str(xdg_file))
        p_xdg_file_b = lock_path_with(HOME=str(home_b), XDG_RUNTIME_DIR=str(xdg_file))
        p_diff_xdg_a = lock_path_with(HOME=str(home_a), XDG_RUNTIME_DIR=str(xdg_a))
        p_diff_xdg_b = lock_path_with(HOME=str(home_a), XDG_RUNTIME_DIR=str(xdg_b))
        out["cases"]["default_lock_path"] = {
            "HOME_differs_XDG_missing": {"a": p_home_a, "b": p_home_b, "same_path": p_home_a == p_home_b},
            "HOME_differs_XDG_same_existing": {"a": p_same_xdg_a, "b": p_same_xdg_b, "same_path": p_same_xdg_a == p_same_xdg_b},
            "HOME_differs_XDG_non_directory": {"a": p_xdg_file_a, "b": p_xdg_file_b, "same_path": p_xdg_file_a == p_xdg_file_b},
            "XDG_differs_existing": {"a": p_diff_xdg_a, "b": p_diff_xdg_b, "same_path": p_diff_xdg_a == p_diff_xdg_b},
        }
        out["assertions"]["lock_path_differs_across_home_when_xdg_unavailable"] = p_home_a != p_home_b
        out["assertions"]["lock_path_same_when_xdg_same_existing"] = p_same_xdg_a == p_same_xdg_b
        out["assertions"]["lock_path_differs_when_xdg_differs"] = p_diff_xdg_a != p_diff_xdg_b

        # Lock path inside repository rejected.
        try:
            with hj.exclusive_job_lock(REPO / "forbidden-heavy.lock", {"probe": True}):
                pass
            inside_repo = "unexpected-success"
        except hj.HeavyJobError as exc:
            inside_repo = f"{type(exc).__name__}: {exc}"
        out["cases"]["lock_inside_repo"] = inside_repo
        out["assertions"]["lock_inside_repo_rejected"] = inside_repo.startswith("HeavyJobError:")
    finally:
        os.environ.clear(); os.environ.update(original_env)

    # --- preflight memory arithmetic (mocked files) ---
    g = 1024**3
    maxv = "max"
    base_values = {
        ".": {"memory.max": maxv, "memory.high": maxv, "memory.current": "1000", "memory.swap.max": maxv, "pids.max": maxv},
        "test.slice": {"memory.max": maxv, "memory.high": maxv, "memory.current": "1000", "memory.swap.max": maxv, "pids.max": maxv},
        "test.slice/job.scope": {"memory.max": maxv, "memory.high": maxv, "memory.current": "1000", "memory.swap.max": maxv, "pids.max": maxv},
    }

    def vals(**overrides: dict[str, str]) -> dict[str, dict[str, str]]:
        d = {k: dict(v) for k, v in base_values.items()}
        for rel, changes in overrides.items():
            key = "." if rel == "root" else rel.replace("__", "/")
            d.setdefault(key, {}).update(changes)
        return d

    cases = {
        "reserve_below_minimum": preflight_case("reserve-below-min", mem_available_gib=8, reserve_gib=5 - 1 / 1024**2),
        "host_below_5gib": preflight_case("host-below", mem_available_gib=5 - 1 / 1024**2, reserve_gib=5),
        "host_exact_5gib": preflight_case("host-exact", mem_available_gib=5, reserve_gib=5),
        "host_missing_MemAvailable": preflight_case("host-missing", mem_available_gib=None, reserve_gib=5),
        "current_max_headroom_exact_5gib": preflight_case(
            "headroom-exact", mem_available_gib=8, reserve_gib=5,
            cgroup_values=vals(**{"test.slice__job.scope": {"memory.max": str(20 * g), "memory.current": str(15 * g)}}),
        ),
        "current_max_headroom_one_byte_short": preflight_case(
            "headroom-short", mem_available_gib=8, reserve_gib=5,
            cgroup_values=vals(**{"test.slice__job.scope": {"memory.max": str(20 * g), "memory.current": str(15 * g + 1)}}),
        ),
        "ancestor_max_headroom_short": preflight_case(
            "ancestor-short", mem_available_gib=8, reserve_gib=5,
            cgroup_values=vals(**{"test.slice": {"memory.max": str(10 * g), "memory.current": str(6 * g + 1)}}),
        ),
        "ancestor_max_headroom_exact": preflight_case(
            "ancestor-exact", mem_available_gib=8, reserve_gib=5,
            cgroup_values=vals(**{"test.slice": {"memory.max": str(10 * g), "memory.current": str(5 * g)}}),
        ),
        "root_max_headroom_short": preflight_case(
            "root-short", mem_available_gib=8, reserve_gib=5,
            cgroup_values=vals(**{"root": {"memory.max": str(10 * g), "memory.current": str(6 * g)}}),
        ),
        "memory_high_headroom_short": preflight_case(
            "high-short", mem_available_gib=8, reserve_gib=5,
            cgroup_values=vals(**{"test.slice__job.scope": {"memory.high": str(10 * g), "memory.current": str(6 * g)}}),
        ),
        "finte_max_without_current": preflight_case(
            "no-current", mem_available_gib=8, reserve_gib=5,
            cgroup_values={".": {"memory.max": maxv, "memory.high": maxv, "memory.current": "0"},
                           "test.slice": {"memory.max": maxv, "memory.high": maxv, "memory.current": "0"},
                           "test.slice/job.scope": {"memory.max": str(20 * g), "memory.high": maxv}},
        ),
        "malformed_memory_max": preflight_case(
            "malformed-max", mem_available_gib=8, reserve_gib=5,
            cgroup_values=vals(**{"test.slice__job.scope": {"memory.max": "not-a-number"}}),
        ),
        "negative_memory_max": preflight_case(
            "negative-max", mem_available_gib=8, reserve_gib=5,
            cgroup_values=vals(**{"test.slice__job.scope": {"memory.max": "-1"}}),
        ),
        "negative_memory_current_with_finite_max": preflight_case(
            "negative-current", mem_available_gib=8, reserve_gib=5,
            cgroup_values=vals(**{"test.slice__job.scope": {"memory.max": str(20 * g), "memory.current": "-1"}}),
        ),
        "missing_limit_files_treated_unbounded": preflight_case(
            "missing-limit-files", mem_available_gib=8, reserve_gib=5,
            cgroup_values={"test.slice/job.scope": {"memory.current": "123"}},
        ),
    }
    out["cases"]["preflight_memory"] = {
        k: {"result": v[0], "detail": v[1]} for k, v in cases.items()
    }
    out["assertions"]["preflight_reserve_below_min_fails"] = cases["reserve_below_minimum"][0] == "MemoryPreflightError"
    out["assertions"]["preflight_host_below_fails"] = cases["host_below_5gib"][0] == "MemoryPreflightError" and "insufficient host MemAvailable" in (cases["host_below_5gib"][1] or "")
    out["assertions"]["preflight_host_exact_passes"] = cases["host_exact_5gib"][0] == "ok"
    out["assertions"]["preflight_host_missing_fails"] = cases["host_missing_MemAvailable"][0] == "MemoryPreflightError"
    out["assertions"]["preflight_current_exact_passes"] = cases["current_max_headroom_exact_5gib"][0] == "ok"
    out["assertions"]["preflight_current_short_fails"] = cases["current_max_headroom_one_byte_short"][0] == "MemoryPreflightError" and "insufficient cgroup ancestor headroom" in (cases["current_max_headroom_one_byte_short"][1] or "")
    out["assertions"]["preflight_ancestor_short_fails"] = cases["ancestor_max_headroom_short"][0] == "MemoryPreflightError" and "test.slice" in (cases["ancestor_max_headroom_short"][1] or "")
    out["assertions"]["preflight_ancestor_exact_passes"] = cases["ancestor_max_headroom_exact"][0] == "ok"
    out["assertions"]["preflight_root_short_fails"] = cases["root_max_headroom_short"][0] == "MemoryPreflightError" and "at ." in (cases["root_max_headroom_short"][1] or "")
    out["assertions"]["preflight_high_short_fails"] = cases["memory_high_headroom_short"][0] == "MemoryPreflightError"
    out["assertions"]["preflight_finite_without_current_fails"] = cases["finte_max_without_current"][0] == "MemoryPreflightError"
    out["assertions"]["preflight_malformed_max_fails"] = cases["malformed_memory_max"][0] == "MemoryPreflightError"
    out["assertions"]["preflight_negative_max_fails"] = cases["negative_memory_max"][0] == "MemoryPreflightError"
    out["observations"] = {
        "negative_memory_current_accepted_with_finite_max": cases["negative_memory_current_with_finite_max"][0] == "ok",
        "missing_limit_files_treated_unbounded": cases["missing_limit_files_treated_unbounded"][0] == "ok",
        "negative_current_detail": cases["negative_memory_current_with_finite_max"][1],
        "missing_limit_detail": cases["missing_limit_files_treated_unbounded"][1],
    }

    # --- verify_child_limits mocked cgroup files ---
    vc = {
        "valid": verify_child_case("valid", rel="user.slice/job.scope", files=None),
        "without_dot_scope_argument": verify_child_case("valid-no-dot", rel="user.slice/job.scope", files=None, expected_scope="job"),
        "wrong_scope": verify_child_case("wrong-scope", rel="user.slice/other.scope", files=None),
        "missing_dir": verify_child_case("missing-dir", rel="user.slice/absent.scope", files=None, create_target=False),
        "missing_memory_max": verify_child_case("missing-max", rel="user.slice/job.scope", files={k: v for k, v in {
            "memory.max": str(hj.SCOPE_MEMORY_MAX_BYTES), "memory.high": str(hj.SCOPE_MEMORY_HIGH_BYTES),
            "memory.swap.max": "0", "pids.max": str(hj.SCOPE_TASKS_MAX)}.items() if k != "memory.max"}),
        "wrong_memory_max": verify_child_case("wrong-max", rel="user.slice/job.scope", files={
            "memory.max": "max", "memory.high": str(hj.SCOPE_MEMORY_HIGH_BYTES), "memory.swap.max": "0", "pids.max": str(hj.SCOPE_TASKS_MAX)}),
        "wrong_memory_high": verify_child_case("wrong-high", rel="user.slice/job.scope", files={
            "memory.max": str(hj.SCOPE_MEMORY_MAX_BYTES), "memory.high": str(hj.SCOPE_MEMORY_HIGH_BYTES + 1), "memory.swap.max": "0", "pids.max": str(hj.SCOPE_TASKS_MAX)}),
        "nonzero_swap": verify_child_case("nonzero-swap", rel="user.slice/job.scope", files={
            "memory.max": str(hj.SCOPE_MEMORY_MAX_BYTES), "memory.high": str(hj.SCOPE_MEMORY_HIGH_BYTES), "memory.swap.max": "1", "pids.max": str(hj.SCOPE_TASKS_MAX)}),
        "wrong_tasks_max": verify_child_case("wrong-tasks", rel="user.slice/job.scope", files={
            "memory.max": str(hj.SCOPE_MEMORY_MAX_BYTES), "memory.high": str(hj.SCOPE_MEMORY_HIGH_BYTES), "memory.swap.max": "0", "pids.max": "257"}),
    }
    out["cases"]["verify_child_limits"] = {k: {"result": v[0], "detail": v[1]} for k, v in vc.items()}
    out["assertions"]["verify_child_valid_passes"] = vc["valid"][0] == "ok"
    out["assertions"]["verify_child_all_rejections_fail_closed"] = all(
        vc[k][0] == "ChildLimitError"
        for k in ("wrong_scope", "missing_dir", "missing_memory_max", "wrong_memory_max",
                  "wrong_memory_high", "nonzero_swap", "wrong_tasks_max")
    )

    # --- serial env verification inside __scope-exec path (exec mocked) ---
    serial_results = {}
    saved_env = os.environ.copy()
    saved_verify = hj.verify_child_limits
    saved_execvp = hj.os.execvp
    try:
        def fake_verify(scope):
            return {"scope": scope, "limits": {"mocked": True}}
        calls = []
        def fake_execvp(prog, argv):
            calls.append([prog, argv])
            return None
        hj.verify_child_limits = fake_verify
        hj.os.execvp = fake_execvp
        # good env
        os.environ.clear(); os.environ.update(saved_env); os.environ.update(hj.SERIAL_ENV)
        try:
            r = hj._run_inside_scope("myscope.scope", ["true"])
            serial_results["all_serial_env_set"] = {"return": r, "execvp_called": bool(calls), "calls": calls}
        except hj.HeavyJobError as exc:
            serial_results["all_serial_env_set"] = {"error": f"{type(exc).__name__}: {exc}"}
        # missing serial env key
        calls.clear()
        os.environ.clear(); os.environ.update(saved_env); os.environ.update(hj.SERIAL_ENV)
        os.environ.pop("MAKEFLAGS", None)
        try:
            hj._run_inside_scope("myscope.scope", ["touch", str(WORK / "MUST_NOT_BE_CREATED")])
            serial_results["missing_MAKEFLAGS"] = {"unexpected": "no error"}
        except hj.HeavyJobError as exc:
            serial_results["missing_MAKEFLAGS"] = {
                "error": f"{type(exc).__name__}: {exc}",
                "execvp_called": bool(calls),
                "file_created": (WORK / "MUST_NOT_BE_CREATED").exists(),
            }
        # wrong serial env value
        calls.clear()
        os.environ.clear(); os.environ.update(saved_env); os.environ.update(hj.SERIAL_ENV)
        os.environ["CMAKE_BUILD_PARALLEL_LEVEL"] = "2"
        try:
            hj._run_inside_scope("myscope.scope", ["touch", str(WORK / "MUST_NOT_BE_CREATED_2")])
            serial_results["wrong_CMAKE_LEVEL"] = {"unexpected": "no error"}
        except hj.HeavyJobError as exc:
            serial_results["wrong_CMAKE_LEVEL"] = {
                "error": f"{type(exc).__name__}: {exc}",
                "execvp_called": bool(calls),
                "file_created": (WORK / "MUST_NOT_BE_CREATED_2").exists(),
            }
    finally:
        os.environ.clear(); os.environ.update(saved_env)
        hj.verify_child_limits = saved_verify
        hj.os.execvp = saved_execvp
    out["cases"]["serial_env_verification"] = serial_results
    out["assertions"]["serial_env_good_execs"] = serial_results.get("all_serial_env_set", {}).get("execvp_called") is True
    out["assertions"]["serial_env_missing_fails_before_exec"] = (
        serial_results.get("missing_MAKEFLAGS", {}).get("error", "").startswith("ChildLimitError:")
        and serial_results["missing_MAKEFLAGS"].get("execvp_called") is False
        and serial_results["missing_MAKEFLAGS"].get("file_created") is False
    )
    out["assertions"]["serial_env_wrong_fails_before_exec"] = (
        serial_results.get("wrong_CMAKE_LEVEL", {}).get("error", "").startswith("ChildLimitError:")
        and serial_results["wrong_CMAKE_LEVEL"].get("execvp_called") is False
        and serial_results["wrong_CMAKE_LEVEL"].get("file_created") is False
    )

    # --- systemd scope availability fail-closed (mocked shutil.which/subprocess) ---
    mock_scope = {}
    with mock.patch.object(hj.shutil, "which") as which:
        which.return_value = None
        try:
            hj.check_systemd_user_scope(); mock_scope["missing_systemd_run"] = "unexpected-success"
        except hj.HeavyJobError as exc:
            mock_scope["missing_systemd_run"] = f"{type(exc).__name__}: {exc}"
    with mock.patch.object(hj.shutil, "which", side_effect=lambda name: "/bin/systemd-run" if name == "systemd-run" else None):
        try:
            hj.check_systemd_user_scope(); mock_scope["missing_systemctl"] = "unexpected-success"
        except hj.HeavyJobError as exc:
            mock_scope["missing_systemctl"] = f"{type(exc).__name__}: {exc}"
    with mock.patch.object(hj.shutil, "which", return_value="/usr/bin/mock"), \
         mock.patch.object(hj.subprocess, "run", side_effect=subprocess.TimeoutExpired(["systemctl"], 8)):
        try:
            hj.check_systemd_user_scope(); mock_scope["systemctl_timeout"] = "unexpected-success"
        except hj.HeavyJobError as exc:
            mock_scope["systemctl_timeout"] = f"{type(exc).__name__}: {exc}"
    with mock.patch.object(hj.shutil, "which", return_value="/usr/bin/mock"), \
         mock.patch.object(hj.subprocess, "run", return_value=subprocess.CompletedProcess(["systemctl"], 1, "", "no bus")):
        try:
            hj.check_systemd_user_scope(); mock_scope["systemctl_failure"] = "unexpected-success"
        except hj.HeavyJobError as exc:
            mock_scope["systemctl_failure"] = f"{type(exc).__name__}: {exc}"
    with mock.patch.object(hj.shutil, "which", side_effect=lambda name: f"/usr/bin/{name}"), \
         mock.patch.object(hj.subprocess, "run", return_value=subprocess.CompletedProcess(["systemctl"], 0, "HOME=/x\n", "")):
        try:
            mock_scope["success"] = hj.check_systemd_user_scope()
        except hj.HeavyJobError as exc:
            mock_scope["success"] = f"{type(exc).__name__}: {exc}"
    out["cases"]["systemd_scope_fail_closed"] = mock_scope
    out["assertions"]["systemd_scope_fail_closed"] = (
        all(mock_scope[k].startswith("ScopeUnavailableError:") for k in
            ("missing_systemd_run", "missing_systemctl", "systemctl_timeout", "systemctl_failure"))
        and mock_scope["success"] == "/usr/bin/systemd-run"
    )

    # --- CLI lock busy / parent-exit lifetime with mocked systemd-run/systemctl ---
    fakebin = WORK / "fakebin"
    fakebin.mkdir()
    fake_systemd = fakebin / "systemd-run"
    fake_systemd.write_text(
        "#!/bin/sh\n"
        "if [ -n \"${FAKE_PID_FILE:-}\" ]; then printf '%s\\n' \"$$\" > \"$FAKE_PID_FILE\"; fi\n"
        "if [ \"${FAKE_SLEEP:-0}\" != \"0\" ]; then exec sleep \"$FAKE_SLEEP\"; fi\n"
        "exit \"${FAKE_RC:-0}\"\n",
        encoding="utf-8",
    )
    fake_systemctl = fakebin / "systemctl"
    fake_systemctl.write_text("#!/bin/sh\nexit \"${FAKE_SYSTEMCTL_RC:-0}\"\n", encoding="utf-8")
    os.chmod(fake_systemd, 0o755); os.chmod(fake_systemctl, 0o755)
    env_base = os.environ.copy()
    env_base["PATH"] = f"{fakebin}:/usr/bin:/bin"
    env_base.pop("XDG_RUNTIME_DIR", None)
    env_base["HOME"] = str(home_a)
    lock_file = WORK / "lock-lifetime.lock"
    pid_file = WORK / "fake-systemd.pid"

    def launch(extra_env: dict[str, str] | None = None, lock: Path | None = lock_file, args: list[str] | None = None, capture: bool = True) -> subprocess.Popen:
        env = dict(env_base)
        if extra_env:
            env.update(extra_env)
        cmd = [sys.executable, "-B", str(HEAVY), "run"]
        if lock is not None:
            cmd += ["--lock-file", str(lock)]
        cmd += ["--", sys.executable, "-B", "-c", "pass"]
        if args:
            cmd = args
        out = subprocess.PIPE if capture else subprocess.DEVNULL
        return subprocess.Popen(cmd, env=env, stdout=out, stderr=out, text=True)

    # Hold lock while parent alive; second job must fail with 75.
    p1 = launch({"FAKE_SLEEP": "3", "FAKE_PID_FILE": str(pid_file)}, capture=False)
    t0 = time.monotonic()
    for _ in range(100):
        if pid_file.exists():
            break
        time.sleep(0.02)
    p1_pid = int(pid_file.read_text().strip()) if pid_file.exists() else None
    p2 = launch({"FAKE_SLEEP": "0"})
    p2_out, p2_err = p2.communicate(timeout=5)
    busy = {
        "rc": p2.returncode,
        "stderr": p2_err.strip(),
        "elapsed_ms": round((time.monotonic() - t0) * 1000, 2),
    }
    # Kill the parent (not the fake scope child) and verify the lock is released while child survives.
    p1.kill()
    p1_out, p1_err = p1.communicate(timeout=5)
    time.sleep(0.15)
    child_alive_after_parent_exit = False
    if p1_pid is not None:
        try:
            os.kill(p1_pid, 0)
            child_alive_after_parent_exit = True
        except ProcessLookupError:
            pass
    metadata_before_second = lock_file.read_text(encoding="utf-8", errors="replace").strip() if lock_file.exists() else None
    p3 = launch({"FAKE_SLEEP": "0"})
    p3_out, p3_err = p3.communicate(timeout=5)
    p3_while_old_child_alive = False
    if p1_pid is not None:
        try:
            os.kill(p1_pid, 0)
            p3_while_old_child_alive = True
        except ProcessLookupError:
            pass
    if p1_pid is not None:
        try:
            os.kill(p1_pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    out["cases"]["lock_lifetime_parent_exit"] = {
        "first_parent_pid": p1.pid,
        "fake_scope_child_pid": p1_pid,
        "second_job_while_parent_alive": busy,
        "first_parent_killed_rc": p1.returncode,
        "child_alive_after_parent_exit": child_alive_after_parent_exit,
        "lock_metadata_after_parent_exit": metadata_before_second,
        "second_job_after_parent_exit": {"rc": p3.returncode, "stdout": p3_out.strip(), "stderr": p3_err.strip()},
        "old_child_still_alive_after_second_job_acquired": p3_while_old_child_alive,
    }
    out["assertions"]["lock_busy_while_parent_alive"] = busy["rc"] == 75 and "lock busy" in busy["stderr"]
    out["assertions"]["lock_released_on_parent_exit_while_child_runs"] = (
        child_alive_after_parent_exit and p3.returncode == 0 and p3_while_old_child_alive
    )

    # Different HOME (XDG unavailable) lets two jobs acquire different locks concurrently.
    live_a, live_b = WORK / "live-home-a", WORK / "live-home-b"
    live_a.mkdir(); live_b.mkdir()
    pid_a, pid_b = WORK / "pid-a", WORK / "pid-b"
    start_a = time.monotonic()
    pa = subprocess.Popen(
        [sys.executable, "-B", str(HEAVY), "run", "--", sys.executable, "-B", "-c", "pass"],
        env={**env_base, "HOME": str(live_a), "FAKE_SLEEP": "0.5", "FAKE_PID_FILE": str(pid_a)},
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    pb = subprocess.Popen(
        [sys.executable, "-B", str(HEAVY), "run", "--", sys.executable, "-B", "-c", "pass"],
        env={**env_base, "HOME": str(live_b), "FAKE_SLEEP": "0.5", "FAKE_PID_FILE": str(pid_b)},
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    oa, ea = pa.communicate(timeout=10); ob, eb = pb.communicate(timeout=10)
    total_ms = round((time.monotonic() - start_a) * 1000, 2)
    lock_a = live_a / ".cache/tmp/opencode/bloodos-coordination-heavy-job.lock"
    lock_b = live_b / ".cache/tmp/opencode/bloodos-coordination-heavy-job.lock"
    out["cases"]["lock_different_HOME"] = {
        "rc_a": pa.returncode, "rc_b": pb.returncode,
        "stderr_a": ea.strip(), "stderr_b": eb.strip(),
        "lock_a_exists": lock_a.exists(), "lock_b_exists": lock_b.exists(),
        "lock_a": str(lock_a), "lock_b": str(lock_b),
        "same_lock_path": lock_a == lock_b,
        "both_finished_total_ms": total_ms,
    }
    out["assertions"]["different_HOME_breaks_user_wide_lock"] = (
        pa.returncode == 0 and pb.returncode == 0 and lock_a.exists() and lock_b.exists() and lock_a != lock_b
    )

    # Missing systemd-run fails closed with exit 77 and releases the lock.
    empty_bin = WORK / "empty-bin"
    empty_bin.mkdir()
    fallback_lock = WORK / "fallback-fail.lock"
    fail_env = dict(env_base); fail_env["PATH"] = str(empty_bin)
    pf = subprocess.run(
        [sys.executable, "-B", str(HEAVY), "run", "--lock-file", str(fallback_lock), "--", sys.executable, "-B", "-c", "pass"],
        env=fail_env, capture_output=True, text=True, timeout=10,
    )
    try:
        with hj.exclusive_job_lock(fallback_lock, {"probe": "after-failure"}):
            released = True
    except hj.HeavyJobError:
        released = False
    out["cases"]["missing_systemd_run_cli"] = {
        "rc": pf.returncode, "stderr": pf.stderr.strip(), "lock_released": released,
    }
    out["assertions"]["missing_systemd_run_fails_closed_and_releases_lock"] = (
        pf.returncode == hj.EXIT_SCOPE and pf.stderr.strip().startswith("heavy-job: systemd-run not found")
        and released
    )

    # Fake systemd-run return code propagation (minimal mocked child).
    prc = subprocess.run(
        [sys.executable, "-B", str(HEAVY), "run", "--lock-file", str(WORK / "rc.lock"), "--", sys.executable, "-B", "-c", "pass"],
        env={**env_base, "FAKE_RC": "42"}, capture_output=True, text=True, timeout=10,
    )
    out["cases"]["fake_scope_return_code"] = {"rc": prc.returncode}
    out["assertions"]["scope_return_code_propagated"] = prc.returncode == 42

    out["all_assertions_passed"] = all(out["assertions"].values())
    (EVID / "checks.json").write_text(json.dumps(out, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    shutil.rmtree(WORK)
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0 if out["all_assertions_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
