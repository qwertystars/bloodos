#!/usr/bin/env python3
"""Lightweight regression tests for the opt-in memory-bounded heavy job runner."""

from __future__ import annotations

import fcntl
import json
import os
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "coordination" / "scripts" / "heavy_job.py"
sys.path.insert(0, str(ROOT / "coordination" / "scripts"))

import heavy_job as hj  # noqa: E402


def _scratch_dir():
    base = Path.home() / ".cache" / "tmp" / "opencode"
    base.mkdir(parents=True, exist_ok=True)
    return tempfile.TemporaryDirectory(prefix="coord-heavy-test-", dir=str(base))


def _wait_for(path: Path, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists():
            return
        time.sleep(0.02)
    raise AssertionError(f"timed out waiting for {path}")


def _wait_scope_inactive(scope: str, timeout: float = 8.0) -> None:
    deadline = time.monotonic() + timeout
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        try:
            hj.check_fixed_scope_inactive(scope)
            return
        except hj.LockBusyError as exc:
            last_error = exc
            time.sleep(0.05)
    raise AssertionError(f"scope did not become inactive: {scope}: {last_error}")


def _wait_lock_free(lock_path: Path, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not lock_path.exists():
            return
        fd = os.open(lock_path, os.O_RDWR)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(fd, fcntl.LOCK_UN)
            return
        except BlockingIOError:
            time.sleep(0.02)
        finally:
            os.close(fd)
    raise AssertionError(f"lock did not become free: {lock_path}")


def _patched_run_cmd(lock: Path, unit_prefix: str, child: list[str]) -> list[str]:
    """Build a subprocess command that patches only the memory preflight for a harmless test child."""
    argv = ["run", "--lock-file", str(lock), "--unit-prefix", unit_prefix, "--", *child]
    code = (
        "import sys\n"
        f"sys.path.insert(0, {str(SCRIPT.parent)!r})\n"
        "import heavy_job as hj\n"
        "hj.preflight_memory = lambda *a, **k: {"
        "'mem_available_bytes': 10 * 1024**3, "
        "'reserve_bytes': 5 * 1024**3, "
        "'scope_budget_bytes': 4 * 1024**3, "
        "'admission_required_bytes': 9 * 1024**3, "
        "'cgroup_ancestors': []}\n"
        f"raise SystemExit(hj.main({argv!r}))\n"
    )
    return [sys.executable, "-B", "-c", code]


class HeavyJobPreflightTests(unittest.TestCase):
    @staticmethod
    def _write_controls(directory: Path, *, max_value: str, current: str = "0", high: str = "max") -> None:
        (directory / "memory.max").write_text(max_value + "\n", encoding="utf-8")
        (directory / "memory.current").write_text(current + "\n", encoding="utf-8")
        (directory / "memory.high").write_text(high + "\n", encoding="utf-8")
        (directory / "memory.swap.max").write_text("max\n", encoding="utf-8")
        (directory / "pids.max").write_text("512\n", encoding="utf-8")

    @classmethod
    def _make_cgroup(cls, root: Path, *, max_value: str, current: str = "0", high: str = "max") -> tuple[Path, Path]:
        cgroup_root = root / "cgroup"
        parent = cgroup_root / "mid.slice"
        scope = parent / "test.scope"
        scope.mkdir(parents=True)
        cls._write_controls(parent, max_value="max")
        cls._write_controls(scope, max_value=max_value, current=current, high=high)
        self_cgroup = root / "self.cgroup"
        self_cgroup.write_text("0::/mid.slice/test.scope\n", encoding="utf-8")
        return cgroup_root, self_cgroup

    def test_admission_requires_5gib_after_4gib_budget_on_host_and_ancestors(self) -> None:
        with _scratch_dir() as td:
            root = Path(td)
            cgroup_root, self_cgroup = self._make_cgroup(
                root,
                max_value=str(12 * 1024**3),
                current=str(3 * 1024**3),
                high=str(12 * 1024**3),
            )
            meminfo_low = root / "meminfo-low"
            meminfo_low.write_text("MemTotal: 16384000 kB\nMemAvailable: 1048576 kB\n", encoding="utf-8")
            with self.assertRaises(hj.MemoryPreflightError) as ctx:
                hj.preflight_memory(
                    hj.MIN_RESERVE_BYTES,
                    meminfo_path=meminfo_low,
                    cgroup_root=cgroup_root,
                    self_cgroup_path=self_cgroup,
                )
            message = str(ctx.exception)
            self.assertIn("MemAvailable", message)
            self.assertIn("4.00 GiB", message)
            self.assertIn("5.00 GiB", message)
            self.assertIn("refusing heavy job", message)
            with self.assertRaises(hj.MemoryPreflightError):
                hj.preflight_memory(4 * 1024**3, meminfo_path=meminfo_low)

            # 9 GiB admission boundary = 4 GiB job budget + 5 GiB remaining reserve.
            meminfo_short = root / "meminfo-short"
            meminfo_short.write_text(
                f"MemAvailable: {(9 * 1024**2) - 1} kB\n", encoding="utf-8"
            )
            with self.assertRaises(hj.MemoryPreflightError) as ctx:
                hj.preflight_memory(
                    hj.MIN_RESERVE_BYTES,
                    meminfo_path=meminfo_short,
                    cgroup_root=cgroup_root,
                    self_cgroup_path=self_cgroup,
                )
            self.assertIn("after 4.00 GiB", str(ctx.exception))
            self.assertIn("heavy-job budget", str(ctx.exception))

            meminfo_exact = root / "meminfo-exact"
            meminfo_exact.write_text(f"MemAvailable: {9 * 1024**2} kB\n", encoding="utf-8")
            result = hj.preflight_memory(
                hj.MIN_RESERVE_BYTES,
                meminfo_path=meminfo_exact,
                cgroup_root=cgroup_root,
                self_cgroup_path=self_cgroup,
            )
            self.assertEqual(result["admission_required_bytes"], 9 * 1024**3)
            self.assertEqual(result["reserve_bytes"], 5 * 1024**3)
            self.assertEqual(result["cgroup_ancestors"][0]["finite_headroom"]["memory.max"], 9 * 1024**3)

            # One byte less finite-ancestor headroom fails; exact 9 GiB passes.
            (scope := cgroup_root / "mid.slice" / "test.scope")
            (scope / "memory.max").write_text(str(12 * 1024**3 - 1) + "\n", encoding="utf-8")
            with self.assertRaises(hj.MemoryPreflightError) as ctx:
                hj.preflight_memory(
                    hj.MIN_RESERVE_BYTES,
                    meminfo_path=meminfo_exact,
                    cgroup_root=cgroup_root,
                    self_cgroup_path=self_cgroup,
                )
            self.assertIn("cgroup ancestor headroom", str(ctx.exception))
            self.assertIn("refusing heavy job", str(ctx.exception))

            # Root cgroup may omit controllers (documented namespace exception).
            (scope / "memory.max").write_text("max\n", encoding="utf-8")
            result = hj.preflight_memory(
                hj.MIN_RESERVE_BYTES,
                meminfo_path=meminfo_exact,
                cgroup_root=cgroup_root,
                self_cgroup_path=self_cgroup,
            )
            self.assertEqual(result["mem_available_bytes"], 9 * 1024**3)

    def test_invalid_memory_current_and_missing_nonroot_controls_fail_closed(self) -> None:
        with _scratch_dir() as td:
            root = Path(td)
            cgroup_root, self_cgroup = self._make_cgroup(root, max_value="max", current="100")
            good_meminfo = root / "meminfo"
            good_meminfo.write_text(f"MemAvailable: {12 * 1024**2} kB\n", encoding="utf-8")
            scope = cgroup_root / "mid.slice" / "test.scope"
            (scope / "memory.current").write_text("-1\n", encoding="utf-8")
            with self.assertRaises(hj.MemoryPreflightError) as ctx:
                hj.preflight_memory(
                    hj.MIN_RESERVE_BYTES,
                    meminfo_path=good_meminfo,
                    cgroup_root=cgroup_root,
                    self_cgroup_path=self_cgroup,
                )
            self.assertIn("negative memory.current", str(ctx.exception))
            (scope / "memory.current").write_text("not-a-number\n", encoding="utf-8")
            with self.assertRaises(hj.MemoryPreflightError) as ctx:
                hj.preflight_memory(
                    hj.MIN_RESERVE_BYTES,
                    meminfo_path=good_meminfo,
                    cgroup_root=cgroup_root,
                    self_cgroup_path=self_cgroup,
                )
            self.assertIn("unparseable memory.current", str(ctx.exception))

            (scope / "memory.current").write_text("100\n", encoding="utf-8")
            for field in ("memory.max", "memory.current", "memory.high", "memory.swap.max", "pids.max"):
                saved = (scope / field).read_text(encoding="utf-8")
                (scope / field).unlink()
                with self.assertRaises(hj.MemoryPreflightError) as ctx:
                    hj.preflight_memory(
                        hj.MIN_RESERVE_BYTES,
                        meminfo_path=good_meminfo,
                        cgroup_root=cgroup_root,
                        self_cgroup_path=self_cgroup,
                    )
                self.assertIn(f"missing cgroup control {field} at non-root ancestor", str(ctx.exception))
                (scope / field).write_text(saved, encoding="utf-8")

    def test_child_limit_verification_rejects_mismatch_and_wrong_scope(self) -> None:
        with _scratch_dir() as td:
            root = Path(td)
            cgroup_root = root / "cgroup"
            scope_dir = cgroup_root / "user.slice" / "bloodos-heavy-unit.scope"
            scope_dir.mkdir(parents=True)
            values = {
                "memory.max": str(hj.SCOPE_MEMORY_MAX_BYTES),
                "memory.high": str(hj.SCOPE_MEMORY_HIGH_BYTES),
                "memory.swap.max": "0",
                "pids.max": str(hj.SCOPE_TASKS_MAX),
                "memory.current": "4096",
            }
            for name, value in values.items():
                (scope_dir / name).write_text(value + "\n", encoding="utf-8")
            self_cgroup = root / "self.cgroup"
            self_cgroup.write_text("0::/user.slice/bloodos-heavy-unit.scope\n", encoding="utf-8")
            verified = hj.verify_child_limits(
                "bloodos-heavy-unit.scope",
                cgroup_root=cgroup_root,
                self_cgroup_path=self_cgroup,
            )
            self.assertEqual(verified["limits"]["memory.max"], str(hj.SCOPE_MEMORY_MAX_BYTES))

            (scope_dir / "memory.max").write_text(str(8 * 1024**3) + "\n", encoding="utf-8")
            with self.assertRaises(hj.ChildLimitError) as ctx:
                hj.verify_child_limits(
                    "bloodos-heavy-unit.scope",
                    cgroup_root=cgroup_root,
                    self_cgroup_path=self_cgroup,
                )
            self.assertIn("memory.max", str(ctx.exception))
            self.assertIn("refusing heavy work", str(ctx.exception))
            with self.assertRaises(hj.ChildLimitError):
                hj.verify_child_limits(
                    "bloodos-heavy-other.scope",
                    cgroup_root=cgroup_root,
                    self_cgroup_path=self_cgroup,
                )


class HeavyJobRunTests(unittest.TestCase):
    def test_default_lock_path_is_uid_based_and_env_independent(self) -> None:
        with mock.patch.dict(os.environ, {"HOME": "/tmp/home-a", "XDG_RUNTIME_DIR": "/tmp/run-a"}):
            first = hj.default_lock_path()
        with mock.patch.dict(os.environ, {"HOME": "/tmp/home-b", "XDG_RUNTIME_DIR": "/tmp/run-b"}):
            second = hj.default_lock_path()
        with mock.patch.dict(os.environ, {}, clear=True):
            third = hj.default_lock_path()
        self.assertEqual(first, second)
        self.assertEqual(first, third)
        self.assertNotIn("/tmp/home-", str(first))
        self.assertNotIn("/tmp/run-", str(first))
        self.assertEqual(hj.scope_unit_name(), f"bloodos-heavy-{os.getuid()}")

    def test_lock_conflict_is_nonblocking_and_prevents_child(self) -> None:
        with _scratch_dir() as td:
            lock_path = Path(td) / "heavy.lock"
            fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                proc = subprocess.run(
                    [
                        sys.executable,
                        "-B",
                        str(SCRIPT),
                        "run",
                        "--lock-file",
                        str(lock_path),
                        "--",
                        sys.executable,
                        "-B",
                        "-c",
                        "print('SHOULD_NOT_RUN')",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
                os.close(fd)
            self.assertEqual(proc.returncode, hj.EXIT_LOCK_BUSY, proc.stderr)
            self.assertIn("heavy job lock busy", proc.stderr)
            self.assertNotIn("SHOULD_NOT_RUN", proc.stdout)

    def test_harmless_bounded_child_verifies_actual_cgroup_and_serial_env(self) -> None:
        if not shutil.which("systemd-run") or not shutil.which("systemctl"):
            self.skipTest("systemd user scope tooling unavailable")
        with _scratch_dir() as td:
            lock_path = Path(td) / "heavy.lock"
            unit_prefix = f"bloodos-heavy-test-{os.getpid()}-{secrets.token_hex(3)}"
            child_code = (
                "import json, os, pathlib; "
                "rel = [l[3:] for l in pathlib.Path('/proc/self/cgroup').read_text().splitlines() if l.startswith('0::')][0]; "
                "d = pathlib.Path('/sys/fs/cgroup') / rel.lstrip('/'); "
                "print(json.dumps({"
                "'cgroup': rel, "
                "'memory.max': (d/'memory.max').read_text().strip(), "
                "'memory.high': (d/'memory.high').read_text().strip(), "
                "'memory.swap.max': (d/'memory.swap.max').read_text().strip(), "
                "'pids.max': (d/'pids.max').read_text().strip(), "
                "'MAKEFLAGS': os.environ.get('MAKEFLAGS'), "
                "'BLOODOS_HEAVY_SERIAL': os.environ.get('BLOODOS_HEAVY_SERIAL'), "
                "'BLOODOS_BUILD_JOBS': os.environ.get('BLOODOS_BUILD_JOBS')"
                "}))"
            )
            proc = subprocess.run(
                _patched_run_cmd(lock_path, unit_prefix, [sys.executable, "-B", "-c", child_code]),
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            payload = json.loads(proc.stdout.strip().splitlines()[-1])
            self.assertTrue(payload["cgroup"].endswith(f"{unit_prefix}-{os.getuid()}.scope"), payload)
            self.assertEqual(payload["memory.max"], str(hj.SCOPE_MEMORY_MAX_BYTES))
            self.assertEqual(payload["memory.high"], str(hj.SCOPE_MEMORY_HIGH_BYTES))
            self.assertEqual(payload["memory.swap.max"], "0")
            self.assertEqual(payload["pids.max"], str(hj.SCOPE_TASKS_MAX))
            self.assertEqual(payload["MAKEFLAGS"], "-j1")
            self.assertEqual(payload["BLOODOS_HEAVY_SERIAL"], "1")
            self.assertEqual(payload["BLOODOS_BUILD_JOBS"], "1")
            _wait_scope_inactive(f"{unit_prefix}-{os.getuid()}.scope")

    def test_parent_death_keeps_child_held_lock_until_scope_exits(self) -> None:
        if not shutil.which("systemd-run") or not shutil.which("systemctl"):
            self.skipTest("systemd user scope tooling unavailable")
        with _scratch_dir() as td:
            root = Path(td)
            lock_path = root / "heavy.lock"
            ready = root / "child.ready"
            done = root / "child.done"
            unit_prefix = f"bloodos-heavy-death-{os.getpid()}-{secrets.token_hex(3)}"
            scope = f"{unit_prefix}-{os.getuid()}.scope"
            child_code = (
                "import pathlib, time; "
                f"pathlib.Path({str(ready)!r}).write_text('ready'); "
                "time.sleep(1.2); "
                f"pathlib.Path({str(done)!r}).write_text('done')"
            )
            parent = subprocess.Popen(
                _patched_run_cmd(lock_path, unit_prefix, [sys.executable, "-B", "-c", child_code]),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                _wait_for(ready)
                parent.send_signal(signal.SIGKILL)
                parent.wait(timeout=5)
                self.assertFalse(done.exists())
                second = subprocess.run(
                    _patched_run_cmd(
                        lock_path,
                        f"bloodos-heavy-second-{os.getpid()}-{secrets.token_hex(3)}",
                        [sys.executable, "-B", "-c", "print('SECOND_RAN')"],
                    ),
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertEqual(second.returncode, hj.EXIT_LOCK_BUSY, second.stderr)
                self.assertIn("heavy job lock busy", second.stderr)
                self.assertNotIn("SECOND_RAN", second.stdout)
                _wait_for(done, timeout=8)
                _wait_lock_free(lock_path, timeout=5)
                _wait_scope_inactive(scope, timeout=8)
            finally:
                if parent.poll() is None:
                    parent.kill()
                    parent.wait(timeout=5)
                if ready.exists():
                    _wait_for(done, timeout=8)
                _wait_scope_inactive(scope, timeout=8)

    def test_descendant_keeps_fixed_scope_exclusion_after_main_child_exits(self) -> None:
        if not shutil.which("systemd-run") or not shutil.which("systemctl"):
            self.skipTest("systemd user scope tooling unavailable")
        with _scratch_dir() as td:
            root = Path(td)
            lock_path = root / "heavy.lock"
            desc_ready = root / "desc.ready"
            desc_done = root / "desc.done"
            main_done = root / "main.done"
            unit_prefix = f"bloodos-heavy-desc-{os.getpid()}-{secrets.token_hex(3)}"
            scope = f"{unit_prefix}-{os.getuid()}.scope"
            desc_script = root / "descendant.py"
            desc_script.write_text(
                "import pathlib, time\n"
                f"pathlib.Path({str(desc_ready)!r}).write_text('ready')\n"
                "time.sleep(1.5)\n"
                f"pathlib.Path({str(desc_done)!r}).write_text('done')\n",
                encoding="utf-8",
            )
            main_script = root / "main_child.py"
            main_script.write_text(
                "import pathlib, subprocess, sys, time\n"
                f"subprocess.Popen([sys.executable, '-B', {str(desc_script)!r}], close_fds=True)\n"
                f"while not pathlib.Path({str(desc_ready)!r}).exists():\n"
                "    time.sleep(0.01)\n"
                f"pathlib.Path({str(main_done)!r}).write_text('done')\n",
                encoding="utf-8",
            )
            first = subprocess.Popen(
                _patched_run_cmd(lock_path, unit_prefix, [sys.executable, "-B", str(main_script)]),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                _wait_for(main_done)
                _wait_for(desc_ready)
                # Main child has exited and did not pass the lock fd to the descendant
                # (close_fds=True); the fixed active scope must still block new jobs.
                _wait_lock_free(lock_path, timeout=5)
                self.assertFalse(desc_done.exists())
                second = subprocess.run(
                    _patched_run_cmd(
                        lock_path,
                        unit_prefix,
                        [sys.executable, "-B", "-c", "print('DESC_SECOND_RAN')"],
                    ),
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertEqual(second.returncode, hj.EXIT_LOCK_BUSY, second.stderr)
                self.assertIn("already active", second.stderr)
                self.assertNotIn("DESC_SECOND_RAN", second.stdout)
                _wait_for(desc_done, timeout=8)
                first.wait(timeout=8)
                _wait_scope_inactive(scope, timeout=8)
            finally:
                if first.poll() is None:
                    first.kill()
                    first.wait(timeout=5)
                if desc_ready.exists():
                    _wait_for(desc_done, timeout=8)
                _wait_scope_inactive(scope, timeout=8)

    def test_internal_scope_exec_refuses_outside_expected_scope_before_exec(self) -> None:
        with _scratch_dir() as td:
            root = Path(td)
            lock_path = root / "heavy.lock"
            marker = root / "should-not-exist"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(SCRIPT),
                    "__scope-exec",
                    "--lock-file",
                    str(lock_path),
                    "--scope-unit",
                    f"bloodos-heavy-expected-{os.getuid()}.scope",
                    "--",
                    sys.executable,
                    "-B",
                    "-c",
                    f"import pathlib; pathlib.Path({str(marker)!r}).write_text('ran')",
                ],
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(proc.returncode, hj.EXIT_CHILD_LIMITS, proc.stderr)
            self.assertIn("refusing heavy work", proc.stderr)
            self.assertFalse(marker.exists())


if __name__ == "__main__":
    unittest.main()
