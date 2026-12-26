#!/usr/bin/env python3
"""Lightweight tests for the opt-in memory-bounded heavy job runner."""

from __future__ import annotations

import fcntl
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "coordination" / "scripts" / "heavy_job.py"
sys.path.insert(0, str(ROOT / "coordination" / "scripts"))

import heavy_job as hj  # noqa: E402


def _scratch_dir():
    base = Path.home() / ".cache" / "tmp" / "opencode"
    base.mkdir(parents=True, exist_ok=True)
    return tempfile.TemporaryDirectory(prefix="coord-heavy-test-", dir=str(base))


class HeavyJobPreflightTests(unittest.TestCase):
    def test_simulated_low_host_memory_and_cgroup_headroom_fail_closed(self) -> None:
        with _scratch_dir() as td:
            root = Path(td)
            low_meminfo = root / "meminfo-low"
            low_meminfo.write_text("MemTotal:       16384000 kB\nMemAvailable:    1048576 kB\n", encoding="utf-8")
            with self.assertRaises(hj.MemoryPreflightError) as ctx:
                hj.preflight_memory(hj.MIN_RESERVE_BYTES, meminfo_path=low_meminfo)
            message = str(ctx.exception)
            self.assertIn("MemAvailable", message)
            self.assertIn("refusing heavy job", message)
            with self.assertRaises(hj.MemoryPreflightError):
                hj.preflight_memory(4 * 1024**3, meminfo_path=low_meminfo)

            high_meminfo = root / "meminfo-high"
            high_meminfo.write_text("MemTotal:       16384000 kB\nMemAvailable:   12582912 kB\n", encoding="utf-8")
            cgroup_root = root / "cgroup"
            current = cgroup_root / "user.slice" / "test.scope"
            current.mkdir(parents=True)
            (current / "memory.max").write_text(str(6 * 1024**3) + "\n", encoding="utf-8")
            (current / "memory.current").write_text(str(3 * 1024**3) + "\n", encoding="utf-8")
            (current / "memory.high").write_text("max\n", encoding="utf-8")
            (current / "memory.swap.max").write_text("max\n", encoding="utf-8")
            (current / "pids.max").write_text("512\n", encoding="utf-8")
            self_cgroup = root / "self.cgroup"
            self_cgroup.write_text("0::/user.slice/test.scope\n", encoding="utf-8")
            with self.assertRaises(hj.MemoryPreflightError) as ctx:
                hj.preflight_memory(
                    hj.MIN_RESERVE_BYTES,
                    meminfo_path=high_meminfo,
                    cgroup_root=cgroup_root,
                    self_cgroup_path=self_cgroup,
                )
            self.assertIn("cgroup ancestor headroom", str(ctx.exception))
            self.assertIn("refusing heavy job", str(ctx.exception))

            (current / "memory.max").write_text("max\n", encoding="utf-8")
            result = hj.preflight_memory(
                hj.MIN_RESERVE_BYTES,
                meminfo_path=high_meminfo,
                cgroup_root=cgroup_root,
                self_cgroup_path=self_cgroup,
            )
            self.assertEqual(result["mem_available_bytes"], 12 * 1024**3)
            self.assertEqual(result["cgroup_ancestors"][0]["path"], "user.slice/test.scope")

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
            child = (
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
                    child,
                ],
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            payload = json.loads(proc.stdout.strip().splitlines()[-1])
            self.assertTrue(payload["cgroup"].endswith(".scope"), payload)
            self.assertIn("bloodos-heavy-", payload["cgroup"])
            self.assertEqual(payload["memory.max"], str(hj.SCOPE_MEMORY_MAX_BYTES))
            self.assertEqual(payload["memory.high"], str(hj.SCOPE_MEMORY_HIGH_BYTES))
            self.assertEqual(payload["memory.swap.max"], "0")
            self.assertEqual(payload["pids.max"], str(hj.SCOPE_TASKS_MAX))
            self.assertEqual(payload["MAKEFLAGS"], "-j1")
            self.assertEqual(payload["BLOODOS_HEAVY_SERIAL"], "1")
            self.assertEqual(payload["BLOODOS_BUILD_JOBS"], "1")

    def test_internal_scope_exec_refuses_outside_expected_scope_before_exec(self) -> None:
        with _scratch_dir() as td:
            marker = Path(td) / "should-not-exist"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(SCRIPT),
                    "__scope-exec",
                    "--scope-unit",
                    "bloodos-heavy-expected.scope",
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
