#!/usr/bin/env python3
"""Lightweight regression tests for the opt-in memory-bounded heavy job runner."""

from __future__ import annotations

import contextlib
import fcntl
import io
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
    base = ROOT / ".bloodos" / "tmp"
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


class HeavyJobMonitorTests(unittest.TestCase):
    SCOPE_REL = "user.slice/user-1000.slice/user@1000.service/session-2.scope"
    GIB = 1024**3

    def _write_pressure(
        self,
        path: Path,
        *,
        some_avg10: float = 0.0,
        some_avg60: float = 0.0,
        some_avg300: float = 0.0,
        some_total: int = 0,
        full_avg10: float = 0.0,
        full_avg60: float = 0.0,
        full_avg300: float = 0.0,
        full_total: int = 0,
    ) -> None:
        path.write_text(
            f"some avg10={some_avg10:.2f} avg60={some_avg60:.2f} "
            f"avg300={some_avg300:.2f} total={some_total}\n"
            f"full avg10={full_avg10:.2f} avg60={full_avg60:.2f} "
            f"avg300={full_avg300:.2f} total={full_total}\n",
            encoding="utf-8",
        )

    def _write_cgroup_controls(
        self,
        directory: Path,
        *,
        current: int,
        maximum: int | None = 40 * GIB,
        high: int | None = 40 * GIB,
        some_avg10: float = 0.0,
        full_avg10: float = 0.0,
        some_total: int = 0,
        full_total: int = 0,
    ) -> None:
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "memory.current").write_text(f"{current}\n", encoding="utf-8")
        (directory / "memory.max").write_text(
            ("max" if maximum is None else str(maximum)) + "\n", encoding="utf-8"
        )
        (directory / "memory.high").write_text(
            ("max" if high is None else str(high)) + "\n", encoding="utf-8"
        )
        self._write_pressure(
            directory / "memory.pressure",
            some_avg10=some_avg10,
            full_avg10=full_avg10,
            some_total=some_total,
            full_total=full_total,
        )

    def _make_monitor_fixture(self, root: Path) -> dict[str, object]:
        cgroup_root = root / "cgroup"
        currents = {
            "user.slice": 3 * self.GIB,
            "user.slice/user-1000.slice": 3 * self.GIB,
            "user.slice/user-1000.slice/user@1000.service": 3 * self.GIB,
            self.SCOPE_REL: 2 * self.GIB,
        }
        for rel, current in currents.items():
            self._write_cgroup_controls(cgroup_root / rel, current=current)
        meminfo = root / "meminfo"
        meminfo.write_text(
            f"MemTotal: {32 * 1024**2} kB\n"
            f"MemAvailable: {20 * 1024**2} kB\n"
            f"SwapTotal: {2 * 1024**2} kB\n"
            f"SwapFree: {2 * 1024**2} kB\n",
            encoding="utf-8",
        )
        pressure_path = root / "pressure-memory"
        self._write_pressure(pressure_path)
        self_cgroup = root / "self.cgroup"
        self_cgroup.write_text(f"0::/{self.SCOPE_REL}\n", encoding="utf-8")
        return {
            "cgroup_root": cgroup_root,
            "meminfo": meminfo,
            "pressure_path": pressure_path,
            "self_cgroup": self_cgroup,
        }

    def _capture(self, fixture: dict[str, object]) -> dict[str, object]:
        return hj.capture_monitor_baseline(
            meminfo_path=Path(fixture["meminfo"]),
            pressure_path=Path(fixture["pressure_path"]),
            cgroup_root=Path(fixture["cgroup_root"]),
            self_cgroup_path=Path(fixture["self_cgroup"]),
        )

    def _write_meminfo(
        self,
        path: Path,
        *,
        available: int = 20 * 1024**3,
        swap_total: int = 2 * 1024**3,
        swap_free: int = 2 * 1024**3,
    ) -> None:
        path.write_text(
            f"MemAvailable: {available // 1024} kB\n"
            f"SwapTotal: {swap_total // 1024} kB\n"
            f"SwapFree: {swap_free // 1024} kB\n",
            encoding="utf-8",
        )

    def test_monitor_capture_refuses_missing_observability_and_non_scope_caller(self) -> None:
        with _scratch_dir() as td:
            root = Path(td)
            fixture = self._make_monitor_fixture(root)
            cgroup_root = Path(fixture["cgroup_root"])
            meminfo = Path(fixture["meminfo"])
            self_cgroup = Path(fixture["self_cgroup"])
            baseline = self._capture(fixture)
            self.assertEqual(baseline["caller_cgroup"], f"/{self.SCOPE_REL}")
            self.assertTrue(any(record["is_slice"] for record in baseline["cgroups"][1:]))

            scope_dir = cgroup_root / self.SCOPE_REL
            for field in ("memory.current", "memory.max", "memory.high", "memory.pressure"):
                saved = (scope_dir / field).read_text(encoding="utf-8")
                (scope_dir / field).unlink()
                with self.assertRaises(hj.MonitorObservabilityError) as ctx:
                    self._capture(fixture)
                self.assertIn("observability", str(ctx.exception))
                (scope_dir / field).write_text(saved, encoding="utf-8")

            # Explicit user@ service and user slice memory.pressure are sampled/required.
            for rel in (
                "user.slice",
                "user.slice/user-1000.slice",
                "user.slice/user-1000.slice/user@1000.service",
            ):
                pressure_path = cgroup_root / rel / "memory.pressure"
                saved_pressure = pressure_path.read_text(encoding="utf-8")
                pressure_path.unlink()
                with self.assertRaises(hj.MonitorObservabilityError):
                    self._capture(fixture)
                pressure_path.write_text(saved_pressure, encoding="utf-8")

            slice_high = cgroup_root / "user.slice/user-1000.slice/memory.high"
            saved_high = slice_high.read_text(encoding="utf-8")
            slice_high.unlink()
            with self.assertRaises(hj.MonitorObservabilityError):
                self._capture(fixture)
            slice_high.write_text(saved_high, encoding="utf-8")

            pressure_path = Path(fixture["pressure_path"])
            good_pressure = pressure_path.read_text(encoding="utf-8")
            pressure_path.unlink()
            with self.assertRaises(hj.MonitorObservabilityError) as ctx:
                self._capture(fixture)
            self.assertIn("memory pressure", str(ctx.exception))
            pressure_path.write_text(good_pressure, encoding="utf-8")
            for malformed in (
                "some avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
                "some avg10=nan avg60=0.00 avg300=0.00 total=0\n"
                "full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
                "some avg10=0.00 avg60=0.00 avg300=0.00 total=-1\n"
                "full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
                "some avg10=0.00 avg60=0.00 total=0\n"
                "full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
            ):
                pressure_path.write_text(malformed, encoding="utf-8")
                with self.assertRaises(hj.MonitorObservabilityError):
                    self._capture(fixture)
            pressure_path.write_text(good_pressure, encoding="utf-8")

            good_meminfo = meminfo.read_text(encoding="utf-8")
            meminfo.write_text(
                "MemAvailable: 20971520 kB\nSwapTotal: 2097152 kB\n", encoding="utf-8"
            )
            with self.assertRaises(hj.MonitorObservabilityError) as ctx:
                self._capture(fixture)
            self.assertIn("SwapFree", str(ctx.exception))
            meminfo.write_text(good_meminfo, encoding="utf-8")

            # Caller at cgroup root or outside a .scope is not an observable original scope.
            self_cgroup.write_text("0::/\n", encoding="utf-8")
            with self.assertRaises(hj.MonitorObservabilityError):
                self._capture(fixture)
            nonscope = "user.slice/user-1000.slice/session-2"
            self._write_cgroup_controls(cgroup_root / nonscope, current=self.GIB)
            self_cgroup.write_text(f"0::/{nonscope}\n", encoding="utf-8")
            with self.assertRaises(hj.MonitorObservabilityError) as ctx:
                self._capture(fixture)
            self.assertIn("not a scope", str(ctx.exception))

            # A scope with no observable slice ancestor is also refused.
            self_cgroup.write_text("0::/test.scope\n", encoding="utf-8")
            self._write_cgroup_controls(cgroup_root / "test.scope", current=self.GIB)
            with self.assertRaises(hj.MonitorObservabilityError) as ctx:
                self._capture(fixture)
            self.assertIn("slice", str(ctx.exception))

    def test_monitor_detects_session_growth_slice_pressure_host_memory_and_swap(self) -> None:
        with _scratch_dir() as td:
            root = Path(td)
            fixture = self._make_monitor_fixture(root)
            baseline = self._capture(fixture)
            reserve = 5 * self.GIB
            safe = hj.collect_monitor_sample(baseline)
            self.assertFalse(hj.evaluate_monitor_sample(baseline, safe, reserve)["unsafe"])

            caller_dir = Path(fixture["cgroup_root"]) / self.SCOPE_REL
            caller_base = 2 * self.GIB
            (caller_dir / "memory.current").write_text(
                f"{caller_base + hj.CALLER_SESSION_GROWTH_LIMIT_BYTES}\n", encoding="utf-8"
            )
            result = hj.evaluate_monitor_sample(
                baseline, hj.collect_monitor_sample(baseline), reserve
            )
            self.assertTrue(any(r.startswith("caller_session_growth:") for r in result["reasons"]))
            (caller_dir / "memory.current").write_text(f"{caller_base}\n", encoding="utf-8")

            slice_dir = Path(fixture["cgroup_root"]) / "user.slice/user-1000.slice"
            (slice_dir / "memory.current").write_text(
                f"{3 * self.GIB + hj.USER_SLICE_GROWTH_LIMIT_BYTES}\n", encoding="utf-8"
            )
            result = hj.evaluate_monitor_sample(
                baseline, hj.collect_monitor_sample(baseline), reserve
            )
            self.assertTrue(any(r.startswith("user_slice_growth:") for r in result["reasons"]))
            (slice_dir / "memory.current").write_text(f"{3 * self.GIB}\n", encoding="utf-8")

            meminfo = Path(fixture["meminfo"])
            self._write_meminfo(meminfo, available=4 * self.GIB)
            result = hj.evaluate_monitor_sample(
                baseline, hj.collect_monitor_sample(baseline), reserve
            )
            self.assertIn("host_mem_available_below_reserve", " ".join(result["reasons"]))
            self._write_meminfo(meminfo, swap_free=256 * 1024**2)
            result = hj.evaluate_monitor_sample(
                baseline, hj.collect_monitor_sample(baseline), reserve
            )
            self.assertTrue(any(r.startswith("host_swap_free_below_min:") for r in result["reasons"]))
            self.assertTrue(any(r.startswith("host_swap_growth:") for r in result["reasons"]))
            self._write_meminfo(meminfo)

            (caller_dir / "memory.high").write_text(
                f"{caller_base + reserve - 1}\n", encoding="utf-8"
            )
            result = hj.evaluate_monitor_sample(
                baseline, hj.collect_monitor_sample(baseline), reserve
            )
            self.assertTrue(
                any(r.startswith("memory_high_bytes_headroom_below_reserve:") for r in result["reasons"])
            )
            (caller_dir / "memory.high").write_text(f"{40 * self.GIB}\n", encoding="utf-8")

            self._write_meminfo(meminfo)
            (caller_dir / "memory.current").unlink()
            with self.assertRaises(hj.MonitorObservabilityError):
                hj.collect_monitor_sample(baseline)

            self._write_cgroup_controls(caller_dir, current=caller_base)
            sample = hj.collect_monitor_sample(baseline)
            self.assertFalse(hj.evaluate_monitor_sample(baseline, sample, reserve)["unsafe"])
            meminfo.write_text(
                f"MemAvailable: {20 * 1024**2} kB\nSwapTotal: {2 * 1024**2} kB\n",
                encoding="utf-8",
            )
            with self.assertRaises(hj.MonitorObservabilityError):
                hj.collect_monitor_sample(baseline)

    def test_monitor_stops_after_sustained_unsafe_samples_and_observability_loss(self) -> None:
        class FakeProc:
            pid = 999999

            def __init__(self) -> None:
                self.returncode = None

            def poll(self):
                return self.returncode

            def wait(self, timeout=None):
                raise subprocess.TimeoutExpired("fake-child", timeout)

        with _scratch_dir() as td:
            root = Path(td)
            fixture = self._make_monitor_fixture(root)
            baseline = self._capture(fixture)
            unsafe_sample = hj.collect_monitor_sample(baseline)
            unsafe_sample["host"]["mem_available_bytes"] = 1 * self.GIB

            result = hj.monitor_job_process(
                FakeProc(),
                "bloodos-heavy-test.scope",
                baseline,
                5 * self.GIB,
                interval=0,
                unsafe_samples=3,
                sample_fn=lambda _baseline: unsafe_sample,
            )
            self.assertTrue(result["stopped"])
            self.assertEqual(result["stop_reason"], "sustained_unsafe_conditions")
            self.assertEqual(result["sample_count"], 3)
            self.assertLessEqual(len(result["events"]), hj.MONITOR_MAX_EVENTS)
            self.assertEqual(result["stats"]["max_unsafe_streak"], 3)

            def lost(_baseline):
                raise hj.MonitorObservabilityError("missing observability during job")

            loss = hj.monitor_job_process(
                FakeProc(),
                "bloodos-heavy-test.scope",
                baseline,
                5 * self.GIB,
                interval=0,
                sample_fn=lost,
            )
            self.assertTrue(loss["stopped"])
            self.assertEqual(loss["stop_reason"], "observability_lost")
            self.assertEqual(loss["sample_count"], 1)

        diagnostics = hj.format_monitor_diagnostics(
            baseline,
            "bloodos-heavy-test.scope",
            5 * self.GIB,
            result,
            {"actions": ["owned_scope:SIGTERM:rc=0"]},
        )
        self.assertLessEqual(len(diagnostics.encode("utf-8")), hj.MONITOR_DIAGNOSTICS_MAX_BYTES)
        payload = json.loads(diagnostics)
        self.assertEqual(payload["stop_reason"], "sustained_unsafe_conditions")
        self.assertLessEqual(len(payload["events"]), hj.MONITOR_MAX_EVENTS)

    def _make_owned_fixture(
        self,
        root: Path,
        scope: str,
        *,
        pid: int = 1234,
        extra_pids: tuple[int, ...] = (),
        extra_cgroup_rel: str | None = None,
    ) -> tuple[hj.OwnedScopeCgroup, Path, Path, str]:
        cgroup_root = root / "cgroup"
        rel = f"user.slice/user-1000.slice/user@1000.service/{scope}"
        directory = cgroup_root / rel
        self._write_cgroup_controls(directory, current=self.GIB)
        proc_root = root / "proc"
        all_pids = (pid, *extra_pids)
        (directory / "cgroup.procs").write_text(
            "".join(f"{item}\n" for item in all_pids), encoding="utf-8"
        )
        for item in all_pids:
            proc_dir = proc_root / str(item)
            proc_dir.mkdir(parents=True, exist_ok=True)
            (proc_dir / "stat").write_text(
                f"{item} (fake) " + " ".join(["S"] + ["0"] * 18 + [str(10000 + item)]) + "\n",
                encoding="utf-8",
            )
            member_rel = (
                extra_cgroup_rel
                if extra_pids and item == extra_pids[0] and extra_cgroup_rel is not None
                else rel
            )
            (proc_dir / "cgroup").write_text(f"0::/{member_rel}\n", encoding="utf-8")
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
        st = os.fstat(fd)
        owned = hj.OwnedScopeCgroup(
            scope_unit=scope,
            path=rel,
            cgroup_root=cgroup_root,
            fd=fd,
            dev=st.st_dev,
            ino=st.st_ino,
        )
        return owned, proc_root, directory, rel

    def test_stop_owned_scope_uses_validated_pidfds_only_and_refuses_reused_unit(self) -> None:
        class FakeProc:
            pid = 999999

            def __init__(self) -> None:
                self.returncode = None

            def poll(self):
                return self.returncode

            def wait(self, timeout=None):
                return self.returncode

        scope = f"bloodos-heavy-{os.getuid()}.scope"
        with _scratch_dir() as td:
            root = Path(td)
            owned, proc_root, cgroup_dir, rel = self._make_owned_fixture(
                root,
                scope,
                pid=1111,
                extra_pids=(2222,),
                extra_cgroup_rel=self.SCOPE_REL,
            )
            proc = FakeProc()
            pidfds: dict[int, int] = {}
            signals: list[tuple[int, int]] = []

            def fake_pidfd_open(pid):
                fd = 1000 + pid
                pidfds[fd] = pid
                return fd

            def fake_send(pidfd, sig):
                pid = pidfds[pidfd]
                signals.append((pid, sig))
                if sig == signal.SIGTERM and pid == 1111:
                    (cgroup_dir / "cgroup.procs").write_text("", encoding="utf-8")
                    proc.returncode = 0

            with mock.patch.object(hj.os, "pidfd_open", side_effect=fake_pidfd_open), mock.patch.object(
                hj.signal, "pidfd_send_signal", side_effect=fake_send
            ), mock.patch.object(
                hj.shutil, "which", side_effect=AssertionError("stop must not invoke systemctl")
            ):
                stopped = hj.stop_owned_scope(
                    scope, proc, owned_cgroup=owned, proc_root=proc_root, grace_seconds=0
                )
            self.assertFalse(stopped["refused"])
            self.assertTrue(stopped["identity_verified"])
            self.assertEqual(signals, [(1111, signal.SIGTERM)])
            self.assertNotIn(2222, [pid for pid, _sig in signals])
            self.assertTrue(any("term:pidfd_sig15:pid=1111:ok" == item for item in stopped["actions"]))
            self.assertTrue(all("kill" not in item for item in stopped["actions"]))
            hj.close_owned_scope_cgroup(owned)

        # SIGKILL fallback still only targets the validated owned pidfd.
        with _scratch_dir() as td:
            root = Path(td)
            owned, proc_root, cgroup_dir, rel = self._make_owned_fixture(root, scope, pid=3333)
            proc = FakeProc()
            signals = []

            def fake_pidfd_open_stubborn(pid):
                return 2000 + pid

            def fake_send_stubborn(pidfd, sig):
                signals.append((pidfd, sig))

            with mock.patch.object(
                hj.os, "pidfd_open", side_effect=fake_pidfd_open_stubborn
            ), mock.patch.object(
                hj.signal, "pidfd_send_signal", side_effect=fake_send_stubborn
            ), mock.patch.object(
                hj.shutil, "which", side_effect=AssertionError("stop must not invoke systemctl")
            ):
                killed = hj.stop_owned_scope(
                    scope, proc, owned_cgroup=owned, proc_root=proc_root, grace_seconds=0
                )
            self.assertEqual([sig for _fd, sig in signals], [signal.SIGTERM, signal.SIGKILL])
            self.assertTrue(any("kill:pidfd_sig9:pid=3333:ok" == item for item in killed["actions"]))
            hj.close_owned_scope_cgroup(owned)

        # Unit-name reuse: pinned fd points old cgroup inode; new unit at same path is untouched.
        with _scratch_dir() as td:
            root = Path(td)
            owned, proc_root, cgroup_dir, rel = self._make_owned_fixture(root, scope, pid=4444)
            old_path = root / "old-cgroup-pinned"
            os.rename(cgroup_dir, old_path)
            cgroup_dir.mkdir(parents=True)
            self._write_cgroup_controls(cgroup_dir, current=2 * self.GIB)
            (cgroup_dir / "cgroup.procs").write_text("5555\n", encoding="utf-8")
            new_proc = proc_root / "5555"
            new_proc.mkdir(parents=True)
            (new_proc / "stat").write_text(
                "5555 (new) " + " ".join(["S"] + ["0"] * 18 + ["15555"]) + "\n",
                encoding="utf-8",
            )
            (new_proc / "cgroup").write_text(f"0::/{rel}\n", encoding="utf-8")
            signals = []
            with mock.patch.object(
                hj.os, "pidfd_open", side_effect=AssertionError("must not open pidfd on reuse")
            ), mock.patch.object(
                hj.signal, "pidfd_send_signal", side_effect=lambda *a: signals.append(a)
            ), mock.patch.object(
                hj.shutil, "which", side_effect=AssertionError("stop must not invoke systemctl")
            ):
                reused = hj.stop_owned_scope(
                    scope, FakeProc(), owned_cgroup=owned, proc_root=proc_root, grace_seconds=0
                )
            self.assertTrue(reused["refused"])
            self.assertFalse(reused["identity_verified"])
            self.assertEqual(reused["signaled"], [])
            self.assertEqual(signals, [])
            self.assertTrue(any("refused_signal" in action for action in reused["actions"]))
            hj.close_owned_scope_cgroup(owned)

        # Missing pinned identity is refused, never name-killed.
        with _scratch_dir() as td:
            with mock.patch.object(
                hj.shutil, "which", side_effect=AssertionError("stop must not invoke systemctl")
            ):
                refused = hj.stop_owned_scope(scope, FakeProc(), grace_seconds=0)
            self.assertTrue(refused["refused"])
            self.assertEqual(refused["signaled"], [])

    def test_monitor_initial_pressure_refused_and_psi_sources_sampled(self) -> None:
        with _scratch_dir() as td:
            root = Path(td)
            fixture = self._make_monitor_fixture(root)
            cgroup_root = Path(fixture["cgroup_root"])
            pressure_path = Path(fixture["pressure_path"])
            safe_text = pressure_path.read_text(encoding="utf-8")
            self._write_pressure(pressure_path, some_avg10=12.0)
            with self.assertRaises(hj.MonitorPressureError) as ctx:
                self._capture(fixture)
            self.assertIn("initial memory pressure", str(ctx.exception))
            pressure_path.write_text(safe_text, encoding="utf-8")
            for rel in (
                self.SCOPE_REL,
                "user.slice/user-1000.slice/user@1000.service",
                "user.slice",
            ):
                path = cgroup_root / rel / "memory.pressure"
                saved = path.read_text(encoding="utf-8")
                self._write_pressure(path, some_avg10=11.0)
                with self.assertRaises(hj.MonitorPressureError):
                    self._capture(fixture)
                path.write_text(saved, encoding="utf-8")

            baseline = self._capture(fixture)
            roles = {record["role"] for record in baseline["cgroups"]}
            self.assertIn("caller_scope", roles)
            self.assertIn("user_service", roles)
            self.assertIn("user_slice", roles)
            for record in baseline["cgroups"]:
                self.assertIn("memory_pressure", record)
            self.assertIn("memory_pressure", baseline["host"])

            scope = f"bloodos-heavy-test-{os.getuid()}.scope"
            owned, proc_root, _, rel = self._make_owned_fixture(root, scope)
            job_cgroup = cgroup_root / rel
            self._write_pressure(job_cgroup / "memory.pressure", some_avg10=25.0)
            with self.assertRaises(hj.MonitorPressureError):
                hj.attach_monitored_job_cgroup(baseline, owned)
            self._write_pressure(job_cgroup / "memory.pressure")
            attached = hj.attach_monitored_job_cgroup(baseline, owned)
            sample = hj.collect_monitor_sample(attached)
            self.assertEqual(sample["job_cgroup"]["path"], rel)
            self.assertIn("memory_pressure", sample["job_cgroup"])
            self.assertFalse(hj.evaluate_monitor_sample(attached, sample, 5 * self.GIB)["unsafe"])
            hj.close_owned_scope_cgroup(owned)

    def test_monitor_detects_real_psi_thresholds_and_fast_stall_delta(self) -> None:
        with _scratch_dir() as td:
            root = Path(td)
            fixture = self._make_monitor_fixture(root)
            baseline = self._capture(fixture)
            cgroup_root = Path(fixture["cgroup_root"])
            pressure_path = Path(fixture["pressure_path"])
            safe_host = pressure_path.read_text(encoding="utf-8")
            self._write_pressure(pressure_path, some_avg10=11.0)
            sample = hj.collect_monitor_sample(baseline)
            sample["monotonic_s"] = baseline["monotonic_s"] + 1.0
            result = hj.evaluate_monitor_sample(baseline, sample, 5 * self.GIB)
            self.assertTrue(any("psi_host_some_avg10" in r for r in result["reasons"]))
            pressure_path.write_text(safe_host, encoding="utf-8")

            service_pressure = (
                cgroup_root
                / "user.slice/user-1000.slice/user@1000.service/memory.pressure"
            )
            saved = service_pressure.read_text(encoding="utf-8")
            self._write_pressure(service_pressure, some_avg60=12.0)
            sample = hj.collect_monitor_sample(baseline)
            sample["monotonic_s"] = baseline["monotonic_s"] + 1.0
            result = hj.evaluate_monitor_sample(baseline, sample, 5 * self.GIB)
            self.assertTrue(any("user@1000.service" in r and "psi_cgroup:" in r for r in result["reasons"]))
            self._write_pressure(service_pressure, full_avg10=6.0)
            sample = hj.collect_monitor_sample(baseline)
            sample["monotonic_s"] = baseline["monotonic_s"] + 1.0
            result = hj.evaluate_monitor_sample(baseline, sample, 5 * self.GIB)
            self.assertTrue(any("full_avg10" in r for r in result["reasons"]))
            service_pressure.write_text(saved, encoding="utf-8")

            # Aggregate caller-chain PSI can trigger before any single cgroup reaches 10%.
            for rel in (
                "user.slice",
                "user.slice/user-1000.slice",
                "user.slice/user-1000.slice/user@1000.service",
                self.SCOPE_REL,
            ):
                p = cgroup_root / rel / "memory.pressure"
                self._write_pressure(p, some_avg10=4.0)
            sample = hj.collect_monitor_sample(baseline)
            sample["monotonic_s"] = baseline["monotonic_s"] + 1.0
            result = hj.evaluate_monitor_sample(baseline, sample, 5 * self.GIB)
            self.assertTrue(any(r.startswith("caller_chain_psi_sum_some_avg10:") for r in result["reasons"]))

            # Fast stall: averages are 0.00 but PSI total jumps 200 ms in 1 s (20% raw delta).
            self._make_monitor_fixture(root)
            baseline = self._capture(fixture)
            first = hj.collect_monitor_sample(baseline)
            first["monotonic_s"] = baseline["monotonic_s"] + 1.0
            self._write_pressure(pressure_path, some_total=200_000, full_total=100_000)
            second = hj.collect_monitor_sample(baseline)
            second["monotonic_s"] = baseline["monotonic_s"] + 2.0
            result = hj.evaluate_monitor_sample(
                baseline, second, 5 * self.GIB, previous_sample=first
            )
            self.assertTrue(result["immediate"])
            self.assertTrue(any(r.startswith("psi_fast_stall_some:host:") for r in result["reasons"]))

            # Missing/changed PSI during the job fails closed.
            pressure_path.unlink()
            with self.assertRaises(hj.MonitorObservabilityError):
                hj.collect_monitor_sample(baseline)

    def test_monitor_loop_stops_on_psi_pressure_and_fast_stall(self) -> None:
        class FakeProc:
            def __init__(self) -> None:
                self.returncode = None

            def poll(self):
                return self.returncode

            def wait(self, timeout=None):
                raise subprocess.TimeoutExpired("fake-child", timeout)

        with _scratch_dir() as td:
            root = Path(td)
            fixture = self._make_monitor_fixture(root)
            baseline = self._capture(fixture)
            service_pressure = (
                Path(fixture["cgroup_root"])
                / "user.slice/user-1000.slice/user@1000.service/memory.pressure"
            )
            baseline = self._capture(fixture)
            # Emulate pressure appearing during the job (initial pressure is refused at admission).
            self._write_pressure(service_pressure, some_avg10=15.0)
            unsafe = hj.collect_monitor_sample(baseline)
            unsafe["monotonic_s"] = baseline["monotonic_s"] + 1.0
            psi_stop = hj.monitor_job_process(
                FakeProc(),
                "bloodos-heavy-test.scope",
                baseline,
                5 * self.GIB,
                interval=0,
                unsafe_samples=3,
                sample_fn=lambda _b: unsafe,
            )
            self.assertEqual(psi_stop["stop_reason"], "sustained_unsafe_conditions")
            self.assertTrue(any("psi_cgroup:" in r for r in psi_stop["events"][-1]["reasons"]))

            # Fast stall path stops immediately on the raw-total delta sample.
            self._write_pressure(service_pressure)
            fast_baseline = self._capture(fixture)
            samples = []
            first = hj.collect_monitor_sample(fast_baseline)
            first["monotonic_s"] = fast_baseline["monotonic_s"] + 1.0
            samples.append(first)
            self._write_pressure(Path(fixture["pressure_path"]), some_total=200_000, full_total=0)
            second = hj.collect_monitor_sample(fast_baseline)
            second["monotonic_s"] = fast_baseline["monotonic_s"] + 2.0
            samples.append(second)
            index = {"n": 0}

            def next_sample(_baseline):
                item = samples[min(index["n"], len(samples) - 1)]
                index["n"] += 1
                return item

            fast_stop = hj.monitor_job_process(
                FakeProc(),
                "bloodos-heavy-test.scope",
                fast_baseline,
                5 * self.GIB,
                interval=0,
                sample_fn=next_sample,
            )
            self.assertEqual(fast_stop["stop_reason"], "fast_stall_delta")
            self.assertTrue(any("psi_fast_stall_some:host:" in r for r in fast_stop["events"][-1]["reasons"]))
            self.assertIsNotNone(fast_stop["stats"]["max_psi_fast_delta_pct"])
            self.assertGreaterEqual(fast_stop["stats"]["max_psi_fast_delta_pct"], 10.0)

    def test_pin_owned_scope_cgroup_and_job_pressure_observability(self) -> None:
        scope = f"bloodos-heavy-pin-{os.getuid()}.scope"
        with _scratch_dir() as td:
            root = Path(td)
            cgroup_root = root / "cgroup"
            rel = f"user.slice/user-1000.slice/user@1000.service/{scope}"
            self._write_cgroup_controls(cgroup_root / rel, current=self.GIB)
            pinned = hj.pin_owned_scope_cgroup(scope, cgroup_root=cgroup_root, timeout=0)
            try:
                self.assertEqual(pinned.path, rel)
                self.assertTrue(hj._owned_path_matches(pinned))
                self.assertTrue(rel.endswith(scope))
                (cgroup_root / rel / "memory.pressure").unlink()
                with self.assertRaises(hj.MonitorObservabilityError):
                    hj._read_job_cgroup_pressure(pinned.fd, pinned.path)
            finally:
                hj.close_owned_scope_cgroup(pinned)

    def test_run_heavy_job_refuses_missing_observability_before_launch(self) -> None:
        @contextlib.contextmanager
        def fake_lock(*args, **kwargs):
            yield Path(args[0])

        with _scratch_dir() as td:
            lock_path = Path(td) / "heavy.lock"
            with mock.patch.object(hj, "exclusive_job_lock", fake_lock), mock.patch.object(
                hj, "preflight_memory", return_value={}
            ), mock.patch.object(
                hj,
                "capture_monitor_baseline",
                side_effect=hj.MonitorObservabilityError("monitor observability missing"),
            ), mock.patch.object(hj.subprocess, "Popen") as popen:
                with self.assertRaises(hj.MonitorObservabilityError):
                    hj.run_heavy_job(["true"], lock_file=lock_path)
                popen.assert_not_called()

    def test_run_heavy_job_stop_reports_bounded_diagnostics_and_owned_scope(self) -> None:
        @contextlib.contextmanager
        def fake_lock(*args, **kwargs):
            yield Path(args[0])

        class FakeProc:
            pid = 999999

            def __init__(self, release_child_fd=None):
                self.release_child_fd = release_child_fd

            def poll(self):
                return None

            def wait(self, timeout=None):
                if self.release_child_fd is not None:
                    os.close(self.release_child_fd)
                    self.release_child_fd = None
                return 0

        with _scratch_dir() as td:
            root = Path(td)
            fixture = self._make_monitor_fixture(root)
            baseline = self._capture(fixture)
            lock_path = root / "heavy.lock"
            scope = f"bloodos-heavy-test-{os.getuid()}.scope"
            fake_owned = mock.MagicMock()
            fake_owned.scope_unit = scope
            fake_owned.path = "synthetic/ready.scope"
            fake_owned.fd = 12345
            fake_owned.dev = 1
            fake_owned.ino = 1
            attached_baseline = dict(baseline)
            attached_baseline["job_cgroup"] = {"pids": [1111]}
            created_procs = []

            def fake_popen(argv, **kwargs):
                ready_fd = int(argv[argv.index("--ready-fd") + 1])
                release_fd = int(argv[argv.index("--release-fd") + 1])
                nonce = argv[argv.index("--nonce") + 1]
                proc = FakeProc(os.dup(release_fd))
                created_procs.append(proc)
                hj._send_scope_ready(ready_fd, nonce, fake_owned.path, 1.0)
                return proc

            stopped_result = {
                "stopped": True,
                "stop_reason": "sustained_unsafe_conditions",
                "sample_count": 3,
                "unsafe_streak": 3,
                "events": [{"reasons": ["host_mem_available_below_reserve"]}],
                "stats": {"max_unsafe_streak": 3},
            }
            stderr = io.StringIO()
            with mock.patch.object(hj, "exclusive_job_lock", fake_lock), mock.patch.object(
                hj, "_checkout_root", return_value=root
            ), mock.patch.object(
                hj, "preflight_memory", return_value={}
            ), mock.patch.object(
                hj, "capture_monitor_baseline", return_value=baseline
            ), mock.patch.object(
                hj, "check_systemd_user_scope", return_value="/usr/bin/systemd-run"
            ), mock.patch.object(
                hj, "check_fixed_scope_inactive"
            ), mock.patch.object(
                hj.subprocess, "Popen", side_effect=fake_popen
            ) as popen, mock.patch.object(
                hj, "pin_owned_scope_cgroup", return_value=fake_owned
            ) as pin, mock.patch.object(
                hj, "_owned_path_matches", return_value=True
            ), mock.patch.object(
                hj, "_verify_pinned_scope_limits", return_value={}
            ), mock.patch.object(
                hj, "attach_monitored_job_cgroup", return_value=attached_baseline
            ) as attach, mock.patch.object(
                hj, "monitor_job_process", return_value=stopped_result
            ), mock.patch.object(
                hj,
                "stop_owned_scope",
                return_value={"actions": ["term:pidfd_sig15:pid=1111:ok"], "scope_unit": scope},
            ) as stop, mock.patch.object(
                hj, "close_owned_scope_cgroup"
            ) as close, contextlib.redirect_stderr(stderr):
                rc = hj.run_heavy_job(
                    ["true"], lock_file=lock_path, unit_prefix="bloodos-heavy-test"
                )
            for proc in created_procs:
                if proc.release_child_fd is not None:
                    os.close(proc.release_child_fd)
                    proc.release_child_fd = None
            self.assertEqual(rc, hj.EXIT_MONITOR_STOPPED)
            popen.assert_called_once()
            self.assertNotIn("start_new_session", popen.call_args.kwargs)
            pin.assert_called_once_with(scope)
            attach.assert_called_once_with(baseline, fake_owned)
            stop.assert_called_once()
            self.assertEqual(stop.call_args.args[0], scope)
            self.assertIs(stop.call_args.kwargs.get("owned_cgroup"), fake_owned)
            close.assert_called_once_with(fake_owned)
            output = stderr.getvalue()
            self.assertIn("heavy-job-monitor:", output)
            self.assertLessEqual(
                len(output.split("heavy-job-monitor:", 1)[1].strip().encode("utf-8")),
                hj.MONITOR_DIAGNOSTICS_MAX_BYTES,
            )
            self.assertIn("sustained_unsafe_conditions", output)


class HeavyJobRunTests(unittest.TestCase):
    def test_default_lock_is_checkout_local_and_env_independent(self) -> None:
        env_a = {"HOME": "/nonexistent/home-a", "TMPDIR": "/nonexistent/tmp-a", "XDG_RUNTIME_DIR": "/nonexistent/run-a"}
        env_b = {"HOME": "/nonexistent/home-b", "TMPDIR": "/nonexistent/tmp-b", "XDG_RUNTIME_DIR": "/nonexistent/run-b"}
        with mock.patch.dict(os.environ, env_a, clear=True):
            first = hj.default_lock_path()
            first_name = hj.default_abstract_lock_name()
        with mock.patch.dict(os.environ, env_b, clear=True):
            second = hj.default_lock_path()
            second_name = hj.default_abstract_lock_name()
        self.assertEqual(first, second)
        self.assertEqual(first_name, second_name)
        self.assertEqual(first, ROOT / ".bloodos" / "tmp" / hj.LOCK_BASENAME)
        self.assertIn(ROOT.resolve(), first.resolve().parents)
        self.assertEqual(hj.default_abstract_lock_address(), "\0" + hj.default_abstract_lock_name())
        with self.assertRaises(hj.HeavyJobError):
            hj._prepare_lock_path("/nonexistent/outside-heavy.lock")
        with self.assertRaises(hj.HeavyJobError):
            hj._prepare_lock_path(ROOT / ".bloodos" / "work" / "outside.lock")
        with _scratch_dir() as td:
            escape = Path(td) / "escape.lock"
            outside = ROOT / "outside-not-allowed-lock"
            # Symlink inside .bloodos/tmp pointing outside must be rejected.
            os.symlink(outside, escape)
            with self.assertRaises(hj.HeavyJobError):
                hj._prepare_lock_path(escape / "lock")
        self.assertEqual(hj.scope_unit_name(), f"bloodos-heavy-{os.getuid()}")

    def test_abstract_lock_conflict_release_and_no_external_writes(self) -> None:
        name = f"bloodos-heavy-test-{os.getpid()}-{secrets.token_hex(3)}"
        with _scratch_dir() as td:
            home = Path(td) / "elsewhere-home"
            tmpdir = Path(td) / "elsewhere-tmp"
            home.mkdir()
            tmpdir.mkdir()
            with mock.patch.dict(os.environ, {"HOME": str(home), "TMPDIR": str(tmpdir)}):
                with mock.patch.object(hj, "default_abstract_lock_name", return_value=name):
                    with hj.exclusive_job_lock(None, {"role": "test"}):
                        with self.assertRaises(hj.LockBusyError):
                            with hj.exclusive_job_lock(None, {"role": "test"}):
                                pass
                with mock.patch.object(hj, "default_abstract_lock_name", return_value=name):
                    with hj.exclusive_job_lock(None, {"role": "test"}):
                        pass
            self.assertEqual(list(home.iterdir()), [])
            self.assertEqual(list(tmpdir.iterdir()), [])

    def test_heavy_child_env_defaults_path_defenses_and_runtime_preservation(self) -> None:
        with _scratch_dir() as td:
            root = Path(td) / "fake-checkout"
            (root / ".bloodos" / "work").mkdir(parents=True)
            (root / ".bloodos" / "tmp").mkdir(parents=True)
            (root / ".bloodos" / "cache").mkdir(parents=True)
            defaults = hj.heavy_child_env_defaults(root)
            for key in ("HOME", "TMPDIR", "TMP", "TEMP", "XDG_CACHE_HOME"):
                self.assertIn(key, defaults)
                self.assertIn((root / ".bloodos").resolve(), Path(defaults[key]).resolve().parents)
            self.assertEqual(Path(defaults["TMPDIR"]).resolve(), Path(defaults["TMP"]).resolve())
            self.assertEqual(Path(defaults["TMPDIR"]).resolve(), Path(defaults["TEMP"]).resolve())
            self.assertEqual(Path(defaults["TMPDIR"]).parent.name, "tmp")
            self.assertEqual(Path(defaults["XDG_CACHE_HOME"]).parent.name, "cache")
            self.assertEqual(Path(defaults["HOME"]).parent.name, "heavy-job")

            # Symlinked .bloodos or child subpath must be refused.
            bad_root = Path(td) / "bad-checkout"
            outside = bad_root / "outside"
            outside.mkdir(parents=True)
            os.symlink(outside, bad_root / ".bloodos")
            with self.assertRaises(hj.HeavyJobError):
                hj.heavy_child_env_defaults(bad_root)
            bad_root2 = Path(td) / "bad-checkout2"
            (bad_root2 / ".bloodos" / "work").mkdir(parents=True)
            os.symlink(outside, bad_root2 / ".bloodos" / "work" / "heavy-job")
            with self.assertRaises(hj.HeavyJobError):
                hj.heavy_child_env_defaults(bad_root2)

            # Mocked run passes safe defaults to the scope command while keeping
            # the systemd runtime connection vars; a synthetic benign child sees it.
            class FakeProc:
                def __init__(self, release_child_fd=None):
                    self.release_child_fd = release_child_fd

                def poll(self):
                    return 0

                def wait(self, timeout=None):
                    if self.release_child_fd is not None:
                        os.close(self.release_child_fd)
                        self.release_child_fd = None
                    return 0

            @contextlib.contextmanager
            def fake_lock(*args, **kwargs):
                yield None

            hostile_env = {
                "HOME": "/nonexistent/host-home",
                "TMPDIR": "/nonexistent/host-tmp",
                "TMP": "/nonexistent/host-tmp",
                "TEMP": "/nonexistent/host-tmp",
                "XDG_CACHE_HOME": "/nonexistent/host-cache",
                "XDG_RUNTIME_DIR": "/run/user/4242",
                "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/4242/bus",
            }
            fake_owned = mock.MagicMock()
            fake_owned.path = "synthetic/ready.scope"
            fake_owned.fd = -1
            fake_owned.dev = 1
            fake_owned.ino = 1
            created_procs = []

            def fake_popen(argv, **kwargs):
                ready_fd = int(argv[argv.index("--ready-fd") + 1])
                release_fd = int(argv[argv.index("--release-fd") + 1])
                nonce = argv[argv.index("--nonce") + 1]
                proc = FakeProc(os.dup(release_fd))
                created_procs.append(proc)
                hj._send_scope_ready(ready_fd, nonce, fake_owned.path, 1.0)
                return proc

            with mock.patch.dict(os.environ, hostile_env, clear=False), mock.patch.object(
                hj, "_checkout_root", return_value=root
            ), mock.patch.object(hj, "exclusive_job_lock", fake_lock), mock.patch.object(
                hj, "preflight_memory", return_value={}
            ), mock.patch.object(
                hj, "capture_monitor_baseline", return_value={}
            ), mock.patch.object(
                hj, "check_systemd_user_scope", return_value="/usr/bin/systemd-run"
            ), mock.patch.object(
                hj, "check_fixed_scope_inactive"
            ), mock.patch.object(
                hj.subprocess, "Popen", side_effect=fake_popen
            ) as popen, mock.patch.object(
                hj, "pin_owned_scope_cgroup", return_value=fake_owned
            ), mock.patch.object(
                hj, "_owned_path_matches", return_value=True
            ), mock.patch.object(
                hj, "_verify_pinned_scope_limits", return_value={}
            ), mock.patch.object(
                hj,
                "attach_monitored_job_cgroup",
                return_value={"job_cgroup": {"pids": [1111]}},
            ), mock.patch.object(
                hj, "monitor_job_process", return_value={"stopped": False}
            ), mock.patch.object(
                hj, "close_owned_scope_cgroup"
            ):
                self.assertEqual(hj.run_heavy_job(["true"]), 0)
            for proc in created_procs:
                if proc.release_child_fd is not None:
                    os.close(proc.release_child_fd)
                    proc.release_child_fd = None
            child_env = popen.call_args.kwargs["env"]
            for key, value in defaults.items():
                self.assertEqual(child_env[key], value)
            self.assertEqual(child_env["XDG_RUNTIME_DIR"], "/run/user/4242")
            self.assertEqual(child_env["DBUS_SESSION_BUS_ADDRESS"], "unix:path=/run/user/4242/bus")
            child = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-c",
                    "import json,os; print(json.dumps({k:os.environ.get(k) for k in ('HOME','TMPDIR','TMP','TEMP','XDG_CACHE_HOME','XDG_RUNTIME_DIR')}))",
                ],
                env=child_env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(child.returncode, 0, child.stderr)
            seen = json.loads(child.stdout)
            for key, value in defaults.items():
                self.assertEqual(seen[key], value)
            self.assertEqual(seen["XDG_RUNTIME_DIR"], "/run/user/4242")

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
