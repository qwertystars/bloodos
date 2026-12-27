#!/usr/bin/env python3
"""Focused synthetic regressions for heavy-job outside-scope aggregate protection.

No live pressure, real scopes, or host writes are used: all monitor/cgroup
fixtures live under checkout .bloodos/tmp and are removed by TemporaryDirectory.
"""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "coordination" / "scripts" / "heavy_job.py"
UID = os.getuid()
UID_SLICE = f"user.slice/user-{UID}.slice"
SERVICE = f"{UID_SLICE}/user@{UID}.service"
sys.path.insert(0, str(ROOT / "coordination" / "scripts"))

import heavy_job as hj  # noqa: E402


def _scratch_dir():
    base = ROOT / ".bloodos" / "tmp"
    base.mkdir(parents=True, exist_ok=True)
    return tempfile.TemporaryDirectory(prefix="heavy-aggregate-test-", dir=str(base))


class AggregatePressureTests(unittest.TestCase):
    GIB = 1024**3
    MIB = 1024**2
    SCOPE_REL = f"{SERVICE}/session-2.scope"
    UID_SLICE = UID_SLICE
    SERVICE = SERVICE
    CHAIN = (
        "user.slice",
        UID_SLICE,
        SERVICE,
        SCOPE_REL,
    )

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

    def _make_fixture(
        self,
        root: Path,
        *,
        siblings: tuple[str, ...] = (),
        unbounded: bool = False,
        slice_current: int | None = None,
    ) -> dict[str, object]:
        cgroup_root = root / "cgroup"
        top_current = self.GIB * 3 if slice_current is None else slice_current
        for rel in self.CHAIN:
            current = self.GIB * 2 if rel == self.SCOPE_REL else top_current
            self._write_cgroup_controls(
                cgroup_root / rel,
                current=current,
                maximum=None if unbounded else 40 * self.GIB,
                high=None if unbounded else 40 * self.GIB,
            )
        for name in siblings:
            self._write_cgroup_controls(
                cgroup_root / self.SCOPE_REL.rsplit("/", 1)[0] / name,
                current=100 * self.MIB,
                maximum=None if unbounded else 40 * self.GIB,
                high=None if unbounded else 40 * self.GIB,
            )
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
        proc_root = root / "proc"
        proc_root.mkdir(parents=True, exist_ok=True)
        return {
            "cgroup_root": cgroup_root,
            "meminfo": meminfo,
            "pressure_path": pressure_path,
            "self_cgroup": self_cgroup,
            "proc_root": proc_root,
        }

    def _capture(self, fixture: dict[str, object]) -> dict[str, object]:
        return hj.capture_monitor_baseline(
            meminfo_path=Path(fixture["meminfo"]),
            pressure_path=Path(fixture["pressure_path"]),
            cgroup_root=Path(fixture["cgroup_root"]),
            self_cgroup_path=Path(fixture["self_cgroup"]),
            proc_root=Path(fixture["proc_root"]),
        )

    def _set_current(self, fixture: dict[str, object], rel: str, value: int) -> None:
        (Path(fixture["cgroup_root"]) / rel / "memory.current").write_text(
            f"{value}\n", encoding="utf-8"
        )

    def _write_proc_stat(
        self, proc_root: Path, pid: int, *, ppid: int = 0, starttime: int | None = None
    ) -> None:
        proc_dir = proc_root / str(pid)
        proc_dir.mkdir(parents=True, exist_ok=True)
        rest = ["S", str(ppid)] + ["0"] * 17 + [str(10000 + pid if starttime is None else starttime)]
        (proc_dir / "stat").write_text(
            f"{pid} (fake) " + " ".join(rest) + "\n", encoding="utf-8"
        )

    def _make_owned(
        self,
        root: Path,
        fixture: dict[str, object],
        scope: str,
        *,
        pid: int = 1111,
        current: int | None = None,
        rel: str | None = None,
    ) -> tuple[hj.OwnedScopeCgroup, Path, str, Path]:
        cgroup_root = Path(fixture["cgroup_root"])
        rel = rel or f"{SERVICE}/{scope}"
        job_current = self.GIB if current is None else current
        self._write_cgroup_controls(cgroup_root / rel, current=job_current)
        (cgroup_root / rel / "cgroup.procs").write_text(f"{pid}\n", encoding="utf-8")
        proc_root = Path(fixture["proc_root"])
        self._write_proc_stat(proc_root, pid)
        (proc_root / str(pid) / "cgroup").write_text(f"0::/{rel}\n", encoding="utf-8")
        fd = os.open(
            cgroup_root / rel,
            os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
        )
        st = os.fstat(fd)
        owned = hj.OwnedScopeCgroup(
            scope_unit=scope,
            path=rel,
            cgroup_root=cgroup_root,
            fd=fd,
            dev=st.st_dev,
            ino=st.st_ino,
        )
        return owned, cgroup_root / rel, rel, proc_root

    def _add_proc(
        self, proc_root: Path, pid: int, cgroup_rel: str, *, ppid: int = 0
    ) -> None:
        self._write_proc_stat(proc_root, pid, ppid=ppid)
        (proc_root / str(pid) / "cgroup").write_text(
            f"0::/{cgroup_rel}\n", encoding="utf-8"
        )

    def _make_new_cgroup(
        self,
        fixture: dict[str, object],
        rel: str,
        *,
        pids: tuple[int, ...] = (),
        current: int | None = None,
    ) -> None:
        self._write_cgroup_controls(
            Path(fixture["cgroup_root"]) / rel,
            current=self.MIB * 16 if current is None else current,
        )
        if pids:
            (Path(fixture["cgroup_root"]) / rel / "cgroup.procs").write_text(
                "".join(f"{pid}\n" for pid in pids), encoding="utf-8"
            )

    def test_baseline_records_caller_chain_uid_slice_and_boundary_metadata(self) -> None:
        with _scratch_dir() as td:
            root = Path(td)
            siblings = tuple(f"launcher-{letter}.scope" for letter in "abcde")
            fixture = self._make_fixture(root, siblings=siblings)
            baseline = self._capture(fixture)
            paths = [record["path"] for record in baseline["cgroups"]]
            self.assertEqual(paths[0], self.SCOPE_REL)
            self.assertEqual(set(paths), set(self.CHAIN))
            for name in siblings:
                self.assertNotIn(f"{SERVICE}/{name}", paths)
            self.assertEqual(baseline["scope_tree"]["user_slice_path"], self.UID_SLICE)
            self.assertEqual(baseline["scope_tree"]["caller_uid_slice_path"], self.UID_SLICE)
            self.assertEqual(
                baseline["scope_tree"]["user_service_path"],
                f"{SERVICE}",
            )
            descendants = set(baseline["scope_tree"]["descendant_paths"])
            self.assertNotIn(self.UID_SLICE, descendants)
            for name in siblings:
                self.assertIn(
                    f"{SERVICE}/{name}", descendants
                )
            self.assertEqual(baseline["scope_tree"]["descendant_count"], len(descendants))
            boundary = baseline["scope_boundary"]
            self.assertEqual(boundary["owned_scope_memory_max_bytes"], 4 * self.GIB)
            self.assertEqual(boundary["outside_job_growth_limit_bytes"], self.GIB)
            self.assertEqual(boundary["outside_job_scope_path"], self.UID_SLICE)
            self.assertTrue(boundary["outside_scope_hard_capped"])
            self.assertFalse(boundary["outside_job_hard_capped"])
            self.assertTrue(boundary["finite_ancestor_cap_observed"])
            self.assertEqual(boundary["baseline_descendant_cgroup_count"], len(descendants))
            self.assertEqual(boundary["warnings"], [])
            sample = hj.collect_monitor_sample(baseline)
            evaluation = hj.evaluate_monitor_sample(baseline, sample, 5 * self.GIB)
            self.assertFalse(evaluation["unsafe"])
            self.assertEqual(sample["escaped_scope_cgroups"], [])
            self.assertEqual(sample["new_sibling_cgroups"], [])

    def test_outside_job_aggregate_growth_uses_uid_slice_and_preserves_coarse_guard(self) -> None:
        with _scratch_dir() as td:
            root = Path(td)
            siblings = tuple(f"launcher-{letter}.scope" for letter in "abcde")
            fixture = self._make_fixture(root, siblings=siblings)
            baseline = self._capture(fixture)
            base_slice = 3 * self.GIB
            per_sibling_growth = 900 * self.MIB
            total_growth = len(siblings) * per_sibling_growth
            self.assertLess(total_growth, 5 * self.GIB)
            for name in siblings:
                rel = f"{SERVICE}/{name}"
                self._set_current(fixture, rel, 100 * self.MIB + per_sibling_growth)
            self._set_current(fixture, self.UID_SLICE, base_slice + total_growth)
            self._set_current(fixture, "user.slice", base_slice + total_growth)

            sample = hj.collect_monitor_sample(baseline)
            evaluation = hj.evaluate_monitor_sample(baseline, sample, 5 * self.GIB)
            self.assertTrue(evaluation["unsafe"])
            self.assertEqual(evaluation["outside_job_growth_bytes"], total_growth)
            self.assertTrue(evaluation["reasons"][0].startswith("outside_job_growth:"))
            self.assertFalse(
                any(reason.startswith("user_slice_growth:") for reason in evaluation["reasons"])
            )

            # Existing coarse slice safeguard remains when growth reaches 5 GiB.
            self._set_current(fixture, self.UID_SLICE, base_slice + 5 * self.GIB + self.MIB)
            self._set_current(fixture, "user.slice", base_slice + 5 * self.GIB + self.MIB)
            coarse_sample = hj.collect_monitor_sample(baseline)
            coarse = hj.evaluate_monitor_sample(baseline, coarse_sample, 5 * self.GIB)
            self.assertTrue(any(r.startswith("outside_job_growth:") for r in coarse["reasons"]))
            self.assertTrue(
                any(r.startswith(f"user_slice_growth:{self.UID_SLICE}:") for r in coarse["reasons"])
            )
            self.assertTrue(
                any(r.startswith("user_slice_growth:user.slice:") for r in coarse["reasons"])
            )
            self.assertTrue(coarse["reasons"][0].startswith("outside_job_growth:"))

    def test_other_user_slice_growth_does_not_become_outside_job_growth(self) -> None:
        with _scratch_dir() as td:
            root = Path(td)
            fixture = self._make_fixture(root)
            baseline = self._capture(fixture)
            other_rel = f"user.slice/user-{UID + 1}.slice/user@{UID + 1}.service/other.scope"
            self._make_new_cgroup(fixture, other_rel, pids=(3333,))
            self._add_proc(Path(fixture["proc_root"]), 3333, other_rel, ppid=1)
            # Other user's memory is under top user.slice but not caller UID slice.
            self._set_current(fixture, "user.slice", 3 * self.GIB + 2 * self.GIB)
            sample = hj.collect_monitor_sample(baseline)
            evaluation = hj.evaluate_monitor_sample(baseline, sample, 5 * self.GIB)
            self.assertEqual(evaluation["outside_job_growth_bytes"], 0)
            self.assertFalse(evaluation["unsafe"])
            self.assertEqual(sample["new_sibling_cgroups"], [])

            # Existing broader top-slice safeguard still catches 5 GiB shared growth.
            self._set_current(fixture, "user.slice", 3 * self.GIB + 5 * self.GIB)
            heavy = hj.evaluate_monitor_sample(
                baseline, hj.collect_monitor_sample(baseline), 5 * self.GIB
            )
            self.assertEqual(heavy["outside_job_growth_bytes"], 0)
            self.assertTrue(
                any(r.startswith("user_slice_growth:user.slice:") for r in heavy["reasons"])
            )

    def test_pinned_job_memory_is_excluded_from_uid_slice_aggregate(self) -> None:
        scope = f"bloodos-heavy-test-{os.getuid()}.scope"
        with _scratch_dir() as td:
            root = Path(td)
            fixture = self._make_fixture(root)
            baseline = self._capture(fixture)
            owned, _job_dir, _rel, _proc_root = self._make_owned(root, fixture, scope)
            try:
                attached = hj.attach_monitored_job_cgroup(baseline, owned)
                self._set_current(fixture, self.UID_SLICE, 3 * self.GIB + self.GIB)
                self._set_current(fixture, "user.slice", 3 * self.GIB + self.GIB)
                sample = hj.collect_monitor_sample(attached)
                evaluation = hj.evaluate_monitor_sample(attached, sample, 5 * self.GIB)
                self.assertEqual(evaluation["outside_job_current_bytes"], 3 * self.GIB)
                self.assertEqual(evaluation["outside_job_growth_bytes"], 0)
                self.assertFalse(evaluation["unsafe"])

                self._set_current(
                    fixture, self.UID_SLICE, 3 * self.GIB + self.GIB + 1536 * self.MIB
                )
                self._set_current(
                    fixture, "user.slice", 3 * self.GIB + self.GIB + 1536 * self.MIB
                )
                grown_sample = hj.collect_monitor_sample(attached)
                grown = hj.evaluate_monitor_sample(attached, grown_sample, 5 * self.GIB)
                self.assertTrue(grown["unsafe"])
                self.assertEqual(grown["outside_job_growth_bytes"], 1536 * self.MIB)
                self.assertTrue(grown["reasons"][0].startswith("outside_job_growth:"))
            finally:
                hj.close_owned_scope_cgroup(owned)

    def test_caller_chain_aggregate_psi_guard_preserved(self) -> None:
        with _scratch_dir() as td:
            root = Path(td)
            fixture = self._make_fixture(root)
            baseline = self._capture(fixture)
            for rel in self.CHAIN:
                self._write_pressure(
                    Path(fixture["cgroup_root"]) / rel / "memory.pressure",
                    some_avg10=2.6,
                )
            sample = hj.collect_monitor_sample(baseline)
            evaluation = hj.evaluate_monitor_sample(baseline, sample, 5 * self.GIB)
            self.assertTrue(evaluation["unsafe"])
            self.assertTrue(
                evaluation["reasons"][0].startswith("caller_chain_psi_sum_some_avg10:")
            )

    def test_unrelated_new_sibling_is_observed_not_attributed_as_escape(self) -> None:
        scope = f"bloodos-heavy-test-{os.getuid()}.scope"
        with _scratch_dir() as td:
            root = Path(td)
            fixture = self._make_fixture(root)
            baseline = self._capture(fixture)
            owned, _job_dir, _job_rel, proc_root = self._make_owned(root, fixture, scope)
            unrelated_rel = f"{SERVICE}/unrelated.scope"
            try:
                attached = hj.attach_monitored_job_cgroup(baseline, owned)
                self._make_new_cgroup(fixture, unrelated_rel, pids=(3333,))
                self._add_proc(proc_root, 3333, unrelated_rel, ppid=1)
                sample = hj.collect_monitor_sample(attached)
                self.assertEqual(sample["escaped_scope_cgroups"], [])
                self.assertEqual(sample["escaped_scope_cgroup_count"], 0)
                self.assertEqual(sample["new_sibling_cgroups"], [unrelated_rel])
                self.assertEqual(sample["new_sibling_cgroup_count"], 1)
                evaluation = hj.evaluate_monitor_sample(attached, sample, 5 * self.GIB)
                self.assertFalse(evaluation["escape_detected"])
                self.assertFalse(evaluation["unsafe"])
                self.assertEqual(evaluation["new_sibling_cgroup_count"], 1)

                class OneShotProc:
                    pid = 999999

                    def __init__(self) -> None:
                        self.calls = 0
                        self.returncode = None

                    def poll(self):
                        self.calls += 1
                        return 0 if self.calls >= 2 else None

                    def wait(self, timeout=None):
                        return 0

                monitored = hj.monitor_job_process(
                    OneShotProc(),
                    scope,
                    attached,
                    5 * self.GIB,
                    interval=0,
                    sample_fn=lambda _baseline: sample,
                )
                self.assertFalse(monitored["stopped"])
                self.assertEqual(monitored["sample_count"], 1)
                self.assertEqual(monitored["stats"]["max_new_sibling_cgroup_count"], 1)
                self.assertEqual(monitored["stats"]["max_escaped_scope_cgroup_count"], 0)
            finally:
                hj.close_owned_scope_cgroup(owned)

    def test_proven_migrated_or_descended_pid_is_escape_and_reused_pid_is_not(self) -> None:
        scope = f"bloodos-heavy-test-{os.getuid()}.scope"
        with _scratch_dir() as td:
            root = Path(td)
            fixture = self._make_fixture(root)
            baseline = self._capture(fixture)
            owned, job_dir, job_rel, proc_root = self._make_owned(root, fixture, scope)
            migrated_rel = f"{SERVICE}/migrated.scope"
            child_rel = f"{SERVICE}/child.scope"
            try:
                attached = hj.attach_monitored_job_cgroup(baseline, owned)
                self._make_new_cgroup(fixture, migrated_rel, pids=(1111,))
                (job_dir / "cgroup.procs").write_text("", encoding="utf-8")
                (proc_root / "1111" / "cgroup").write_text(
                    f"0::/{migrated_rel}\n", encoding="utf-8"
                )
                moved = hj.collect_monitor_sample(attached)
                self.assertEqual(moved["escaped_scope_cgroups"], [migrated_rel])
                self.assertEqual(moved["new_sibling_cgroups"], [])

                # A child whose parent is currently in pinned job is attributable.
                (job_dir / "cgroup.procs").write_text("1111\n", encoding="utf-8")
                (proc_root / "1111" / "stat").write_text(
                    "1111 (fake) " + " ".join(["S", "0"] + ["0"] * 17 + ["11111"]) + "\n",
                    encoding="utf-8",
                )
                (proc_root / "1111" / "cgroup").write_text(f"0::/{job_rel}\n", encoding="utf-8")
                self._make_new_cgroup(fixture, child_rel, pids=(4444,))
                self._add_proc(proc_root, 4444, child_rel, ppid=1111)
                descended = hj.collect_monitor_sample(attached)
                self.assertIn(child_rel, descended["escaped_scope_cgroups"])

                # Same PID with a changed starttime is PID reuse, not job escape.
                self._write_proc_stat(proc_root, 1111, ppid=0, starttime=99999)
                (proc_root / "1111" / "cgroup").write_text(
                    f"0::/{migrated_rel}\n", encoding="utf-8"
                )
                reused = hj.collect_monitor_sample(attached)
                self.assertNotIn(migrated_rel, reused["escaped_scope_cgroups"])
                self.assertIn(migrated_rel, reused["new_sibling_cgroups"])
            finally:
                hj.close_owned_scope_cgroup(owned)

            # Direct ancestry guard: reused parent PID starttime mismatch refuses.
            with _scratch_dir() as td2:
                proc = Path(td2) / "proc"
                cgroup_root = Path(td2) / "cgroup"
                child_rel = f"{SERVICE}/child.scope"
                (cgroup_root / child_rel).mkdir(parents=True)
                (cgroup_root / child_rel / "cgroup.procs").write_text("4444\n", encoding="utf-8")
                self._write_proc_stat(proc, 4444, ppid=2222)
                self._write_proc_stat(proc, 2222, ppid=0, starttime=999)
                (proc / "2222" / "cgroup").write_text(
                    f"0::/{job_rel}\n", encoding="utf-8"
                )
                self.assertFalse(
                    hj._cgroup_attributable_to_job(
                        cgroup_root,
                        child_rel,
                        owned_path=job_rel,
                        owned_pid_starts={2222: 555},
                        baseline_job_pids={},
                        proc_root=proc,
                    )
                )

    def test_sampling_race_uses_min_job_accounting_and_inconsistent_top_fails_closed(self) -> None:
        scope = f"bloodos-heavy-test-{os.getuid()}.scope"
        with _scratch_dir() as td:
            root = Path(td)
            fixture = self._make_fixture(root)
            baseline = self._capture(fixture)
            owned, _job_dir, _job_rel, _proc_root = self._make_owned(root, fixture, scope)
            try:
                attached = hj.attach_monitored_job_cgroup(baseline, owned)
                self._set_current(fixture, self.UID_SLICE, 4 * self.GIB)
                self._set_current(fixture, "user.slice", 4 * self.GIB)
                with mock.patch.object(
                    hj,
                    "_read_job_cgroup_current",
                    side_effect=[1 * self.GIB, 2 * self.GIB],
                ):
                    sample = hj.collect_monitor_sample(attached)
                self.assertEqual(
                    sample["job_cgroup"]["memory_current_accounting_bytes"], 1 * self.GIB
                )
                self.assertEqual(sample["job_cgroup"]["memory_current_before_bytes"], 1 * self.GIB)
                self.assertEqual(sample["job_cgroup"]["memory_current_bytes"], 2 * self.GIB)
                self.assertEqual(sample["job_memory_race_bytes"], 1 * self.GIB)
                evaluation = hj.evaluate_monitor_sample(attached, sample, 5 * self.GIB)
                self.assertEqual(evaluation["outside_job_current_bytes"], 3 * self.GIB)
                self.assertEqual(evaluation["outside_job_growth_bytes"], 0)
                self.assertEqual(evaluation["job_memory_race_bytes"], 1 * self.GIB)
                self.assertFalse(evaluation["unsafe"])

                # Top slice smaller than pinned job is inconsistent observation.
                self._set_current(fixture, self.UID_SLICE, 3 * self.GIB)
                with mock.patch.object(
                    hj, "_read_job_cgroup_current", return_value=4 * self.GIB
                ):
                    inconsistent = hj.collect_monitor_sample(attached)
                with self.assertRaises(hj.MonitorObservabilityError):
                    hj.evaluate_monitor_sample(attached, inconsistent, 5 * self.GIB)
            finally:
                hj.close_owned_scope_cgroup(owned)

    def test_adversarial_psi_counter_decrease_and_negative_copy_fail_closed(self) -> None:
        with _scratch_dir() as td:
            root = Path(td)
            fixture = self._make_fixture(root)
            baseline = self._capture(fixture)
            first = hj.collect_monitor_sample(baseline)
            first["monotonic_s"] = float(baseline["monotonic_s"]) + 1.0
            first["host"]["memory_pressure"]["some"]["total"] = 500_000
            second = hj.collect_monitor_sample(baseline)
            second["monotonic_s"] = float(baseline["monotonic_s"]) + 2.0
            second["host"]["memory_pressure"]["some"]["total"] = 100_000
            with self.assertRaises(hj.MonitorObservabilityError):
                hj.evaluate_monitor_sample(
                    baseline, second, 5 * self.GIB, previous_sample=first
                )
            # Same adversarial decrease on a caller-chain cgroup also fails closed.
            hostile = hj.collect_monitor_sample(baseline)
            hostile["monotonic_s"] = float(baseline["monotonic_s"]) + 1.0
            hostile["cgroups"][0]["memory_pressure"]["full"]["total"] = 500_000
            hostile_next = hj.collect_monitor_sample(baseline)
            hostile_next["monotonic_s"] = float(baseline["monotonic_s"]) + 2.0
            hostile_next["cgroups"][0]["memory_pressure"]["full"]["total"] = 50_000
            with self.assertRaises(hj.MonitorObservabilityError):
                hj.evaluate_monitor_sample(
                    baseline, hostile_next, 5 * self.GIB, previous_sample=hostile
                )

    def test_new_sibling_modes_and_counters_propagate_to_evaluation_stats_events_diagnostics(self) -> None:
        scope = f"bloodos-heavy-test-{os.getuid()}.scope"
        with _scratch_dir() as td:
            root = Path(td)
            fixture = self._make_fixture(root)
            baseline = self._capture(fixture)
            owned, _job_dir, _job_rel, proc_root = self._make_owned(root, fixture, scope)
            try:
                attached = hj.attach_monitored_job_cgroup(baseline, owned)
                for index in range(10):
                    rel = (
                        f"{SERVICE}/"
                        f"escaped-{index}.scope"
                    )
                    self._make_new_cgroup(fixture, rel, pids=(2000 + index,))
                    self._add_proc(proc_root, 2000 + index, rel, ppid=1111)
                for index in range(3):
                    rel = (
                        f"{SERVICE}/"
                        f"unrelated-{index}.scope"
                    )
                    self._make_new_cgroup(fixture, rel, pids=(3000 + index,))
                    self._add_proc(proc_root, 3000 + index, rel, ppid=1)
                self._set_current(
                    fixture, self.UID_SLICE, 3 * self.GIB + self.GIB + 1536 * self.MIB
                )
                self._set_current(
                    fixture, "user.slice", 3 * self.GIB + self.GIB + 1536 * self.MIB
                )
                sample = hj.collect_monitor_sample(attached)
                self.assertEqual(sample["escaped_scope_cgroup_count"], 10)
                self.assertEqual(len(sample["escaped_scope_cgroups"]), 8)
                self.assertEqual(sample["new_sibling_cgroup_count"], 3)
                evaluation = hj.evaluate_monitor_sample(attached, sample, 5 * self.GIB)
                self.assertEqual(evaluation["escaped_scope_cgroup_count"], 10)
                self.assertEqual(evaluation["new_sibling_cgroup_count"], 3)
                self.assertEqual(evaluation["outside_job_growth_bytes"], 1536 * self.MIB)
                self.assertTrue(evaluation["escape_detected"])

                class FakeProc:
                    pid = 999999

                    def __init__(self) -> None:
                        self.returncode = None

                    def poll(self):
                        return self.returncode

                    def wait(self, timeout=None):
                        raise subprocess.TimeoutExpired("fake-child", timeout)

                monitored = hj.monitor_job_process(
                    FakeProc(),
                    scope,
                    attached,
                    5 * self.GIB,
                    interval=0,
                    sample_fn=lambda _baseline: sample,
                )
                self.assertEqual(monitored["stop_reason"], "escaped_scope_detected")
                self.assertEqual(monitored["stats"]["max_escaped_scope_cgroup_count"], 10)
                self.assertEqual(monitored["stats"]["max_new_sibling_cgroup_count"], 3)
                self.assertEqual(monitored["stats"]["max_outside_job_growth_bytes"], 1536 * self.MIB)
                self.assertEqual(monitored["stats"]["max_job_memory_race_bytes"], 0)
                self.assertEqual(monitored["first_unsafe"]["escaped_scope_cgroup_count"], 10)
                self.assertEqual(monitored["first_unsafe"]["new_sibling_cgroup_count"], 3)
                self.assertEqual(monitored["first_unsafe"]["outside_job_growth_bytes"], 1536 * self.MIB)
                diagnostics = json.loads(
                    hj.format_monitor_diagnostics(attached, scope, 5 * self.GIB, monitored)
                )
                self.assertEqual(diagnostics["stats"]["max_escaped_scope_cgroup_count"], 10)
                self.assertEqual(diagnostics["first_unsafe"]["escaped_scope_cgroup_count"], 10)
                self.assertFalse(diagnostics["scope_boundary"]["outside_job_hard_capped"])
                self.assertTrue(diagnostics["scope_boundary"]["outside_scope_hard_capped"])
                self.assertIn("new_sibling_policy", diagnostics["scope_boundary"])
            finally:
                hj.close_owned_scope_cgroup(owned)

    def test_scan_descendant_paths_rejects_symlink_and_bounds_dirs_entries_depth(self) -> None:
        with _scratch_dir() as td:
            root = Path(td)
            cgroup_root = root / "cgroup"
            cgroup_root.mkdir()
            outside = root / "outside"
            (outside / "sub").mkdir(parents=True)
            os.symlink(outside, cgroup_root / "user.slice")
            with self.assertRaises(hj.MonitorObservabilityError):
                hj._scan_descendant_cgroup_paths(cgroup_root / "user.slice", cgroup_root)

            # Intermediate symlink component is also refused.
            inside = cgroup_root / "inside"
            (inside / "child").mkdir(parents=True)
            os.symlink(inside, cgroup_root / "link")
            with self.assertRaises(hj.MonitorObservabilityError):
                hj._scan_descendant_cgroup_paths(cgroup_root / "link" / "child", cgroup_root)

            base = cgroup_root / "many"
            base.mkdir()
            for index in range(20):
                (base / f"file-{index}").write_text("x", encoding="utf-8")
            (base / "one-dir").mkdir()
            with self.assertRaises(hj.MonitorObservabilityError):
                hj._scan_descendant_cgroup_paths(base, cgroup_root, max_entries=10)
            with self.assertRaises(hj.MonitorObservabilityError):
                hj._scan_descendant_cgroup_paths(base, cgroup_root, max_dirs=0)
            self.assertEqual(
                hj._scan_descendant_cgroup_paths(base, cgroup_root, max_entries=100),
                ["many/one-dir"],
            )

            deep = cgroup_root / "deep"
            (deep / "a" / "b" / "c").mkdir(parents=True)
            with self.assertRaises(hj.MonitorObservabilityError):
                hj._scan_descendant_cgroup_paths(deep, cgroup_root, max_depth=1)

    def test_identity_replacement_outside_uid_slice_and_invalid_layout_fail_closed(self) -> None:
        scope = f"bloodos-heavy-test-{os.getuid()}.scope"
        with _scratch_dir() as td:
            root = Path(td)
            fixture = self._make_fixture(root)
            baseline = self._capture(fixture)
            owned, job_dir, _job_rel, _proc_root = self._make_owned(root, fixture, scope)
            try:
                attached = hj.attach_monitored_job_cgroup(baseline, owned)
                old = root / "old-owned"
                os.rename(job_dir, old)
                self._write_cgroup_controls(job_dir, current=2 * self.GIB)
                (job_dir / "cgroup.procs").write_text("2222\n", encoding="utf-8")
                with self.assertRaises(hj.MonitorObservabilityError):
                    hj.collect_monitor_sample(attached)
            finally:
                hj.close_owned_scope_cgroup(owned)

        with _scratch_dir() as td:
            root = Path(td)
            fixture = self._make_fixture(root)
            baseline = self._capture(fixture)
            owned, job_dir, _job_rel, _proc_root = self._make_owned(root, fixture, scope)
            try:
                old = root / "old-owned-before-attach"
                os.rename(job_dir, old)
                self._write_cgroup_controls(job_dir, current=2 * self.GIB)
                with self.assertRaises(hj.MonitorObservabilityError):
                    hj.attach_monitored_job_cgroup(baseline, owned)
            finally:
                hj.close_owned_scope_cgroup(owned)

        with _scratch_dir() as td:
            root = Path(td)
            fixture = self._make_fixture(root)
            baseline = self._capture(fixture)
            for rel in (
                f"system.slice/{scope}",
                f"user.slice/user-{UID + 1}.slice/user@{UID + 1}.service/{scope}",
                f"{UID_SLICE}/{scope}",
            ):
                owned, _dir, _job_rel, _proc = self._make_owned(
                    root, fixture, scope, rel=rel
                )
                try:
                    with self.assertRaises(hj.MonitorObservabilityError):
                        hj.attach_monitored_job_cgroup(baseline, owned)
                finally:
                    hj.close_owned_scope_cgroup(owned)

        # Caller layout must match real systemd user slice/service UID layout.
        with _scratch_dir() as td:
            root = Path(td)
            fixture = self._make_fixture(root)
            mismatched = f"{UID_SLICE}/user@{UID + 1}.service/session-2.scope"
            self._write_cgroup_controls(
                Path(fixture["cgroup_root"])
                / f"{UID_SLICE}/user@{UID + 1}.service",
                current=2 * self.GIB,
            )
            self._write_cgroup_controls(
                Path(fixture["cgroup_root"]) / mismatched, current=2 * self.GIB
            )
            Path(fixture["self_cgroup"]).write_text(f"0::/{mismatched}\n", encoding="utf-8")
            with self.assertRaises(hj.MonitorObservabilityError) as ctx:
                self._capture(fixture)
            self.assertIn("mismatched", str(ctx.exception))

            non_user = "system.slice/session-2.scope"
            self._write_cgroup_controls(
                Path(fixture["cgroup_root"]) / "system.slice", current=2 * self.GIB
            )
            self._write_cgroup_controls(
                Path(fixture["cgroup_root"]) / non_user, current=2 * self.GIB
            )
            Path(fixture["self_cgroup"]).write_text(f"0::/{non_user}\n", encoding="utf-8")
            with self.assertRaises(hj.MonitorObservabilityError):
                self._capture(fixture)

        # Caller UID slice must match the process UID, not just be internally consistent.
        other = UID + 1
        other_rel = f"user.slice/user-{other}.slice/user@{other}.service/session-2.scope"
        with self.assertRaises(hj.MonitorObservabilityError) as uid_ctx:
            hj._caller_uid_slice_record([], other_rel)
        self.assertIn("does not match current uid", str(uid_ctx.exception))

    def test_first_unsafe_precedes_events_and_survives_diagnostics_truncation(self) -> None:
        with _scratch_dir() as td:
            root = Path(td)
            fixture = self._make_fixture(root)
            baseline = self._capture(fixture)

            class RollingProc:
                pid = 999999

                def __init__(self) -> None:
                    self.calls = 0
                    self.returncode = None

                def poll(self):
                    return 0 if self.calls >= 31 else None

                def wait(self, timeout=None):
                    raise subprocess.TimeoutExpired("fake-child", timeout)

            proc = RollingProc()
            base_monotonic = float(baseline["monotonic_s"])

            def next_sample(_baseline):
                proc.calls += 1
                index = proc.calls
                if index % 2 == 1:
                    available = 4 * self.GIB - index * self.MIB
                else:
                    available = 20 * self.GIB
                Path(fixture["meminfo"]).write_text(
                    f"MemAvailable: {available // 1024} kB\n"
                    f"SwapTotal: {2 * 1024**2} kB\n"
                    f"SwapFree: {2 * 1024**2} kB\n",
                    encoding="utf-8",
                )
                sample = hj.collect_monitor_sample(baseline)
                sample["monotonic_s"] = base_monotonic + index
                return sample

            result = hj.monitor_job_process(
                proc,
                "bloodos-heavy-test.scope",
                baseline,
                5 * self.GIB,
                interval=0,
                unsafe_samples=100,
                sample_fn=next_sample,
            )
            self.assertEqual(result["sample_count"], 31)
            self.assertFalse(result["stopped"])
            first_reason = (
                f"host_mem_available_below_reserve:"
                f"{4 * self.GIB - self.MIB}<{5 * self.GIB}"
            )
            self.assertEqual(result["first_unsafe"]["sample_index"], 1)
            self.assertIn(first_reason, result["first_unsafe"]["reasons"])
            self.assertEqual(result["first_unsafe"]["outside_job_growth_bytes"], 0)
            self.assertEqual(result["first_unsafe"]["escaped_scope_cgroup_count"], 0)
            self.assertGreater(min(event["sample_index"] for event in result["events"]), 1)
            self.assertFalse(any(first_reason in event["reasons"] for event in result["events"]))

            normal = hj.format_monitor_diagnostics(
                baseline, "bloodos-heavy-test.scope", 5 * self.GIB, result
            )
            self.assertLessEqual(len(normal.encode("utf-8")), hj.MONITOR_DIAGNOSTICS_MAX_BYTES)
            normal_payload = json.loads(normal)
            self.assertEqual(normal_payload["first_unsafe"], result["first_unsafe"])
            self.assertFalse(normal_payload["scope_boundary"]["outside_job_hard_capped"])
            self.assertTrue(normal_payload["scope_boundary"]["outside_scope_hard_capped"])
            self.assertTrue(normal_payload["scope_boundary"]["finite_ancestor_cap_observed"])
            self.assertGreaterEqual(
                normal_payload["scope_boundary"]["baseline_descendant_cgroup_count"], 1
            )
            self.assertEqual(
                normal_payload["scope_boundary"]["outside_job_scope_path"], self.UID_SLICE
            )

            oversized = hj.format_monitor_diagnostics(
                baseline,
                "bloodos-heavy-test.scope",
                5 * self.GIB,
                result,
                {"actions": ["x" * 5000, "y" * 5000]},
            )
            self.assertLessEqual(len(oversized.encode("utf-8")), hj.MONITOR_DIAGNOSTICS_MAX_BYTES)
            oversized_payload = json.loads(oversized)
            self.assertTrue(oversized_payload["diagnostics_truncated"])
            self.assertEqual(oversized_payload["first_unsafe"], result["first_unsafe"])

    def test_unbounded_ancestors_and_missing_observability_fail_closed(self) -> None:
        scope = f"bloodos-heavy-test-{os.getuid()}.scope"
        with _scratch_dir() as td:
            root = Path(td)
            fixture = self._make_fixture(root, unbounded=True)
            baseline = self._capture(fixture)
            boundary = baseline["scope_boundary"]
            self.assertFalse(boundary["outside_scope_hard_capped"])
            self.assertFalse(boundary["outside_job_hard_capped"])
            self.assertFalse(boundary["finite_ancestor_cap_observed"])
            self.assertFalse(boundary["finite_ancestor_limits"])
            self.assertTrue(
                any(
                    warning.startswith("outside_scope_ancestors_unbounded:")
                    for warning in boundary["warnings"]
                )
            )
            diagnostics = json.loads(
                hj.format_monitor_diagnostics(
                    baseline,
                    scope,
                    5 * self.GIB,
                    {
                        "stopped": False,
                        "stop_reason": None,
                        "sample_count": 0,
                        "unsafe_streak": 0,
                        "first_unsafe": None,
                        "stats": {},
                        "events": [],
                    },
                )
            )
            self.assertFalse(diagnostics["scope_boundary"]["finite_ancestor_cap_observed"])
            self.assertFalse(diagnostics["scope_boundary"]["outside_job_hard_capped"])
            self.assertFalse(diagnostics["scope_boundary"]["outside_scope_hard_capped"])
            self.assertTrue(diagnostics["scope_boundary"]["unbounded_ancestor_limits"])

            no_tree = dict(baseline)
            no_tree.pop("scope_tree")
            with self.assertRaises(hj.MonitorObservabilityError):
                hj.collect_monitor_sample(no_tree)

            fixed_fixture = self._make_fixture(root / "fixed")
            fixed_baseline = self._capture(fixed_fixture)
            owned, job_dir, _rel, _proc_root = self._make_owned(root, fixed_fixture, scope)
            try:
                attached = hj.attach_monitored_job_cgroup(fixed_baseline, owned)
                (job_dir / "memory.current").unlink()
                with self.assertRaises(hj.MonitorObservabilityError):
                    hj.collect_monitor_sample(attached)
            finally:
                hj.close_owned_scope_cgroup(owned)

    def test_scope_child_strips_systemd_dbus_and_uses_private_runtime_dir(self) -> None:
        env = {
            "PATH": "/usr/bin",
            "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/bus",
            "DBUS_STARTER_ADDRESS": "unix:path=/run/user/1000/bus",
            "XDG_RUNTIME_DIR": "/run/user/1000",
            "SYSTEMD_EXEC_PID": "123",
            "SYSTEMD_INVOCATION_ID": "abc",
            "HOME": "/safe/home",
        }
        removed = hj.strip_child_systemd_connection_env(env)
        self.assertEqual(
            removed,
            sorted(
                [
                    "DBUS_SESSION_BUS_ADDRESS",
                    "DBUS_STARTER_ADDRESS",
                    "XDG_RUNTIME_DIR",
                    "SYSTEMD_EXEC_PID",
                    "SYSTEMD_INVOCATION_ID",
                ]
            ),
        )
        self.assertEqual(env, {"PATH": "/usr/bin", "HOME": "/safe/home"})

        with _scratch_dir() as td:
            fake_root = Path(td) / "fake-checkout"
            runtime = hj.heavy_child_runtime_dir(fake_root)
            self.assertIn((fake_root / ".bloodos").resolve(), runtime.resolve().parents)
            self.assertEqual(runtime.name, "run")
            self.assertEqual(stat.S_IMODE(runtime.stat().st_mode), 0o700)
            for bad_mode in (0o755, 0o500, 0o770):
                os.chmod(runtime, bad_mode)
                with self.assertRaises(hj.HeavyJobError):
                    hj.heavy_child_runtime_dir(fake_root)
            os.chmod(runtime, 0o700)
            self.assertEqual(hj.heavy_child_runtime_dir(fake_root), runtime)

        hostile = {
            "PATH": "/usr/bin",
            "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/bus",
            "DBUS_STARTER_ADDRESS": "unix:path=/run/user/1000/bus",
            "XDG_RUNTIME_DIR": "/run/user/1000",
            "SYSTEMD_EXEC_PID": "123",
            "SYSTEMD_INVOCATION_ID": "abc",
            "HOME": "/safe/home",
            **hj.SERIAL_ENV,
        }
        nonce = "a" * 32
        ready_r, ready_w = os.pipe()
        release_r, release_w = os.pipe()
        child_ready = os.dup(ready_w)
        child_release = os.dup(release_r)
        hj._send_scope_release(release_w, nonce, self.SCOPE_REL, 1.0)
        _close = hj._close_fd_quiet
        try:
            captured: dict[str, str] = {}

            def fake_execvp(command: str, argv: list[str]) -> None:
                captured.update(os.environ)
                raise RuntimeError("execvp-captured")

            with mock.patch.dict(os.environ, hostile, clear=True), mock.patch.object(
                hj,
                "verify_child_limits",
                return_value={"cgroup": self.SCOPE_REL},
            ), mock.patch.object(
                hj, "acquire_child_held_lock", return_value=None
            ), mock.patch.object(
                hj,
                "heavy_child_env_defaults",
                return_value={
                    "HOME": "/safe/home",
                    "TMPDIR": "/safe/tmp",
                    "TMP": "/safe/tmp",
                    "TEMP": "/safe/tmp",
                    "XDG_CACHE_HOME": "/safe/cache",
                },
            ), mock.patch.object(
                hj, "heavy_child_runtime_dir", return_value=Path("/safe/run")
            ), mock.patch.object(
                hj.os, "execvp", side_effect=fake_execvp
            ):
                with self.assertRaises(RuntimeError):
                    hj._run_inside_scope(
                        "bloodos-heavy-test.scope",
                        ["true"],
                        ready_fd=child_ready,
                        release_fd=child_release,
                        nonce=nonce,
                    )
            child_ready = child_release = -1
            _close(ready_w)
            ready_w = -1
            _close(release_r)
            release_r = -1
            ready_payload = hj._recv_scope_handshake(
                ready_r, 1.0, "test scope ready"
            )
            self.assertEqual(ready_payload["type"], "heavy_job_scope_ready")
            self.assertEqual(ready_payload["nonce"], nonce)
            self.assertEqual(ready_payload["cgroup"], self.SCOPE_REL)
        finally:
            for fd in (ready_r, ready_w, release_r, release_w, child_ready, child_release):
                _close(fd)
        self.assertNotIn("DBUS_SESSION_BUS_ADDRESS", captured)
        self.assertNotIn("SYSTEMD_EXEC_PID", captured)
        self.assertEqual(captured["XDG_RUNTIME_DIR"], "/safe/run")
        self.assertEqual(captured["HOME"], "/safe/home")
        self.assertEqual(captured["TMPDIR"], "/safe/tmp")
        for key, value in hj.SERIAL_ENV.items():
            self.assertEqual(captured[key], value)

    def test_scope_exec_handshake_blocks_exec_on_parent_loss_stale_and_timeout(self) -> None:
        nonce = "b" * 32

        def exercise(*, release_payload: tuple[str, str] | None, close_release: bool, release_timeout: float | None = None):
            ready_r, ready_w = os.pipe()
            release_r, release_w = os.pipe()
            child_ready = os.dup(ready_w)
            child_release = os.dup(release_r)
            _close = hj._close_fd_quiet
            exec_mock = mock.MagicMock(side_effect=RuntimeError("execvp-called"))
            try:
                if release_payload is not None:
                    release_nonce, release_cgroup = release_payload
                    hj._send_scope_release(
                        release_w, release_nonce, release_cgroup, 1.0
                    )
                if close_release:
                    _close(release_w)
                    release_w = -1
                patches = [
                    mock.patch.dict(
                        os.environ, dict(hj.SERIAL_ENV), clear=False
                    ),
                    mock.patch.object(
                        hj,
                        "verify_child_limits",
                        return_value={"cgroup": self.SCOPE_REL},
                    ),
                    mock.patch.object(hj, "acquire_child_held_lock", return_value=None),
                    mock.patch.object(hj, "heavy_child_env_defaults", return_value={}),
                    mock.patch.object(
                        hj,
                        "heavy_child_runtime_dir",
                        return_value=Path("/safe/run"),
                    ),
                    mock.patch.object(hj.os, "execvp", exec_mock),
                ]
                if release_timeout is not None:
                    patches.append(
                        mock.patch.object(
                            hj, "HEAVY_JOB_RELEASE_WAIT_SECONDS", release_timeout
                        )
                    )
                with contextlib.ExitStack() as stack:
                    for patcher in patches:
                        stack.enter_context(patcher)
                    try:
                        hj._run_inside_scope(
                            "bloodos-heavy-test.scope",
                            ["true"],
                            ready_fd=child_ready,
                            release_fd=child_release,
                            nonce=nonce,
                        )
                        error = None
                    except Exception as exc:  # noqa: BLE001 - assertion captures type
                        error = exc
                child_ready = child_release = -1
                _close(ready_w)
                ready_w = -1
                _close(release_r)
                release_r = -1
                ready_payload = hj._recv_scope_handshake(
                    ready_r, 1.0, "test scope ready"
                )
                self.assertEqual(ready_payload["type"], "heavy_job_scope_ready")
                self.assertEqual(ready_payload["nonce"], nonce)
                return error, exec_mock, ready_payload
            finally:
                for fd in (ready_r, ready_w, release_r, release_w, child_ready, child_release):
                    _close(fd)

        # Success: matching release lets exec happen only after ready.
        error, exec_mock, _ = exercise(
            release_payload=(nonce, self.SCOPE_REL), close_release=True
        )
        self.assertIsInstance(error, RuntimeError)
        exec_mock.assert_called_once()

        # Stale release token: refuse, never exec.
        error, exec_mock, _ = exercise(
            release_payload=("c" * 32, self.SCOPE_REL), close_release=True
        )
        self.assertIsInstance(error, hj.ScopeHandshakeError)
        exec_mock.assert_not_called()

        # Wrong cgroup release token: refuse, never exec.
        error, exec_mock, _ = exercise(
            release_payload=(nonce, f"{SERVICE}/other.scope"), close_release=True
        )
        self.assertIsInstance(error, hj.ScopeHandshakeError)
        exec_mock.assert_not_called()

        # Parent loss before release closes pipe (EOF): refuse, never exec.
        error, exec_mock, _ = exercise(release_payload=None, close_release=True)
        self.assertIsInstance(error, hj.ScopeHandshakeError)
        exec_mock.assert_not_called()

        # Missing release within bound: timeout, never exec.
        error, exec_mock, _ = exercise(
            release_payload=None, close_release=False, release_timeout=0.02
        )
        self.assertIsInstance(error, hj.ScopeHandshakeError)
        self.assertIn("timed out", str(error))
        exec_mock.assert_not_called()

    def test_parent_launch_failures_never_release_or_signal_unverified_pid(self) -> None:
        scope = f"bloodos-heavy-test-{UID}.scope"
        expected_rel = f"{SERVICE}/{scope}"

        def run_case(
            *,
            ready_mode: str = "ready",
            pin_error: Exception | None = None,
            limits_error: Exception | None = None,
            attach_error: Exception | None = None,
            ready_timeout: float = 1.0,
        ):
            with _scratch_dir() as td:
                root = Path(td)
                fixture = self._make_fixture(root)
                baseline = self._capture(fixture)
                lock_path = root / "heavy.lock"
                events: list[str] = []
                stop_mock = mock.MagicMock(
                    return_value={
                        "actions": ["term:pidfd_sig15:pid=1111:ok"],
                        "scope_unit": scope,
                    }
                )
                pin_mock = mock.MagicMock()
                attach_mock = mock.MagicMock()
                monitor_mock = mock.MagicMock(return_value={"stopped": False})
                close_mock = mock.MagicMock()
                state: dict[str, object] = {}

                class FakeOwned:
                    scope_unit = scope
                    path = expected_rel
                    fd = -1
                    dev = 1
                    ino = 1

                class FakeProc:
                    def __init__(
                        self,
                        release_child_fd: int | None = None,
                        ready_dup: int | None = None,
                    ) -> None:
                        self.returncode = None
                        self.release_child_fd = release_child_fd
                        self.ready_dup = ready_dup
                        self.released_bytes = b""
                        self.wait_calls = 0
                        self.terminated = False
                        self.killed = False

                    def poll(self):
                        return self.returncode

                    def wait(self, timeout=None):
                        self.wait_calls += 1
                        if self.release_child_fd is not None:
                            try:
                                self.released_bytes = os.read(
                                    self.release_child_fd, 4096
                                )
                            finally:
                                os.close(self.release_child_fd)
                                self.release_child_fd = None
                        if self.ready_dup is not None:
                            os.close(self.ready_dup)
                            self.ready_dup = None
                        self.returncode = 0
                        return 0

                    def terminate(self):
                        self.terminated = True

                    def kill(self):
                        self.killed = True

                def fake_popen(argv, **kwargs):
                    events.append("spawn")
                    state["argv"] = list(argv)
                    state["pass_fds"] = kwargs.get("pass_fds")
                    ready_fd = int(argv[argv.index("--ready-fd") + 1])
                    release_fd = int(argv[argv.index("--release-fd") + 1])
                    nonce = argv[argv.index("--nonce") + 1]
                    proc = FakeProc(os.dup(release_fd))
                    state["proc"] = proc
                    if ready_mode == "ready":
                        hj._send_scope_ready(ready_fd, nonce, expected_rel, 1.0)
                    elif ready_mode == "stale":
                        hj._send_scope_ready(
                            ready_fd, "f" * 32, expected_rel, 1.0
                        )
                    elif ready_mode == "wrong_cgroup":
                        hj._send_scope_ready(
                            ready_fd, nonce, f"{SERVICE}/other.scope", 1.0
                        )
                    elif ready_mode == "timeout":
                        proc.ready_dup = os.dup(ready_fd)
                    elif ready_mode == "child_exit_78":
                        proc.returncode = 78
                    return proc

                @contextlib.contextmanager
                def fake_lock(*args, **kwargs):
                    events.append("lock")
                    yield Path(args[0]) if args else None

                if pin_error is not None:
                    pin_mock.side_effect = pin_error
                else:
                    pin_mock.side_effect = lambda *a, **k: (
                        events.append("pin"),
                        FakeOwned(),
                    )[1]
                if limits_error is not None:
                    limits_mock = mock.MagicMock(side_effect=limits_error)
                else:
                    limits_mock = mock.MagicMock(
                        side_effect=lambda *a, **k: events.append("limits") or {}
                    )
                if attach_error is not None:
                    attach_mock.side_effect = attach_error
                else:
                    attached = dict(baseline)
                    attached["job_cgroup"] = {"pids": [1111]}
                    attach_mock.side_effect = lambda *a, **k: (
                        events.append("attach"),
                        attached,
                    )[1]
                monitor_mock.side_effect = lambda *a, **k: (
                    events.append("monitor"),
                    {"stopped": False},
                )[1]
                real_send_release = hj._send_scope_release

                def wrapped_send_release(fd, nonce, cgroup, timeout):
                    events.append("release_sent")
                    return real_send_release(fd, nonce, cgroup, timeout)

                with mock.patch.object(hj, "exclusive_job_lock", fake_lock), mock.patch.object(
                    hj, "preflight_memory", return_value={}
                ), mock.patch.object(
                    hj, "capture_monitor_baseline", return_value=baseline
                ), mock.patch.object(
                    hj,
                    "check_systemd_user_scope",
                    return_value="/usr/bin/systemd-run",
                ), mock.patch.object(
                    hj, "check_fixed_scope_inactive"
                ), mock.patch.object(
                    hj, "heavy_child_env_defaults", return_value={}
                ), mock.patch.object(
                    hj, "HEAVY_JOB_READY_TIMEOUT_SECONDS", ready_timeout
                ), mock.patch.object(
                    hj.subprocess, "Popen", side_effect=fake_popen
                ), mock.patch.object(
                    hj, "pin_owned_scope_cgroup", pin_mock
                ), mock.patch.object(
                    hj, "_verify_pinned_scope_limits", limits_mock
                ), mock.patch.object(
                    hj, "_owned_path_matches", return_value=True
                ), mock.patch.object(
                    hj, "attach_monitored_job_cgroup", attach_mock
                ), mock.patch.object(
                    hj, "_send_scope_release", side_effect=wrapped_send_release
                ), mock.patch.object(
                    hj, "monitor_job_process", monitor_mock
                ), mock.patch.object(
                    hj, "stop_owned_scope", stop_mock
                ), mock.patch.object(
                    hj, "close_owned_scope_cgroup", close_mock
                ):
                    error = None
                    rc = None
                    try:
                        rc = hj.run_heavy_job(
                            ["true"],
                            lock_file=lock_path,
                            unit_prefix="bloodos-heavy-test",
                        )
                    except Exception as exc:  # noqa: BLE001
                        error = exc
                proc = state.get("proc")
                if proc is not None and proc.release_child_fd is not None:
                    os.close(proc.release_child_fd)
                    proc.release_child_fd = None
                if proc is not None and proc.ready_dup is not None:
                    os.close(proc.ready_dup)
                    proc.ready_dup = None
                return {
                    "error": error,
                    "rc": rc,
                    "events": events,
                    "proc": proc,
                    "stop": stop_mock,
                    "pin": pin_mock,
                    "attach": attach_mock,
                    "monitor": monitor_mock,
                    "close": close_mock,
                    "state": state,
                }

        # Pin failure: child is not released, reaped, never signaled unverified.
        result = run_case(pin_error=hj.ScopeUnavailableError("pin failed"))
        self.assertIsInstance(result["error"], hj.ScopeUnavailableError)
        self.assertEqual(result["proc"].released_bytes, b"")
        self.assertFalse(result["proc"].terminated)
        self.assertFalse(result["proc"].killed)
        self.assertGreaterEqual(result["proc"].wait_calls, 1)
        result["stop"].assert_not_called()
        result["attach"].assert_not_called()
        result["monitor"].assert_not_called()
        self.assertNotIn("release_sent", result["events"])
        result["close"].assert_called_once()

        # Limit validation failure after pin: no release, no unverified signal.
        result = run_case(limits_error=hj.ScopeUnavailableError("limit mismatch"))
        self.assertIsInstance(result["error"], hj.ScopeUnavailableError)
        self.assertEqual(result["proc"].released_bytes, b"")
        self.assertFalse(result["proc"].terminated)
        self.assertFalse(result["proc"].killed)
        result["stop"].assert_not_called()
        result["monitor"].assert_not_called()
        self.assertNotIn("release_sent", result["events"])

        # Monitoring attach failure after pin: no release, no unverified signal.
        result = run_case(attach_error=hj.MonitorObservabilityError("attach failed"))
        self.assertIsInstance(result["error"], hj.MonitorObservabilityError)
        self.assertEqual(result["proc"].released_bytes, b"")
        self.assertFalse(result["proc"].terminated)
        self.assertFalse(result["proc"].killed)
        result["stop"].assert_not_called()
        result["monitor"].assert_not_called()
        self.assertNotIn("release_sent", result["events"])

        # Stale readiness token: pin never runs, no release, no signal.
        result = run_case(ready_mode="stale")
        self.assertIsInstance(result["error"], hj.ScopeHandshakeError)
        result["pin"].assert_not_called()
        self.assertEqual(result["proc"].released_bytes, b"")
        self.assertFalse(result["proc"].terminated)
        self.assertFalse(result["proc"].killed)
        result["stop"].assert_not_called()

        # Wrong cgroup readiness: pin mismatch refuses release, no signal.
        result = run_case(ready_mode="wrong_cgroup")
        self.assertIsInstance(result["error"], hj.ScopeUnavailableError)
        self.assertEqual(result["proc"].released_bytes, b"")
        self.assertFalse(result["proc"].terminated)
        self.assertFalse(result["proc"].killed)
        result["stop"].assert_not_called()
        self.assertNotIn("release_sent", result["events"])

        # Readiness timeout: bounded failure, child closed/abandoned without signal.
        result = run_case(ready_mode="timeout", ready_timeout=0.02)
        self.assertIsInstance(result["error"], hj.ScopeHandshakeError)
        self.assertIn("timed out", str(result["error"]))
        result["pin"].assert_not_called()
        self.assertEqual(result["proc"].released_bytes, b"")
        self.assertFalse(result["proc"].terminated)
        self.assertFalse(result["proc"].killed)
        result["stop"].assert_not_called()

        # Early child failure before readiness preserves safe rc detail/code.
        result = run_case(ready_mode="child_exit_78")
        self.assertIsInstance(result["error"], hj.ScopeChildExitError)
        self.assertEqual(result["error"].exit_code, 78)
        self.assertEqual(result["error"].child_exit_code, 78)
        self.assertIn("rc=78", str(result["error"]))
        result["pin"].assert_not_called()
        self.assertEqual(result["proc"].released_bytes, b"")
        self.assertFalse(result["proc"].terminated)
        self.assertFalse(result["proc"].killed)
        result["stop"].assert_not_called()
        self.assertNotIn("release_sent", result["events"])

        # Success: release only after ownership, limits, and monitoring attach.
        result = run_case(ready_mode="ready")
        self.assertIsNone(result["error"])
        self.assertEqual(result["rc"], 0)
        events = result["events"]
        self.assertLess(events.index("pin"), events.index("limits"))
        self.assertLess(events.index("limits"), events.index("attach"))
        self.assertLess(events.index("attach"), events.index("release_sent"))
        self.assertLess(events.index("release_sent"), events.index("monitor"))
        release_payload = json.loads(result["proc"].released_bytes.decode().strip())
        self.assertEqual(release_payload["type"], "heavy_job_scope_release")
        self.assertEqual(release_payload["cgroup"], expected_rel)
        self.assertEqual(len(result["state"]["pass_fds"]), 2)
        self.assertIn("--ready-fd", result["state"]["argv"])
        self.assertIn("--release-fd", result["state"]["argv"])
        self.assertIn("--nonce", result["state"]["argv"])

    def test_real_verify_limits_format_canonical_handshake_and_malformed_refusal(self) -> None:
        scope = f"bloodos-heavy-test-{UID}.scope"
        rel = f"{SERVICE}/{scope}"
        with _scratch_dir() as td:
            root = Path(td)
            fixture = self._make_fixture(root)
            scope_dir = Path(fixture["cgroup_root"]) / rel
            scope_dir.mkdir(parents=True, exist_ok=True)
            for name, value in {
                "memory.max": str(hj.SCOPE_MEMORY_MAX_BYTES),
                "memory.high": str(hj.SCOPE_MEMORY_HIGH_BYTES),
                "memory.swap.max": "0",
                "pids.max": str(hj.SCOPE_TASKS_MAX),
                "memory.current": str(8 * self.MIB),
            }.items():
                (scope_dir / name).write_text(value + "\n", encoding="utf-8")
            Path(fixture["self_cgroup"]).write_text(
                f"0::/{rel}\n", encoding="utf-8"
            )
            verified = hj.verify_child_limits(
                scope,
                cgroup_root=Path(fixture["cgroup_root"]),
                self_cgroup_path=Path(fixture["self_cgroup"]),
            )
            self.assertEqual(verified["cgroup"], f"/{rel}")

            nonce = "d" * 32
            ready_r, ready_w = os.pipe()
            release_r, release_w = os.pipe()
            child_ready = os.dup(ready_w)
            child_release = os.dup(release_r)
            _close = hj._close_fd_quiet
            try:
                hj._send_scope_release(release_w, nonce, rel, 1.0)
                _close(release_w)
                release_w = -1
                exec_mock = mock.MagicMock(side_effect=RuntimeError("execvp-called"))
                with mock.patch.dict(
                    os.environ, dict(hj.SERIAL_ENV), clear=False
                ), mock.patch.object(
                    hj, "verify_child_limits", return_value=verified
                ), mock.patch.object(
                    hj, "acquire_child_held_lock", return_value=None
                ), mock.patch.object(
                    hj, "heavy_child_env_defaults", return_value={}
                ), mock.patch.object(
                    hj,
                    "heavy_child_runtime_dir",
                    return_value=Path("/safe/run"),
                ), mock.patch.object(
                    hj.os, "execvp", exec_mock
                ):
                    with self.assertRaises(RuntimeError):
                        hj._run_inside_scope(
                            scope,
                            ["true"],
                            ready_fd=child_ready,
                            release_fd=child_release,
                            nonce=nonce,
                        )
                child_ready = child_release = -1
                _close(ready_w)
                ready_w = -1
                _close(release_r)
                release_r = -1
                ready_payload = hj._recv_scope_handshake(
                    ready_r, 1.0, "real verify ready"
                )
                self.assertEqual(ready_payload["cgroup"], rel)
                exec_mock.assert_called_once()
            finally:
                for fd in (
                    ready_r,
                    ready_w,
                    release_r,
                    release_w,
                    child_ready,
                    child_release,
                ):
                    _close(fd)

            # Canonical helper accepts one leading slash, rejects malformed paths.
            self.assertEqual(hj._canonical_cgroup_rel(f"/{rel}", "probe"), rel)
            self.assertEqual(hj._canonical_cgroup_rel(rel, "probe"), rel)
            for malformed in (
                "",
                "/",
                "//x",
                "x/",
                "x//y",
                "x/./y",
                "x/../y",
                "x y",
                "x\ny",
                "x\x7fy",
            ):
                with self.assertRaises(hj.ScopeHandshakeError):
                    hj._canonical_cgroup_rel(malformed, "probe")

            # Malformed ready/release handshake paths are refused.
            bad_ready_r, bad_ready_w = os.pipe()
            try:
                hj._send_scope_handshake(
                    bad_ready_w,
                    {
                        "schema": 1,
                        "type": "heavy_job_scope_ready",
                        "nonce": nonce,
                        "cgroup": "//bad",
                    },
                    1.0,
                    "bad ready",
                )
                _close(bad_ready_w)
                bad_ready_w = -1
                with self.assertRaises(hj.ScopeHandshakeError):
                    hj._await_scope_ready(bad_ready_r, nonce, 1.0)
            finally:
                _close(bad_ready_r)
                _close(bad_ready_w)

            bad_release_r, bad_release_w = os.pipe()
            try:
                hj._send_scope_handshake(
                    bad_release_w,
                    {
                        "schema": 1,
                        "type": "heavy_job_scope_release",
                        "nonce": nonce,
                        "cgroup": "x//y",
                    },
                    1.0,
                    "bad release",
                )
                _close(bad_release_w)
                bad_release_w = -1
                with self.assertRaises(hj.ScopeHandshakeError):
                    hj._await_scope_release(bad_release_r, nonce, rel, 1.0)
            finally:
                _close(bad_release_r)
                _close(bad_release_w)

            # verify_child_limits rejects malformed child cgroup paths.
            malformed_cgroup = root / "malformed.cgroup"
            malformed_cgroup.write_text(
                "0::/user.slice//bloodos-heavy-test.scope\n", encoding="utf-8"
            )
            with self.assertRaises(hj.ChildLimitError) as ctx:
                hj.verify_child_limits(
                    "bloodos-heavy-test.scope",
                    cgroup_root=Path(fixture["cgroup_root"]),
                    self_cgroup_path=malformed_cgroup,
                )
            self.assertIn("malformed child cgroup path", str(ctx.exception))

    def test_bounded_owned_pid_scan_and_stop_read_errors_fail_closed(self) -> None:
        scope = f"bloodos-heavy-test-{UID}.scope"
        with _scratch_dir() as td:
            root = Path(td)
            fixture = self._make_fixture(root)
            owned, job_dir, job_rel, _proc_root = self._make_owned(
                root, fixture, scope
            )
            try:
                self.assertEqual(hj._collect_owned_pids(owned), [1111])
                with self.assertRaises(hj.MonitorObservabilityError):
                    hj._collect_owned_pids(owned, max_entries=2)
                (job_dir / "sub").mkdir()
                with self.assertRaises(hj.MonitorObservabilityError):
                    hj._collect_owned_pids(owned, max_dirs=0)
                with self.assertRaises(hj.MonitorObservabilityError):
                    hj._collect_owned_pids(owned, max_depth=0)
                self.assertEqual(hj._collect_owned_pids(owned), [1111])
            finally:
                hj.close_owned_scope_cgroup(owned)

        with _scratch_dir() as td:
            root = Path(td)
            fixture = self._make_fixture(root)
            owned, _job_dir, job_rel, proc_root = self._make_owned(
                root, fixture, scope
            )

            class FakeProc:
                pid = 999999

                def poll(self):
                    return 0

                def wait(self, timeout=None):
                    return 0

            opened: list[int] = []
            signals: list[tuple[int, int]] = []

            def fake_pidfd_open(pid: int) -> int:
                opened.append(pid)
                return 6000 + pid

            def fake_send(pidfd: int, sig: int) -> None:
                signals.append((pidfd - 6000, sig))

            scan_errors = [
                [1111],
                hj.MonitorObservabilityError("post-term scan failed"),
                hj.MonitorObservabilityError("final scan failed"),
                hj.MonitorObservabilityError("validated scan failed"),
            ]
            try:
                with mock.patch.object(
                    hj, "_collect_owned_pids", side_effect=scan_errors
                ), mock.patch.object(
                    hj.os, "pidfd_open", side_effect=fake_pidfd_open
                ), mock.patch.object(
                    hj.signal, "pidfd_send_signal", side_effect=fake_send
                ):
                    stopped = hj.stop_owned_scope(
                        scope,
                        FakeProc(),
                        owned_cgroup=owned,
                        proc_root=proc_root,
                        grace_seconds=0,
                    )
                self.assertTrue(stopped["refused"])
                self.assertFalse(stopped["identity_verified"])
                self.assertEqual(opened, [1111])
                self.assertEqual(signals[-1][1] if signals else None, signal.SIGTERM)
                self.assertNotIn(signal.SIGKILL, [sig for _pid, sig in signals])
                self.assertTrue(
                    any(
                        action.startswith("post_term_pid_scan_error:")
                        for action in stopped["actions"]
                    )
                )
                self.assertTrue(
                    any(
                        action.startswith("final_pid_scan_error:")
                        for action in stopped["actions"]
                    )
                )
                self.assertEqual(job_rel, owned.path)
            finally:
                hj.close_owned_scope_cgroup(owned)

    def test_stop_refuses_remaining_pids_with_failed_kill_validation_or_zero_pidfds(self) -> None:
        scope = f"bloodos-heavy-test-{UID}.scope"

        class FakeProc:
            pid = 999999

            def poll(self):
                return 0

            def wait(self, timeout=None):
                return 0

        def setup():
            td = _scratch_dir()
            root = Path(td.name)
            fixture = self._make_fixture(root)
            owned, _job_dir, _rel, proc_root = self._make_owned(
                root, fixture, scope
            )
            return td, owned, proc_root

        # Probe-stop case: final scan sees remaining PID, SIGKILL validation fails.
        td, owned, proc_root = setup()
        try:
            scans = [
                [1111],
                [1111],
                [1111],
                hj.MonitorObservabilityError("kill validation scan failed"),
            ]
            signals: list[tuple[int, int]] = []
            with mock.patch.object(
                hj, "_collect_owned_pids", side_effect=scans
            ), mock.patch.object(
                hj.os, "pidfd_open", side_effect=lambda pid: 7000 + pid
            ), mock.patch.object(
                hj.signal,
                "pidfd_send_signal",
                side_effect=lambda pidfd, sig: signals.append((pidfd - 7000, sig)),
            ):
                result = hj.stop_owned_scope(
                    scope,
                    FakeProc(),
                    owned_cgroup=owned,
                    proc_root=proc_root,
                    grace_seconds=0,
                )
            self.assertEqual(signals, [(1111, signal.SIGTERM)])
            self.assertTrue(result["refused"])
            self.assertFalse(result["identity_verified"])
            self.assertTrue(
                any("refused_unverified_kill" in action for action in result["actions"])
            )
        finally:
            hj.close_owned_scope_cgroup(owned)
            td.cleanup()

        # Final SIGKILL sees remaining PID but zero pidfds validate (open fails).
        td, owned, proc_root = setup()
        try:
            scans = [[1111], [1111], [1111], [1111]]
            signals = []
            open_calls = {"n": 0}

            def flaky_pidfd_open(pid: int) -> int:
                open_calls["n"] += 1
                if open_calls["n"] == 1:
                    return 7000 + pid
                raise OSError("pidfd_open failed")

            with mock.patch.object(
                hj, "_collect_owned_pids", side_effect=scans
            ), mock.patch.object(
                hj.os, "pidfd_open", side_effect=flaky_pidfd_open
            ), mock.patch.object(
                hj.signal,
                "pidfd_send_signal",
                side_effect=lambda pidfd, sig: signals.append((pidfd - 7000, sig)),
            ):
                result = hj.stop_owned_scope(
                    scope,
                    FakeProc(),
                    owned_cgroup=owned,
                    proc_root=proc_root,
                    grace_seconds=0,
                )
            self.assertEqual(signals, [(1111, signal.SIGTERM)])
            self.assertTrue(result["refused"])
            self.assertFalse(result["identity_verified"])
            self.assertTrue(
                any("no_validated_owned_pidfds" in action for action in result["actions"])
            )
            self.assertTrue(
                any("refused_unverified_kill" in action for action in result["actions"])
            )
        finally:
            hj.close_owned_scope_cgroup(owned)
            td.cleanup()

    def test_monitor_verified_normal_teardown_preserves_exit_and_prior_events(self) -> None:
        scope = f"bloodos-heavy-test-{UID}.scope"

        class FakeProc:
            pid = 999999

            def __init__(self) -> None:
                self.returncode = None

            def poll(self):
                return self.returncode

            def wait(self, timeout=None):
                if self.returncode is not None:
                    return self.returncode
                raise subprocess.TimeoutExpired("fake-child", timeout)

        with _scratch_dir() as td:
            root = Path(td)
            fixture = self._make_fixture(root)
            baseline = self._capture(fixture)
            owned, job_dir, _rel, _proc_root = self._make_owned(
                root, fixture, scope
            )
            proc = FakeProc()
            try:
                attached = hj.attach_monitored_job_cgroup(baseline, owned)
                calls = {"n": 0, "first": None}

                def sample_fn(_baseline):
                    calls["n"] += 1
                    if calls["n"] == 1:
                        sample = hj.collect_monitor_sample(attached)
                        sample["host"]["mem_available_bytes"] = 4 * self.GIB
                        calls["first"] = sample
                        return sample
                    if calls["n"] == 2:
                        proc.returncode = 7
                        shutil.rmtree(job_dir)
                        return hj.collect_monitor_sample(attached)
                    raise AssertionError("unexpected extra sample")

                result = hj.monitor_job_process(
                    proc,
                    scope,
                    attached,
                    5 * self.GIB,
                    interval=0,
                    unsafe_samples=3,
                    sample_fn=sample_fn,
                )
                self.assertEqual(calls["n"], 2)
                self.assertFalse(result["stopped"])
                self.assertIsNone(result["stop_reason"])
                self.assertEqual(result["sample_count"], 2)
                self.assertEqual(result["process_exit_code"], 7)
                self.assertIsNotNone(result["first_unsafe"])
                self.assertTrue(
                    any(
                        reason.startswith("host_mem_available_below_reserve")
                        for reason in result["first_unsafe"]["reasons"]
                    )
                )
                self.assertFalse(
                    any(
                        "observability_lost" in reason
                        for event in result["events"]
                        for reason in event["reasons"]
                    )
                )
                self.assertEqual(len(result["events"]), 1)
            finally:
                hj.close_owned_scope_cgroup(owned)

    def test_monitor_teardown_fails_closed_unless_disappearance_and_exit_verified(self) -> None:
        scope = f"bloodos-heavy-test-{UID}.scope"

        class FakeProc:
            pid = 999999

            def __init__(self) -> None:
                self.returncode = None

            def poll(self):
                return self.returncode

            def wait(self, timeout=None):
                if self.returncode is not None:
                    return self.returncode
                raise subprocess.TimeoutExpired("fake-child", timeout)

        def run_case(mode: str):
            td = _scratch_dir()
            root = Path(td.name)
            fixture = self._make_fixture(root)
            baseline = self._capture(fixture)
            owned, job_dir, _rel, _proc_root = self._make_owned(root, fixture, scope)
            proc = FakeProc()
            calls = {"n": 0}
            attached = (
                {}
                if mode == "ambiguous_missing_binding"
                else hj.attach_monitored_job_cgroup(baseline, owned)
            )

            def sample_fn(_baseline):
                calls["n"] += 1
                if mode == "replacement":
                    old = root / "old-teardown"
                    os.rename(job_dir, old)
                    self._write_cgroup_controls(job_dir, current=1 * self.MIB)
                    proc.returncode = 0
                    return hj.collect_monitor_sample(attached)
                if mode == "still_active":
                    shutil.rmtree(job_dir)
                    proc.returncode = None
                    return hj.collect_monitor_sample(attached)
                proc.returncode = 0
                if mode == "permission":
                    raise hj.MonitorObservabilityError(
                        "cannot open job owned cgroup memory.current: Permission denied"
                    )
                if mode == "counter":
                    raise hj.MonitorObservabilityError(
                        "PSI total decreased for host; refusing to rely on consistent observation"
                    )
                if mode == "unrelated":
                    raise hj.MonitorObservabilityError(
                        "missing monitoring observability memory.pressure at original caller cgroup"
                    )
                if mode == "generic_exit":
                    raise hj.MonitorObservabilityError(
                        "pinned owned cgroup identity changed during PID scan"
                    )
                if mode == "ambiguous_subclass_present":
                    raise hj.OwnedCgroupDisappearedError(
                        "claimed job cgroup disappeared while path remains"
                    )
                if mode == "ambiguous_missing_binding":
                    raise hj.OwnedCgroupDisappearedError(
                        "claimed job cgroup disappeared without baseline binding"
                    )
                raise AssertionError(mode)

            try:
                with mock.patch.object(hj, "MONITOR_EXIT_GRACE_SECONDS", 0.01):
                    if mode == "ambiguous_missing_binding":
                        # Use sample_fn that still raises subclass but baseline {}.
                        result = hj.monitor_job_process(
                            proc,
                            scope,
                            {},
                            5 * self.GIB,
                            interval=0,
                            sample_fn=lambda _b: sample_fn(_b),
                        )
                    else:
                        result = hj.monitor_job_process(
                            proc,
                            scope,
                            attached,
                            5 * self.GIB,
                            interval=0,
                            sample_fn=sample_fn,
                        )
                self.assertTrue(result["stopped"], mode)
                self.assertEqual(result["stop_reason"], "observability_lost", mode)
                self.assertIsNotNone(result["first_unsafe"], mode)
                self.assertTrue(
                    any(
                        reason.startswith("observability_lost:")
                        for reason in result["first_unsafe"]["reasons"]
                    ),
                    mode,
                )
                return result
            finally:
                hj.close_owned_scope_cgroup(owned)
                td.cleanup()

        for mode in (
            "replacement",
            "permission",
            "counter",
            "unrelated",
            "still_active",
            "generic_exit",
            "ambiguous_subclass_present",
            "ambiguous_missing_binding",
        ):
            with self.subTest(mode=mode):
                result = run_case(mode)
                if mode == "replacement":
                    self.assertTrue(
                        any("identity changed" in r for r in result["first_unsafe"]["reasons"])
                    )
                if mode == "still_active":
                    self.assertTrue(
                        any("disappeared during job" in r for r in result["first_unsafe"]["reasons"])
                    )

    def test_find_scope_cgroup_rejects_symlink_base(self) -> None:
        scope = f"bloodos-heavy-test-{UID}.scope"
        with _scratch_dir() as td:
            root = Path(td)
            cgroup_root = root / "cgroup"
            cgroup_root.mkdir()
            outside = root / "outside"
            (outside / scope).mkdir(parents=True)
            os.symlink(outside, cgroup_root / "user.slice")
            with self.assertRaises(hj.ScopeUnavailableError):
                hj.find_scope_cgroup_rel(cgroup_root, scope)
            with self.assertRaises(hj.ScopeUnavailableError):
                hj.pin_owned_scope_cgroup(scope, cgroup_root=cgroup_root, timeout=0)


if __name__ == "__main__":
    unittest.main()
