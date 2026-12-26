#!/usr/bin/env python3
"""Deterministic unit wrapper for integrated scratch+trace reservation checks."""
from __future__ import annotations

import importlib.util
import os
import shutil
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
WORK = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(WORK / "tools"))
import trace_paths  # noqa: E402


def load_checker():
    path = WORK / "tools/reservation_check.py"
    spec = importlib.util.spec_from_file_location("reservation_check_trace", path)
    mod = importlib.util.module_from_spec(spec)
    assert spec is not None and spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


class ReservationChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_checker()
        cls.root = trace_paths.find_root(WORK)
        cls.scratch = trace_paths.scratch_root(cls.root)
        cls.tmp = Path(os.environ.get("TMPDIR") or (cls.scratch / "tmp"))
        cls.tmp.mkdir(parents=True, exist_ok=True)
        cls.created_tmp = os.environ.get("TMPDIR") is None
        cls.results = cls.mod.run_all(cls.root, WORK)

    @classmethod
    def tearDownClass(cls):
        if cls.created_tmp:
            shutil.rmtree(cls.tmp, ignore_errors=True)
        for p in (WORK / "__pycache__", WORK / "tools/__pycache__",
                  WORK / "tests/__pycache__"):
            shutil.rmtree(p, ignore_errors=True)

    def test_old_layout_reproduces_both_unreserved_guest_gaps(self):
        self.assertEqual(
            self.results["old_layout_gap"]["old_layout_allocated_scratch"], "0x2008000")
        self.assertEqual(
            self.results["trace_gap"]["scratch_allocated_but_trace_gap_allocated"], "0x200c000")

    def test_collision_refuses_atomically(self):
        self.assertEqual(self.results["collision"]["collision_error"], "AlreadyAllocated")
        self.assertTrue(self.results["collision"]["bitmap_unchanged"])

    def test_exhaustion_refuses_and_keeps_both_windows_unavailable(self):
        self.assertEqual(self.results["exhaustion"]["exhaustion_error"], "OutOfMemory")
        self.assertEqual(self.results["exhaustion"]["free_frames"], 0)
        self.assertEqual(self.results["exhaustion"]["window_states_checked"], 6)

    def test_partial_reservation_rollback_preserves_mixed_states(self):
        self.assertTrue(self.results["partial_rollback"]["free_frame0"])
        self.assertTrue(self.results["partial_rollback"]["allocated_frame1"])
        self.assertTrue(self.results["partial_rollback"]["rollback_mixed_range_unchanged"])

    def test_actual_allocation_exclusion_covers_scratch_and_trace(self):
        full = self.results["patched_full_window_exclusion"]
        self.assertEqual(full["first"], "0x103000")
        self.assertEqual(full["scratch_allocated"], 0)
        self.assertEqual(full["trace_allocated"], 0)
        self.assertEqual(full["guest_reserved_pages"], 6)
        self.assertEqual(full["allocated_frames"], full["free_after_reserve"])
        small = self.results["small_window_allocation_exclusion"]
        self.assertEqual(small["first_alloc"], "0x200e000")
        self.assertEqual(small["realloc"], "0x200e000")
        self.assertEqual(small["scratch_allocated"], 0)
        self.assertEqual(small["trace_allocated"], 0)

    def test_integrated_emitter_guards_and_guest_gate_cover_both_ranges(self):
        emitter = self.results["integrated_emitter_source"]
        self.assertEqual(emitter["guards"], [0, 15])
        self.assertEqual(emitter["scratch_pt_stack_entries"], [8, 9, 10, 11])
        self.assertEqual(emitter["trace_pt_stack_entries"], [12, 13])
        self.assertTrue(emitter["handoff_order_bitmap_scratch_trace_guard"])
        self.assertEqual(emitter["handoff_actual_fixed_order"], [
            "BOOT_VADDR", "PT_VADDR", "STACK_GUARD_VADDR", "HANDOFF_VADDR",
            "BITMAP_VADDR", "GUEST_SCRATCH_VADDR", "GUEST_TRACE_VADDR", "EXC_GUARD_VADDR"])
        self.assertTrue(emitter["wx_unchanged"])
        gate = self.results["integrated_guest_gate"]
        self.assertTrue(gate["handoff_check_before_first_scratch_and_trace_use"])
        self.assertEqual(gate["scratch_vaddr"], "0x2008000")
        self.assertEqual(gate["trace_vaddr"], "0x200c000")
        self.assertEqual(gate["startup_gate_status"], 101)
        self.assertEqual(gate["guest_regions"], ["scratch", "trace"])

    def test_reservation_fixture_and_preserved_bases(self):
        fixture = self.results["reservation_fixture"]
        self.assertTrue(fixture["uses_real_memory_allocator_api"])
        self.assertTrue(fixture["handoff_check_before_first_scratch_and_trace_use"])
        self.assertEqual(fixture["reserved_windows"], ["scratch", "trace"])
        archive = self.results["archive_scope"]
        self.assertEqual(archive["preserved_archive_unchanged"], 11)
        self.assertEqual(archive["published_task_guest_and_decoder_bases_unchanged"], 5)
        self.assertTrue(archive["overlay_source_only"])


if __name__ == "__main__":
    sys.exit(unittest.main())
