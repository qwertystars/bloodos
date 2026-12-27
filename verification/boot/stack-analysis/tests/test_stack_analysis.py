#!/usr/bin/env python3
"""Deterministic, fail-closed regression tests for the stack-analysis verifier.

Run from checkout root:
  python3 -B -m unittest discover -s verification/boot/stack-analysis/tests -v
"""
from __future__ import annotations

import contextlib
import copy
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

TESTS = Path(__file__).resolve().parent
LANE = TESTS.parent
ROOT = LANE.parents[2]
SCRATCH = ROOT / ("." + "bloodos") / "tmp" / "stack-analysis-tests"
VERIFY = LANE / "verify.py"
STACKCHECK = LANE / "stackcheck.py"
LAYOUT_V3 = LANE / "layouts" / "v3-guest.json"
PINS = LANE / "pins" / "public-artifacts.json"
FIXTURES = LANE / "fixtures"
MANIFEST = FIXTURES / "manifest.json"

sys.path.insert(0, str(LANE))
import stackcheck  # noqa: E402
import verify  # noqa: E402

_FULL_RESULT = None


def full_result():
    global _FULL_RESULT
    if _FULL_RESULT is None:
        _FULL_RESULT = verify.run_verification(ROOT, "objdump")
    return _FULL_RESULT


def raw_shape_from_summary(name):
    """Reconstruct the raw stackcheck result shape from the cached summary."""
    s = full_result()["public_artifacts"][name]
    probes = s["probe_pattern_count"]
    return {
        "input": {"sha256": s["sha256"]},
        "status": s["status"],
        "reason": s["reason"],
        "analysis": {
            "max_stack_depth_bytes": s["max_stack_depth_bytes"],
            "max_stack_depth_effect": s["max_stack_depth_effect"],
            "max_stack_allocation_bytes": s["max_stack_allocation_bytes"],
            "max_stack_memory_reference_bytes": s["max_stack_memory_reference_bytes"],
            "available_stack_bytes": s["available_bytes"],
            "headroom_bytes": s["headroom_bytes"],
            "discovered_function_count": s["discovered_function_count"],
            "prologue_function_count": s["prologue_function_count"],
            "reachable_function_count": s["reachable_function_count"],
            "call_edges_direct": s["call_edges_direct"],
            "call_edges_got_resolved": s["call_edges_got_resolved"],
            "call_graph_cyclic": s["call_graph_cyclic"],
            "unknown_reachable_count": s["unknown_reachable_count"],
            "unknown_reachable_unique_address_count": len({
                u["address"] for u in s["reachable_unknowns"]
            }),
            "unknown_unreachable_count": s["unknown_unreachable_count"],
            "reachable_unknowns": s["reachable_unknowns"],
            "max_stack_path": [{"function": int(x, 16)}
                               for x in s["max_stack_path_functions"]],
            "probe_patterns": {str(i): [{}] for i in range(probes)},
            "guard_address_literals": [{"value": int(x, 16)}
                                       for x in s["guard_address_literals"]],
            "accounting": s["accounting"],
        },
        "bounds": {
            "available_bytes": s["available_bytes"],
            "headroom_bytes": s["headroom_bytes"],
            "lowest_stack_address": int(s["lowest_stack_address"], 16),
            "guard_page_bytes": s["guard_page_bytes"],
            "fits_mapped_stack": s["fits_mapped_stack"],
        },
    }


def run_cmd(argv, cwd=None):
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return subprocess.run(
        [sys.executable, "-B", *[str(a) for a in argv]],
        cwd=str(cwd) if cwd else None, env=env,
        capture_output=True, text=True, timeout=180, check=False,
    )


@contextlib.contextmanager
def scratch_dir(prefix):
    SCRATCH.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=str(SCRATCH), prefix=prefix) as d:
        yield Path(d)


def make_clean_root(dest: Path):
    """Copy only public pinned inputs and the portable lane (no scratch)."""
    dest_lane = dest / "verification/boot/stack-analysis"
    shutil.copytree(
        LANE, dest_lane,
        ignore=shutil.ignore_patterns("tests", "evidence", "__pycache__",
                                      "STATUS.md", "README.md"),
    )
    pins = json.loads((LANE / "pins/public-artifacts.json").read_text())
    for entry in pins["artifacts"]:
        src = ROOT / entry["path"]
        dst = dest / entry["path"]
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
    return dest, dest_lane


class LaneIntegrityTests(unittest.TestCase):
    def test_no_symlinks_or_private_paths(self):
        self.assertTrue(LANE.is_dir())
        bad_tokens = tuple(s.encode() for s in (
            "/" + "home/", "/" + "Users/", "." + "bloodos", "team-" + "stack-"))
        text_suffixes = {".py", ".json", ".md", ".txt"}
        bad = []
        for p in sorted(LANE.rglob("*")):
            self.assertFalse(p.is_symlink(), f"symlink refused: {p.relative_to(LANE)}")
            self.assertNotIn("__pycache__", p.parts)
            if not p.is_file():
                continue
            if p.suffix in text_suffixes:
                data = p.read_bytes()
                if any(tok in data for tok in bad_tokens):
                    bad.append(str(p.relative_to(LANE)))
        self.assertEqual(bad, [], f"private/scratch references in public lane: {bad}")

    def test_lane_anchors_manifest_hashes(self):
        verify.check_lane_inputs()
        manifest = json.loads(MANIFEST.read_text())
        self.assertEqual(len(manifest["cases"]), 97)
        self.assertEqual(hashlib.sha256(MANIFEST.read_bytes()).hexdigest(),
                         verify.EXPECTED_FIXTURE_MANIFEST_SHA256)
        self.assertEqual(hashlib.sha256(LAYOUT_V3.read_bytes()).hexdigest(),
                         verify.EXPECTED_LAYOUT_SHA256)

    def test_fixture_generator_is_deterministic(self):
        with scratch_dir("gen-") as tmp:
            gen_dir = tmp / "fixtures"
            gen_dir.mkdir()
            shutil.copy2(FIXTURES / "make_fixtures.py", gen_dir / "make_fixtures.py")
            proc = run_cmd([gen_dir / "make_fixtures.py"], cwd=tmp)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            produced = {p.relative_to(gen_dir).as_posix()
                        for p in gen_dir.rglob("*") if p.is_file()}
            expected = {p.relative_to(FIXTURES).as_posix()
                        for p in FIXTURES.rglob("*") if p.is_file()}
            self.assertEqual(produced, expected)
            for rel in sorted(expected):
                self.assertEqual((gen_dir / rel).read_bytes(),
                                 (FIXTURES / rel).read_bytes(),
                                 f"non-deterministic generated file: {rel}")


class FixtureRegressionTests(unittest.TestCase):
    def test_all_fixture_expectations_and_invalid_fail_closed(self):
        res = full_result()
        self.assertTrue(res["summary"]["fixtures_all_matched"])
        self.assertEqual(res["fixtures"]["count"], 97)
        self.assertTrue(res["summary"]["invalid_all_fail_closed"])
        self.assertEqual(len(res["invalid_checks"]), 4)
        for item in res["invalid_checks"]:
            self.assertEqual(item["status"], "ERROR_FAIL_CLOSED")
            self.assertEqual(item["exit_code"], stackcheck.EXIT_ERROR)

    def test_bounds_regression_fixtures_and_reconciliation(self):
        expected = {
            "unknown_bounds_overflow": ("UNKNOWN", 0x0, None),
            "pass_branch_merge_hull": ("PASS", 0x108, 0x108),
            "unknown_branch_merge_unbounded": ("UNKNOWN", 0x0, None),
            "pass_taint_dropped_clean_overwrite": ("PASS", 0x108, 0x108),
            "unknown_stale_bounds_dropped": ("UNKNOWN", 0x0, None),
            "pass_width_bounded_index": ("PASS", 0x408, 0x408),
            "unsafe_bounded_index_out_of_bounds": ("UNSAFE", 0x50F8, 0x50F8),
        }
        layout = stackcheck.load_layout(LAYOUT_V3)
        for name, (status, depth, mem) in expected.items():
            with self.subTest(fixture=name):
                res = stackcheck.analyze_elf(FIXTURES / "cases" / f"{name}.elf",
                                             layout, "objdump")
                self.assertEqual(res["status"], status)
                a = res["analysis"]
                if status == "UNKNOWN":
                    self.assertEqual({u["reason"] for u in a["reachable_unknowns"]},
                                     {"unknown_stack_pointer_memory_reference"})
                    continue
                self.assertEqual(a["max_stack_depth_bytes"], depth)
                self.assertEqual(a["max_stack_memory_reference_bytes"], mem)
                self.assertEqual(a["max_stack_allocation_bytes"], 40)
                if status == "PASS":
                    self.assertEqual(a["max_stack_depth_effect"], "memory_reference")
                else:
                    self.assertEqual(res["bounds"]["overflow_bytes"], 4368)
                    self.assertFalse(res["bounds"]["fits_mapped_stack"])

    def test_site_regression_fixtures(self):
        layout = stackcheck.load_layout(LAYOUT_V3)
        expectations = {
            "pass_boolean_materialized_bounds": ("PASS", 552, 520),
            "unknown_unrelated_boolean_flag": ("UNKNOWN", 296, 17),
            "pass_counted_copy_loop": ("PASS", 552, 536),
        }
        for name, (status, depth, mem) in expectations.items():
            with self.subTest(fixture=name):
                res = stackcheck.analyze_elf(FIXTURES / "cases" / f"{name}.elf",
                                             layout, "objdump")
                self.assertEqual(res["status"], status)
                a = res["analysis"]
                self.assertEqual(a["max_stack_depth_bytes"], depth)
                self.assertEqual(a["max_stack_memory_reference_bytes"], mem)
                if status == "UNKNOWN":
                    self.assertEqual({u["reason"] for u in a["reachable_unknowns"]},
                                     {"unknown_stack_pointer_memory_reference"})
                else:
                    self.assertEqual(a["unknown_reachable_count"], 0)

    def test_alias_spill_push_pop_and_callee_fixtures(self):
        layout = stackcheck.load_layout(LAYOUT_V3)
        names = (
            "unsafe_spill_reload_alias",
            "unsafe_reload_same_reg_alias",
            "unsafe_push_pop_alias",
            "unsafe_callee_alias_arg",
        )
        for name in names:
            with self.subTest(fixture=name):
                res = stackcheck.analyze_elf(
                    FIXTURES / "cases" / f"{name}.elf", layout, "objdump")
                self.assertIn(res["status"], ("UNSAFE", "UNKNOWN"))
                if res["status"] == "UNSAFE":
                    a = res["analysis"]
                    self.assertEqual(a["max_stack_depth_bytes"], 20488)
                    self.assertEqual(a["max_stack_memory_reference_bytes"], 20488)
                    self.assertTrue(a["max_stack_allocation_bytes"] < 20488)
                    self.assertFalse(res["bounds"]["fits_mapped_stack"])
                    self.assertTrue(res["bounds"].get("guard_ranges_touched"))
                else:
                    self.assertGreater(res["analysis"]["unknown_reachable_count"], 0)

    def test_partial_slot_call_and_cross_frame_fixtures(self):
        layout = stackcheck.load_layout(LAYOUT_V3)
        expectations = {
            "unknown_partial_slot_overwrite": ("UNKNOWN", 24, 16,
                "unknown_stack_pointer_memory_reference"),
            "unknown_partial_slot_reload": ("UNKNOWN", 24, 16,
                "unknown_stack_pointer_memory_reference"),
            "unsafe_call_slot_reload": ("UNSAFE", 20488, 20488, None),
            "unknown_callee_caller_slot_write": ("UNKNOWN", 56, 40,
                "unknown_stack_pointer_spilled_to_memory"),
            "unknown_partial_slot_add_write": ("UNKNOWN", 24, 16,
                "unknown_stack_pointer_memory_reference"),
            "unknown_partial_slot_movsxd_reload": ("UNKNOWN", 24, 16,
                "unknown_stack_pointer_memory_reference"),
        }
        for name, (status, depth, memref, reason) in expectations.items():
            with self.subTest(fixture=name):
                res = stackcheck.analyze_elf(
                    FIXTURES / "cases" / f"{name}.elf", layout, "objdump")
                self.assertEqual(res["status"], status)
                a = res["analysis"]
                self.assertEqual(a["max_stack_depth_bytes"], depth)
                self.assertEqual(a["max_stack_memory_reference_bytes"], memref)
                if reason is not None:
                    self.assertEqual(
                        {u["reason"] for u in a["reachable_unknowns"]},
                        {reason})
                else:
                    self.assertEqual(a["unknown_reachable_count"], 0)
                    self.assertFalse(res["bounds"]["fits_mapped_stack"])
                    self.assertTrue(res["bounds"].get("guard_ranges_touched"))

    def test_review_probe_regressions(self):
        layout = stackcheck.load_layout(LAYOUT_V3)
        expectations = {
            "r1_wrapper_return_liveness": ("UNSAFE", 20575, 20575, None),
            "r1b_wrapper_return_liveness_add": ("UNSAFE", 20575, 20575, None),
            "r2_pop_mem_returned_pointer": ("UNSAFE", 20543, 20543, None),
            "r2b_pop_mem_then_mov_control": ("UNSAFE", 20543, 20543, None),
            "r3_add_pointer_source_r10": ("UNSAFE", 20511, 20511, None),
            "r3b_add_pointer_source_rax": ("UNSAFE", 20511, 20511, None),
            "r3c_sub_pointer_source_r10": ("UNKNOWN", 47, 31,
                "unknown_stack_pointer_memory_reference"),
            "r5_stack_arg_at_rsp": ("UNSAFE", 20511, 20511, None),
            "r5b_stack_arg_at_rsp_plus8": ("UNSAFE", 20511, 20511, None),
            "r5c_stack_arg_ptr_to_slot_at_rsp": ("UNSAFE", 20511, 20511, None),
            "r6_scalar_slot_stack_arg_write": ("UNKNOWN", 103, 87,
                "unknown_stack_pointer_memory_reference"),
            "r6b_scalar_slot_reg_arg_control": ("UNKNOWN", 95, 79,
                "unknown_stack_pointer_memory_reference"),
            "r7_callee_deref_caller_r11": ("UNSAFE", 20511, 20511, None),
            "r7b_callee_copy_caller_r11_rax": ("UNSAFE", 20511, 20511, None),
            "r7c_callee_deref_caller_rbx": ("UNSAFE", 20511, 20511, None),
            "r8_range_scalar_store_drops_slot": ("UNKNOWN", 95, 79,
                "unknown_stack_pointer_memory_reference"),
        }
        for name, (status, depth, memref, reason) in expectations.items():
            with self.subTest(fixture=name):
                res = stackcheck.analyze_elf(
                    FIXTURES / "cases" / f"{name}.elf", layout, "objdump")
                self.assertEqual(res["status"], status)
                a = res["analysis"]
                self.assertEqual(a["max_stack_depth_bytes"], depth)
                self.assertEqual(a["max_stack_memory_reference_bytes"], memref)
                if reason is not None:
                    self.assertEqual(
                        {u["reason"] for u in a["reachable_unknowns"]},
                        {reason})
                else:
                    self.assertEqual(a["unknown_reachable_count"], 0)
                    self.assertFalse(res["bounds"]["fits_mapped_stack"])
                    self.assertTrue(res["bounds"].get("guard_ranges_touched"))

    def test_precision_regressions(self):
        layout = stackcheck.load_layout(LAYOUT_V3)
        expectations = {
            "pass_mask32_pointer_to_bool": ("PASS", 47, 32, None),
            "pass_partial_pointer_byte_local_taint": ("PASS", 63, 32, None),
            "unknown_partial_pointer_byte_reload_deref": ("UNKNOWN", 63, 39,
                "unknown_stack_pointer_memory_reference"),
            "unknown_partial_pointer_store_caller_frame": ("UNKNOWN", 95, 63,
                "unknown_stack_pointer_spilled_to_memory"),
        }
        for name, (status, depth, memref, reason) in expectations.items():
            with self.subTest(fixture=name):
                res = stackcheck.analyze_elf(
                    FIXTURES / "cases" / f"{name}.elf", layout, "objdump")
                self.assertEqual(res["status"], status)
                a = res["analysis"]
                self.assertEqual(a["max_stack_depth_bytes"], depth)
                self.assertEqual(a["max_stack_memory_reference_bytes"], memref)
                if reason is not None:
                    self.assertEqual(
                        {u["reason"] for u in a["reachable_unknowns"]},
                        {reason})
                else:
                    self.assertEqual(a["unknown_reachable_count"], 0)

    def test_reconciled_rmw_and_pop_regressions(self):
        layout = stackcheck.load_layout(LAYOUT_V3)
        spill = "unknown_stack_pointer_spilled_to_memory"
        memref = "unknown_stack_pointer_memory_reference"
        exch = "stack_pointer_exchange_unsupported"
        expectations = {
            "unknown_rmw_add_ptr_source": (63, 39, 1, {spill}),
            "unknown_rmw_sub_ptr_source": (63, 39, 1, {spill}),
            "unknown_rmw_and_ptr_source": (63, 39, 1, {spill}),
            "unknown_rmw_or_ptr_source": (63, 39, 1, {spill}),
            "unknown_rmw_xor_ptr_source": (63, 39, 1, {spill}),
            "unknown_rmw_adc_ptr_source": (63, 39, 1, {spill}),
            "unknown_rmw_sbb_ptr_source": (63, 39, 1, {spill}),
            "unknown_rmw_add_zero_ptr_source": (63, 39, 1, {spill}),
            "unknown_rmw_caller_frame_ptr_source": (47, 31, 1, {spill}),
            "unknown_rmw_unresolved_ptr_source": (47, 31, 1, {spill}),
            "unknown_exchange_xchg_ptr_source": (63, 39, 1, {exch}),
            "unknown_exchange_xadd_ptr_source": (63, 39, 1, {exch}),
            "unknown_exchange_cmpxchg_ptr_source": (63, 39, 1, {exch}),
            "unknown_rmw_inc_ptr_slot": (63, 39, 1, {memref}),
            "unknown_pop_ptr_local_slot": (71, 71, 1, {spill}),
            "unknown_pop_ptr_caller_slot": (103, 103, 1, {spill}),
            "unknown_pop_ptr_caller_frame": (55, 55, 1, {spill}),
            "unknown_pop_ptr_unresolved_dest": (55, 55, 1, {spill}),
            "unknown_pop_scalar_over_ptr_slot": (71, 71, 1, {memref}),
            "pass_pop_scalar_local_slot": (71, 71, 0, set()),
        }
        for name, (depth, memref_depth, count, reasons) in expectations.items():
            with self.subTest(fixture=name):
                res = stackcheck.analyze_elf(
                    FIXTURES / "cases" / f"{name}.elf", layout, "objdump")
                a = res["analysis"]
                expected_status = "PASS" if name.startswith("pass_") else "UNKNOWN"
                self.assertEqual(res["status"], expected_status)
                self.assertTrue(res["bounds"]["fits_mapped_stack"])
                self.assertEqual(a["max_stack_depth_bytes"], depth)
                self.assertEqual(a["max_stack_memory_reference_bytes"], memref_depth)
                self.assertEqual(a["unknown_reachable_count"], count)
                self.assertEqual(a["unknown_reachable_unique_address_count"],
                                 count)
                self.assertEqual(
                    {u["reason"] for u in a["reachable_unknowns"]}, reasons)

    def test_multi_reason_same_address_contract(self):
        layout = stackcheck.load_layout(LAYOUT_V3)
        res = stackcheck.analyze_elf(
            FIXTURES / "cases" / "unknown_multi_reason_same_address.elf",
            layout, "objdump")
        res2 = stackcheck.analyze_elf(
            FIXTURES / "cases" / "unknown_multi_reason_same_address.elf",
            layout, "objdump")
        a = res["analysis"]
        self.assertEqual(res["status"], "UNKNOWN")
        self.assertEqual(a["unknown_reachable_count"], 2)
        self.assertEqual(a["unknown_reachable_unique_address_count"], 1)
        self.assertEqual(
            {u["address"] for u in a["reachable_unknowns"]},
            {0x401032})
        self.assertEqual(
            {u["reason"] for u in a["reachable_unknowns"]},
            {"unknown_stack_pointer_memory_reference",
             "unknown_stack_pointer_spilled_to_memory"})
        self.assertEqual(len({
            (u["function"], u["address"], u["reason"])
            for u in a["reachable_unknowns"]
        }), 2)
        self.assertEqual(a["reachable_unknowns"],
                         res2["analysis"]["reachable_unknowns"])
        self.assertIn(
            "one entry per (function, address, reason)",
            " ".join(a["conservative_assumptions"]))

    def test_cli_invalid_inputs_and_layouts_fail_closed(self):
        manifest = json.loads(MANIFEST.read_text())
        for item in manifest["invalid_inputs"]:
            proc = run_cmd([STACKCHECK, FIXTURES / item["path"], "--json", "-"])
            self.assertEqual(proc.returncode, stackcheck.EXIT_ERROR, item["path"])
            self.assertEqual(proc.stdout, "")
            self.assertIn("ERROR", proc.stderr)
        elf = FIXTURES / "cases/pass_simple_chain.elf"
        for name, needle in [
            ("invalid_guard_overlap.json", "overlaps stack_mapped"),
            ("invalid_no_guard_below.json", "no guard range ending at stack_mapped start"),
        ]:
            proc = run_cmd([STACKCHECK, elf, "--layout", FIXTURES / "layouts" / name,
                            "--json", "-"])
            self.assertEqual(proc.returncode, stackcheck.EXIT_ERROR, name)
            self.assertEqual(proc.stdout, "")
            self.assertIn(needle, proc.stderr)

    def test_min_headroom_and_deterministic_json(self):
        elf = FIXTURES / "cases/pass_simple_chain.elf"
        p1 = run_cmd([STACKCHECK, elf, "--layout", LAYOUT_V3, "--json", "-"])
        p2 = run_cmd([STACKCHECK, elf, "--layout", LAYOUT_V3, "--json", "-"])
        self.assertEqual(p1.returncode, stackcheck.EXIT_PASS, p1.stderr)
        self.assertEqual(p1.stdout, p2.stdout)
        high = run_cmd([STACKCHECK, elf, "--layout", LAYOUT_V3, "--min-headroom",
                        16000, "--json", "-"])
        self.assertEqual(high.returncode, stackcheck.EXIT_UNSAFE)
        self.assertEqual(json.loads(high.stdout)["reason"],
                         "minimum_headroom_not_satisfied")
        exact = run_cmd([STACKCHECK, elf, "--layout", LAYOUT_V3, "--min-headroom",
                         15913, "--json", "-"])
        self.assertEqual(exact.returncode, stackcheck.EXIT_PASS)


class PublicArtifactTests(unittest.TestCase):
    def test_public_pins_and_expected_statuses(self):
        res = full_result()
        pins = res["root_inputs"]["pins"]
        self.assertTrue(pins["ok"])
        self.assertEqual(len(pins["artifacts"]), 16)
        self.assertTrue(all(a["status"] == "OK" for a in pins["artifacts"]))
        arts = res["public_artifacts"]
        guest = arts["guest-tasks-payload"]
        guard = arts["guest-guard-payload"]
        kernel = arts["v3-kernel-payload"]
        self.assertEqual(guest["status"], "UNKNOWN")
        self.assertEqual(guest["reason"], "unresolved_reachable_stack_or_call_unknown")
        self.assertEqual(guest["max_stack_allocation_bytes"], 12399)
        self.assertEqual(guest["max_stack_memory_reference_bytes"], 12391)
        self.assertEqual(guest["unknown_reachable_count"],
                         verify.EXPECTED_GUEST_TASKS_UNKNOWN_COUNT)
        self.assertEqual(guest["unknown_reachable_unique_address_count"],
                         verify.EXPECTED_GUEST_TASKS_UNKNOWN_UNIQUE_ADDRESS_COUNT)
        self.assertEqual({u["address"] for u in guest["reachable_unknowns"]},
                         verify.GUEST_TASKS_UNKNOWN_SITES)
        multi = {}
        for u in guest["reachable_unknowns"]:
            multi.setdefault(u["address"], set()).add(u["reason"])
        self.assertEqual(
            {a for a, reasons in multi.items() if len(reasons) > 1},
            verify.EXPECTED_GUEST_TASKS_UNKNOWN_MULTI_REASON_SITES)
        for addr in verify.EXPECTED_GUEST_TASKS_UNKNOWN_MULTI_REASON_SITES:
            self.assertEqual(multi[addr], {
                "unknown_stack_pointer_memory_reference",
                "unknown_stack_pointer_spilled_to_memory",
            })
        self.assertFalse({0x411A4B, 0x411ABD, 0x43A4F9} &
                         {u["address"] for u in guest["reachable_unknowns"]})
        self.assertEqual(guard["status"], "PASS")
        self.assertEqual(guard["max_stack_depth_bytes"], 151)
        self.assertEqual(guard["unknown_reachable_count"], 0)
        self.assertIn("0x2000000", guard["guard_address_literals"])
        self.assertEqual(kernel["status"], "UNKNOWN")
        self.assertEqual(kernel["max_stack_allocation_bytes"], 2551)
        self.assertEqual(kernel["max_stack_memory_reference_bytes"], 2551)
        self.assertEqual(kernel["unknown_reachable_unique_address_count"],
                         len(verify.V3_KERNEL_UNKNOWN_SITES))
        self.assertEqual({u["address"] for u in kernel["reachable_unknowns"]},
                         verify.V3_KERNEL_UNKNOWN_SITES)
        self.assertFalse(res["summary"]["full_stack_safety_pass"])
        self.assertEqual(res["summary"]["public_artifacts_unknown_count"], 2)
        self.assertEqual(
            res["summary"]["public_artifacts_reachable_unknown_sites"],
            verify.EXPECTED_GUEST_TASKS_UNKNOWN_COUNT
            + len(verify.V3_KERNEL_UNKNOWN_SITES))
        self.assertEqual(
            res["summary"]["public_artifacts_reachable_unknown_unique_address_sites"],
            verify.EXPECTED_GUEST_TASKS_UNKNOWN_UNIQUE_ADDRESS_COUNT
            + len(verify.V3_KERNEL_UNKNOWN_SITES))

    def test_canary_and_static_memory_reach_are_distinct(self):
        res = full_result()
        canary = res["runtime_canary_evidence"]
        self.assertEqual(canary["guest_status"], 89)
        self.assertEqual(canary["stack_bucket_bytes"], 12800)
        self.assertEqual(canary["stack_measured_bounds_bytes"], [12289, 12800])
        self.assertEqual(canary["stack_headroom_upper_bound_bytes"], 3568)
        self.assertEqual(canary["qemu_status"],
                         {"guest64a": "exit:179", "guest64b": "exit:179",
                          "guest128": "exit:179", "guard64": "exit:135"})
        sep = res["static_vs_canary"]
        rec = sep["recorded_separation"]
        self.assertFalse(rec["runtime_canary_resolves_static_unknowns"])
        self.assertEqual(rec["static_status"], "UNKNOWN")
        self.assertFalse(rec["full_stack_safety_pass"])
        self.assertEqual(rec["static_known_allocation_lower_bound_bytes"], 12399)
        self.assertEqual(rec["static_max_stack_memory_reference_bytes"], 12391)
        self.assertEqual(rec["recorded_historical_reachable_unknown_count"], 5)
        self.assertTrue(rec["recorded_historical_reachable_unknown_sites"] and
                        "0x43a4f9" in rec["recorded_historical_reachable_unknown_sites"])
        self.assertFalse(sep["canary_resolves_static_unknowns"])
        self.assertTrue(sep["runtime_canary_is_measurement_only"])
        guest_static = sep["static_analysis"]["guest_tasks"]
        self.assertEqual(guest_static["status"], "UNKNOWN")
        self.assertFalse(guest_static["full_stack_safety_pass"])
        self.assertEqual(guest_static["known_allocation_lower_bound_bytes"], 12399)
        self.assertEqual(guest_static["max_stack_memory_reference_bytes"], 12391)
        self.assertEqual(guest_static["reachable_unknown_unique_address_count"],
                         verify.EXPECTED_GUEST_TASKS_UNKNOWN_UNIQUE_ADDRESS_COUNT)
        self.assertEqual(
            set(guest_static["reachable_unknown_multi_reason_sites"]),
            {hex(a) for a in verify.EXPECTED_GUEST_TASKS_UNKNOWN_MULTI_REASON_SITES})
        self.assertEqual(
            set(guest_static["reachable_unknown_sites"]),
            {hex(a) for a in verify.GUEST_TASKS_UNKNOWN_SITES})
        self.assertTrue(guest_static["refined_from_recorded_historical_5_sites"])
        kernel_static = sep["static_analysis"]["v3_kernel"]
        self.assertEqual(kernel_static["status"], "UNKNOWN")
        self.assertEqual(kernel_static["reachable_unknown_unique_address_count"],
                         len(verify.V3_KERNEL_UNKNOWN_SITES))
        self.assertEqual(
            set(kernel_static["reachable_unknown_sites"]),
            {hex(a) for a in verify.V3_KERNEL_UNKNOWN_SITES})

    def test_forged_static_results_fail_expectations(self):
        guest = raw_shape_from_summary("guest-tasks-payload")
        for mutate in (
            lambda r: r.update(status="PASS"),
            lambda r: r["analysis"].update(max_stack_memory_reference_bytes=12399),
            lambda r: r["analysis"].update(unknown_reachable_count=0,
                                           reachable_unknowns=[]),
        ):
            forged = copy.deepcopy(guest)
            mutate(forged)
            with self.assertRaises(verify.VerifyError):
                verify.validate_artifact_expectations("guest-tasks-payload", forged)
        forged = copy.deepcopy(guest)
        forged["analysis"]["reachable_unknowns"][0]["address"] = 0x428255
        forged["analysis"]["reachable_unknowns"][1]["address"] = 0x43A4F9
        with self.assertRaises(verify.VerifyError):
            verify.validate_artifact_expectations("guest-tasks-payload", forged)
        forged = copy.deepcopy(guest)
        forged["analysis"]["reachable_unknowns"].append(
            copy.deepcopy(forged["analysis"]["reachable_unknowns"][0]))
        forged["analysis"]["unknown_reachable_count"] += 1
        with self.assertRaises(verify.VerifyError):
            verify.validate_artifact_expectations("guest-tasks-payload", forged)
        forged = copy.deepcopy(guest)
        for entry in forged["analysis"]["reachable_unknowns"]:
            if (entry["address"] == 0x421435
                    and entry["reason"] ==
                    "unknown_stack_pointer_spilled_to_memory"):
                entry["reason"] = "unknown_stack_pointer_memory_reference"
                break
        else:
            self.fail("expected dual-reason fixture entry missing")
        with self.assertRaises(verify.VerifyError):
            verify.validate_artifact_expectations("guest-tasks-payload", forged)
        kernel = raw_shape_from_summary("v3-kernel-payload")
        forged = copy.deepcopy(kernel)
        forged.update(status="PASS")
        with self.assertRaises(verify.VerifyError):
            verify.validate_artifact_expectations("v3-kernel-payload", forged)
        guard = raw_shape_from_summary("guest-guard-payload")
        forged = copy.deepcopy(guard)
        forged.update(status="UNKNOWN")
        with self.assertRaises(verify.VerifyError):
            verify.validate_artifact_expectations("guest-guard-payload", forged)

    def test_canary_semantic_forgery_rejected(self):
        with scratch_dir("canary-") as tmp:
            dest, _lane = make_clean_root(tmp / "root")
            verify.check_public_canary_evidence(dest)
            prov_path = dest / verify.GUEST_TASKS_PROVENANCE_REL
            prov = json.loads(prov_path.read_text())
            prov["stack_evidence"]["separation"]["runtime_canary_resolves_static_unknowns"] = True
            prov_path.write_text(json.dumps(prov))
            with self.assertRaises(verify.VerifyError):
                verify.check_public_canary_evidence(dest)
            prov["stack_evidence"]["separation"]["runtime_canary_resolves_static_unknowns"] = False
            prov_path.write_text(json.dumps(prov))
            results_path = dest / verify.GUEST_TASKS_RESULTS_REL
            results = json.loads(results_path.read_text())
            results["guest_status"] = 90
            results_path.write_text(json.dumps(results))
            with self.assertRaises(verify.VerifyError):
                verify.check_public_canary_evidence(dest)
            results["guest_status"] = 89
            results_path.write_text(json.dumps(results))
            stack_path = dest / verify.GUEST_TASKS_STACK_REL
            recorded = json.loads(stack_path.read_text())
            recorded["status"] = "PASS"
            stack_path.write_text(json.dumps(recorded))
            with self.assertRaises(verify.VerifyError):
                verify.check_public_canary_evidence(dest)

    def test_clean_checkout_portability(self):
        with scratch_dir("clean-") as tmp:
            dest, dest_lane = make_clean_root(tmp / "root")
            private_home = "/" + "home/"
            private_scratch = "." + "bloodos"
            self.assertFalse((dest / private_scratch).exists())
            proc = run_cmd([dest_lane / "verify.py", "--json", "-"], cwd=dest)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stderr, "")
            out = json.loads(proc.stdout)
            self.assertTrue(out["summary"]["inputs_ok"])
            self.assertEqual(out["summary"]["public_artifacts_unknown_count"], 2)
            self.assertEqual(
                out["summary"]["public_artifacts_reachable_unknown_unique_address_sites"],
                verify.EXPECTED_GUEST_TASKS_UNKNOWN_UNIQUE_ADDRESS_COUNT
                + len(verify.V3_KERNEL_UNKNOWN_SITES))
            self.assertEqual(out["summary"]["fixtures_all_matched"], True)
            self.assertFalse(out["summary"]["full_stack_safety_pass"])
            self.assertNotIn(private_home, proc.stdout)
            self.assertNotIn(private_scratch, proc.stdout)
            self.assertNotIn(str(dest), proc.stdout)

    def test_missing_and_tampered_inputs_rejected(self):
        with scratch_dir("neg-") as tmp:
            dest, dest_lane = make_clean_root(tmp / "root")
            # Missing public guest artifact.
            p = dest / "boot/task-guest-v1/overlay/guest/artifacts/guest-tasks-payload.elf"
            p.unlink()
            proc = run_cmd([VERIFY, "--root", dest])
            self.assertEqual(proc.returncode, 3)
            self.assertIn("missing public input", proc.stderr)
        with scratch_dir("neg-") as tmp:
            dest, dest_lane = make_clean_root(tmp / "root")
            # Tampered public artifact byte.
            p = dest / "boot/out/v3/kernel-payload.elf"
            data = bytearray(p.read_bytes())
            data[-1] ^= 0x01
            p.write_bytes(bytes(data))
            proc = run_cmd([dest_lane / "verify.py", "--root", dest])
            self.assertEqual(proc.returncode, 3)
            self.assertIn("pin mismatch", proc.stderr)
        with scratch_dir("neg-") as tmp:
            dest, dest_lane = make_clean_root(tmp / "root")
            # Symlink substituted for pinned public artifact.
            p = dest / "boot/expected-sha256sums.v3"
            target = dest / "boot/out/v3/SHA256SUMS"
            p.unlink()
            p.symlink_to(target)
            proc = run_cmd([dest_lane / "verify.py", "--root", dest])
            self.assertEqual(proc.returncode, 3)
            self.assertIn("symlink refused", proc.stderr)
        with scratch_dir("neg-") as tmp:
            dest, dest_lane = make_clean_root(tmp / "root")
            # Missing deterministic fixture input.
            (dest_lane / "fixtures/cases/pass_simple_chain.elf").unlink()
            proc = run_cmd([dest_lane / "verify.py", "--root", dest])
            self.assertEqual(proc.returncode, 3)
            self.assertIn("missing fixture", proc.stderr)
        with scratch_dir("neg-") as tmp:
            dest, dest_lane = make_clean_root(tmp / "root")
            # Missing lane pins file.
            (dest_lane / "pins/public-artifacts.json").unlink()
            proc = run_cmd([dest_lane / "verify.py", "--root", dest])
            self.assertEqual(proc.returncode, 3)
            self.assertIn("missing pins", proc.stderr)
        with scratch_dir("neg-") as tmp:
            dest, dest_lane = make_clean_root(tmp / "root")
            # Missing public runtime canary/static evidence.
            (dest / verify.GUEST_TASKS_RESULTS_REL).unlink()
            proc = run_cmd([dest_lane / "verify.py", "--root", dest])
            self.assertEqual(proc.returncode, 3)
            self.assertIn("missing public input", proc.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
