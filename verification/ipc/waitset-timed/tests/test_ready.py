#!/usr/bin/env python3
"""Lightweight regression tests for the frozen ready-lane timed-waitset integration."""
from __future__ import annotations

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
LANE = HERE.parent
SCRIPTS = LANE / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))
import check_baseline  # noqa: E402
import check_contract as cc  # noqa: E402
import check_identities as ci  # noqa: E402
import check_invariants as inv  # noqa: E402
import make_pins  # noqa: E402
import review_scenarios as rs  # noqa: E402
import review_timed_model as tm  # noqa: E402
import stage as stage_script  # noqa: E402
import timed_common as tc  # noqa: E402


class ReadyTests(unittest.TestCase):
    def test_baseline_stale_pins_exposed_and_corrected_identities_pass(self):
        errors, details = ci.audit_baseline()
        self.assertGreaterEqual(len(errors), 20)
        blob = "\n".join(errors)
        self.assertIn("team-" + "waitset-reproduction", blob)
        self.assertIn("team-" + "clock-runtime", blob)
        self.assertIn("missing_published_waitset_commit", blob)
        self.assertTrue(details["internal_pin_paths"])
        corr_errors, corr_details = ci.audit_corrected()
        self.assertEqual(corr_errors, [])
        self.assertEqual(corr_details["reviewed_identity_count"], 13)
        self.assertEqual(corr_details["published_waitset_commit"],
                         tc.PUBLISHED_WAITSET_COMMIT)
        self.assertEqual(corr_details["published_scheduler_commit"],
                         tc.PUBLISHED_SCHEDULER_COMMIT)

    def test_baseline_typing_failures_reproduced(self):
        findings = check_baseline.baseline_typing_failures()
        ids = {f["id"]: f for f in findings}
        self.assertIn("published_905bbda_demo_exhaustive_catch_against_corrected_scheduler", ids)
        self.assertEqual(
            ids["published_905bbda_demo_exhaustive_catch_against_corrected_scheduler"]
            ["missing_variants"],
            ["scheduler.SchedulerError.DeadlineOverflow"])
        second = ids["timed_adapter_against_published_905bbda_old_scheduler"]
        self.assertIn("block_current_until", second["missing_scheduler_methods"])
        self.assertIn("task_deadline", second["missing_scheduler_methods"])
        self.assertTrue(second["missing_clock_dependency"])

    def test_corrected_contract_and_test_identities(self):
        payload = cc.audit("corrected")
        self.assertEqual(payload["errors"], [])
        self.assertEqual(payload["details"]["native_tests"], cc.EXPECTED_TESTS)
        self.assertEqual(len(payload["details"]["native_tests"]), 8)
        self.assertEqual(len(set(payload["details"]["native_tests"])), 8)
        self.assertEqual(payload["details"]["try_sites"], [])
        self.assertTrue(payload["details"]["lint_config_ok"])
        self.assertEqual(len(payload["details"]["stage_entries"]), 10)

    def test_published_905bbda_test_identities_exact_and_unchanged(self):
        pub = ci.published_test_identities()
        self.assertEqual(pub["errors"], [])
        self.assertEqual(pub["count"], 13)
        self.assertEqual(pub["names"], ci.PUBLISHED_WAITSET_TEST_NAMES)
        self.assertEqual(len(set(pub["names"])), 13)

    def test_pins_and_stage_generated_and_private(self):
        pins = make_pins.build_pins()
        disk = json.loads(tc.PINS.read_text(encoding="utf-8"))
        self.assertEqual(pins, disk)
        raw = tc.PINS.read_text(encoding="utf-8")
        self.assertNotIn("." + "bloodos/", raw)
        self.assertNotIn("." + "bloodos/" + "work", raw)
        self.assertNotIn("team-" + "clock-runtime", raw)
        self.assertNotIn("team-" + "waitset-reproduction", raw)
        info = stage_script.verify()
        self.assertEqual(len(info["files"]), 8)
        self.assertEqual(len(list(tc.STAGE.iterdir())), 10)
        self.assertEqual(info["published_waitset_commit"], tc.PUBLISHED_WAITSET_COMMIT)
        self.assertEqual(info["published_scheduler_commit"], tc.PUBLISHED_SCHEDULER_COMMIT)
        for path in tc.STAGE.iterdir():
            text = path.read_text(encoding="utf-8")
            self.assertEqual(tc.privacy_findings_text(text, path.name), [], path.name)

    def test_stage_privacy_negative_controls(self):
        with tempfile.TemporaryDirectory(prefix=".tmp-test-", dir=LANE) as td:
            root = Path(td) / "stage"
            shutil.copytree(tc.STAGE, root)
            (root / "stage.json").write_text(
                (root / "stage.json").read_text(encoding="utf-8")
                + "\n// " + "/" + "home/x/." + "bloodos/\n",
                encoding="utf-8")
            self.assertTrue(tc.privacy_findings_tree(root))
            (root / "extra").mkdir()
            self.assertTrue(tc.privacy_findings_tree(root))

    def test_timer_and_token_cancellation_invariants(self):
        payload = inv.run_checks()
        self.assertTrue(payload["ok"], payload["failed"])
        names = {c["name"] for c in payload["checks"]}
        for required in (
            "arm_uses_attached_block_until_once",
            "notify_win_clears_observation_after_owner_wake",
            "cancel_wakes_only_actually_blocked_owner_on_key",
            "resolve_timeout_releases_tokens_flags_and_deadline",
            "failed_wake_paths_retain_attached_deadline_obligation",
            "token_live_true_only_on_realm_wait_waiting",
            "release_blocked_marks_cancelled_and_keeps_state",
            "duplicate_wait_key_rejected_before_tokens",
            "init_and_clear_refuse_live_tokens_or_deadline",
        ):
            self.assertIn(required, names)

    def test_independent_traces_both_backends(self):
        traces = rs.run_all()
        self.assertEqual(len(traces), 9)
        self.assertEqual(sum(1 for t in traces.values()
                             if t["model_only_terminal_injection"]), 1)
        for name, trace in traces.items():
            self.assertIn("runtime_source_fixed", trace["backends"])
            self.assertIn("runtime_reference_independent", trace["backends"])
            self.assertGreater(trace["step_count"], 0, name)
        bound = [t for t in traces.values() if t["native_binding"]]
        self.assertEqual(len(bound), 8)
        native_text = (tc.SOURCE / "waitset_deadlines_tests.blood").read_text(encoding="utf-8")
        for t in bound:
            self.assertIn(f'test "{t["native_binding"]}" {{', native_text)

    def test_model_only_terminal_exhaustion_boundary(self):
        trace = rs.run_scenario("terminal_scheduler_order_exhaustion_model_only",
                                "runtime_source_fixed")
        actions = [s["action"] for s in trace["steps"]]
        self.assertIn("model_only_inject_next_order_u64_max_no_reset", actions)
        self.assertIn("retry_notify_terminal_cannot_repair", actions)
        native = (tc.SOURCE / "waitset_deadlines_tests.blood").read_text(encoding="utf-8")
        self.assertNotIn("next_order", native)
        self.assertIsNone(rs.NATIVE_BINDINGS[
            "terminal_scheduler_order_exhaustion_model_only"])

    def test_gated_lint_contract_accepts_only_published_clock_advice(self):
        import gate_contract as gc
        advice = (
            "clock.MonotonicClock: advice lint[unmarked_copy] "
            "(clock.MonotonicClock): `struct` holds only values that copy, and is "
            "not declared `@derive(Copy)` | fix: add `@derive(Copy)` if copying "
            "is intended; to keep it move-only, use `linear struct` (must be "
            "consumed) or list `clock.MonotonicClock` under `\"affine\"` in "
            "`blood-lint.json`\n"
        )
        self.assertEqual(gc.validate_lint(advice), [])
        self.assertTrue(gc.validate_lint("ok: 0 lint findings\n"))
        self.assertTrue(gc.validate_lint(advice + "waitset.x: warning lint[unused_local]\n"))
        self.assertTrue(gc.validate_lint(
            "blood: ignoring cache directory \"/tmp/cache\"; using \"/tmp/x\"\n" + advice))
        lint = json.loads((tc.SOURCE / "blood-lint.json").read_text(encoding="utf-8"))
        self.assertEqual(lint, {"allow": ["large_copy_struct", "unwired_export"]})
        self.assertEqual(
            (tc.SOURCE / "blood-lint.json").read_text(encoding="utf-8"),
            (tc.STAGE / "blood-lint.json").read_text(encoding="utf-8"))

    def test_publication_binding_exact_identities_deps_lint_demo_limits(self):
        import check_publication as cp
        res = cp.audit_publication()
        self.assertTrue(res["ok"], res["errors"])
        vi = res["details"]["vm_identities"]
        self.assertEqual(vi["count"], 8)
        self.assertEqual(vi["unique"], 8)
        self.assertTrue(vi["matches_expected_set"])
        self.assertEqual(vi["sorted_identities"], sorted(cc.EXPECTED_TESTS))
        deps = res["details"]["dependency_hashes"]
        self.assertTrue(all(deps["published_383c135"]["matches_tested"].values()))
        self.assertFalse(deps["published_905bbda"]["matches_tested"]["scheduler"])
        self.assertTrue(deps["published_905bbda"]["matches_tested"]["ipc"])
        self.assertFalse(deps["published_905bbda"]["matches_tested"]["clock"])
        lint = res["details"]["lint"]
        self.assertTrue(lint["advisory_only"])
        self.assertFalse(lint["blocking"])
        self.assertEqual(lint["config_allow"], ["large_copy_struct", "unwired_export"])
        self.assertFalse(lint["affine_or_unmarked_copy_allowed"])
        demo = res["details"]["demo"]
        self.assertEqual(demo["demo_exit"], 0)
        self.assertEqual(demo["binary_sha256"], tc.RUN2_BINARY_SHA256)
        self.assertTrue(demo["elf64_static"])
        self.assertFalse(demo["dynamic_section"])
        self.assertFalse(demo["writable_load"])
        self.assertFalse(res["details"]["limits"]["independent_reproduction"])
        self.assertTrue((tc.EVIDENCE / "dependency_commits.json").is_file())

    def test_mixed_run_and_drift_publication_negative_controls(self):
        import check_publication as cp
        neg = cp.negative_controls()
        self.assertTrue(neg["ok"], neg["failures"])
        self.assertEqual(neg["cases"], 13)
        blob = "\n".join(neg["lines"])
        for name in ("mixed_run1_contract_log", "mixed_run_zero_lint_log",
                     "mixed_905bbda_test_list", "mixed_old_stage_manifest",
                     "mixed_pkg_hashes", "drift_source_byte",
                     "drift_staged_source_byte", "drift_staged_dependency_byte",
                     "drift_stage_manifest", "drift_pins",
                     "drift_published_scheduler"):
            self.assertIn(name, blob)

    def test_strengthened_gate_contract_accepts_run2_and_rejects_mutations(self):
        import gate_contract as gc
        run2 = tc.EVIDENCE / "gated" / "run2"
        check = (run2 / "check.log").read_text(encoding="utf-8")
        lint = (run2 / "lint.log").read_text(encoding="utf-8")
        test_list = (run2 / "test-list.log").read_text(encoding="utf-8")
        test_vm = (run2 / "test-vm.log").read_text(encoding="utf-8")
        binary = (run2 / "binary.txt").read_text(encoding="utf-8")
        self.assertEqual(gc.validate_check(check), [])
        self.assertEqual(gc.validate_lint(lint), [])
        self.assertEqual(gc.validate_test_list(test_list), [])
        self.assertEqual(gc.validate_test_vm(test_vm), [])
        self.assertEqual(gc.validate_binary(binary), [])
        self.assertIn("demo_binary_sha256_mismatch", gc.validate_binary(
            binary.replace(tc.RUN2_BINARY_SHA256, "0" * 64)))
        self.assertIn("demo_binary_name_mismatch", gc.validate_binary(
            binary.replace("art/waitset-deadlines-demo", "art/other-demo")))
        self.assertIn("dynamic_program_header_present", gc.validate_binary(
            binary.replace(
                "Program Headers:\n",
                "Program Headers:\n"
                "  INTERP         0x000000 0x0000000000400000 0x0000000000400000 "
                "0x00001c 0x00001c R   0x1\n", 1)))
        self.assertTrue(any("writable_load_segment" in e
                            for e in gc.validate_binary(
                                binary.replace("R E    0x1000", "RW     0x1000"))))
        self.assertIn("dynamic_section_present", gc.validate_binary(
            binary.replace("There is no dynamic section in this file.\n", "")))
        self.assertTrue(gc.validate_test_list(
            test_list.replace("(depth 0, Direct)", "(depth 9, Direct)", 1)))
        self.assertTrue(gc.validate_test_list(
            test_list + gc.TEST_LIST_SUMMARY + "\n"))
        self.assertTrue(gc.validate_test_list(
            test_list + "query-v2 test scope=other\n"))
        self.assertTrue(gc.validate_test_list(
            test_list + "waitset_deadlines.tests.extra fake test (depth 0, Direct) native\n"))
        self.assertTrue(gc.validate_test_list(test_list + "next_order\n"))
        self.assertTrue(gc.validate_lint("ok: 0 lint findings\n"))
        self.assertTrue(gc.validate_lint(lint + "waitset.x: warning lint[unused_local]\n"))
        self.assertTrue(gc.validate_lint(
            "blood: ignoring cache directory \"/tmp/cache\"; using \"/tmp/x\"\n" + lint))
        names = [line.split("  ", 1)[1] for line in
                 (tc.STAGE / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()]
        pkg_ok = "".join(f"{name}: OK\n" for name in names)
        self.assertEqual(gc.validate_pkg_sha256(pkg_ok), [])
        self.assertTrue(gc.validate_pkg_sha256(
            pkg_ok.replace("blood-lint.json: OK\n", "")))
        self.assertTrue(gc.validate_pkg_sha256(
            pkg_ok.replace("clock.blood: OK", "clock.blood: FAILED")))

    def test_run_gated_uses_strengthened_contract_and_manifest_check(self):
        text = (SCRIPTS / "run_gated.sh").read_text(encoding="utf-8")
        self.assertIn('require_contract binary binary "$EV/binary.txt"', text)
        self.assertIn("run_step pkg-sha256 sha256sum -c MANIFEST.sha256", text)
        self.assertIn("require_contract pkg-sha256 pkg-sha256", text)
        self.assertIn("readelf -lW", text)
        self.assertNotIn("sha256sum *.blood", text)
        self.assertNotIn("grep -q 'There is no dynamic section", text)
        historical = (tc.EVIDENCE / "gated" / "run2" / "contract-check.log").read_text(
            encoding="utf-8").splitlines()
        self.assertEqual(historical, [
            "CONTRACT_PASS kind=check errors=0",
            "CONTRACT_PASS kind=lint published_unmarked_copy_advice_only=true "
            "extra_findings=0 cache_fallback=false",
            "CONTRACT_PASS kind=test-list errors=0",
            "CONTRACT_PASS kind=test-vm errors=0",
        ])

    def test_binding_review_provenance_records_repro_18_tests(self):
        review = (LANE / "REVIEW.md").read_text(encoding="utf-8")
        handoff = (LANE / "HANDOFF.md").read_text(encoding="utf-8")
        evidence = (LANE / "evidence" / "README.md").read_text(encoding="utf-8")
        for text in (review, handoff, evidence):
            self.assertIn("18", text)
            self.assertNotIn("17 tests", text)
        self.assertIn("18 test methods", review)
        self.assertIn("Ran 18 tests", review)
        self.assertIn("17", handoff)  # explicit correction of superseded prose
        self.assertIn("18 test methods", handoff)
        self.assertIn("Ran 18 tests", handoff)

    def test_duplicate_catch_basename_and_optional_wide_load_rejected(self):
        import check_contract as cc
        import gate_contract as gc
        demo = (tc.SOURCE / "demo.blood").read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory(prefix=".tmp-dup-", dir=LANE) as td:
            for label, replacement in (
                ("duplicate",
                 "        | scheduler.SchedulerError.DeadlineOverflow\n"
                 "        | scheduler.SchedulerError.DeadlineOverflow\n"),
                ("extra",
                 "        | scheduler.SchedulerError.DeadlineOverflow\n"
                 "        | ipc.Failure.NotARealError => 1u8,\n"),
            ):
                lane = Path(td) / label
                (lane / "source").mkdir(parents=True)
                shutil.copytree(tc.SOURCE, lane / "source", dirs_exist_ok=True)
                shutil.copytree(tc.STAGE, lane / "stage")
                shutil.copy2(tc.PINS, lane / "pins.json")
                mutated = demo.replace(
                    "        | scheduler.SchedulerError.DeadlineOverflow\n",
                    replacement, 1)
                self.assertNotEqual(mutated, demo)
                (lane / "source/demo.blood").write_text(mutated, encoding="utf-8")
                pins = json.loads((lane / "pins.json").read_text(encoding="utf-8"))
                pins["lane_sources"]["demo.blood"] = tc.sha_bytes(mutated.encode())
                (lane / "pins.json").write_text(
                    json.dumps(pins, indent=2, sort_keys=True) + "\n", encoding="utf-8")
                (lane / "stage/demo.blood").write_text(mutated, encoding="utf-8")
                sj = json.loads((lane / "stage/stage.json").read_text(encoding="utf-8"))
                sj["files"]["demo.blood"] = tc.sha_bytes(mutated.encode())
                manifest = "".join(
                    f"{sj['files'][n]}  {n}\n" for n in sorted(sj["files"]))
                (lane / "stage/MANIFEST.sha256").write_text(manifest, encoding="utf-8")
                sj["manifest_sha256"] = tc.sha_bytes(manifest.encode())
                (lane / "stage/stage.json").write_text(
                    json.dumps(sj, indent=2, sort_keys=True) + "\n", encoding="utf-8")
                old = (cc.SRC, cc.STAGE_DIR, cc.PINS_PATH, cc.EVIDENCE)
                cc.SRC = lane / "source"
                cc.STAGE_DIR = lane / "stage"
                cc.PINS_PATH = lane / "pins.json"
                cc.EVIDENCE = lane / "evidence"
                try:
                    payload = cc.audit("corrected")
                finally:
                    cc.SRC, cc.STAGE_DIR, cc.PINS_PATH, cc.EVIDENCE = old
                cats = {f["category"] for f in payload.get("findings", [])}
                self.assertFalse(payload.get("ok"), label)
                self.assertIn("standalone_contract", cats, label)
        binary = (tc.EVIDENCE / "gated" / "run2" / "binary.txt").read_text(
            encoding="utf-8")
        self.assertTrue(gc.validate_binary(binary.replace(
            "art/waitset-deadlines-demo", "art/evil-waitset-deadlines-demo")))
        wide = binary.replace(
            "\n                 0x0000000000032c49 0x0000000000032c49  R E    0x1000",
            " 0x0000000000032c49 0x0000000000032c49  R E 0x1000", 1)
        self.assertEqual(gc.validate_binary(wide), [])
        self.assertTrue(any("writable_load_segment" in e for e in
                            gc.validate_binary(wide.replace(
                                "R E 0x1000", "RW  0x1000", 1))))

    def test_relocated_mixing_fixture_and_historical_privacy_exceptions(self):
        import verify as verify_mod
        with tempfile.TemporaryDirectory(prefix=".tmp-reloc-", dir=LANE) as td:
            copy_lane = verify_mod.portable_copy(Path(td))
            reloc_root = copy_lane.parents[2]
            fixture = (reloc_root / "verification/ipc/waitset/evidence/gated"
                       / "repro2/test-list.log")
            self.assertTrue(fixture.is_file())
            text = fixture.read_text(encoding="utf-8")
            self.assertEqual(text.count(" native\n"), 13)
            self.assertIn("ok listed=13 picked=13", text)
        findings, used = tc.full_package_privacy_findings(tc.LANE, tc.ROOT)
        self.assertEqual(findings, [])
        self.assertEqual(set(used),
                         set(tc.FULL_PACKAGE_HISTORICAL_PRIVACY_EXCEPTIONS))
        with tempfile.TemporaryDirectory(prefix=".tmp-priv-", dir=LANE) as td:
            probe = Path(td) / "lane"
            probe.mkdir()
            internal = "." + "bloodos/" + "work/" + "team-" + "clock-runtime"
            (probe / "leak.txt").write_text(internal + "\n", encoding="utf-8")
            found, _ = tc.full_package_privacy_findings(probe, tc.ROOT)
            self.assertTrue(any(x.startswith("internal-path:leak.txt") for x in found))
            self.assertTrue(any(x.startswith("internal-lane:leak.txt") for x in found))
            hist = probe / "evidence/input_verification.txt"
            hist.parent.mkdir(parents=True)
            hist.write_text(
                "team-" + "clock-runtime\n", encoding="utf-8")
            found, used = tc.full_package_privacy_findings(probe, tc.ROOT)
            self.assertEqual([x for x in found if "input_verification" in x], [])
            self.assertIn("evidence/input_verification.txt", used)
            hist.write_text(
                "team-" + "clock-runtime\n" + "/" + "home/alice\n",
                encoding="utf-8")
            found, _ = tc.full_package_privacy_findings(probe, tc.ROOT)
            self.assertTrue(any(x.startswith("host-path:evidence/input_verification.txt")
                                for x in found))
        mapping = (LANE / "CONTROL-MAPPING.md").read_text(encoding="utf-8")
        rows = [ln for ln in mapping.splitlines()
                if ln.startswith("| ") and ln.split("|")[1].strip().isdigit()]
        self.assertEqual(len(rows), 73)
        self.assertIn("`input_verification.txt`", (tc.EVIDENCE / "README.md").read_text(
            encoding="utf-8"))
        self.assertIn("`earliest_failures.txt`", (tc.EVIDENCE / "README.md").read_text(
            encoding="utf-8"))

    def test_corrected_source_contract_tokens(self):
        adapter = (tc.SOURCE / "waitset_deadlines.blood").read_text(encoding="utf-8")
        demo = (tc.SOURCE / "demo.blood").read_text(encoding="utf-8")
        tests = (tc.SOURCE / "waitset_deadlines_tests.blood").read_text(encoding="utf-8")
        for forbidden in ("schedule_deadline(", "schedule_after(", "cancel_deadline(",
                          "expire_next_deadline("):
            self.assertNotIn(forbidden, adapter)
        for required in ("s.block_current_until(", "s.task_deadline(",
                         "s.deadline(", "s.now_ns(", "r.cancel_wait("):
            self.assertIn(required, adapter)
        self.assertIn("scheduler.SchedulerError.DeadlineOverflow", demo)
        self.assertIn("priv fn same_task(", demo)
        self.assertNotIn("(try w.", tests)
        self.assertNotIn("(try run())", demo)
        self.assertIn("WaitLimit", tests)
        self.assertIn("DeadlineOverflow", tests)


if __name__ == "__main__":
    unittest.main()
