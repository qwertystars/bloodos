#!/usr/bin/env python3
"""Local lightweight tests for the public components/pipe candidate.

Host-model/static checks only; no Blood compiler, VM, QEMU, or heavy scope.
"""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
LANE = Path(__file__).resolve().parents[1]
SCRIPTS = LANE / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))
import check_paths  # noqa: E402
import pipe_model as pm  # noqa: E402
import privacy_check  # noqa: E402
import public_paths as pp  # noqa: E402
import scenarios  # noqa: E402
import static_check  # noqa: E402

ROOT = pp.find_checkout_root(Path(__file__).resolve())


class PipeTests(unittest.TestCase):
    def test_corrected_scenarios_all_pass(self):
        for name in scenarios.SCENARIOS:
            with self.subTest(scenario=name):
                trace = scenarios.run_scenario(name, pm.CorrectedPipe)
                self.assertGreater(trace["step_count"], 0)
                self.assertEqual(trace["name"], name)
                self.assertEqual(trace["final_state"]["audit_count"], 0)

    def test_baseline_preserves_atomic_close_and_broken_pipe_failures(self):
        for name in (
            "atomic_small_write_and_backpressure",
            "close_write_drains_then_eof",
            "close_read_broken_pipe",
        ):
            with self.subTest(scenario=name):
                with self.assertRaises(AssertionError):
                    scenarios.run_scenario(name, pm.BaselinePipe)

    def test_review_patch_preserves_close_and_broken_pipe_failures(self):
        self.assertEqual(
            scenarios.run_scenario("atomic_small_write_and_backpressure", pm.ReviewPatchPipe)["name"],
            "atomic_small_write_and_backpressure",
        )
        for name in ("close_write_drains_then_eof", "close_read_broken_pipe"):
            with self.subTest(scenario=name):
                with self.assertRaises(AssertionError):
                    scenarios.run_scenario(name, pm.ReviewPatchPipe)

    def test_native_test_discovery_and_tokens(self):
        text = (LANE / "pipe_tests.blood").read_text(encoding="utf-8")
        blocks = static_check.test_blocks(text)
        self.assertEqual([name for name, _ in blocks], static_check.EXPECTED_TESTS)
        self.assertEqual(len(set(static_check.EXPECTED_TESTS)), 16)
        for name, body in blocks:
            for token in static_check.TEST_TOKENS[name]:
                self.assertIn(token, body, msg=f"{name} missing {token}")
        self.assertEqual(sorted(scenarios.NATIVE_COVERAGE.values()),
                         sorted(static_check.EXPECTED_TESTS))

    def test_pipe_source_uses_published_ipc_concepts(self):
        code = static_check.strip_comments_strings(
            (LANE / "pipe.blood").read_text(encoding="utf-8"))
        for required in (
            "ipc.TaskId", "ipc.HandleId", "ipc.EndpointRef", "ipc.Rights",
            "ipc.Right", "PIPE_BUF", "MAX_PIPE_BYTES", "MAX_HANDLES",
            "Pipe.new", "Pipe.open", "Pipe.init", "Pipe.grant", "Pipe.revoke",
            "Pipe.close", "Pipe.write", "Pipe.read", "Pipe.audit",
            "BrokenPipe", "Backpressure", "WouldBlock", "Closed",
        ):
            self.assertIn(required, code)
        for forbidden in ("std", "Vec", "Box", "String", "syscall", "libc", "let mut"):
            self.assertNotIn(forbidden, code)

    def test_pins_and_fixture_and_provenance_preserved(self):
        import make_pins
        pins = json.loads((LANE / "pins.json").read_text(encoding="utf-8"))
        self.assertEqual(pins, make_pins.build_pins())
        self.assertEqual(pins["schema"], 2)
        self.assertEqual(pins["lane_sources"], make_pins.LANE_SOURCES)
        self.assertEqual(pins["stage_dependencies"],
                         {"ipc.blood": make_pins.STAGE_DEPENDENCIES["ipc.blood"]})
        self.assertEqual(pins["fixture_sources"], make_pins.FIXTURE_SOURCES)
        self.assertEqual(pins["frozen_model"], make_pins.FROZEN_MODEL)
        self.assertEqual(len(pins["provenance_manifests"]), 6)
        self.assertEqual(len(pins["provenance_failed_evidence"]), 9)
        self.assertEqual(pins["warm_evidence"], make_pins.WARM_EVIDENCE)
        self.assertEqual(pins["independent_repro_evidence"],
                         make_pins.INDEPENDENT_REPRO_EVIDENCE)

    def test_corrected_source_hashes_and_reviewed_history(self):
        self.assertEqual(
            static_check.sha_path(LANE / "pipe.blood"),
            "3f5a3e5fc15c7711988662dd8d4fc38980086af5736ba9f83f2db8e009bc0839")
        self.assertEqual(
            static_check.sha_path(LANE / "demo.blood"),
            "710a06528a445e9e0ec9ebacc969459aa01d71acc2bf77ae0d961f12afe29896")
        self.assertEqual(
            static_check.sha_path(LANE / "pipe_tests.blood"),
            "ded9b018e111f22a6a7551333c23cfeb68c2c7006f31005b8bb49c0863f84f08")
        self.assertEqual(
            static_check.sha_path(LANE / "package.blood"),
            "90531cfb577f54f145f02b520700adf7075b719e68858721bd1606993427addb")
        self.assertEqual(
            static_check.sha_path(LANE / "blood-lint.json"),
            "8238e13a2e7a6e25349eea29bbc67d07847957bf47a423a9429fe913eb364d1e")
        reviewed_manifest = (LANE / "provenance/manifests/REVIEWED-LANE.sha256").read_text(
            encoding="utf-8")
        self.assertIn(
            "c7a3da7a374af38b83655108e452498577c97e6493e1f1f27d3eb47655c25253  pipe.blood",
            reviewed_manifest)

    def test_compile_convention_fixes_and_unused_review(self):
        import compile_conventions as cc
        import unused_bindings_check as ub
        checks, rows, errors = cc.check_lane_sources()
        self.assertEqual(errors, [])
        self.assertTrue(checks["option_none_expected_type_annotation"])
        self.assertTrue(checks["read_signature_mut_receiver_and_out"])
        self.assertTrue(checks["all_read_lines_use_call_mut"])
        self.assertEqual(checks["demo.blood_read_call_count"], 7)
        self.assertEqual(checks["pipe_tests.blood_read_call_count"], 31)
        self.assertEqual(len(rows), 38)
        self.assertTrue(all(r["local_let_binding"] for r in rows))
        self.assertTrue(checks["demo.blood_no_caller_array_or_mut_params"])
        self.assertTrue(checks["pipe_tests.blood_no_caller_array_or_mut_params"])
        self.assertTrue((LANE / "references/compiler_language_reconciliation.json").is_file())
        with self.assertRaises(SystemExit):
            cc.build_reference()
        rows = ub.analyze()
        self.assertEqual([r for row in rows for r in row["unused_locals"]], [])
        self.assertEqual([r for row in rows for r in row["unused_private_functions"]], [])

    def test_demo_contract_root_send_and_intended_invariants(self):
        import demo_contract as dc
        checks, errors, model = dc.check_lane()
        self.assertEqual(errors, [])
        self.assertTrue(checks["demo_root_close_once"])
        self.assertTrue(checks["demo_root_close_after_grants_before_io"])
        self.assertTrue(checks["demo_root_not_used_after_close"])
        self.assertTrue(checks["demo_children_operate_after_root_close"])
        self.assertTrue(checks["demo_intended_invariants_present"])
        self.assertTrue(checks["demo_read_calls_all_mut"])
        self.assertTrue(checks["pre_fix_model_fails_at_write_closed"])
        self.assertTrue(checks["fixed_model_passes_all_demo_sections"])
        self.assertEqual(model["pre_fix"]["failure"],
                         "write_closed_after_write_c_close")
        self.assertTrue(model["fixed"]["ok"])
        demo = (LANE / "demo.blood").read_text(encoding="utf-8")
        self.assertIn("    p.close(alice, root)?\n", demo)

    def test_provenance_failed_evidence_preserved(self):
        for rel in (
            "provenance/manifests/REVIEWED-LANE.sha256",
            "provenance/manifests/REVIEWED-INPUTS.sha256",
            "provenance/manifests/AUDIT-LANE.sha256",
            "provenance/manifests/FAILED-CANDIDATE.sha256",
            "provenance/manifests/RUNTIME.sha256",
            "provenance/manifests/COMPILE-FIX.sha256",
            "provenance/frozen/pipe_model.py",
            "provenance/failed-evidence/runtime-heavy-run.log",
            "provenance/failed-evidence/runtime-fix.patch",
            "provenance/failed-evidence/compile-fix-heavy-run.log",
            "provenance/failed-evidence/compile-fix-next-fix-demo.patch",
            "provenance/failed-evidence/compile-fix-next-fix-regression.txt",
            "provenance/failed-evidence/runtime-HANDOFF.md",
            "provenance/failed-evidence/failed-candidate-STATUS.md",
            "provenance/failed-evidence/compile-fix-STATUS.md",
        ):
            self.assertTrue((LANE / rel).is_file(), msg=rel)
        runtime = (LANE / "provenance/failed-evidence/runtime-heavy-run.log").read_text(
            encoding="utf-8")
        self.assertIn("error: 14 definition(s) refused", runtime)
        compile_fix = (LANE / "provenance/failed-evidence/compile-fix-heavy-run.log").read_text(
            encoding="utf-8")
        self.assertIn("standalone_run_exit=1", compile_fix)
        self.assertIn("<checkout>/.bloodos/tmp/", compile_fix)
        patch = (LANE / "provenance/failed-evidence/compile-fix-next-fix-demo.patch").read_text(
            encoding="utf-8")
        self.assertIn("+    p.close(alice, root)?", patch)

    def test_warm_only_and_independent_repro_evidence_and_labels(self):
        warm = (LANE / "evidence/warm-only/heavy_run.txt").read_text(encoding="utf-8")
        for token in ("ok: check", "ok: 0 lint findings", "picked=16 executed=16 passed=16",
                      "standalone_run_exit=0", "pipe/test: all checks passed",
                      "17df51990ce71e5b0309e196dbd1c14112dc35869492508463bae55322002a31"):
            self.assertIn(token, warm)
        repro = (LANE / "evidence/independent-repro/heavy_run.txt").read_text(encoding="utf-8")
        for token in ("repro-ready: PASS tests=16 package=5 stage=8 toolchain=6 errors=0",
                      "== Blood test identities (--list) ==",
                      "ok listed=16 picked=16 executed=0",
                      "ok listed=0 picked=16 executed=16 passed=16",
                      "repro/test: all checks passed", "standalone_run_exit=0",
                      "17df51990ce71e5b0309e196dbd1c14112dc35869492508463bae55322002a31"):
            self.assertIn(token, repro)
        self.assertNotIn("pipe/test: all checks passed", repro)
        self.assertNotIn("static-audit:", repro)
        self.assertNotIn("repro/test: all checks passed", warm)
        docs = "\n".join(
            (LANE / name).read_text(encoding="utf-8")
            for name in ("README.md", "STATUS.md", "HANDOFF.md", "PROVENANCE.md"))
        self.assertIn("warm-only host", docs)
        self.assertIn("independently reproduced", docs)
        self.assertIn("independent review pending", docs)
        self.assertIn("runner difference", docs)

    def test_repro_check_evidence_bindings(self):
        import repro_check
        checks, errors = repro_check.run_checks(LANE)
        self.assertEqual(errors, [])
        self.assertIn("candidate_exact_tested_sources", checks)
        self.assertIn("stage_hash_and_scope_metadata_parity", checks)
        self.assertIn("repro_log_markers_summaries_binary_and_identities", checks)
        self.assertIn("normalized_comparison_hashes_and_runner_separation", checks)

    def test_audit_detects_injected_invariant_violation(self):
        p, root = pm.CorrectedPipe.new(1, 8)
        self.assertEqual(p.audit()["count"], 0)
        p.length = 9
        report = p.audit()
        self.assertGreater(report["count"], 0)
        self.assertEqual(report["first"], "BufferShape")

    def test_close_detach_defect_reproduced_and_fixed(self):
        name = "close_preserves_lineage_and_ancestor_revocation"
        with self.assertRaises(AssertionError):
            scenarios.run_scenario(name, pm.CloseDetachPipe)
        fixed = scenarios.run_scenario(name, pm.CorrectedPipe)
        self.assertEqual(fixed["final_state"]["audit_count"], 0)

    def test_generation_exhaustion_is_pre_mutation(self):
        p, root = pm.CorrectedPipe.new(1, 16)
        handle = p.grant(1, root, 2, pm.Rights.send_only())
        p.close(2, handle)
        slot = handle[0] - 1
        p.handles[slot].generation = pm.U64_MAX
        before = p.snapshot()
        with self.assertRaises(pm.PipeError) as ctx:
            p.grant(1, root, 2, pm.Rights.send_only())
        self.assertEqual(ctx.exception.kind, "GenerationExhausted")
        self.assertEqual(p.handle_count, 1)
        self.assertEqual(p.snapshot(), before)
        self.assertEqual(p.handles[slot].state, "Revoked")
        self.assertTrue(p.handles[slot].closed)
        self.assertEqual(p.audit()["count"], 0)

    def test_fixture_rights_reconciliation_and_oracle_exists(self):
        p, root = pm.CorrectedPipe.new(1, 16)
        a = p.grant(1, root, 2, pm.Rights(manage=True))
        with self.assertRaises(pm.PipeError) as ctx:
            p.grant(2, a, 3, pm.Rights.receive_only())
        self.assertEqual(ctx.exception.kind, "RightsEscalation")
        import semantics_oracle
        o = semantics_oracle.LineageOracle(1, 16)
        self.assertEqual(o.audit()["count"], 0)
        self.assertEqual(o.handle_count, 1)

    def test_privacy_negative_controls(self):
        with pp.temp_scratch(LANE, ROOT, ".tmp-test-priv-") as td:
            lane = td / "lane"
            lane.mkdir()
            (lane / "README.md").write_text("clean\n", encoding="utf-8")
            self.assertEqual(privacy_check.scan_tree(lane, ROOT)[0], [])
            host = "/" + "home/" + "probeuser"
            (lane / "README.md").write_text(host + "\n", encoding="utf-8")
            self.assertIn("host-path:README.md", privacy_check.scan_tree(lane, ROOT)[0])
            internal = "." + "bloodos/work/" + "team-probe"
            (lane / "README.md").write_text(internal + "\n", encoding="utf-8")
            self.assertIn("internal-scratch-token:README.md",
                          privacy_check.scan_tree(lane, ROOT)[0])
            (lane / "README.md").write_text("clean\n", encoding="utf-8")
            (lane / "blob").write_bytes(b"\x7fELF" + b"\x00" * 8)
            self.assertIn("binary-or-nul:blob", privacy_check.scan_tree(lane, ROOT)[0])
            (lane / "blob").unlink()
            uid_leak = "bloodos-heavy-" + "1000" + ".scope"
            (lane / "README.md").write_text(uid_leak + "\n", encoding="utf-8")
            self.assertIn("uid-scope-leak:README.md",
                          privacy_check.scan_tree(lane, ROOT)[0])

    def test_script_paths_static_checks(self):
        checks, errors = check_paths.run_checks(LANE, ROOT)
        self.assertEqual(errors, [])
        self.assertIn("scripts_no_fixed_depth_or_private_path_tokens", checks)
        self.assertEqual(pp.find_checkout_root(SCRIPTS), ROOT)


if __name__ == "__main__":
    unittest.main()
