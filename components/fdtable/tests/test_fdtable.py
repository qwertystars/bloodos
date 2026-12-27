#!/usr/bin/env python3
"""Lightweight contract tests for the public components/fdtable candidate."""
from __future__ import annotations

import copy
import hashlib
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
LANE = Path(__file__).resolve().parents[1]
SCRIPTS = LANE / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))
import check_heavy as ch  # noqa: E402
import compile_conventions as cc  # noqa: E402
import check_paths as cp  # noqa: E402
import demo_contract as dc  # noqa: E402
import evidence_check as ec  # noqa: E402
import privacy_check as prc  # noqa: E402
import repro_check as rcc  # noqa: E402
import fd_model as fm  # noqa: E402
import make_pins  # noqa: E402
import make_reference as mr  # noqa: E402
import make_standalone_reference as msr  # noqa: E402
import native_assertions as na  # noqa: E402
import public_paths as pp  # noqa: E402
import reconcile_runtime as rr  # noqa: E402
import standalone_glue as sg  # noqa: E402
import static_check as sc  # noqa: E402
import unused_bindings_check as ub  # noqa: E402

ROOT = pp.find_checkout_root(LANE)


class FdTableContractTests(unittest.TestCase):
    def _run(self, args, cwd=ROOT):
        with pp.temp_scratch(LANE, ROOT, ".tmp-test-") as td:
            env = pp.base_env(td)
            return subprocess.run(
                [sys.executable, "-B", *args], cwd=str(cwd), env=env,
                text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            )

    def test_original_and_extended_fixtures(self):
        final = self._run([str(LANE / "scripts/run_fixtures.py")])
        self.assertEqual(final.returncode, 0, final.stdout)
        self.assertIn("fixtures: PASS pass=23 fail=0", final.stdout)
        self.assertEqual(
            final.stdout, (LANE / "evidence/fixtures.txt").read_text(encoding="utf-8"))
        extended = self._run([
            str(LANE / "scripts/run_fixtures.py"),
            "--fixtures", str(LANE / "fixtures/ownership_regressions.json"),
        ])
        self.assertEqual(extended.returncode, 0, extended.stdout)
        self.assertIn("fixtures: PASS pass=7 fail=0", extended.stdout)
        self.assertEqual(
            extended.stdout,
            (LANE / "evidence/ownership_fixtures.txt").read_text(encoding="utf-8"))

    def test_earliest_baseline_failures_preserved(self):
        baseline = self._run([
            str(LANE / "scripts/run_fixtures.py"),
            "--model", str(LANE / "evidence/pre_correction/fd_model_baseline.py"),
        ])
        self.assertEqual(baseline.returncode, 1)
        self.assertIn("fixtures: FAIL pass=3 fail=20", baseline.stdout)
        self.assertEqual(
            baseline.stdout,
            (LANE / "evidence/earliest_failures.txt").read_text(encoding="utf-8"))

    def test_legacy_model_fails_revoked_shared_target_regression(self):
        legacy = self._run([
            str(LANE / "scripts/run_fixtures.py"),
            "--model", str(LANE / "provenance/reviewed-lane/scripts/fd_model.py"),
            "--fixtures", str(LANE / "fixtures/ownership_regressions.json"),
        ])
        self.assertEqual(legacy.returncode, 1)
        self.assertIn("FAIL dup2-revoked-target-shared-refs-fails-closed", legacy.stdout)

    def test_oracle_evidence_contract(self):
        evidence_path = LANE / "evidence/oracle.json"
        self.assertTrue(evidence_path.is_file())
        data = json.loads(evidence_path.read_text(encoding="utf-8"))
        self.assertEqual(data["schema"], 1)
        self.assertEqual(data["status"], "PASS")
        self.assertEqual(data["published_vfs"]["path"], "components/vfs/vfs.blood")
        self.assertEqual(
            data["published_vfs"]["sha256"],
            hashlib.sha256((ROOT / "components/vfs/vfs.blood").read_bytes()).hexdigest(),
        )
        self.assertEqual(data["source_sha256"],
                         hashlib.sha256((LANE / "fdtable.blood").read_bytes()).hexdigest())
        self.assertEqual(data["totals"]["scenarios"], 15)
        self.assertEqual(len(data["scenarios"]), 15)
        self.assertGreater(data["totals"]["scenario_assertions"], 200)
        self.assertGreater(data["sweep"]["sequences"], 500)
        self.assertGreater(data["totals"]["assertions"], 40000)
        joined = " ".join(data["non_claims"]).lower()
        for term in ("not a blood compiler", "not kernel", "not booted-os"):
            self.assertIn(term, joined)
        raw = evidence_path.read_text(encoding="utf-8")
        self.assertNotIn("/home/", raw)
        self.assertNotIn(".bloodos/private", raw)

    def test_pins_and_preserved_snapshots(self):
        expected = make_pins.expected()
        actual = json.loads((LANE / "pins.json").read_text(encoding="utf-8"))
        self.assertEqual(actual, expected)
        self.assertEqual(len(expected["stage_dependencies"]), 1)
        self.assertEqual(
            expected["stage_dependencies"]["vfs.blood"]["sha256"],
            "5705fffdab608e36726a835f4b7dc86cb84ba0bbeb7b5bb095031bfcce99d184",
        )
        self.assertEqual(len(expected["reviewed_inputs_snapshot"]), 4)
        self.assertEqual(len(expected["preserved_snapshot_manifests"]), 6)
        self.assertEqual(len(expected["public_snapshot_manifests"]), 5)
        self.assertEqual(len(expected["warm_evidence"]), 10)
        self.assertEqual(len(expected["independent_repro_evidence"]), 17)
        self.assertEqual(len(expected["repro_preserved_original"]), 1)
        for rel, digest in expected["lane_sources"].items():
            self.assertEqual(hashlib.sha256((LANE / rel).read_bytes()).hexdigest(), digest)
        # Preserved snapshots remain bound by public manifests.
        preserve = self._run([str(LANE / "scripts/preserve_inputs.py"), "--check"], cwd=LANE)
        self.assertEqual(preserve.returncode, 0, preserve.stdout)

    def test_source_package_tests_demo_and_diff_contract(self):
        pkg = (LANE / "package.blood").read_text(encoding="utf-8")
        self.assertIn('name: "fdtable"', pkg)
        self.assertIn('entry: "fdtable.demo.main"', pkg)
        self.assertIn("caps: []", pkg)
        core = (LANE / "fdtable.blood").read_text(encoding="utf-8")
        for anchor in (
            "pub const MAX_FDS: u64 = 16u64;",
            "pub const MAX_OFDS: u64 = 16u64;",
            "pub fn FdTable.dup2(",
            "pub fn FdTable.dup3(",
            "pub fn FdTable.close(",
            "pub fn FdTable.exec(",
            "pub fn FdTable.audit(",
            "let masked = flags & FD_CLOEXEC",
            "let _ = store.handle_info(t.owner, old_rec.handle)?",
            "replace_target(mut t, mut store, loc.ofd_idx, source_ofd, new_number, false)?",
            "replace_target(mut t, mut store, loc.ofd_idx, source_ofd, new_number, set_cloexec)?",
            ") -> ExecReport fails { vfs.VfsError } {",
            "store.close_handle(t.owner, ofd_rec.handle)?",
            "vfs.VfsError",
        ):
            self.assertIn(anchor, core)
        self.assertNotIn("std.", core)
        self.assertNotIn("Vec", core)
        self.assertNotIn("Box", core)
        self.assertNotIn("String", core)
        tests = (LANE / "fdtable_tests.blood").read_text(encoding="utf-8")
        self.assertEqual(len(sc.test_blocks(tests)), 16)
        self.assertIn("})?", tests)
        self.assertTrue((LANE / "evidence/source-correction.diff").is_file())
        # Preserved original correction diff still contains its historical anchor.
        orig = (LANE / "evidence/source-correction.diff").read_text(encoding="utf-8")
        self.assertIn("+        store.close_handle(t.owner, ofd_rec.handle)?", orig)
        # New lane correction diff (original team source -> this candidate) is generated.
        resume_diff = (LANE / "evidence/resume-correction.diff").read_text(encoding="utf-8")
        self.assertIn("--- provenance/reviewed-lane/fdtable.blood", resume_diff)
        self.assertIn("+++ fdtable.blood", resume_diff)
        self.assertIn("Fail closed on target backing authority", resume_diff)
        self.assertIn("+    replace_target(mut t, mut store, loc.ofd_idx, source_ofd, new_number, false)?", resume_diff)
        demo = (LANE / "demo.blood").read_text(encoding="utf-8")
        self.assertIn("namespace fdtable.demo;", demo)
        self.assertIn("let outcome: () = try {", demo)
        self.assertIn("match (try run_checked())", demo)
        self.assertNotIn("match (try run())", demo)
        baseline = (LANE / "provenance/reviewed-lane/fdtable.blood").read_text(encoding="utf-8")
        self.assertNotEqual(baseline, core)
        self.assertIn("if old_rec.refs == 1u64 {", baseline)

    def test_native_and_demo_assertions_all_traced_by_model(self):
        payload, lines = na.run_all(LANE)
        self.assertTrue(payload["ok"], "\n".join(lines))
        self.assertEqual(payload["native_test_count"], 16)
        self.assertEqual(payload["demo_need_count"], 1)
        self.assertEqual(payload["total_assertions"], 223)
        self.assertEqual(payload["errors"], [])
        for result in payload["results"]:
            self.assertTrue(result["ok"], result)
            self.assertGreater(result["assertions"], 0)
        demo = [r for r in payload["results"] if r["file"] == "demo.blood"][0]
        self.assertEqual(demo["assertions"], 10)
        # Repair of the wrong native expectation exposed by the model trace.
        self.assertIn("reused.generation() == 3u64",
                      (LANE / "fdtable_tests.blood").read_text(encoding="utf-8"))

    def test_compile_unused_demo_static_guards_clean(self):
        checks, errors, _defs = cc.check_lane(LANE)
        self.assertTrue(checks["ok"], errors)
        upayload, _lines = ub.check_lane(LANE)
        self.assertTrue(upayload["ok"], upayload)
        _c, derrs, _p, _l = dc.check_lane(LANE)
        self.assertEqual(derrs, [])
        spayload, _lines = sc.check_lane(LANE)
        self.assertTrue(spayload["ok"], spayload["errors"])

    def test_audit_detects_injected_model_violations(self):
        vfs, root, table, trace = fm.VfsModel(1, {"max_nodes": 8, "max_handles": 8, "max_mounts": 4}, fm.Trace(False)), None, None, None
        # Build a clean open table through the model API.
        vfs = fm.VfsModel(1, {"max_nodes": 8, "max_handles": 8, "max_mounts": 4}, fm.Trace(False))
        root = vfs.root_handle()
        h = vfs.create_file(1, root, b"f")
        vfs.close_handle(1, h)
        table = fm.FdTableModel(1, {"max_fds": 4, "max_ofds": 4})
        fd0 = table.open(vfs, root, "f", None, {"read": True}, False)["fd"]
        self.assertEqual(table.audit(vfs)["count"], 0)

        # Owner invalid.
        t = copy.deepcopy(table)
        t.owner = 0
        rep = t.audit(vfs)
        self.assertEqual(rep["first"], "OwnerInvalid")

        # Free descriptor shape (cloexec set on free slot).
        t = copy.deepcopy(table)
        t.fds[1]["cloexec"] = True
        self.assertEqual(t.audit(vfs)["first"], "FdShape")

        # Live OFD reference count mismatch.
        t = copy.deepcopy(table)
        t.ofds[0]["refs"] = 9
        rep = t.audit(vfs)
        self.assertIn("RefcountMismatch", [rep["first"]])

        # Duplicate backing handle across two live OFDs.
        t = copy.deepcopy(table)
        fd1 = t.open(vfs, root, "f", None, {"read": True}, False)["fd"]
        t.ofds[1]["handle"] = t.ofds[0]["handle"]
        rep = t.audit(vfs)
        self.assertEqual(rep["first"], "DuplicateBackingHandle")

        # Backing handle revocation.
        t = copy.deepcopy(table)
        handle = t.fd_info(vfs, fd0)["handle"]
        vfs.close_handle(1, handle)
        rep = t.audit(vfs)
        self.assertEqual(rep["count"], 1)
        self.assertEqual(rep["first"], "BackingHandleInvalid")

    def test_teardown_close_before_ofd_free_order_preserves_atomicity(self):
        class FailCloseVfs(fm.VfsModel):
            fail_close = False

            def close_handle(self, actor, handle):
                if self.fail_close:
                    raise fm.VfsError("RevokedHandle")
                return super().close_handle(actor, handle)

        vfs = FailCloseVfs(1, {"max_nodes": 8, "max_handles": 8, "max_mounts": 4}, fm.Trace(False))
        root = vfs.root_handle()
        for name in (b"f", b"g"):
            h = vfs.create_file(1, root, name)
            vfs.close_handle(1, h)
        table = fm.FdTableModel(1, {"max_fds": 3, "max_ofds": 3})
        fd0 = table.open(vfs, root, "f", None, {"read": True}, False)["fd"]
        fd1 = table.open(vfs, root, "g", None, {"read": True}, False)["fd"]
        before = copy.deepcopy({
            "fds": table.fds, "ofds": table.ofds,
            "open_fds": table.open_fds, "live_ofds": table.live_ofds,
        })
        vfs.fail_close = True
        with self.assertRaises(fm.VfsError):
            table.dup2(vfs, fd0, 1)
        after = {
            "fds": table.fds, "ofds": table.ofds,
            "open_fds": table.open_fds, "live_ofds": table.live_ofds,
        }
        self.assertEqual(after, before)
        self.assertEqual(table.ofds[1]["state"], "Live")
        self.assertEqual(table.ofds[1]["refs"], 1)
        self.assertEqual(table.fds[1]["generation"], 1)
        self.assertEqual(table.audit(vfs)["count"], 0)

    def test_failing_call_propagation_and_runtime_reconciliation(self):
        checks, errors, _defs = cc.check_lane(LANE)
        self.assertTrue(checks["ok"], errors)
        self.assertTrue(checks["failing_call_propagation"])
        self.assertEqual(checks["failing_calls_propagated"], 393)
        self.assertEqual(checks["failing_calls_direct_try"], 4)
        self.assertGreaterEqual(checks["failing_call_sites"], 397)
        pre_checks, pre_errors, _pd = cc.check_lane(LANE / "provenance/pre-propagation")
        prop = [e for e in pre_errors if "missing failing-call propagation" in e]
        self.assertEqual(len(prop), 3, prop)
        self.assertTrue(any("fdtable.blood:587" in e and "replace_target" in e for e in prop))
        self.assertTrue(any("fdtable.blood:612" in e and "replace_target" in e for e in prop))
        self.assertTrue(any("fdtable_tests.blood:8" in e and "vfs.Vfs.new" in e for e in prop))
        self.assertFalse(pre_checks["failing_call_propagation"])
        payload, lines = rr.run()
        self.assertTrue(payload["ok"], "\n".join(lines))
        self.assertTrue(payload["preserved_runtime"]["runtime_patch_roundtrip_exact"])
        self.assertTrue(payload["preserved_runtime"]["lint_prescan_fixes_exact"])
        self.assertEqual(sorted(payload["pinned_grammar_reference"]["rules"]),
                         ["pinned_dev_compiler_propagate", "pinned_dev_guide_effects",
                          "pinned_v0_0_23_skill_language"])
        ref = json.loads((LANE / "references/propagation_grammar.json").read_text(encoding="utf-8"))
        self.assertEqual(mr.validate_reference(ref), [])
        self.assertTrue((LANE / "evidence/runtime_reconciliation.json").is_file())

    def test_check_heavy_exact_contracts_and_demo_hash(self):
        ok, lines = ch.selftest()
        self.assertTrue(ok, "\n".join(lines))
        expected = ch.expected_identities()
        self.assertEqual(len(expected), 16)
        list_log = "\n".join([ch.LIST_HEADER, *expected, ch.expected_list_summary()]) + "\n"
        self.assertEqual(ch.validate_list(list_log), [])
        self.assertTrue(ch.validate_list(list_log.replace("fdtable.tests.FD_CLOEXEC", "fdtable.tests.WRONG")))
        self.assertTrue(ch.validate_list(list_log.replace(ch.expected_list_summary(),
                                                          ch.expected_list_summary().replace("listed=16", "listed=15"))))
        self.assertEqual(ch.validate_vm(ch.expected_vm_summary() + "\n"), [])
        self.assertTrue(ch.validate_vm(ch.expected_vm_summary().replace("passed=16", "passed=15") + "\n"))
        self.assertEqual(ch.validate_check("ok: check\n"), [])
        self.assertEqual(ch.validate_lint("ok: 0 lint findings\n"), [])
        self.assertTrue(ch.validate_lint("advice lint[unused_local]\nok: 0 lint findings\n"))
        with pp.temp_scratch(LANE, ROOT, ".tmp-check-heavy-") as td:
            binary = td / "fdtable-demo-x64"
            binary.write_bytes(b"demo-binary-bytes")
            digest = hashlib.sha256(binary.read_bytes()).hexdigest()
            demo_log = "\n".join([
                *ch.ELF_MARKERS, f"{digest}  fdtable-demo-x64"]) + "\n"
            errs, got = ch.validate_demo(demo_log, binary=binary, expected_hash=digest)
            self.assertEqual(errs, [])
            self.assertEqual(got, digest)
            errs, _ = ch.validate_demo(demo_log, binary=binary, expected_hash="0" * 64)
            self.assertTrue(errs)
            errs, _ = ch.validate_demo(demo_log.replace(digest, "1" * 64),
                                       binary=binary, expected_hash=digest)
            self.assertTrue(errs)
        ts = (LANE / "test.sh").read_text(encoding="utf-8")
        for token in ("check_heavy.py selftest", "check_heavy.py\" list", "check_heavy.py\" vm",
                      "check_heavy.py\" demo", "fdtable-demo-x64-rebuild"):
            self.assertIn(token, ts)

    def test_heavy_run_completed_and_preserved_failed_identity(self):
        payload = json.loads((LANE / "evidence/warm-only/heavy_result.json").read_text(encoding="utf-8"))
        self.assertTrue(payload["ok"], payload["errors"])
        self.assertEqual(payload["status"], "PASS")
        self.assertEqual(payload["preflight"]["rc"], 0)
        self.assertEqual(payload["heavy_run"]["rc"], 0)
        self.assertTrue(payload["heavy_run"]["single_slot_no_retry"])
        self.assertEqual(payload["stages"], {
            "lightweight_static_model": "PASS",
            "blood_check": "PASS",
            "blood_lint": "PASS",
            "test_list_identities": "PASS",
            "vm_tests": "PASS",
            "standalone_build": "PASS",
            "standalone_rebuild_hash": "PASS",
            "standalone_run_demo": "PASS",
        })
        self.assertIsNone(payload["failure"])
        self.assertEqual(payload["tested_source_sha256"]["demo.blood"],
                         hashlib.sha256((LANE / "demo.blood").read_bytes()).hexdigest())
        self.assertTrue(payload["pre_post_manifest_equal"])
        self.assertEqual(payload["cleanup"]["scratch_leftovers"], "0")
        self.assertEqual(payload["cleanup"]["scope_active"], "inactive")
        self.assertEqual(payload["cleanup"]["scope_sub"], "dead")
        self.assertEqual((LANE / "evidence/warm-only/heavy_run.rc").read_text(encoding="utf-8").strip(), "0")
        self.assertEqual(
            hashlib.sha256((LANE / "evidence/warm-only/heavy_run.txt").read_bytes()).hexdigest(),
            "6fe7a4d37c6ddace0a07006f1681776ba2dd298b4dd5b6cd8d297caaae4f6f1f")
        self.assertEqual(
            hashlib.sha256((LANE / "evidence/warm-only/heavy_preflight.txt").read_bytes()).hexdigest(),
            "ebda0f770b06ebb47c18ec409561fb791822563f1035a560debda7d22985b923")
        self.assertEqual(
            hashlib.sha256((LANE / "evidence/warm-only/heavy_result.json").read_bytes()).hexdigest(),
            "e09fcc2863293af4bc347f22704a758ea1103e7e736abbda7511ba8a0c9c4d02")
        log = (LANE / "evidence/warm-only/heavy_run.txt").read_text(encoding="utf-8")
        self.assertIn("PASS standalone build", log)
        self.assertIn("PASS standalone rebuild binary hash matched:", log)
        self.assertIn("PASS standalone run and guest-core binary checks", log)
        self.assertIn("fdtable/test: all checks passed", log)
        self.assertNotIn("requires LLVM-generated type glue", log)
        # Prior F19 failed tested identity remains preserved byte-identically.
        failed = json.loads((LANE / "provenance/failed-tested/heavy_result.json").read_text(encoding="utf-8"))
        self.assertEqual(failed["status"], "FAIL")
        self.assertEqual((LANE / "provenance/failed-tested/heavy_run.rc").read_text(encoding="utf-8").strip(), "1")
        self.assertEqual(
            hashlib.sha256((LANE / "provenance/failed-tested/heavy_run.log").read_bytes()).hexdigest(),
            "77309628fe534d6cb07502af19ede05f51d8afbcd84d5fe62bafe6b2223f7c48")
        self.assertEqual(failed["failure"]["class"], "F19_standalone_type_glue")
        self.assertFalse(failed["failure"]["retry_performed"])
        self.assertEqual(
            [(s["line"], s["literal"]) for s in failed["failure"]["demo_byte_literal_sites"]],
            [(21, 'b"f"'), (31, 'b"f"')])
        self.assertEqual(
            hashlib.sha256((LANE / "provenance/failed-tested/demo.blood").read_bytes()).hexdigest(),
            "6745408ffa1705843f211e6f3e09a1b38a85dd8744c8011f0b2e0c302a7881ab")
        res = self._run([str(LANE / "scripts/preserve_inputs.py"), "--check"], cwd=LANE)
        self.assertEqual(res.returncode, 0, res.stdout)

    def test_standalone_reachable_glue_scan_and_reference(self):
        payload, lines = sg.check_lane(LANE)
        self.assertTrue(payload["ok"], "\n".join(lines))
        self.assertEqual(payload["reachable_entry"], "fdtable.demo.main")
        self.assertEqual(payload["reachable_files"],
                         ["demo.blood", "fdtable.blood", "stage/vfs.blood"])
        self.assertEqual(payload["demo_fixed_byte_array_variable"], "demo_name")
        for rel, row in payload["files"].items():
            self.assertEqual(row["byte_literal_sites"], [], rel)
            self.assertEqual(row["string_literal_sites"], [], rel)
            self.assertEqual(row["owning_or_ambient_tokens"], {}, rel)
        ref = json.loads((LANE / "references/standalone_glue.json").read_text(encoding="utf-8"))
        self.assertEqual(msr.validate_reference(ref), [])
        groups = {v["group"] for v in ref["anchors"].values()}
        self.assertEqual(groups, {"pinned_compiler", "known_successful_pattern"})
        self.assertEqual(ref["anchors"]["x64_standalone_rejects_type_glue"]["line"], 155)
        self.assertIn("requires LLVM-generated type glue",
                      ref["anchors"]["x64_standalone_rejects_type_glue"]["line_text"])
        self.assertEqual(ref["anchors"]["vfs_demo_fixed_byte_array"]["excerpt"],
                         "let name_f = [102u8]")
        demo = (LANE / "demo.blood").read_text(encoding="utf-8")
        self.assertIn("let demo_name: [u8; 1] = [102u8]", demo)
        self.assertIn("store.create_file(owner, root, demo_name)?", demo)
        self.assertIn("vfs.Path.from_bytes(demo_name)?", demo)
        self.assertNotIn('b"f"', demo)

    def test_preserved_runtime_failure_and_pre_propagation_sources(self):
        self.assertEqual(
            hashlib.sha256((LANE / "provenance/runtime/REPORT.md").read_bytes()).hexdigest(),
            "cbecd9d2382141df3dc576f853778c0b211f4fd2933670988a421637d1b341ca")
        self.assertEqual(
            hashlib.sha256((LANE / "provenance/runtime/correction-source.patch").read_bytes()).hexdigest(),
            "e354b2659675a65c505a75c37ce286a6f3e0dc409b098dc37d343f2e12000e22")
        self.assertEqual(
            hashlib.sha256((LANE / "provenance/runtime/heavy-run.log").read_bytes()).hexdigest(),
            "386e03d54171f809b00b518f8bfcfef1c6b11f4bac7fde3731bdc83421e3829b")
        self.assertEqual(
            hashlib.sha256((LANE / "provenance/runtime/preflight.log").read_bytes()).hexdigest(),
            "9c149b8211d940d3e9585891b7af962bfa2946a7622da367545e2ca7bbe66e68")
        log = (LANE / "provenance/runtime/heavy-run.log").read_text(encoding="utf-8")
        self.assertIn("error: 3 definition(s) refused", log)
        self.assertIn("fdtable.blood:587", log)
        self.assertIn("fdtable.blood:612", log)
        self.assertIn("fdtable_tests.blood:8", log)
        self.assertIn("replace_target(mut t, mut store, loc.ofd_idx, source_ofd, new_number, false)\n",
                      (LANE / "provenance/pre-propagation/fdtable.blood").read_text(encoding="utf-8"))

    def test_primary_source_and_privacy_boundaries(self):
        primary = (LANE / "PRIMARY-SOURCE.md").read_text(encoding="utf-8")
        for anchor in (
            "dup(2)", "dup2(2)", "dup3", "close(2)", "fcntl(2)",
            "F_DUPFD", "F_DUPFD_CLOEXEC", "F_GETFD", "F_SETFD",
            "open(2)", "fork(2)", "execve(2)", "getrlimit(2)",
            "RLIMIT_NOFILE", "a79543c10b2022bbe6bc557a4c2f945f3b959e9e",
            "fs/file.c", "fs/fcntl.c", "fs/open.c", "fs/exec.c",
            "ksys_dup3", "f_dupfd", "do_dup2", "set_close_on_exec(fd, argi & FD_CLOEXEC)",
        ):
            self.assertIn(anchor, primary)
        for doc in ("README.md", "STATUS.md", "HANDOFF.md", "INVARIANTS.md",
                    "FAILURES.md", "UNREACHABLE.md", "AGENTS.md", "PRIMARY-SOURCE.md",
                    "PROVENANCE.md", "REFERENCES.md"):
            text = (LANE / doc).read_text(encoding="utf-8")
            self.assertNotIn("/home/", text)
            self.assertNotIn(".bloodos/private", text)
        failures = (LANE / "FAILURES.md").read_text(encoding="utf-8")
        for cls in ("F1", "F2", "F3", "F4", "F5", "F6", "F7", "F8", "F9", "F10", "F11"):
            self.assertIn(cls, failures)

    def test_public_evidence_privacy_and_tamper_contracts(self):
        checks, errors = ec.run_checks(LANE)
        self.assertEqual(len(checks), 4)
        self.assertEqual(errors, [])
        rchecks, rerrors = rcc.run_checks(LANE)
        self.assertEqual(len(rchecks), 4)
        self.assertEqual(rerrors, [])
        findings, meta = prc.scan_tree(LANE, ROOT)
        self.assertEqual(findings, [])
        self.assertGreater(meta["files"], 100)
        pchecks, perrors = cp.run_checks(LANE, ROOT)
        self.assertGreaterEqual(len(pchecks), 5)
        self.assertEqual(perrors, [])
        # Reproduction source/public sanitization fields stay safe.
        rr = json.loads((LANE / "evidence/independent-repro/repro_result.json").read_text(encoding="utf-8"))
        self.assertEqual(rr["cleanup"]["scope"], "bloodos-heavy-<uid>.scope")
        self.assertEqual(
            hashlib.sha256((LANE / "test.sh").read_bytes()).hexdigest(),
            "5a40ad6bfe17950269aea974b33fbbdd9fe3b281615b3bad4c73f7aef3bdbf57")
        self.assertEqual(
            hashlib.sha256((LANE / "provenance/manifests/REPRO-PRESERVED-ORIGINAL.sha256").read_bytes()).hexdigest(),
            "65093f8e467b3ab8e791a2e05c8604b0b6b5e0a701a67b7e96db6040934bc95b")


if __name__ == "__main__":
    unittest.main()
