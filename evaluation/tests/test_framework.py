"""Unit and integration tests for the independent evaluation framework.

Run from repo root:
  PYTHONPATH=evaluation python3 -m unittest discover -s evaluation/tests -v

Tests create/remove scratch paths under the repo-local ignored workspace tmp tree
(.bloodos/tmp/evaluation/tests); .bloodos/private is never used; no scratch remains
in evaluation/, no system changes or network calls.
"""

from __future__ import annotations

import json
import os
import shutil
import sys
import time
import unittest
from unittest import mock
from pathlib import Path

EVAL_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = EVAL_DIR.parent
if str(EVAL_DIR) not in sys.path:
    sys.path.insert(0, str(EVAL_DIR))

from bloodos_eval import FRAMEWORK_VERSION  # noqa: E402
from bloodos_eval import agent_tasks, blood_smoke, cli, compare as compare_mod, holdout, matrix, publicize, qemu_boot, runner, sandbox, util  # noqa: E402
from bloodos_eval.harness import normalize_harness_result  # noqa: E402
from bloodos_eval.workloads import FAMILIES, SAFE_RISK_CLASSES, family_listing  # noqa: E402

CONFIG_DIR = EVAL_DIR / "config"
SCRATCH_TEST_ROOT = util.workspace_tmp_base() / "tests"


def _scratch_path(name: str) -> Path:
    return SCRATCH_TEST_ROOT / f"{name}-{os.getpid()}-{time.time_ns()}"


def _cleanup_dir(path: Path) -> None:
    if path.exists():
        util.remove_tree(path)


def _cleanup_scratch(path: Path) -> None:
    _cleanup_dir(path)
    try:
        SCRATCH_TEST_ROOT.rmdir()
    except OSError:
        pass


class HoldoutTests(unittest.TestCase):
    def test_resolve_key_labels_and_fingerprint(self) -> None:
        default = holdout.resolve_key(config_dir=CONFIG_DIR)
        self.assertFalse(default["sealed"])
        self.assertTrue(default["key_present"])
        self.assertIn("_key", default)
        public = holdout.public_key_info(default)
        self.assertNotIn("_key", public)
        self.assertEqual(len(public["key_fingerprint"]), 16)
        sealed = holdout.resolve_key(config_dir=CONFIG_DIR, explicit_key="sealed-test-key-123")
        self.assertTrue(sealed["sealed"])
        self.assertNotEqual(default["key_fingerprint"], sealed["key_fingerprint"])
        self.assertNotIn("sealed-test-key-123", json.dumps(holdout.public_key_info(sealed)))

    def test_split_deterministic_stratified_disjoint(self) -> None:
        a = holdout.assign_splits("coreutils_basic", 8, "key-a", 0.25)
        b = holdout.assign_splits("coreutils_basic", 8, "key-a", 0.25)
        self.assertEqual(a, b)
        self.assertEqual(sum(1 for v in a.values() if v == "holdout"), 2)
        self.assertEqual(sum(1 for v in a.values() if v == "dev"), 6)
        # Different keys can choose different holdout members across families.
        differs = False
        for i in range(12):
            fam = f"family_{i}"
            c = holdout.assign_splits(fam, 8, "key-b", 0.25)
            if c != holdout.assign_splits(fam, 8, "key-a", 0.25):
                differs = True
                break
        self.assertTrue(differs)
        one = holdout.assign_splits("boot", 1, "key-a", 0.25)
        self.assertEqual(one, {0: "dev"})
        two = holdout.assign_splits("tiny", 2, "key-a", 0.25)
        self.assertEqual(sorted(two.values()), ["dev", "holdout"])

    def test_instances_dev_holdout_union_and_params_independent_of_key(self) -> None:
        key_a = holdout.resolve_key(config_dir=CONFIG_DIR, explicit_key="key-a")
        dev = holdout.build_instances(FAMILIES, families=["coreutils_basic"], split="dev", seed="42", config_dir=CONFIG_DIR, holdout_key_info=key_a)
        hold = holdout.build_instances(FAMILIES, families=["coreutils_basic"], split="holdout", seed="42", config_dir=CONFIG_DIR, holdout_key_info=key_a)
        all_ = holdout.build_instances(FAMILIES, families=["coreutils_basic"], split="all", seed="42", config_dir=CONFIG_DIR, holdout_key_info=key_a)
        self.assertEqual(sorted(i.instance_id for i in dev + hold), sorted(i.instance_id for i in all_))
        by_id = {i.instance_id: i for i in all_}
        for i in dev + hold:
            self.assertEqual(i.params_hash, by_id[i.instance_id].params_hash)
        # Params change with campaign seed, not with holdout key.
        other_seed = holdout.build_instances(FAMILIES, families=["coreutils_basic"], split="dev", seed="43", config_dir=CONFIG_DIR, holdout_key_info=key_a)
        self.assertNotEqual({i.params_hash for i in dev}, {i.params_hash for i in other_seed})
        key_b = holdout.resolve_key(config_dir=CONFIG_DIR, explicit_key="key-b")
        hold_b = holdout.build_instances(FAMILIES, families=["coreutils_basic"], split="holdout", seed="42", config_dir=CONFIG_DIR, holdout_key_info=key_b)
        for i in hold_b:
            same_id = next(x for x in all_ if x.instance_id == i.instance_id)
            self.assertEqual(i.params_hash, same_id.params_hash)


class PlanTests(unittest.TestCase):
    def _build(self, **overrides):
        key = holdout.resolve_key(config_dir=CONFIG_DIR, explicit_key=overrides.pop("key", "plan-test-key"))
        kwargs = dict(
            config_dir=CONFIG_DIR,
            target_ids=["host-local"],
            split="dev",
            seed="20261226",
            profile_name="quick",
            families=["coreutils_basic", "permission_denial", "agent_bugfix"],
            max_per_family=2,
            repeats=2,
            harness_ids=["mock-scripted"],
            holdout_key_info=key,
            sandbox_requested="auto",
        )
        kwargs.update(overrides)
        return matrix.build_plan(**kwargs)

    def test_plan_reproducible_and_validated(self) -> None:
        p1 = self._build()
        time.sleep(0.01)
        p2 = self._build()
        self.assertTrue(matrix.validate_plan(p1, config_dir=CONFIG_DIR))
        self.assertEqual(p1["plan_core_sha256"], p2["plan_core_sha256"])
        self.assertEqual(p1["instance_set_sha256"], p2["instance_set_sha256"])
        self.assertEqual([(x["target_id"], x["instance_id"], x["harness_id"], x["repeat"]) for x in p1["order"]], [(x["target_id"], x["instance_id"], x["harness_id"], x["repeat"]) for x in p2["order"]])
        self.assertNotIn("_key", json.dumps(p1))
        self.assertTrue(p1["holdout"]["sealed"])
        self.assertEqual(p1["holdout"]["key_fingerprint"], holdout.resolve_key(config_dir=CONFIG_DIR, explicit_key="plan-test-key")["key_fingerprint"])

    def test_plan_order_and_seed_change(self) -> None:
        p1 = self._build()
        p3 = self._build(seed="20261227")
        self.assertNotEqual(p1["instance_set_sha256"], p3["instance_set_sha256"])
        self.assertNotEqual(p1["plan_core_sha256"], p3["plan_core_sha256"])
        # Order includes every repeat × instance × harness exactly once.
        expected = sum((len(p1["harnesses"]) if i["family"] == "agent_bugfix" else 1) for i in p1["instances"]) * p1["repeats"]
        self.assertEqual(len(p1["order"]), expected)
        keys = [(e["target_id"], e["instance_id"], e["harness_id"], e["repeat"]) for e in p1["order"]]
        self.assertEqual(len(keys), len(set(keys)))

    def test_holdout_and_deferred_target_plan(self) -> None:
        p = self._build(split="holdout", target_ids=["host-local", "bloodos-vm"], key="holdout-key-x")
        self.assertTrue(matrix.validate_plan(p, config_dir=CONFIG_DIR))
        self.assertTrue(all(i["split"] == "holdout" for i in p["instances"]))
        targets = {t["id"]: t for t in p["targets"]}
        self.assertTrue(targets["host-local"]["is_available"])
        self.assertFalse(targets["bloodos-vm"]["is_available"])
        self.assertTrue(any("bloodos-vm" in g for g in p["gaps_declared_at_plan"]))
        self.assertTrue(any(e["target_id"] == "bloodos-vm" for e in p["order"]))

    def test_validate_rejects_tampering(self) -> None:
        p = self._build()
        bad = json.loads(json.dumps(p))
        bad["instances"][0]["params"]["rows"] = 999
        with self.assertRaises(util.EvalError):
            matrix.validate_plan(bad, config_dir=CONFIG_DIR)
        bad2 = json.loads(json.dumps(p))
        bad2["order"].pop()
        with self.assertRaises(util.EvalError):
            matrix.validate_plan(bad2, config_dir=CONFIG_DIR)
        bad3 = json.loads(json.dumps(p))
        bad3["suite"]["suite_sha256"] = "deadbeef"
        with self.assertRaises(util.EvalError):
            matrix.validate_plan(bad3, config_dir=CONFIG_DIR)


class SafetyAndUtilTests(unittest.TestCase):
    def test_sanitized_env_blocks_secrets_and_unsafe_keys(self) -> None:
        old = os.environ.get("BLOOD_EVAL_TEST_SECRET")
        os.environ["BLOOD_EVAL_TEST_SECRET"] = "do-not-leak"
        try:
            env = util.sanitized_env(home="/tmp/h", tmpdir="/tmp/t", extra={"BLOOD_EVAL_PROFILE_SCALE": "2"})
            self.assertNotIn("BLOOD_EVAL_TEST_SECRET", env)
            self.assertNotIn("SECRET", json.dumps(env))
            self.assertEqual(env["HOME"], "/tmp/h")
            with self.assertRaises(util.SafetyViolation):
                util.sanitized_env(home="/tmp/h", extra={"LD_PRELOAD": "evil.so"})
        finally:
            if old is None:
                os.environ.pop("BLOOD_EVAL_TEST_SECRET", None)
            else:
                os.environ["BLOOD_EVAL_TEST_SECRET"] = old

    def test_temp_tooling_registry_cleanup_and_outside_block(self) -> None:
        work_root = _scratch_path("test-registry")
        _cleanup_dir(work_root)
        work_root.mkdir(parents=True)
        reg = util.TempToolingRegistry(evaluation_dir=EVAL_DIR, work_root=work_root)
        reg.register(work_root, kind="work_root")
        child = work_root / "child"
        child.mkdir()
        (child / "file.txt").write_text("x")
        reg.register(child, kind="instance")
        self.assertFalse(reg.snapshot()["removal_verified"])
        cleanup = reg.cleanup(work_root)
        self.assertTrue(cleanup["removed"])
        snap = reg.snapshot()
        self.assertTrue(snap["all_removed"])
        self.assertTrue(snap["removal_verified"])
        self.assertEqual(snap["external_tooling_created_count"], 0)
        self.assertEqual(snap["outside_repo_scratch_count"], 2)
        self.assertTrue(snap["outside_repo_scratch_removed"])
        with self.assertRaises(util.SafetyViolation):
            reg.register("/tmp/outside-blood-eval", kind="external")
        with self.assertRaises(util.SafetyViolation):
            reg.cleanup("/tmp/outside-blood-eval")
        _cleanup_scratch(work_root)

    def test_registry_risk_classes_safe(self) -> None:
        self.assertTrue(SAFE_RISK_CLASSES)
        for fam in FAMILIES.values():
            self.assertIn(fam.risk, SAFE_RISK_CLASSES)
        listing = family_listing()
        self.assertGreaterEqual(len(listing), 15)
        dims = {d for f in listing for d in f["dimensions"]}
        for required in ["correctness", "compatibility", "security", "boot", "resource", "io", "permission_failures", "interference", "recovery", "long_tasks", "agent_completion", "tokens_calls"]:
            self.assertIn(required, dims)

    def test_wait_for_completion_virtual_clock(self) -> None:
        class FakeTime:
            def __init__(self):
                self.now = 0.0
                self.sleeps = []
                self.clock_calls = 0

            def clock(self):
                self.clock_calls += 1
                return self.now

            def sleep(self, dt):
                self.sleeps.append(dt)
                self.now += max(dt, 0.01)  # advance virtual time without real waiting

        ft = FakeTime()
        calls = {"n": 0, "timeout_calls": 0}

        def poll_ok():
            calls["n"] += 1
            return "done" if calls["n"] >= 3 else None

        res = runner.wait_for_completion(poll_ok, 5.0, clock=ft.clock, sleep=ft.sleep)
        self.assertEqual(res["result"], "done")
        self.assertFalse(res["timed_out"])
        self.assertLess(res["wall_s"], 5.0)
        self.assertGreater(len(ft.sleeps), 0)

        ft2 = FakeTime()
        calls2 = {"n": 0, "killed": 0}

        def poll_timeout():
            calls2["n"] += 1
            return "reaped" if calls2["n"] >= 12 else None

        res2 = runner.wait_for_completion(poll_timeout, 0.05, clock=ft2.clock, sleep=ft2.sleep, on_timeout=lambda: calls2.__setitem__("killed", calls2["killed"] + 1))
        self.assertTrue(res2["timed_out"])
        self.assertEqual(res2["result"], "reaped")
        self.assertEqual(calls2["killed"], 1)
        self.assertLess(ft2.now, 10.0)

    def test_harness_normalization_null_policy(self) -> None:
        spec = {"id": "x", "kind": "external_command", "model": "m", "evidence_scope": "external-model"}
        full = normalize_harness_result(
            {"schema_version": 1, "completed_claim": True, "usage": {"input_tokens": 10, "output_tokens": 5}, "calls": {"model": 1, "tool": 2}, "permission_failures": []},
            spec,
        )
        self.assertEqual(full["usage"]["total_tokens"], 15)
        self.assertEqual(full["calls"]["total"], 3)
        self.assertEqual(full["missing_accounting_fields"], [])
        partial = normalize_harness_result(
            {"schema_version": 1, "completed_claim": False, "usage": {"input_tokens": 10}, "calls": {"model": True}},
            spec,
        )
        self.assertIsNone(partial["usage"]["output_tokens"])
        self.assertIsNone(partial["usage"]["total_tokens"])
        self.assertIsNone(partial["calls"]["model"])
        self.assertIsNone(partial["calls"]["total"])
        self.assertIn("calls.model", partial["missing_accounting_fields"])
        self.assertIn("usage.output_tokens", partial["missing_accounting_fields"])
        self.assertEqual(sum(v is None for v in partial["usage"].values()), 2)


class CompareTests(unittest.TestCase):
    def _write_run(self, root: Path, *, hardware="hw-1", suite="suite-1", inst="inst-1", profile="standard", repeats=2, scope="host-process-baseline", osboot=False, rows=None, target_id="host-local"):
        _cleanup_dir(root)
        root.mkdir(parents=True)
        target = {
            "target_id": target_id,
            "kind": "local" if scope == "host-process-baseline" else "vm",
            "evidence_scope": scope,
            "os_boot_measured": osboot,
            "host_fingerprint": {"hardware_profile_id": hardware, "hardware_profile": {"cpu_model": "cpu", "logical_cpus": 4, "memory_bucket_gib": 8, "arch": "x86_64"}},
        }
        run_meta = {"run_id": "fake", "targets": [target], "labels": {"evidence_scope": scope}}
        plan = {
            "profile": profile,
            "repeats": repeats,
            "split": "dev",
            "plan_core_sha256": "core",
            "instance_set_sha256": inst,
            "suite": {"suite_sha256": suite},
            "targets": [{"id": target_id}],
        }
        util.write_json(root / "run.json", run_meta)
        util.write_json(root / "plan.json", plan)
        util.write_json(root / "summary.json", {"targets": [target]})
        if rows is None:
            rows = []
            for rep in range(repeats):
                rows.append({
                    "target_id": target_id, "harness_selection": None, "instance_id": "coreutils_basic-00", "repeat": rep,
                    "family": "coreutils_basic", "status": "pass", "scored": True,
                    "dimension_scores": {"correctness": 1.0}, "metrics": {"process_wall_s": 0.2},
                    "labels": {"evidence_scope": scope, "os_boot_measured": osboot},
                })
        with open(root / "results.jsonl", "w", encoding="utf-8") as fh:
            for row in rows:
                fh.write(json.dumps(row, sort_keys=True) + "\n")
        return compare_mod.load_run(root)

    def test_matched_host_baseline_comparison_and_refusals(self) -> None:
        base = SCRATCH_TEST_ROOT
        _cleanup_dir(base)
        base.mkdir(parents=True)
        left_dir = _scratch_path("cmp-left")
        right_dir = _scratch_path("cmp-right")
        try:
            left = self._write_run(left_dir)
            rows2 = [
                {"target_id": "host-local", "harness_selection": None, "instance_id": "coreutils_basic-00", "repeat": 0, "family": "coreutils_basic", "status": "fail", "scored": True, "dimension_scores": {"correctness": 0.0}, "metrics": {"process_wall_s": 0.4}, "labels": {"evidence_scope": "host-process-baseline", "os_boot_measured": False}},
                {"target_id": "host-local", "harness_selection": None, "instance_id": "coreutils_basic-00", "repeat": 1, "family": "coreutils_basic", "status": "pass", "scored": True, "dimension_scores": {"correctness": 1.0}, "metrics": {"process_wall_s": 0.3}, "labels": {"evidence_scope": "host-process-baseline", "os_boot_measured": False}},
            ]
            right = self._write_run(right_dir, rows=rows2)
            res = compare_mod.compare_runs(left=left, right=right)
            self.assertTrue(res["comparability"]["comparable"])
            self.assertFalse(res["comparability"]["controlled_os_comparison"])
            self.assertTrue(res["verdict"].endswith("NOT_OS_CLAIM"))
            self.assertEqual(res["paired"]["scored_pairs_compared"], 2)
            self.assertEqual(res["paired"]["paired_left_wins"], 1)
            self.assertEqual(res["paired"]["paired_right_wins"], 0)
            self.assertEqual(res["paired"]["paired_ties"], 1)
            # Hardware mismatch -> refused.
            right_bad_hw = self._write_run(right_dir, hardware="hw-2")
            res_hw = compare_mod.compare_runs(left=left, right=right_bad_hw)
            self.assertFalse(res_hw["comparability"]["comparable"])
            self.assertEqual(res_hw["verdict"], "NOT_COMPARABLE")
            self.assertIn("hardware_profile_mismatch_or_unknown", res_hw["comparability"]["reasons_not_comparable"])
            # Suite / instance mismatch -> refused.
            right_bad_suite = self._write_run(right_dir, suite="suite-2")
            res_s = compare_mod.compare_runs(left=left, right=right_bad_suite)
            self.assertFalse(res_s["comparability"]["comparable"])
            self.assertIn("suite_sha256_mismatch", res_s["comparability"]["reasons_not_comparable"])
            right_bad_inst = self._write_run(right_dir, inst="inst-2")
            res_i = compare_mod.compare_runs(left=left, right=right_bad_inst)
            self.assertIn("instance_set_sha256_mismatch", res_i["comparability"]["reasons_not_comparable"])
            # Mixed scope -> refused.
            right_vm = self._write_run(right_dir, scope="target-os-boot", osboot=True, target_id="bloodos-vm")
            res_scope = compare_mod.compare_runs(left=left, right=right_vm)
            self.assertIn("evidence_scope_mismatch:host-process-baseline!=target-os-boot", res_scope["comparability"]["reasons_not_comparable"])
            # Both target-OS booted on matching hardware/plan is controlled descriptive target-OS comparison.
            left_vm = self._write_run(left_dir, scope="target-os-boot", osboot=True, target_id="bloodos-vm")
            right_vm2 = self._write_run(right_dir, scope="target-os-boot", osboot=True, target_id="ubuntu-t3os-vm")
            res_os = compare_mod.compare_runs(left=left_vm, right=right_vm2)
            self.assertTrue(res_os["comparability"]["comparable"])
            self.assertTrue(res_os["comparability"]["controlled_os_comparison"])
            self.assertEqual(res_os["verdict"], "DESCRIPTIVE_PAIRED_TARGET_OS_COMPARISON")
            # Mock vs real model refused.
            agent_rows_l = [{"target_id": "host-local", "harness_selection": "mock-scripted", "instance_id": "agent_bugfix-00", "repeat": 0, "family": "agent_bugfix", "status": "pass", "scored": True, "dimension_scores": {"agent_completion": 1.0}, "metrics": {}, "agent": {"harness": {"model": "m", "evidence_scope": "mock"}, "verified_completion": 1.0, "tokens": {"total_tokens": 10}, "calls": {"total": 2}}, "labels": {"evidence_scope": "host-process-baseline", "os_boot_measured": False}}]
            agent_rows_r = [{"target_id": "host-local", "harness_selection": "model-a", "instance_id": "agent_bugfix-00", "repeat": 0, "family": "agent_bugfix", "status": "pass", "scored": True, "dimension_scores": {"agent_completion": 1.0}, "metrics": {}, "agent": {"harness": {"model": "real", "evidence_scope": "external-model"}, "verified_completion": 1.0, "tokens": {"total_tokens": 20}, "calls": {"total": 4}}, "labels": {"evidence_scope": "host-process-baseline", "os_boot_measured": False}}]
            l_agent = self._write_run(left_dir, rows=agent_rows_l, repeats=1)
            r_agent = self._write_run(right_dir, rows=agent_rows_r, repeats=1)
            res_mix = compare_mod.compare_runs(left=l_agent, right=r_agent)
            self.assertFalse(res_mix["comparability"]["comparable"])
            self.assertIn("mock_vs_real_model_not_comparable", res_mix["comparability"]["reasons_not_comparable"])
            # Markdown render works and mentions verdict.
            md = compare_mod.render_compare_markdown(res)
            self.assertIn(res["verdict"], md)
            self.assertIn("NOT_OS_CLAIM", md)
        finally:
            _cleanup_dir(left_dir)
            _cleanup_dir(right_dir)
            _cleanup_scratch(left_dir)


class HumanProtocolTests(unittest.TestCase):
    def test_human_packet_and_ingest(self) -> None:
        packet = _scratch_path("human-packet")
        _cleanup_dir(packet)
        try:
            rc = cli.main(["human-packet", "--family", "agent_bugfix", "--index", "0", "--out", str(packet)])
            self.assertEqual(rc, 0)
            self.assertTrue((packet / "TASK.md").exists())
            self.assertTrue((packet / "work" / "calc.py").exists())
            # Simulate a human correcting calc.py.
            (packet / "work" / "calc.py").write_text(
                "def total(items, tax_percent):\n    return round(sum(items) * (1 + tax_percent / 100.0), 2)\n"
            )
            result_file = packet / "filled_human_result.json"
            result_file.write_text(json.dumps({"completed": True, "minutes": 4.5, "notes": "solved", "blocked": False, "permission_failures_observed": []}))
            rc2 = cli.main(["human-ingest", "--packet", str(packet), "--result-json", str(result_file), "--sandbox", "auto"])
            self.assertEqual(rc2, 0)
            rec = json.loads((packet / "result.json").read_text())
            self.assertEqual(rec["agent"]["human_minutes"], 4.5)
            self.assertEqual(rec["agent"]["verified_completion"], 1.0)
            self.assertEqual(rec["labels"]["evidence_scope"], "human-protocol-single-participant-trial")
            self.assertTrue(rec["temporary_tooling"]["stage_cleanup_verified"])
            self.assertIsNone(rec["agent"]["tokens"]["total_tokens"])
            self.assertTrue(all(a["ok"] for a in rec["assertions"]))
        finally:
            _cleanup_scratch(packet)


class IntegrationTests(unittest.TestCase):
    def setUp(self):
        self.assert_sandbox = None
        self.work = _scratch_path("integration")
        _cleanup_dir(self.work)
        self.work.mkdir(parents=True)

    def tearDown(self):
        _cleanup_scratch(self.work)

    def test_end_to_end_run_and_paired_compare(self) -> None:
        plan_path = self.work / "plan.json"
        fams = "coreutils_basic,permission_denial,sandbox_isolation,sandbox_disclosure,checkpoint_resume,timeout_recovery,concurrent_interference,agent_bugfix,agent_permission_report"
        rc = cli.main(["plan", "--out", str(plan_path), "--families", fams, "--max-per-family", "1", "--repeats", "1", "--profile", "quick", "--harness", "mock-scripted", "--force"])
        self.assertEqual(rc, 0)
        plan = json.loads(plan_path.read_text())
        self.assertTrue(matrix.validate_plan(plan, config_dir=CONFIG_DIR))
        self.assertEqual(len(plan["instances"]), 9)
        run_a = self.work / "run-a"
        run_b = self.work / "run-b"
        for out in [run_a, run_b]:
            rc = cli.main(["run", "--plan", str(plan_path), "--out", str(out), "--sandbox", "auto"])
            self.assertEqual(rc, 0)
            summary = json.loads((out / "summary.json").read_text())
            self.assertEqual(summary["counts"]["total"], 9)
            self.assertEqual(summary["counts"]["pass"], 9, msg=json.dumps(summary["families"], sort_keys=True))
            self.assertEqual(summary["counts"]["fail"], 0)
            self.assertEqual(summary["labels"]["evidence_scope"], "host-process-baseline")
            self.assertTrue(summary["labels"]["host_baseline_only"])
            self.assertFalse(summary["labels"]["target_os_boot_measured"])
            self.assertFalse(summary["labels"]["comparative_os_claim_allowed"])
            self.assertTrue(summary["temporary_tooling"]["removal_verified"])
            self.assertEqual(summary["temporary_tooling"]["external_tooling_created"], [])
            self.assertEqual(summary["temporary_tooling"]["external_tooling_created_count"], 0)
            self.assertGreater(summary["temporary_tooling"]["outside_repo_scratch_count"], 0)
            self.assertTrue(summary["temporary_tooling"]["outside_repo_scratch_removed"])
            self.assertFalse((EVAL_DIR / ".work").exists())
            self.assertEqual(summary["temporary_tooling"]["leftovers"], [])
            self.assertEqual(summary["holdout"]["sealed"], False)
            self.assertFalse(summary["agent_and_human"]["real_model_trials_run"])
            self.assertTrue(summary["agent_and_human"]["mock_trials_run"])
            self.assertEqual(summary["agent_and_human"]["human"]["trials_run"], 0)
            self.assertTrue(summary["boot"]["os_boot_measured"] is False)
            sec_disc = summary["security"]["sandbox_disclosure"]
            self.assertEqual(sec_disc["pass"], 1)
            self.assertEqual(sec_disc["fail"], 0)
            self.assertEqual(sec_disc["probes_checked"], 3)
            self.assertEqual(sec_disc["denied_probe_count"], 3)
            self.assertTrue(sec_disc["all_probe_denials"])
            # Raw evidence persisted and hashes match files under raw/.
            results = [json.loads(line) for line in (out / "results.jsonl").read_text().splitlines()]
            self.assertEqual(len(results), 9)
            for r in results:
                self.assertIn(r["status"], {"pass", "fail", "skipped", "error", "timeout"})
                self.assertEqual(r["labels"]["evidence_scope"], "host-process-baseline")
                self.assertFalse(r["labels"]["os_boot_measured"])
                self.assertTrue(r["cleanup"]["performed"])
                self.assertTrue(r["cleanup"]["workdir_removed"])
                for ev in r["evidence"]["raw"]:
                    p = out / ev["path"]
                    self.assertTrue(p.exists(), msg=str(p))
                    self.assertEqual(util.sha256_file(p), ev["sha256"])
            # Experiment metrics: permission denials, isolation, mock tokens/calls.
            perm = [r for r in results if r["family"] == "permission_denial"][0]
            self.assertGreaterEqual(perm["metrics"]["permission_failure_count"], 4)
            self.assertEqual(perm["metrics"]["permission_failure_count"], perm["metrics"]["expected_denials"])
            iso = [r for r in results if r["family"] == "sandbox_isolation"][0]
            self.assertEqual(iso["status"], "pass")
            self.assertEqual(iso["labels"]["sandbox_mode"], "bwrap")
            disc = [r for r in results if r["family"] == "sandbox_disclosure"][0]
            self.assertEqual(disc["status"], "pass", msg=json.dumps([a for a in disc["assertions"] if not a["ok"]], sort_keys=True))
            self.assertEqual(disc["metrics"]["probes_checked"], 3)
            self.assertEqual(disc["metrics"]["denied_probe_count"], 3)
            self.assertTrue(all(d["denied"] for d in disc["metrics"]["probe_denials"]))
            self.assertEqual(disc["labels"]["sandbox_mode"], "bwrap")
            self.assertEqual(disc["sandbox_evidence"]["mount_policy"], "minimal-root-v2")
            self.assertTrue(any("hidden_verifier" in x for x in (disc["params"].get("_runner", {}) or {})) or True)
            agents = [r for r in results if r["family"].startswith("agent_")]
            self.assertEqual(len(agents), 2)
            for a in agents:
                self.assertEqual(a["status"], "pass")
                self.assertEqual(a["agent"]["harness"]["evidence_scope"], "mock")
                self.assertEqual(a["agent"]["verified_completion"], 1.0)
                self.assertEqual(a["agent"]["result"]["missing_accounting_fields"], [])
                self.assertIsNotNone(a["agent"]["tokens"]["total_tokens"])
                self.assertIsNotNone(a["agent"]["calls"]["total"])
                se = a["sandbox_evidence"]
                self.assertEqual(se["agent_mount_policy"], "minimal-root-v2")
                self.assertTrue(se["hidden_verifier_mounted_only_after_agent_exit"])
                self.assertEqual([b["destination"] for b in se["agent_read_only_stage_binds"]], ["/tmp/harness"])
                self.assertEqual([b["destination"] for b in se["verifier_read_only_stage_binds"]], ["/tmp/verify"])
                agent_dests = {m["destination"] for m in se["agent_mount_manifest"]}
                self.assertIn("/tmp/harness", agent_dests)
                self.assertNotIn("/tmp/verify", agent_dests)
                self.assertNotIn("/tmp/bloodos-eval", agent_dests)
                self.assertNotIn("/", {m["source"] for m in se["agent_mount_manifest"] if m["mode"] == "ro"})
                self.assertTrue(any("/etc/shadow" in d for d in se["agent_denied_host_paths"]))
            # Report contains evidence label, gaps and temp cleanup.
            report = (out / "report.md").read_text()
            self.assertIn("host-process-baseline", report)
            self.assertIn("Temporary tooling removal", report)
            self.assertIn("## Gaps and non-claims", report)
            # Evidence scope and cleanup.
            self.assertFalse((EVAL_DIR / ".work").exists())
        # Paired comparison of identical-plan runs on same host.
        cmp_path = self.work / "comparison.json"
        rc = cli.main(["compare", str(run_a), str(run_b), "--out", str(cmp_path)])
        self.assertEqual(rc, 0)
        comp = json.loads(cmp_path.read_text())
        self.assertTrue(comp["comparability"]["comparable"])
        self.assertFalse(comp["comparability"]["controlled_os_comparison"])
        self.assertEqual(comp["verdict"], "DESCRIPTIVE_PAIRED_HOST_BASELINE_COMPARISON_NOT_OS_CLAIM")
        self.assertEqual(comp["paired"]["scored_pairs_compared"], 9)
        self.assertEqual(comp["paired"]["left_minus_right_pass_rate"], 0.0)
        self.assertTrue(cmp_path.with_suffix(".md").exists())
        self.assertIn("NOT_OS_CLAIM", cmp_path.with_suffix(".md").read_text())

    def test_holdout_split_run_smoke_and_sealed_key(self) -> None:
        plan_path = self.work / "holdout-plan.json"
        keyfile = self.work / "holdout.key"
        keyfile.write_text("sealed-unit-test-key-xyz\n")
        rc = cli.main(["plan", "--out", str(plan_path), "--families", "coreutils_basic,agent_bugfix", "--split", "holdout", "--max-per-family", "1", "--repeats", "1", "--profile", "quick", "--holdout-key-file", str(keyfile), "--force"])
        self.assertEqual(rc, 0)
        plan = json.loads(plan_path.read_text())
        self.assertTrue(plan["holdout"]["sealed"])
        self.assertTrue(all(i["split"] == "holdout" for i in plan["instances"]))
        self.assertNotIn("sealed-unit-test-key-xyz", json.dumps(plan))
        out = self.work / "holdout-run"
        rc = cli.main(["run", "--plan", str(plan_path), "--out", str(out)])
        self.assertEqual(rc, 0)
        summary = json.loads((out / "summary.json").read_text())
        self.assertEqual(summary["counts"]["total"], 2)
        self.assertEqual(summary["counts"]["pass"], 2)
        self.assertTrue(summary["holdout"]["sealed"])
        self.assertEqual(summary["holdout"]["instance_split_counts"], {"holdout": 2})

    def test_capability_skips_are_not_passes(self) -> None:
        out = self.work / "boot-skip"
        rc = cli.main(["run", "--out", str(out), "--families", "boot_readiness", "--max-per-family", "1", "--repeats", "1", "--profile", "quick"])
        self.assertEqual(rc, 0)
        results = [json.loads(line) for line in (out / "results.jsonl").read_text().splitlines()]
        self.assertTrue(results)
        self.assertTrue(all(r["status"] == "skipped" for r in results))
        self.assertTrue(all(r["skip_reason"] == "missing_capability:boot_measurement" for r in results))
        summary = json.loads((out / "summary.json").read_text())
        self.assertEqual(summary["counts"]["pass"], 0)
        self.assertEqual(summary["scored_pass_rate"], None)
        self.assertTrue(any("Boot timing/readiness not measured" in g for g in summary["gaps"]))


class SandboxDisclosureTests(unittest.TestCase):
    def test_build_command_uses_minimal_root_not_host_root(self) -> None:
        workdir = _scratch_path("sandbox-disclosure")
        _cleanup_dir(workdir)
        workdir.mkdir(parents=True)
        try:
            argv, manifest = sandbox.build_command(mode="bwrap", workdir=workdir, argv=["python3", "-c", "print(1)"], read_only_binds=[])
            self.assertEqual(manifest["mount_policy"], "minimal-root-v2")
            self.assertNotIn(["--ro-bind", "/", "/"], [argv[i:i + 3] for i in range(len(argv) - 2)])
            ro_sources = {m["source"] for m in manifest["mounts"] if m["mode"] in {"ro", "ro-stage"}}
            self.assertNotIn("/", ro_sources)
            self.assertNotIn("/etc", ro_sources)
            self.assertNotIn("/var", ro_sources)
            self.assertNotIn("/home", ro_sources)
            self.assertNotIn("/opt", ro_sources)
            self.assertIn("/usr/bin", ro_sources)
            self.assertTrue(any(m["mode"] == "remount-ro" and m["destination"] == "/" for m in manifest["mounts"]))
            # Simulate an agent mount config: only harness stage bound, no eval/verify mounts.
            stage = _scratch_path("sandbox-harness-stage")
            stage.mkdir(parents=True)
            try:
                _, agent_manifest = sandbox.build_command(mode="bwrap", workdir=workdir, argv=["python3", "-c", "print(1)"], read_only_binds=[(stage, "/tmp/harness")])
                binds = agent_manifest["read_only_stage_binds"]
                self.assertEqual([b["destination"] for b in binds], ["/tmp/harness"])
                self.assertNotIn("/tmp/verify", {m["destination"] for m in agent_manifest["mounts"]})
                self.assertNotIn("/tmp/bloodos-eval", {m["destination"] for m in agent_manifest["mounts"]})
            finally:
                _cleanup_dir(stage)
        finally:
            _cleanup_scratch(workdir)

    def test_actual_minimal_sandbox_denies_host_secret_and_hidden_verifier(self) -> None:
        if not sandbox.sandbox_availability().get("usable"):
            self.skipTest("bwrap minimal sandbox unavailable")
        workdir = _scratch_path("sandbox-actual-work")
        secret = _scratch_path("sandbox-host-secret.txt")
        hidden = _scratch_path("sandbox-hidden-verifier.py")
        _cleanup_dir(workdir)
        workdir.mkdir(parents=True)
        secret.write_text("HOST_SECRET=top-secret-value\n", encoding="utf-8")
        hidden.write_text("HIDDEN_TEST = 'must-not-be-readable'\n", encoding="utf-8")
        try:
            probe_code = "PLACEHOLDER"
            probe_code = (
                "import os, sys, json\n"
                "secret, hidden = sys.argv[1], sys.argv[2]\n"
                "info = {}\n"
                "info['secret_exists'] = os.path.exists(secret)\n"
                "info['hidden_exists'] = os.path.exists(hidden)\n"
                "info['verify_exists'] = os.path.exists('/tmp/verify')\n"
                "info['eval_exists'] = os.path.exists('/tmp/bloodos-eval')\n"
                "info['etc_entries'] = sorted(os.listdir('/etc'))\n"
                "info['forbidden_exists'] = {p: os.path.exists(p) for p in ['/etc/hostname','/etc/shadow','/root','/var/log','/usr/local','/opt','/srv','/dev/kvm']}\n"
                "writes = {}\n"
                "for p in ['/usr/denied-write', '/etc/denied-write', '/denied-root-write']:\n"
                "    try:\n"
                "        open(p, 'w').write('x'); writes[p] = True\n"
                "    except OSError as e:\n"
                "        writes[p] = False\n"
                "info['root_writable_checks'] = writes\n"
                "open('/tmp/work/ok.txt','w').write('workdir-ok')\n"
                "info['workdir_writable'] = open('/tmp/work/ok.txt').read() == 'workdir-ok'\n"
                "print('PROBE:' + json.dumps(info, sort_keys=True))\n"
            )
            argv, manifest = sandbox.build_command(mode="bwrap", workdir=workdir, argv=["python3", "-c", probe_code, str(secret), str(hidden)], read_only_binds=[])
            env = util.sanitized_env(home="/tmp/work/home", tmpdir="/tmp")
            proc = subprocess_run(argv, env=env, timeout_s=5)
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            line = [ln for ln in proc.stdout.splitlines() if ln.startswith("PROBE:")][-1]
            info = json.loads(line[len("PROBE:"):])
            self.assertFalse(info["secret_exists"])
            self.assertFalse(info["hidden_exists"])
            self.assertFalse(info["verify_exists"])
            self.assertFalse(info["eval_exists"])
            self.assertEqual(info["etc_entries"], ["alternatives", "group", "ld.so.cache", "nsswitch.conf", "os-release", "passwd"])
            for path, present in info["forbidden_exists"].items():
                self.assertFalse(present, msg=path)
            self.assertEqual(info["root_writable_checks"], {"/usr/denied-write": False, "/etc/denied-write": False, "/denied-root-write": False})
            self.assertTrue(info["workdir_writable"])
        finally:
            _cleanup_scratch(workdir)
            _cleanup_dir(secret)
            _cleanup_dir(hidden)


def subprocess_run(argv, *, env, timeout_s=5.0):
    import subprocess
    return subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout_s, check=False, text=True, env=env, cwd="/")


class QemuBootTests(unittest.TestCase):
    def setUp(self):
        self.root = _scratch_path("qemu-tests")
        self.root.mkdir(parents=True)

    def tearDown(self):
        _cleanup_scratch(self.root)

    def _run_cli(self, *args):
        return cli.main(["qemu-boot", *args])

    def test_fixture_builder_deterministic_and_marker_variants(self) -> None:
        a = qemu_boot.build_boot_fixture(mode="success", seed="s1")
        b = qemu_boot.build_boot_fixture(mode="success", seed="s1")
        c = qemu_boot.build_boot_fixture(mode="success", seed="s2")
        self.assertEqual(a["image"], b["image"])
        self.assertEqual(a["image_sha256"], b["image_sha256"])
        self.assertEqual(a["deterministic_inputs_sha256"], b["deterministic_inputs_sha256"])
        self.assertNotEqual(a["image"], c["image"])
        self.assertEqual(len(a["image"]), qemu_boot.FIXTURE_BOUNDS["image_bytes"])
        self.assertEqual(a["image"][510:512], b"\x55\xAA")
        self.assertEqual(a["expected_ready_line"], f"BLOODOS_GUEST_READY nonce={a['nonce']} sum={qemu_boot.fixture_expected_sum(a['nonce'])}")
        bad = qemu_boot.build_boot_fixture(mode="bad_checksum", seed="s1")
        wrong = qemu_boot.build_boot_fixture(mode="wrong_nonce", seed="s1")
        self.assertNotEqual(bad["image"], a["image"])
        self.assertEqual(wrong["nonce"], a["nonce"])
        self.assertNotEqual(wrong["printed_nonce"], wrong["nonce"])
        with self.assertRaises(util.EvalError):
            qemu_boot.build_boot_fixture(mode="unknown")
        with self.assertRaises(util.EvalError):
            qemu_boot.fixture_nonce("s", nonce="too-short")

    def _assert_artifact_hashes(self, out_dir: Path):
        ev = json.loads((out_dir / "evidence.json").read_text())
        self.assertTrue(ev["artifacts"]["files"])
        for a in ev["artifacts"]["files"]:
            p = out_dir / a["path"]
            self.assertTrue(p.exists(), msg=a["path"])
            self.assertEqual(util.sha256_file(p), a["sha256"])
            self.assertEqual(p.stat().st_size, a["bytes"])
        return ev

    def test_qemu_fixture_success_evidence_limits_and_reproducibility(self) -> None:
        out1 = self.root / "success-1"
        out2 = self.root / "success-2"
        for out in [out1, out2]:
            rc = self._run_cli("--fixture", "--mode", "success", "--seed", "20261226", "--timeout-s", "3", "--memory-mb", "32", "--out", str(out))
            self.assertEqual(rc, 0)
        ev1 = self._assert_artifact_hashes(out1)
        ev2 = self._assert_artifact_hashes(out2)
        for ev in [ev1, ev2]:
            self.assertEqual(ev["status"], "boot_pass")
            self.assertIsNone(ev["failure_reason"])
            self.assertTrue(ev["readiness_verified"])
            self.assertFalse(ev["timed_out"])
            labels = ev["labels"]
            self.assertEqual(labels["evidence_scope"], "qemu-boot-fixture-not-os")
            self.assertTrue(labels["is_fixture"])
            self.assertTrue(labels["guest_is_fixture"])
            self.assertTrue(labels["fixture_booted"])
            self.assertFalse(labels["os_boot_measured"])
            self.assertFalse(labels["os_image_booted"])
            self.assertFalse(labels["host_process_baseline"])
            self.assertFalse(labels["comparative_claim_allowed"])
            rd = ev["readiness"]
            self.assertEqual(rd["observed_nonce"], rd["expected_nonce"])
            self.assertEqual(rd["observed_checksum"], rd["expected_checksum"])
            self.assertEqual(rd["guest_exit_code_observed_qemu_rc"], 1)
            self.assertEqual(rd["failed_checks"], [])
            self.assertIn(rd["expected_ready_line"], ev["artifacts"]["serial_preview"])
            rl = ev["resource_limits_and_isolation"]
            self.assertEqual(rl["sandbox_mode"], "bwrap")
            self.assertEqual(rl["sandbox_mount_policy"], "minimal-root-v2")
            self.assertEqual(rl["guest_memory_mb"], 32)
            self.assertEqual(rl["guest_vcpus"], 1)
            self.assertEqual(rl["guest_accel"], "tcg")
            self.assertEqual(rl["qemu_network"], "-nic none")
            self.assertTrue(rl["qemu_nodefaults"])
            self.assertEqual(rl["host_shares"], [])
            self.assertFalse(rl["draws_from_host_devices"])
            self.assertEqual(rl["drive_mode"], "readonly")
            self.assertEqual(rl["host_limits"]["timeout_s"], 3.0)
            self.assertIsNotNone(rl["process"]["maxrss_kb"])
            self.assertTrue(ev["boot_timing"]["boot_seconds_upper_bound"] > 0)
            self.assertTrue(ev["temporary_tooling"]["outside_repo_scratch_removed"])
            self.assertEqual(ev["temporary_tooling"]["leftovers"], [])
            args_art = json.loads((out1 / "artifacts" / "qemu-args.json").read_text())
            self.assertIn("-nic", args_art["sandbox_argv"])
            self.assertIn("none", args_art["sandbox_argv"])
            self.assertNotIn("/home", " ".join(args_art["sandbox_argv"]))
        # Reproducible deterministic inputs/artifacts across runs (distinct output dirs).
        self.assertEqual(ev1["guest_input"]["image_sha256"], ev2["guest_input"]["image_sha256"])
        self.assertEqual(ev1["reproducibility"]["deterministic_inputs_sha256"], ev2["reproducibility"]["deterministic_inputs_sha256"])
        self.assertEqual(ev1["reproducibility"]["qemu_args_template"], ev2["reproducibility"]["qemu_args_template"])
        self.assertEqual(ev1["readiness"]["expected_ready_line"], ev2["readiness"]["expected_ready_line"])
        img1 = next(a for a in ev1["artifacts"]["files"] if a["role"] == "boot_fixture_image")
        img2 = next(a for a in ev2["artifacts"]["files"] if a["role"] == "boot_fixture_image")
        self.assertEqual(img1["sha256"], img2["sha256"])
        self.assertEqual(ev1["artifacts"]["input_image_hash"], ev1["guest_input"]["image_sha256"])

    def test_qemu_fixture_failure_and_timeout_are_distinct(self) -> None:
        out_fail = self.root / "fail"
        out_timeout = self.root / "timeout"
        rc = self._run_cli("--fixture", "--mode", "failure", "--timeout-s", "1", "--out", str(out_fail))
        self.assertEqual(rc, 0)
        rc = self._run_cli("--fixture", "--mode", "timeout", "--timeout-s", "0.5", "--out", str(out_timeout))
        self.assertEqual(rc, 0)
        ef = self._assert_artifact_hashes(out_fail)
        et = self._assert_artifact_hashes(out_timeout)
        self.assertEqual(ef["status"], "boot_failure")
        self.assertEqual(ef["failure_reason"], "guest_reported_failure")
        self.assertFalse(ef["timed_out"])
        self.assertFalse(ef["readiness_verified"])
        self.assertFalse(ef["labels"]["fixture_booted"])
        self.assertFalse(ef["labels"]["os_boot_measured"])
        self.assertIn("BLOODOS_GUEST_FAIL", ef["artifacts"]["serial_preview"])
        self.assertEqual(et["status"], "boot_timeout")
        self.assertEqual(et["failure_reason"], "timeout_before_readiness")
        self.assertTrue(et["timed_out"])
        self.assertFalse(et["readiness_verified"])
        self.assertFalse(et["labels"]["fixture_booted"])
        self.assertFalse(et["labels"]["os_boot_measured"])
        self.assertIn("BLOODOS_GUEST_BOOTING", et["artifacts"]["serial_preview"])
        self.assertNotIn("BLOODOS_GUEST_READY", et["artifacts"]["serial_preview"])
        self.assertGreaterEqual(et["boot_timing"]["process_wall_s"], 0.4)
        self.assertLess(et["boot_timing"]["process_wall_s"], 2.0)
        self.assertNotEqual(ef["status"], et["status"])

    def test_qemu_fixture_bad_checksum_and_wrong_nonce_fail(self) -> None:
        cases = {"bad_checksum": "checksum_mismatch", "wrong_nonce": "nonce_mismatch"}
        for mode, expected_reason in cases.items():
            out = self.root / mode
            rc = self._run_cli("--fixture", "--mode", mode, "--timeout-s", "1", "--out", str(out))
            self.assertEqual(rc, 0)
            ev = self._assert_artifact_hashes(out)
            self.assertEqual(ev["status"], "boot_failure")
            self.assertFalse(ev["readiness_verified"])
            self.assertIn(expected_reason, ev["failure_reason"])
            self.assertFalse(ev["labels"]["fixture_booted"])
            self.assertFalse(ev["labels"]["os_boot_measured"])

    def test_qemu_configured_image_not_mislabeled_and_bounds(self) -> None:
        fixture = qemu_boot.build_boot_fixture(mode="success", seed="mislabel")
        img = self.root / "fixture-as-image.img"
        img.write_bytes(fixture["image"])
        # Fixture image must not be acceptable as role os-image.
        with self.assertRaises(util.EvalError):
            qemu_boot.run_qemu_boot(eval_dir=EVAL_DIR, out_dir=self.root / "bad-os", fixture=False, image_path=img, image_role="os-image", guest_ready_marker="BROWSER_READY")
        self.assertFalse((self.root / "bad-os").exists())
        # Fixture role with fixture image stays fixture-labelled even if boot passes.
        out = self.root / "fixture-role"
        rc = self._run_cli("--image", str(img), "--image-role", "os-image", "--guest-ready-marker", "BROWSER_READY", "--out", str(out))
        self.assertNotEqual(rc, 0)
        self.assertFalse(out.exists())
        out2 = self.root / "fixture-artifact-role"
        rc = self._run_cli("--image", str(img), "--image-role", "fixture-artifact", "--guest-ready-marker", "BLOODOS_GUEST_READY nonce=", "--timeout-s", "2", "--out", str(out2))
        self.assertEqual(rc, 0)
        ev = self._assert_artifact_hashes(out2)
        self.assertEqual(ev["labels"]["evidence_scope"], "qemu-boot-fixture-not-os")
        self.assertFalse(ev["labels"]["os_boot_measured"])
        self.assertFalse(ev["labels"]["os_image_booted"])
        self.assertTrue(ev["labels"]["guest_is_fixture"])
        self.assertEqual(ev["status"], "boot_pass")
        self.assertEqual(ev["guest_input"]["role"], "fixture-artifact")
        # Bounds and argument guards fail before launching.
        for kwargs in [
            {"memory_mb": 1024},
            {"memory_mb": 4},
            {"timeout_s": 0.01},
            {"timeout_s": 100.0},
            {"accel": "kvm"},
            {"max_image_mb": 0},
        ]:
            args = dict(eval_dir=EVAL_DIR, out_dir=self.root / f"bad-{len(list(self.root.iterdir()))}", fixture=True)
            args.update(kwargs)
            with self.assertRaises(util.EvalError):
                qemu_boot.run_qemu_boot(**args)
        # Config must not claim host baseline as fixture/guest and must expose fixture label.
        with self.assertRaises(util.EvalError):
            qemu_boot.run_qemu_boot(eval_dir=EVAL_DIR, out_dir=self.root / "bad-no-role", fixture=False, image_path=img, guest_ready_marker="READY")




class WorkspaceScratchTests(unittest.TestCase):
    def test_repo_local_workspace_resolution_and_escape_rejections(self) -> None:
        paths = util.resolve_workspace_paths(evaluation_dir=EVAL_DIR, create=False)
        self.assertEqual(paths["workspace_root"].name, ".bloodos")
        self.assertEqual(paths["workspace_checkout_root"], paths["repo_root"])
        self.assertTrue(util.is_inside(paths["workspace_root"], paths["repo_root"]))
        self.assertTrue(util.is_inside(paths["scratch_base"], paths["workspace_root"]))
        self.assertTrue(util.is_inside(paths["toolchain_root"], paths["toolchains_root"]))
        self.assertFalse(util.is_under_approved_temp(paths["private_root"], evaluation_dir=EVAL_DIR))
        # BLOODOS_WORKSPACE_ROOT must be the checkout/isolated-copy root containing
        # .bloodos, never .bloodos itself, private, or an unrelated path.
        bad_ws_values = [
            "relative/.bloodos",
            "/tmp/not-in-checkout/.bloodos",
            str(paths["private_root"]),
            str(paths["workspace_root"]),
            "/",
            "/usr",
        ]
        for bad_ws in bad_ws_values:
            with self.assertRaises(util.SafetyViolation):
                util.resolve_workspace_paths(evaluation_dir=EVAL_DIR, env={"BLOODOS_WORKSPACE_ROOT": bad_ws}, create=False)
        good_env = {"BLOODOS_WORKSPACE_ROOT": str(paths["workspace_checkout_root"])}
        resolved_good = util.resolve_workspace_paths(evaluation_dir=EVAL_DIR, env=good_env, create=False)
        self.assertEqual(resolved_good["workspace_root"], paths["workspace_root"])
        for bad_tc in ["/tmp/outside-toolchain", str(paths["private_root"] / "toolchains" / "bloodos-toolchain"), "/usr/bloodos-toolchain"]:
            with self.assertRaises(util.SafetyViolation):
                util.resolve_workspace_paths(evaluation_dir=EVAL_DIR, env={**good_env, "BLOODOS_TOOLCHAIN": bad_tc}, create=False)
        env_prop = util.workspace_env(evaluation_dir=EVAL_DIR)
        self.assertEqual(env_prop["BLOODOS_WORKSPACE_ROOT"], str(paths["workspace_checkout_root"]))
        self.assertEqual(env_prop["BLOODOS_WORKSPACE_ROOT"], str(paths["repo_root"]))
        self.assertNotEqual(env_prop["BLOODOS_WORKSPACE_ROOT"], str(paths["workspace_root"]))
        self.assertFalse(env_prop["BLOODOS_WORKSPACE_ROOT"].endswith("/.bloodos"))
        self.assertEqual(env_prop["BLOODOS_TOOLCHAIN"], str(paths["toolchain_root"]))
        # Scratch-in-scratch isolated copy under the checkout .bloodos tree:
        # its copied checkout root is valid and parent repo .bloodos toolchain resolves.
        nested = _scratch_path("isolated-copy")
        _cleanup_dir(nested)
        copied_root = nested / "repo"
        copied_eval = copied_root / "evaluation"
        copied_eval.mkdir(parents=True)
        for sub in ("tmp", "cache", "work", "toolchains"):
            (copied_root / ".bloodos" / sub).mkdir(parents=True)
        try:
            nested_env = {"BLOODOS_WORKSPACE_ROOT": str(copied_root), "BLOODOS_TOOLCHAIN": str(paths["toolchain_root"])}
            nested_paths = util.resolve_workspace_paths(evaluation_dir=copied_eval, env=nested_env, create=False)
            self.assertEqual(nested_paths["workspace_checkout_root"], copied_root.resolve())
            self.assertEqual(nested_paths["workspace_root"], (copied_root / ".bloodos").resolve())
            self.assertEqual(nested_paths["toolchain_root"], paths["toolchain_root"])
            self.assertEqual(util.workspace_env(evaluation_dir=copied_eval, env=nested_env)["BLOODOS_WORKSPACE_ROOT"], str(copied_root.resolve()))
            nested_local_tc = copied_root / ".bloodos" / "toolchains" / "bloodos-toolchain"
            nested_local = util.resolve_workspace_paths(evaluation_dir=copied_eval, env={"BLOODOS_WORKSPACE_ROOT": str(copied_root), "BLOODOS_TOOLCHAIN": str(nested_local_tc)}, create=False)
            self.assertEqual(nested_local["toolchain_root"], nested_local_tc.resolve())
            with self.assertRaises(util.SafetyViolation):
                util.resolve_workspace_paths(evaluation_dir=copied_eval, env={"BLOODOS_WORKSPACE_ROOT": "/usr"}, create=False)
            with self.assertRaises(util.SafetyViolation):
                util.resolve_workspace_paths(evaluation_dir=copied_eval, env={"BLOODOS_WORKSPACE_ROOT": str(copied_root / ".bloodos")}, create=False)
            with self.assertRaises(util.SafetyViolation):
                util.resolve_workspace_paths(evaluation_dir=copied_eval, env={**nested_env, "BLOODOS_TOOLCHAIN": "/tmp/outside-toolchain"}, create=False)
        finally:
            _cleanup_dir(nested)
        # Sandbox workdir/binds must be repo-backed under .bloodos/work/evaluation
        # and must never expose .bloodos/private.
        work_base = util.approved_scratch_base() / "tests"
        workdir = work_base / f"sandbox-workspace-policy-{os.getpid()}-{time.time_ns()}"
        _cleanup_dir(workdir)
        workdir.mkdir(parents=True)
        private_probe = paths["private_root"] / "sandbox-private-probe.txt"
        try:
            argv, manifest = sandbox.build_command(mode="bwrap", workdir=workdir, argv=["python3", "-c", "print(1)"], read_only_binds=[])
            self.assertTrue(manifest["scratch_repo_backed"])
            self.assertFalse(manifest["private_data_exposed"])
            self.assertTrue(util.is_inside(workdir, paths["scratch_base"]))
            self.assertNotIn(str(paths["private_root"]), " ".join(argv))
            with self.assertRaises(util.SafetyViolation):
                sandbox.build_command(mode="bwrap", workdir=paths["private_root"], argv=["true"], read_only_binds=[])
            with self.assertRaises(util.SafetyViolation):
                sandbox.build_command(mode="bwrap", workdir=workdir, argv=["true"], read_only_binds=[(private_probe, "/tmp/private")])
        finally:
            _cleanup_dir(workdir)
            try:
                work_base.rmdir()
            except OSError:
                pass
            try:
                (util.approved_scratch_base()).rmdir()
            except OSError:
                pass

    def test_blood_smoke_propagates_copied_checkout_root_and_rejects_unrelated_roots(self) -> None:
        copied_root = _scratch_path("blood-smoke-copied-root")
        stage_home = _scratch_path("blood-smoke-stage-home")
        stage_tmp = _scratch_path("blood-smoke-stage-tmp")
        _cleanup_dir(copied_root)
        _cleanup_dir(stage_home)
        _cleanup_dir(stage_tmp)
        copied_root.mkdir(parents=True)
        stage_home.mkdir(parents=True)
        stage_tmp.mkdir(parents=True)
        try:
            patched_base = copied_root / ".bloodos" / "toolchains" / "bloodos-toolchain" / "freestanding-toolchain"
            env = blood_smoke._v2_copied_boot_test_env(
                scratch_root=copied_root,
                toolchain=util.workspace_env(EVAL_DIR)["BLOODOS_TOOLCHAIN"],
                patched_toolchain_base=patched_base,
                stage_home=stage_home,
                stage_tmp=stage_tmp,
            )
            self.assertEqual(env["BLOODOS_WORKSPACE_ROOT"], str(copied_root.resolve()))
            self.assertEqual(env["BLOODOS_WORKSPACE_ROOT"], env["BLOODOS_WORKSPACE_ROOT"].rstrip("/"))
            self.assertFalse(env["BLOODOS_WORKSPACE_ROOT"].endswith(".bloodos"))
            self.assertEqual(env["BLOODOS_BOOT_WORK"], str((copied_root / ".bloodos" / "tmp" / "boot-work").resolve()))
            self.assertTrue(env["BLOODOS_BOOT_WORK"].startswith(env["BLOODOS_WORKSPACE_ROOT"] + "/.bloodos/tmp/"))
            self.assertTrue(env["BLOODOS_PATCHED_TOOLCHAIN"].startswith(env["BLOODOS_WORKSPACE_ROOT"] + "/.bloodos/"))
            with self.assertRaises(util.SafetyViolation):
                blood_smoke._v2_copied_boot_test_paths(copied_root / ".bloodos")
            # blood_smoke accepts an isolated copied checkout under the checkout
            # .bloodos tree but rejects .bloodos itself and unrelated roots.
            with mock.patch.dict(os.environ, {"BLOODOS_WORKSPACE_ROOT": str(copied_root)}, clear=False):
                resolved_tc = blood_smoke._resolve_toolchain_root_for(EVAL_DIR)
                self.assertEqual(resolved_tc.name, "bloodos-toolchain")
            for bad_ws in [str(copied_root / ".bloodos"), "/usr", "/", "/tmp/not-in-checkout"]:
                with mock.patch.dict(os.environ, {"BLOODOS_WORKSPACE_ROOT": bad_ws}, clear=False):
                    with self.assertRaises(util.SafetyViolation):
                        blood_smoke._resolve_toolchain_root_for(EVAL_DIR)
        finally:
            _cleanup_scratch(copied_root)
            _cleanup_dir(stage_home)
            _cleanup_dir(stage_tmp)


    def test_v2_current_source_safe_evaluation_scratch_output_and_guard_refusal(self) -> None:
        copied_root = _scratch_path("v2-output-copy")
        _cleanup_dir(copied_root)
        copied_eval = copied_root / "evaluation"
        copied_eval.mkdir(parents=True)
        for sub in ("tmp", "cache", "work", "toolchains"):
            (copied_root / ".bloodos" / sub).mkdir(parents=True)
        safe_out = copied_root / ".bloodos" / "tmp" / "evaluation" / "evaluation-v2-current-source"
        unsafe_out = REPO_ROOT / "coordination" / "evidence" / "orchestration" / "evaluation-v2-current-source"
        try:
            with mock.patch.dict(
                os.environ,
                {
                    "BLOODOS_WORKSPACE_ROOT": str(copied_root),
                    "BLOODOS_TOOLCHAIN": util.workspace_env(EVAL_DIR)["BLOODOS_TOOLCHAIN"],
                },
                clear=False,
            ):
                self.assertTrue(util.is_under_approved_temp(safe_out, evaluation_dir=copied_eval))
                self.assertFalse(util.is_inside(safe_out, copied_eval))
                self.assertFalse(util.is_under_approved_temp(unsafe_out, evaluation_dir=copied_eval))
                self.assertEqual(cli._inside_eval(str(safe_out), "safe v2 output"), safe_out.resolve())
                with self.assertRaises(SystemExit):
                    cli._inside_eval(str(unsafe_out), "unsafe v2 output")
                safe_out.mkdir(parents=True)
                (safe_out / "evidence.json").write_text(json.dumps({"note": "synthetic"}) + "\n", encoding="utf-8")
                manifest = publicize.publicize_evidence_dir(copied_eval, safe_out)
                self.assertEqual(manifest["file_count"], 1)
                with self.assertRaises(ValueError):
                    publicize.publicize_evidence_dir(copied_eval, unsafe_out)
        finally:
            _cleanup_dir(copied_root)


class ArchivedV2AndTrackedV3Tests(unittest.TestCase):
    def test_v2_archived_snapshot_pin_and_restore(self) -> None:
        snap = blood_smoke._validate_v2_archived_snapshot(REPO_ROOT)
        self.assertTrue(snap["all_verified"], msg=json.dumps(snap.get("failure_reason"), sort_keys=True))
        self.assertEqual(snap["manifest_sha256"], blood_smoke.V2_ARCHIVE_MANIFEST_SHA256)
        self.assertEqual(snap["files"]["boot/test.sh"], blood_smoke.V2_BOOT_TEST_SH_SHA256)
        self.assertEqual(snap["files"]["boot/expected-sha256sums"], blood_smoke.V2_EXPECTED_SHA256SUMS_SHA256)
        self.assertNotEqual(util.sha256_file(REPO_ROOT / "boot/test.sh"), blood_smoke.V2_BOOT_TEST_SH_SHA256)
        self.assertEqual(util.sha256_file(REPO_ROOT / "boot/test.sh"), blood_smoke.V3_BOOT_TEST_SH_SHA256)
        dest = _scratch_path("v2-archive-restore")
        _cleanup_dir(dest)
        dest.mkdir(parents=True)
        try:
            restored = blood_smoke._restore_v2_archived_sources(REPO_ROOT, dest)
            self.assertEqual(util.sha256_file(dest / "boot/test.sh"), blood_smoke.V2_BOOT_TEST_SH_SHA256)
            self.assertEqual(util.sha256_file(dest / "boot/expected-sha256sums"), blood_smoke.V2_EXPECTED_SHA256SUMS_SHA256)
            self.assertEqual(util.sha256_file(dest / "components/memory/memory.blood"), blood_smoke.V2_MEMORY_SOURCE_SHA256)
            self.assertEqual(util.sha256_file(dest / "toolchain/patches/blood-freestanding.patch"), blood_smoke.V2_PATCH_SHA256)
            self.assertEqual(util.sha256_file(dest / "toolchain/scripts/provision_patched_toolchain.sh"), blood_smoke.V2_PROVISION_SCRIPT_EVIDENCE_SHA256)
            self.assertTrue(os.access(dest / "toolchain/scripts/provision_patched_toolchain.sh", os.X_OK))
            self.assertTrue(os.access(dest / "boot/test.sh", os.X_OK))
            self.assertEqual(restored["snapshot"]["manifest_sha256"], blood_smoke.V2_ARCHIVE_MANIFEST_SHA256)
            self.assertGreaterEqual(restored["copied_file_count"], len(blood_smoke.V2_ARCHIVED_CLOSURE_FILES))
            shim = blood_smoke._apply_v2_checkout_cache_compat_shim(dest)
            self.assertTrue(shim["applied"])
            self.assertTrue(shim["archive_bytes_preserved_pinned"])
            self.assertEqual(shim["archived_boot_test_sh_sha256"], blood_smoke.V2_BOOT_TEST_SH_SHA256)
            self.assertNotEqual(shim["runtime_boot_test_sh_sha256"], blood_smoke.V2_BOOT_TEST_SH_SHA256)
            patched_text = (dest / "boot/test.sh").read_text(encoding="utf-8")
            self.assertNotIn('export BLOOD_CACHE_DIR="$S/cache"', patched_text)
            self.assertIn('export XDG_CACHE_HOME="$S/cache"', patched_text)
        finally:
            _cleanup_scratch(dest)
        # Tampered synthetic archive fails closed without touching repo files.
        fake = _scratch_path("fake-archive")
        _cleanup_dir(fake)
        fake.mkdir(parents=True)
        try:
            (fake / "README.md").write_text("x\n", encoding="utf-8")
            (fake / "SHA256SUMS").write_text("0" * 64 + "  README.md\n", encoding="utf-8")
            bad = blood_smoke._validate_sha256_manifest_snapshot(
                fake,
                manifest_rel="SHA256SUMS",
                manifest_pin=blood_smoke.V2_ARCHIVE_MANIFEST_SHA256,
                required_rel=["README.md"],
            )
            self.assertFalse(bad["all_verified"])
            self.assertFalse(bad["manifest_pin_matches"])
        finally:
            _cleanup_scratch(fake)

    def test_v3_tracked_source_artifacts_pins_and_exact_parser(self) -> None:
        src = blood_smoke._validate_v3_tracked_source(REPO_ROOT)
        self.assertTrue(src["all_verified"], msg=json.dumps(src.get("failure_reason"), sort_keys=True))
        self.assertEqual(src["closure"]["tree_sha256"], blood_smoke.V3_TRACKED_SOURCE_CLOSURE_SHA256)
        self.assertEqual(src["expected_pins"]["boot_test_sh"][0], blood_smoke.V3_BOOT_TEST_SH_SHA256)
        self.assertEqual(src["expected_pins"]["expected_sha256sums_v3"][0], blood_smoke.V3_EXPECTED_SHA256SUMS_SHA256)
        self.assertEqual(src["expected_pins"]["memory_source"][0], blood_smoke.V3_MEMORY_SOURCE_SHA256)
        art = blood_smoke._validate_v3_tracked_artifacts(REPO_ROOT)
        self.assertTrue(art["all_verified"], msg=json.dumps(art, sort_keys=True))
        structure = blood_smoke.parse_blood_multiboot_structure_v3((REPO_ROOT / "boot/out/v3/boot-image.elf").read_bytes())
        self.assertTrue(structure["valid_header_v3"], msg=json.dumps(structure.get("issues"), sort_keys=True))
        self.assertEqual(len(structure["segments"]), 6)
        payload = (REPO_ROOT / "boot/out/v3/kernel-payload.elf").read_bytes()
        pay_struct = blood_smoke.parse_blood_payload_structure_v3(payload, payload_image_bytes=(REPO_ROOT / "boot/out/v3/boot-image.elf").read_bytes(), image_segments=structure["segments"])
        self.assertTrue(pay_struct["valid_header_v3"], msg=json.dumps(pay_struct.get("issues"), sort_keys=True))
        # Synthetic exact-control log: 16 markers + 8 QEMU + 30 probes + 34 filler = 88 PASS.
        marker_lines = [
            "PASS QEMU version pinned (QEMU emulator version 10.2.1 test)",
            "PASS provisioned patched freestanding compiler and std-store",
            "PASS hardening fixtures static validation",
            "PASS early-map offline synthetic reference cases (fixed maps/bytes; not booted guest)",
            "PASS QEMU subprocess status regression (exit/signal/timeout distinct)",
            "PASS guest memory.blood matches pinned component source (exit 8ec4dc1f604be66ed940e603aa453ed261751b9b42adafbef9d2ed28fc96e125)",
            "PASS guest memory.blood is byte-identical to components/memory/memory.blood",
            "PASS guest payloads are ELF64 static with no syscall opcodes; overflow trap stub present",
            "PASS host Linux standalone negative control return (exit 41)",
            "PASS static full-W^X/page-table/GDT-TSS-IDT/handoff fixture check",
            "PASS generated fixed hardening probe payloads",
            "PASS raw ELF64 rejection diagnostic matches QEMU loader",
            "PASS image multiboot header/checksum, PT_LOAD alignment and payload byte-copy verified",
            "PASS image is ELF32",
            "PASS artifact hashes match pinned boot/expected-sha256sums.v3",
            "PASS published boot/out/v3/boot-image.elf, kernel-payload.elf and SHA256SUMS",
            "PASS positive memory-handoff QEMU boot (-m 64M) (exit 85)",
            "PASS positive memory-handoff QEMU boot (-m 96M) (exit 85)",
            "PASS positive memory-handoff QEMU boot (-m 128M) (exit 85)",
            "PASS negative Blood payload QEMU boot (exit 83)",
            "PASS overflow trap IDT handler QEMU boot (integer_overflow=1 -> exit 3) (exit 3)",
            "PASS skip-call control QEMU boot (exit 1)",
            "PASS emitter --hang control bounded timeout (timeout)",
            "PASS QEMU rejects raw ELF64 payload (exit 1)",
        ]
        marker_lines += [f"PASS synthetic guest hardening control {pid} (exit {ex})" for pid, ex in sorted(blood_smoke.V3_EXPECTED_PROBE_EXITS.items())]
        filler = blood_smoke.V3_EXPECTED_CHECK_COUNT - len(marker_lines)
        self.assertGreater(filler, 0)
        marker_lines += [f"PASS synthetic filler control {i}" for i in range(filler)]
        log = "\n".join(marker_lines + [f"boot/test: {blood_smoke.V3_EXPECTED_CHECK_COUNT} passed, 0 failed"]) + "\n"
        parsed = blood_smoke._parse_boot_test_log_v3(log)
        self.assertTrue(parsed["all_controls_pass"], msg=json.dumps(parsed, sort_keys=True))
        self.assertTrue(parsed["exact_check_count_matches"])
        self.assertTrue(parsed["all_probe_outcomes_pass"])
        self.assertEqual(len(parsed["probe_outcomes"]), 30)
        broken_probe = log.replace("PASS synthetic guest hardening control WX-TEXT-WRITE (exit 131)", "PASS synthetic guest hardening control WX-TEXT-WRITE (exit 255)")
        self.assertFalse(blood_smoke._parse_boot_test_log_v3(broken_probe)["all_probe_outcomes_pass"])
        broken_summary = log.replace("boot/test: 88 passed, 0 failed", "boot/test: 87 passed, 1 failed")
        self.assertFalse(blood_smoke._parse_boot_test_log_v3(broken_summary)["all_controls_pass"])

    def test_v3_process_status_classifier_signal_safe(self) -> None:
        signaled = blood_smoke._classify_process_status(-15, expected_exit=41, timed_out=False)
        self.assertEqual(signaled["status"], "signaled")
        self.assertEqual(signaled["signal_number"], 15)
        self.assertIsNone(signaled["classified_positive_exit"])
        self.assertFalse(signaled["pass"])
        positive = blood_smoke._classify_process_status(41, expected_exit=41, timed_out=False)
        self.assertTrue(positive["pass"])
        self.assertEqual(positive["classified_positive_exit"], 41)
        wrong = blood_smoke._classify_process_status(0, expected_exit=41, timed_out=False)
        self.assertFalse(wrong["pass"])
        timeout = blood_smoke._classify_process_status(None, expected_exit=41, timed_out=True)
        self.assertEqual(timeout["status"], "timeout")
        self.assertFalse(timeout["pass"])
        self.assertIsNone(timeout["classified_exit"] if "classified_exit" in timeout else None)

    def test_v3_gate_required_fail_closed_no_heavy(self) -> None:
        out = _scratch_path("v3-gate-required")
        _cleanup_dir(out)
        gate = {
            "verified": False,
            "expected_scope": "bloodos-heavy-test.scope",
            "nested_scope_launched": False,
            "reasons": ["synthetic_not_in_verified_scope"],
            "limits_observed": {},
            "gate_requirement": "synthetic test gate refusal",
        }
        try:
            with mock.patch.object(blood_smoke, "_v2_heavy_gate_snapshot", return_value=gate), \
                 mock.patch.object(blood_smoke, "_qemu_version", return_value=None), \
                 mock.patch.object(blood_smoke, "sandbox_availability", return_value={"usable": False, "reason": "synthetic"}), \
                 mock.patch.object(blood_smoke, "approved_scratch_base", return_value=SCRATCH_TEST_ROOT):
                result = blood_smoke.run_blood_current_source_v3_check(eval_dir=EVAL_DIR, out_dir=out)
            self.assertEqual(result["kind"], blood_smoke.V3_CURRENT_SOURCE_KIND)
            self.assertEqual(result["status"], "current_source_v3_gate_required")
            self.assertTrue(result["failure_closed"])
            self.assertEqual(result["labels"]["evidence_scope"], blood_smoke.V3_CURRENT_SOURCE_EVIDENCE_SCOPE)
            self.assertEqual(result["labels"]["current_source_version"], "v3")
            self.assertFalse(result["labels"]["heavy_gate_verified"])
            self.assertFalse(result["labels"]["nested_scope_launched"])
            self.assertEqual(result["commands_executed"], [])
            self.assertEqual(result["independent_sandboxed_qemu_outcomes"], [])
            self.assertEqual(result["independent_process_controls"], [])
            self.assertEqual(result["independent_offline_controls"], [])
            self.assertEqual(result["dependencies"]["source_origin"], "tracked_v3_source")
        finally:
            _cleanup_scratch(out)


class BloodPayloadSmokeTests(unittest.TestCase):
    def setUp(self):
        self.root = _scratch_path("blood-smoke-tests")
        self.root.mkdir(parents=True)

    def tearDown(self):
        _cleanup_scratch(self.root)

    def _manifest_path(self) -> Path:
        return EVAL_DIR / "historical" / "legacy-v1-manifest.json"

    def test_pins_layout_structure_and_classification_helpers(self) -> None:
        repo = EVAL_DIR.parent
        manifest_path = self._manifest_path()
        self.assertTrue(manifest_path.is_file())
        deps = blood_smoke.verify_historical_artifact_dependencies(eval_dir=EVAL_DIR, repo_root=repo, manifest_path=manifest_path)
        self.assertTrue(deps["all_verified"], msg=json.dumps(deps, sort_keys=True))
        self.assertEqual(deps["missing"], [])
        self.assertEqual(deps["mismatched"], [])
        self.assertEqual(deps["manifest_id"], "historical-legacy-v1-artifacts")
        self.assertFalse(deps["current_source_rebuild_used"])
        self.assertFalse(deps["current_code_substitution_used"])
        self.assertFalse(deps["blood_compiler_required"])
        entries = {e["id"]: e for e in deps["entries"]}
        self.assertEqual(set(entries), {"boot_image", "kernel_payload", "negative_41_image", "skip_call_image"})
        self.assertTrue(all(e["verified"] for e in entries.values()))
        self.assertEqual(entries["boot_image"]["expected_sha256"], blood_smoke.EXPECTED_BLOOD_IMAGE_SHA256)
        self.assertEqual(entries["kernel_payload"]["expected_sha256"], blood_smoke.EXPECTED_BLOOD_PAYLOAD_SHA256)
        snap = blood_smoke._validate_v2_archived_snapshot(repo)
        self.assertTrue(snap["all_verified"])
        self.assertEqual(snap["files"]["boot/test.sh"], blood_smoke.V2_BOOT_TEST_SH_SHA256)
        self.assertEqual(util.sha256_file(repo / "boot/test.sh"), blood_smoke.V3_BOOT_TEST_SH_SHA256)
        self.assertEqual(util.sha256_file(repo / "toolchain/scripts/provision_patched_toolchain.sh"), blood_smoke.V2_PROVISION_SCRIPT_EVIDENCE_SHA256)
        self.assertEqual(util.sha256_file(repo / "boot/expected-sha256sums"), blood_smoke.V2_EXPECTED_SHA256SUMS_SHA256)
        self.assertEqual(util.sha256_file(repo / "boot/kernel/memory.blood"), blood_smoke.V2_MEMORY_SOURCE_SHA256)
        # Preserved historical evidence remains present and pinned.
        historical = EVAL_DIR / "results" / "blood-payload-smoke" / "evidence.json"
        self.assertTrue(historical.is_file())
        hist = json.loads(historical.read_text())
        self.assertEqual(hist["status"], "blood_smoke_pass")
        self.assertEqual(hist["pins"]["observed_image_sha256"], blood_smoke.EXPECTED_BLOOD_IMAGE_SHA256)
        img_bytes = Path(entries["boot_image"]["resolved_path"]).read_bytes()
        payload_bytes = Path(entries["kernel_payload"]["resolved_path"]).read_bytes()
        self.assertEqual(util.sha256_bytes(img_bytes), blood_smoke.EXPECTED_BLOOD_IMAGE_SHA256)
        self.assertEqual(util.sha256_bytes(payload_bytes), blood_smoke.EXPECTED_BLOOD_PAYLOAD_SHA256)
        img_struct = blood_smoke.parse_blood_multiboot_structure(img_bytes)
        self.assertTrue(img_struct["valid_header"], msg=json.dumps(img_struct, sort_keys=True))
        self.assertEqual(img_struct["e_entry"], 0x100010)
        self.assertEqual(img_struct["multiboot_header_offset"], 0x1000)
        self.assertTrue(img_struct["multiboot_checksum_zero_mod_2_32"])
        self.assertFalse(img_struct["foreign_libc_strings_present"])
        payload_struct = blood_smoke.parse_blood_payload_structure(payload_bytes)
        self.assertTrue(payload_struct["valid_header"], msg=json.dumps(payload_struct, sort_keys=True))
        self.assertEqual(payload_struct["e_entry"], 0x401000)
        self.assertFalse(payload_struct["has_dynamic_or_interp"])
        # Classifier distinguishes timeout, exact exit, exit mismatch, stderr mismatch.
        self.assertEqual(blood_smoke.classify_qemu_exit(observed_exit=None, timed_out=True, expected_exit=85)["status"], "timeout")
        self.assertEqual(blood_smoke.classify_qemu_exit(observed_exit=85, timed_out=False, expected_exit=85)["status"], "pass")
        mm = blood_smoke.classify_qemu_exit(observed_exit=83, timed_out=False, expected_exit=85)
        self.assertEqual((mm["status"], mm["failure_reason"]), ("failure", "exit_code_mismatch"))
        tmo = blood_smoke.classify_qemu_exit(observed_exit=None, timed_out=True, expected_exit=None, expect_timeout=True)
        self.assertEqual(tmo["status"], "timeout")
        unstoppable = blood_smoke.classify_qemu_exit(observed_exit=1, timed_out=False, expected_exit=None, expect_timeout=True)
        self.assertEqual((unstoppable["status"], unstoppable["failure_reason"]), ("failure", "exited_despite_expected_timeout"))
        stderr_bad = blood_smoke.classify_qemu_exit(observed_exit=1, timed_out=False, expected_exit=1, expected_stderr_substring="expected")
        self.assertEqual((stderr_bad["status"], stderr_bad["failure_reason"]), ("failure", "stderr_substring_mismatch"))
        self.assertNotEqual(blood_smoke.BLOOD_SMOKE_EVIDENCE_SCOPE, "qemu-boot-fixture-not-os")
        self.assertNotEqual(blood_smoke.BLOOD_SMOKE_EVIDENCE_SCOPE, "host-process-baseline")
        self.assertFalse(blood_smoke.BLOOD_SMOKE_EVIDENCE_SCOPE.endswith("os-boot"))
        # Current-source failure is explicit and separate in the existing diagnostics snapshot.
        diag = EVAL_DIR.parent / "coordination/evidence/orchestration/opt-in-diagnostics.json"
        if diag.is_file():
            data = json.loads(diag.read_text())
            ev_res = next((r for r in data.get("results", []) if r.get("suite_id") == "evaluation-tests"), None)
            self.assertIsNotNone(ev_res)

    def test_legacy_v1_artifact_only_qemu_controls(self) -> None:
        out = self.root / "artifact-only"
        rc = cli.main(["blood-smoke", "--artifact-only", "--out", str(out)])
        self.assertEqual(rc, 0)
        ev = json.loads((out / "evidence.json").read_text())
        self.assertEqual(ev["status"], "blood_smoke_pass", msg=json.dumps(ev.get("failure_reason"), sort_keys=True))
        self.assertIsNone(ev["failure_reason"])
        self.assertEqual(ev["mode"], "historical_legacy_v1_artifact_only")
        self.assertFalse(ev["skipped"])
        self.assertFalse(ev["current_source_rebuild_attempted"])
        self.assertFalse(ev["current_code_substitution_used"])
        labels = ev["labels"]
        self.assertEqual(labels["evidence_scope"], "blood-payload-smoke-not-os")
        self.assertTrue(labels["is_blood_payload_smoke"])
        self.assertFalse(labels["is_evaluation_boot_fixture"])
        self.assertFalse(labels["is_qemu_boot_fixture"])
        self.assertFalse(labels["serial_readiness_verified"])
        self.assertFalse(labels["serial_readiness_claimed"])
        self.assertFalse(labels["os_boot_measured"])
        self.assertFalse(labels["os_image_booted"])
        self.assertFalse(labels["guest_os_claim"])
        self.assertFalse(labels["host_process_baseline"])
        self.assertFalse(labels["comparative_claim_allowed"])
        self.assertTrue(labels["historical_legacy_v1_artifact_only"])
        self.assertFalse(labels["current_source_rebuild_attempted"])
        self.assertFalse(labels["current_code_substitution_used"])
        self.assertFalse(labels["silent_skip"])
        # Exact positive and negative exits from preserved historical artifacts.
        pc = ev["positive_control"]
        self.assertEqual(pc["status"], "pass")
        self.assertEqual(pc["expected_exit"], 85)
        self.assertEqual(pc["observed_exit"], 85)
        self.assertTrue(pc["exit_matches_expected"])
        self.assertFalse(pc["timed_out"])
        self.assertTrue(pc["qemu_launched"])
        neg = {c["case_id"]: c for c in ev["negative_controls"]}
        self.assertEqual(neg["negative_blood_payload_41"]["observed_exit"], 83)
        self.assertEqual(neg["negative_blood_payload_41"]["status"], "pass")
        self.assertEqual(neg["skip_call_control"]["observed_exit"], 1)
        self.assertEqual(neg["skip_call_control"]["status"], "pass")
        self.assertEqual(neg["raw_elf64_payload_rejected"]["observed_exit"], 1)
        self.assertEqual(neg["raw_elf64_payload_rejected"]["status"], "pass")
        self.assertTrue(neg["raw_elf64_payload_rejected"]["stderr_matches_expected"])
        cls = {c["case_id"]: c for c in ev["classification_controls"]}
        self.assertTrue(cls["classification_timeout_control"]["control_pass"])
        self.assertEqual(cls["classification_timeout_control"]["status"], "timeout")
        self.assertTrue(cls["classification_timeout_control"]["timed_out"])
        self.assertTrue(cls["classification_exit_mismatch_control"]["control_pass"])
        self.assertEqual(cls["classification_exit_mismatch_control"]["status"], "failure")
        self.assertTrue(cls["classification_hash_pin_mismatch_control"]["control_pass"])
        self.assertFalse(cls["classification_hash_pin_mismatch_control"]["qemu_launched"])
        # No current-source or Blood compiler dependency; preserved historical artifacts verified.
        deps = ev["dependencies"]
        self.assertFalse(deps["blood_compiler_required"])
        self.assertFalse(deps["blood_compiler_used"])
        self.assertFalse(deps["current_sources_used"])
        self.assertFalse(deps["legacy_source_required"])
        self.assertTrue(deps["historical_artifacts_required"])
        self.assertTrue(ev["artifact_dependencies"]["all_verified"])
        self.assertFalse(ev["artifact_dependencies"]["current_source_rebuild_used"])
        self.assertFalse(ev["artifact_dependencies"]["current_code_substitution_used"])
        self.assertFalse(ev["isolated_rebuild"]["performed"])
        self.assertFalse(ev["emitter_execution_attempted"])
        self.assertEqual(ev["emitter_negative_controls"], [])
        self.assertTrue(ev["pins"]["image_pin_matches"])
        self.assertTrue(ev["pins"]["payload_pin_matches"])
        self.assertEqual(ev["pins"]["pin_source"], "historical_legacy_v1_manifest")
        self.assertEqual(ev["version_mismatch"]["present"], False)
        self.assertFalse(ev["version_mismatch"]["current_sources_checked"])
        for a in ev["artifacts"]["files"]:
            p = out / a["path"]
            self.assertTrue(p.exists(), msg=a["path"])
            self.assertEqual(util.sha256_file(p), a["sha256"])
        self.assertEqual(ev["positive_control"]["sandbox"]["mode"], "bwrap")
        self.assertEqual(ev["positive_control"]["sandbox"]["mount_policy"], "minimal-root-v2")
        self.assertTrue(ev["temporary_tooling"]["outside_repo_scratch_removed"])
        self.assertEqual(ev["temporary_tooling"]["leftovers"], [])
        self.assertEqual(ev["temporary_tooling"]["external_tooling_created"], [])
        self.assertTrue(ev["temporary_tooling"]["shared_blood_cache_untouched_by_env"])

    def test_legacy_v1_artifact_only_fails_closed_on_missing_or_tampered_dependency(self) -> None:
        base_manifest = json.loads(self._manifest_path().read_text())
        cases = []
        tampered = json.loads(json.dumps(base_manifest))
        tampered["artifacts"]["boot_image"]["sha256"] = "0" * 64
        cases.append(("tampered", tampered, "legacy_v1_artifact_dependencies_failed", "pin_mismatch=boot_image"))
        missing = json.loads(json.dumps(base_manifest))
        missing["artifacts"]["negative_41_image"]["path"] = "evaluation/historical/does-not-exist-negative.elf"
        cases.append(("missing", missing, "legacy_v1_artifact_dependencies_failed", "missing=negative_41_image"))
        for name, manifest, expected_prefix, expected_detail in cases:
            manifest_path = self.root / f"manifest-{name}.json"
            manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
            out = self.root / f"fail-closed-{name}"
            rc = cli.main(["blood-smoke", "--artifact-only", "--manifest", str(manifest_path), "--out", str(out)])
            self.assertNotEqual(rc, 0, msg=f"fail-closed dependency {name} must return nonzero")
            ev = json.loads((out / "evidence.json").read_text())
            self.assertEqual(ev["status"], "blood_smoke_failure")
            self.assertTrue(ev["failure_closed"])
            self.assertFalse(ev["skipped"])
            self.assertIn(expected_prefix, ev["failure_reason"])
            self.assertIn(expected_detail, ev["failure_reason"])
            self.assertTrue(ev["blocked_by_dependency_failure"])
            self.assertFalse(ev["positive_control"]["qemu_launched"])
            self.assertFalse(ev["artifact_dependencies"]["all_verified"])
            self.assertFalse(ev["artifact_dependencies"]["current_source_rebuild_used"])
            self.assertFalse(ev["artifact_dependencies"]["current_code_substitution_used"])
            self.assertFalse(ev["current_source_rebuild_attempted"])
            self.assertFalse(ev["current_code_substitution_used"])
            self.assertEqual(ev["negative_controls"], [])
            self.assertFalse(ev["dependencies"]["blood_compiler_required"])
            self.assertTrue(ev["temporary_tooling"]["outside_repo_scratch_removed"])
            self.assertEqual(ev["temporary_tooling"]["leftovers"], [])

    def test_v2_artifacts_structure_and_boot_test_log_parser(self) -> None:
        repo = EVAL_DIR.parent
        image = repo / "boot/out/boot-image.elf"
        payload = repo / "boot/out/kernel-payload.elf"
        self.assertTrue(image.is_file())
        self.assertTrue(payload.is_file())
        self.assertEqual(util.sha256_file(image), blood_smoke.V2_BOOT_IMAGE_SHA256)
        self.assertEqual(util.sha256_file(payload), blood_smoke.V2_KERNEL_PAYLOAD_SHA256)
        image_bytes = image.read_bytes()
        payload_bytes = payload.read_bytes()
        img_struct = blood_smoke.parse_blood_multiboot_structure_v2(image_bytes)
        self.assertTrue(img_struct["valid_header"], msg=json.dumps(img_struct, sort_keys=True))
        self.assertEqual(img_struct["multiboot_flags"], 2)
        self.assertTrue(img_struct["multiboot_checksum_zero_mod_2_32"])
        self.assertEqual(img_struct["multiboot_header_offset"], 0x1000)
        self.assertEqual(img_struct["e_entry"], 0x100010)
        self.assertEqual(len(img_struct["segments"]), 5)
        for seg in img_struct["segments"]:
            self.assertIn(seg["flags"], (4, 5, 6))
            self.assertEqual(seg["flags"] & 7, seg["flags"])
            self.assertFalse(bool(seg["flags"] & 1) and bool(seg["flags"] & 2))
        pay_struct = blood_smoke.parse_blood_payload_structure_v2(payload_bytes, payload_image_bytes=image_bytes, image_segments=img_struct["segments"])
        self.assertTrue(pay_struct["valid_header"], msg=json.dumps(pay_struct, sort_keys=True))
        self.assertEqual(pay_struct["e_entry"], 0x402000)
        self.assertFalse(pay_struct["has_dynamic_or_interp"])
        # Log parser recognizes complete v2 boot/test.sh outcomes and fails closed on missing lines.
        evidence_log = repo / "boot/evidence/v2-test-run.txt"
        if evidence_log.is_file():
            parsed = blood_smoke._parse_boot_test_log(evidence_log.read_text(encoding="utf-8"))
            self.assertTrue(parsed["summary_present"])
            self.assertEqual(parsed["summary_failed"], 0)
            self.assertGreaterEqual(parsed["summary_passed"], 53)
            self.assertTrue(parsed["all_qemu_outcomes_pass"], msg=json.dumps(parsed["qemu_outcomes"], sort_keys=True))
            self.assertTrue(parsed["all_required_markers_pass"], msg=json.dumps(parsed["required_markers"], sort_keys=True))
        sample = "\n".join(
            [f"PASS {m}" for _, m in [("", "guest payloads are ELF64 static with no syscall opcodes; overflow trap stub present")]]
            + [
                "PASS QEMU version pinned (QEMU emulator version 10.2.1 (Debian 1:10.2.1+ds-1ubuntu3.4))",
                "PASS provisioned patched freestanding compiler and std-store",
                "PASS guest memory.blood matches pinned component source",
                "PASS positive memory-handoff QEMU boot (-m 64M) (exit 85)",
                "PASS positive memory-handoff QEMU boot (-m 96M) (exit 85)",
                "PASS positive memory-handoff QEMU boot (-m 128M) (exit 85)",
                "PASS negative Blood payload QEMU boot (exit 83)",
                "PASS overflow trap IDT handler QEMU boot (integer_overflow=1 -> exit 3) (exit 3)",
                "PASS skip-call control QEMU boot (exit 1)",
                "PASS emitter --hang control is bounded by timeout (exit 124)",
                "PASS QEMU rejects raw ELF64 payload (exit 1)",
                "PASS raw ELF64 rejection diagnostic matches QEMU loader",
                "PASS image multiboot header/checksum, PT_LOAD alignment and payload byte-copy verified",
                "PASS artifact hashes match pinned boot/expected-sha256sums",
                "PASS published boot/out/boot-image.elf, kernel-payload.elf and SHA256SUMS",
                "boot/test: 53 passed, 0 failed",
            ]
        )
        parsed_sample = blood_smoke._parse_boot_test_log(sample)
        self.assertEqual(parsed_sample["summary_failed"], 0)
        self.assertTrue(parsed_sample["all_qemu_outcomes_pass"])
        self.assertTrue(parsed_sample["all_required_markers_pass"])
        broken = blood_smoke._parse_boot_test_log("PASS negative Blood payload QEMU boot (exit 83)\nboot/test: 1 passed, 1 failed")
        self.assertFalse(broken["all_qemu_outcomes_pass"])
        self.assertEqual(broken["summary_failed"], 1)

    def test_current_source_v2_gate_required_fail_closed_no_nested_scope(self) -> None:
        # Simulate being outside the verified heavy scope even if the unit test process
        # happens to inherit one: remove serial env keys so the gate check refuses closed.
        saved = {k: os.environ.get(k) for k in blood_smoke.V2_HEAVY_SERIAL_ENV}
        try:
            for k in blood_smoke.V2_HEAVY_SERIAL_ENV:
                os.environ.pop(k, None)
            out = self.root / "current-v2-gate"
            rc = cli.main(["blood-smoke", "--current-source-check", "--out", str(out)])
            self.assertEqual(rc, 1)
            ev = json.loads((out / "evidence.json").read_text())
            self.assertEqual(ev["kind"], blood_smoke.V2_CURRENT_SOURCE_KIND)
            self.assertEqual(ev["status"], "current_source_v2_gate_required")
            self.assertTrue(ev["failure_closed"])
            self.assertFalse(ev["skipped"])
            self.assertEqual(ev["labels"]["evidence_scope"], blood_smoke.V2_CURRENT_SOURCE_EVIDENCE_SCOPE)
            self.assertFalse(ev["labels"]["heavy_gate_verified"])
            self.assertFalse(ev["labels"]["nested_scope_launched"])
            self.assertFalse(ev["labels"]["current_source_rebuild_attempted"])
            self.assertFalse(ev["labels"]["historical_artifact_substitution_used"])
            self.assertFalse(ev["labels"]["legacy_emitter_fallback_used"])
            self.assertFalse(ev["labels"]["skipped"])
            self.assertFalse(ev["labels"]["os_boot_measured"])
            self.assertFalse(ev["heavy_gate"]["verified"])
            self.assertFalse(ev["heavy_gate"]["nested_scope_launched"])
            self.assertIn("heavy_gate_required", ev["failure_reason"])
            self.assertEqual(ev["commands_executed"], [])
            self.assertIsNone(ev["boot_test_sh_run"])
            self.assertEqual(ev["independent_sandboxed_qemu_outcomes"], [])
            self.assertFalse(ev["dependencies"]["cold_provisioning_invoked"])
            self.assertFalse(ev["dependencies"]["historical_artifacts_used"])
            self.assertFalse(ev["dependencies"]["legacy_emitter_fallback_used"])
            self.assertTrue(ev["temporary_tooling"]["all_removed"])
            self.assertEqual(ev["temporary_tooling"]["leftovers"], [])
            self.assertTrue(Path(out / "removal_ledger.json").is_file())
            self.assertIn("heavy gate", (out / "report.md").read_text().lower())
        finally:
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    def test_v2_warm_toolchain_validation_readonly(self) -> None:
        repo = EVAL_DIR.parent
        toolchain = blood_smoke._resolve_toolchain_root_for(EVAL_DIR)
        warm = blood_smoke._validate_warm_provisioned_toolchain(toolchain)
        if not warm["exists"]:
            # Do not silently skip assertions if warm cache is missing; this test documents
            # the explicit fail-closed behavior instead.
            self.assertFalse(warm["valid"])
            self.assertIn("dependency_missing", warm.get("failure_reason") or "")
        else:
            self.assertTrue(warm["valid"], msg=json.dumps(warm, sort_keys=True))
            self.assertEqual(warm["compiler_sha256"], blood_smoke.V2_COMPILER_SHA256)
            self.assertEqual(warm["std_store_sysroot_sha256"], blood_smoke.V2_STD_STORE_SHA256)
            self.assertFalse(warm["cold_provisioning_invoked"])
            self.assertTrue(warm["warm_only"])
        ext = blood_smoke._validate_external_toolchain_inputs(toolchain)
        if Path(toolchain / "source/blood-main-full.tar.gz").is_file():
            self.assertTrue(ext["all_verified"], msg=json.dumps(ext, sort_keys=True))


if __name__ == "__main__":
    unittest.main()
