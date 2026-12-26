#!/usr/bin/env python3
"""Tests for coordination/scripts/orchestrate.py and orchestration config."""

from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "coordination" / "scripts"))

import orchestrate as orch  # noqa: E402


def _scratch_dir():
    base = Path.home() / ".cache" / "tmp" / "opencode"
    base.mkdir(parents=True, exist_ok=True)
    return tempfile.TemporaryDirectory(prefix="coord-orch-test-", dir=str(base))


class OrchestrationConfigTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.config = orch.load_config(ROOT)

    def test_config_has_expected_suites_and_bounds(self) -> None:
        suites = {s["id"]: s for s in self.config["suites"]}
        for required in (
            "sessions-model",
            "recovery-model",
            "memory-model",
            "boot-artifacts",
            "compatibility-tests",
            "evaluation-tests",
            "inventory-tests",
            "boot-milestone-current",
        ):
            self.assertIn(required, suites)
        default_ids = [s["id"] for s in self.config["suites"] if s["default_enabled"]]
        self.assertIn("sessions-model", default_ids)
        self.assertIn("recovery-model", default_ids)
        self.assertIn("memory-model", default_ids)
        self.assertIn("boot-artifacts", default_ids)
        self.assertIn("elf-model", suites)
        self.assertNotIn("elf-model", default_ids)
        self.assertNotIn("compatibility-tests", default_ids)
        self.assertNotIn("inventory-tests", default_ids)
        self.assertNotIn("boot-milestone-current", default_ids)
        self.assertIn("elf-model", suites)
        self.assertIn("legacy-v1", self.config["boot_artifacts"]["archives"])
        self.assertIn("tool:qemu-system-x86_64", suites["boot-milestone-current"]["optional_prerequisites"])
        self.assertIn("boot", suites["evaluation-tests"]["copies"])
        self.assertIn("toolchain", suites["evaluation-tests"]["preserve_paths"])
        self.assertEqual(suites["verification-memory"]["setup_dirs"], ["{home}/.cache/tmp/opencode"])
        self.assertEqual(suites["boot-artifacts"]["scope"], "historical_pinned_artifacts_only_not_current_source_rebuild")
        self.assertEqual(suites["boot-milestone-current"]["scope"], "current_source_rebuild_not_historical_artifact_proof")
        self.assertIn("llvm-bin", suites["recovery-model"]["optional_prerequisites"])
        bounds = self.config["bounds"]
        self.assertLessEqual(bounds["default_timeout_s"], bounds["max_timeout_s"])
        self.assertGreater(bounds["max_total_duration_s"], 0)
        for suite in self.config["suites"]:
            self.assertLessEqual(suite.get("timeout_s", bounds["default_timeout_s"]), bounds["max_timeout_s"])
        scratch = orch._resolve_scratch_root(ROOT, self.config, None)
        self.assertNotIn(ROOT.resolve(), scratch.parents)
        self.assertNotEqual(scratch, ROOT.resolve())

    def test_tree_hash_detects_changes(self) -> None:
        with _scratch_dir() as td:
            root = Path(td)
            (root / "a").mkdir()
            (root / "a/file.txt").write_text("one\n", encoding="utf-8")
            first = orch.tree_hash(root, ["a"])
            self.assertEqual(first["missing"], [])
            (root / "a/file.txt").write_text("two\n", encoding="utf-8")
            second = orch.tree_hash(root, ["a"])
            self.assertNotEqual(first["sha256"], second["sha256"])
            missing = orch.tree_hash(root, ["a/missing"])
            self.assertEqual(missing["missing"], ["a/missing"])


class BootArtifactValidationTests(unittest.TestCase):
    def test_current_boot_artifacts_pass_pins_and_are_read_only(self) -> None:
        config = orch.load_config(ROOT)
        before = orch.tree_hash(ROOT, ["boot/out"])
        result = orch.verify_boot_artifacts(ROOT, config)
        after = orch.tree_hash(ROOT, ["boot/out"])
        self.assertEqual(result["status"], "pass", result["reason"])
        self.assertEqual(before["sha256"], after["sha256"])

    def test_mismatch_stale_missing_extra_and_manifest_tamper_fail_closed(self) -> None:
        with _scratch_dir() as td:
            root = Path(td)
            cfg = orch._write_fixture_boot(root)
            self.assertEqual(orch.verify_boot_artifacts(root, cfg)["status"], "pass")

            # Tampered artifact bytes while manifest untouched.
            (root / "boot/out/boot-image.elf").write_bytes(b"changed")
            res = orch.verify_boot_artifacts(root, cfg)
            self.assertEqual(res["status"], "failure")
            self.assertIn("artifact_pin_mismatch", res["reason"])
            self.assertIn("artifact_manifest_mismatch", res["reason"])

            # Stale/mismatched expected pin.
            cfg2 = orch._write_fixture_boot(root)
            cfg2["boot_artifacts"]["files"]["boot-image.elf"] = "0" * 64
            res = orch.verify_boot_artifacts(root, cfg2)
            self.assertEqual(res["status"], "failure")
            self.assertIn("pin_mismatch", res["reason"])

            # Manifest bytes changed (even if entries otherwise parse).
            cfg3 = orch._write_fixture_boot(root)
            (root / "boot/out/SHA256SUMS").write_bytes(
                (root / "boot/out/SHA256SUMS").read_bytes() + b"\n"
            )
            res = orch.verify_boot_artifacts(root, cfg3)
            self.assertEqual(res["status"], "failure")
            self.assertIn("manifest_sha256_mismatch", res["reason"])

            # Missing artifact.
            cfg4 = orch._write_fixture_boot(root)
            (root / "boot/out/kernel-payload.elf").unlink()
            res = orch.verify_boot_artifacts(root, cfg4)
            self.assertEqual(res["status"], "failure")
            self.assertIn("missing_or_symlink_artifact", res["reason"])

            # Extra manifest entry/artifact.
            cfg5 = orch._write_fixture_boot(root)
            (root / "boot/out/extra.elf").write_bytes(b"extra")
            digest = orch._bytes_sha256(b"extra")
            with (root / "boot/out/SHA256SUMS").open("ab") as f:
                f.write(f"{digest}  extra.elf\n".encode("utf-8"))
            res = orch.verify_boot_artifacts(root, cfg5)
            self.assertEqual(res["status"], "failure")

            # Missing pinned expectation for a present manifest file.
            cfg6 = orch._write_fixture_boot(root)
            del cfg6["boot_artifacts"]["files"]["kernel-payload.elf"]
            res = orch.verify_boot_artifacts(root, cfg6)
            self.assertEqual(res["status"], "failure")
            self.assertIn("unexpected_manifest_entries", res["reason"])


class FaultInjectionSelfTestTests(unittest.TestCase):
    def test_self_test_exercises_all_statuses_timeout_isolation_and_boot_faults(self) -> None:
        config = orch.load_config(ROOT)
        with _scratch_dir() as td:
            scratch_root = Path(td) / "scratch"
            out = Path(td) / "self.json"
            log = Path(td) / "self.log"
            started = time.monotonic()
            summary = orch.run_self_test(
                ROOT,
                config,
                scratch_root_override=str(scratch_root),
                output_path=out,
                log_path=log,
                invocation=["test", "self-test"],
                blood=str(Path(orch._toolchain_defaults()[1])),
                llvm_bin=str(Path(orch._toolchain_defaults()[2])),
                toolchain=str(Path(orch._toolchain_defaults()[0])),
            )
            elapsed = time.monotonic() - started
            self.assertEqual(summary["overall_status"], "pass", summary.get("fault_injection_checks"))
            self.assertEqual(summary["assertions"]["failed"], 0)
            self.assertTrue(summary["scratch"]["run_dir_removed"])
            self.assertFalse(scratch_root.exists())
            self.assertLess(elapsed, 5.0)
            statuses = {r["suite_id"]: r["status"] for r in summary["results"]}
            self.assertEqual(statuses["self-pass"], "pass")
            self.assertEqual(statuses["self-failure"], "failure")
            self.assertEqual(statuses["self-blocked"], "blocked")
            self.assertEqual(statuses["self-skipped"], "skipped")
            self.assertEqual(statuses["self-timeout"], "failure")
            self.assertEqual(statuses["self-source-preserved"], "pass")
            timeout_result = next(r for r in summary["results"] if r["suite_id"] == "self-timeout")
            self.assertTrue(timeout_result["steps"][0]["timed_out"])
            self.assertLess(timeout_result["duration_ms"], 2000)
            self.assertTrue(out.is_file())
            self.assertTrue(log.is_file())
            persisted = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(persisted["schema"], 1)
            self.assertEqual(persisted["orchestrator_version"], "1.1.0")
            self.assertEqual(persisted["overall_status"], "pass")

    def test_recorded_orchestration_evidence_is_versioned_and_bounded(self) -> None:
        stable = json.loads((ROOT / "coordination/evidence/orchestration/stable-subset.json").read_text(encoding="utf-8"))
        fault = json.loads((ROOT / "coordination/evidence/orchestration/fault-injection.json").read_text(encoding="utf-8"))
        for doc in (stable, fault):
            self.assertEqual(doc["schema"], 1)
            self.assertEqual(doc["type"], "orchestration_summary")
            self.assertEqual(doc["orchestrator_version"], "1.1.0")
            self.assertEqual(doc["overall_status"], "pass")
            self.assertTrue(doc["scratch"]["run_dir_removed"])
            self.assertIsNone(doc["scratch"]["error"])
        self.assertTrue(stable["source_tree_preserved"])
        self.assertEqual(stable["summary"], {"pass": 4, "failure": 0, "blocked": 0, "skipped": 0, "total": 4})
        self.assertEqual(
            [r["suite_id"] for r in stable["results"]],
            ["sessions-model", "recovery-model", "memory-model", "boot-artifacts"],
        )
        self.assertTrue(all(r["status"] == "pass" for r in stable["results"]))
        self.assertTrue(stable["scratch"]["scratch_root_created_by_run"])
        self.assertTrue(stable["scratch"]["scratch_root_removed_by_run"])
        check_names = {c["name"] for c in fault["fault_injection_checks"]}
        for required_check in (
            "cumulative-deadline-fails-closed",
            "live-output-limit-fails-closed",
            "bounded-diagnostics-preserve-failure-summary",
            "preexisting-scratch-preserved",
            "boot-unlisted-entry-fail-closed",
            "boot-legacy-archive-tamper-fail-closed",
            "boot-historical-scope-separated-from-current-rebuild",
        ):
            self.assertIn(required_check, check_names)
        statuses = {r["suite_id"]: r["status"] for r in fault["results"]}
        self.assertEqual(statuses, {
            "self-pass": "pass",
            "self-failure": "failure",
            "self-blocked": "blocked",
            "self-skipped": "skipped",
            "self-timeout": "failure",
            "self-source-preserved": "pass",
            "self-budget-overrun": "failure",
        })
        self.assertEqual(fault["assertions"]["failed"], 0)
        for check in fault["fault_injection_checks"]:
            self.assertTrue(check["passed"], check)
        self.assertTrue((ROOT / "coordination/evidence/orchestration/stable-subset.log").is_file())
        self.assertTrue((ROOT / "coordination/evidence/orchestration/fault-injection.log").is_file())

    def test_scratch_ownership_preserves_preexisting_root_and_removes_created_root(self) -> None:
        with _scratch_dir() as td:
            base = Path(td)
            existing = base / "existing-root"
            existing.mkdir()
            os.chmod(existing, 0o755)
            sentinel = existing / "sentinel.txt"
            sentinel.write_text("keep\n", encoding="utf-8")
            run_dir, ownership = orch._prepare_run_scratch(existing, "probe-")
            self.assertFalse(ownership["scratch_root_created_by_run"])
            self.assertFalse(ownership["scratch_root_chmod_applied"])
            cleanup = orch._cleanup_run_dir(run_dir, existing, ownership)
            self.assertTrue(cleanup["run_dir_removed"])
            self.assertFalse(cleanup["scratch_root_created_by_run"])
            self.assertTrue(cleanup["scratch_root_preserved_existing"])
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "keep\n")
            self.assertEqual(oct(existing.stat().st_mode & 0o777), "0o755")
            created = base / "created-root"
            run_dir2, ownership2 = orch._prepare_run_scratch(created, "probe-")
            self.assertTrue(ownership2["scratch_root_created_by_run"])
            cleanup2 = orch._cleanup_run_dir(run_dir2, created, ownership2)
            self.assertTrue(cleanup2["scratch_root_removed_by_run"])
            self.assertFalse(created.exists())

    def test_live_output_limit_and_diagnostics_and_unsafe_manifest_path(self) -> None:
        with _scratch_dir() as td:
            root = Path(td)
            log_path = root / "big.log"
            proc = orch._run_step(
                {"name": "big", "argv": ["{python}", "-c", "import sys; sys.stdout.write('A'*500000); sys.stdout.flush()"]},
                cwd=root,
                env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
                log_path=log_path,
                timeout_s=5,
                max_output_bytes=5000,
                max_tail_chars=800,
                ctx={"python": sys.executable},
            )
            self.assertEqual(proc["status"], "failure")
            self.assertTrue(proc["output_limit_exceeded"])
            self.assertLessEqual(proc["log_bytes"], 5000 + 200)
            self.assertLess(proc["duration_ms"], 2500)
            excerpt = orch._diagnostic_excerpt(
                b"FAIL: marker\n" + b"x" * 20000 + b"\n",
                b"Traceback (most recent call last):\nAssertionError: boom\n",
                600,
            )
            self.assertIn("FAIL: marker", excerpt)
            self.assertIn("AssertionError: boom", excerpt)
            self.assertLessEqual(len(excerpt), 600)
            cfg = orch._write_fixture_boot(root)
            cfg["boot_artifacts"]["manifest"] = "../escape"
            self.assertEqual(orch.verify_boot_artifacts(root, cfg)["status"], "failure")

    def test_boot_extra_unlisted_and_archive_tamper_fail_closed(self) -> None:
        with _scratch_dir() as td:
            root = Path(td)
            cfg = orch._write_fixture_boot(root, include_archive=True)
            self.assertEqual(orch.verify_boot_artifacts(root, cfg)["status"], "pass")
            (root / "boot/out/extra-unlisted.elf").write_bytes(b"x")
            res = orch.verify_boot_artifacts(root, cfg)
            self.assertEqual(res["status"], "failure")
            self.assertIn("unexpected_boot_entry:extra-unlisted.elf", res["reason"])
            cfg2 = orch._write_fixture_boot(root, include_archive=True)
            (root / "boot/out/legacy-v1/kernel-payload.elf").write_bytes(b"changed")
            res2 = orch.verify_boot_artifacts(root, cfg2)
            self.assertEqual(res2["status"], "failure")
            self.assertIn("legacy-v1:artifact_pin_mismatch", res2["reason"])
            (root / "boot/out/extra-dir").mkdir()
            res3 = orch.verify_boot_artifacts(root, cfg)
            self.assertEqual(res3["status"], "failure")

    def test_recorded_evidence_freshness_matches_current_config_and_orchestrator(self) -> None:
        config_hash = hashlib.sha256((ROOT / "coordination/orchestration.json").read_bytes()).hexdigest()
        script_hash = hashlib.sha256((ROOT / "coordination/scripts/orchestrate.py").read_bytes()).hexdigest()
        for name in ("stable-subset.json", "fault-injection.json"):
            doc = json.loads((ROOT / "coordination/evidence/orchestration" / name).read_text(encoding="utf-8"))
            self.assertEqual(doc["input_freshness"]["config_sha256"], config_hash)
            self.assertEqual(doc["input_freshness"]["orchestrator_sha256"], script_hash)
            self.assertEqual(doc["config_version"], 2)

    def test_recorded_opt_in_diagnostics_snapshot_and_residuals(self) -> None:
        config_hash = hashlib.sha256((ROOT / "coordination/orchestration.json").read_bytes()).hexdigest()
        script_hash = hashlib.sha256((ROOT / "coordination/scripts/orchestrate.py").read_bytes()).hexdigest()
        doc = json.loads((ROOT / "coordination/evidence/orchestration/opt-in-diagnostics.json").read_text(encoding="utf-8"))
        self.assertEqual(doc["schema"], 1)
        self.assertEqual(doc["type"], "orchestration_summary")
        self.assertEqual(doc["orchestrator_version"], "1.1.0")
        self.assertEqual(doc["config_version"], 2)
        self.assertEqual(doc["input_freshness"]["config_sha256"], config_hash)
        self.assertEqual(doc["input_freshness"]["orchestrator_sha256"], script_hash)
        self.assertTrue(doc["scratch"]["run_dir_removed"])
        self.assertIn(doc["overall_status"], {"failure", "pass"})  # snapshot of opt-in diagnostics; not release claim
        results = {r["suite_id"]: r for r in doc["results"]}
        self.assertEqual(results["compatibility-tests"]["status"], "pass")
        self.assertEqual(results["verification-memory"]["status"], "pass")
        self.assertEqual(results["verification-sessions-recheck"]["status"], "pass")
        self.assertEqual(results["verification-recovery"]["status"], "pass")
        self.assertEqual(results["boot-milestone-current"]["status"], "failure")
        self.assertIn("historical", results["boot-artifacts"].get("scope", "historical")) if "boot-artifacts" in results else None
        if "boot-milestone-current" in results:
            self.assertIn("current_source_rebuild", results["boot-milestone-current"]["scope"])
        self.assertTrue((ROOT / "coordination/evidence/orchestration/opt-in-diagnostics.log").is_file())

    def test_cli_list_and_verify_boot(self) -> None:
        import contextlib
        import io

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = orch.main(["--root", str(ROOT), "list", "--json"])
        self.assertEqual(rc, 0)
        listing = json.loads(buf.getvalue())
        self.assertEqual(listing["type"], "orchestration_listing")
        self.assertTrue(listing["suites"])
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = orch.main(["--root", str(ROOT), "verify-boot", "--json"])
        self.assertEqual(rc, 0)
        payload = json.loads(buf.getvalue())
        self.assertEqual(payload["overall_status"], "pass")


if __name__ == "__main__":
    unittest.main()
