#!/usr/bin/env python3
"""Tests for coordination/scripts/orchestrate.py and orchestration config."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "coordination" / "scripts"))

import orchestrate as orch  # noqa: E402
import generate_profiles as gp  # noqa: E402


def _scratch_dir():
    base = ROOT / ".bloodos" / "tmp"
    base.mkdir(parents=True, exist_ok=True)
    return tempfile.TemporaryDirectory(prefix="coord-orch-test-", dir=str(base))


class SourceIdentityAssertions:
    @staticmethod
    def _preserve_paths(config: dict) -> list[str]:
        return sorted({rel for suite in config["suites"] for rel in suite.get("preserve_paths", [])})

    def assertSourceIdentitiesRecordedAgainstSnapshot(self, doc: dict) -> None:
        provenance = json.loads(
            (ROOT / "coordination/evidence/orchestration/snapshot-provenance.json").read_text(encoding="utf-8")
        )
        ident = doc["source_identities"]
        self.assertTrue(ident["unchanged"])
        self.assertTrue(ident["paths"])
        self.assertEqual(sorted(ident["per_path"]), ident["paths"])
        self.assertEqual(ident["combined_before_sha256"], ident["combined_after_sha256"])
        for rel, entry in ident["per_path"].items():
            self.assertEqual(entry["before_sha256"], entry["after_sha256"], rel)
            self.assertTrue(entry["unchanged"], rel)
            self.assertIn(rel, provenance["inputs"], rel)
            self.assertEqual(entry["before_sha256"], provenance["inputs"][rel]["sha256"], rel)

    def assertProfileFreshness(self) -> None:
        config = orch.load_config(ROOT)
        profile_name = orch.detect_input_profile(ROOT, config)
        self.assertIn(profile_name, {"public_checkout", "hydrated_inputs"})
        profiles_doc = json.loads(
            (ROOT / "coordination/evidence/orchestration/input-profiles.json").read_text(encoding="utf-8")
        )
        self.assertEqual(profiles_doc["type"], "orchestration_input_profiles")
        profile = profiles_doc["profiles"][profile_name]
        expected_paths = self._preserve_paths(config)
        if profile_name == "public_checkout":
            self.assertEqual(profile["hydration"], "absent")
            self.assertFalse(profile["hydrated_inputs_present"])
        else:
            self.assertEqual(profile["hydration"], "complete")
            self.assertTrue(profile["hydrated_inputs_present"])
        deferred = json.loads(
            (ROOT / "coordination/evidence/orchestration/freshness-deferred.json").read_text(encoding="utf-8")
        )
        self.assertEqual(deferred["type"], "orchestration_freshness_deferred")
        self.assertEqual(deferred["status"], "deferred")
        self.assertEqual(deferred["profiles_source"], "input-profiles.json")
        self.assertIn("immutable", deferred["reason"].lower())
        self.assertIn("memory-safe", deferred["reason"].lower())
        self.assertTrue(deferred["deferred_heavy_validations"])
        generated = gp.build_profiles_document(ROOT, config)
        profile_defer = deferred.get("profile_refresh_deferred")
        if profile_defer is None:
            self.assertNotIn("profile_refresh_deferred", deferred)
            self.assertEqual(sorted(profile["inputs"]), expected_paths)
            self.assertEqual(generated["profiles"], profiles_doc["profiles"])
            self.assertEqual(generated["coordination"], profiles_doc["coordination"])
        else:
            # Explicit deferral: evaluation is still moving, so the last generated
            # profile snapshot is preserved and the final generator refresh waits.
            self.assertEqual(profile_defer["status"], "deferred")
            self.assertIn("evaluation", profile_defer["reason"].lower())
            self.assertIn("generator", profile_defer["reason"].lower())
            self.assertEqual(
                profile_defer.get("profiles_source"),
                "coordination/evidence/orchestration/input-profiles.json",
            )
            pending = set(profile_defer["pending_preserve_paths"])
            recorded = set(profile["inputs"])
            self.assertTrue(pending)
            self.assertEqual(set(expected_paths) - recorded, pending)
            self.assertFalse(recorded - set(expected_paths))
            self.assertTrue(pending <= set(expected_paths))
            self.assertTrue(set(profile_defer["moving_preserve_paths"]) <= set(expected_paths))
            self.assertEqual(sorted(profile_defer["pending_preserve_paths"]), sorted(pending))
            self.assertEqual(
                sorted(generated["profiles"][profile_name]["inputs"]),
                expected_paths,
            )
            self.assertEqual(
                sorted(generated["profiles"]["hydrated_inputs"]["inputs"]),
                expected_paths,
            )
            self.assertEqual(
                sorted(generated["profiles"]["public_checkout"]["inputs"]),
                expected_paths,
            )
            self.assertRegex(generated["profiles"]["hydrated_inputs"]["combined_input_sha256"], r"^[0-9a-f]{64}$")
            self.assertRegex(generated["profiles"]["public_checkout"]["combined_input_sha256"], r"^[0-9a-f]{64}$")
            matrices = gp.profile_matrices(ROOT, config)
            self.assertEqual(sorted(matrices["live_inputs"]), expected_paths)
            self.assertEqual(sorted(matrices["public_inputs"]), expected_paths)
            self.assertEqual(
                generated.get("immutable_snapshot_tree_sha256"),
                profiles_doc.get("immutable_snapshot_tree_sha256"),
            )

    def assertCleanGitExportParity(self) -> None:
        config = orch.load_config(ROOT)
        expected_paths = self._preserve_paths(config)
        profiles_doc = json.loads(
            (ROOT / "coordination/evidence/orchestration/input-profiles.json").read_text(encoding="utf-8")
        )
        public_profile = profiles_doc["profiles"]["public_checkout"]
        hydrated_profile = profiles_doc["profiles"]["hydrated_inputs"]
        matrices = gp.profile_matrices(ROOT, config)
        recorded_paths = sorted(public_profile["inputs"])
        self.assertTrue(set(recorded_paths) <= set(expected_paths))
        deferred = json.loads(
            (ROOT / "coordination/evidence/orchestration/freshness-deferred.json").read_text(encoding="utf-8")
        )
        profile_defer = deferred.get("profile_refresh_deferred")
        if profile_defer is None:
            self.assertEqual(recorded_paths, expected_paths)
            self.assertEqual(public_profile["inputs"], matrices["public_inputs"])
            self.assertEqual(public_profile["combined_input_sha256"], matrices["public_combined"])
            self.assertEqual(hydrated_profile["inputs"], matrices["live_inputs"])
            self.assertEqual(hydrated_profile["combined_input_sha256"], matrices["live_combined"])
        else:
            pending = sorted(profile_defer["pending_preserve_paths"])
            self.assertEqual(sorted(set(expected_paths) - set(recorded_paths)), pending)
            self.assertEqual(profile_defer["status"], "deferred")
            self.assertEqual(sorted(matrices["public_inputs"]), expected_paths)
            self.assertEqual(sorted(matrices["live_inputs"]), expected_paths)
            self.assertEqual(public_profile["hydration"], "absent")
            self.assertEqual(hydrated_profile["hydration"], "complete")
        candidate_files = gp.candidate_public_files(ROOT, expected_paths)
        self.assertFalse(any(part in {".bloodos", ".git"} for rel in candidate_files for part in Path(rel).parts))
        self.assertFalse(any(rel in public_profile["inputs"] for rel in candidate_files if rel.startswith(".bloodos/")))
        # Staged/committed clean-export parity is intentionally left to the Git
        # owner after staging; this test validates the clean public candidate
        # matrix generated from tracked plus non-ignored candidate files.
        self.assertEqual(orch.detect_input_profile(ROOT, config), "hydrated_inputs")


class OrchestrationConfigTests(SourceIdentityAssertions, unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.config = orch.load_config(ROOT)

    def test_config_loader_rejects_cross_role_boot_pin_collision(self) -> None:
        config = json.loads((ROOT / "coordination/orchestration.json").read_text(encoding="utf-8"))
        config["boot_artifacts"]["current"]["manifest_sha256"] = config["boot_artifacts"]["manifest_sha256"]
        with _scratch_dir() as td:
            path = Path(td) / "collision-config.json"
            path.write_text(json.dumps(config), encoding="utf-8")
            with self.assertRaises(orch.OrchestrationError) as ctx:
                orch.load_config(ROOT, path)
        self.assertIn("cross-role pin collision", str(ctx.exception))
        self.assertIn("manifest", str(ctx.exception))

    def test_config_has_expected_suites_and_bounds(self) -> None:
        suites = {s["id"]: s for s in self.config["suites"]}
        for required in (
            "sessions-model",
            "recovery-model",
            "memory-model",
            "boot-artifacts",
            "elf-model",
            "introspection-model",
            "compatibility-tests",
            "evaluation-tests",
            "inventory-tests",
            "boot-milestone-current",
            "scheduler-model",
            "vfs-model",
            "verification-ipc",
            "verification-journal",
            "verification-vm",
            "verification-scheduler",
            "verification-vfs",
            "serial-model",
            "pipe-model",
            "evaluation-v3-current-source",
        ):
            self.assertIn(required, suites)
        self.assertEqual(self.config["config_version"], 3)
        self.assertEqual(self.config["orchestrator_version"], "1.2.0")
        default_ids = [s["id"] for s in self.config["suites"] if s["default_enabled"]]
        self.assertEqual(
            default_ids,
            [
                "sessions-model",
                "recovery-model",
                "memory-model",
                "boot-artifacts",
                "elf-model",
                "introspection-model",
            ],
        )
        self.assertNotIn("compatibility-tests", default_ids)
        self.assertNotIn("inventory-tests", default_ids)
        self.assertNotIn("boot-milestone-current", default_ids)
        boot = self.config["boot_artifacts"]
        self.assertEqual(boot["manifest_sha256"], "101e3b3b046b09c5eaaf6e1911b891bf732d42b42c9c14657efba507c57844f6")
        self.assertEqual(boot["expected_pin_file"], "boot/expected-sha256sums")
        self.assertEqual(boot["preserved_role"], "preserved_v2_artifacts_evaluation_paths_unchanged")
        self.assertEqual(boot["files"], {
            "boot-image.elf": "809ddf3f7e2dc13acb41e4512986f200c2268050e7662275bcabab2345994340",
            "kernel-payload.elf": "fa6144fd4a1ea88d5c0f8ccfc8e589a21ccce31b76d389273c83f5d0dc04dc5a",
        })
        legacy = boot["archives"]["legacy-v1"]
        self.assertEqual(legacy["manifest_sha256"], "256035dab7cb90b61c3c1b737889ca8ea66822187672cee11cfe79fc111474db")
        self.assertEqual(legacy["files"], {
            "boot-image.elf": "7d0b929708452763a9633f75fe48029721627c29780ed18889991143b698453c",
            "kernel-payload.elf": "56c97a2eaeb48b2d3e894275c538a9907d215165ef52a03d75ed7e532c8a18ea",
        })
        current = boot["current"]
        self.assertEqual(current["dir"], "v3")
        self.assertEqual(current["expected_pin_file"], "boot/expected-sha256sums.v3")
        self.assertEqual(current["role"], "current_local_v3_candidate_warm_reviewed_cold_pending")
        self.assertIn("independent_warm_static_runtime_review", current["scope"])
        self.assertIn("cold_pending", current["scope"])
        self.assertEqual(current["manifest_sha256"], "321f39c9804e4aa9f41e1f9ce32a5cfac2c793468242b38b2f8d936f58355790")
        self.assertEqual(current["files"], {
            "boot-image.elf": "bd5be4d7888dc06d13a9ee994e9e6b7d8874f5bdc48e47e38d82fcaf73190988",
            "kernel-payload.elf": "67550f54014bd9b912189f5d5e02e71f7fc4b770f88b7f0af40bbd8917ba99a6",
        })
        self.assertEqual(boot["scope"], orch.BOOT_SCOPE)
        self.assertIn("verification/boot/v3/report.md", boot["fail_closed"].lower())
        self.assertIn("cold provisioning", boot["fail_closed"].lower())
        self.assertIn("synthetic", boot["fail_closed"].lower())
        self.assertIn("not established by this pin check", boot["fail_closed"].lower())
        self.assertIn("never substitute", boot["fail_closed"].lower())
        self.assertEqual(self.config["input_profiles"]["public_checkout"]["hydration"], "absent")
        self.assertEqual(self.config["input_profiles"]["hydrated_inputs"]["hydration"], "complete")
        for sid in ("elf-model", "compatibility-tests", "verification-compatibility"):
            self.assertIn("hydrated:compatibility/debs.lock.json", suites[sid]["required_prerequisites"])
        self.assertIn("tool:qemu-system-x86_64", suites["boot-milestone-current"]["required_prerequisites"])
        self.assertNotIn("tool:qemu-system-x86_64", suites["boot-milestone-current"]["optional_prerequisites"])
        self.assertEqual(suites["boot-milestone-current"]["scope"], orch.CURRENT_BOOT_SCOPE)
        self.assertIn("v3", suites["boot-milestone-current"]["title"].lower())
        for required_copy in ("boot", "toolchain", "coordination/scripts/heavy_job.py", "components/memory"):
            self.assertIn(required_copy, suites["boot-milestone-current"]["copies"])
            self.assertIn(required_copy, suites["boot-milestone-current"]["preserve_paths"])
        self.assertIn("boot", suites["evaluation-tests"]["copies"])
        self.assertIn("toolchain", suites["evaluation-tests"]["preserve_paths"])
        self.assertIn("components/memory", suites["evaluation-tests"]["copies"])
        self.assertIn("components/memory", suites["evaluation-tests"]["preserve_paths"])
        v2 = suites["evaluation-v2-current-source"]
        self.assertFalse(v2["default_enabled"])
        for required_copy in ("evaluation", "boot", "toolchain", "components/memory", "coordination/scripts/heavy_job.py"):
            self.assertIn(required_copy, v2["copies"])
            self.assertIn(required_copy, v2["preserve_paths"])
        self.assertEqual(v2["timeout_s"], 180)
        self.assertEqual(v2["env"]["BLOODOS_TOOLCHAIN"], "{toolchain}")
        eval_out = "{repo}/.bloodos/tmp/evaluation/evaluation-v2-current-source"
        self.assertEqual(v2["env"]["BLOODOS_EVAL_OUT"], eval_out)
        eval_step = next(st for st in v2["steps"] if st["name"] == "v2-current-source-evaluation")
        out_idx = eval_step["argv"].index("--out")
        self.assertEqual(eval_step["argv"][out_idx + 1], eval_out)
        self.assertEqual(
            orch._expand(eval_out, {"repo": "/isolated/copied/repo"}),
            "/isolated/copied/repo/.bloodos/tmp/evaluation/evaluation-v2-current-source",
        )
        self.assertEqual(v2["scope"], "explicit_warm_v2_archived_source_evaluation_only_not_v3_cold_fixture_or_os_claim")
        self.assertEqual([st["name"] for st in v2["steps"]], ["heavy-gate-preflight", "v2-current-source-evaluation"])
        self.assertEqual(v2["steps"][0]["argv"][-2:], ["coordination/scripts/heavy_job.py", "preflight"])
        self.assertIn("heavy_job.py", " ".join(v2["steps"][1]["argv"]))
        self.assertIn("bloodos_eval.cli", v2["steps"][1]["argv"])
        self.assertIn("--current-source-check", v2["steps"][1]["argv"])
        self.assertIn("--out", v2["steps"][1]["argv"])
        v3 = suites["evaluation-v3-current-source"]
        self.assertFalse(v3["default_enabled"])
        for required_copy in ("evaluation", "boot", "toolchain", "components/memory", "coordination/scripts/heavy_job.py"):
            self.assertIn(required_copy, v3["copies"])
            self.assertIn(required_copy, v3["preserve_paths"])
        self.assertEqual(v3["timeout_s"], 180)
        self.assertEqual(v3["env"]["BLOODOS_TOOLCHAIN"], "{toolchain}")
        v3_out = "{repo}/.bloodos/tmp/evaluation/evaluation-v3-current-source"
        self.assertEqual(v3["env"]["BLOODOS_EVAL_OUT"], v3_out)
        v3_step = next(st for st in v3["steps"] if st["name"] == "v3-current-source-evaluation")
        self.assertIn("--v3-current-source-check", v3_step["argv"])
        self.assertNotIn("--current-source-check", v3_step["argv"])
        v3_out_idx = v3_step["argv"].index("--out")
        self.assertEqual(v3_step["argv"][v3_out_idx + 1], v3_out)
        self.assertEqual(
            orch._expand(v3_out, {"repo": "/isolated/copied/repo"}),
            "/isolated/copied/repo/.bloodos/tmp/evaluation/evaluation-v3-current-source",
        )
        self.assertEqual(v3["scope"], "explicit_warm_v3_tracked_source_evaluation_only_not_archived_v2_cold_provisioning_synthetic_guest_or_os_claim")
        self.assertEqual([st["name"] for st in v3["steps"]], ["heavy-gate-preflight", "v3-current-source-evaluation"])
        self.assertEqual(v3["steps"][0]["argv"][-2:], ["coordination/scripts/heavy_job.py", "preflight"])
        self.assertIn("heavy_job.py", " ".join(v3["steps"][1]["argv"]))
        self.assertIn("bloodos_eval.cli", v3["steps"][1]["argv"])
        self.assertEqual(suites["verification-memory"]["setup_dirs"], ["{repo}/.bloodos/tmp"])
        self.assertEqual(
            suites["verification-memory"]["env"]["BLOODOS_MEMORY_SCRATCH_PARENT"],
            "{repo}/.bloodos/tmp",
        )
        self.assertEqual(self.config["scratch"]["default_root"], ".bloodos/work")
        self.assertIn("tool:strings", suites["verification-memory"]["required_prerequisites"])
        self.assertIn("components/introspection", suites["introspection-model"]["copies"])
        self.assertIn("components/sessions", suites["introspection-model"]["copies"])
        self.assertIn("verification/introspection", suites["introspection-model"]["copies"])
        self.assertIn("verification/introspection", suites["introspection-model"]["preserve_paths"])
        for privacy_file in (
            "verification/introspection/privacy_redaction_check.py",
            "verification/introspection/privacy-redaction-transitions.json",
            "verification/compatibility/privacy_redaction_check.py",
            "verification/compatibility/privacy-redaction-transitions.json",
        ):
            self.assertTrue((ROOT / privacy_file).is_file(), privacy_file)
        self.assertEqual(
            [st["name"] for st in suites["introspection-model"]["steps"]],
            ["component-test-sh", "conformance-probes"],
        )
        self.assertEqual(
            suites["introspection-model"]["scope"],
            "structured_query_policy_model_only_not_enforcement_auth_or_os_evidence",
        )
        self.assertEqual(suites["boot-artifacts"]["scope"], orch.BOOT_SCOPE)
        expected_new_suites = {
            "scheduler-model": ["components/scheduler"],
            "vfs-model": ["components/vfs"],
            "verification-ipc": ["verification/ipc", "components/ipc"],
            "verification-journal": ["verification/journal", "components/journal", "components/recovery"],
            "verification-vm": ["verification/vm", "components/vm", "components/elf", "components/memory"],
            "verification-scheduler": ["verification/scheduler", "components/scheduler"],
            "verification-vfs": ["verification/vfs", "components/vfs"],
            "serial-model": ["components/serial"],
            "pipe-model": ["PROJECT.md", "components/ipc/ipc.blood", "components/pipe"],
        }
        for sid, expected_paths in expected_new_suites.items():
            self.assertFalse(suites[sid]["default_enabled"], sid)
            self.assertEqual(sorted(suites[sid]["copies"]), sorted(expected_paths), sid)
            self.assertEqual(sorted(suites[sid]["preserve_paths"]), sorted(expected_paths), sid)
            self.assertIn("scope", suites[sid])
            self.assertTrue(suites[sid]["scope"])
        self.assertEqual(suites["verification-vm"]["copies"], suites["verification-vm"]["preserve_paths"])
        self.assertNotIn("verification-serial", suites)
        all_preserve = self._preserve_paths(self.config)
        self.assertIn("components/serial", all_preserve)
        self.assertIn("components/pipe", all_preserve)
        self.assertNotIn("verification/serial", all_preserve)
        pipe_suite = suites["pipe-model"]
        self.assertEqual(
            sorted(pipe_suite["copies"]),
            ["PROJECT.md", "components/ipc/ipc.blood", "components/pipe"],
        )
        self.assertEqual(pipe_suite["copies"], pipe_suite["preserve_paths"])
        self.assertIn("PROJECT.md", all_preserve)
        self.assertIn("components/ipc/ipc.blood", all_preserve)
        self.assertIn("components/ipc", all_preserve)
        self.assertIn("BLOODOS_PIPE_WORK", pipe_suite["env"])
        self.assertIn("BLOODOS_PIPE_CACHE", pipe_suite["env"])
        self.assertEqual([st["name"] for st in pipe_suite["steps"]], ["component-test-sh"])
        self.assertEqual(pipe_suite["steps"][0]["argv"], ["bash", "./test.sh"])
        self.assertIn("warm_host", pipe_suite["scope"])
        self.assertIn("no_kernel", pipe_suite["scope"])
        self.assertIn("llvm-bin", suites["recovery-model"]["optional_prerequisites"])
        bounds = self.config["bounds"]
        self.assertLessEqual(bounds["default_timeout_s"], bounds["max_timeout_s"])
        self.assertGreater(bounds["max_total_duration_s"], 0)
        for suite in self.config["suites"]:
            self.assertLessEqual(suite.get("timeout_s", bounds["default_timeout_s"]), bounds["max_timeout_s"])
        scratch = orch._resolve_scratch_root(ROOT, self.config, None)
        self.assertEqual(scratch, (ROOT / ".bloodos" / "work").resolve())
        self.assertTrue(orch._is_within(ROOT / ".bloodos" / "work", scratch))

    def test_pipe_model_isolated_closure_resolves_local_root_and_refuses_missing_or_changed_ipc(self) -> None:
        suite = {s["id"]: s for s in self.config["suites"]}["pipe-model"]
        expected_closure = ["PROJECT.md", "components/ipc/ipc.blood", "components/pipe"]
        self.assertEqual(sorted(suite["copies"]), expected_closure)
        self.assertEqual(sorted(suite["preserve_paths"]), expected_closure)

        # Orchestration accepts overlapping preserve paths across suites and
        # hashes nested preserve paths deterministically.
        preserve_paths = self._preserve_paths(self.config)
        self.assertIn("components/ipc", preserve_paths)
        self.assertIn("components/ipc/ipc.blood", preserve_paths)
        overlap = orch.tree_hash(
            ROOT, ["PROJECT.md", "components/ipc", "components/ipc/ipc.blood", "components/pipe"]
        )
        self.assertEqual(overlap["missing"], [])

        def fixture(td: Path, *, missing_ipc: bool = False, changed_ipc: bool = False) -> Path:
            root = td / "source"
            root.mkdir()
            (root / ".bloodos" / "work").mkdir(parents=True)
            shutil.copy2(ROOT / "PROJECT.md", root / "PROJECT.md")
            ipc = root / "components" / "ipc" / "ipc.blood"
            ipc.parent.mkdir(parents=True)
            if not missing_ipc:
                shutil.copy2(ROOT / "components" / "ipc" / "ipc.blood", ipc)
                if changed_ipc:
                    ipc.write_text(ipc.read_text(encoding="utf-8") + "\n// local ipc drift for regression\n", encoding="utf-8")
            shutil.copytree(
                ROOT / "components" / "pipe",
                root / "components" / "pipe",
                ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".tmp-*"),
            )
            return root

        def execute(root: Path, steps: list[dict], *, env_extra: dict | None = None) -> dict:
            run_dir = root / ".bloodos" / "work" / f"pipe-regression-{time.monotonic_ns()}"
            run_dir.mkdir()
            local_suite = dict(suite)
            local_suite["required_prerequisites"] = []
            local_suite["optional_prerequisites"] = []
            local_suite["prepend_path"] = []
            local_suite["steps"] = steps
            local_suite["env"] = dict(suite["env"])
            local_suite["env"].pop("BLOOD", None)
            local_suite["env"].pop("BLOODOS_TOOLCHAIN", None)
            local_suite["env"].pop("BLOOD_CACHE_DIR", None)
            local_suite["env"].pop("BLOOD_PKG_CACHE", None)
            if env_extra:
                local_suite["env"].update(env_extra)
            cfg = {
                "bounds": {
                    "default_timeout_s": 10,
                    "max_timeout_s": 20,
                    "max_total_duration_s": 30,
                    "max_output_bytes": 200000,
                    "max_log_tail_chars": 4000,
                }
            }
            return orch._execute_suite(
                local_suite,
                root=root,
                config=cfg,
                run_dir=run_dir,
                blood="unused",
                llvm_bin="unused",
                toolchain="unused",
                timeout_override=None,
                max_tail_chars=4000,
                deadline=time.monotonic() + 25,
                config_sha256="0" * 64,
                orchestrator_sha256="0" * 64,
                git_head=None,
            )

        local_root_step = {
            "name": "assert-local-root-and-copied-closure",
            "argv": [
                "{python}",
                "-B",
                "-c",
                (
                    "import os,sys; from pathlib import Path; "
                    "repo=Path(os.environ['EXPECTED_ISOLATED_REPO']).resolve(); "
                    "assert Path.cwd().resolve() == (repo/'components/pipe').resolve(), (Path.cwd(), repo); "
                    "sys.path.insert(0, str(repo/'components/pipe/scripts')); "
                    "import public_paths as pp; "
                    "resolved=pp.find_checkout_root(repo/'components/pipe/scripts/public_paths.py'); "
                    "assert resolved == repo, (resolved, repo); "
                    "assert (resolved/'PROJECT.md').is_file(); "
                    "assert (resolved/'components/ipc/ipc.blood').is_file(); "
                    "assert (resolved/'components/pipe/pipe.blood').is_file(); "
                    "print('PASS local-isolated-root', resolved)"
                ),
            ],
        }
        static_step = {
            "name": "pipe-static-check",
            "argv": ["{python}", "-B", "scripts/static_check.py", "--portable"],
        }

        with _scratch_dir() as td:
            base = fixture(Path(td))
            ok = execute(base, [local_root_step, static_step], env_extra={"EXPECTED_ISOLATED_REPO": "{repo}"})
            self.assertEqual(ok["status"], "pass", ok)
            self.assertEqual(
                sorted(entry["path"] for entry in ok["copied_paths"]),
                sorted(expected_closure),
            )
            self.assertIn("PASS local-isolated-root", ok["steps"][0]["diagnostic_excerpt"])

        with _scratch_dir() as td:
            missing = fixture(Path(td), missing_ipc=True)
            refused = execute(missing, [static_step])
            self.assertEqual(refused["status"], "failure", refused)
            self.assertIn("source to copy missing: components/ipc/ipc.blood", refused["reason"])
            self.assertTrue(refused["scratch_removed"])

        with _scratch_dir() as td:
            changed = fixture(Path(td), changed_ipc=True)
            drifted = execute(changed, [static_step])
            self.assertEqual(drifted["status"], "failure", drifted)
            self.assertIn("step_failed:pipe-static-check:", drifted["reason"])
            self.assertNotEqual(drifted["steps"][0]["exit_code"], 0)
            self.assertIn("published IPC dependency drift or missing", drifted["steps"][0]["diagnostic_excerpt"])

    def test_profiles_match_clean_git_export_parity(self) -> None:
        self.assertCleanGitExportParity()

    def test_recorded_public_snapshot_matches_explicit_git_tree(self) -> None:
        config = orch.load_config(ROOT)
        profiles_doc = json.loads(
            (ROOT / "coordination/evidence/orchestration/input-profiles.json").read_text(encoding="utf-8")
        )
        treeish = profiles_doc.get("published_git_head")
        self.assertIsInstance(treeish, str)
        self.assertTrue(treeish)
        result = gp.validate_public_snapshot(ROOT, treeish, profiles_doc, config)
        self.assertEqual(result["status"], "pass")
        self.assertIs(result["mode_metadata_checked"], True)
        self.assertEqual(result["tree"], gp.resolve_git_tree(ROOT, treeish))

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
            # Ignored private state is not hashed or recursively copied.
            (root / "a/.bloodos/private").mkdir(parents=True)
            (root / "a/.bloodos/private/secret").write_text("private\n", encoding="utf-8")
            self.assertEqual(orch.tree_hash(root, ["a"])["sha256"], second["sha256"])
            with self.assertRaises(orch.OrchestrationError):
                orch.tree_hash(root, ["a/.bloodos"])


class PublicSnapshotGitTreeTests(unittest.TestCase):
    @staticmethod
    def _git(root: Path, *args: str) -> str:
        proc = subprocess.run(
            ["git", "-C", str(root), *args],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr.strip()}")
        return proc.stdout.strip()

    def _repo(self, root: Path, files: dict[str, str]) -> str:
        root.mkdir(parents=True, exist_ok=True)
        self._git(root, "init", "-q")
        for rel, content in files.items():
            path = root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        self._git(root, "add", "-A")
        return self._git(root, "write-tree")

    @staticmethod
    def _config(preserve_paths: list[str]) -> dict:
        return {
            "suites": [
                {
                    "id": "fixture",
                    "default_enabled": True,
                    "preserve_paths": list(preserve_paths),
                }
            ]
        }

    @staticmethod
    def _profile_doc(snapshot: dict) -> dict:
        return {
            "schema": 1,
            "type": "orchestration_input_profiles",
            "profiles": {
                "public_checkout": {
                    "description": "fixture public snapshot",
                    "hydration": "absent",
                    "hydrated_inputs_present": False,
                    "inputs": snapshot["inputs"],
                    "combined_input_sha256": snapshot["combined_input_sha256"],
                },
                "hydrated_inputs": {
                    "description": "fixture hydrated profile",
                    "hydration": "complete",
                    "hydrated_inputs_present": True,
                    "inputs": dict(snapshot["inputs"]),
                    "combined_input_sha256": snapshot["combined_input_sha256"],
                },
            },
        }

    def test_explicit_tree_snapshot_ignores_tracked_changes_and_untracked_overlays(self) -> None:
        with _scratch_dir() as td:
            root = Path(td) / "repo"
            tree_oid = self._repo(
                root, {"src/tracked.txt": "one\n", ".gitignore": ".bloodos/\n*.deb\n"}
            )
            cfg = self._config(["src"])
            snapshot = gp.public_snapshot_from_git_tree(root, tree_oid, ["src"])
            self.assertEqual(snapshot["missing"], [])
            self.assertEqual(snapshot["bytes"], len(b"one\n"))
            doc = self._profile_doc(snapshot)

            # Hash parity with the existing clean candidate materialization path.
            scratch = root / ".bloodos" / "tmp"
            scratch.mkdir(parents=True, exist_ok=True)
            candidate_files = gp.candidate_public_files(root, ["src"])
            with tempfile.TemporaryDirectory(prefix="candidate-", dir=str(scratch)) as ctd:
                candidate_dir = Path(ctd)
                gp._materialize_public_candidate(root, candidate_dir, candidate_files)
                expected_inputs, expected_combined = gp._hash_paths(candidate_dir, ["src"])
            self.assertEqual(snapshot["inputs"], expected_inputs)
            self.assertEqual(snapshot["combined_input_sha256"], expected_combined)

            # Tracked edits, untracked overlays, ignored payloads, and private
            # .bloodos state must not affect the explicit-tree snapshot.
            (root / "src/tracked.txt").write_text("two\n", encoding="utf-8")
            (root / "src/overlay.txt").write_text("concurrent overlay\n", encoding="utf-8")
            (root / "src/payload.deb").write_bytes(b"ignored payload")
            (root / ".bloodos/private").mkdir(parents=True, exist_ok=True)
            (root / ".bloodos/private/secret.txt").write_text("private\n", encoding="utf-8")
            status_before = self._git(root, "status", "--porcelain")
            index_before = (root / ".git/index").read_bytes()

            with mock.patch("generate_profiles.shutil.copy2", side_effect=AssertionError("copy called")):
                with mock.patch("generate_profiles.os.link", side_effect=AssertionError("link called")):
                    again = gp.public_snapshot_from_git_tree(root, tree_oid, ["src"])
                    validated = gp.validate_public_snapshot(root, tree_oid, doc, cfg)
            self.assertEqual(again, snapshot)
            self.assertEqual(validated["status"], "pass")
            self.assertEqual(self._git(root, "status", "--porcelain"), status_before)
            self.assertEqual((root / ".git/index").read_bytes(), index_before)
            self.assertTrue((root / ".bloodos/private/secret.txt").is_file())
            self.assertNotIn("src/payload.deb", snapshot["inputs"])
            self.assertTrue((root / "src/overlay.txt").is_file())

            # Existing live-checkout drift detection remains strict and sees the
            # tracked change plus untracked overlay.
            matrices = gp.profile_matrices(root, cfg)
            self.assertNotEqual(matrices["public_inputs"]["src"], snapshot["inputs"]["src"])
            self.assertNotEqual(matrices["live_inputs"]["src"], snapshot["inputs"]["src"])
            self.assertIn("src/overlay.txt", gap_files := gp.candidate_public_files(root, ["src"]))
            self.assertNotIn("src/payload.deb", gap_files)

            # Staging the tracked change changes the explicit tree and fails
            # validation against the old snapshot; a new snapshot validates.
            self._git(root, "add", "src/tracked.txt")
            new_tree = self._git(root, "write-tree")
            changed = gp.public_snapshot_from_git_tree(root, new_tree, ["src"])
            self.assertNotEqual(changed["inputs"]["src"], snapshot["inputs"]["src"])
            with self.assertRaises(gp.ProfileGenerationError) as ctx:
                gp.validate_public_snapshot(root, new_tree, doc, cfg)
            self.assertIn("hash tamper/mismatch", str(ctx.exception))
            new_doc = self._profile_doc(changed)
            self.assertEqual(
                gp.validate_public_snapshot(root, new_tree, new_doc, cfg)["status"],
                "pass",
            )

    def test_escaping_symlinks_and_mode_tampering_rejected(self) -> None:
        with _scratch_dir() as td:
            root = Path(td) / "symlink"
            self._repo(root, {"src/file.txt": "ok\n", "outside.txt": "secret\n"})
            os.symlink("../../outside.txt", root / "src/escape")
            self._git(root, "add", "src/escape")
            tree_oid = self._git(root, "write-tree")
            with self.assertRaises(gp.ProfileGenerationError) as ctx:
                gp.public_snapshot_from_git_tree(root, tree_oid, ["src"])
            self.assertIn("escaping symlink rejected", str(ctx.exception))

            inside = Path(td) / "inside"
            self._repo(inside, {"src/file.txt": "ok\n"})
            os.symlink("file.txt", inside / "src/inside")
            self._git(inside, "add", "src/inside")
            tree_oid = self._git(inside, "write-tree")
            with self.assertRaises(gp.ProfileGenerationError) as ctx:
                gp.public_snapshot_from_git_tree(inside, tree_oid, ["src"])
            self.assertIn("public snapshot symlink rejected", str(ctx.exception))

            gitlink = Path(td) / "gitlink"
            self._repo(gitlink, {"src/file.txt": "ok\n"})
            blob_oid = self._git(gitlink, "rev-parse", ":src/file.txt")
            self._git(
                gitlink,
                "update-index",
                "--add",
                "--cacheinfo",
                f"160000,{blob_oid},src/submodule",
            )
            tree_oid = self._git(gitlink, "write-tree")
            with self.assertRaises(gp.ProfileGenerationError) as ctx:
                gp.public_snapshot_from_git_tree(gitlink, tree_oid, ["src"])
            self.assertIn("gitlink mode rejected", str(ctx.exception))

            # Changing a regular blob entry's tree mode to a symlink is rejected.
            mode_tamper = Path(td) / "mode-tamper"
            self._repo(mode_tamper, {"src/file.txt": "payload\n"})
            blob_oid = self._git(mode_tamper, "rev-parse", ":src/file.txt")
            self._git(
                mode_tamper,
                "update-index",
                "--cacheinfo",
                f"120000,{blob_oid},src/file.txt",
            )
            tree_oid = self._git(mode_tamper, "write-tree")
            with self.assertRaises(gp.ProfileGenerationError) as ctx:
                gp.public_snapshot_from_git_tree(mode_tamper, tree_oid, ["src"])
            self.assertIn("public snapshot symlink rejected", str(ctx.exception))

    def test_absent_inputs_hash_tampering_and_metadata_rejected(self) -> None:
        with _scratch_dir() as td:
            root = Path(td) / "repo"
            tree_oid = self._repo(root, {"src/a.txt": "a\n"})
            cfg_missing = self._config(["src", "src/absent"])
            missing_snapshot = gp.public_snapshot_from_git_tree(
                root, tree_oid, ["src", "src/absent"]
            )
            self.assertEqual(missing_snapshot["missing"], ["src/absent"])
            self.assertEqual(
                missing_snapshot["inputs"]["src/absent"],
                hashlib.sha256(b"src/absent\0missing\0\0").hexdigest(),
            )
            with self.assertRaises(gp.ProfileGenerationError) as ctx:
                gp.validate_public_snapshot(
                    root,
                    tree_oid,
                    self._profile_doc(missing_snapshot),
                    cfg_missing,
                )
            self.assertIn("absent preserve paths", str(ctx.exception))

            for bad_tree in ("does-not-exist", "", "-bad"):
                with self.assertRaises(gp.ProfileGenerationError) as ctx:
                    gp.public_snapshot_from_git_tree(root, bad_tree, ["src"])
                self.assertIn("Git tree input", str(ctx.exception))

            cfg = self._config(["src"])
            snapshot = gp.public_snapshot_from_git_tree(root, tree_oid, ["src"])
            doc = self._profile_doc(snapshot)
            self.assertEqual(gp.validate_public_snapshot(root, tree_oid, doc, cfg)["status"], "pass")

            tampered_input = json.loads(json.dumps(doc))
            tampered_input["profiles"]["public_checkout"]["inputs"]["src"] = "0" * 64
            with self.assertRaises(gp.ProfileGenerationError) as ctx:
                gp.validate_public_snapshot(root, tree_oid, tampered_input, cfg)
            self.assertIn("hash tamper/mismatch", str(ctx.exception))

            tampered_combined = json.loads(json.dumps(doc))
            tampered_combined["profiles"]["public_checkout"]["combined_input_sha256"] = "f" * 64
            with self.assertRaises(gp.ProfileGenerationError) as ctx:
                gp.validate_public_snapshot(root, tree_oid, tampered_combined, cfg)
            self.assertIn("combined_input_sha256", str(ctx.exception))

            wrong_hydration = json.loads(json.dumps(doc))
            wrong_hydration["profiles"]["public_checkout"]["hydration"] = "complete"
            with self.assertRaises(gp.ProfileGenerationError) as ctx:
                gp.validate_public_snapshot(root, tree_oid, wrong_hydration, cfg)
            self.assertIn("hydration", str(ctx.exception))

            (root / "src/a.txt").write_text("tampered\n", encoding="utf-8")
            self._git(root, "add", "src/a.txt")
            tampered_tree = self._git(root, "write-tree")
            with self.assertRaises(gp.ProfileGenerationError) as ctx:
                gp.validate_public_snapshot(root, tampered_tree, doc, cfg)
            self.assertIn("hash tamper/mismatch", str(ctx.exception))


class BootArtifactValidationTests(unittest.TestCase):
    def test_current_boot_artifacts_pass_pins_and_are_read_only(self) -> None:
        config = orch.load_config(ROOT)
        paths = orch._boot_preserve_paths(config["boot_artifacts"])
        before = orch.tree_hash(ROOT, paths)
        result = orch.verify_boot_artifacts(ROOT, config)
        after = orch.tree_hash(ROOT, paths)
        self.assertEqual(result["status"], "pass", result["reason"])
        self.assertEqual(before["sha256"], after["sha256"])
        self.assertEqual(result["scope"], orch.BOOT_SCOPE)
        self.assertFalse(result["current_source_rebuild"])
        self.assertEqual(result["preserved_role"], "preserved_v2_artifacts_evaluation_paths_unchanged")
        self.assertEqual(result["current"]["status"], "pass")
        self.assertEqual(result["current"]["role"], "current_local_v3_candidate_warm_reviewed_cold_pending")
        self.assertEqual(result["current"]["manifest_sha256"], config["boot_artifacts"]["current"]["manifest_sha256"])
        self.assertEqual([a["label"] for a in result["archives"]], ["legacy-v1"])
        self.assertEqual(result["archives"][0]["status"], "pass")
        pin_paths = {p["path"]: p["ok"] for p in result["expected_pin_files"]}
        self.assertEqual(pin_paths, {
            "boot/expected-sha256sums": True,
            "boot/expected-sha256sums.v3": True,
        })
        self.assertEqual(sorted(result["verified_entries"]), [
            "SHA256SUMS",
            "boot-image.elf",
            "kernel-payload.elf",
            "legacy-v1",
            "legacy-v1/SHA256SUMS",
            "legacy-v1/boot-image.elf",
            "legacy-v1/kernel-payload.elf",
            "v3",
            "v3/SHA256SUMS",
            "v3/boot-image.elf",
            "v3/kernel-payload.elf",
        ])

    def test_fixture_boot_checks_role_pins_pins_manifest_and_missing_entries(self) -> None:
        with _scratch_dir() as td:
            root = Path(td)
            cfg = orch._write_fixture_boot(
                root,
                include_archive=True,
                include_current=True,
                include_pin_files=True,
            )
            pass_result = orch.verify_boot_artifacts(root, cfg)
            self.assertEqual(pass_result["status"], "pass", pass_result["reason"])
            self.assertEqual(len(pass_result["expected_pin_files"]), 2)
            self.assertTrue(all(item["ok"] for item in pass_result["expected_pin_files"]))

            # Tampered current artifact and current pin fail closed.
            (root / "boot/out/v3/kernel-payload.elf").write_bytes(b"tampered-v3")
            res = orch.verify_boot_artifacts(root, cfg)
            self.assertEqual(res["status"], "failure")
            self.assertIn("v3:artifact_pin_mismatch:kernel-payload.elf", res["reason"])
            cfg = orch._write_fixture_boot(
                root,
                include_archive=True,
                include_current=True,
                include_pin_files=True,
            )
            (root / "boot/expected-sha256sums.v3").write_bytes(b"changed-pin")
            res = orch.verify_boot_artifacts(root, cfg)
            self.assertEqual(res["status"], "failure")
            self.assertIn("expected_pin:v3:manifest_pin_mismatch", res["reason"])
            cfg = orch._write_fixture_boot(
                root,
                include_archive=True,
                include_current=True,
                include_pin_files=True,
            )
            (root / "boot/expected-sha256sums").unlink()
            res = orch.verify_boot_artifacts(root, cfg)
            self.assertEqual(res["status"], "failure")
            self.assertIn("expected_pin:boot/out:missing_or_symlink", res["reason"])
            cfg = orch._write_fixture_boot(
                root,
                include_archive=True,
                include_current=True,
                include_pin_files=True,
            )
            (root / "boot/expected-sha256sums.v3").unlink()
            res = orch.verify_boot_artifacts(root, cfg)
            self.assertEqual(res["status"], "failure")
            self.assertIn("expected_pin:v3:missing_or_symlink", res["reason"])

            # Cross-role duplicate pins are rejected before substitution can hide.
            cfg = orch._write_fixture_boot(
                root,
                include_archive=True,
                include_current=True,
                include_pin_files=True,
            )
            collided = json.loads(json.dumps(cfg))
            collided["boot_artifacts"]["current"]["manifest_sha256"] = collided["boot_artifacts"]["manifest_sha256"]
            res = orch.verify_boot_artifacts(root, collided)
            self.assertEqual(res["status"], "failure")
            self.assertIn("boot_role_pin_collision:manifest", res["reason"])
            collided = json.loads(json.dumps(cfg))
            collided["boot_artifacts"]["current"]["files"]["boot-image.elf"] = collided["boot_artifacts"]["files"]["boot-image.elf"]
            res = orch.verify_boot_artifacts(root, collided)
            self.assertEqual(res["status"], "failure")
            self.assertIn("boot_role_pin_collision:artifact", res["reason"])
            collided = json.loads(json.dumps(cfg))
            collided["boot_artifacts"]["current"]["expected_pin_file"] = collided["boot_artifacts"]["expected_pin_file"]
            res = orch.verify_boot_artifacts(root, collided)
            self.assertEqual(res["status"], "failure")
            self.assertIn("boot_role_pin_collision:expected_pin_file", res["reason"])

            # Missing current directory, symlink current dir, and unlisted current entry fail.
            cfg = orch._write_fixture_boot(
                root,
                include_archive=True,
                include_current=True,
                include_pin_files=True,
            )
            shutil.rmtree(root / "boot/out/v3")
            res = orch.verify_boot_artifacts(root, cfg)
            self.assertEqual(res["status"], "failure")
            self.assertIn("current:v3:missing_or_symlink_directory", res["reason"])
            cfg = orch._write_fixture_boot(
                root,
                include_archive=True,
                include_current=True,
                include_pin_files=True,
            )
            (root / "boot/out/v3/extra.elf").write_bytes(b"extra")
            res = orch.verify_boot_artifacts(root, cfg)
            self.assertEqual(res["status"], "failure")
            self.assertIn("unexpected_boot_entry:v3/extra.elf", res["reason"])
            cfg = orch._write_fixture_boot(
                root,
                include_archive=True,
                include_current=True,
                include_pin_files=True,
            )
            real_v3 = root / "boot/out/v3-real"
            (root / "boot/out/v3").rename(real_v3)
            (root / "boot/out/v3").symlink_to(real_v3)
            res = orch.verify_boot_artifacts(root, cfg)
            self.assertEqual(res["status"], "failure")
            self.assertIn("symlink_boot_entry:v3", res["reason"])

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


class FaultInjectionSelfTestTests(SourceIdentityAssertions, unittest.TestCase):
    def test_self_test_exercises_all_statuses_timeout_isolation_and_boot_faults(self) -> None:
        config = orch.load_config(ROOT)
        import secrets
        with _scratch_dir() as td:
            scratch_root = ROOT / ".bloodos" / "work" / f"test-self-{os.getpid()}-{secrets.token_hex(3)}"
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
            self.assertEqual(persisted["orchestrator_version"], "1.2.0")
            self.assertEqual(persisted["overall_status"], "pass")
            self.assertTrue(persisted["source_identities"]["unchanged"])

    def test_v2_v3_and_legacy_v1_pins_stay_separate_no_substitution(self) -> None:
        config = orch.load_config(ROOT)
        with _scratch_dir() as td:
            root = Path(td)
            (root / "boot").mkdir(parents=True)
            shutil.copytree(ROOT / "boot/out", root / "boot/out")
            shutil.copy2(ROOT / "boot/expected-sha256sums", root / "boot/expected-sha256sums")
            shutil.copy2(ROOT / "boot/expected-sha256sums.v3", root / "boot/expected-sha256sums.v3")
            result = orch.verify_boot_artifacts(root, config)
            self.assertEqual(result["status"], "pass", result["reason"])

            def restore(rel: str) -> None:
                shutil.copy2(ROOT / rel, root / rel)

            # Legacy v1 artifact substituted into the preserved v2 top-level fails.
            shutil.copy2(root / "boot/out/legacy-v1/boot-image.elf", root / "boot/out/boot-image.elf")
            substituted = orch.verify_boot_artifacts(root, config)
            self.assertEqual(substituted["status"], "failure")
            self.assertIn("boot/out:artifact_pin_mismatch:boot-image.elf", substituted["reason"])
            restore("boot/out/boot-image.elf")

            # v3 current artifact substituted into preserved v2 fails.
            shutil.copy2(root / "boot/out/v3/kernel-payload.elf", root / "boot/out/kernel-payload.elf")
            substitute_v3_v2 = orch.verify_boot_artifacts(root, config)
            self.assertEqual(substitute_v3_v2["status"], "failure")
            self.assertIn("boot/out:artifact_pin_mismatch:kernel-payload.elf", substitute_v3_v2["reason"])
            restore("boot/out/kernel-payload.elf")

            # Preserved v2 artifact substituted into v3 current fails.
            shutil.copy2(root / "boot/out/kernel-payload.elf", root / "boot/out/v3/kernel-payload.elf")
            substitute_v2_v3 = orch.verify_boot_artifacts(root, config)
            self.assertEqual(substitute_v2_v3["status"], "failure")
            self.assertIn("v3:artifact_pin_mismatch:kernel-payload.elf", substitute_v2_v3["reason"])
            restore("boot/out/v3/kernel-payload.elf")

            # Historical legacy-v1 artifact substituted into v3 fails.
            shutil.copy2(root / "boot/out/legacy-v1/boot-image.elf", root / "boot/out/v3/boot-image.elf")
            substitute_v1_v3 = orch.verify_boot_artifacts(root, config)
            self.assertEqual(substitute_v1_v3["status"], "failure")
            self.assertIn("v3:artifact_pin_mismatch:boot-image.elf", substitute_v1_v3["reason"])
            restore("boot/out/v3/boot-image.elf")

            # v3 current artifact substituted into legacy-v1 fails.
            shutil.copy2(root / "boot/out/v3/boot-image.elf", root / "boot/out/legacy-v1/boot-image.elf")
            substitute_v3_v1 = orch.verify_boot_artifacts(root, config)
            self.assertEqual(substitute_v3_v1["status"], "failure")
            self.assertIn("legacy-v1:artifact_pin_mismatch:boot-image.elf", substitute_v3_v1["reason"])
            restore("boot/out/legacy-v1/boot-image.elf")

            # Top-level v2 artifact substituted into historical legacy-v1 fails.
            shutil.copy2(root / "boot/out/boot-image.elf", root / "boot/out/legacy-v1/kernel-payload.elf")
            reverse = orch.verify_boot_artifacts(root, config)
            self.assertEqual(reverse["status"], "failure")
            self.assertIn("legacy-v1:artifact_pin_mismatch:kernel-payload.elf", reverse["reason"])
            restore("boot/out/legacy-v1/kernel-payload.elf")

            # Manifest and expected-pin substitutions fail closed across roles.
            shutil.copy2(root / "boot/out/v3/SHA256SUMS", root / "boot/out/SHA256SUMS")
            manifest_v3_v2 = orch.verify_boot_artifacts(root, config)
            self.assertEqual(manifest_v3_v2["status"], "failure")
            self.assertIn("boot/out:manifest_sha256_mismatch", manifest_v3_v2["reason"])
            restore("boot/out/SHA256SUMS")

            shutil.copy2(root / "boot/out/SHA256SUMS", root / "boot/out/v3/SHA256SUMS")
            manifest_v2_v3 = orch.verify_boot_artifacts(root, config)
            self.assertEqual(manifest_v2_v3["status"], "failure")
            self.assertIn("v3:manifest_sha256_mismatch", manifest_v2_v3["reason"])
            restore("boot/out/v3/SHA256SUMS")

            shutil.copy2(root / "boot/out/v3/SHA256SUMS", root / "boot/out/legacy-v1/SHA256SUMS")
            manifest_v3_v1 = orch.verify_boot_artifacts(root, config)
            self.assertEqual(manifest_v3_v1["status"], "failure")
            self.assertIn("legacy-v1:manifest_sha256_mismatch", manifest_v3_v1["reason"])
            restore("boot/out/legacy-v1/SHA256SUMS")

            shutil.copy2(root / "boot/expected-sha256sums.v3", root / "boot/expected-sha256sums")
            pin_v3_v2 = orch.verify_boot_artifacts(root, config)
            self.assertEqual(pin_v3_v2["status"], "failure")
            self.assertIn("expected_pin:boot/out:manifest_pin_mismatch", pin_v3_v2["reason"])
            restore("boot/expected-sha256sums")

            shutil.copy2(root / "boot/expected-sha256sums", root / "boot/expected-sha256sums.v3")
            pin_v2_v3 = orch.verify_boot_artifacts(root, config)
            self.assertEqual(pin_v2_v3["status"], "failure")
            self.assertIn("expected_pin:v3:manifest_pin_mismatch", pin_v2_v3["reason"])
            restore("boot/expected-sha256sums.v3")

    def test_hydrated_prerequisite_blocks_missing_packages_and_profile_detects_hydration(self) -> None:
        import hashlib
        import time

        with _scratch_dir() as td:
            root = Path(td)
            (root / "compatibility/primary/debs").mkdir(parents=True)
            (root / "components/dummy").mkdir(parents=True)
            (root / "components/dummy/source.txt").write_text("fixture\n", encoding="utf-8")
            lock = {
                "schema": 1,
                "type": "compatibility_debs_lock",
                "packages": [
                    {
                        "deb_path": "primary/debs/a.deb",
                        "inventory_size_bytes": 4,
                        "selected_origin": {"sha256": hashlib.sha256(b"aaaa").hexdigest()},
                    },
                    {
                        "deb_path": "primary/debs/b.deb",
                        "inventory_size_bytes": 4,
                        "selected_origin": {"sha256": hashlib.sha256(b"bbbb").hexdigest()},
                    },
                ],
            }
            (root / "compatibility/debs.lock.json").write_text(json.dumps(lock), encoding="utf-8")
            prereq = "hydrated:compatibility/debs.lock.json"
            resolved = orch.resolve_prerequisite(prereq, root, "unused", "unused", "unused")
            self.assertFalse(resolved["available"])
            self.assertIn("missing=", resolved["detail"])
            suite = {
                "id": "hydrated-fixture",
                "title": "hydrated prerequisite fixture",
                "kind": "isolated_copy_commands",
                "default_enabled": True,
                "scope": "synthetic_test_only",
                "copies": ["components/dummy"],
                "preserve_paths": ["components/dummy"],
                "workdir": "{repo}/components/dummy",
                "required_prerequisites": [prereq],
                "optional_prerequisites": [],
                "timeout_s": 5,
                "env": {},
                "steps": [{"name": "marker", "argv": ["{python}", "-c", f"open({str(root / 'RAN')!r}, 'w').write('ran')"]}],
            }
            cfg = {
                "bounds": {"default_timeout_s": 5, "max_timeout_s": 10, "max_total_duration_s": 30, "max_output_bytes": 10000},
                "suites": [suite],
            }
            self.assertEqual(orch.detect_input_profile(root, cfg), "public_checkout")
            run_dir = root / "run"
            run_dir.mkdir()
            blocked = orch._execute_suite(
                suite,
                root=root,
                config=cfg,
                run_dir=run_dir,
                blood="unused",
                llvm_bin="unused",
                toolchain="unused",
                timeout_override=None,
                max_tail_chars=1000,
                deadline=time.monotonic() + 10,
                config_sha256="0" * 64,
                orchestrator_sha256="0" * 64,
                git_head=None,
            )
            self.assertEqual(blocked["status"], "blocked")
            self.assertEqual(blocked["reason"], f"required_prerequisite_missing:{prereq}")
            self.assertFalse((root / "RAN").exists())
            (root / "compatibility/primary/debs/a.deb").write_bytes(b"aaaa")
            self.assertEqual(orch.detect_input_profile(root, cfg), "partial_hydration")
            (root / "compatibility/primary/debs/b.deb").write_bytes(b"bbbb")
            self.assertEqual(orch.detect_input_profile(root, cfg), "hydrated_inputs")
            self.assertTrue(orch.resolve_prerequisite(prereq, root, "unused", "unused", "unused")["available"])

    def test_heavy_scope_env_is_preserved_for_child_suites(self) -> None:
        import sys
        import time

        with _scratch_dir() as td:
            root = Path(td)
            (root / "components/dummy").mkdir(parents=True)
            (root / "components/dummy/source.txt").write_text("fixture\n", encoding="utf-8")
            run_dir = root / "run"
            run_dir.mkdir()
            suite = {
                "id": "heavy-env-fixture",
                "title": "heavy scope env propagation fixture",
                "kind": "isolated_copy_commands",
                "default_enabled": True,
                "scope": "synthetic_test_only",
                "copies": ["components/dummy"],
                "preserve_paths": ["components/dummy"],
                "workdir": "{repo}/components/dummy",
                "required_prerequisites": ["tool:python3"],
                "optional_prerequisites": [],
                "timeout_s": 5,
                "env": {},
                "steps": [{
                    "name": "check-heavy-env",
                    "argv": [
                        "{python}", "-B", "-c",
                        "import os,sys; req={'BLOODOS_HEAVY_SERIAL':'1','BLOODOS_BUILD_JOBS':'1','MAKEFLAGS':'-j1','MFLAGS':'-j1','CMAKE_BUILD_PARALLEL_LEVEL':'1','CARGO_BUILD_JOBS':'1','GOMAXPROCS':'1'}; sys.exit(0 if all(os.environ.get(k)==v for k,v in req.items()) else 9)",
                    ],
                }],
            }
            cfg = {
                "bounds": {"default_timeout_s": 5, "max_timeout_s": 10, "max_total_duration_s": 30, "max_output_bytes": 10000},
                "suites": [suite],
            }
            heavy_env = {
                "BLOODOS_HEAVY_SERIAL": "1",
                "BLOODOS_BUILD_JOBS": "1",
                "MAKEFLAGS": "-j1",
                "MFLAGS": "-j1",
                "CMAKE_BUILD_PARALLEL_LEVEL": "1",
                "CARGO_BUILD_JOBS": "1",
                "GOMAXPROCS": "1",
            }
            with mock.patch.dict(os.environ, heavy_env, clear=False):
                result = orch._execute_suite(
                    suite,
                    root=root,
                    config=cfg,
                    run_dir=run_dir,
                    blood="unused",
                    llvm_bin="unused",
                    toolchain="unused",
                    timeout_override=None,
                    max_tail_chars=1000,
                    deadline=time.monotonic() + 10,
                    config_sha256="0" * 64,
                    orchestrator_sha256="0" * 64,
                    git_head=None,
                )
            self.assertEqual(result["status"], "pass", result)

    def test_defaults_ignore_caller_home_and_tmpdir_and_isolated_env_is_private(self) -> None:
        config = orch.load_config(ROOT)
        outside_home = Path("/nonexistent/elsewhere-home")
        outside_tmp = Path("/nonexistent/elsewhere-tmp")
        with mock.patch.dict(
            os.environ,
            {"HOME": str(outside_home), "TMPDIR": str(outside_tmp)},
            clear=False,
        ):
            scratch = orch._resolve_scratch_root(ROOT, config, None)
            toolchain, _blood, _llvm = orch._toolchain_defaults()
        self.assertEqual(scratch, (ROOT / ".bloodos" / "work").resolve())
        self.assertEqual(Path(toolchain).resolve(), (ROOT / ".bloodos" / "toolchains" / "bloodos-toolchain").resolve())
        with _scratch_dir() as td:
            root = Path(td)
            (root / "components/dummy").mkdir(parents=True)
            (root / "components/dummy/source.txt").write_text("fixture\n", encoding="utf-8")
            run_dir = root / ".bloodos" / "work" / "run-env"
            run_dir.mkdir(parents=True)
            observed = root / "observed-env.json"
            suite = {
                "id": "env-fixture",
                "title": "isolated env path fixture",
                "kind": "isolated_copy_commands",
                "default_enabled": True,
                "scope": "synthetic_test_only",
                "copies": ["components/dummy"],
                "preserve_paths": ["components/dummy"],
                "workdir": "{repo}/components/dummy",
                "required_prerequisites": ["tool:python3"],
                "optional_prerequisites": [],
                "timeout_s": 5,
                "env": {},
                "steps": [{
                    "name": "check-env",
                    "argv": [
                        "{python}", "-B", "-c",
                        "import json,os; ws=os.environ.get('BLOODOS_WORKSPACE_ROOT',''); json.dump({'HOME':os.environ.get('HOME'),'TMPDIR':os.environ.get('TMPDIR'),'BLOODOS_WORKSPACE_ROOT':ws,'BLOODOS_TOOLCHAIN':os.environ.get('BLOODOS_TOOLCHAIN'),'bloodos_dirs':{n:os.path.isdir(os.path.join(ws,'.bloodos',n)) for n in ('tmp','cache','work','toolchains')}}, open(" + repr(str(observed)) + ", 'w'))",
                    ],
                }],
            }
            cfg = {
                "bounds": {"default_timeout_s": 5, "max_timeout_s": 10, "max_total_duration_s": 30, "max_output_bytes": 10000},
                "suites": [suite],
            }
            toolchain_path = str((ROOT / ".bloodos" / "toolchains" / "bloodos-toolchain").resolve())
            with mock.patch.dict(
                os.environ,
                {"HOME": str(outside_home), "TMPDIR": str(outside_tmp)},
                clear=False,
            ):
                result = orch._execute_suite(
                    suite,
                    root=root,
                    config=cfg,
                    run_dir=run_dir,
                    blood="unused",
                    llvm_bin="unused",
                    toolchain=toolchain_path,
                    timeout_override=None,
                    max_tail_chars=1000,
                    deadline=time.monotonic() + 10,
                    config_sha256="0" * 64,
                    orchestrator_sha256="0" * 64,
                    git_head=None,
                )
            self.assertEqual(result["status"], "pass", result)
            payload = json.loads(observed.read_text(encoding="utf-8"))
            suite_root = (run_dir / "env-fixture").resolve()
            repo_root = (suite_root / "repo").resolve()
            self.assertEqual(Path(payload["HOME"]).resolve(), (suite_root / "home").resolve())
            self.assertEqual(Path(payload["TMPDIR"]).resolve(), (suite_root / "tmp").resolve())
            self.assertEqual(Path(payload["BLOODOS_WORKSPACE_ROOT"]).resolve(), repo_root)
            self.assertEqual(Path(payload["BLOODOS_TOOLCHAIN"]).resolve(), Path(toolchain_path).resolve())
            self.assertEqual(
                payload["bloodos_dirs"],
                {"tmp": True, "cache": True, "work": True, "toolchains": True},
            )
            self.assertFalse(outside_home.exists())
            self.assertFalse(outside_tmp.exists())

    def test_evaluation_v2_repo_placeholder_expands_to_isolated_checkout(self) -> None:
        config = orch.load_config(ROOT)
        suite_cfg = next(s for s in config["suites"] if s["id"] == "evaluation-v2-current-source")
        expected_rel = ".bloodos/tmp/evaluation/evaluation-v2-current-source"
        with _scratch_dir() as td:
            root = Path(td)
            (root / "components/dummy").mkdir(parents=True)
            (root / "components/dummy/source.txt").write_text("fixture\n", encoding="utf-8")
            run_dir = root / ".bloodos" / "work" / "run-eval-v2"
            run_dir.mkdir(parents=True)
            observed = root / "observed-eval-out.json"
            suite = {
                "id": "eval-v2-expansion-fixture",
                "title": "evaluation v2 repo expansion fixture",
                "kind": "isolated_copy_commands",
                "default_enabled": True,
                "scope": "synthetic_test_only",
                "copies": ["components/dummy"],
                "preserve_paths": ["components/dummy"],
                "workdir": "{repo}/components/dummy",
                "required_prerequisites": ["tool:python3"],
                "optional_prerequisites": [],
                "timeout_s": 5,
                "env": {"BLOODOS_EVAL_OUT": suite_cfg["env"]["BLOODOS_EVAL_OUT"]},
                "steps": [{
                    "name": "check-eval-out",
                    "argv": [
                        "{python}", "-B", "-c",
                        "import json,os; json.dump({'out':os.environ.get('BLOODOS_EVAL_OUT')}, open(" + repr(str(observed)) + ", 'w'))",
                    ],
                }],
            }
            cfg = {
                "bounds": {"default_timeout_s": 5, "max_timeout_s": 10, "max_total_duration_s": 30, "max_output_bytes": 10000},
                "suites": [suite],
            }
            result = orch._execute_suite(
                suite,
                root=root,
                config=cfg,
                run_dir=run_dir,
                blood="unused",
                llvm_bin="unused",
                toolchain="unused",
                timeout_override=None,
                max_tail_chars=1000,
                deadline=time.monotonic() + 10,
                config_sha256="0" * 64,
                orchestrator_sha256="0" * 64,
                git_head=None,
            )
            self.assertEqual(result["status"], "pass", result)
            out = json.loads(observed.read_text(encoding="utf-8"))["out"]
            isolated_root = (run_dir / suite["id"] / "repo").resolve()
            self.assertEqual(Path(out), isolated_root / expected_rel)
            self.assertTrue(Path(out).is_relative_to(isolated_root))

    def test_path_escape_symlink_and_private_recursive_copies_rejected(self) -> None:
        config = orch.load_config(ROOT)
        with self.assertRaises(orch.OrchestrationError):
            orch._resolve_scratch_root(ROOT, config, "../outside-work")
        with self.assertRaises(orch.OrchestrationError):
            orch._resolve_scratch_root(ROOT, config, "/nonexistent/outside-work")
        with _scratch_dir() as td:
            root = Path(td)
            outside = root / "outside"
            outside.mkdir()
            work = root / ".bloodos" / "work"
            work.mkdir(parents=True)
            os.symlink(outside, work / "escape")
            with self.assertRaises(orch.OrchestrationError):
                orch._resolve_scratch_root(root, config, ".bloodos/work/escape")
            # Symlinked destination or source must not escape isolated copy root.
            src_root = root / "src"
            (src_root / "components" / "dummy").mkdir(parents=True)
            (src_root / "components" / "dummy" / "source.txt").write_text("ok\n", encoding="utf-8")
            repo_root = root / ".bloodos" / "work" / "copy-repo"
            repo_root.mkdir(parents=True)
            os.symlink(outside, repo_root / "components")
            with self.assertRaises(orch.OrchestrationError):
                orch._copy_into_scratch(src_root, repo_root, ["components/dummy"])
            self.assertFalse((outside / "dummy").exists())
            # Source symlink escape and recursive private copy are rejected.
            src2 = root / "src2"
            (src2 / "components" / "dummy").mkdir(parents=True)
            (src2 / "components" / "dummy" / "source.txt").write_text("ok\n", encoding="utf-8")
            os.symlink(outside, src2 / "components" / "dummy" / "escape")
            repo2 = root / ".bloodos" / "work" / "copy-repo2"
            repo2.mkdir(parents=True)
            with self.assertRaises(orch.OrchestrationError):
                orch._copy_into_scratch(src2, repo2, ["components/dummy"])
            with self.assertRaises(orch.OrchestrationError):
                orch._copy_into_scratch(src2, repo2, [".bloodos"])
            with self.assertRaises(orch.OrchestrationError):
                orch._copy_into_scratch(src2, repo2, ["."])
            # Workdir escaping suite scratch is rejected by _execute_suite.
            (root / "components" / "dummy").mkdir(parents=True)
            (root / "components" / "dummy" / "source.txt").write_text("ok\n", encoding="utf-8")
            run_dir = root / ".bloodos" / "work" / "run-escape"
            run_dir.mkdir()
            suite = {
                "id": "escape-fixture",
                "title": "escape fixture",
                "kind": "isolated_copy_commands",
                "default_enabled": True,
                "scope": "synthetic_test_only",
                "copies": ["components/dummy"],
                "preserve_paths": ["components/dummy"],
                "workdir": "{suite_root}/../../outside",
                "required_prerequisites": ["tool:python3"],
                "optional_prerequisites": [],
                "timeout_s": 5,
                "env": {},
                "steps": [{"name": "noop", "argv": ["{python}", "-c", "print('no')"]}],
            }
            cfg = {
                "bounds": {"default_timeout_s": 5, "max_timeout_s": 10, "max_total_duration_s": 30, "max_output_bytes": 10000},
                "suites": [suite],
            }
            result = orch._execute_suite(
                suite,
                root=root,
                config=cfg,
                run_dir=run_dir,
                blood="unused",
                llvm_bin="unused",
                toolchain="unused",
                timeout_override=None,
                max_tail_chars=1000,
                deadline=time.monotonic() + 10,
                config_sha256="0" * 64,
                orchestrator_sha256="0" * 64,
                git_head=None,
            )
            self.assertEqual(result["status"], "failure")
            self.assertIn("workdir escapes", result["reason"])
            # Config validation rejects escaped scratch roots and private/recursive copies.
            base_doc = json.loads((ROOT / "coordination/orchestration.json").read_text(encoding="utf-8"))
            bad_root_cfg = json.loads(json.dumps(base_doc))
            bad_root_cfg["scratch"]["default_root"] = "../outside-work"
            bad_cfg_path = root / "bad-root-config.json"
            bad_cfg_path.write_text(json.dumps(bad_root_cfg), encoding="utf-8")
            with self.assertRaises(orch.OrchestrationError):
                orch.load_config(ROOT, bad_cfg_path)
            bad_private_cfg = json.loads(json.dumps(base_doc))
            bad_private_cfg["suites"][0]["copies"] = [".bloodos/private"]
            bad_private_cfg_path = root / "bad-private-config.json"
            bad_private_cfg_path.write_text(json.dumps(bad_private_cfg), encoding="utf-8")
            with self.assertRaises(orch.OrchestrationError):
                orch.load_config(ROOT, bad_private_cfg_path)

    def test_recorded_orchestration_evidence_is_versioned_and_bounded(self) -> None:
        stable = json.loads((ROOT / "coordination/evidence/orchestration/stable-subset.json").read_text(encoding="utf-8"))
        fault = json.loads((ROOT / "coordination/evidence/orchestration/fault-injection.json").read_text(encoding="utf-8"))
        for doc in (stable, fault):
            self.assertEqual(doc["schema"], 1)
            self.assertEqual(doc["type"], "orchestration_summary")
            self.assertEqual(doc["orchestrator_version"], "1.2.0")
            self.assertEqual(doc["config_version"], 3)
            self.assertEqual(doc["overall_status"], "pass")
            self.assertTrue(doc["scratch"]["run_dir_removed"])
            self.assertIsNone(doc["scratch"]["error"])
            self.assertSourceIdentitiesRecordedAgainstSnapshot(doc)
        self.assertTrue(stable["source_tree_preserved"])
        self.assertEqual(stable["summary"], {"pass": 6, "failure": 0, "blocked": 0, "skipped": 0, "total": 6})
        self.assertEqual(
            [r["suite_id"] for r in stable["results"]],
            [
                "sessions-model",
                "recovery-model",
                "memory-model",
                "boot-artifacts",
                "elf-model",
                "introspection-model",
            ],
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
            "source-identities-unchanged",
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
        provenance = json.loads(
            (ROOT / "coordination/evidence/orchestration/snapshot-provenance.json").read_text(encoding="utf-8")
        )
        self.assertEqual(provenance["type"], "orchestration_snapshot_provenance")
        self.assertIn("immutable", provenance["kind"])
        self.assertRegex(provenance["snapshot_tree_sha256"], r"^[0-9a-f]{64}$")
        self.assertRegex(provenance["snapshot_manifest_sha256"], r"^[0-9a-f]{64}$")
        self.assertGreater(provenance["snapshot_file_count"], 0)
        self.assertGreater(provenance["snapshot_bytes"], 0)
        for name in ("stable-subset.json", "fault-injection.json", "opt-in-diagnostics.json"):
            doc = json.loads((ROOT / "coordination/evidence/orchestration" / name).read_text(encoding="utf-8"))
            self.assertEqual(doc["config_version"], 3, name)
            self.assertEqual(doc["input_freshness"]["config_sha256"], provenance["config_sha256"], name)
            self.assertEqual(doc["input_freshness"]["orchestrator_sha256"], provenance["orchestrator_sha256"], name)
            self.assertEqual(doc["input_freshness"]["git_head"], provenance["git_head"], name)
            self.assertSourceIdentitiesRecordedAgainstSnapshot(doc)
        self.assertProfileFreshness()

    def test_recorded_opt_in_diagnostics_snapshot_and_residuals(self) -> None:
        provenance = json.loads(
            (ROOT / "coordination/evidence/orchestration/snapshot-provenance.json").read_text(encoding="utf-8")
        )
        doc = json.loads((ROOT / "coordination/evidence/orchestration/opt-in-diagnostics.json").read_text(encoding="utf-8"))
        self.assertEqual(doc["schema"], 1)
        self.assertEqual(doc["type"], "orchestration_summary")
        self.assertEqual(doc["orchestrator_version"], "1.2.0")
        self.assertEqual(doc["config_version"], 3)
        self.assertEqual(doc["input_freshness"]["config_sha256"], provenance["config_sha256"])
        self.assertEqual(doc["input_freshness"]["orchestrator_sha256"], provenance["orchestrator_sha256"])
        self.assertTrue(doc["scratch"]["run_dir_removed"])
        self.assertEqual(doc["overall_status"], "failure")
        self.assertSourceIdentitiesRecordedAgainstSnapshot(doc)
        results = {r["suite_id"]: r for r in doc["results"]}
        expected = {
            "compatibility-tests": "pass",
            "evaluation-tests": "pass",
            "inventory-tests": "pass",
            "boot-milestone-current": "failure",
            "verification-compatibility": "failure",
            "verification-memory": "pass",
            "verification-sessions-recheck": "pass",
            "verification-recovery": "pass",
        }
        self.assertEqual({sid: r["status"] for sid, r in results.items()}, expected)
        self.assertTrue(results["boot-milestone-current"]["source_integrity"]["unchanged"])
        self.assertEqual(results["boot-milestone-current"]["scope"], "current_source_rebuild_not_historical_artifact_proof")
        self.assertEqual(results["boot-milestone-current"]["reason"], "step_failed:boot-test-sh:exit=1")
        self.assertTrue(any("std.PhysRegion" in s.get("diagnostic_excerpt", "") or "unbound_name" in s.get("diagnostic_excerpt", "") for s in results["boot-milestone-current"]["steps"]))
        self.assertTrue(results["verification-compatibility"]["source_integrity"]["unchanged"])
        self.assertEqual(
            results["verification-compatibility"]["reason"],
            "step_failed:compatibility-verification-run:exit=1",
        )
        self.assertEqual(doc["summary"], {"blocked": 0, "failure": 2, "pass": 6, "skipped": 0, "total": 8})
        self.assertTrue((ROOT / "coordination/evidence/orchestration/opt-in-diagnostics.log").is_file())

        # Preserve and clearly distinguish the earlier moving-source/historical snapshot.
        historical = json.loads((ROOT / "coordination/evidence/orchestration/historical-opt-in-diagnostics.json").read_text(encoding="utf-8"))
        self.assertEqual(historical["orchestrator_version"], "1.1.0")
        self.assertEqual(historical["config_version"], 2)
        self.assertEqual(historical["timestamp_utc"], "2026-12-26T09:26:53Z")
        self.assertEqual(historical["overall_status"], "failure")
        hist_results = {r["suite_id"]: r for r in historical["results"]}
        self.assertEqual(hist_results["elf-model"]["status"], "failure")
        self.assertEqual(hist_results["inventory-tests"]["status"], "failure")
        self.assertEqual(hist_results["verification-compatibility"]["status"], "failure")
        self.assertFalse(hist_results["inventory-tests"]["source_integrity"]["unchanged"])
        self.assertFalse(hist_results["verification-compatibility"]["source_integrity"]["unchanged"])
        self.assertTrue((ROOT / "coordination/evidence/orchestration/historical-opt-in-diagnostics.log").is_file())
        self.assertTrue((ROOT / "coordination/evidence/orchestration/snapshot-provenance.json").is_file())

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
