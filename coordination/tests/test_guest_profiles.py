#!/usr/bin/env python3
"""Lightweight regression tests for the journal-guest-v1 suite and registration.

These tests are stdlib-only and use checkout .bloodos/tmp scratch. They never
build, run QEMU, invoke the heavy gate, or write Git metadata. They verify
exact closure including PROJECT.md, isolated staging, contained runner
paths, source hash identity, gate-nesting refusal, hydrated/public profile
matrix parity, the preserved __blood_blame blocker labels (no runtime claim),
warm-cache/missing-input fail-closed behavior, and documented profile
regeneration after decoder publication.
"""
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
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "coordination" / "scripts"))

import generate_profiles as gp  # noqa: E402
import orchestrate as orch  # noqa: E402

SCOPE = (
    "opt_in_gated_standalone_journal_recovery_guest_experiment_only_static_lightweight_evidence_"
    "pending_guest_runtime_blocked_by_pinned_toolchain_missing___blood_blame_provider_volatile_ram_"
    "not_disk_or_durability_no_os_hardware_security_performance_release_claim"
)
EXPECTED_PATHS = {
    "PROJECT.md",
    "boot/journal-guest-v1",
    "boot/out/v3",
    "boot/out/boot-image.elf",
    "boot/out/kernel-payload.elf",
    "boot/out/SHA256SUMS",
    "boot/expected-sha256sums.v3",
    "boot/expected-sha256sums",
    "boot/tests/hardening/qemu_status.py",
    "boot/tests/hardening/check_emitted_wx.py",
    "components/journal",
    "components/recovery",
    "toolchain",
    "coordination/scripts/heavy_job.py",
}
LANE = ROOT / "boot" / "journal-guest-v1"


def _scratch_root() -> Path:
    base = ROOT / ".bloodos" / "tmp"
    base.mkdir(parents=True, exist_ok=True)
    return base


def _load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _make_fixture(td: Path, *, include_project: bool = True) -> Path:
    fixture = td / "fixture"
    fixture.mkdir()
    for rel in sorted(EXPECTED_PATHS):
        src = ROOT / rel
        dst = fixture / rel
        if src.is_dir():
            shutil.copytree(
                src,
                dst,
                symlinks=True,
                ignore=shutil.ignore_patterns("__pycache__", ".git", "*.pyc"),
            )
        else:
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
    if not include_project:
        (fixture / "PROJECT.md").unlink()
    (fixture / ".bloodos" / "work").mkdir(parents=True, exist_ok=True)
    (fixture / ".bloodos" / "toolchains" / "bloodos-toolchain").mkdir(parents=True, exist_ok=True)
    return fixture


def _config() -> dict:
    return {
        "bounds": {
            "default_timeout_s": 20,
            "max_timeout_s": 30,
            "max_total_duration_s": 60,
            "max_output_bytes": 500000,
            "max_log_tail_chars": 2000,
        }
    }


def _execute(fixture: Path, suite: dict) -> dict:
    run_dir = fixture / ".bloodos" / "work" / f"mock-run-{time.monotonic_ns()}"
    run_dir.mkdir(parents=True)
    toolchain = fixture / ".bloodos" / "toolchains" / "bloodos-toolchain"

    def available(name, root, blood, llvm_bin, toolchain_path):
        return {"name": name, "available": True, "detail": "mock"}

    with mock.patch.object(orch, "resolve_prerequisite", side_effect=available):
        return orch._execute_suite(
            suite,
            root=fixture,
            config=_config(),
            run_dir=run_dir,
            blood="/bin/true",
            llvm_bin="/bin",
            toolchain=str(toolchain),
            timeout_override=None,
            max_tail_chars=2000,
            deadline=time.monotonic() + 55,
            config_sha256="0" * 64,
            orchestrator_sha256="0" * 64,
            git_head=None,
        )


class JournalGuestConfigTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.config = orch.load_config(ROOT)
        cls.suite = {s["id"]: s for s in cls.config["suites"]}["journal-guest-v1"]

    def test_suite_closure_contains_project_md_and_exact_minimal_paths(self) -> None:
        suite = self.suite
        self.assertFalse(suite["default_enabled"])
        self.assertEqual(suite["scope"], SCOPE)
        self.assertEqual(set(suite["copies"]), EXPECTED_PATHS)
        self.assertEqual(set(suite["preserve_paths"]), EXPECTED_PATHS)
        self.assertIn("PROJECT.md", suite["copies"])
        self.assertIn("PROJECT.md", suite["preserve_paths"])
        self.assertNotIn("boot", suite["copies"])
        self.assertNotIn("boot", suite["preserve_paths"])
        for rel in (
            "boot/serial-guest-v1",
            "boot/vm-guest-v1",
            "boot/map-guest-v1",
            "verification/serial",
            "toolchain/guest-decoder-v1",
        ):
            self.assertNotIn(rel, suite["copies"])
            self.assertNotIn(rel, suite["preserve_paths"])
            self.assertFalse(any(p.startswith(rel + "/") for p in suite["copies"]))
            self.assertFalse(any(p.startswith(rel + "/") for p in suite["preserve_paths"]))
        self.assertEqual(suite["timeout_s"], 180)
        self.assertIn("tool:qemu-system-x86_64", suite["required_prerequisites"])
        self.assertIn("tool:systemd-run", suite["required_prerequisites"])
        self.assertIn("tool:systemctl", suite["required_prerequisites"])
        self.assertFalse(any(p.startswith("hydrated:") for p in suite["required_prerequisites"]))
        self.assertEqual(
            suite["env"]["BLOODOS_JOURNAL_GUEST_WORK"],
            "{workspace_root}/.bloodos/work/journal-guest-work",
        )
        self.assertEqual(suite["env"]["BLOODOS_TOOLCHAIN"], "{toolchain}")
        self.assertEqual(
            suite["env"]["BLOODOS_PATCHED_TOOLCHAIN"],
            "{toolchain}/freestanding-toolchain",
        )
        self.assertEqual(
            [s["name"] for s in suite["steps"]],
            ["refuse-nested-gate", "heavy-gate-preflight", "journal-guest-gated-run"],
        )
        self.assertEqual(
            suite["steps"][1]["argv"][-2:],
            ["coordination/scripts/heavy_job.py", "preflight"],
        )
        run_argv = suite["steps"][2]["argv"]
        self.assertEqual(
            run_argv[:5],
            ["{python}", "-B", "coordination/scripts/heavy_job.py", "run", "--"],
        )
        self.assertEqual(run_argv[-1], "./boot/journal-guest-v1/staging/run.sh")
        self.assertTrue((ROOT / "PROJECT.md").is_file())
        self.assertNotIn("journal-guest-v1", [s["id"] for s in self.config["suites"] if s["default_enabled"]])

    def test_project_md_closure_isolated_stage_check_passes(self) -> None:
        with tempfile.TemporaryDirectory(prefix="guest-closure-", dir=str(_scratch_root())) as td:
            fixture = _make_fixture(Path(td))
            suite = dict(self.suite)
            suite["required_prerequisites"] = []
            suite["steps"] = [
                {
                    "name": "real-stage-check",
                    "argv": ["{python}", "-B", "boot/journal-guest-v1/tools/stage.py", "--check"],
                }
            ]
            result = _execute(fixture, suite)
            self.assertEqual(result["status"], "pass", result)
            copied = {entry["path"] for entry in result["copied_paths"]}
            self.assertEqual(copied, EXPECTED_PATHS)
            self.assertIn("PROJECT.md", copied)
            self.assertFalse(any("guest-decoder-v1" in p for p in copied))

            # Missing explicit closure input fails before any step runs.
            missing_parent = Path(td) / "missing"
            missing_parent.mkdir()
            missing_fixture = _make_fixture(missing_parent, include_project=False)
            result = _execute(missing_fixture, suite)
            self.assertEqual(result["status"], "failure", result)
            self.assertIn("source to copy missing", result["reason"])

    def test_gate_nesting_refused_before_heavy_steps(self) -> None:
        guard = self.suite["steps"][0]
        self.assertEqual(guard["name"], "refuse-nested-gate")
        self.assertEqual(guard["argv"][:3], ["{python}", "-B", "-c"])
        with tempfile.TemporaryDirectory(prefix="guest-gate-", dir=str(_scratch_root())) as td:
            td_path = Path(td)
            fixture = _make_fixture(td_path)
            stamp = td_path / "gate-stamp.json"
            mock_script = td_path / "mock_step.py"
            mock_script.write_text(
                "import sys\nfrom pathlib import Path\nPath(sys.argv[1]).write_text('ran')\n",
                encoding="utf-8",
            )
            suite = dict(self.suite)
            suite["copies"] = ["PROJECT.md"]
            suite["preserve_paths"] = ["PROJECT.md"]
            suite["required_prerequisites"] = []
            suite["steps"] = [
                {**guard, "argv": ["{python}", "-B", "-c", guard["argv"][3]]},
                {"name": "would-run-heavy", "argv": ["{python}", "-B", str(mock_script), str(stamp)]},
            ]
            for marker in ("BLOODOS_HEAVY_SERIAL", "BLOODOS_BUILD_JOBS"):
                with mock.patch.dict(os.environ, {marker: "1"}):
                    nested = _execute(fixture, suite)
                self.assertEqual(nested["status"], "failure", nested)
                self.assertEqual(
                    nested["reason"], "step_failed:refuse-nested-gate:exit=77", nested
                )
                self.assertIn("nested heavy gate refused", nested["steps"][0]["diagnostic_excerpt"])
                self.assertFalse(stamp.exists())
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("BLOODOS_HEAVY_SERIAL", None)
                os.environ.pop("BLOODOS_BUILD_JOBS", None)
                clean = _execute(fixture, suite)
            self.assertEqual(clean["status"], "pass", clean)
            self.assertTrue(stamp.exists())

    def test_runner_containment_refuses_escapes_and_allows_parent_toolchain(self) -> None:
        with tempfile.TemporaryDirectory(prefix="guest-contain-", dir=str(_scratch_root())) as td:
            td_path = Path(td)
            parent = td_path / "parent"
            (parent / ".git").mkdir(parents=True)
            work_base = parent / ".bloodos" / "work"
            work_base.mkdir(parents=True)
            fixture = _make_fixture(work_base)
            parent_tool = parent / ".bloodos" / "toolchains" / "parent-tool"
            parent_tool.mkdir(parents=True)
            runner = fixture / "boot" / "journal-guest-v1" / "staging" / "run.sh"
            base_env = {
                **os.environ,
                "BLOODOS_HEAVY_SERIAL": "1",
                "BLOODOS_BUILD_JOBS": "1",
                "BLOODOS_WORKSPACE_ROOT": str(fixture),
                "BLOODOS_TOOLCHAIN": str(parent_tool),
                "BLOODOS_JOURNAL_GUEST_WORK": str(fixture / ".bloodos/work/journal-guest-work"),
                "TMPDIR": str(fixture / ".bloodos/tmp"),
            }
            proc = subprocess.run(
                [str(runner)],
                cwd=str(fixture),
                env=base_env,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertNotIn("invalid BLOODOS_TOOLCHAIN", proc.stderr)
            self.assertNotIn("invalid BLOODOS_JOURNAL_GUEST_WORK", proc.stderr)
            # The fixture has no warm cached freestanding toolchain; the
            # read-only precondition fails closed BEFORE staging/log/work.
            self.assertEqual(proc.returncode, 2, proc.stderr + proc.stdout)
            self.assertIn("warm freestanding cache", proc.stderr)
            logs = fixture / "boot" / "journal-guest-v1" / "evidence" / "logs"
            self.assertFalse(logs.exists())
            self.assertFalse((fixture / ".bloodos/work/journal-guest-work").exists())
            self.assertEqual(list(parent_tool.iterdir()), [])

            # Missing PROJECT.md must not let discovery climb to the live checkout.
            (fixture / "PROJECT.md").unlink()
            logs.mkdir(parents=True)
            sentinel = logs / "keep-stale.txt"
            sentinel.write_text("untouched\n", encoding="utf-8")
            escaped = subprocess.run(
                [str(runner)],
                cwd=str(fixture),
                env=base_env,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(escaped.returncode, 2)
            self.assertIn("root discovery escaped BLOODOS_WORKSPACE_ROOT", escaped.stderr)
            self.assertTrue(sentinel.exists())
            (fixture / "PROJECT.md").write_bytes((ROOT / "PROJECT.md").read_bytes())

            # Workspace root must be the isolated root itself, not a symlink,
            # traversal, private path, or the outer parent checkout.
            symlink_ws = td_path / "ws-link"
            symlink_ws.symlink_to(fixture)
            for bad in (
                str(symlink_ws),
                str(parent),
                str(fixture / ".bloodos/private"),
                str(fixture / ".bloodos/work/.."),
            ):
                env = dict(base_env)
                env["BLOODOS_WORKSPACE_ROOT"] = bad
                result = subprocess.run(
                    [str(runner)], cwd=str(fixture), env=env,
                    capture_output=True, text=True, timeout=30, check=False,
                )
                self.assertEqual(result.returncode, 2, bad)
                self.assertIn("BLOODOS_WORKSPACE_ROOT", result.stderr, bad)
                self.assertTrue(
                    "invalid BLOODOS_WORKSPACE_ROOT" in result.stderr
                    or "root discovery escaped BLOODOS_WORKSPACE_ROOT" in result.stderr,
                    (bad, result.stderr),
                )

            # Work scratch must be a strict tmp/work task subdir, never a broad
            # root, private path, traversal, symlink, or external path.
            work_link = fixture / ".bloodos" / "work" / "linked-work"
            work_link.symlink_to(fixture / ".bloodos" / "tmp")
            for bad in (
                str(fixture / ".bloodos/work"),
                str(fixture / ".bloodos/private/job"),
                str(fixture / ".bloodos/work/../tmp/outside"),
                str(work_link),
                str(td_path / "outside-work"),
            ):
                env = dict(base_env)
                env["BLOODOS_JOURNAL_GUEST_WORK"] = bad
                result = subprocess.run(
                    [str(runner)], cwd=str(fixture), env=env,
                    capture_output=True, text=True, timeout=30, check=False,
                )
                self.assertEqual(result.returncode, 2, bad)
                self.assertIn("invalid BLOODOS_JOURNAL_GUEST_WORK", result.stderr, bad)

            tool_link = parent / ".bloodos" / "toolchains" / "linked-tool"
            tool_link.symlink_to(parent_tool)
            for bad in (
                str(fixture / ".bloodos/private/tool"),
                str(parent / "external-tool"),
                str(tool_link),
            ):
                env = dict(base_env)
                env["BLOODOS_TOOLCHAIN"] = bad
                result = subprocess.run(
                    [str(runner)], cwd=str(fixture), env=env,
                    capture_output=True, text=True, timeout=30, check=False,
                )
                self.assertEqual(result.returncode, 2, bad)
                self.assertIn("invalid BLOODOS_TOOLCHAIN", result.stderr, bad)

    def test_runner_template_staging_manifest_hash_identity(self) -> None:
        template = LANE / "tools" / "run_gated.sh"
        staged = LANE / "staging" / "run.sh"
        self.assertEqual(template.read_bytes(), staged.read_bytes())
        template_hash = hashlib.sha256(template.read_bytes()).hexdigest()
        self.assertEqual(hashlib.sha256(staged.read_bytes()).hexdigest(), template_hash)
        manifest_entries = {}
        for line in (LANE / "staging" / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines():
            if line.strip():
                digest, rel = line.split(None, 1)
                manifest_entries[rel.strip()] = digest
        actual_files = {
            p.relative_to(LANE / "staging").as_posix()
            for p in (LANE / "staging").rglob("*")
            if p.is_file() and p.name != "MANIFEST.sha256"
        }
        self.assertEqual(set(manifest_entries), actual_files)
        self.assertEqual(manifest_entries["run.sh"], template_hash)
        for rel, digest in manifest_entries.items():
            self.assertEqual(
                hashlib.sha256((LANE / "staging" / rel).read_bytes()).hexdigest(),
                digest,
                rel,
            )
        proc = subprocess.run(
            [sys.executable, "-B", str(LANE / "tools" / "stage.py"), "--check"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("stage: PASS", proc.stdout)
        runner_text = template.read_text(encoding="utf-8")
        for needle in (
            "root discovery escaped BLOODOS_WORKSPACE_ROOT",
            "bloodos_resolve_toolchain_override",
            "bloodos_resolve_work_override",
            "bloodos_resolve_work_override BLOODOS_JOURNAL_GUEST_WORK",
            "BLOODOS_WORKSPACE_ROOT",
            ".bloodos/tmp",
            "check_warm_cache.py",
            "WARM_CACHE",
            "<toolchain>",
            "<parent-checkout>",
        ):
            self.assertIn(needle, runner_text)
        self.assertLess(
            runner_text.index("check_warm_cache.py"),
            runner_text.index("tools/stage.py"),
        )
        self.assertIn('BLOODOS_PATCHED_TOOLCHAIN="$SAFE_OUT"', runner_text)
        helper = (LANE / "tools" / "check_warm_cache.py").read_text(encoding="utf-8")
        for needle in ("PINNED_COMPILER_SHA", "PINNED_STD_STORE_SHA", "std_store_sysroot_sha256"):
            self.assertIn(needle, helper)
        overlay_common = (LANE / "tools" / "overlay_common.py").read_text(encoding="utf-8")
        self.assertIn("checkout root discovery escaped BLOODOS_WORKSPACE_ROOT", overlay_common)

    def test_recorded_profiles_clean_public_parity_and_hash_identity(self) -> None:
        config = orch.load_config(ROOT)
        expected_paths = sorted(
            {p for suite in config["suites"] for p in suite.get("preserve_paths", [])}
        )
        profiles = _load_json(
            ROOT / "coordination" / "evidence" / "orchestration" / "input-profiles.json"
        )
        matrices = gp.profile_matrices(ROOT, config)
        hydrated_record = profiles["profiles"]["hydrated_inputs"]
        public_record = profiles["profiles"]["public_checkout"]
        for name in ("public_checkout", "hydrated_inputs"):
            profile = profiles["profiles"][name]
            self.assertEqual(sorted(profile["inputs"]), expected_paths)
        # Hydrated matrix is real (not substituted by the deb-free public
        # matrix); the public candidate excludes hydrated payloads.
        self.assertEqual(hydrated_record["hydration"], "complete")
        self.assertIs(hydrated_record["hydrated_inputs_present"], True)
        self.assertEqual(public_record["hydration"], "absent")
        self.assertIs(public_record["hydrated_inputs_present"], False)
        self.assertNotEqual(
            hydrated_record["inputs"]["compatibility/primary/debs"],
            public_record["inputs"]["compatibility/primary/debs"],
        )
        self.assertEqual(
            public_record["inputs"],
            matrices["public_inputs"],
        )
        self.assertEqual(
            public_record["combined_input_sha256"],
            matrices["public_combined"],
        )
        if orch.detect_input_profile(ROOT, config) == "hydrated_inputs":
            self.assertEqual(hydrated_record["inputs"], matrices["live_inputs"])
            self.assertEqual(
                hydrated_record["combined_input_sha256"], matrices["live_combined"]
            )
            for rel in expected_paths:
                self.assertEqual(
                    hydrated_record["inputs"][rel],
                    orch.tree_hash(ROOT, [rel])["sha256"],
                    rel,
                )
        else:
            # A clean deb-free tree can validate only the public matrix; the
            # recorded hydrated matrix must still be honestly distinct.
            self.assertNotEqual(hydrated_record["inputs"], matrices["live_inputs"])
        lane_hash = orch.tree_hash(ROOT, ["boot/journal-guest-v1"])["sha256"]
        for name in ("public_checkout", "hydrated_inputs"):
            self.assertEqual(
                profiles["profiles"][name]["inputs"]["boot/journal-guest-v1"], lane_hash
            )
        candidate_files = gp.candidate_public_files(ROOT, expected_paths)
        # The clean public candidate contains tracked published lanes at HEAD
        # plus intentionally published overlays; concurrent untracked overlays,
        # generated pycache, and runner-owned logs must never enter profile inputs.
        for forbidden in (
            "verification/boot/stack-analysis/",
            "boot/task-guest-v1/tools/__pycache__/",
            "boot/journal-guest-v1/evidence/logs/",
        ):
            self.assertFalse(any(rel.startswith(forbidden) for rel in candidate_files), forbidden)
        self.assertIn("boot/journal-guest-v1/README.md", candidate_files)
        self.assertIn("boot/map-guest-v1/README.md", candidate_files)
        self.assertIn("toolchain/guest-decoder-v1/README.md", candidate_files)
        self.assertIn("toolchain/contract-provider-candidate/README.md", candidate_files)
        self.assertIn("boot/vm-guest-v1/README.md", candidate_files)
        self.assertIn("verification/sessions/bounded-storage/README.md", candidate_files)

    def test_decoder_publication_regeneration_documented(self) -> None:
        coord_readme = (ROOT / "coordination" / "evidence" / "orchestration" / "README.md").read_text(
            encoding="utf-8"
        )
        for needle in (
            "## Journal/recovery guest opt-in suite and safe profile refresh",
            "toolchain/guest-decoder-v1",
            "regenerate",
            "input-profiles.json",
            "clean",
            "hydrated",
            "public_checkout",
            "hydrated_inputs",
            "PROJECT.md",
            "__blood_blame",
            "warm freestanding",
        ):
            self.assertIn(needle, coord_readme)
        lane_handoff = (LANE / "PUBLICATION-HANDOFF.md").read_text(encoding="utf-8")
        self.assertIn("guest-decoder-v1", lane_handoff)
        self.assertIn("generate_profiles.py", lane_handoff)
        self.assertIn("__blood_blame", lane_handoff)
        lane_readme = (LANE / "README.md").read_text(encoding="utf-8")
        self.assertIn("guest runtime is pending", lane_readme.lower())
        self.assertIn("__blood_blame", lane_readme)
        self.assertIn("guest_runtime_verified=false", lane_readme)
        self.assertIn("blocked volatile-ram-only experiment", lane_readme.lower())
        self.assertIn("no qemu success, no recovery", lane_readme.lower())
        self.assertIn("no runtime, qemu-success, or recovery", lane_handoff.lower())
        for doc in (lane_readme, lane_handoff, coord_readme):
            lowered = doc.lower()
            for forbidden in (
                "qemu exit 181 verified",
                "booted-os evidence",
                "runtime check_evidence: pass",
                '"guest_runtime_verified": true',
            ):
                self.assertNotIn(forbidden, lowered, doc[:40])
        status = _load_json(ROOT / "coordination" / "status.json")
        entry = next(e for e in status["implementation"] if e["id"] == "boot-journal-guest-v1")
        for needle in (
            "blocked ram experiment",
            "volatile guest ram only",
            "no block device",
            "no booted-os",
            "__blood_blame",
            "guest_runtime_verified=false",
            "deferred/pending",
            "no qemu success",
            "no qemu success, no recovery",
        ):
            self.assertIn(needle, entry["summary"].lower())
        repos = _load_json(ROOT / "coordination" / "repositories.json")
        repo = next(e for e in repos["entries"] if e["id"] == "boot-journal-guest-v1")
        self.assertEqual(repo["path"], "boot/journal-guest-v1")
        for needle in (
            "blocked ram experiment",
            "volatile guest ram only",
            "__blood_blame",
            "no booted-os",
            "deferred/pending",
            "no qemu success",
            "no qemu success, no recovery",
        ):
            self.assertIn(needle, repo["scope"].lower())


if __name__ == "__main__":
    unittest.main()
