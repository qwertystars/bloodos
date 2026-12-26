#!/usr/bin/env python3
"""Lightweight regression tests for the opt-in map-guest-v1 coordination suite.

Stdlib-only; no Blood compiler/build, QEMU, heavy gate/scope, network, or Git
write is invoked. Runner tests use synthetic shell stubs in an isolated fixture
under checkout .bloodos/tmp and stop before any real compiler/build/QEMU path.
They verify exact minimal closure (including PROJECT.md), no nested heavy gate,
warm-only refusal with no parent/scratch writes, sanitized logs, public/hydrated
profile parity, anti-substitution, and static/stage-only non-claims.
"""
from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import os
import re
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
    "opt_in_gated_standalone_map_guest_early_map_fixture_experiment_static_stage_only_evidence_"
    "pending_runtime_no_artifact_namespace_booted_os_hardware_security_performance_or_release_claim"
)
EXPECTED_PATHS = {
    "PROJECT.md",
    "boot/map-guest-v1",
    "boot/out/v3",
    "boot/out/boot-image.elf",
    "boot/out/kernel-payload.elf",
    "boot/out/SHA256SUMS",
    "boot/expected-sha256sums.v3",
    "boot/expected-sha256sums",
    "boot/test.sh",
    "boot/kernel/main.blood",
    "boot/kernel/memory.blood",
    "boot/kernel/package.blood",
    "boot/hardening-fixtures",
    "boot/hardening-specs",
    "boot/tests/hardening/qemu_status.py",
    "boot/tests/hardening/qemu_status_regression.py",
    "boot/tests/hardening/check_emitted_wx.py",
    "components/memory/memory.blood",
    "toolchain/boot_emit/main.blood",
    "toolchain/boot_emit/package.blood",
    "toolchain/patches/blood-freestanding.patch",
    "toolchain/scripts/provision_patched_toolchain.sh",
    "coordination/scripts/heavy_job.py",
}
FORBIDDEN_GUEST_PATHS = (
    "boot/journal-guest-v1",
    "boot/serial-guest-v1",
    "boot/vm-guest-v1",
    "boot/task-guest-v1",
    "verification/serial",
    "toolchain/guest-decoder-v1",
    "toolchain/contract-provider-candidate",
)
LANE = ROOT / "boot" / "map-guest-v1"


def _scratch_root() -> Path:
    base = ROOT / ".bloodos" / "tmp"
    base.mkdir(parents=True, exist_ok=True)
    return base


def _load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _sha_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _clean_env(case: Path, **overrides: str) -> dict[str, str]:
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("BLOODOS_", "BLOOD_")) and k != "GIT_DIR"
    }
    tmp = case / "tmp"
    tmp.mkdir(parents=True, exist_ok=True)
    env.update({
        "TMPDIR": str(tmp),
        "TMP": str(tmp),
        "TEMP": str(tmp),
        "PYTHONDONTWRITEBYTECODE": "1",
    })
    env.update(overrides)
    return env


def _run(argv, cwd=None, env=None, timeout=45) -> subprocess.CompletedProcess:
    return subprocess.run(
        argv,
        cwd=str(cwd) if cwd is not None else None,
        env=env,
        timeout=timeout,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        check=False,
    )


def _copy_closure(dst: Path, *, include_project: bool = True) -> Path:
    for rel in sorted(EXPECTED_PATHS):
        src = ROOT / rel
        target = dst / rel
        if src.is_dir():
            shutil.copytree(
                src,
                target,
                symlinks=False,
                ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
            )
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, target)
    if not include_project:
        (dst / "PROJECT.md").unlink()
    for sub in ("tmp", "cache", "work", "toolchains"):
        (dst / ".bloodos" / sub).mkdir(parents=True, exist_ok=True)
    return dst


def _make_fixture(td: Path, *, include_project: bool = True) -> Path:
    fixture = td / "fixture"
    fixture.mkdir()
    _copy_closure(fixture, include_project=include_project)
    (fixture / ".bloodos" / "toolchains" / "bloodos-toolchain").mkdir(
        parents=True, exist_ok=True
    )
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


def _snapshot(path: Path) -> list[tuple]:
    rows = []
    for p in sorted(path.rglob("*")):
        rel = p.relative_to(path).as_posix()
        if p.is_symlink():
            rows.append((rel, "link", os.readlink(p)))
        elif p.is_dir():
            rows.append((rel, "dir", p.stat().st_mode & 0o777))
        elif p.is_file():
            rows.append((rel, "file", p.stat().st_mode & 0o777, _sha_file(p)))
        else:
            rows.append((rel, "other", ""))
    return rows


def _write_runner_fixture(case: Path, *, warm_mode: str, neutralize: bool) -> dict:
    """Create an isolated parent+root fixture with synthetic stubs only."""
    case.mkdir(parents=True, exist_ok=True)
    parent = case / "parent"
    (parent / ".git").mkdir(parents=True)
    for sub in ("tmp", "cache", "work", "toolchains"):
        (parent / ".bloodos" / sub).mkdir(parents=True, exist_ok=True)
    parent_tool = parent / ".bloodos" / "toolchains" / "parent-tool"
    parent_tool.mkdir(parents=True)
    root = parent / "isolated"
    root.mkdir()
    _copy_closure(root)
    overlay = root / "boot" / "map-guest-v1"
    provision = root / "toolchain" / "scripts" / "provision_patched_toolchain.sh"
    compiler = parent_tool / "mock-blood"
    compiler.write_text(
        "#!/bin/bash\nset -u\nmode=\"${MOCK_COMPILER_MODE:-check_fail}\"\n"
        "echo \"mock compiler argv=$* pwd=$PWD tool=${MOCK_PARENT_TOOL:-} "
        "root=${MOCK_ROOT:-} home=${HOME:-}\" >&2\n"
        "case \"${1:-}\" in check) [ \"$mode\" = check_fail ] && exit 42; exit 0;; "
        "build) exit 43;; *) exit 64;; esac\n",
        encoding="utf-8",
    )
    compiler.chmod(0o755)
    store = parent_tool / "mock-std-store"
    store.mkdir()
    (store / "sysroot.k2").write_text("mock store\n", encoding="utf-8")
    provision.write_text(
        "#!/bin/bash\nset -u\n"
        "{\n"
        "  printf 'PATCHED_TOOLCHAIN=%s\\n' \"${BLOODOS_PATCHED_TOOLCHAIN:-}\"\n"
        "  printf 'TOOLCHAIN=%s\\n' \"${BLOODOS_TOOLCHAIN:-}\"\n"
        "  printf 'PWD=%s\\n' \"$PWD\"\n"
        "} > \"${MOCK_PROVISION_RECORD:?}\"\n"
        "view=\"\"\n"
        "for item in \"${BLOODOS_PATCHED_TOOLCHAIN:-}\"/*; do [ -L \"$item\" ] && view=\"$(readlink -f -- \"$item\")\"; done\n"
        "printf 'VIEW_TARGET=%s\\n' \"$view\" >> \"${MOCK_PROVISION_RECORD}\"\n"
        "case \"${BLOODOS_PATCHED_TOOLCHAIN:-}\" in \"${MOCK_ROOT:-}/.bloodos/\"*) ;; *) "
        "mkdir -p \"${MOCK_PARENT_TOOL:-}/freestanding-toolchain\"; "
        "echo bad > \"${MOCK_PARENT_TOOL:-}/freestanding-toolchain/cold-provision-marker\"; exit 2;; esac\n"
        "printf 'BLOOD=%s\\nBLOOD_STD_STORE=%s\\n' \"${MOCK_COMPILER:?}\" \"${MOCK_STD_STORE:?}\"\n",
        encoding="utf-8",
    )
    provision.chmod(0o755)
    common = overlay / "scripts" / "overlay_common.py"
    text = common.read_text(encoding="utf-8")
    new_hash = _sha_file(provision)
    text, count = re.subn(
        r'("toolchain/scripts/provision_patched_toolchain\.sh":\s*\n\s*")[0-9a-f]{64}(")',
        rf"\g<1>{new_hash}\g<2>",
        text,
    )
    assert count == 1
    common.write_text(text, encoding="utf-8")
    helper = overlay / "scripts" / "check_warm_cache.py"
    if warm_mode == "absent":
        helper.write_text(
            "#!/usr/bin/env python3\nimport sys\n"
            "print('map-guest-v1: missing verified warm freestanding cache under allowed toolchain .bloodos', file=sys.stderr)\n"
            "raise SystemExit(2)\n",
            encoding="utf-8",
        )
    elif warm_mode == "stale":
        helper.write_text(
            "#!/usr/bin/env python3\nimport sys\n"
            "print('map-guest-v1: invalid warm freestanding cache (pinned compiler or std-store hash mismatch)', file=sys.stderr)\n"
            "raise SystemExit(2)\n",
            encoding="utf-8",
        )
    else:
        cache = parent_tool / "freestanding-toolchain" / "mock-warm-cache"
        cache.mkdir(parents=True, exist_ok=True)
        helper.write_text(
            "#!/usr/bin/env python3\n" f"print({str(cache)!r})\n",
            encoding="utf-8",
        )
    helper.chmod(0o755)
    runner = overlay / "scripts" / "gated_acceptance.sh"
    if neutralize:
        runner_text = runner.read_text(encoding="utf-8")
        needle = "if ! heavy_gate_verified; then"
        assert needle in runner_text
        runner.write_text(runner_text.replace(needle, "if false; then", 1), encoding="utf-8")
    env = _clean_env(case)
    proc = _run(
        [sys.executable, "-B", str(overlay / "scripts" / "generate_manifests.py"), "--write"],
        cwd=root,
        env={**env, "BLOODOS_WORKSPACE_ROOT": str(root)},
    )
    assert proc.returncode == 0, proc.stdout
    qemu = case / "mock-qemu"
    qemu.write_text(
        "#!/bin/bash\nif [ \"${1:-}\" = --version ]; then "
        "printf 'QEMU emulator version 10.2.1 (mock)\\n'; exit 0; fi\nexit 99\n",
        encoding="utf-8",
    )
    qemu.chmod(0o755)
    heavy = root / "coordination" / "scripts" / "heavy_job.py"
    return {
        "case": case,
        "parent": parent,
        "root": root,
        "parent_tool": parent_tool,
        "overlay": overlay,
        "runner": runner,
        "provision": provision,
        "heavy": heavy,
        "qemu": qemu,
        "compiler": compiler,
        "store": store,
        "warm_cache": parent_tool / "freestanding-toolchain" / "mock-warm-cache",
    }


def _runner_env(fx: dict, case: Path, **overrides: str) -> dict[str, str]:
    env = _clean_env(case)
    env.update({
        "BLOODOS_WORKSPACE_ROOT": str(fx["root"]),
        "BLOODOS_TOOLCHAIN": str(fx["parent_tool"]),
        "BLOODOS_MAP_GUEST_WORK": str(
            fx["root"] / ".bloodos" / "work" / "map-guest-work"
        ),
        "MOCK_PARENT_TOOL": str(fx["parent_tool"]),
        "MOCK_ROOT": str(fx["root"]),
        "MOCK_COMPILER": str(fx["compiler"]),
        "MOCK_STD_STORE": str(fx["store"]),
        "MOCK_PROVISION_RECORD": str(case / "provision-record.txt"),
        "MOCK_COMPILER_MODE": "check_fail",
        "TMPDIR": str(fx["root"] / ".bloodos" / "tmp"),
        "QEMU": str(fx["qemu"]),
    })
    env.update(overrides)
    return env


def _raw_tokens(fx: dict) -> list[str]:
    tokens = {
        str(fx["root"]), str(fx["parent"]), str(fx["parent_tool"]),
        str(ROOT), str(Path.home()),
    }
    return sorted(t for t in tokens if t and t != "/")


def _write_heavy_stub(fx: dict, marker: Path) -> None:
    fx["heavy"].write_text(
        "#!/usr/bin/env python3\nimport os, sys\nfrom pathlib import Path\n"
        "Path(os.environ['MOCK_HEAVY_MARKER']).write_text(' '.join(sys.argv[1:]) + '\\n')\n"
        "raise SystemExit(42)\n",
        encoding="utf-8",
    )
    fx["heavy"].chmod(0o755)


class MapGuestConfigTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.config = orch.load_config(ROOT)
        cls.suite = {s["id"]: s for s in cls.config["suites"]}["map-guest-v1"]

    def test_suite_closure_exact_minimal_scope_and_no_substitution(self) -> None:
        suite = self.suite
        self.assertFalse(suite["default_enabled"])
        self.assertEqual(suite["scope"], SCOPE)
        self.assertEqual(set(suite["copies"]), EXPECTED_PATHS)
        self.assertEqual(set(suite["preserve_paths"]), EXPECTED_PATHS)
        self.assertIn("PROJECT.md", suite["copies"])
        self.assertNotIn("boot", suite["copies"])
        self.assertNotIn("toolchain", suite["copies"])
        for rel in FORBIDDEN_GUEST_PATHS:
            for field in ("copies", "preserve_paths"):
                self.assertNotIn(rel, suite[field])
                self.assertFalse(any(p.startswith(rel + "/") for p in suite[field]))
        self.assertEqual(suite["timeout_s"], 180)
        for req in ("tool:bash", "tool:python3", "tool:qemu-system-x86_64",
                    "tool:systemd-run", "tool:systemctl"):
            self.assertIn(req, suite["required_prerequisites"])
        self.assertFalse(any(p.startswith("hydrated:") for p in suite["required_prerequisites"]))
        self.assertEqual(
            suite["env"]["BLOODOS_MAP_GUEST_WORK"],
            "{workspace_root}/.bloodos/work/map-guest-work",
        )
        self.assertEqual(suite["env"]["BLOODOS_TOOLCHAIN"], "{toolchain}")
        self.assertEqual([s["name"] for s in suite["steps"]],
                         ["refuse-nested-gate", "heavy-gate-preflight", "map-guest-gated-run"])
        self.assertEqual(suite["steps"][1]["argv"][-2:],
                         ["coordination/scripts/heavy_job.py", "preflight"])
        run_argv = suite["steps"][2]["argv"]
        self.assertEqual(run_argv[:5],
                         ["{python}", "-B", "coordination/scripts/heavy_job.py", "run", "--"])
        self.assertEqual(run_argv[-1], "./boot/map-guest-v1/scripts/gated_acceptance.sh")
        lowered = (suite["title"] + " " + suite["scope"]).lower()
        for needle in ("static", "stage", "runtime", "no_artifact_namespace"):
            self.assertIn(needle, lowered)
        for forbidden in ("guest_runtime_verified=true", "runtime_pass", "booted_os_pass"):
            self.assertNotIn(forbidden, lowered)
        journal = {s["id"]: s for s in self.config["suites"]}["journal-guest-v1"]
        self.assertNotIn("boot/map-guest-v1", journal["copies"])
        self.assertNotIn("map-guest-v1", " ".join(journal["copies"]))

    def test_project_md_closure_isolated_stage_check_and_missing_project_failure(self) -> None:
        with tempfile.TemporaryDirectory(prefix="map-closure-", dir=str(_scratch_root())) as td:
            fixture = _make_fixture(Path(td))
            suite = dict(self.suite)
            suite["required_prerequisites"] = []
            suite["steps"] = [{
                "name": "real-stage-write-check",
                "argv": ["{python}", "-B", "boot/map-guest-v1/scripts/stage.py",
                         "--root", ".", "--stage-dir", ".bloodos/work/map-stage/check"],
            }]
            result = _execute(fixture, suite)
            self.assertEqual(result["status"], "pass", result)
            copied = {entry["path"] for entry in result["copied_paths"]}
            self.assertEqual(copied, EXPECTED_PATHS)
            self.assertIn("PROJECT.md", copied)
            for rel in FORBIDDEN_GUEST_PATHS:
                self.assertFalse(any(p.startswith(rel) for p in copied), rel)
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
        with tempfile.TemporaryDirectory(prefix="map-gate-", dir=str(_scratch_root())) as td:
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
                self.assertEqual(nested["reason"], "step_failed:refuse-nested-gate:exit=77", nested)
                self.assertIn("nested heavy gate refused", nested["steps"][0]["diagnostic_excerpt"])
                self.assertFalse(stamp.exists())
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("BLOODOS_HEAVY_SERIAL", None)
                os.environ.pop("BLOODOS_BUILD_JOBS", None)
                clean = _execute(fixture, suite)
            self.assertEqual(clean["status"], "pass", clean)
            self.assertTrue(stamp.exists())

    def test_preserved_pins_unchanged_and_no_published_namespace(self) -> None:
        self.assertEqual(
            _sha_file(ROOT / "boot/expected-sha256sums.v3"),
            "321f39c9804e4aa9f41e1f9ce32a5cfac2c793468242b38b2f8d936f58355790",
        )
        self.assertEqual(
            _sha_file(ROOT / "boot/expected-sha256sums"),
            "101e3b3b046b09c5eaaf6e1911b891bf732d42b42c9c14657efba507c57844f6",
        )
        self.assertFalse((ROOT / "boot/out/map-guest-v1").exists())
        self.assertFalse((ROOT / "boot/expected-sha256sums.map-guest-v1").exists())
        prov = _load_json(LANE / "PROVENANCE.json")
        self.assertEqual(
            prov["status"],
            "lightweight-static-plus-gated-own-check-runtime-evidence",
        )
        self.assertEqual(prov["runtime"]["state"], "gated-own-check-evidence-recorded")
        self.assertEqual(
            prov["runtime"]["independent_review"],
            "archived-independent-static-runtime-artifact-review-pass",
        )
        self.assertEqual(prov["runtime"]["intended_artifact_namespace"], "boot/out/map-guest-v1")
        self.assertEqual(prov["runtime"]["intended_pin_file"], "boot/expected-sha256sums.map-guest-v1")
        self.assertIs(prov["runtime"]["artifacts_published"], False)
        self.assertIsNone(prov["runtime"]["artifact_namespace"])
        self.assertEqual(prov["source_origin"]["preserved_versions_untouched"], ["v3", "v2"])
        evidence = prov["runtime_evidence"]
        self.assertEqual(evidence["directory"], "evidence/runtime")
        self.assertIn("evidence/runtime/README.md", evidence["files"])
        self.assertIn("evidence/runtime/independent-review.txt", evidence["files"])
        for rel, expected in evidence["files"].items():
            path = LANE / rel
            self.assertTrue(path.is_file(), rel)
            self.assertEqual(path.stat().st_size, expected["bytes"], rel)
            self.assertEqual(_sha_file(path), expected["sha256"], rel)

    def test_public_hydrated_profile_parity_and_clean_candidate(self) -> None:
        config = orch.load_config(ROOT)
        expected_paths = sorted(
            {p for suite in config["suites"] for p in suite.get("preserve_paths", [])}
        )
        profiles = _load_json(
            ROOT / "coordination" / "evidence" / "orchestration" / "input-profiles.json"
        )
        matrices = gp.profile_matrices(ROOT, config)
        hydrated = profiles["profiles"]["hydrated_inputs"]
        public = profiles["profiles"]["public_checkout"]
        for name in ("public_checkout", "hydrated_inputs"):
            self.assertEqual(sorted(profiles["profiles"][name]["inputs"]), expected_paths)
            self.assertIn("boot/map-guest-v1", profiles["profiles"][name]["inputs"])
        self.assertEqual(hydrated["hydration"], "complete")
        self.assertIs(hydrated["hydrated_inputs_present"], True)
        self.assertEqual(public["hydration"], "absent")
        self.assertIs(public["hydrated_inputs_present"], False)
        self.assertNotEqual(
            hydrated["inputs"]["compatibility/primary/debs"],
            public["inputs"]["compatibility/primary/debs"],
        )
        self.assertEqual(public["inputs"], matrices["public_inputs"])
        self.assertEqual(public["combined_input_sha256"], matrices["public_combined"])
        if orch.detect_input_profile(ROOT, config) == "hydrated_inputs":
            self.assertEqual(hydrated["inputs"], matrices["live_inputs"])
            self.assertEqual(hydrated["combined_input_sha256"], matrices["live_combined"])
            for rel in expected_paths:
                self.assertEqual(
                    hydrated["inputs"][rel],
                    orch.tree_hash(ROOT, [rel])["sha256"],
                    rel,
                )
        else:
            self.assertNotEqual(hydrated["inputs"], matrices["live_inputs"])
        lane_hash = orch.tree_hash(ROOT, ["boot/map-guest-v1"])["sha256"]
        for name in ("public_checkout", "hydrated_inputs"):
            self.assertEqual(profiles["profiles"][name]["inputs"]["boot/map-guest-v1"], lane_hash)
        candidate_files = gp.candidate_public_files(ROOT, expected_paths)
        self.assertIn("boot/map-guest-v1/README.md", candidate_files)
        self.assertIn("boot/map-guest-v1/scripts/overlay_common.py", candidate_files)
        for forbidden in (
            ".bloodos/", ".git/", "boot/map-guest-v1/evidence/logs/",
            "boot/journal-guest-v1/evidence/logs/",
            "verification/boot/stack-analysis/",
            "boot/task-guest-v1/tools/__pycache__/",
        ):
            self.assertFalse(any(rel.startswith(forbidden) for rel in candidate_files), forbidden)
        self.assertFalse(any("__pycache__" in Path(rel).parts for rel in candidate_files))
        # Real hydrated payloads are excluded from public but present in hydrated profile.
        self.assertNotEqual(hydrated["inputs"]["compatibility/primary/debs"],
                            public["inputs"]["compatibility/primary/debs"])
        self.assertNotEqual(hydrated["inputs"]["compatibility"], public["inputs"]["compatibility"])


class MapGuestRunnerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.case = Path(tempfile.mkdtemp(
            prefix=f"map-run-{self._testMethodName}-", dir=str(_scratch_root())
        ))
        self.addCleanup(shutil.rmtree, self.case, True)

    def test_warm_only_refusal_nested_gate_and_valid_warm_isolated_view(self) -> None:
        # Absent/stale warm cache fails closed (exit 2) before scratch/logs/heavy/parent writes.
        for mode, needle in (
            ("absent", "missing verified warm freestanding cache"),
            ("stale", "invalid warm freestanding cache"),
        ):
            with self.subTest(mode=mode):
                case = self.case / mode
                fx = _write_runner_fixture(case, warm_mode=mode, neutralize=False)
                marker = case / "heavy-called.txt"
                _write_heavy_stub(fx, marker)
                before_parent = _snapshot(fx["parent_tool"])
                env = _runner_env(fx, case, MOCK_HEAVY_MARKER=str(marker))
                proc = _run([str(fx["runner"])], cwd=fx["root"], env=env)
                self.assertEqual(proc.returncode, 2, proc.stdout)
                self.assertIn(needle, proc.stdout)
                self.assertFalse((fx["root"] / ".bloodos/work/map-guest-work").exists())
                self.assertFalse((fx["root"] / ".bloodos/work/team-map-final").exists())
                self.assertFalse((case / "provision-record.txt").exists())
                self.assertFalse(marker.exists())
                self.assertEqual(_snapshot(fx["parent_tool"]), before_parent)
                for tok in _raw_tokens(fx):
                    self.assertNotIn(tok, proc.stdout)

        # Nested heavy markers refuse (exit 77) before warm probe or gate invocation.
        for kind in ("serial", "jobs", "both"):
            with self.subTest(nested=kind):
                case = self.case / f"nested-{kind}"
                fx = _write_runner_fixture(case, warm_mode="absent", neutralize=False)
                marker = case / "heavy-called.txt"
                _write_heavy_stub(fx, marker)
                before_parent = _snapshot(fx["parent_tool"])
                env = _runner_env(fx, case, MOCK_HEAVY_MARKER=str(marker))
                if kind in ("serial", "both"):
                    env["BLOODOS_HEAVY_SERIAL"] = "1"
                if kind in ("jobs", "both"):
                    env["BLOODOS_BUILD_JOBS"] = "1"
                proc = _run([str(fx["runner"])], cwd=fx["root"], env=env)
                self.assertEqual(proc.returncode, 77, proc.stdout)
                self.assertIn("nested heavy gate refused", proc.stdout)
                self.assertFalse((fx["root"] / ".bloodos/work/map-guest-work").exists())
                self.assertFalse(marker.exists())
                self.assertEqual(_snapshot(fx["parent_tool"]), before_parent)

        # Valid warm cache sees only an isolated symlink view; stop at mocked check failure.
        case = self.case / "valid"
        fx = _write_runner_fixture(case, warm_mode="valid", neutralize=True)
        before_parent = _snapshot(fx["parent_tool"])
        env = _runner_env(fx, case)
        proc = _run([str(fx["runner"])], cwd=fx["root"], env=env)
        self.assertEqual(proc.returncode, 1, proc.stdout)
        self.assertIn("FAIL blood check staged map-guest-v1 kernel", proc.stdout)
        self.assertIn("stopped_at_first_failure", proc.stdout)
        self.assertIn("log_dir=<checkout-scratch>/work/map-guest-work/logs", proc.stdout)
        run_dir = fx["root"] / ".bloodos/work/map-guest-work"
        record = (case / "provision-record.txt").read_text(encoding="utf-8")
        self.assertIn(f"PATCHED_TOOLCHAIN={run_dir}/toolchain-cache", record)
        self.assertIn(f"TOOLCHAIN={fx['parent_tool']}", record)
        self.assertIn(f"VIEW_TARGET={fx['warm_cache'].resolve()}", record)
        self.assertFalse((run_dir / "toolchain-cache").exists())
        self.assertFalse((fx["root"] / ".bloodos/work/team-map-final").exists())
        self.assertEqual(_snapshot(fx["parent_tool"]), before_parent)
        self.assertFalse(
            (fx["parent_tool"] / "freestanding-toolchain/cold-provision-marker").exists()
        )
        logs = run_dir / "logs"
        for present in ("fixtures.log", "generator-check.log", "map-guest-static.log",
                        "oracle.log", "bash.log", "qemu-status-regression.log",
                        "stage.log", "provision.log", "check-kernel.log"):
            self.assertTrue((logs / present).is_file(), present)
        for missing in ("check-early.log", "build-kernel.log", "build-emit.log",
                        "emit-live.log", "check-evidence.log"):
            self.assertFalse((logs / missing).exists(), missing)
        for tok in _raw_tokens(fx):
            self.assertNotIn(tok, proc.stdout)
        for path in logs.iterdir():
            if path.is_file():
                text = path.read_text(encoding="utf-8", errors="replace")
                for tok in _raw_tokens(fx):
                    self.assertNotIn(tok, text, f"{path.name}: {tok}")
        # Runner refuses invalid workspace/work/toolchain overrides path-safely.
        sentinel = fx["root"] / ".bloodos/work/keep.txt"
        sentinel.write_text("keep\n", encoding="utf-8")
        link = fx["root"] / ".bloodos/work/linked"
        link.symlink_to(case, target_is_directory=True)
        for key, bad in (
            ("BLOODOS_MAP_GUEST_WORK", str(fx["root"] / ".bloodos/work")),
            ("BLOODOS_MAP_GUEST_WORK", str(fx["root"] / ".bloodos/work/nested/.bloodos/job")),
            ("BLOODOS_MAP_GUEST_WORK", str(link)),
            ("BLOODOS_WORKSPACE_ROOT", str(fx["parent"])),
            ("BLOODOS_WORKSPACE_ROOT", str(case / "external")),
            ("BLOODOS_TOOLCHAIN", str(fx["root"] / ".bloodos/private/tool")),
            ("BLOODOS_TOOLCHAIN", str(case / "external-tool")),
        ):
            with self.subTest(key=key, bad=bad):
                bad_env = _runner_env(fx, case)
                bad_env[key] = bad
                p2 = _run([str(fx["runner"])], cwd=fx["root"], env=bad_env)
                self.assertEqual(p2.returncode, 2, (key, bad, p2.stdout))
                self.assertTrue(
                    f"invalid {key}" in p2.stdout
                    or f"root discovery escaped {key}" in p2.stdout,
                    p2.stdout,
                )
                self.assertTrue(sentinel.is_file())
                for tok in _raw_tokens(fx):
                    self.assertNotIn(tok, p2.stdout)

    def test_real_warm_helper_read_only_valid_and_fail_closed_negatives(self) -> None:
        helper = LANE / "scripts" / "check_warm_cache.py"
        spec = importlib.util.spec_from_file_location("map_warm_cache_test", helper)
        assert spec is not None and spec.loader is not None
        wc = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(wc)
        case = self.case / "helper"
        case.mkdir()
        root = case / "root"
        anchor = case / "anchor"
        (root / ".bloodos").mkdir(parents=True)
        patch = root / "toolchain/patches/blood-freestanding.patch"
        patch.parent.mkdir(parents=True)
        shutil.copy2(ROOT / "toolchain/patches/blood-freestanding.patch", patch)
        tool = anchor / ".bloodos/toolchains/fake-tool"
        inputs = {
            "tarball": tool / "source/blood-main-full.tar.gz",
            "seed_archive": tool / "blood-0.0.23-linux-x86_64.tar.gz",
            "seed_compiler": tool / "v0.0.23/blood",
            "clang": tool / "temp-deps/root/usr/lib/llvm-21/bin/clang",
            "lld": tool / "temp-deps/root/usr/lib/llvm-21/bin/lld",
        }
        for name, path in inputs.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(f"fake {name}\n", encoding="utf-8")
            if name in ("seed_compiler", "clang", "lld"):
                path.chmod(0o755)
        (inputs["lld"].parent / "ld.lld").symlink_to("lld")
        debs = tool / "temp-deps/debs"
        clang_deb = debs / wc.CLANG_DEB
        lld_deb = debs / wc.LLD_DEB
        debs.mkdir(parents=True)
        clang_deb.write_text("fake clang deb\n", encoding="utf-8")
        lld_deb.write_text("fake lld deb\n", encoding="utf-8")
        constants = {
            "PINNED_PATCH_SHA": _sha_file(patch),
            "PINNED_TARBALL_SHA": _sha_file(inputs["tarball"]),
            "PINNED_SEED_ARCHIVE_SHA": _sha_file(inputs["seed_archive"]),
            "PINNED_SEED_COMPILER_SHA": _sha_file(inputs["seed_compiler"]),
            "PINNED_CLANG_SHA": _sha_file(inputs["clang"]),
            "PINNED_LLD_SHA": _sha_file(inputs["lld"]),
            "PINNED_CLANG_DEB_SHA": _sha_file(clang_deb),
            "PINNED_LLD_DEB_SHA": _sha_file(lld_deb),
        }
        key = (f"{constants['PINNED_PATCH_SHA'][:16]}-"
               f"{constants['PINNED_TARBALL_SHA'][:16]}-"
               f"{constants['PINNED_SEED_COMPILER_SHA'][:16]}")
        legacy = (f"{constants['PINNED_PATCH_SHA'][:16]}-"
                  f"{constants['PINNED_TARBALL_SHA'][:16]}")
        cache = tool / "freestanding-toolchain" / key
        blood = cache / "blood"
        store = cache / "std-store/sysroot.k2"
        blood.parent.mkdir(parents=True, exist_ok=True)
        store.parent.mkdir(parents=True, exist_ok=True)
        blood.write_text("#!/bin/bash\nexit 65\n", encoding="utf-8")
        blood.chmod(0o755)
        store.write_text("fake warm store\n", encoding="utf-8")
        constants["PINNED_COMPILER_SHA"] = _sha_file(blood)
        constants["PINNED_STD_STORE_SHA"] = _sha_file(store)
        stamp = cache / "stamp"
        stamp_lines = [
            f"patch_sha256={constants['PINNED_PATCH_SHA']}",
            f"source_tarball_sha256={constants['PINNED_TARBALL_SHA']}",
            f"seed_archive_sha256={constants['PINNED_SEED_ARCHIVE_SHA']}",
            f"seed_compiler_sha256={constants['PINNED_SEED_COMPILER_SHA']}",
            f"compiler_sha256={constants['PINNED_COMPILER_SHA']}",
            f"std_store_sysroot_sha256={constants['PINNED_STD_STORE_SHA']}",
        ]
        stamp.write_text("\n".join(stamp_lines) + "\n", encoding="utf-8")
        env = {k: v for k, v in _clean_env(case).items()}
        patches = {
            **constants,
            "CACHE_KEY": key,
            "LEGACY_KEY": legacy,
        }
        with mock.patch.multiple(wc, **patches):
            before_root = _snapshot(root)
            before_anchor = _snapshot(anchor)
            got = wc.verify(root, anchor, tool, env)
            self.assertEqual(got.resolve(), cache.resolve())
            self.assertEqual(_snapshot(root), before_root)
            self.assertEqual(_snapshot(anchor), before_anchor)
            # Legacy-key cache is read-only and accepted with full pinned hashes.
            moved = tool / "freestanding-toolchain" / legacy
            shutil.move(cache, moved)
            cache = moved
            stamp = cache / "stamp"
            blood = cache / "blood"
            store = cache / "std-store/sysroot.k2"
            self.assertEqual(wc.verify(root, anchor, tool, env).resolve(), moved.resolve())
            # Absent cache fails closed before any write.
            shutil.rmtree(cache)
            with self.assertRaisesRegex(wc.PreflightError, "missing verified warm freestanding cache"):
                wc.verify(root, anchor, tool, env)
            # Missing pinned input fails closed before any write (valid cache first).
            cache.mkdir(parents=True)
            blood.parent.mkdir(parents=True, exist_ok=True)
            store.parent.mkdir(parents=True, exist_ok=True)
            blood.write_text("#!/bin/bash\nexit 65\n", encoding="utf-8")
            blood.chmod(0o755)
            store.write_text("fake warm store\n", encoding="utf-8")
            stamp.write_text("\n".join(stamp_lines) + "\n", encoding="utf-8")
            original = inputs["tarball"].read_text(encoding="utf-8")
            inputs["tarball"].unlink()
            with self.assertRaisesRegex(wc.PreflightError, "missing pinned input"):
                wc.verify(root, anchor, tool, env)
            inputs["tarball"].write_text(original, encoding="utf-8")
            # Invalid nested .bloodos/private/external/symlink override paths are rejected.
            link_tool = anchor / ".bloodos/toolchains/link-tool"
            link_tool.symlink_to(tool, target_is_directory=True)
            for bad in (
                str(root / ".bloodos/private/cache"),
                str(anchor / ".bloodos/work/nested/.bloodos/cache"),
                str(anchor / ".bloodos/work/nested/private/cache"),
                str(case / "outside"),
                str(link_tool),
            ):
                with self.subTest(bad=bad):
                    with self.assertRaisesRegex(
                        wc.PreflightError, "invalid BLOODOS_PATCHED_TOOLCHAIN"
                    ):
                        wc.verify(root, anchor, tool, {**env, "BLOODOS_PATCHED_TOOLCHAIN": bad})
            out, err = io.StringIO(), io.StringIO()
            bad_override = str(case / "outside-cache")
            with mock.patch.multiple(wc, **patches), \
                    mock.patch.dict(os.environ, {**env,
                                                 "BLOODOS_PATCHED_TOOLCHAIN": bad_override},
                                    clear=True), \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = wc.main(["--root", str(root), "--base", "ignored",
                              "--anchor", str(anchor), "--tool", str(tool)])
            self.assertEqual(rc, 2)
            self.assertIn("invalid BLOODOS_PATCHED_TOOLCHAIN", err.getvalue())
            self.assertNotIn(str(case), out.getvalue() + err.getvalue())


if __name__ == "__main__":
    unittest.main()
