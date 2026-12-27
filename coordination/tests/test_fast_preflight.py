#!/usr/bin/env python3
"""Tests for the coordination early fast-preflight integration.

Covers clean public-HEAD sessions/pipe subset behavior, isolated component
portability, missing/stale/empty fail-closed paths, privacy-safe relative
output, no copied owner policy or private fixtures, and the owner-supplied
introspection receipt interface (mock validator/receipt resources only).
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "coordination" / "scripts" / "fast_preflight.py"
FIXTURES = ROOT / "coordination" / "tests" / "fixtures" / "early-preflight"
EVIDENCE = ROOT / "coordination" / "evidence" / "early-preflight"
TMP_BASE = ROOT / ".bloodos" / "tmp"
INTRO_SCHEMA = "bloodos.introspection.discovery-receipts.v1"
DEFAULT_INTRO_MANIFEST = (
    ROOT / "boot/introspection-guest-v1/fixtures/discovery-receipts/manifest.json"
)
MOCK_VALIDATOR = """\
def validate_guest_output(returncode, output, stderr=None):
    if stderr is None:
        raise ValueError("synthetic requires explicit stream split")
    if returncode != 2 or output != "" or stderr != "SYNTHETIC-GUEST-STDERR\\n":
        raise ValueError("synthetic guest stream/returncode mismatch")
    return {"status": "synthetic_ok"}


def validate_probe_output(returncode, output, expected_names, stderr=None):
    if stderr is None:
        raise ValueError("synthetic requires explicit stream split")
    if returncode != 0 or output != "SYNTHETIC-PROBE-STDOUT\\n" or stderr != "":
        raise ValueError("synthetic probe stream/returncode mismatch")
    if list(expected_names) != ["synthetic.case"]:
        raise ValueError("synthetic expected names mismatch")
    return {"names": ["synthetic.case"]}


POSITIVE_TEST_NAMES = ["synthetic.case"]
"""


def temp_dir() -> tempfile.TemporaryDirectory:
    TMP_BASE.mkdir(parents=True, exist_ok=True)
    return tempfile.TemporaryDirectory(prefix="early-preflight-test-", dir=str(TMP_BASE))


def copy_file(src: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)


def copy_blood_tree(src: Path, dst: Path) -> None:
    for path in sorted(src.rglob("*.blood")):
        copy_file(path, dst / path.relative_to(src))


def write_placeholder(path: Path, text: str = "# isolated test root marker\n") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def build_isolated_root(dest: Path, components: set[str]) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    write_placeholder(dest / "PROJECT.md")
    if "vfs" in components:
        base = ROOT / "boot/vfs-guest-v1"
        copy_file(
            base / "scripts/static_tests.py",
            dest / "boot/vfs-guest-v1/scripts/static_tests.py",
        )
        copy_file(
            base / "scripts/overlay_common.py",
            dest / "boot/vfs-guest-v1/scripts/overlay_common.py",
        )
        copy_file(
            base / "tests/test_ready_resume_regressions.py",
            dest / "boot/vfs-guest-v1/tests/test_ready_resume_regressions.py",
        )
        copy_blood_tree(base / "staging", dest / "boot/vfs-guest-v1/staging")
        write_placeholder(dest / "components/vfs/vfs.blood", "// isolated root marker\n")
        write_placeholder(dest / "coordination/scripts/heavy_job.py")
    if "sessions" in components:
        base = ROOT / "verification/sessions/bounded-storage"
        copy_file(
            base / "tests/test_fixture_owner_regressions.py",
            dest / "verification/sessions/bounded-storage/tests/test_fixture_owner_regressions.py",
        )
        copy_file(
            base / "scripts/compare_lib.py",
            dest / "verification/sessions/bounded-storage/scripts/compare_lib.py",
        )
        copy_file(
            base / "scripts/run_gated.py",
            dest / "verification/sessions/bounded-storage/scripts/run_gated.py",
        )
        copy_blood_tree(
            base / "inputs/deltas",
            dest / "verification/sessions/bounded-storage/inputs/deltas",
        )
        copy_blood_tree(
            base / "inputs/frozen",
            dest / "verification/sessions/bounded-storage/inputs/frozen",
        )
    if "pipe" in components:
        base = ROOT / "components/pipe"
        for name in ("pipe.blood", "demo.blood", "pipe_tests.blood"):
            copy_file(base / name, dest / "components/pipe" / name)
        copy_file(
            base / "scripts/compile_conventions.py",
            dest / "components/pipe/scripts/compile_conventions.py",
        )
        copy_file(
            base / "scripts/public_paths.py",
            dest / "components/pipe/scripts/public_paths.py",
        )


def _sha_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def write_receipts(
    manifest_path: Path,
    *,
    guest_rc: int = 2,
    guest_stdout: str = "",
    guest_stderr: str = "SYNTHETIC-GUEST-STDERR\n",
    probe_rc: int = 0,
    probe_stdout: str = "SYNTHETIC-PROBE-STDOUT\n",
    probe_stderr: str = "",
) -> Path:
    directory = manifest_path.parent
    directory.mkdir(parents=True, exist_ok=True)
    files = {
        "guest.rc.txt": f"{guest_rc}\n",
        "guest.stdout.txt": guest_stdout,
        "guest.stderr.txt": guest_stderr,
        "positive.rc.txt": f"{probe_rc}\n",
        "positive.stdout.txt": probe_stdout,
        "positive.stderr.txt": probe_stderr,
    }
    for name, text in files.items():
        (directory / name).write_text(text, encoding="utf-8")

    def entry(label: str, rc: int, prefix: str) -> dict[str, object]:
        stdout = files[f"{prefix}.stdout.txt"]
        stderr = files[f"{prefix}.stderr.txt"]
        rc_text = files[f"{prefix}.rc.txt"]
        return {
            "returncode": rc,
            "rc_file": f"{prefix}.rc.txt",
            "rc_sha256": _sha_text(rc_text),
            "stdout_file": f"{prefix}.stdout.txt",
            "stdout_sha256": _sha_text(stdout),
            "stdout_bytes": len(stdout.encode("utf-8")),
            "stderr_file": f"{prefix}.stderr.txt",
            "stderr_sha256": _sha_text(stderr),
            "stderr_bytes": len(stderr.encode("utf-8")),
        }

    manifest_path.write_text(
        json.dumps(
            {
                "schema": INTRO_SCHEMA,
                "receipts": {
                    "guest": entry("guest", guest_rc, "guest"),
                    "positive": entry("positive", probe_rc, "positive"),
                },
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    return manifest_path


def refresh_manifest_digests(manifest_path: Path) -> None:
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    directory = manifest_path.parent
    for label in ("guest", "positive"):
        entry = data["receipts"][label]
        for stream in ("stdout", "stderr"):
            name = entry[f"{stream}_file"]
            raw = (directory / name).read_bytes()
            entry[f"{stream}_sha256"] = hashlib.sha256(raw).hexdigest()
            entry[f"{stream}_bytes"] = len(raw)
        rc_name = entry["rc_file"]
        rc_raw = (directory / rc_name).read_bytes()
        entry["rc_sha256"] = hashlib.sha256(rc_raw).hexdigest()
    manifest_path.write_text(
        json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def copy_receipts(src_dir: Path, dst_dir: Path) -> Path:
    shutil.copytree(src_dir, dst_dir)
    return dst_dir / "manifest.json"


def build_mock_introspection_root(dest: Path, *, with_overlay: bool = True) -> Path:
    tools = dest / "boot/introspection-guest-v1/tools"
    tools.mkdir(parents=True, exist_ok=True)
    write_placeholder(dest / "PROJECT.md")
    write_placeholder(tools / "discovery_check.py", MOCK_VALIDATOR)
    if with_overlay:
        write_placeholder(tools / "overlay_common.py", "# synthetic mock overlay placeholder\n")
    return dest


def build_real_introspection_root(dest: Path, receipts_src: Path) -> Path:
    tools_src = ROOT / "boot/introspection-guest-v1/tools"
    tools_dst = dest / "boot/introspection-guest-v1/tools"
    write_placeholder(dest / "PROJECT.md")
    copy_file(tools_src / "discovery_check.py", tools_dst / "discovery_check.py")
    copy_file(tools_src / "overlay_common.py", tools_dst / "overlay_common.py")
    receipts_dst = dest / "boot/introspection-guest-v1/fixtures/discovery-receipts"
    shutil.copytree(receipts_src, receipts_dst)
    return dest


def snapshot_tree(path: Path) -> dict[str, bytes]:
    return {
        p.relative_to(path).as_posix(): p.read_bytes()
        for p in sorted(path.rglob("*"))
        if p.is_file()
    }


def write_side_effect_vfs(root: Path, marker: Path) -> None:
    validator = root / "boot/vfs-guest-v1/scripts/static_tests.py"
    validator.parent.mkdir(parents=True, exist_ok=True)
    validator.write_text(
        "from pathlib import Path\n"
        f"Path({str(marker)!r}).write_text('imported\\n', encoding='utf-8')\n"
        "def array_length_issues(text):\n"
        "    return []\n",
        encoding="utf-8",
    )
    staging = root / "boot/vfs-guest-v1/staging"
    staging.mkdir(parents=True, exist_ok=True)
    (staging / "fixed.blood").write_text("// fixed input\n", encoding="utf-8")
    write_placeholder(root / "PROJECT.md")


def load_owner_discovery_constants() -> object:
    path = ROOT / "boot/introspection-guest-v1/tools/discovery_check.py"
    spec = importlib.util.spec_from_file_location("test_owner_discovery_constants", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def run_fast(
    root: Path,
    args: list[str],
    *,
    cwd: Path | None = None,
) -> subprocess.CompletedProcess:
    TMP_BASE.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env.pop("BLOODOS_WORKSPACE_ROOT", None)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["TMPDIR"] = str(TMP_BASE)
    return subprocess.run(
        [sys.executable, "-B", str(SCRIPT), "--root", str(root), *args],
        cwd=str(cwd or ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


class FastPreflightTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        TMP_BASE.mkdir(parents=True, exist_ok=True)

    def test_no_copied_owner_logic_private_tokens_or_receipt_fixtures(self) -> None:
        forbidden = (
            ".bloodos/" + "work",
            "/" + "home/",
            "probe.cases." + "discovery control",
            "intro_" + "discovery_positive",
        )
        targets = [SCRIPT, Path(__file__), FIXTURES, EVIDENCE]
        files: list[Path] = []
        for target in targets:
            if target.is_file():
                files.append(target)
            elif target.is_dir():
                files.extend(p for p in sorted(target.rglob("*")) if p.is_file())
        for path in files:
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            for token in forbidden:
                self.assertNotIn(token, text, f"{path.relative_to(ROOT)} contains {token!r}")
        fixture_files = [p for p in FIXTURES.rglob("*") if p.is_file()]
        self.assertTrue(fixture_files)
        for path in fixture_files:
            self.assertEqual(path.suffix, ".blood", f"non-input fixture: {path}")

    def test_list_components_public_safe_relative(self) -> None:
        proc = run_fast(ROOT, ["--list-components"])
        out = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, 0, out)
        self.assertIn("pipe: present (components/pipe)", out)
        self.assertIn(
            "sessions: present (verification/sessions/bounded-storage)", out
        )
        self.assertNotIn(str(ROOT), out)
        self.assertNotIn("/" + "home/", out)
        json_proc = run_fast(ROOT, ["--list-components", "--json"])
        self.assertEqual(json_proc.returncode, 0, json_proc.stdout + json_proc.stderr)
        payload = json.loads(json_proc.stdout)
        self.assertTrue(payload["ok"])
        rows = {row["component"]: row for row in payload["components"]}
        self.assertEqual(rows["pipe"]["root"], "components/pipe")
        self.assertEqual(rows["sessions"]["root"], "verification/sessions/bounded-storage")
        for row in rows.values():
            self.assertFalse(row["root"].startswith("/"), row)
            for item in row["missing"]:
                self.assertFalse(item.startswith("/"), item)
                self.assertNotIn(str(ROOT), item)

    def test_clean_public_subset_sessions_and_pipe(self) -> None:
        proc = run_fast(
            ROOT,
            ["--check", "--component", "sessions", "--component", "pipe"],
        )
        out = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, 0, out)
        self.assertIn("PASS pipe_mut_calls", out)
        self.assertIn("PASS sessions_unused_fixture_bindings", out)
        self.assertIn("PASS sessions_filtered_env", out)
        self.assertNotIn("FAIL ", out)

        with temp_dir() as td:
            isolated = Path(td) / "isolated"
            build_isolated_root(isolated, {"sessions", "pipe"})
            iso_proc = run_fast(
                isolated,
                ["--check", "--component", "sessions", "--component", "pipe"],
                cwd=ROOT,
            )
            iso_out = iso_proc.stdout + iso_proc.stderr
            self.assertEqual(iso_proc.returncode, 0, iso_out)
            self.assertIn("PASS pipe_mut_calls", iso_out)
            self.assertIn("PASS sessions_unused_fixture_bindings", iso_out)
            self.assertIn("PASS sessions_filtered_env", iso_out)
            self.assertFalse(list(isolated.rglob("__pycache__")))
            self.assertFalse(list(isolated.rglob("*.pyc")))
            list_proc = run_fast(isolated, ["--list-components"])
            list_out = list_proc.stdout + list_proc.stderr
            self.assertEqual(list_proc.returncode, 0, list_out)
            self.assertIn("pipe: present (components/pipe)", list_out)
            self.assertIn("vfs: missing (boot/vfs-guest-v1)", list_out)
            self.assertIn(
                "introspection: missing (boot/introspection-guest-v1)", list_out
            )
            self.assertNotIn(str(isolated), list_out)

    def test_self_test_clean_subset_and_current(self) -> None:
        with temp_dir() as td:
            isolated = Path(td) / "isolated"
            build_isolated_root(isolated, {"sessions", "pipe"})
            proc = run_fast(isolated, ["--self-test"])
            out = proc.stdout + proc.stderr
            self.assertEqual(proc.returncode, 0, out)
            self.assertNotIn("FAIL ", out)
            for name in (
                "pipe_mut_fixed_clean",
                "pipe_mut_broken_detected",
                "session_unused_fixed_clean",
                "session_unused_broken_detected",
                "session_unused_false_positive_clean",
                "session_filtered_env_clean",
                "intro_receipt_mock_valid_clean",
                "intro_receipt_mock_tampered_rejected",
                "intro_receipt_missing_fails_closed",
            ):
                self.assertIn(f"PASS {name}", out)
            self.assertIn("SKIP vfs_self_test", out)
            self.assertIn("SKIP env_self_test", out)

        current = run_fast(ROOT, ["--self-test"])
        current_out = current.stdout + current.stderr
        self.assertEqual(current.returncode, 0, current_out)
        self.assertNotIn("FAIL ", current_out)
        self.assertIn("PASS pipe_mut_fixed_clean", current_out)
        self.assertIn("PASS session_unused_fixed_clean", current_out)
        self.assertIn("PASS intro_receipt_missing_fails_closed", current_out)
        if (ROOT / "boot/vfs-guest-v1/scripts/static_tests.py").is_file():
            self.assertIn("PASS literal_array_broken_detected", current_out)
            self.assertIn("PASS env_fixed_replace_clean", current_out)
        else:
            self.assertIn("SKIP vfs_self_test", current_out)

    def test_current_available_components(self) -> None:
        if (ROOT / "boot/vfs-guest-v1/scripts/static_tests.py").is_file():
            proc = run_fast(ROOT, ["--check", "--component", "vfs"])
            out = proc.stdout + proc.stderr
            self.assertEqual(proc.returncode, 0, out)
            self.assertIn("PASS vfs_literal_array_lengths", out)
            self.assertIn("PASS vfs_inherited_env", out)

    def test_current_introspection_fail_closed_or_owner_receipts(self) -> None:
        if not (ROOT / "boot/introspection-guest-v1/tools/discovery_check.py").is_file():
            self.skipTest("introspection component not deployed in this checkout")
        proc = run_fast(ROOT, ["--check", "--component", "introspection"])
        out = proc.stdout + proc.stderr
        if DEFAULT_INTRO_MANIFEST.is_file():
            self.assertEqual(proc.returncode, 0, out)
            self.assertIn("PASS introspection_receipt", out)
        else:
            self.assertNotEqual(proc.returncode, 0, out)
            self.assertIn("FAIL introspection_receipts_missing", out)
            self.assertIn("receipts missing", out)
            self.assertNotIn("PASS introspection_receipt", out)

    def test_real_receipts_reject_swapped_headers_streams_and_digest_tamper(self) -> None:
        if not DEFAULT_INTRO_MANIFEST.is_file():
            self.skipTest("owner discovery receipts not deployed in this checkout")
        owner = load_owner_discovery_constants()
        source_dir = DEFAULT_INTRO_MANIFEST.parent
        with temp_dir() as td:
            valid_root = build_real_introspection_root(
                Path(td) / "valid-isolated", source_dir
            )
            proc = run_fast(valid_root, ["--check", "--component", "introspection"])
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("PASS introspection_receipt", proc.stdout + proc.stderr)

            cases = []

            def case_root(name: str) -> tuple[Path, Path]:
                root = build_real_introspection_root(Path(td) / name, source_dir)
                manifest = (
                    root
                    / "boot/introspection-guest-v1/fixtures/discovery-receipts/manifest.json"
                )
                return root, manifest

            # Guest header swapped with positive-control header.
            root, manifest = case_root("swapped-guest-header")
            guest_err = manifest.parent / "guest.stderr.txt"
            guest_err.write_text(
                guest_err.read_text(encoding="utf-8").replace(
                    owner.ZERO_TEST_HEADER, owner.POSITIVE_TEST_HEADER
                ),
                encoding="utf-8",
            )
            refresh_manifest_digests(manifest)
            cases.append(
                (root, "guest zero-test receipt rejected", "swapped positive-control header")
            )
            # Positive header swapped with zero-test header.
            root, manifest = case_root("swapped-positive-header")
            positive_out = manifest.parent / "positive.stdout.txt"
            positive_out.write_text(
                positive_out.read_text(encoding="utf-8").replace(
                    owner.POSITIVE_TEST_HEADER, owner.ZERO_TEST_HEADER
                ),
                encoding="utf-8",
            )
            refresh_manifest_digests(manifest)
            cases.append(
                (root, "probe positive receipt rejected", "swapped zero-test header")
            )
            # Guest stdout/stderr streams swapped.
            root, manifest = case_root("swapped-guest-stream")
            guest_stdout = manifest.parent / "guest.stdout.txt"
            guest_stderr = manifest.parent / "guest.stderr.txt"
            stdout_bytes = guest_stdout.read_bytes()
            stderr_bytes = guest_stderr.read_bytes()
            guest_stdout.write_bytes(stderr_bytes)
            guest_stderr.write_bytes(stdout_bytes)
            refresh_manifest_digests(manifest)
            cases.append(
                (root, "guest zero-test receipt rejected", "unexpected stdout")
            )
            # Positive stdout/stderr streams swapped.
            root, manifest = case_root("swapped-positive-stream")
            positive_stdout = manifest.parent / "positive.stdout.txt"
            positive_stderr = manifest.parent / "positive.stderr.txt"
            stdout_bytes = positive_stdout.read_bytes()
            stderr_bytes = positive_stderr.read_bytes()
            positive_stdout.write_bytes(stderr_bytes)
            positive_stderr.write_bytes(stdout_bytes)
            refresh_manifest_digests(manifest)
            cases.append(
                (root, "probe positive receipt rejected", "unexpected stderr")
            )
            # Digest tamper without updating manifest fails before validation.
            root, manifest = case_root("tampered-digest")
            raw = (manifest.parent / "guest.stderr.txt").read_bytes()
            (manifest.parent / "guest.stderr.txt").write_bytes(b"X" + raw[1:])
            cases.append((root, "digest mismatch", "guest.stderr.txt"))

            for root, expected_a, expected_b in cases:
                proc = run_fast(root, ["--check", "--component", "introspection"])
                out = proc.stdout + proc.stderr
                self.assertNotEqual(proc.returncode, 0, out)
                self.assertIn("FAIL introspection_receipt", out)
                self.assertIn(expected_a, out)
                self.assertIn(expected_b, out)

    def test_missing_component_and_no_selection_fail_closed(self) -> None:
        with temp_dir() as td:
            isolated = Path(td) / "isolated"
            build_isolated_root(isolated, {"sessions", "pipe"})
            all_proc = run_fast(isolated, ["--check", "--all"])
            all_out = all_proc.stdout + all_proc.stderr
            self.assertNotEqual(all_proc.returncode, 0, all_out)
            self.assertIn("vfs_inputs_present", all_out)
            self.assertIn("introspection_inputs_present", all_out)
            self.assertIn("component root missing", all_out)
        no_sel = run_fast(ROOT, ["--check"])
        self.assertNotEqual(no_sel.returncode, 0, no_sel.stdout + no_sel.stderr)
        self.assertIn("component_selection", no_sel.stdout + no_sel.stderr)

    def test_introspection_mock_receipt_interface(self) -> None:
        with temp_dir() as td:
            root = build_mock_introspection_root(Path(td) / "isolated")
            default_manifest = (
                root
                / "boot/introspection-guest-v1/fixtures/discovery-receipts/manifest.json"
            )
            write_receipts(default_manifest)
            proc = run_fast(root, ["--check", "--component", "introspection"])
            out = proc.stdout + proc.stderr
            self.assertEqual(proc.returncode, 0, out)
            self.assertIn("PASS introspection_receipt", out)

            shutil.rmtree(default_manifest.parent)
            missing_proc = run_fast(root, ["--check", "--component", "introspection"])
            missing_out = missing_proc.stdout + missing_proc.stderr
            self.assertNotEqual(missing_proc.returncode, 0, missing_out)
            self.assertIn("FAIL introspection_receipts_missing", missing_out)
            self.assertIn("receipts missing", missing_out)

            write_receipts(default_manifest, probe_stdout="SYNTHETIC-TAMPERED\n")
            tampered = run_fast(root, ["--check", "--component", "introspection"])
            tampered_out = tampered.stdout + tampered.stderr
            self.assertNotEqual(tampered.returncode, 0, tampered_out)
            self.assertIn("FAIL introspection_receipt", tampered_out)
            self.assertIn("probe positive receipt rejected", tampered_out)

            write_receipts(default_manifest, guest_rc=1)
            wrong_rc = run_fast(root, ["--check", "--component", "introspection"])
            wrong_rc_out = wrong_rc.stdout + wrong_rc.stderr
            self.assertNotEqual(wrong_rc.returncode, 0, wrong_rc_out)
            self.assertIn("guest zero-test receipt rejected", wrong_rc_out)

            default_manifest.write_text('{"schema": "wrong"}\n', encoding="utf-8")
            invalid = run_fast(root, ["--check", "--component", "introspection"])
            self.assertNotEqual(invalid.returncode, 0, invalid.stdout + invalid.stderr)
            self.assertIn("introspection receipts invalid", invalid.stdout + invalid.stderr)

    def test_missing_and_stale_validators_fail(self) -> None:
        with temp_dir() as td:
            root = Path(td) / "isolated"
            build_isolated_root(root, {"sessions", "pipe"})
            (root / "verification/sessions/bounded-storage/tests/test_fixture_owner_regressions.py").unlink()
            missing_proc = run_fast(root, ["--check", "--component", "sessions"])
            missing_out = missing_proc.stdout + missing_proc.stderr
            self.assertNotEqual(missing_proc.returncode, 0, missing_out)
            self.assertIn("sessions_inputs_present", missing_out)
            self.assertIn("required file missing", missing_out)

        with temp_dir() as td:
            root = Path(td) / "isolated"
            build_isolated_root(root, {"sessions"})
            validator = (
                root
                / "verification/sessions/bounded-storage/tests/test_fixture_owner_regressions.py"
            )
            validator.write_text(
                "# synthetic stale validator without unused_non_underscore_locals\n",
                encoding="utf-8",
            )
            stale_proc = run_fast(root, ["--check", "--component", "sessions"])
            stale_out = stale_proc.stdout + stale_proc.stderr
            self.assertNotEqual(stale_proc.returncode, 0, stale_out)
            self.assertIn("stale validator", stale_out)
            self.assertIn("unused_non_underscore_locals", stale_out)

        with temp_dir() as td:
            root = Path(td) / "isolated"
            build_isolated_root(root, {"pipe"})
            validator = root / "components/pipe/scripts/compile_conventions.py"
            validator.write_text(
                "# synthetic stale validator without check_lane_sources\n",
                encoding="utf-8",
            )
            stale_proc = run_fast(root, ["--check", "--component", "pipe"])
            stale_out = stale_proc.stdout + stale_proc.stderr
            self.assertNotEqual(stale_proc.returncode, 0, stale_out)
            self.assertIn("stale validator", stale_out)
            self.assertIn("check_lane_sources", stale_out)

            (root / "components/pipe/scripts/public_paths.py").unlink()
            dep_proc = run_fast(root, ["--check", "--component", "pipe"])
            dep_out = dep_proc.stdout + dep_proc.stderr
            self.assertNotEqual(dep_proc.returncode, 0, dep_out)
            self.assertIn("required file missing", dep_out)

    def test_self_test_partial_component_inputs_fail_closed(self) -> None:
        cases = (
            (
                {"vfs"},
                "boot/vfs-guest-v1/tests/test_ready_resume_regressions.py",
                "vfs_inputs_present",
                ("vfs_self_test", "env_self_test"),
            ),
            (
                {"vfs"},
                "boot/vfs-guest-v1/scripts/static_tests.py",
                "vfs_inputs_present",
                ("vfs_self_test", "env_self_test"),
            ),
            (
                {"sessions"},
                "verification/sessions/bounded-storage/scripts/run_gated.py",
                "sessions_inputs_present",
                ("session_self_test", "session_filtered_env_clean"),
            ),
            (
                {"pipe"},
                "components/pipe/pipe.blood",
                "pipe_inputs_present",
                ("pipe_self_test",),
            ),
        )
        for components, rel, expected_row, forbidden_skips in cases:
            with self.subTest(rel=rel), temp_dir() as td:
                root = Path(td) / "isolated"
                build_isolated_root(root, components)
                (root / rel).unlink()
                proc = run_fast(root, ["--self-test"])
                out = proc.stdout + proc.stderr
                self.assertNotEqual(proc.returncode, 0, out)
                self.assertIn(f"FAIL {expected_row}", out)
                self.assertIn(f"required file missing: {rel}", out)
                for skip_name in forbidden_skips:
                    self.assertNotIn(f"SKIP {skip_name}", out)

        with temp_dir() as td:
            root = Path(td) / "isolated"
            build_isolated_root(root, {"pipe"})
            shutil.rmtree(root / "components/pipe")
            (root / "components/pipe").mkdir()
            proc = run_fast(root, ["--self-test"])
            out = proc.stdout + proc.stderr
            self.assertNotEqual(proc.returncode, 0, out)
            self.assertIn("FAIL pipe_inputs_present", out)
            self.assertIn("required file missing", out)
            self.assertNotIn("SKIP pipe_self_test", out)

    def test_self_test_absent_component_roots_still_skip(self) -> None:
        cases = (
            (
                {"pipe"},
                (
                    "SKIP vfs_self_test",
                    "SKIP env_self_test",
                    "SKIP session_self_test",
                    "SKIP session_filtered_env_clean",
                    "PASS pipe_mut_fixed_clean",
                    "PASS pipe_mut_broken_detected",
                    "PASS pipe_annotation_broken_detected",
                ),
            ),
            (
                {"vfs"},
                (
                    "PASS literal_array_broken_detected",
                    "PASS env_replace_leak_rejected",
                    "PASS env_inherit_drop_rejected",
                    "SKIP pipe_self_test",
                    "SKIP session_self_test",
                    "SKIP session_filtered_env_clean",
                ),
            ),
        )
        for components, expected in cases:
            with self.subTest(components=sorted(components)), temp_dir() as td:
                root = Path(td) / "isolated"
                build_isolated_root(root, components)
                proc = run_fast(root, ["--self-test"])
                out = proc.stdout + proc.stderr
                self.assertEqual(proc.returncode, 0, out)
                self.assertNotIn("FAIL ", out)
                for token in expected:
                    self.assertIn(token, out)

    def test_self_test_rejects_wrong_defect_identities(self) -> None:
        with temp_dir() as td:
            root = Path(td) / "vfs-isolated"
            build_isolated_root(root, {"vfs"})
            (root / "boot/vfs-guest-v1/scripts/static_tests.py").write_text(
                "def array_length_issues(text):\n"
                "    if 'ReservedRange' in text:\n"
                "        return [\n"
                "            {'line': 1, 'length': 'WRONG', 'text': '[a]'},\n"
                "            {'line': 2, 'length': 'WRONG', 'text': '[b]'},\n"
                "            {'line': 3, 'length': 'WRONG', 'text': '[c]'},\n"
                "        ]\n"
                "    return []\n",
                encoding="utf-8",
            )
            proc = run_fast(root, ["--self-test"])
            out = proc.stdout + proc.stderr
            self.assertNotEqual(proc.returncode, 0, out)
            self.assertIn("FAIL literal_array_broken_detected", out)

        with temp_dir() as td:
            root = Path(td) / "pipe-isolated"
            build_isolated_root(root, {"pipe"})
            (root / "components/pipe/scripts/compile_conventions.py").write_text(
                "LANE = None\n"
                "def check_lane_sources():\n"
                "    return {}, [], ['unrelated synthetic failure']\n",
                encoding="utf-8",
            )
            proc = run_fast(root, ["--self-test"])
            out = proc.stdout + proc.stderr
            self.assertNotEqual(proc.returncode, 0, out)
            self.assertIn("FAIL pipe_mut_broken_detected", out)
            self.assertIn("FAIL pipe_annotation_broken_detected", out)

        with temp_dir() as td:
            root = Path(td) / "sessions-isolated"
            build_isolated_root(root, {"sessions"})
            (root / "verification/sessions/bounded-storage/tests/test_fixture_owner_regressions.py").write_text(
                "def unused_non_underscore_locals(text):\n"
                "    return ['wrong:c0']\n",
                encoding="utf-8",
            )
            proc = run_fast(root, ["--self-test"])
            out = proc.stdout + proc.stderr
            self.assertNotEqual(proc.returncode, 0, out)
            self.assertIn("FAIL session_unused_broken_detected", out)

    def test_cli_precise_defect_identities_vfs_pipe_sessions(self) -> None:
        with temp_dir() as td:
            root = Path(td) / "vfs-bad"
            build_isolated_root(root, {"vfs"})
            copy_file(
                FIXTURES / "broken/vfs/nonliteral_array.blood",
                root / "boot/vfs-guest-v1/staging/broken.blood",
            )
            proc = run_fast(root, ["--check", "--component", "vfs"])
            out = proc.stdout + proc.stderr
            self.assertNotEqual(proc.returncode, 0, out)
            self.assertIn("FAIL vfs_literal_array_lengths", out)
            for expected in (
                "broken.blood:3: nonliteral array length "
                "'VFS_RESERVATION_CAPACITY' in "
                "[ReservedRange; VFS_RESERVATION_CAPACITY]",
                "broken.blood:7: nonliteral array length "
                "'VFS_RESERVATION_CAPACITY' in "
                "[ReservedRange { start: 0u64, end: 0u64 }; "
                "VFS_RESERVATION_CAPACITY]",
                "broken.blood:11: nonliteral array length "
                "'vfs.VFS_RESERVATION_CAPACITY' in "
                "[vfs.ReservedRange { start: 0u64, end: 0u64 }; "
                "vfs.VFS_RESERVATION_CAPACITY]",
            ):
                self.assertIn(expected, out)
            self.assertIn("PASS vfs_inherited_env", out)

        pipe_cases = (
            (
                "demo.blood",
                "p.read(bob, read_b, mut out5)",
                "p.read(bob, read_b, out5)",
                "FAIL pipe_mut_calls: demo.blood:28: missing call-site mut: "
                "p.read(bob, read_b, out5); found .read call without call-site mut",
                "Option<ipc.HandleId>",
            ),
            (
                "pipe.blood",
                "let next: Option<ipc.HandleId> = match find_any_handle(p, cur) {",
                "let next = match find_any_handle(p, cur) {",
                "FAIL pipe_mut_calls: missing Option<ipc.HandleId> "
                "expected-type annotation in handle_referenced_by_live; "
                "Option annotation/helper shape mismatch",
                "missing call-site mut",
            ),
        )
        for filename, old, new, expected_line, absent in pipe_cases:
            with self.subTest(filename=filename), temp_dir() as td:
                root = Path(td) / "pipe-bad"
                build_isolated_root(root, {"pipe"})
                target = root / "components/pipe" / filename
                text = target.read_text(encoding="utf-8")
                self.assertIn(old, text)
                target.write_text(text.replace(old, new, 1), encoding="utf-8")
                proc = run_fast(root, ["--check", "--component", "pipe"])
                out = proc.stdout + proc.stderr
                self.assertNotEqual(proc.returncode, 0, out)
                self.assertIn(expected_line, out)
                self.assertNotIn(absent, out)

        with temp_dir() as td:
            root = Path(td) / "sessions-bad"
            build_isolated_root(root, {"sessions"})
            copy_file(
                FIXTURES / "broken/session/unused_binding.blood",
                root / "verification/sessions/bounded-storage/inputs/deltas/broken.blood",
            )
            proc = run_fast(root, ["--check", "--component", "sessions"])
            out = proc.stdout + proc.stderr
            self.assertNotEqual(proc.returncode, 0, out)
            self.assertIn(
                "FAIL sessions_unused_fixture_bindings: broken.blood: "
                "bare unused create_session binding:c0; broken.blood: "
                "bare unused create_session binding:cap1; broken.blood: "
                "bare unused create_session binding:cap2",
                out,
            )
            self.assertIn("PASS sessions_filtered_env", out)

    def test_environment_negative_controls_fail_closed(self) -> None:
        env_rel = "boot/vfs-guest-v1/tests/test_ready_resume_regressions.py"
        env_old = (
            "def run(argv, cwd=None, env=None, replace_env=False):\n"
            "    e = {} if replace_env else dict(os.environ)"
        )
        for label, replacement, expected in (
            (
                "leak",
                "def run(argv, cwd=None, env=None, replace_env=False):\n"
                "    e = dict(os.environ)",
                "FAIL vfs_inherited_env: replace_env leaked ambient env: "
                "{'BLOODOS_HEAVY_SERIAL': '1', 'BLOODOS_BUILD_JOBS': '1', "
                "'BLOODOS_ENV_PROBE': 'ambient', 'EXPLICIT': 'explicit'}",
            ),
            (
                "drop",
                "def run(argv, cwd=None, env=None, replace_env=False):\n"
                "    e = {}",
                "FAIL vfs_inherited_env: default inheritance changed: "
                "{'BLOODOS_HEAVY_SERIAL': None, 'BLOODOS_BUILD_JOBS': None, "
                "'BLOODOS_ENV_PROBE': None, 'EXPLICIT': 'explicit'}",
            ),
        ):
            with self.subTest(vfs=label), temp_dir() as td:
                root = Path(td) / "vfs-env-bad"
                build_isolated_root(root, {"vfs"})
                target = root / env_rel
                text = target.read_text(encoding="utf-8")
                self.assertIn(env_old, text)
                target.write_text(text.replace(env_old, replacement, 1), encoding="utf-8")
                proc = run_fast(root, ["--check", "--component", "vfs"])
                out = proc.stdout + proc.stderr
                self.assertNotEqual(proc.returncode, 0, out)
                self.assertIn(expected, out)
                self.assertIn("PASS vfs_literal_array_lengths", out)

        runner_rel = "verification/sessions/bounded-storage/scripts/run_gated.py"
        for label, body, expected in (
            (
                "leak",
                "def filtered_env(base_env=None):\n"
                "    return dict(base_env or {})\n",
                "FAIL sessions_filtered_env: inherited override not stripped: "
                "BLOODOS_HEAVY_SERIAL; inherited override not stripped: "
                "BLOOD_CACHE_DIR; inherited override not stripped: PYTHONPATH",
            ),
            (
                "drop",
                "def filtered_env(base_env=None):\n"
                "    return {}\n",
                "FAIL sessions_filtered_env: safe env changed: SAFE; "
                "safe env changed: HOME",
            ),
        ):
            with self.subTest(sessions=label), temp_dir() as td:
                root = Path(td) / "sessions-env-bad"
                build_isolated_root(root, {"sessions"})
                (root / runner_rel).write_text(body, encoding="utf-8")
                proc = run_fast(root, ["--check", "--component", "sessions"])
                out = proc.stdout + proc.stderr
                self.assertNotEqual(proc.returncode, 0, out)
                self.assertIn(expected, out)
                self.assertIn("PASS sessions_unused_fixture_bindings", out)

    def test_empty_and_stale_checkers_fail_closed(self) -> None:
        with temp_dir() as td:
            root = Path(td) / "vfs-empty"
            build_isolated_root(root, {"vfs"})
            staging = root / "boot/vfs-guest-v1/staging"
            for path in sorted(staging.rglob("*.blood")):
                path.unlink()
            proc = run_fast(root, ["--check", "--component", "vfs"])
            out = proc.stdout + proc.stderr
            self.assertNotEqual(proc.returncode, 0, out)
            self.assertIn(
                "FAIL vfs_literal_array_lengths: missing requested inputs: "
                "no .blood files under boot/vfs-guest-v1/staging",
                out,
            )
            self.assertIn("PASS vfs_inherited_env", out)

        with temp_dir() as td:
            root = Path(td) / "vfs-stale-validator"
            build_isolated_root(root, {"vfs"})
            (root / "boot/vfs-guest-v1/scripts/static_tests.py").write_text(
                "# stale validator\n", encoding="utf-8"
            )
            proc = run_fast(root, ["--check", "--component", "vfs"])
            out = proc.stdout + proc.stderr
            self.assertNotEqual(proc.returncode, 0, out)
            self.assertIn(
                "FAIL vfs_literal_array_lengths: AttributeError: stale validator: "
                "static_tests.py lacks array_length_issues",
                out,
            )
            self.assertIn("PASS vfs_inherited_env", out)

        with temp_dir() as td:
            root = Path(td) / "vfs-stale-env"
            build_isolated_root(root, {"vfs"})
            (root / "boot/vfs-guest-v1/tests/test_ready_resume_regressions.py").write_text(
                "# stale env helper\n", encoding="utf-8"
            )
            proc = run_fast(root, ["--check", "--component", "vfs"])
            out = proc.stdout + proc.stderr
            self.assertNotEqual(proc.returncode, 0, out)
            self.assertIn(
                "FAIL vfs_inherited_env: AttributeError: stale helper: "
                "test_ready_resume_regressions.py lacks run",
                out,
            )
            self.assertIn("PASS vfs_literal_array_lengths", out)

        with temp_dir() as td:
            root = Path(td) / "pipe-empty"
            build_isolated_root(root, {"pipe"})
            (root / "components/pipe/pipe_tests.blood").write_text(
                "", encoding="utf-8"
            )
            proc = run_fast(root, ["--check", "--component", "pipe"])
            out = proc.stdout + proc.stderr
            self.assertNotEqual(proc.returncode, 0, out)
            self.assertIn(
                "FAIL pipe_mut_calls: pipe_tests.blood: unexpected read call "
                "count 0; total read call count 7 != 38",
                out,
            )

        with temp_dir() as td:
            root = Path(td) / "sessions-empty-frozen"
            build_isolated_root(root, {"sessions"})
            frozen = root / "verification/sessions/bounded-storage/inputs/frozen"
            for path in sorted(frozen.rglob("*.blood")):
                path.unlink()
            proc = run_fast(root, ["--check", "--component", "sessions"])
            out = proc.stdout + proc.stderr
            self.assertNotEqual(proc.returncode, 0, out)
            self.assertIn(
                "FAIL sessions_unused_fixture_bindings: missing requested inputs: "
                "no .blood files under "
                "['verification/sessions/bounded-storage/inputs/frozen']",
                out,
            )
            self.assertIn("PASS sessions_filtered_env", out)

        with temp_dir() as td:
            root = Path(td) / "sessions-stale-runner"
            build_isolated_root(root, {"sessions"})
            (root / "verification/sessions/bounded-storage/scripts/run_gated.py").write_text(
                "# stale runner\n", encoding="utf-8"
            )
            proc = run_fast(root, ["--check", "--component", "sessions"])
            out = proc.stdout + proc.stderr
            self.assertNotEqual(proc.returncode, 0, out)
            self.assertIn(
                "FAIL sessions_filtered_env: AttributeError: stale validator: "
                "run_gated.py lacks filtered_env",
                out,
            )
            self.assertIn("PASS sessions_unused_fixture_bindings", out)

    def test_missing_empty_inputs_and_overlay_fail_closed(self) -> None:
        with temp_dir() as td:
            root = Path(td) / "isolated"
            build_isolated_root(root, {"sessions"})
            shutil.rmtree(root / "verification/sessions/bounded-storage/inputs/deltas")
            proc = run_fast(root, ["--check", "--component", "sessions"])
            out = proc.stdout + proc.stderr
            self.assertNotEqual(proc.returncode, 0, out)
            self.assertIn("sessions_inputs_present", out)
            self.assertIn("fixture root missing", out)

        with temp_dir() as td:
            root = Path(td) / "isolated"
            build_isolated_root(root, {"sessions"})
            deltas = root / "verification/sessions/bounded-storage/inputs/deltas"
            shutil.rmtree(deltas)
            deltas.mkdir(parents=True)
            proc = run_fast(root, ["--check", "--component", "sessions"])
            out = proc.stdout + proc.stderr
            self.assertNotEqual(proc.returncode, 0, out)
            self.assertIn("no .blood files", out)

        with temp_dir() as td:
            root = Path(td) / "isolated"
            build_isolated_root(root, {"pipe"})
            (root / "components/pipe/demo.blood").unlink()
            proc = run_fast(root, ["--check", "--component", "pipe"])
            out = proc.stdout + proc.stderr
            self.assertNotEqual(proc.returncode, 0, out)
            self.assertIn("pipe_inputs_present", out)
            self.assertIn("required file missing", out)

        with temp_dir() as td:
            root = build_mock_introspection_root(Path(td) / "isolated")
            (root / "boot/introspection-guest-v1/tools/overlay_common.py").unlink()
            write_receipts(
                root
                / "boot/introspection-guest-v1/fixtures/discovery-receipts/manifest.json"
            )
            proc = run_fast(root, ["--check", "--component", "introspection"])
            out = proc.stdout + proc.stderr
            self.assertNotEqual(proc.returncode, 0, out)
            self.assertIn("introspection_inputs_present", out)
            self.assertIn("required file missing", out)

    def test_explicit_subset_isolation(self) -> None:
        with temp_dir() as td:
            root = Path(td) / "isolated"
            build_isolated_root(root, {"sessions", "pipe"})
            pipe_proc = run_fast(root, ["--check", "--component", "pipe"])
            pipe_out = pipe_proc.stdout + pipe_proc.stderr
            self.assertEqual(pipe_proc.returncode, 0, pipe_out)
            self.assertIn("PASS pipe_mut_calls", pipe_out)
            self.assertNotIn("sessions_unused_fixture_bindings", pipe_out)
            sess_proc = run_fast(root, ["--check", "--component", "sessions"])
            sess_out = sess_proc.stdout + sess_proc.stderr
            self.assertEqual(sess_proc.returncode, 0, sess_out)
            self.assertIn("PASS sessions_unused_fixture_bindings", sess_out)
            self.assertIn("PASS sessions_filtered_env", sess_out)
            self.assertNotIn("pipe_mut_calls", sess_out)

    def test_root_containment_rejects_outside_traversal_and_symlink_parent(self) -> None:
        with temp_dir() as td:
            base = Path(td)
            marker = base / "imported.marker"
            real = base / "real/isolated"
            write_side_effect_vfs(real, marker)
            link = base / "linked"
            link.symlink_to(real.parent, target_is_directory=True)
            proc = run_fast(link / "isolated", ["--check", "--component", "vfs"])
            out = proc.stdout + proc.stderr
            self.assertNotEqual(proc.returncode, 0, out)
            self.assertIn("symlinked path component", out)
            self.assertFalse(marker.exists())

            traversal = Path(str(real) + "/../isolated")
            proc = run_fast(traversal, ["--check", "--component", "vfs"])
            out = proc.stdout + proc.stderr
            self.assertNotEqual(proc.returncode, 0, out)
            self.assertTrue(
                "traversal" in out or "non-canonical" in out, out
            )
            self.assertFalse(marker.exists())

            proc = run_fast(ROOT / "coordination", ["--list-components"])
            out = proc.stdout + proc.stderr
            self.assertNotEqual(proc.returncode, 0, out)
            self.assertIn("approved isolated local copy", out)
            self.assertFalse(marker.exists())

            proc = run_fast(TMP_BASE, ["--list-components"])
            out = proc.stdout + proc.stderr
            self.assertNotEqual(proc.returncode, 0, out)
            self.assertIn("approved .bloodos/tmp isolated copy", out)

    def test_scratch_symlink_rejected_before_import_or_outside_write(self) -> None:
        for variant in ("dot_bloodos", "tmp"):
            with self.subTest(variant=variant), temp_dir() as td:
                base = Path(td)
                root = base / "isolated"
                marker = base / "imported.marker"
                write_side_effect_vfs(root, marker)
                outside = base / "outside"
                outside.mkdir()
                (outside / "KEEP").write_text("keep\n", encoding="utf-8")
                before = snapshot_tree(outside)
                if variant == "dot_bloodos":
                    (root / ".bloodos").symlink_to(outside, target_is_directory=True)
                else:
                    (root / ".bloodos").mkdir()
                    (root / ".bloodos/tmp").symlink_to(outside, target_is_directory=True)
                proc = run_fast(root, ["--self-test"])
                out = proc.stdout + proc.stderr
                self.assertNotEqual(proc.returncode, 0, out)
                self.assertIn("symlinked repository scratch path", out)
                self.assertIn("preflight_exception", out)
                self.assertFalse(marker.exists(), "validator imported before scratch rejection")
                self.assertEqual(snapshot_tree(outside), before)
                self.assertFalse((outside / "tmp").exists())

    def test_component_and_receipt_symlink_parents_rejected_before_import(self) -> None:
        with temp_dir() as td:
            base = Path(td)
            root = base / "isolated"
            root.mkdir()
            write_placeholder(root / "PROJECT.md")
            outside = base / "outside"
            (outside / "scripts").mkdir(parents=True)
            marker = base / "imported.marker"
            (outside / "scripts/compile_conventions.py").write_text(
                "from pathlib import Path\n"
                f"Path({str(marker)!r}).write_text('imported\\n', encoding='utf-8')\n"
                "def check_lane_sources():\n"
                "    return {}, [], []\n",
                encoding="utf-8",
            )
            (outside / "scripts/public_paths.py").write_text("", encoding="utf-8")
            for name in ("pipe.blood", "demo.blood", "pipe_tests.blood"):
                (outside / name).write_text("// x\n", encoding="utf-8")
            (root / "components").mkdir()
            (root / "components/pipe").symlink_to(outside, target_is_directory=True)
            before = snapshot_tree(outside)
            proc = run_fast(root, ["--check", "--component", "pipe"])
            out = proc.stdout + proc.stderr
            self.assertNotEqual(proc.returncode, 0, out)
            self.assertIn("symlinked path component", out)
            self.assertFalse(marker.exists(), "pipe validator imported through symlink")
            self.assertEqual(snapshot_tree(outside), before)

        with temp_dir() as td:
            base = Path(td)
            root = base / "isolated"
            build_mock_introspection_root(root)
            marker = base / "imported.marker"
            (root / "boot/introspection-guest-v1/tools/discovery_check.py").write_text(
                "from pathlib import Path\n"
                f"Path({str(marker)!r}).write_text('imported\\n', encoding='utf-8')\n"
                "def validate_guest_output(returncode, output, stderr=None):\n"
                "    return {}\n"
                "def validate_probe_output(returncode, output, expected_names, stderr=None):\n"
                "    return {}\n"
                "POSITIVE_TEST_NAMES = []\n",
                encoding="utf-8",
            )
            outside = base / "outside"
            outside.mkdir()
            (outside / "KEEP").write_text("keep\n", encoding="utf-8")
            write_receipts(outside / "manifest.json")
            before = snapshot_tree(outside)
            fixtures = root / "boot/introspection-guest-v1/fixtures"
            fixtures.mkdir(parents=True)
            (fixtures / "discovery-receipts").symlink_to(
                outside, target_is_directory=True
            )
            proc = run_fast(root, ["--check", "--component", "introspection"])
            out = proc.stdout + proc.stderr
            self.assertNotEqual(proc.returncode, 0, out)
            self.assertIn("symlinked path component", out)
            self.assertFalse(marker.exists(), "introspection validator imported through symlink")
            self.assertEqual(snapshot_tree(outside), before)

    def test_vfs_missing_source_root_and_isolated_portability(self) -> None:
        if not (ROOT / "boot/vfs-guest-v1/scripts/static_tests.py").is_file():
            self.skipTest("VFS component not deployed in this checkout")
        with temp_dir() as td:
            root = Path(td) / "isolated"
            build_isolated_root(root, {"vfs"})
            shutil.rmtree(root / "boot/vfs-guest-v1/staging")
            proc = run_fast(root, ["--check", "--component", "vfs"])
            out = proc.stdout + proc.stderr
            self.assertNotEqual(proc.returncode, 0, out)
            self.assertIn("vfs_inputs_present", out)
            self.assertIn("source root missing", out)

        with temp_dir() as td:
            root = Path(td) / "isolated"
            build_isolated_root(root, {"vfs", "sessions", "pipe"})
            proc = run_fast(
                root,
                [
                    "--check",
                    "--component",
                    "vfs",
                    "--component",
                    "sessions",
                    "--component",
                    "pipe",
                ],
            )
            out = proc.stdout + proc.stderr
            self.assertEqual(proc.returncode, 0, out)
            self.assertIn("PASS vfs_literal_array_lengths", out)
            self.assertIn("PASS vfs_inherited_env", out)
            self.assertIn("PASS pipe_mut_calls", out)
            self.assertIn("PASS sessions_unused_fixture_bindings", out)
            self.assertFalse(list(root.rglob("__pycache__")))
            self.assertFalse(list(root.rglob("*.pyc")))


if __name__ == "__main__":
    unittest.main()
