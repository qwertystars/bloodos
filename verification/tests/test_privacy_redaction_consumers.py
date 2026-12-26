#!/usr/bin/env python3
"""Tests for pinned verification privacy-redaction transition consumers.

Run: python3 -B -m unittest discover -s verification/tests -v
Lightweight, streaming file hashes and private scratch only; no Blood/QEMU runs.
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

ROOT = Path(__file__).resolve().parents[2]
CACHE_ROOT = Path.home() / ".cache" / "tmp" / "opencode"


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


COMPAT_CHECK = load_module(
    "compat_privacy_check_test",
    ROOT / "verification/compatibility/privacy_redaction_check.py",
)
INTRO_CHECK = load_module(
    "intro_privacy_check_test",
    ROOT / "verification/introspection/privacy_redaction_check.py",
)


def sha_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def make_mapping_doc(transitions: list[dict], mapping_id: str) -> bytes:
    return (json.dumps({
        "schema": 1,
        "type": "verification_redaction_transition_manifest",
        "mapping_id": mapping_id,
        "date": "2026-12-26",
        "scope": "test transition scope",
        "transitions": transitions,
    }, indent=2) + "\n").encode()


class RealManifestTests(unittest.TestCase):
    def test_compatibility_manifests_pass_with_pinned_transitions(self):
        transitions = COMPAT_CHECK.load_mapping()
        for rel in (
            "verification/compatibility/recheck-evidence/historical-hashes.sha256",
            "verification/compatibility/service-providers-evidence/prior-verification-hashes.sha256",
        ):
            results = COMPAT_CHECK.verify_manifest(ROOT, ROOT / rel, transitions)
            self.assertTrue(results)
            self.assertEqual([], [(r, why) for r, ok, why in results if not ok])
        self.assertIn("verification/compatibility/run.sh", transitions)
        self.assertIn(
            "verification/compatibility/tests/test_recheck.py", transitions
        )

    def test_introspection_manifests_and_r2_inputs_pass(self):
        transitions = INTRO_CHECK.load_mapping()
        for rel in (
            "verification/introspection/evidence-recheck/historical-preserved.sha256",
            "verification/introspection/evidence-r2/historical-preserved.sha256",
            "verification/introspection/evidence-r2/run-inputs.sha256",
        ):
            results = INTRO_CHECK.verify_manifest(ROOT, ROOT / rel, transitions)
            self.assertTrue(results)
            self.assertEqual([], [(r, why) for r, ok, why in results if not ok])
        self.assertIn("verification/introspection/test_recheck.sh", transitions)
        self.assertIn("verification/introspection/test_r2.sh", transitions)


class TamperRejectionTests(unittest.TestCase):
    def setUp(self):
        CACHE_ROOT.mkdir(parents=True, exist_ok=True)
        self.tmp = tempfile.TemporaryDirectory(
            prefix="privacy-consumer-test-", dir=CACHE_ROOT
        )
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def _fixture(self, name: str):
        helper = COMPAT_CHECK if name == "compat" else INTRO_CHECK
        lane = f"verification/{'compatibility' if name == 'compat' else 'introspection'}"
        old = b"historical old content\n"
        new = b"public redacted content\n"
        rel = f"{lane}/evidence/example.log"
        target = self.root / rel
        target.parent.mkdir(parents=True)
        target.write_bytes(new)
        manifest = self.root / f"{name}.sha256"
        manifest.write_text(f"{sha_bytes(old)}  {rel}\n", encoding="utf-8")
        entry = {
            "path": rel,
            "old_sha256": sha_bytes(old),
            "new_sha256": sha_bytes(new),
            "old_bytes": len(old),
            "new_bytes": len(new),
        }
        return helper, lane, rel, old, new, target, manifest, entry

    def test_tampered_mapping_fails_pin(self):
        helper, lane, _rel, _old, _new, _target, _manifest, entry = self._fixture("compat")
        mapping = self.root / "mapping.json"
        raw = make_mapping_doc([entry], helper.MAPPING_ID)
        mapping.write_bytes(raw)
        good = helper.load_mapping(
            mapping,
            pinned_sha256=sha_bytes(raw),
            expected_mapping_id=helper.MAPPING_ID,
            lane_prefix=lane + "/",
        )
        self.assertIn(entry["path"], good)
        tampered = raw.replace(entry["new_sha256"].encode(), ("0" * 64).encode())
        mapping.write_bytes(tampered)
        with self.assertRaises(helper.CheckError):
            helper.load_mapping(
                mapping,
                pinned_sha256=sha_bytes(raw),
                expected_mapping_id=helper.MAPPING_ID,
                lane_prefix=lane + "/",
            )

    def test_unpinned_file_change_fails(self):
        for name in ("compat", "intro"):
            helper, lane, rel, old, new, target, manifest, entry = self._fixture(name)
            mapping = self.root / f"{name}-map.json"
            raw = make_mapping_doc([entry], helper.MAPPING_ID)
            mapping.write_bytes(raw)
            transitions = helper.load_mapping(
                mapping,
                pinned_sha256=sha_bytes(raw),
                expected_mapping_id=helper.MAPPING_ID,
                lane_prefix=lane + "/",
            )
            self.assertTrue(
                all(ok for _r, ok, _why in helper.verify_manifest(self.root, manifest, transitions))
            )
            target.write_bytes(new + b"tamper\n")
            results = helper.verify_manifest(self.root, manifest, transitions)
            self.assertFalse(results[0][1])
            target.write_bytes(old)
            results = helper.verify_manifest(self.root, manifest, transitions)
            self.assertTrue(results[0][1])
            self.assertEqual("unchanged historical hash", results[0][2])

    def test_manifest_claim_mismatch_and_unmapped_change_fail(self):
        helper, lane, rel, old, new, target, manifest, entry = self._fixture("compat")
        transitions = {rel: entry}
        target.write_bytes(new)
        self.assertTrue(helper.verify_manifest(self.root, manifest, transitions)[0][1])
        other_old = b"different historical claim\n"
        manifest.write_text(f"{sha_bytes(other_old)}  {rel}\n", encoding="utf-8")
        self.assertFalse(helper.verify_manifest(self.root, manifest, transitions)[0][1])
        manifest.write_text(f"{sha_bytes(old)}  {rel}\n", encoding="utf-8")
        target.write_bytes(b"unmapped edit\n")
        result = helper.verify_manifest(self.root, manifest, {})
        self.assertFalse(result[0][1])
        self.assertEqual("changed without pinned transition", result[0][2])

    def test_unsafe_mapping_paths_are_rejected(self):
        helper, lane, rel, old, new, _target, _manifest, entry = self._fixture("intro")
        for bad in ("/home/<user>/leak.log", lane + "/../escape.log", "x\\y"):
            bad_entry = dict(entry, path=bad)
            raw = make_mapping_doc([bad_entry], helper.MAPPING_ID)
            mapping = self.root / "bad.json"
            mapping.write_bytes(raw)
            with self.assertRaises(helper.CheckError):
                helper.load_mapping(
                    mapping,
                    pinned_sha256=sha_bytes(raw),
                    expected_mapping_id=helper.MAPPING_ID,
                    lane_prefix=lane + "/",
                )

    def test_duplicate_manifest_entry_rejected(self):
        helper, lane, rel, old, _new, _target, manifest, entry = self._fixture("compat")
        manifest.write_text(
            f"{sha_bytes(old)}  {rel}\n{sha_bytes(old)}  {rel}\n", encoding="utf-8"
        )
        with self.assertRaises(helper.CheckError):
            helper.verify_manifest(self.root, manifest, {rel: entry})

    def test_isolated_lane_copy_runs_without_repo_root_manifest(self):
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        for lane_dir, manifest_rel, helper_rel in (
            (
                "verification/compatibility",
                "verification/compatibility/recheck-evidence/historical-hashes.sha256",
                "verification/compatibility/privacy_redaction_check.py",
            ),
            (
                "verification/introspection",
                "verification/introspection/evidence-recheck/historical-preserved.sha256",
                "verification/introspection/privacy_redaction_check.py",
            ),
        ):
            copy_root = self.root / f"copy-{Path(lane_dir).name}"
            if copy_root.exists():
                shutil.rmtree(copy_root)
            shutil.copytree(ROOT / lane_dir, copy_root / lane_dir)
            self.assertFalse(
                (copy_root / "verification/VERIFICATION-PRIVACY-REDACTION-MANIFEST-20261226.json").exists()
            )
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(copy_root / helper_rel),
                    "--root",
                    str(copy_root),
                    "--manifest",
                    str(copy_root / manifest_rel),
                ],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(0, proc.returncode, proc.stderr)
            self.assertIn(": OK", proc.stdout)


if __name__ == "__main__":
    unittest.main()
