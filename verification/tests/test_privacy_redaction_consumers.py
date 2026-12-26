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

def _bloodos_checkout_root(script_file):
    start = Path(script_file).resolve().parent
    best = None
    for parent in (start, *start.parents):
        if (parent / ".bloodos").is_dir():
            best = parent
    if best is None:
        raise SystemExit(f"cannot locate checkout .bloodos root from {script_file}")
    return best


def _bloodos_validate_path(value, root, checkout, label):
    raw = Path(value)
    if not raw.is_absolute():
        if any(part in ("", ".", "..") for part in raw.parts):
            raise SystemExit(f"invalid {label}: traversal/relative path: {raw}")
        raw = root / raw
    if any(part in ("", ".", "..") for part in raw.parts[1:]):
        raise SystemExit(f"invalid {label}: traversal path: {raw}")
    if raw.is_symlink():
        raise SystemExit(f"invalid {label}: symlink path: {raw}")
    resolved = raw.resolve(strict=False)
    if resolved != raw:
        raise SystemExit(f"invalid {label}: symlink/non-canonical path: {raw}")
    bloodos = checkout / ".bloodos"
    private = bloodos / "private"
    if resolved == bloodos or resolved == private or resolved.is_relative_to(private):
        raise SystemExit(f"invalid {label}: private/root .bloodos path: {raw}")
    if not resolved.is_relative_to(bloodos):
        raise SystemExit(f"invalid {label}: outside checkout .bloodos: {raw}")
    return resolved


def _bloodos_workspace_root(default_root, checkout):
    raw_value = os.environ.get("BLOODOS_WORKSPACE_ROOT")
    cand = Path(raw_value) if raw_value is not None else Path(default_root)
    if not cand.is_absolute():
        raise SystemExit(f"invalid BLOODOS_WORKSPACE_ROOT: must be absolute: {cand}")
    if any(part in ("", ".", "..") for part in cand.parts[1:]):
        raise SystemExit(f"invalid BLOODOS_WORKSPACE_ROOT: traversal: {cand}")
    if not cand.is_dir() or cand.is_symlink():
        raise SystemExit(f"invalid BLOODOS_WORKSPACE_ROOT: missing/symlink: {cand}")
    if cand.resolve(strict=True) != cand:
        raise SystemExit(f"invalid BLOODOS_WORKSPACE_ROOT: symlink/non-canonical: {cand}")
    if cand == checkout:
        return cand
    bloodos = checkout / ".bloodos"
    private = bloodos / "private"
    if cand == bloodos or cand == private or cand.is_relative_to(private):
        raise SystemExit(f"invalid BLOODOS_WORKSPACE_ROOT: private/root .bloodos: {cand}")
    if not cand.is_relative_to(bloodos):
        raise SystemExit(f"invalid BLOODOS_WORKSPACE_ROOT: must be checkout root or isolated copy under .bloodos: {cand}")
    return cand


def _bloodos_ensure_dir(path, label):
    if path.is_symlink():
        raise SystemExit(f"invalid {label}: symlink path: {path}")
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    resolved = path.resolve(strict=True)
    if resolved != path:
        raise SystemExit(f"invalid {label}: symlink/non-canonical dir: {path}")
    return resolved


def _bloodos_private_dir(root, checkout, subdir, label):
    path = _bloodos_validate_path(Path(root) / ".bloodos" / subdir, root, checkout, label)
    return _bloodos_ensure_dir(path, label)


def _bloodos_tmp_base(root, checkout, env_name=None):
    if env_name is not None and env_name in os.environ:
        base = _bloodos_validate_path(os.environ[env_name], root, checkout, env_name)
        return _bloodos_ensure_dir(base, env_name)
    return _bloodos_private_dir(root, checkout, "tmp", "tmp")

_DEFAULT_ROOT = Path(__file__).resolve().parents[2]
_BLOODOS_CHECKOUT_ROOT = _bloodos_checkout_root(Path(__file__))
ROOT = _bloodos_workspace_root(_DEFAULT_ROOT, _BLOODOS_CHECKOUT_ROOT)


def _private_tmp_base() -> Path:
    _bloodos_private_dir(ROOT, _BLOODOS_CHECKOUT_ROOT, "cache", "cache")
    tmp = _bloodos_private_dir(ROOT, _BLOODOS_CHECKOUT_ROOT, "tmp", "tmp")
    for key in ("TMPDIR", "TMP", "TEMP"):
        os.environ[key] = str(tmp)
    tempfile.tempdir = str(tmp)
    return tmp


CACHE_ROOT = _private_tmp_base()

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
        for rel in (
            "verification/compatibility/run.sh",
            "verification/compatibility/tests/test_recheck.py",
            "verification/compatibility/scripts/verify.py",
            "verification/compatibility/scripts/recheck.py",
            "verification/compatibility/scripts/run-historical.sh",
        ):
            self.assertIn(rel, transitions)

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
        for rel in (
            "verification/introspection/test.sh",
            "verification/introspection/test_recheck.sh",
            "verification/introspection/test_r2.sh",
            "components/introspection/README.md",
            "components/introspection/AGENTS.md",
        ):
            self.assertIn(rel, transitions)


class TamperRejectionTests(unittest.TestCase):
    def setUp(self):
        CACHE_ROOT.mkdir(parents=True, exist_ok=True)
        self.tmp = tempfile.TemporaryDirectory(
            prefix="privacy-consumer-test-", dir=CACHE_ROOT
        )
        self.root = Path(self.tmp.name)
        self.assertTrue(self.root.resolve().is_relative_to(CACHE_ROOT.resolve()))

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

    def test_introspection_component_docs_exact_paths_only(self):
        helper = INTRO_CHECK
        old = b"old component docs\n"
        new = b"migrated component docs\n"
        reflected = {}
        for rel in ("components/introspection/README.md", "components/introspection/AGENTS.md"):
            target = self.root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(new)
            reflected[rel] = {
                "path": rel,
                "old_sha256": sha_bytes(old + rel.encode()),
                "new_sha256": sha_bytes(new),
                "old_bytes": len(old) + len(rel.encode()),
                "new_bytes": len(new),
            }
        raw = make_mapping_doc(list(reflected.values()), helper.MAPPING_ID)
        mapping = self.root / "intro-exact.json"
        mapping.write_bytes(raw)
        loaded = helper.load_mapping(
            mapping,
            pinned_sha256=sha_bytes(raw),
            expected_mapping_id=helper.MAPPING_ID,
        )
        self.assertEqual(set(reflected), set(loaded))
        for bad_rel in (
            "components/introspection/README-other.md",
            "components/introspection/sub/README.md",
        ):
            bad_entry = dict(next(iter(reflected.values())), path=bad_rel)
            bad_raw = make_mapping_doc([bad_entry], helper.MAPPING_ID)
            mapping.write_bytes(bad_raw)
            with self.assertRaises(helper.CheckError):
                helper.load_mapping(
                    mapping,
                    pinned_sha256=sha_bytes(bad_raw),
                    expected_mapping_id=helper.MAPPING_ID,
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
