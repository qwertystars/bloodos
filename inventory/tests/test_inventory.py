#!/usr/bin/env python3
"""Tests for the BloodOS inventory pipeline.

Run: python3 -m unittest discover -s inventory/tests -v
"""

from __future__ import annotations

import collections
import copy
import gzip
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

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

INVENTORY = Path(__file__).resolve().parent.parent
_BLOODOS_CHECKOUT_ROOT = _bloodos_checkout_root(Path(__file__))


def _private_tmp_base() -> Path:
    root = _bloodos_workspace_root(INVENTORY.parent, _BLOODOS_CHECKOUT_ROOT)
    _bloodos_private_dir(root, _BLOODOS_CHECKOUT_ROOT, "cache", "cache")
    tmp = _bloodos_private_dir(root, _BLOODOS_CHECKOUT_ROOT, "tmp", "tmp")
    for key in ("TMPDIR", "TMP", "TEMP"):
        os.environ[key] = str(tmp)
    tempfile.tempdir = str(tmp)
    return tmp


_TMP_BASE = _private_tmp_base()
SCRIPTS = INVENTORY / "scripts"
sys.path.insert(0, str(SCRIPTS))
import build_inventory  # noqa: E402
import fetch_primary  # noqa: E402
import verify_external_trust  # noqa: E402

DIST = INVENTORY / "dist"


def read_json(path: Path) -> dict:
    return json.loads(path.read_text())


def iter_jsonl_gz(path: Path):
    with gzip.open(path, "rt", encoding="utf-8") as f:
        for line in f:
            yield json.loads(line)


def hash_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def shadow_primary(tmp: Path) -> None:
    """Create a lightweight symlink mirror of the primary tree for tamper tests."""
    src_root = INVENTORY / "primary"
    dst_root = tmp / "primary"
    for src in src_root.rglob("*"):
        rel = src.relative_to(src_root)
        dst = dst_root / rel
        if src.is_dir():
            dst.mkdir(parents=True, exist_ok=True)
        else:
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.symlink_to(src)


def replace_shadow(path: Path, data: bytes) -> None:
    if path.is_symlink() or path.exists():
        path.unlink()
    path.write_bytes(data)


class UnitParsingTests(unittest.TestCase):
    def test_debian_version_compare(self):
        ordered = [
            "0", "1.0~~", "1.0~", "1.0~rc1", "1.0", "1.0-1", "1.0-2",
            "1.0+", "1.0+git", "1.0.0", "2.0", "1:0.0",
        ]
        for i, a in enumerate(ordered):
            for j, b in enumerate(ordered):
                expected = (i > j) - (i < j)
                actual = build_inventory.debian_version_compare(a, b)
                self.assertEqual((actual > 0) - (actual < 0), expected, f"{a} vs {b}: {actual}")
        self.assertEqual(build_inventory.debian_version_compare("1.0-1", "1.0-1"), 0)
        self.assertLess(build_inventory.debian_version_compare("1.0~rc1", "1.0"), 0)

    def test_constraint_operators_and_provides(self):
        self.assertTrue(build_inventory.constraint_matches("1.2", ">>", "1.1"))
        self.assertFalse(build_inventory.constraint_matches("1.2", ">>", "1.2"))
        self.assertTrue(build_inventory.constraint_matches("1.2", "=", "1.2"))
        self.assertTrue(build_inventory.constraint_matches(None, None, None))
        self.assertFalse(build_inventory.constraint_matches(None, ">=", "1"))
        self.assertTrue(build_inventory.constraint_matches("1:2.0", ">=", "2.0"))

    def test_relation_parser_handles_alternatives_and_qualifiers(self):
        clauses = build_inventory.parse_relation_field(
            "foo:any (>= 1.2) | bar (= 2:3.0), baz [amd64] <!nocheck>"
        )
        self.assertEqual(len(clauses), 2)
        alts = clauses[0]["alternatives"]
        self.assertEqual(len(alts), 2)
        self.assertEqual(alts[0]["name"], "foo")
        self.assertEqual(alts[0]["arch_qualifier"], "any")
        self.assertEqual(alts[0]["constraint_op"], ">=")
        self.assertEqual(alts[0]["constraint_version"], "1.2")
        self.assertEqual(alts[1]["name"], "bar")
        self.assertEqual(alts[1]["constraint_version"], "2:3.0")
        alt2 = clauses[1]["alternatives"][0]
        self.assertEqual(alt2["architecture_restriction"], "amd64")
        self.assertEqual(alt2["profile_restriction"], "!nocheck")
        self.assertTrue(build_inventory.arch_restriction_matches("amd64"))
        self.assertFalse(build_inventory.arch_restriction_matches("arm64"))

    def test_provides_parser(self):
        provides = build_inventory.parse_provides("mail-transport-agent, foo (= 1.2), bar:any")
        self.assertEqual([p["name"] for p in provides], ["mail-transport-agent", "foo", "bar"])
        self.assertIsNone(provides[0]["version"])
        self.assertEqual(provides[1]["version"], "1.2")


class SourceAuthenticationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lock = read_json(INVENTORY / "sources.lock.json")
        cls.summary = read_json(DIST / "summary.json")
        cls.coverage = read_json(DIST / "coverage.json")
        cls.build_lock = read_json(DIST / "build.lock.json")

    def test_authentic_primary_chain(self):
        self.assertEqual(self.lock["target"]["architecture"], "amd64")
        self.assertEqual(self.lock["target"]["version_id"], "26.04")
        self.assertEqual(self.lock["target"]["codename"], "resolute")
        self.assertEqual(self.lock["target"]["point_release"], "26.04.1")
        verified = fetch_primary.verify_release_chain(self.lock, verify_files=True)
        self.assertEqual(verified["hashes_checked"], len(self.lock["files"]))
        for suite in self.lock["suites"]:
            self.assertEqual(verified["archive_suites"][suite]["indexes"], 8)
        self.assertEqual(verified["cdimage"]["key_fingerprint"], self.lock["signing"]["cd_key_fingerprint"])

    def test_lock_hashes_match_raw_files(self):
        for entry in self.lock["files"]:
            path = INVENTORY / entry["path"]
            self.assertTrue(path.is_file(), entry["path"])
            self.assertEqual(hash_file(path), entry["sha256"], entry["path"])
            if entry["bytes"]:
                self.assertEqual(path.stat().st_size, entry["bytes"], entry["path"])
        self.assertEqual(self.summary["input_lock"]["sha256"], hash_file(INVENTORY / "sources.lock.json"))

    def test_index_tamper_is_rejected_by_lock_and_signed_release(self):
        lock = copy.deepcopy(self.lock)
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            shadow_primary(tmp)
            tampered_rel = "primary/archive/resolute-backports/main/binary-amd64/Packages.xz"
            target = tmp / tampered_rel
            data = target.read_bytes() + b"tamper"
            replace_shadow(target, data)
            with self.assertRaisesRegex(RuntimeError, "sha256 mismatch"):
                fetch_primary.verify_release_chain(lock, verify_files=True, inv=tmp)
            # Even if a bad lock is updated to match the tampered bytes, the
            # signed Release checksum must still reject it.
            for entry in lock["files"]:
                if entry["path"] == tampered_rel:
                    entry["sha256"] = hash_file(target)
                    entry["bytes"] = target.stat().st_size
            with self.assertRaisesRegex(RuntimeError, "signed checksum mismatch"):
                fetch_primary.verify_release_chain(lock, verify_files=True, inv=tmp)

    def test_keyring_and_signature_chain_tamper_rejected(self):
        cases = [
            ("primary/keys/ubuntu-archive-keyring.gpg", b"not an OpenPGP keyring", "gpgv verification failed"),
            ("primary/archive/resolute/InRelease", b"not a clearsigned file", "gpgv verification failed"),
            ("primary/archive/resolute/Release", None, "Release does not match signed InRelease body"),
            ("primary/cdimage/SHA256SUMS.gpg", b"not a detached signature", "gpgv verification failed"),
            ("primary/cdimage/SHA256SUMS", None, "gpgv verification failed"),
        ]
        for rel, replacement, forged_failure in cases:
            with self.subTest(rel=rel), tempfile.TemporaryDirectory() as td:
                tmp = Path(td)
                shadow_primary(tmp)
                target = tmp / rel
                if replacement is None:
                    original = target.read_bytes()
                    data = original + (b"tampered\n" if rel.endswith("Release") else b"\n# tampered\n")
                else:
                    data = replacement
                replace_shadow(target, data)
                lock = copy.deepcopy(self.lock)
                with self.assertRaisesRegex(RuntimeError, "sha256.*match"):
                    fetch_primary.verify_release_chain(lock, verify_files=True, inv=tmp)
                for entry in lock["files"]:
                    if entry["path"] == rel:
                        entry["sha256"] = hash_file(target)
                        entry["bytes"] = target.stat().st_size
                with self.assertRaisesRegex(RuntimeError, forged_failure):
                    fetch_primary.verify_release_chain(lock, verify_files=True, inv=tmp)

    def test_manifest_and_list_are_lock_only_unsigned_side_files(self):
        sha_text = (INVENTORY / "primary/cdimage/SHA256SUMS").read_text()
        signed_names = [line.split(None, 1)[1].strip().lstrip("*") for line in sha_text.splitlines() if line.strip()]
        self.assertTrue(signed_names)
        self.assertTrue(all(not n.endswith((".manifest", ".list")) for n in signed_names))
        self.assertTrue(all(n.endswith((".iso", ".wsl")) for n in signed_names))
        side_files = [
            "primary/cdimage/ubuntu-26.04.1-desktop-amd64.manifest",
            "primary/cdimage/ubuntu-26.04.1-desktop-amd64.list",
            "primary/cdimage/ubuntu-26.04.1-live-server-amd64.manifest",
            "primary/cdimage/ubuntu-26.04.1-live-server-amd64.list",
            "primary/cdimage/ubuntu-26.04.1-wsl-amd64.manifest",
        ]
        for rel in side_files:
            with self.subTest(rel=rel), tempfile.TemporaryDirectory() as td:
                tmp = Path(td)
                shadow_primary(tmp)
                target = tmp / rel
                replace_shadow(target, target.read_bytes() + b"\n")
                lock = copy.deepcopy(self.lock)
                with self.assertRaisesRegex(RuntimeError, "sha256 mismatch"):
                    fetch_primary.verify_release_chain(lock, verify_files=True, inv=tmp)
                # Unsigned side files are locked only by the repo-local lock:
                # forging that hash makes verification pass (documented trust boundary).
                for entry in lock["files"]:
                    if entry["path"] == rel:
                        entry["sha256"] = hash_file(target)
                        entry["bytes"] = target.stat().st_size
                verified = fetch_primary.verify_release_chain(lock, verify_files=True, inv=tmp)
                self.assertEqual(verified["hashes_checked"], len(lock["files"]))

    def test_trust_anchors_and_lock_reference(self):
        keyring_entry = next(f for f in self.lock["files"] if f["kind"] == "keyring")
        self.assertEqual(keyring_entry["url"], "")
        self.assertIn("/usr/share/keyrings/ubuntu-archive-keyring.gpg", self.lock["signing"]["keyring_host_source"])
        self.assertEqual(self.lock["signing"]["archive_key_fingerprint"],
                         "F6ECB3762474EDA9D21B7022871920D1991BC93C")
        self.assertEqual(self.lock["signing"]["cd_key_fingerprint"],
                         "843938DF228D22F7B3742BC0D94AA3F0EFE21092")


class ExternalTrustAnchorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.prov = verify_external_trust.load_provenance(verify_external_trust.PROVENANCE_PATH)

    def test_external_anchor_verification_uses_os_keyring_and_distinguishes_locks(self):
        result = verify_external_trust.verify_external_trust()
        self.assertEqual(result["status"], "verified")
        self.assertEqual(result["provisioning"]["package"], "ubuntu-keyring")
        self.assertTrue(result["provisioning"]["dpkg_package_provenance_matched"])
        self.assertEqual(result["external_keyring"]["sha256"], self.prov["keyring"]["sha256"])
        self.assertEqual(result["external_keyring"]["md5"], self.prov["keyring"]["md5"])
        self.assertTrue(result["external_keyring"]["in_dpkg_list"])
        self.assertTrue(result["external_keyring"]["md5_matches_dpkg"])
        self.assertEqual(result["external_removed_keyring"]["md5"], self.prov["removed_keyring"]["md5"])
        self.assertTrue(result["repository_keyring"]["matches_external_trusted_keyring"])
        self.assertTrue(result["repository_keyring"]["lock_keyring_entry_matches_external"])
        self.assertEqual(result["signers"]["archive"]["fingerprint"],
                         self.prov["keyring"]["archive_signer_fingerprint"])
        self.assertEqual(result["signers"]["cd"]["fingerprint"],
                         self.prov["keyring"]["cd_signer_fingerprint"])
        self.assertTrue(result["signers"]["archive"]["absent_from_external_removed_keyring"])
        self.assertTrue(result["signers"]["cd"]["absent_from_external_removed_keyring"])
        self.assertEqual(result["signatures_verified_against_external_keyring"]["archive_inrelease_count"], 4)
        self.assertTrue(result["signatures_verified_against_external_keyring"]["cd_sha256sums_detached"])
        self.assertEqual(result["signatures_verified_against_external_keyring"]["full_repo_chain_files_checked"], 48)
        self.assertEqual(result["signatures_verified_against_external_keyring"]["full_repo_chain_indexes_checked"], 32)
        lv = result["locks_vs_signatures"]
        self.assertFalse(lv["repo_lock_is_cryptographic_signature"])
        self.assertEqual(len(lv["unsigned_lock_only_side_files"]), 5)
        self.assertFalse(result["offline_boundary"]["network_required"])
        self.assertTrue(result["offline_boundary"]["default_fetch_primary_uses_repo_keyring_and_lock"])
        self.assertTrue(result["offline_boundary"]["external_anchor_required_for_this_command"])
        self.assertTrue(result["trust_assumptions"])
        self.assertTrue(result["remaining_limits"])

    def test_keyring_substitution_rejected_against_external_anchor(self):
        self.assertEqual(verify_external_trust.verify_external_trust()["status"], "verified")
        # Use a valid OpenPGP keyring (the package's removed-key keyring) as a
        # substituted attacker keyring: invalid bytes are already covered elsewhere.
        removed_keyring = Path(self.prov["removed_keyring"]["path"])
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            shadow_primary(tmp)
            (tmp / "sources.lock.json").write_text((INVENTORY / "sources.lock.json").read_text())
            replace_shadow(tmp / verify_external_trust.fetch_primary.KEYRING_REL,
                           removed_keyring.read_bytes())
            with self.assertRaisesRegex(RuntimeError, "repository keyring substitution rejected"):
                verify_external_trust.verify_external_trust(inventory_root=tmp)
        with self.assertRaisesRegex(RuntimeError, "external trusted keyring (size|sha256) mismatch"):
            verify_external_trust.verify_external_trust(keyring_path=removed_keyring)
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            shadow_primary(tmp)
            lock = json.loads((INVENTORY / "sources.lock.json").read_text())
            lock["signing"]["archive_key_fingerprint"] = lock["signing"]["cd_key_fingerprint"]
            (tmp / "sources.lock.json").write_text(json.dumps(lock, indent=2, sort_keys=True) + "\n")
            with self.assertRaisesRegex(RuntimeError, "lock archive signing fingerprint does not match external anchor"):
                verify_external_trust.verify_external_trust(inventory_root=tmp)
        with self.assertRaisesRegex(RuntimeError, "removed-keyring"):
            verify_external_trust.assert_signer_not_removed(
                self.prov["keyring"]["archive_signer_fingerprint"],
                {self.prov["keyring"]["archive_signer_fingerprint"]},
            )

    def test_external_trust_missing_files_fail_closed(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cases = [
                ("keyring_path", tmp / "missing-keyring.gpg", "missing external trusted keyring"),
                ("removed_keyring_path", tmp / "missing-removed.gpg", "missing external removed-keyring"),
                ("dpkg_status_path", tmp / "missing-status", "missing dpkg status database"),
                ("dpkg_md5sums_path", tmp / "missing-md5sums", "missing dpkg package md5sums"),
                ("dpkg_file_list_path", tmp / "missing-list", "missing dpkg package file list"),
            ]
            for keyword, path, message in cases:
                with self.subTest(keyword=keyword), self.assertRaisesRegex(RuntimeError, message):
                    verify_external_trust.verify_external_trust(**{keyword: path})
            with self.assertRaisesRegex(RuntimeError, "missing external anchor provenance"):
                verify_external_trust.verify_external_trust(provenance_path=tmp / "missing-provenance.json")
            proc = subprocess.run(
                [sys.executable, "-B", str(SCRIPTS / "verify_external_trust.py"),
                 "--keyring", str(tmp / "missing-keyring.gpg")],
                capture_output=True, text=True,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("external trust verification failed", proc.stderr)
            self.assertNotIn('"status": "verified"', proc.stdout)

    def test_external_trust_mismatched_provenance_fails_closed(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            source_keyring = Path(self.prov["keyring"]["path"])
            tampered = bytearray(source_keyring.read_bytes())
            tampered[-1] ^= 0x01
            bad_keyring = tmp / "tampered-keyring.gpg"
            bad_keyring.write_bytes(bytes(tampered))
            with self.assertRaisesRegex(RuntimeError, "external trusted keyring sha256 mismatch"):
                verify_external_trust.verify_external_trust(keyring_path=bad_keyring)

            bad_md5 = tmp / "md5sums"
            bad_md5.write_text(Path(self.prov["provisioning"]["dpkg_md5sums_path"]).read_text() + "\n")
            with self.assertRaisesRegex(RuntimeError, "dpkg package md5sums sha256 mismatch"):
                verify_external_trust.verify_external_trust(dpkg_md5sums_path=bad_md5)

            bad_list = tmp / "file-list"
            bad_list.write_text(Path(self.prov["provisioning"]["dpkg_file_list_path"]).read_text() + "\n")
            with self.assertRaisesRegex(RuntimeError, "dpkg package file list sha256 mismatch"):
                verify_external_trust.verify_external_trust(dpkg_file_list_path=bad_list)

            altered_prov = copy.deepcopy(self.prov)
            altered_prov["provisioning"]["version"] = "0.0.0"
            altered_path = tmp / "provenance.json"
            altered_path.write_text(json.dumps(altered_prov, indent=2, sort_keys=True) + "\n")
            with self.assertRaisesRegex(RuntimeError, "dpkg package Version mismatch"):
                verify_external_trust.verify_external_trust(provenance_path=altered_path)

    def test_external_trust_docs_and_provenance_preserved(self):
        self.assertEqual(self.prov["type"], "external_trust_anchor_provenance")
        self.assertIn("trust/external-anchor.json", (INVENTORY / "PROVENANCE.md").read_text())
        self.assertIn("verify_external_trust.py", (INVENTORY / "README.md").read_text())
        self.assertIn("verify_external_trust.py", (INVENTORY / "GAPS.md").read_text())
        coverage = read_json(DIST / "coverage.json")
        trust = next(g for g in coverage["gaps"] if g["id"] == "G-TRUST-01")
        # Preserve default offline-boundary caveat and prior schema/evidence.
        self.assertIs(trust["observed"]["external_trust_source_verified_in_suite"], False)
        self.assertIs(trust["observed"]["manifests_individually_signed"], False)


class ScopeEnforcementTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lock = read_json(INVENTORY / "sources.lock.json")

    def _assert_rejected(self, mutate, regex: str) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            shadow_primary(tmp)
            lock = copy.deepcopy(self.lock)
            mutate(lock)
            lock_text = json.dumps(lock, indent=2, sort_keys=True) + "\n"
            (tmp / "sources.lock.json").write_text(lock_text)
            with self.subTest(mode="default"), self.assertRaisesRegex(RuntimeError, regex):
                fetch_primary.verify_release_chain(lock, verify_files=True, inv=tmp)
            with self.subTest(mode="explicit"), self.assertRaisesRegex(RuntimeError, regex):
                verify_external_trust.verify_external_trust(inventory_root=tmp)

    def test_real_lock_passes_scope_validation(self):
        fetch_primary.validate_baseline_scope(copy.deepcopy(self.lock))

    def test_scope_evidence_matches_fixed_baseline_constants(self):
        evidence = read_json(INVENTORY / "trust/scope-evidence.json")
        baseline = evidence["baseline"]
        self.assertEqual(baseline["architecture"], fetch_primary.ARCHITECTURE)
        self.assertEqual(baseline["suites"], fetch_primary.SUITES)
        self.assertEqual(baseline["components"], fetch_primary.COMPONENTS)
        self.assertEqual(baseline["indexes"], fetch_primary.INDEXES)
        self.assertEqual(baseline["media_paths"],
                         [f"primary/cdimage/{name}" for name in fetch_primary.CD_FILES])
        self.assertEqual(baseline["expected_file_count"], 48)
        self.assertEqual(baseline["expected_archive_file_count"], 40)
        self.assertEqual(baseline["expected_archive_index_count"], 32)
        self.assertEqual(baseline["expected_unsigned_side_files"],
                         [name for name in fetch_primary.CD_FILES
                          if name.endswith((".manifest", ".list"))])
        self.assertEqual(evidence["expected_entries"], fetch_primary.planned_entries())

    def test_missing_suite_or_unexpected_suite_rejected(self):
        self._assert_rejected(lambda lock: lock["suites"].remove("resolute-backports"),
                              "lock suite scope mismatch")
        def drop_suite_and_files(lock):
            lock["suites"].remove("resolute-backports")
            lock["files"] = [e for e in lock["files"] if e.get("suite") != "resolute-backports"]
        self._assert_rejected(drop_suite_and_files, "lock suite scope mismatch")

    def test_omitted_or_substituted_index_rejected(self):
        self._assert_rejected(lambda lock: lock["indexes"].pop("source"),
                              "lock index scope mismatch")
        self._assert_rejected(
            lambda lock: lock["indexes"].__setitem__("binary", "binary-amd64v3/Packages.xz"),
            "lock index scope mismatch",
        )
        def omit_index_file_entry(lock):
            lock["files"] = [
                e for e in lock["files"]
                if not (e.get("kind") == "archive-source-index"
                        and e.get("suite") == "resolute"
                        and e.get("component") == "universe")
            ]
        self._assert_rejected(omit_index_file_entry, "lock missing expected file path")
        self._assert_rejected(
            lambda lock: lock["files"].__setitem__(
                next(i for i, e in enumerate(lock["files"]) if e.get("kind") == "archive-binary-index"),
                {**lock["files"][next(i for i, e in enumerate(lock["files"])
                                     if e.get("kind") == "archive-binary-index")],
                 "path": "primary/archive/resolute/main/binary-arm64/Packages.xz"},
            ),
            "lock unexpected file path",
        )

    def test_duplicate_suite_component_index_media_and_file_entries_rejected(self):
        def duplicate_suite(lock):
            lock["suites"].append("resolute")
        self._assert_rejected(duplicate_suite, "lock suite scope mismatch")
        def duplicate_component(lock):
            lock["components"].append("main")
        self._assert_rejected(duplicate_component, "lock component scope mismatch")
        self._assert_rejected(lambda lock: lock["cd_files"].append(lock["cd_files"][0]),
                              "lock media cd_files side-file scope mismatch")
        def duplicate_file_entry(lock):
            lock["files"].append(copy.deepcopy(lock["files"][5]))
        self._assert_rejected(duplicate_file_entry, "lock duplicate file entry path")
        def duplicate_cd_entry_list(lock):
            lock["cd_files"].pop()  # incomplete side file list
        self._assert_rejected(duplicate_cd_entry_list, "lock media cd_files side-file scope mismatch")

    def test_substituted_bindings_and_unexpected_paths_rejected(self):
        def wrong_suite_binding(lock):
            entry = next(e for e in lock["files"] if e.get("kind") == "archive-inrelease")
            entry["suite"] = "resolute-backports"
        self._assert_rejected(wrong_suite_binding, "lock file binding mismatch")

        def wrong_kind_binding(lock):
            entry = next(e for e in lock["files"] if e.get("kind") == "cd-file")
            entry["kind"] = "archive-release"
        self._assert_rejected(wrong_kind_binding, "lock file binding mismatch")

        def wrong_component_binding(lock):
            entry = next(e for e in lock["files"] if e.get("kind") == "archive-binary-index")
            entry["component"] = "multiverse"
        self._assert_rejected(wrong_component_binding, "lock file binding mismatch")

        def wrong_media_name_binding(lock):
            entry = next(e for e in lock["files"] if e.get("path", "").endswith(".manifest"))
            entry["name"] = "ubuntu-26.04.1-desktop-amd64.list"
        self._assert_rejected(wrong_media_name_binding, "lock file binding mismatch")

        def extra_architecture_binding(lock):
            lock["files"][0]["architecture"] = "arm64"
        self._assert_rejected(extra_architecture_binding, "lock file binding mismatch")

        def wrong_target_architecture(lock):
            lock["target"]["architecture"] = "arm64"
        self._assert_rejected(wrong_target_architecture, "lock target architecture mismatch")

        def unexpected_extra_path(lock):
            lock["files"].append({
                "path": "primary/archive/resolute/extra-index",
                "kind": "archive-binary-index",
                "suite": "resolute",
                "component": "main",
                "sha256": "0" * 64,
                "bytes": 1,
                "url": "",
            })
        self._assert_rejected(unexpected_extra_path, "lock unexpected file path in scope")

        def substituted_media_path(lock):
            entry = next(e for e in lock["files"] if e.get("path", "").endswith(".manifest"))
            entry["path"] = "primary/cdimage/unexpected.manifest"
        self._assert_rejected(substituted_media_path, "lock unexpected file path in scope")

    def test_incomplete_side_file_lists_rejected(self):
        def drop_manifest_from_cd_files(lock):
            lock["cd_files"].remove("ubuntu-26.04.1-desktop-amd64.manifest")
        self._assert_rejected(drop_manifest_from_cd_files, "lock media cd_files side-file scope mismatch")

        def drop_list_file_entry(lock):
            lock["files"] = [
                e for e in lock["files"]
                if e.get("path") != "primary/cdimage/ubuntu-26.04.1-desktop-amd64.list"
            ]
        self._assert_rejected(drop_list_file_entry, "lock missing expected file path")

        def drop_wsl_manifest_entry_and_cd(lock):
            lock["cd_files"].remove("ubuntu-26.04.1-wsl-amd64.manifest")
            lock["files"] = [
                e for e in lock["files"]
                if e.get("path") != "primary/cdimage/ubuntu-26.04.1-wsl-amd64.manifest"
            ]
        self._assert_rejected(drop_wsl_manifest_entry_and_cd, "lock media cd_files side-file scope mismatch")

    def test_duplicate_json_keys_in_lock_file_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            shadow_primary(tmp)
            text = (INVENTORY / "sources.lock.json").read_text()
            duplicate_text = text.replace(
                '"cd_files": [',
                '"cd_files": ["unexpected"],\n  "cd_files": [',
                1,
            )
            self.assertNotEqual(text, duplicate_text)
            (tmp / "sources.lock.json").write_text(duplicate_text)
            with self.assertRaisesRegex(RuntimeError, "duplicate JSON key"):
                verify_external_trust.verify_external_trust(inventory_root=tmp)
            with self.assertRaisesRegex(RuntimeError, "duplicate JSON key"):
                fetch_primary.load_lock_file(tmp / "sources.lock.json")

    @staticmethod
    def _tree_snapshot(root: Path) -> list[tuple]:
        return sorted(
            (str(path.relative_to(root)), path.is_dir(), path.stat().st_size if path.is_file() else 0)
            for path in root.rglob("*")
        )

    def test_bootstrap_rejects_invalid_scope_before_network_or_writes(self):
        def mutate_missing_suite(lock):
            lock["suites"].remove("resolute-backports")

        def mutate_target_url(lock):
            lock["target"]["cdimage_url"] = "https://attacker.invalid/ubuntu"

        for name, mutate, regex in (
            ("missing_suite", mutate_missing_suite, "lock suite scope mismatch"),
            ("substituted_target_url", mutate_target_url, "lock target cdimage_url mismatch"),
        ):
            with self.subTest(case=name), tempfile.TemporaryDirectory() as td:
                tmp = Path(td)
                shadow_primary(tmp)
                # Remove the keyring and one side file so an un-preflighted
                # bootstrap would create/copy a keyring or download the file.
                (tmp / fetch_primary.KEYRING_REL).unlink()
                (tmp / "primary/cdimage/ubuntu-26.04.1-wsl-amd64.manifest").unlink()
                lock = copy.deepcopy(self.lock)
                mutate(lock)
                before = self._tree_snapshot(tmp)
                urlopen_calls: list[str] = []

                def deny_urlopen(request, *args, **kwargs):
                    urlopen_calls.append(str(getattr(request, "full_url", request)))
                    raise AssertionError("network attempted")

                with mock.patch.object(fetch_primary, "INVENTORY", tmp), \
                        mock.patch.object(fetch_primary.urllib.request, "urlopen", side_effect=deny_urlopen):
                    with self.assertRaisesRegex(RuntimeError, regex):
                        fetch_primary.bootstrap(lock)
                self.assertEqual(urlopen_calls, [])
                self.assertEqual(self._tree_snapshot(tmp), before)
                self.assertFalse((tmp / fetch_primary.KEYRING_REL).exists())
                self.assertFalse((tmp / "primary/cdimage/ubuntu-26.04.1-wsl-amd64.manifest").exists())

    def test_valid_make_spec_bootstrap_works_offline_without_writes_or_network(self):
        spec = fetch_primary.make_spec()
        fetch_primary.validate_baseline_scope(spec)
        self.assertEqual(len(spec["files"]), 48)
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            shadow_primary(tmp)
            before = self._tree_snapshot(tmp)
            urlopen_calls: list[str] = []

            def deny_urlopen(request, *args, **kwargs):
                urlopen_calls.append(str(getattr(request, "full_url", request)))
                raise AssertionError("network attempted")

            with mock.patch.object(fetch_primary, "INVENTORY", tmp), \
                    mock.patch.object(fetch_primary.urllib.request, "urlopen", side_effect=deny_urlopen):
                rebuilt = fetch_primary.bootstrap(fetch_primary.make_spec())
            self.assertEqual(urlopen_calls, [])
            self.assertEqual(self._tree_snapshot(tmp), before)
            fetch_primary.validate_baseline_scope(rebuilt)
            self.assertEqual(rebuilt, self.lock)
            self.assertEqual(len(rebuilt["files"]), 48)
            self.assertTrue(all(e.get("sha256") and e.get("bytes", 0) > 0 for e in rebuilt["files"]))


class DistArtifactTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.summary = read_json(DIST / "summary.json")
        cls.coverage = read_json(DIST / "coverage.json")
        cls.build_lock = read_json(DIST / "build.lock.json")
        cls.lock = read_json(INVENTORY / "sources.lock.json")
        cls.binary_ids = set()
        cls.binary_records = {}
        for rec in iter_jsonl_gz(DIST / "inventory.jsonl.gz"):
            cls.binary_ids.add(rec["id"])
            cls.binary_records[rec["id"]] = rec
        cls.source_ids = set()
        for rec in iter_jsonl_gz(DIST / "source_inventory.jsonl.gz"):
            cls.source_ids.add(rec["id"])

    def test_build_lock_hashes_and_record_counts(self):
        self.assertEqual(self.build_lock["input_lock_sha256"], self.summary["input_lock"]["sha256"])
        self.assertEqual(self.build_lock["target"], self.summary["target"])
        listed = set()
        for name, expected in self.build_lock["outputs"].items():
            path = DIST / expected["path"]
            self.assertTrue(path.is_file(), name)
            data = path.read_bytes()
            self.assertEqual(hashlib.sha256(data).hexdigest(), expected["sha256"], name)
            self.assertEqual(len(data), expected["bytes"], name)
            listed.add(expected["path"])
            if "records" in expected:
                count = sum(1 for _ in iter_jsonl_gz(path))
                self.assertEqual(count, expected["records"], name)
        for required in ("summary.json", "coverage.json", "relations.jsonl.gz",
                         "relation_matches.jsonl.gz", "relation_edges.jsonl.gz",
                         "dependency_edges.jsonl.gz", "unresolved_relations.jsonl.gz",
                         "inactive_relations.jsonl.gz"):
            self.assertIn(required, listed)
        self.assertEqual(self.summary["outputs"]["inventory"]["path"], "inventory.jsonl.gz")
        self.assertNotIn(str(DIST), json.dumps(self.summary))

    def test_inventory_records_integrity_and_stable_ids(self):
        counts = self.summary["counts"]
        self.assertEqual(len(self.binary_records), counts["binary_package_versions_unique"])
        self.assertEqual(len(self.binary_ids), len(self.binary_records), "duplicate node ids")
        self.assertEqual(counts["parse_errors"], 0)
        self.assertEqual(counts["binary_package_versions_unique"], 90877)
        self.assertEqual(counts["source_package_versions_unique"], 41489)
        self.assertGreater(counts["binary_packages_without_matching_source_version"], 0)
        self.assertGreater(counts["binary_duplicate_field_conflicts"], 0)
        self.assertEqual(counts["binary_packages_with_source_name_present_but_version_absent"],
                         counts["binary_packages_without_matching_source_version"])
        missing_source = 0
        source_refs = 0
        conflict_overrides = 0
        for node_id, rec in self.binary_records.items():
            self.assertEqual(rec["type"], "binary_package_version")
            self.assertEqual(node_id, f"{rec['package']}|{rec['version']}|{rec['architecture']}")
            self.assertIn(rec["architecture"], {"amd64", "all"})
            self.assertTrue(rec["origins"])
            self.assertTrue(rec["fields"])
            self.assertEqual(rec["fields"]["Package"], rec["package"])
            self.assertEqual(rec["fields"]["Version"], rec["version"])
            self.assertEqual(rec["fields"]["Architecture"], rec["architecture"])
            for origin in rec["origins"]:
                self.assertIn(origin["suite"], self.lock["suites"])
                self.assertIn(origin["component"], self.lock["components"])
                self.assertIsNotNone(origin["filename"])
            src = rec["source"]
            source_refs += 1
            if src.get("id") is None:
                missing_source += 1
                self.assertTrue(src.get("archive_versions"), node_id)
            else:
                self.assertIn(src["id"], self.source_ids, node_id)
            if "origin_field_overrides" in rec:
                for override in rec["origin_field_overrides"]:
                    self.assertTrue(override["fields"])
                    conflict_overrides += 1
        overrides = self.binary_records["libllvm22|1:22.1.2-1ubuntu1|amd64"]["origin_field_overrides"]
        self.assertTrue(any("Filename" in o["fields"] for o in overrides))
        self.assertEqual(missing_source, counts["binary_packages_without_matching_source_version"])
        self.assertEqual(conflict_overrides, counts["binary_duplicate_field_conflicts"])
        self.assertIn("adns-tools|1.6.1-1build1|amd64", self.binary_ids)
        self.assertIn("cloud-init-base|26.1-0ubuntu2|all", self.binary_ids)
        self.assertIn("gromacs|2025.4-1", self.source_ids)

    def test_source_inventory_integrity(self):
        count = 0
        for rec in iter_jsonl_gz(DIST / "source_inventory.jsonl.gz"):
            count += 1
            self.assertEqual(rec["type"], "source_package_version")
            self.assertEqual(rec["id"], f"{rec['package']}|{rec['version']}")
            self.assertTrue(rec["origins"])
            self.assertTrue(rec["fields"])
            self.assertIn("Checksums-Sha256", rec["fields"])
            self.assertTrue(rec["source_files"])
            for sf in rec["source_files"]:
                self.assertIn("sha256", sf)
                self.assertGreater(sf["bytes"], 0)
        self.assertEqual(count, self.summary["counts"]["source_package_versions_unique"])

    def test_debian_self_and_inactive_semantics_against_primary(self):
        # Validate the distinguishing declarations directly against raw Packages.xz.
        wanted = {"adns-tools", "cloud-init-base", "gamemode"}
        raw_fields = {}
        archive_root = INVENTORY / "primary/archive"
        for suite, component in [("resolute", "universe"), ("resolute", "main")]:
            for fields in build_inventory.iter_control(
                archive_root / suite / component / "binary-amd64/Packages.xz"
            ):
                if fields.get("Package") in wanted:
                    raw_fields[(fields["Package"], fields["Version"])] = fields
        adns = raw_fields[("adns-tools", "1.6.1-1build1")]
        self.assertEqual(adns["Provides"], "libadns1-bin")
        self.assertIn("libadns1-bin", adns["Conflicts"])
        self.assertEqual(adns["Replaces"], "libadns1-bin")
        cloud = raw_fields[("cloud-init-base", "26.1-0ubuntu2")]
        self.assertIn("cloud-init-base", cloud["Breaks"])
        self.assertIn("cloud-init-base", cloud["Replaces"])
        gamemode = raw_fields[("gamemode", "1.8.2-2build1")]
        self.assertIn("libgamemode0:i386", gamemode["Recommends"])

        declared = {}
        for rec in iter_jsonl_gz(DIST / "relations.jsonl.gz"):
            self.assertEqual(rec["type"], "declared_relation_clause")
            self.assertNotIn("status", rec)
            self.assertNotIn("matched", rec)
            for alt in rec["alternatives"]:
                self.assertNotIn("actionable_candidate_ids", alt)
                self.assertNotIn("candidate_ids", alt)
            declared[(rec["from"], rec["kind"], rec["clause_index"])] = rec
        self.assertEqual(len(declared), self.summary["counts"]["relation_clauses"])

        matches = {}
        for rec in iter_jsonl_gz(DIST / "relation_matches.jsonl.gz"):
            self.assertEqual(rec["type"], "relation_match")
            matches[(rec["from"], rec["kind"], rec["clause_index"])] = rec
        self.assertEqual(set(declared), set(matches))

        adns_id = "adns-tools|1.6.1-1build1|amd64"
        for kind in ("conflicts", "replaces"):
            clause = next(
                r for r in declared.values()
                if r["from"] == adns_id and r["kind"] == kind and r["raw"] == "libadns1-bin"
            )
            match = matches[(clause["from"], kind, clause["clause_index"])]
            self.assertEqual(match["status"], "ignored_self_target_only")
            self.assertEqual(match["actionable_candidate_count"], 0)
            alt = match["alternatives"][0]
            self.assertEqual(alt["actionable_candidate_ids"], [])
            self.assertEqual([c["id"] for c in alt["ignored_self_candidates"]], [adns_id])
            self.assertEqual(alt["ignored_self_candidates"][0]["via_provides"], "libadns1-bin")

        cloud_id = "cloud-init-base|26.1-0ubuntu2|all"
        for kind in ("breaks", "replaces"):
            clause = next(
                r for r in declared.values()
                if r["from"] == cloud_id and r["kind"] == kind and r["raw"] == "cloud-init-base"
            )
            match = matches[(clause["from"], kind, clause["clause_index"])]
            alt = match["alternatives"][0]
            self.assertEqual([c["id"] for c in alt["ignored_self_candidates"]], [cloud_id])
            self.assertEqual(alt["ignored_self_candidates"][0]["via_provides"], None)

        gamemode_id = "gamemode|1.8.2-2build1|amd64"
        inactive = list(iter_jsonl_gz(DIST / "inactive_relations.jsonl.gz"))
        for raw_clause in ("libgamemode0:i386", "libgamemodeauto0:i386"):
            clause = next(
                r for r in declared.values()
                if r["from"] == gamemode_id and r["kind"] == "recommends" and r["raw"] == raw_clause
            )
            match = matches[(clause["from"], "recommends", clause["clause_index"])]
            self.assertEqual(match["status"], "inactive_out_of_scope")
            self.assertEqual(match["active_alternatives"], 0)
            self.assertEqual(match["alternatives"][0]["inactive_reason"],
                             "foreign_architecture_qualifier_out_of_scope")
            self.assertIn((clause["from"], "recommends", clause["clause_index"]),
                          {(r["from"], r["kind"], r["clause_index"]) for r in inactive})

    def test_dependency_graph_and_actionable_edges(self):
        relations = list(iter_jsonl_gz(DIST / "relations.jsonl.gz"))
        matches = list(iter_jsonl_gz(DIST / "relation_matches.jsonl.gz"))
        relation_edges = list(iter_jsonl_gz(DIST / "relation_edges.jsonl.gz"))
        dependency_edges = list(iter_jsonl_gz(DIST / "dependency_edges.jsonl.gz"))
        unresolved = list(iter_jsonl_gz(DIST / "unresolved_relations.jsonl.gz"))
        inactive = list(iter_jsonl_gz(DIST / "inactive_relations.jsonl.gz"))
        counts = self.summary["counts"]
        self.assertEqual(len(relations), counts["relation_clauses"])
        self.assertEqual(len(matches), counts["relation_clauses"])
        self.assertEqual(len(relation_edges), counts["actionable_relation_edges_total"])
        self.assertEqual(len(dependency_edges), counts["dependency_edges_positive"])
        self.assertEqual(len(dependency_edges), counts["hard_dependency_edges"] + counts["optional_dependency_edges"])
        self.assertEqual(len(dependency_edges) + counts["conflict_or_replacement_edges"], len(relation_edges))
        self.assertEqual(len(unresolved), counts["active_unmatched_positive_relation_clauses"])
        self.assertEqual(len(inactive), counts["inactive_out_of_scope_relation_clauses"])
        self.assertEqual(counts["active_unmatched_positive_relation_clauses"], 4970)
        self.assertEqual(counts["inactive_out_of_scope_positive_relation_clauses"], 102)
        self.assertEqual(counts["actionable_relation_edges_total"], 703474)
        self.assertEqual(counts["dependency_edges_positive"], 678619)
        self.assertEqual(counts["conflict_or_replacement_edges"], 24855)
        self.assertEqual(list(iter_jsonl_gz(DIST / "parse_errors.jsonl.gz")), [])

        relation_edges_by_key = {}
        edge_counts_by_clause_alt = collections.Counter()
        for e in relation_edges:
            self.assertEqual(e["type"], "relation_edge")
            self.assertIn(e["from"], self.binary_ids)
            self.assertIn(e["to"], self.binary_ids)
            self.assertNotEqual(e["from"], e["to"], "self-loop edge")
            self.assertIn(e["kind"], {k.lower() for k in build_inventory.RELATION_KINDS})
            self.assertIn(e["group"], {"hard_dependency", "optional_dependency", "conflict_or_replacement"})
            self.assertIn(e["constraint_op"], {None, "<<", "<=", "=", ">=", ">>"})
            key = (e["from"], e["kind"], e["clause_index"], e["alternative_index"], e["to"])
            self.assertNotIn(key, relation_edges_by_key)
            relation_edges_by_key[key] = e
            edge_counts_by_clause_alt[(e["from"], e["kind"], e["clause_index"], e["alternative_index"])] += 1

        dep_keys = set()
        for e in dependency_edges:
            self.assertEqual(e["type"], "dependency_edge")
            self.assertIn(e["kind"], build_inventory.POSITIVE_RELATIONS)
            key = (e["from"], e["kind"], e["clause_index"], e["alternative_index"], e["to"])
            self.assertIn(key, relation_edges_by_key)
            self.assertEqual(e, {**relation_edges_by_key[key], "type": "dependency_edge"})
            self.assertNotIn(key, dep_keys)
            dep_keys.add(key)
        self.assertEqual(len(dep_keys), len(relation_edges_by_key) - counts["conflict_or_replacement_edges"])

        # Per-group and by-kind edge counts.
        groups = collections.Counter(e["group"] for e in relation_edges)
        self.assertEqual(groups["hard_dependency"], counts["hard_dependency_edges"])
        self.assertEqual(groups["optional_dependency"], counts["optional_dependency_edges"])
        self.assertEqual(groups["conflict_or_replacement"], counts["conflict_or_replacement_edges"])
        kinds = collections.Counter(e["kind"] for e in relation_edges)
        for kind, stats in self.summary["relation_stats_by_kind"].items():
            self.assertEqual(kinds[kind], stats["edges"], kind)
        via = collections.Counter(e["kind"] for e in relation_edges if e["via_provides"] is not None)
        self.assertEqual(sum(via.values()), self.summary["edges_via_provides"]["all_actionable"])
        self.assertEqual(sum(v for k, v in via.items() if k in build_inventory.POSITIVE_RELATIONS),
                         self.summary["edges_via_provides"]["positive_dependency"])
        self.assertEqual(sum(v for k, v in via.items() if k in build_inventory.NEGATIVE_RELATIONS),
                         self.summary["edges_via_provides"]["conflict_or_replacement"])
        self.assertEqual(dict(via), self.summary["edges_via_provides"]["by_kind"])

        # Raw declarations and actionable matches remain separate and structurally sound.
        self_target_clauses = 0
        self_target_only = 0
        direct_self = 0
        via_self = 0
        status_counter = collections.Counter()
        for r in matches:
            self.assertEqual(r["type"], "relation_match")
            self.assertIn(r["from"], self.binary_ids)
            self.assertIn(r["kind"], {k.lower() for k in build_inventory.RELATION_KINDS})
            any_candidate = False
            ignored_self = 0
            for alt in r["alternatives"]:
                self.assertEqual(alt["actionable_candidate_count"], len(alt["actionable_candidate_ids"]))
                self.assertEqual(alt["actionable_candidate_count"],
                                 edge_counts_by_clause_alt[(r["from"], r["kind"], r["clause_index"], alt["index"])])
                for cid in alt["actionable_candidate_ids"]:
                    self.assertIn(cid, self.binary_ids)
                self.assertEqual(alt["ignored_self_candidate_count"], len(alt["ignored_self_candidates"]))
                for ignored in alt["ignored_self_candidates"]:
                    self.assertEqual(ignored["id"], r["from"])
                    self.assertIn(r["kind"], build_inventory.NEGATIVE_RELATIONS)
                    ignored_self += 1
                    if ignored["via_provides"] is None:
                        direct_self += 1
                    else:
                        via_self += 1
                if alt["actionable_candidate_count"] > 0:
                    any_candidate = True
                else:
                    self.assertTrue(alt["no_match_reason"])
            if any_candidate:
                expected_status = "matched"
            elif r["active_alternatives"] == 0:
                expected_status = "inactive_out_of_scope"
            elif ignored_self > 0:
                expected_status = "ignored_self_target_only"
            else:
                expected_status = "active_unmatched"
            self.assertEqual(r["status"], expected_status)
            status_counter[r["status"]] += 1
            if ignored_self > 0:
                self_target_clauses += 1
            if r["status"] == "ignored_self_target_only":
                self_target_only += 1
            if r["status"] == "active_unmatched":
                self.assertGreater(r["active_alternatives"], 0)
        self.assertEqual(self_target_clauses, counts["self_target_clauses"])
        self.assertEqual(self_target_only, counts["self_target_only_matched_clauses"])
        self.assertEqual(direct_self, self.summary["self_target_declarations"]["ignored_self_candidates_direct"])
        self.assertEqual(via_self, self.summary["self_target_declarations"]["ignored_self_candidates_via_provides"])
        self.assertEqual(direct_self + via_self, counts["self_target_candidates_ignored"])
        self.assertEqual(counts["self_target_candidates_ignored"], 4537)
        self.assertEqual(counts["self_target_only_matched_clauses"], 2202)
        self.assertEqual(direct_self, 65)
        self.assertEqual(via_self, 4472)
        self.assertEqual(self.summary["self_target_declarations"]["by_kind"]["conflicts"]["ignored_self_candidates"], 1558)
        self.assertEqual(self.summary["self_target_declarations"]["by_kind"]["replaces"]["ignored_self_candidates"], 2815)
        self.assertEqual(self.summary["self_target_declarations"]["by_kind"]["breaks"]["ignored_self_candidates"], 164)

        unresolved_keys = {(r["from"], r["kind"], r["clause_index"]) for r in unresolved}
        inactive_keys = {(r["from"], r["kind"], r["clause_index"]) for r in inactive}
        self.assertEqual(unresolved_keys, {
            (r["from"], r["kind"], r["clause_index"]) for r in matches
            if r["status"] == "active_unmatched" and r["kind"] in build_inventory.POSITIVE_RELATIONS
        })
        self.assertEqual(inactive_keys, {
            (r["from"], r["kind"], r["clause_index"]) for r in matches if r["status"] == "inactive_out_of_scope"
        })
        unresolved_by_kind = collections.Counter(r["kind"] for r in unresolved)
        for kind, number in self.summary["active_unmatched_positive_by_kind"].items():
            self.assertEqual(unresolved_by_kind[kind], number, kind)
        self.assertEqual(dict(collections.Counter(r["kind"] for r in inactive)),
                         self.summary["inactive_out_of_scope_by_kind"])
        self.assertEqual(self.summary["active_unmatched_positive_by_kind"]["recommends"], 527)
        self.assertEqual(self.summary["inactive_out_of_scope_by_kind"]["recommends"], 102)
        self.assertEqual(self.summary["inactive_out_of_scope_by_kind"]["conflicts"], 16)

    def test_field_counts_are_unique_package_versions(self):
        unique_counts = collections.Counter()
        for rec in self.binary_records.values():
            keys = set(rec["fields"].keys())
            for override in rec.get("origin_field_overrides", []):
                keys.update(override["fields"].keys())
            unique_counts.update(keys)
        summary_counts = self.summary["field_presence_unique_package_versions"]
        self.assertEqual(summary_counts, dict(unique_counts))
        self.assertNotIn("field_presence", self.summary)
        expected = {
            "Commands": 41, "Modaliases": 31, "Pmaliases": 18, "Build-Ids": 127,
            "Gstreamer-Elements": 30, "Gstreamer-Decoders": 10, "Gstreamer-Encoders": 10,
            "Gstreamer-Uri-Sinks": 7, "Gstreamer-Uri-Sources": 8, "Python-Version": 4,
            "Support": 18, "Task": 7032, "Description-md5": 90877,
        }
        for field, count in expected.items():
            self.assertEqual(summary_counts[field], count, field)
        self.assertEqual(self.summary["counts"]["binary_entries_across_suites"], 100407)
        self.assertEqual(summary_counts["Description-md5"],
                         self.summary["counts"]["binary_package_versions_unique"])
        interfaces = self.coverage["interfaces"]
        self.assertIn("package_metadata_interface_fields_unique_package_versions", interfaces)
        self.assertNotIn("package_metadata_interface_fields", interfaces)
        self.assertEqual(interfaces["field_count_unit"],
                         "unique binary package versions (Package, Version, Architecture)")
        for field in ("Commands", "Modaliases", "Pmaliases", "Build-Ids", "Task", "Description-md5"):
            self.assertEqual(interfaces["package_metadata_interface_fields_unique_package_versions"][field],
                             summary_counts[field], field)

    def test_edition_manifest_and_file_lists(self):
        manifests = list(iter_jsonl_gz(DIST / "edition_manifests.jsonl.gz"))
        self.assertEqual(len(manifests), 3101)
        stats = self.summary["editions"]
        self.assertEqual(sum(s["manifest_entries"] for s in stats.values()), len(manifests))
        self.assertEqual(stats["desktop"]["snap_entries"], 15)
        self.assertEqual(stats["live-server"]["snap_entries"], 4)
        self.assertEqual(stats["wsl"]["snap_entries"], 0)
        snaps = [r for r in manifests if r["entry_type"] == "snap"]
        self.assertEqual(len(snaps), 19)
        for rec in snaps:
            self.assertTrue(rec["snap_name"])
            self.assertIsNone(rec["package"])
            self.assertIsNone(rec["version"])
            self.assertTrue(rec["channel"])
            self.assertTrue(rec["revision"])
            self.assertEqual(rec["manifest_column_count"], 3)
            self.assertEqual(rec["match_status"], "snap_outside_deb_archive_scope")
        snap_lookup = {(r["edition"], r["snap_name"]): r for r in snaps}
        self.assertEqual(snap_lookup[("desktop", "core24")]["channel"], "stable")
        self.assertEqual(snap_lookup[("desktop", "core24")]["revision"], "1643")
        self.assertEqual(snap_lookup[("desktop", "bare")]["channel"], "stable")
        self.assertEqual(snap_lookup[("desktop", "bare")]["revision"], "5")
        self.assertEqual(snap_lookup[("desktop", "ubuntu-desktop-bootstrap")]["channel"],
                         "26.04/stable/ubuntu-26.04.1")
        self.assertEqual(snap_lookup[("desktop", "ubuntu-desktop-bootstrap")]["revision"], "665")
        self.assertEqual(snap_lookup[("live-server", "snapd")]["revision"], "27710")
        self.assertEqual(snap_lookup[("live-server", "subiquity")]["channel"],
                         "26.04/stable/ubuntu-26.04.1")
        self.assertEqual(snap_lookup[("live-server", "subiquity")]["revision"], "7403")
        for edition in ("desktop", "live-server"):
            expected_snaps = [
                {"name": r["snap_name"], "channel": r["channel"], "revision": r["revision"]}
                for r in sorted((x for x in snaps if x["edition"] == edition), key=lambda x: x["snap_name"])
            ]
            self.assertEqual(stats[edition]["snaps"], expected_snaps)

        for rec in manifests:
            if rec["entry_type"] == "snap":
                continue
            self.assertEqual(rec["entry_type"], "deb")
            self.assertTrue(rec["package"])
            self.assertTrue(rec["version"])
            self.assertIsNone(rec["channel"])
            self.assertIsNone(rec["revision"])
            self.assertEqual(rec["manifest_column_count"], 2)
            self.assertNotEqual(rec["match_status"], "snap_outside_deb_archive_scope")
            for node_id in rec["inventory_ids"]:
                self.assertIn(node_id, self.binary_ids)
            if rec["match_status"] == "exact_version_in_archive":
                self.assertTrue(rec["inventory_ids"])
        for edition in stats:
            self.assertTrue(any(r["edition"] == edition and r["entry_type"] == "deb" and
                                r["match_status"] == "exact_version_in_archive" for r in manifests))
            self.assertTrue(any(r["edition"] == edition and r["entry_type"] == "deb" and
                                r["match_status"] == "name_present_version_differs" for r in manifests))

        lists = list(iter_jsonl_gz(DIST / "edition_file_lists.jsonl.gz"))
        self.assertEqual(len(lists), sum(stats[e]["list_path_count"] for e in ("desktop", "live-server")))
        for rec in lists:
            self.assertTrue(rec["path"].startswith("/"))
        self.assertEqual(stats["desktop"]["list_top_level_paths"].get(".disk"), 4)
        self.assertEqual(stats["desktop"]["list_top_level_paths"].get("boot"), 614)
        self.assertEqual(stats["desktop"]["list_top_level_paths"].get("usr/bin"), None)

    def test_coverage_report_exposes_required_gaps(self):
        ids = {g["id"] for g in self.coverage["gaps"]}
        for required in ("G-LICENSE-01", "G-INTERFACE-01", "G-FUNCTIONALITY-01",
                         "G-SOLVER-01", "G-ARCHIVE-01", "G-SNAP-01", "G-MANIFEST-01",
                         "G-EDITION-01", "G-BUILDGRAPH-01", "G-SCOPE-01", "G-TRUST-01",
                         "G-DATA-01"):
            self.assertIn(required, ids)
        self.assertEqual(self.coverage["licenses"]["binary_packages_with_machine_readable_license_field"], 0)
        self.assertEqual(self.coverage["licenses"]["binary_license_coverage_ratio"], 0.0)
        self.assertFalse(self.coverage["interfaces"]["contents_index_fetched"])
        self.assertFalse(self.coverage["interfaces"]["deb_payloads_fetched"])
        self.assertFalse(self.coverage["functionality"]["behavioral_specifications"])
        solver = next(g for g in self.coverage["gaps"] if g["id"] == "G-SOLVER-01")
        self.assertEqual(solver["observed"]["dependency_edges_positive"], 678619)
        self.assertEqual(solver["observed"]["conflict_or_replacement_edges"], 24855)
        self.assertEqual(solver["observed"]["active_unmatched_positive_relation_clauses"], 4970)
        self.assertEqual(solver["observed"]["inactive_out_of_scope_positive_relation_clauses"], 102)
        archive = next(g for g in self.coverage["gaps"] if g["id"] == "G-ARCHIVE-01")
        self.assertEqual(archive["observed"]["self_targeted_candidates_ignored"], 4537)
        self.assertEqual(archive["observed"]["self_target_only_matched_clauses"], 2202)
        trust = next(g for g in self.coverage["gaps"] if g["id"] == "G-TRUST-01")
        self.assertFalse(trust["observed"]["manifests_individually_signed"])
        self.assertFalse(trust["observed"]["external_trust_source_verified_in_suite"])

    def test_documentation_trust_boundary_and_arithmetic(self):
        readme = (INVENTORY / "README.md").read_text()
        provenance = (INVENTORY / "PROVENANCE.md").read_text()
        gaps = (INVENTORY / "GAPS.md").read_text()
        self.assertIn(
            "4 suites × (InRelease + Release + 4 components × (Packages.xz + Sources.xz)) = 40 archive files",
            readme,
        )
        self.assertIn("Release-checksum-authenticated", readme)
        self.assertIn("not individually signed", readme)
        self.assertIn("47 files", readme)
        self.assertIn("keyring entry has no URL", readme)
        self.assertIn("Trust boundary", readme)
        self.assertIn("Trust boundary and trust-anchor caveat", provenance)
        self.assertIn("Release-checksum-authenticated", provenance)
        self.assertIn("not individually signed", provenance)
        self.assertIn("4 suites × (InRelease + Release + 4 components × (Packages.xz + Sources.xz)) = 40 archive files",
                      provenance)
        self.assertIn("dist/summary.json", gaps)
        self.assertIn("G-TRUST-01", gaps)
        self.assertIn("703,474", gaps)
        self.assertIn("678,619", gaps)
        self.assertIn("4,970", gaps)
        self.assertIn("102", gaps)
        self.assertNotIn("signed `Packages.xz`", readme)
        self.assertNotIn("signed `Packages.xz`", provenance)


class ReproducibilityTests(unittest.TestCase):
    def test_full_rebuild_is_byte_deterministic(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td)
            result = build_inventory.build(out, verify=True)
            baseline_lock = read_json(DIST / "build.lock.json")
            rebuilt_lock = read_json(out / "build.lock.json")
            self.assertEqual(rebuilt_lock, baseline_lock)
            for name, meta in baseline_lock["outputs"].items():
                path = out / meta["path"]
                data = path.read_bytes()
                self.assertEqual(hashlib.sha256(data).hexdigest(), meta["sha256"], name)
                self.assertEqual(data, (DIST / meta["path"]).read_bytes(), name)
            self.assertEqual(result["summary"]["outputs"]["inventory"]["sha256"],
                             baseline_lock["outputs"]["inventory"]["sha256"])


if __name__ == "__main__":
    unittest.main()
