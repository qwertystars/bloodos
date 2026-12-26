#!/usr/bin/env python3
"""Tests for the compatibility/service-providers evidence lane.

Run: python3 -B -m unittest discover -s compatibility/service-providers/tests -v
"""

from __future__ import annotations

import ast
import copy
import gzip
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
COMPAT = ROOT.parent
REPO = COMPAT.parent
INVENTORY = REPO / "inventory"
DIST = ROOT / "dist"
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))
import build_providers  # noqa: E402
import fetch_providers  # noqa: E402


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

_BLOODOS_CHECKOUT_ROOT = _bloodos_checkout_root(Path(__file__))


def _private_tmp_base(env_name: str) -> Path:
    root = _bloodos_workspace_root(REPO, _BLOODOS_CHECKOUT_ROOT)
    _bloodos_private_dir(root, _BLOODOS_CHECKOUT_ROOT, "cache", "cache")
    base = _bloodos_tmp_base(root, _BLOODOS_CHECKOUT_ROOT, env_name)
    for key in ("TMPDIR", "TMP", "TEMP"):
        os.environ[key] = str(base)
    tempfile.tempdir = str(base)
    return base


def scratch_tmpdir():
    base = _private_tmp_base("BLOODOS_PROVIDERS_TMP")
    return tempfile.TemporaryDirectory(prefix="bloodos-providers-test-", dir=str(base))


def read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def iter_jsonl_gz(path: Path):
    with gzip.open(path, "rt", encoding="utf-8") as f:
        for line in f:
            yield json.loads(line)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def read_provider_payloads(pairs: list[tuple[str, str]]) -> dict[tuple[str, str], dict]:
    lock = read_json(ROOT / "debs.lock.json")
    entries = {e["inventory_id"]: e for e in lock["packages"]}
    grouped: dict[str, set[str]] = {}
    for iid, path in pairs:
        grouped.setdefault(iid, set()).add(path)
    results = {}
    for iid in sorted(grouped):
        wanted = set(grouped[iid])
        members = build_providers.parse_ar((ROOT / entries[iid]["deb_path"]).read_bytes())
        data_name = next(m for m in members if m.startswith("data.tar"))
        with build_providers.open_tar_member(data_name, members[data_name]) as tf:
            for m in tf:
                norm = build_providers.normalize_path(m.name)
                if norm not in wanted:
                    continue
                if m.issym():
                    results[(iid, norm)] = {"type": "symlink", "link_target": m.linkname}
                elif m.isreg():
                    results[(iid, norm)] = {"type": "regular", "bytes": tf.extractfile(m).read()}
                else:
                    results[(iid, norm)] = {"type": "other"}
                wanted.discard(norm)
                if not wanted:
                    break
        if wanted:
            raise AssertionError(f"missing provider payload paths in {iid}: {sorted(wanted)}")
    return results


class StaticRulesTests(unittest.TestCase):
    def test_no_package_code_execution_scan(self):
        for name in ("fetch_providers.py", "build_providers.py"):
            source = (SCRIPTS / name).read_text(encoding="utf-8")
            tree = ast.parse(source)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], {"subprocess", "pty", "multiprocessing"})
                elif isinstance(node, ast.ImportFrom):
                    self.assertNotIn((node.module or "").split(".")[0], {"subprocess", "pty", "multiprocessing"})
                elif isinstance(node, ast.Attribute):
                    if isinstance(node.value, ast.Name) and node.value.id in ("os", "shutil"):
                        self.assertNotIn(node.attr, {"system", "popen", "execv", "execvp", "execve", "execl"})
            self.assertNotIn("extractall", source)
            self.assertNotIn("dpkg-deb", source)
            self.assertNotIn("dpkg-query", source)

    def test_static_readers_and_license_parser(self):
        with self.assertRaises(build_providers.DebFormatError):
            build_providers.parse_ar(b"not-ar")
        self.assertEqual(build_providers.normalize_path("./usr/bin/gjs"), "/usr/bin/gjs")
        with self.assertRaises(build_providers.DebFormatError):
            build_providers.normalize_path("./usr/../etc/passwd")
        dep5 = b"Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\n\nFiles: *\nCopyright: 2024 Example\nLicense: GPL-2+\n"
        parsed = build_providers.parse_license_text(dep5)
        self.assertEqual(parsed["format"], "dep5")
        self.assertEqual(parsed["license_expressions"], ["GPL-2+"])
        self.assertEqual(parsed["copyright_lines"], ["2024 Example"])
        free = build_providers.parse_license_text(
            b"Copyright (C) 2020 Example Corp.\nPermission is hereby granted, free of charge.\n"
        )
        self.assertEqual(free["format"], "freeform")
        self.assertIn("Copyright (C) 2020 Example Corp.", free["copyright_lines"])
        self.assertIn("MIT", free["license_hints"])


class InputAndLockTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lock = read_json(ROOT / "debs.lock.json")
        cls.selection = read_json(ROOT / "selection.json")
        cls.targets = read_json(ROOT / "targets.json")

    def test_offline_provider_lock_and_exact_inventory_ties(self):
        verified = fetch_providers.verify_or_fetch(INVENTORY, download=False, write_lock=False)
        self.assertEqual(verified["package_count"], len(self.selection["packages"]))
        ids = [e["inventory_id"] for e in self.lock["packages"]]
        self.assertEqual(len(ids), len(set(ids)))
        baseline_selection = read_json(COMPAT / "selection.json")
        baseline_ids = {e["inventory_id"] for e in baseline_selection["packages"]}
        self.assertTrue(baseline_ids.isdisjoint(ids), "provider packages must be additional to baseline")
        selected_records = fetch_providers.load_selected_records(INVENTORY, self.selection)
        for entry in self.lock["packages"]:
            iid = entry["inventory_id"]
            rec = selected_records[iid]
            self.assertEqual(entry["inventory_record_sha256"], fetch_providers.canonical_record_sha256(rec))
            self.assertEqual(iid, f"{rec['package']}|{rec['version']}|{rec['architecture']}")
            self.assertEqual(entry["inventory_sha256"], rec["sha256"])
            self.assertEqual(entry["inventory_size_bytes"], rec["size_bytes"])
            self.assertIn(entry["selected_origin"], rec["origins"])
            self.assertEqual(entry["url"], f"{self.lock['target']['snapshot_url'].rstrip('/')}/{rec['filename'].lstrip('/')}")
            p = ROOT / entry["deb_path"]
            self.assertEqual(p.stat().st_size, entry["inventory_size_bytes"])
            self.assertEqual(sha256_file(p), entry["inventory_sha256"])

    def test_baseline_artifacts_are_preserved_and_pinned(self):
        baseline = build_providers.verify_baseline()
        self.assertEqual(baseline["summary"]["inputs"]["debs_lock_sha256"], baseline["debs_lock_sha256"])
        self.assertEqual(baseline["summary"]["inputs"]["inventory_index_sha256"],
                         fetch_providers.verify_inventory(INVENTORY)["index_sha256"])
        self.assertEqual(baseline["summary"]["inputs"]["selection_sha256"], baseline["selection_sha256"])
        lock = read_json(DIST / "build.lock.json")
        self.assertEqual(lock["inputs"]["baseline_build_lock_sha256"], baseline["build_lock_sha256"])
        self.assertEqual(lock["inputs"]["baseline_files_sha256"], baseline["files_sha256"])
        self.assertEqual(lock["inputs"]["baseline_services_sha256"], baseline["services_sha256"])
        self.assertEqual(lock["inputs"]["baseline_summary_sha256"], baseline["summary_sha256"])
        self.assertEqual(lock["inputs"]["baseline_debs_lock_sha256"], baseline["debs_lock_sha256"])
        self.assertEqual(lock["inputs"]["baseline_selection_sha256"], baseline["selection_sha256"])

    def test_tampered_provider_deb_and_lock_rejected(self):
        entry = next(e for e in self.lock["packages"] if e["package"] == "gnome-shell-extension-prefs")
        source = ROOT / entry["deb_path"]
        with scratch_tmpdir() as td:
            tmp = Path(td) / "tampered.deb"
            data = bytearray(source.read_bytes())
            data[-1] ^= 0x01
            tmp.write_bytes(bytes(data))
            with self.assertRaisesRegex(RuntimeError, "sha256 mismatch"):
                fetch_providers.verify_deb_file(tmp, entry)
            tmp.write_bytes(source.read_bytes()[:-8])
            with self.assertRaisesRegex(RuntimeError, "size mismatch"):
                fetch_providers.verify_deb_file(tmp, entry)
            with self.assertRaisesRegex(RuntimeError, "missing deb"):
                fetch_providers.verify_deb_file(Path(td) / "absent.deb", entry)
        bad = copy.deepcopy(self.lock)
        bad["packages"][0]["inventory_record_sha256"] = "0" * 64
        with scratch_tmpdir() as td:
            tmp_lock = Path(td) / "debs.lock.json"
            fetch_providers.write_json(tmp_lock, bad)
            with mock.patch.object(build_providers, "LOCK_PATH", tmp_lock):
                with self.assertRaisesRegex(RuntimeError, "inventory record hash mismatch"):
                    build_providers.load_provider_lock(INVENTORY)

    def test_tampered_inventory_identity_rejected(self):
        with scratch_tmpdir() as td:
            tmp = Path(td)
            (tmp / "dist").mkdir(parents=True)
            shutil.copy2(INVENTORY / "sources.lock.json", tmp / "sources.lock.json")
            shutil.copy2(INVENTORY / "dist" / "build.lock.json", tmp / "dist" / "build.lock.json")
            (tmp / "dist" / "inventory.jsonl.gz").write_bytes(b"tampered")
            with self.assertRaisesRegex(RuntimeError, "does not match inventory build.lock"):
                fetch_providers.verify_inventory(tmp)


class DatasetIntegrityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build_lock = read_json(DIST / "build.lock.json")
        cls.summary = read_json(DIST / "summary.json")
        cls.coverage = read_json(DIST / "coverage.json")
        cls.resolutions = read_json(DIST / "resolutions.json")
        cls.providers = list(iter_jsonl_gz(DIST / "providers.jsonl.gz"))
        cls.payload = list(iter_jsonl_gz(DIST / "payload_index.jsonl.gz"))
        cls.licenses = list(iter_jsonl_gz(DIST / "licenses.jsonl.gz"))
        cls.provider_by_id = {p["inventory_id"]: p for p in cls.providers}
        cls.payload_by_key = {(f["inventory_id"], f["path"]): f for f in cls.payload}
        cls.targets_by_path = {t["target_path"]: t for t in cls.resolutions["targets"]}

    def test_build_lock_hashes_records_and_inputs(self):
        self.assertEqual(self.build_lock["type"], "compatibility_service_provider_build_lock")
        self.assertFalse(self.build_lock["package_code_executed"])
        self.assertEqual(self.build_lock["inputs"]["inventory_index_sha256"],
                         fetch_providers.verify_inventory(INVENTORY)["index_sha256"])
        self.assertEqual(self.build_lock["inputs"]["provider_selection_sha256"],
                         sha256_file(ROOT / "selection.json"))
        self.assertEqual(self.build_lock["inputs"]["provider_targets_sha256"],
                         sha256_file(ROOT / "targets.json"))
        self.assertEqual(self.build_lock["inputs"]["provider_debs_lock_sha256"],
                         sha256_file(ROOT / "debs.lock.json"))
        for rel, expected in self.build_lock["outputs"].items():
            path = DIST / rel
            self.assertTrue(path.is_file(), rel)
            data = path.read_bytes()
            self.assertEqual(hashlib.sha256(data).hexdigest(), expected["sha256"], rel)
            self.assertEqual(len(data), expected["bytes"], rel)
            if "records" in expected:
                self.assertEqual(sum(1 for _ in iter_jsonl_gz(path)), expected["records"], rel)
        for lic in self.licenses:
            self.assertIn(lic["stored_path"], self.build_lock["outputs"])
            self.assertEqual(sha256_file(DIST / lic["stored_path"]), lic["sha256"])
            self.assertEqual((DIST / lic["stored_path"]).stat().st_size, lic["bytes"])

    def test_provider_packages_and_payload_index(self):
        self.assertEqual(len(self.providers), len(read_json(ROOT / "selection.json")["packages"]))
        providers_raw = read_provider_payloads([
            ("gjs|1.88.0-1|amd64", "/usr/bin/gjs"),
            ("gjs|1.88.0-1|amd64", "/usr/bin/gjs-console"),
            ("procps|2:4.0.4-9ubuntu1|amd64", "/usr/bin/kill"),
            ("util-linux|2.41.3-3ubuntu2.4|amd64", "/usr/sbin/agetty"),
            ("kmod|34.2-2ubuntu2|amd64", "/usr/bin/kmod"),
            ("quota|4.09-1build1|amd64", "/usr/sbin/quotaon"),
            ("gnome-shell-extension-prefs|50.1-0ubuntu1.5|amd64", "/usr/bin/gnome-extensions-app"),
        ])
        self.assertEqual(providers_raw[("gjs|1.88.0-1|amd64", "/usr/bin/gjs")],
                         {"type": "symlink", "link_target": "gjs-console"})
        for iid, path in [
            ("gjs|1.88.0-1|amd64", "/usr/bin/gjs-console"),
            ("procps|2:4.0.4-9ubuntu1|amd64", "/usr/bin/kill"),
            ("util-linux|2.41.3-3ubuntu2.4|amd64", "/usr/sbin/agetty"),
            ("kmod|34.2-2ubuntu2|amd64", "/usr/bin/kmod"),
            ("quota|4.09-1build1|amd64", "/usr/sbin/quotaon"),
            ("gnome-shell-extension-prefs|50.1-0ubuntu1.5|amd64", "/usr/bin/gnome-extensions-app"),
        ]:
            raw = providers_raw[(iid, path)]["bytes"]
            rec = self.payload_by_key[(iid, path)]
            self.assertEqual(rec["type"], "regular")
            self.assertEqual(rec["sha256"], hashlib.sha256(raw).hexdigest())
            self.assertEqual(rec["size"], len(raw))
        forbidden = ("/etc/modules", "/etc/rc.local")
        for p in self.payload:
            self.assertNotIn(p["path"], forbidden)
            self.assertNotIn("/DEBIAN/", p["path"])
            self.assertTrue(p["path"].startswith("/"))
            if p["type"] == "regular":
                self.assertIn("sha256", p)
            elif p["type"] == "symlink":
                self.assertIn("link_target", p)
        for p in self.providers:
            iid = p["inventory_id"]
            self.assertTrue(p["maintainer_scripts_not_executed"])
            self.assertEqual(p["counts"]["files"], sum(1 for f in self.payload if f["inventory_id"] == iid))
            self.assertEqual(p["counts"]["file_types"], dict(sorted(
                {t: sum(1 for f in self.payload if f["inventory_id"] == iid and f["type"] == t)
                 for t in {f["type"] for f in self.payload if f["inventory_id"] == iid}}.items()
            )))
            self.assertEqual(p["roles"], sorted(p["roles"]))
        self.assertNotIn(("kmod|34.2-2ubuntu2|amd64", "/etc/modules"), self.payload_by_key)

    def test_target_resolutions_and_classifications(self):
        self.assertEqual(len(self.resolutions["targets"]), 8)
        expected_paths = {
            "/bin/kill", "/usr/bin/gjs", "/usr/bin/gnome-extensions-app",
            "/usr/sbin/agetty", "/usr/bin/kmod", "/usr/sbin/quotaon",
            "/etc/rc.local", "/etc/modules",
        }
        self.assertEqual(set(self.targets_by_path), expected_paths)
        resolved_expected = {
            "/bin/kill": ("procps|2:4.0.4-9ubuntu1|amd64", "/usr/bin/kill"),
            "/usr/bin/gjs": ("gjs|1.88.0-1|amd64", "/usr/bin/gjs-console"),
            "/usr/bin/gnome-extensions-app": ("gnome-shell-extension-prefs|50.1-0ubuntu1.5|amd64", "/usr/bin/gnome-extensions-app"),
            "/usr/sbin/agetty": ("util-linux|2.41.3-3ubuntu2.4|amd64", "/usr/sbin/agetty"),
            "/usr/bin/kmod": ("kmod|34.2-2ubuntu2|amd64", "/usr/bin/kmod"),
            "/usr/sbin/quotaon": ("quota|4.09-1build1|amd64", "/usr/sbin/quotaon"),
        }
        for path, (provider, resolved_path) in resolved_expected.items():
            t = self.targets_by_path[path]
            self.assertEqual(t["status"], "resolved_provider_payload")
            self.assertEqual(t["provider_inventory_ids"], [provider])
            self.assertFalse(t["proven_absent_from_archive"])
            cand = t["candidate_providers"][0]
            self.assertTrue(cand["matched"])
            self.assertEqual(cand["resolved_payload_path"], resolved_path)
            self.assertEqual(cand["resolved_payload_type"], "regular")
            self.assertIn((provider, resolved_path), self.payload_by_key)
            self.assertTrue(t["referencing_services"])
        kill = self.targets_by_path["/bin/kill"]
        self.assertEqual(kill["activation_context"], "unconditional_provider_payload")
        self.assertEqual(kill["candidate_providers"][0]["resolution_steps"][0]["path"], "/bin")
        self.assertEqual(kill["candidate_providers"][0]["resolution_steps"][0]["source"], "baseline")
        self.assertEqual(kill["candidate_providers"][0]["resolution_steps"][0]["link_target"], "usr/bin")
        self.assertTrue(kill["candidate_providers"][0]["relation_evidence"]["direct_package_relations"])
        gjs = self.targets_by_path["/usr/bin/gjs"]
        self.assertEqual(gjs["candidate_providers"][0]["direct_target_payload_entry"]["type"], "symlink")
        self.assertEqual(gjs["candidate_providers"][0]["direct_target_payload_entry"]["link_target"], "gjs-console")
        self.assertEqual(len(gjs["referencing_services"]), 4)
        self.assertTrue(gjs["candidate_providers"][0]["relation_evidence"]["direct_package_relations"])
        app = self.targets_by_path["/usr/bin/gnome-extensions-app"]
        self.assertEqual(app["candidate_providers"][0]["direct_target_payload_entry"]["type"], "regular")
        self.assertEqual(app["candidate_providers"][0]["relation_evidence"]["direct_package_relations"][0]["relation_field"], "Suggests")
        agetty = self.targets_by_path["/usr/sbin/agetty"]
        self.assertEqual(agetty["activation_context"], "conditional_provider_payload")
        self.assertEqual(len(agetty["referencing_services"]), 4)
        self.assertTrue(agetty["conditional_activation"])
        self.assertTrue(any(
            r["relation_term_inventory_id"] == "mount|2.41.3-3ubuntu2.4|amd64"
            for r in agetty["candidate_providers"][0]["relation_evidence"]["source_chain_relations"]
        ))
        kmod = self.targets_by_path["/usr/bin/kmod"]
        self.assertEqual(kmod["activation_context"], "conditional_provider_payload")
        self.assertTrue(any("ConditionPathExists" in r.get("conditions", {})
                            for r in kmod["referencing_services"]))
        self.assertTrue(kmod["referencing_services"][0]["conditions"]["ConditionPathExists"] == ["/usr/bin/kmod"])
        quotaon = self.targets_by_path["/usr/sbin/quotaon"]
        self.assertEqual(quotaon["activation_context"], "conditional_provider_payload")
        self.assertEqual(len(quotaon["referencing_services"]), 2)

        rc = self.targets_by_path["/etc/rc.local"]
        self.assertEqual(rc["status"], "conditional_admin_created")
        self.assertEqual(rc["activation_context"], "conditional_admin_created")
        self.assertFalse(rc["provider_inventory_ids"])
        self.assertFalse(rc["proven_absent_from_archive"])
        self.assertFalse(rc["absence_evidence"]["path_proven_absent_from_archive"])
        self.assertFalse(rc["absence_evidence"]["selected_payload_has_path"])
        self.assertEqual(rc["absence_evidence"]["inventory_binary_package_records_for_initscripts"], [])
        self.assertTrue(any(
            v["declares_initscripts"] and not v["binary_record_in_inventory"]
            for v in rc["absence_evidence"]["source_declarations"].values()
        ))
        self.assertEqual(
            rc["referencing_services"][0]["conditions"]["ConditionFileIsExecutable"],
            ["/etc/rc.local"],
        )

        modules = self.targets_by_path["/etc/modules"]
        self.assertEqual(modules["kind"], "config_link")
        self.assertEqual(modules["status"], "conditional_site_local_unresolved")
        self.assertEqual(modules["activation_context"], "conditional_site_local_unresolved")
        self.assertFalse(modules["proven_absent_from_archive"])
        self.assertFalse(modules["absence_evidence"]["path_proven_absent_from_archive"])
        self.assertEqual(
            modules["referencing_services"][0]["service_path"],
            "/etc/modules-load.d/modules.conf",
        )
        self.assertEqual(modules["referencing_services"][0]["link_target"], "../modules")
        self.assertEqual(modules["referencing_services"][0]["resolved_target"], "/etc/modules")
        kmod_cand = modules["candidate_providers"][0]
        self.assertFalse(kmod_cand["matched"])
        self.assertFalse(modules["absence_evidence"]["candidate_payloads_checked"][0]["has_target_path"])
        summary_counts = self.summary["counts"]
        self.assertEqual(summary_counts["resolved_provider_payload"], 6)
        self.assertEqual(summary_counts["conditional_admin_created"], 1)
        self.assertEqual(summary_counts["conditional_site_local_unresolved"], 1)
        self.assertEqual(summary_counts["proven_absent_unresolved"], 0)
        self.assertEqual(summary_counts["unresolved_not_proven_absent"], 1)
        self.assertEqual(summary_counts["paths_proven_absent_from_archive"], 0)

    def test_license_attribution_and_raw_payload_match(self):
        self.assertEqual(len(self.licenses), 6)
        raw = read_provider_payloads([(l["inventory_id"], l["path"]) for l in self.licenses])
        for lic in self.licenses:
            payload_bytes = raw[(lic["inventory_id"], lic["path"])]["bytes"]
            stored = DIST / lic["stored_path"]
            self.assertEqual(stored.read_bytes(), payload_bytes)
            self.assertEqual(hashlib.sha256(payload_bytes).hexdigest(), lic["sha256"])
            self.assertEqual(len(payload_bytes), lic["bytes"])
            self.assertEqual(self.payload_by_key[(lic["inventory_id"], lic["path"])]["sha256"], lic["sha256"])
            self.assertIn(lic["format"], ("dep5", "freeform"))
            self.assertIn("license_expressions", lic)
            self.assertTrue(lic["copyright_lines"])
        for p in self.providers:
            direct = [l for l in self.licenses if l["inventory_id"] == p["inventory_id"]]
            self.assertTrue(direct or p["license_files"], p["inventory_id"])
            self.assertEqual(p["counts"]["license_files"], len(direct))
            self.assertGreaterEqual(p["counts"]["resolved_license_files"], p["counts"]["license_files"])
        kmod = self.provider_by_id["kmod|34.2-2ubuntu2|amd64"]
        self.assertEqual(kmod["counts"]["license_files"], 0)
        self.assertEqual(kmod["counts"]["resolved_license_files"], 1)
        resolved = kmod["license_files"][0]
        self.assertEqual(resolved["path"], "/usr/share/doc/libkmod2/copyright")
        self.assertEqual(resolved["source_package"], "libkmod2")
        self.assertEqual(resolved["via_doc_symlink"], "/usr/share/doc/kmod")
        self.assertEqual(self.summary["counts"]["licenses"]["packages_with_resolved_copyright"], 7)
        self.assertEqual(self.summary["counts"]["licenses"]["packages_with_direct_copyright"], 6)
        self.assertEqual(self.summary["counts"]["licenses"]["copyright_files"], 6)
        self.assertEqual(self.summary["counts"]["licenses"]["common_license_references_unresolved_in_baseline"], [])

    def test_coverage_and_deterministic_rebuild(self):
        self.assertEqual(self.coverage["type"], "compatibility_service_provider_coverage")
        self.assertFalse(self.coverage["package_code_executed"])
        self.assertFalse(self.coverage["metrics"]["behavioral_tests_executed"])
        gaps = self.coverage["gaps"]
        ids = [g["id"] for g in gaps]
        self.assertEqual(ids, [
            "E-GAP-CONTENTS-01", "E-GAP-ABSENCE-01", "E-GAP-PROVIDER-CLOSURE-01",
            "E-GAP-BEHAVIOR-01", "E-GAP-LICENSE-01",
        ])
        for g in gaps:
            self.assertTrue(g["root_cause"] and g["closure"] and g["observed"])
        baseline_before = {
            "build_lock": sha256_file(COMPAT / "dist" / "build.lock.json"),
            "files": sha256_file(COMPAT / "dist" / "files.jsonl.gz"),
            "summary": sha256_file(COMPAT / "dist" / "summary.json"),
            "services": sha256_file(COMPAT / "dist" / "services.jsonl.gz"),
            "debs_lock": sha256_file(COMPAT / "debs.lock.json"),
        }
        with scratch_tmpdir() as td:
            out = Path(td) / "dist"
            lock = build_providers.build(out, INVENTORY)
            self.assertEqual((out / "build.lock.json").read_bytes(),
                             (DIST / "build.lock.json").read_bytes())
            self.assertEqual(lock, self.build_lock)
            for rel in self.build_lock["outputs"]:
                self.assertEqual((out / rel).read_bytes(), (DIST / rel).read_bytes(), rel)
        baseline_after = {
            "build_lock": sha256_file(COMPAT / "dist" / "build.lock.json"),
            "files": sha256_file(COMPAT / "dist" / "files.jsonl.gz"),
            "summary": sha256_file(COMPAT / "dist" / "summary.json"),
            "services": sha256_file(COMPAT / "dist" / "services.jsonl.gz"),
            "debs_lock": sha256_file(COMPAT / "debs.lock.json"),
        }
        self.assertEqual(baseline_before, baseline_after)


if __name__ == "__main__":
    unittest.main()
