#!/usr/bin/env python3
"""Tests for the BloodOS compatibility interface inventory.

Run: python3 -B -m unittest discover -s compatibility/tests -v
"""

from __future__ import annotations

import ast
import collections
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
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPO = ROOT.parent
INVENTORY = REPO / "inventory"
DIST = ROOT / "dist"
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))
import build_interfaces  # noqa: E402
import debstatic  # noqa: E402
import fetch_debs  # noqa: E402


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
    base = _private_tmp_base("BLOODOS_COMPAT_TMP")
    return tempfile.TemporaryDirectory(prefix="bloodos-compat-test-", dir=str(base))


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


def read_payload_paths(pairs: list[tuple[str, str]]) -> dict[tuple[str, str], dict]:
    """Statically read specific files from hash-verified primary .debs (no execution)."""
    lock = read_json(ROOT / "debs.lock.json")
    entries = {e["inventory_id"]: e for e in lock["packages"]}
    grouped: dict[str, set[str]] = {}
    for iid, path in pairs:
        grouped.setdefault(iid, set()).add(path)
    results: dict[tuple[str, str], dict] = {}
    for iid in sorted(grouped):
        wanted = set(grouped[iid])
        entry = entries[iid]
        members = debstatic.parse_ar((ROOT / entry["deb_path"]).read_bytes())
        data_name = next(m for m in members if m.startswith("data.tar"))
        with debstatic.open_member_tar(data_name, members[data_name]) as tf:
            for m in tf:
                norm = build_interfaces.normalize_tar_path(m.name)
                if norm not in wanted:
                    continue
                if m.issym():
                    results[(iid, norm)] = {"type": "symlink", "link_target": m.linkname}
                elif m.isreg():
                    results[(iid, norm)] = {
                        "type": "regular",
                        "bytes": tf.extractfile(m).read(),
                    }
                else:
                    results[(iid, norm)] = {"type": "other"}
                wanted.discard(norm)
                if not wanted:
                    break
        if wanted:
            raise AssertionError(f"payload paths not found in {iid}: {sorted(wanted)}")
    return results


def fold_udev_rules(text: str) -> tuple[list[str], int]:
    """Independent logical-rule folding used by the udev regression test."""
    logical: list[str] = []
    physical = 0
    cont = False
    for raw in text.splitlines():
        st = raw.strip()
        if not st or st.startswith("#"):
            if cont:
                cont = st.endswith("\\")
            continue
        physical += 1
        if cont:
            content = st[:-1].rstrip() if st.endswith("\\") else st
            if content:
                logical[-1] = (logical[-1] + " " + content).strip()
            cont = st.endswith("\\")
            continue
        if st.endswith("\\"):
            logical.append(st[:-1].rstrip())
            cont = True
        else:
            logical.append(st)
    return logical, physical


class StaticRulesTests(unittest.TestCase):
    def test_pipeline_never_executes_package_code(self):
        for name in ("debstatic.py", "fetch_debs.py", "build_interfaces.py"):
            source = (SCRIPTS / name).read_text(encoding="utf-8")
            tree = ast.parse(source)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], {"subprocess", "pty", "multiprocessing"},
                                         f"{name} imports {alias.name}")
                elif isinstance(node, ast.ImportFrom):
                    self.assertNotIn((node.module or "").split(".")[0], {"subprocess", "pty", "multiprocessing"},
                                     f"{name} imports from {node.module}")
                elif isinstance(node, ast.Attribute):
                    if isinstance(node.value, ast.Name) and node.value.id in ("os", "shutil"):
                        self.assertNotIn(node.attr, {"system", "popen", "execv", "execvp", "execve", "execl"},
                                         f"{name} calls {node.value.id}.{node.attr}")
            self.assertNotIn("extractall", source, name)
            self.assertNotIn("dpkg-deb", source, name)

    def test_debstatic_rejects_malformed_ar(self):
        with self.assertRaises(debstatic.DebFormatError):
            debstatic.parse_ar(b"not-an-ar")
        with self.assertRaises(debstatic.DebFormatError):
            debstatic.parse_ar(b"!<arch>\nshort")
        with self.assertRaises(debstatic.DebFormatError):
            debstatic.open_member_tar("notatar", b"")

    def test_elf_parser_rejects_non_elf(self):
        with self.assertRaises(ValueError):
            debstatic.parse_elf(b"")
        with self.assertRaises(ValueError):
            debstatic.parse_elf(b"not an elf " + b"\0" * 64)

    def test_elf_dynamic_flags_include_pie_and_stub(self):
        self.assertEqual(debstatic._flag_names(0x08000000, debstatic._FLAGS_1), ["PIE"])
        self.assertEqual(debstatic._flag_names(0x04000000, debstatic._FLAGS_1), ["STUB"])
        self.assertEqual(debstatic._flag_names(0x08000009, debstatic._FLAGS_1),
                         ["NOW", "NODELETE", "PIE"])

    def test_path_normalization_rejects_traversal(self):
        self.assertEqual(build_interfaces.normalize_tar_path("./usr/bin/bash"), "/usr/bin/bash")
        self.assertEqual(build_interfaces.normalize_tar_path("usr//bin/./bash"), "/usr/bin/bash")
        with self.assertRaises(debstatic.DebFormatError):
            build_interfaces.normalize_tar_path("./usr/../etc/passwd")

    def test_license_parser_dep5_and_freeform(self):
        dep5 = b"""Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: example

Files: *
Copyright: 2024 Example Authors
License: GPL-3+
"""
        parsed = build_interfaces.parse_license_text(dep5)
        self.assertEqual(parsed["format"], "dep5")
        self.assertIn("GPL-3+", parsed["license_expressions"])
        self.assertIn("2024 Example Authors", parsed["copyright_lines"])
        free = build_interfaces.parse_license_text(
            b"Copyright 2025 Someone\nPermission is hereby granted, free of charge, to any person\n"
            b"This is public domain text.\n"
        )
        self.assertEqual(free["format"], "freeform")
        self.assertEqual(free["license_expressions"], [])
        self.assertIn("MIT", free["license_hints"])
        self.assertIn("Public-domain", free["license_hints"])
        self.assertIn("Copyright 2025 Someone", free["copyright_lines"])

    def test_freeform_copyright_notice_extraction(self):
        raw = (
            b"Random prose under the copyright holders of new code.\n"
            b"Copyright (C) 2010-2024 Example Corp.\n"
            b"libfoo - Copyright (c) 2011 Other Authors\n"
            b"Linux is copyrighted by Linus Torvalds and others.\n"
            b"Copyright:\n"
            b"    Copyright \xc2\xa9 2001 Alice\n"
            b"    \xc2\xa9 2002 Bob\n"
            b"License: GPL-2+\n"
        )
        parsed = build_interfaces.parse_license_text(raw)
        self.assertEqual(parsed["format"], "freeform")
        lines = parsed["copyright_lines"]
        self.assertIn("Copyright (C) 2010-2024 Example Corp.", lines)
        self.assertIn("libfoo - Copyright (c) 2011 Other Authors", lines)
        self.assertIn("Linux is copyrighted by Linus Torvalds and others.", lines)
        self.assertIn("Copyright © 2001 Alice", lines)
        self.assertIn("© 2002 Bob", lines)
        self.assertNotIn("Random prose under the copyright holders of new code.", lines)

    def test_keyfile_localization_filtering(self):
        sections = build_interfaces.parse_keyfile(
            "[Desktop Entry]\nName=Base\nName[fr]=Base FR\nExec=run %U\n"
            "[Desktop Action x]\nName=Act\nName[de]=Akt\n"
        )
        filtered, localized = build_interfaces.filter_localized_sections(sections)
        self.assertEqual(localized, 2)
        self.assertEqual(filtered["Desktop Entry"]["Name"], ["Base"])
        self.assertNotIn("Name[fr]", filtered["Desktop Entry"])


class AuthenticationAndLockTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lock = read_json(ROOT / "debs.lock.json")
        cls.selection = read_json(ROOT / "selection.json")
        cls.entries = {e["inventory_id"]: e for e in cls.lock["packages"]}

    def test_inventory_lock_and_debs_lock_verify_offline(self):
        info = fetch_debs.verify_inventory(INVENTORY)
        self.assertEqual(self.lock["target"], info["target"])
        verified = fetch_debs.verify_or_fetch(INVENTORY, download=False, write_lock=False)
        self.assertEqual(verified["package_count"], len(self.selection["packages"]))
        self.assertEqual(set(self.entries), {e["inventory_id"] for e in self.selection["packages"]})
        self.assertEqual(self.lock["inputs"]["selection"]["sha256"], fetch_debs.sha256_file(fetch_debs.SELECTION_PATH))

    def test_exact_ties_to_inventory_records(self):
        records = fetch_debs.load_selected_records(INVENTORY, self.selection)
        for iid, entry in self.entries.items():
            rec = records[iid]
            self.assertEqual(entry["inventory_record_sha256"], fetch_debs.canonical_record_sha256(rec))
            self.assertEqual(entry["package"], rec["package"])
            self.assertEqual(iid, f"{rec['package']}|{rec['version']}|{rec['architecture']}")
            self.assertEqual(entry["inventory_sha256"], rec["sha256"])
            self.assertEqual(entry["inventory_size_bytes"], rec["size_bytes"])
            self.assertEqual(entry["inventory_filename"], rec["filename"])
            self.assertIn(entry["selected_origin"], rec["origins"])
            self.assertEqual(entry["url"], f"{self.lock['target']['snapshot_url'].rstrip('/')}/{rec['filename'].lstrip('/')}")
            path = ROOT / entry["deb_path"]
            self.assertEqual(path.stat().st_size, entry["inventory_size_bytes"])
            self.assertEqual(sha256_file(path), entry["inventory_sha256"])
            self.assertEqual(entry["deb_path"], f"primary/debs/{Path(rec['filename']).name}")

    def test_tampered_deb_is_rejected(self):
        entry = next(e for e in self.lock["packages"] if e["package"] == "gcc-16-base")
        source = ROOT / entry["deb_path"]
        with scratch_tmpdir() as td:
            tmp = Path(td) / "tampered.deb"
            data = bytearray(source.read_bytes())
            data[-1] ^= 0x01
            tmp.write_bytes(bytes(data))
            with self.assertRaisesRegex(RuntimeError, "sha256 mismatch"):
                fetch_debs.verify_deb_file(tmp, entry, root=ROOT)
            tmp.write_bytes(source.read_bytes()[:-10])
            with self.assertRaisesRegex(RuntimeError, "size mismatch"):
                fetch_debs.verify_deb_file(tmp, entry, root=ROOT)
            with self.assertRaisesRegex(RuntimeError, "missing deb"):
                fetch_debs.verify_deb_file(Path(td) / "absent.deb", entry, root=ROOT)

    def test_tampered_lock_record_hash_is_rejected(self):
        bad = copy.deepcopy(self.lock)
        first = bad["packages"][0]
        first["inventory_record_sha256"] = "0" * 64
        with scratch_tmpdir() as td:
            tmp_lock = Path(td) / "debs.lock.json"
            fetch_debs.write_json(tmp_lock, bad)
            with self.assertRaisesRegex(RuntimeError, "inventory record hash mismatch"):
                build_interfaces.load_and_verify_inputs(INVENTORY, tmp_lock)

    def test_tampered_inventory_lock_is_rejected(self):
        with scratch_tmpdir() as td:
            tmp = Path(td)
            (tmp / "dist").mkdir(parents=True)
            shutil.copy2(INVENTORY / "sources.lock.json", tmp / "sources.lock.json")
            shutil.copy2(INVENTORY / "dist" / "build.lock.json", tmp / "dist" / "build.lock.json")
            (tmp / "dist" / "inventory.jsonl.gz").write_bytes(b"tampered")
            with self.assertRaisesRegex(RuntimeError, "does not match inventory build.lock"):
                fetch_debs.verify_inventory(tmp)
            bad_build = read_json(tmp / "dist" / "build.lock.json")
            bad_build["input_lock_sha256"] = "0" * 64
            fetch_debs.write_json(tmp / "dist" / "build.lock.json", bad_build)
            with self.assertRaisesRegex(RuntimeError, "input_lock_sha256"):
                fetch_debs.verify_inventory(tmp)


class DatasetIntegrityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build_lock = read_json(DIST / "build.lock.json")
        cls.summary = read_json(DIST / "summary.json")
        cls.coverage = read_json(DIST / "coverage.json")
        cls.selection = read_json(ROOT / "selection.json")
        cls.debs_lock = read_json(ROOT / "debs.lock.json")
        cls.criteria = read_json(DIST / "behavior_criteria.json")
        cls.packages = list(iter_jsonl_gz(DIST / "packages.jsonl.gz"))
        cls.files = list(iter_jsonl_gz(DIST / "files.jsonl.gz"))
        cls.elfs = list(iter_jsonl_gz(DIST / "elf.jsonl.gz"))
        cls.symbols = list(iter_jsonl_gz(DIST / "symbols.jsonl.gz"))
        cls.headers = list(iter_jsonl_gz(DIST / "headers.jsonl.gz"))
        cls.services = list(iter_jsonl_gz(DIST / "services.jsonl.gz"))
        cls.licenses = list(iter_jsonl_gz(DIST / "licenses.jsonl.gz"))
        cls.package_by_id = {p["inventory_id"]: p for p in cls.packages}
        cls.file_by_key = {(f["inventory_id"], f["path"]): f for f in cls.files}
        cls.elf_by_key = {(e["inventory_id"], e["path"]): e for e in cls.elfs}
        cls.by_path = build_interfaces.build_path_index(cls.files)

    def test_build_lock_hashes_sizes_and_records(self):
        self.assertEqual(self.build_lock["type"], "compatibility_build_lock")
        self.assertFalse(self.build_lock["package_code_executed"])
        self.assertEqual(self.build_lock["inputs"]["inventory_index_sha256"],
                         fetch_debs.verify_inventory(INVENTORY)["index_sha256"])
        for rel, expected in self.build_lock["outputs"].items():
            path = DIST / rel
            self.assertTrue(path.is_file(), rel)
            data = path.read_bytes()
            self.assertEqual(hashlib.sha256(data).hexdigest(), expected["sha256"], rel)
            self.assertEqual(len(data), expected["bytes"], rel)
            if "records" in expected:
                count = sum(1 for _ in iter_jsonl_gz(path))
                self.assertEqual(count, expected["records"], rel)
        self.assertIn("summary.json", self.build_lock["outputs"])
        self.assertIn("coverage.json", self.build_lock["outputs"])
        self.assertIn("behavior_criteria.json", self.build_lock["outputs"])
        self.assertIn("licenses.jsonl.gz", self.build_lock["outputs"])
        for lic in self.licenses:
            self.assertIn(lic["stored_path"], self.build_lock["outputs"])
            stored = DIST / lic["stored_path"]
            self.assertEqual(sha256_file(stored), lic["sha256"])
            self.assertEqual(stored.stat().st_size, lic["bytes"])

    def test_packages_tie_to_selection_and_inventory(self):
        self.assertEqual(len(self.packages), len(self.selection["packages"]))
        self.assertEqual({p["inventory_id"] for p in self.packages},
                         {e["inventory_id"] for e in self.selection["packages"]})
        for p in self.packages:
            iid = p["inventory_id"]
            self.assertEqual(iid, f"{p['package']}|{p['version']}|{p['architecture']}")
            entry = next(e for e in self.debs_lock["packages"] if e["inventory_id"] == iid)
            self.assertEqual(p["inventory_record_sha256"], entry["inventory_record_sha256"])
            self.assertEqual(p["deb_sha256"], entry["inventory_sha256"])
            self.assertEqual(p["inventory_sha256"], entry["inventory_sha256"])
            self.assertTrue(p["maintainer_scripts_not_executed"])
            self.assertIn("control_fields", p)
            self.assertIn("control_vs_inventory_field_differences", p)
            self.assertEqual(p["counts"]["files"], sum(1 for f in self.files if f["inventory_id"] == iid))
            self.assertEqual(p["counts"]["elf_objects"], sum(1 for e in self.elfs if e["inventory_id"] == iid))
            self.assertEqual(p["counts"]["headers"], sum(1 for h in self.headers if h["inventory_id"] == iid))
            self.assertEqual(p["counts"]["services"], sum(1 for s in self.services if s["inventory_id"] == iid))
            self.assertEqual(sum(p["counts"]["elf_classifications"].values()),
                             p["counts"]["elf_objects"])
            self.assertEqual(
                p["counts"]["symbols_defined"] + p["counts"]["symbols_imported"],
                sum(1 for s in self.symbols if s["inventory_id"] == iid),
            )
            self.assertEqual(
                p["counts"]["symbols_defined_versioned"] + p["counts"]["symbols_defined_unversioned"],
                p["counts"]["symbols_defined"],
            )
            self.assertIn("resolved_license_attribution", p)
        bash = self.package_by_id["bash|5.3-2ubuntu1|amd64"]
        self.assertIn("Description", bash["control_vs_inventory_field_differences"])

    def test_files_public_paths_and_base_layout(self):
        keys = set()
        for f in self.files:
            key = (f["inventory_id"], f["path"])
            self.assertNotIn(key, keys)
            keys.add(key)
            self.assertTrue(f["path"].startswith("/"), f["path"])
            self.assertNotIn("/../", f["path"])
            self.assertIn(f["inventory_id"], self.package_by_id)
            if f["type"] == "regular":
                self.assertIn("sha256", f)
                self.assertIn("size", f)
                self.assertGreaterEqual(f["size"], 0)
                self.assertNotIn("link_target", f)
            elif f["type"] in ("symlink", "hardlink"):
                self.assertIn("link_target", f)
            if f["is_conffile"]:
                self.assertIn(f["path"], self.package_by_id[f["inventory_id"]]["conffiles"])
            for bad in ("/postinst", "/preinst", "/prerm", "/postrm"):
                self.assertFalse(f["path"].endswith(bad), f["path"])
        base_id = "base-files|14ubuntu6.3|amd64"
        self.assertEqual(self.file_by_key[(base_id, "/bin")]["link_target"], "usr/bin")
        self.assertEqual(self.file_by_key[(base_id, "/lib")]["link_target"], "usr/lib")
        self.assertEqual(self.file_by_key[(base_id, "/lib64")]["link_target"], "usr/lib64")
        self.assertEqual(self.file_by_key[(base_id, "/usr/share/common-licenses/GPL-2")]["type"], "regular")
        self.assertEqual(self.file_by_key[("coreutils-from-uutils|0.0.0~ubuntu25|all", "/usr/bin/ls")]["type"], "symlink")
        self.assertEqual(self.file_by_key[("gnu-coreutils|9.7-3ubuntu2.1|amd64", "/usr/bin/gnutrue")]["type"], "regular")

    def test_elf_and_symbol_interfaces(self):
        for e in self.elfs:
            key = (e["inventory_id"], e["path"])
            f = self.file_by_key[key]
            self.assertEqual(f["type"], "regular")
            self.assertEqual(f["sha256"], e["sha256"])
            self.assertEqual(f["size"], e["bytes"])
            self.assertEqual(e["machine"], "x86-64")
            self.assertEqual(e["endianness"], "little")
            self.assertIn(e["elf_type"], ("DYN", "EXEC", "REL", "CORE"))
            self.assertIn(e["elf_classification"], (
                "relocatable", "executable", "pie-executable", "shared-object", "core", "other"
            ))
            self.assertIn("interpreter", e)
            self.assertIn("soname", e)
            self.assertIn("needed", e)
            self.assertEqual(e["symbol_count"], e["exported_symbol_count"] + e["imported_symbol_count"])
        libc_path = "/usr/lib/x86_64-linux-gnu/libc.so.6"
        libc_iid = "libc6|2.43-2ubuntu2.9|amd64"
        libc_elf = self.elf_by_key[(libc_iid, libc_path)]
        self.assertEqual(libc_elf["soname"], "libc.so.6")
        self.assertEqual(libc_elf["elf_classification"], "shared-object")
        self.assertNotIn("PIE", libc_elf["dynamic_flags_1"])
        self.assertEqual(libc_elf["interpreter"], "/lib64/ld-linux-x86-64.so.2")
        loader = self.elf_by_key[(libc_iid, "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2")]
        self.assertEqual(loader["soname"], "ld-linux-x86-64.so.2")
        self.assertEqual(loader["elf_classification"], "shared-object")
        dash_elf = self.elf_by_key[("dash|0.5.12-12ubuntu3|amd64", "/usr/bin/dash")]
        self.assertEqual(dash_elf["interpreter"], "/lib64/ld-linux-x86-64.so.2")
        self.assertIn("libc.so.6", dash_elf["needed"])
        self.assertEqual(dash_elf["elf_classification"], "pie-executable")
        self.assertIn("PIE", dash_elf["dynamic_flags_1"])
        ldconfig_elf = self.elf_by_key[("libc-bin|2.43-2ubuntu2.9|amd64", "/usr/sbin/ldconfig")]
        self.assertEqual(ldconfig_elf["elf_classification"], "pie-executable")
        self.assertIn("PIE", ldconfig_elf["dynamic_flags_1"])
        self.assertIsNone(ldconfig_elf["interpreter"])
        crt1_elf = self.elf_by_key[("libc6-dev|2.43-2ubuntu2.9|amd64", "/usr/lib/x86_64-linux-gnu/crt1.o")]
        self.assertEqual(crt1_elf["elf_type"], "REL")
        self.assertEqual(crt1_elf["elf_classification"], "relocatable")

        def find(iid_prefix, name, version):
            return [s for s in self.symbols
                    if s["inventory_id"].startswith(iid_prefix + "|") and s["defined"]
                    and s["name"] == name and s["version"] == version]

        printf = find("libc6", "printf", "GLIBC_2.2.5")
        self.assertEqual(len([s for s in printf if s["path"] == libc_path]), 1)
        malloc = find("libc6", "malloc", "GLIBC_2.2.5")
        self.assertTrue(any(s["path"] == libc_path and not s["version_hidden"] for s in malloc))
        start = find("libc6", "__libc_start_main", "GLIBC_2.34")
        self.assertTrue(any(s["path"] == libc_path and not s["version_hidden"] for s in start))
        old_start = find("libc6", "__libc_start_main", "GLIBC_2.2.5")
        self.assertTrue(any(
            s["path"] == libc_path and s["version_hidden"] and s["version_source"] == "verdef"
            for s in old_start
        ))
        memcpy = find("libc6", "memcpy", "GLIBC_2.14")
        self.assertTrue(any(s["path"] == libc_path and s["type"] == "IFUNC" for s in memcpy))
        self.assertTrue(any(s["version_definition_symbol"] for s in self.symbols))
        self.assertEqual(find("libstdc++6", "_ZSt4cout", "GLIBCXX_3.4")[0]["type"], "OBJECT")
        self.assertEqual(find("libssl3t64", "SSL_connect", "OPENSSL_3.0.0")[0]["path"],
                         "/usr/lib/x86_64-linux-gnu/libssl.so.3")
        self.assertTrue(find("zlib1g", "deflate", None))
        self.assertTrue(find("libsystemd0", "sd_notify", "LIBSYSTEMD_209"))
        self.assertTrue(find("libdbus-1-3", "dbus_bus_get", "LIBDBUS_1_3"))
        self.assertTrue(find("libglib2.0-0t64", "g_main_context_new", None))
        self.assertTrue(find("libcrypt1", "crypt", "XCRYPT_2.0"))
        self.assertTrue(find("libselinux1", "selinux_check_access", "LIBSELINUX_1.0"))
        self.assertTrue(find("libudev1", "udev_new", "LIBUDEV_183"))
        for s in self.symbols:
            self.assertIn(s["binding"], ("GLOBAL", "WEAK", "UNIQUE"))
            self.assertIn((s["inventory_id"], s["path"]), self.elf_by_key)
            self.assertIn(s["version_source"], (None, "verdef", "verneed"))
            if s["defined"] and s["copy_relocation"]:
                self.assertEqual(s["version_source"], "verneed")
                self.assertIsNotNone(s["version"])
                self.assertIsNotNone(s["version_file"])
            if s["defined"] and s["version_source"] == "verneed":
                self.assertTrue(s["copy_relocation"])
            if s["copy_relocation"]:
                self.assertTrue(s["defined"])
            if s["version_definition_symbol"]:
                self.assertTrue(s["defined"])
                self.assertIsNone(s["version"])
                self.assertFalse(s["copy_relocation"])
        bash_copy = [s for s in self.symbols
                     if s["package"] == "bash" and s["path"] == "/usr/bin/bash"
                     and s["name"] in ("stdout", "stderr", "BC")
                     and s["defined"]]
        by_name = {s["name"]: s for s in bash_copy}
        self.assertEqual(by_name["stdout"]["version"], "GLIBC_2.2.5")
        self.assertEqual(by_name["stdout"]["version_file"], "libc.so.6")
        self.assertEqual(by_name["stdout"]["version_source"], "verneed")
        self.assertTrue(by_name["stdout"]["copy_relocation"])
        self.assertFalse(by_name["stdout"]["version_hidden"])
        self.assertEqual(by_name["BC"]["version"], "NCURSES6_TINFO_5.0.19991023")
        self.assertEqual(by_name["BC"]["version_file"], "libtinfo.so.6")
        locale_copy = [s for s in self.symbols
                       if s["package"] == "base-files" and s["path"] == "/usr/bin/locale-check"
                       and s["name"] == "stderr" and s["defined"]]
        self.assertEqual(len(locale_copy), 1)
        self.assertEqual(locale_copy[0]["version"], "GLIBC_2.2.5")
        self.assertTrue(locale_copy[0]["copy_relocation"])

    def test_elf_and_symbol_summary_semantics(self):
        elf = self.summary["counts"]["elf"]
        classifications = collections.Counter(e["elf_classification"] for e in self.elfs)
        self.assertEqual(elf["relocatable_objects"], classifications["relocatable"])
        self.assertEqual(elf["executable_objects"], classifications["executable"])
        self.assertEqual(elf["pie_executables"], classifications["pie-executable"])
        self.assertEqual(elf["shared_objects"], classifications["shared-object"])
        self.assertEqual(elf["core_objects"], classifications["core"])
        self.assertEqual(elf["other_objects"], classifications["other"])
        self.assertEqual(
            sum(elf[k] for k in (
                "relocatable_objects", "executable_objects", "pie_executables",
                "shared_objects", "core_objects", "other_objects",
            )),
            elf["elf_objects"],
        )
        self.assertNotIn("pie_or_dynamic_loader_interpreter", elf)
        self.assertNotIn("shared_libraries_with_soname", elf)
        self.assertEqual(elf["pie_without_interpreter"], 1)
        self.assertEqual(elf["pie_with_interpreter"], elf["pie_executables"] - 1)
        self.assertEqual(elf["shared_objects_with_interpreter"], 1)
        self.assertEqual(elf["shared_objects_with_soname"] + elf["shared_objects_without_soname"],
                         elf["shared_objects"])
        self.assertGreater(elf["relocatable_objects"], 0)
        self.assertEqual(elf["with_interpreter"], sum(1 for e in self.elfs if e["interpreter"]))

        sym = self.summary["counts"]["symbols"]
        self.assertEqual(sym["exported"], sum(1 for s in self.symbols if s["defined"]))
        self.assertEqual(sym["imported"], sum(1 for s in self.symbols if not s["defined"]))
        self.assertEqual(sym["exported_versioned"],
                         sum(1 for s in self.symbols if s["defined"] and s["version"]))
        self.assertEqual(sym["exported_unversioned"],
                         sum(1 for s in self.symbols if s["defined"] and not s["version"]))
        self.assertEqual(sym["exported_hidden_version"],
                         sum(1 for s in self.symbols if s["defined"] and s["version_hidden"]))
        self.assertEqual(sym["defined_copy_relocations"],
                         sum(1 for s in self.symbols if s["defined"] and s["copy_relocation"]))
        self.assertEqual(sym["defined_version_definition_symbols"],
                         sum(1 for s in self.symbols if s["version_definition_symbol"]))
        self.assertEqual(sym["defined_versioned_by_source"]["verdef"],
                         sum(1 for s in self.symbols
                             if s["defined"] and s["version"] and s["version_source"] == "verdef"))
        self.assertEqual(sym["defined_versioned_by_source"]["verneed"],
                         sym["defined_copy_relocations"])
        self.assertEqual(
            sym["defined_versioned_by_source"]["verdef"] + sym["defined_versioned_by_source"]["verneed"],
            sym["exported_versioned"],
        )

    def test_headers_are_enumerated(self):
        for h in self.headers:
            self.assertTrue(h["path"].startswith("/usr/include/"), h["path"])
            self.assertTrue(h["path"].endswith(".h"), h["path"])
            f = self.file_by_key[(h["inventory_id"], h["path"])]
            self.assertEqual(f["type"], "regular")
            self.assertEqual(f["sha256"], h["sha256"])
            self.assertEqual(f["size"], h["bytes"])
        self.assertIn(("libc6-dev|2.43-2ubuntu2.9|amd64", "/usr/include/stdio.h"),
                      {(h["inventory_id"], h["path"]) for h in self.headers})

    def test_services_metadata_and_examples(self):
        allowed = {
            "systemd-unit", "systemd-unit-link", "systemd-enablement-link", "systemd-drop-in",
            "dbus-service", "dbus-service-link", "dbus-policy", "dbus-main-config",
            "dbus-interface", "desktop-entry", "autostart-entry", "gnome-session",
            "xdg-portal", "sysv-init-script", "sysv-init-link", "udev-rules",
            "udev-hwdb", "config-fragment", "config-fragment-link", "polkit-policy",
            "polkit-rules", "polkit-rules-link", "gsettings-schema", "gsettings-override",
            "gsettings-override-link",
        }
        seen = set()
        for s in self.services:
            self.assertIn(s["kind"], allowed)
            key = (s["inventory_id"], s["path"], s["kind"])
            self.assertNotIn(key, seen)
            seen.add(key)
            f = self.file_by_key[(s["inventory_id"], s["path"])]
            if f["type"] == "regular":
                self.assertEqual(s["sha256"], f["sha256"])
                self.assertEqual(s["bytes"], f["size"])
            else:
                self.assertIsNone(s["sha256"])
        by_path = {}
        for s in self.services:
            by_path.setdefault(s["path"], []).append(s)
        dbus_socket = by_path["/usr/lib/systemd/system/dbus.socket"][0]
        self.assertEqual(dbus_socket["kind"], "systemd-unit")
        self.assertEqual(dbus_socket["sections"]["Socket"]["ListenStream"], ["/run/dbus/system_bus_socket"])
        gdm = by_path["/usr/lib/systemd/system/gdm.service"][0]
        self.assertIn("display-manager.service", gdm["alias"])
        self.assertEqual(gdm["exec_start"], ["/usr/sbin/gdm3"])
        self.assertEqual(gdm["bus_name"], "org.gnome.DisplayManager")
        link = [s for s in by_path["/usr/lib/systemd/system/sysinit.target.wants/systemd-journald.service"]
                if s["kind"] == "systemd-enablement-link"][0]
        self.assertEqual(link["enabled_for"], "sysinit.target")
        self.assertEqual(link["enablement"], "wants")
        self.assertEqual(link["link_target"], "../systemd-journald.service")
        desc = by_path["/usr/share/wayland-sessions/gnome.desktop"][0]
        self.assertEqual(desc["exec"], "/usr/bin/gnome-session --session=gnome")
        portal = by_path["/usr/share/xdg-desktop-portal/portals/gnome.portal"][0]
        self.assertIn("org.freedesktop.impl.portal.ScreenCast", portal["interfaces"])
        iface = by_path["/usr/share/dbus-1/interfaces/org.gnome.Shell.Brightness.xml"][0]
        self.assertIn("SetDimming", [m["name"] for i in iface["interfaces"] for m in i["methods"]])
        policy = by_path["/usr/share/dbus-1/system.d/gdm.conf"][0]
        self.assertTrue(any(rule["attributes"].get("own") == "org.gnome.DisplayManager"
                            for p in policy["policies"] for rule in p["rules"]))
        schema = by_path["/usr/share/glib-2.0/schemas/org.gnome.SessionManager.gschema.xml"][0]
        self.assertIn("org.gnome.SessionManager", schema["schema_ids"])
        init = by_path["/etc/init.d/gdm3"][0]
        self.assertEqual(init["lsb_headers"]["Provides"], "gdm3")
        rules = by_path["/usr/lib/udev/rules.d/61-mutter.rules"][0]
        self.assertIn("SUBSYSTEM", rules["rule_keys"])
        frag = by_path["/usr/lib/tmpfiles.d/dbus.conf"][0]
        self.assertEqual(frag["fragment_type"], "tmpfiles")
        service_link = by_path["/usr/share/dbus-1/services/org.freedesktop.systemd1.service"][0]
        self.assertEqual(service_link["kind"], "dbus-service-link")
        self.assertEqual(service_link["link_target"], "../system-services/org.freedesktop.systemd1.service")
        portal_service = by_path["/usr/share/dbus-1/services/org.freedesktop.portal.Desktop.service"][0]
        self.assertEqual(portal_service["name"], "org.freedesktop.portal.Desktop")

    def test_udev_logical_rules_match_primary_payloads(self):
        udev = [s for s in self.services if s["kind"] == "udev-rules"]
        raw = read_payload_paths([(s["inventory_id"], s["path"]) for s in udev])
        logical_total = physical_total = 0
        for s in udev:
            text = raw[(s["inventory_id"], s["path"])]["bytes"].decode("utf-8", "replace")
            logical, physical = fold_udev_rules(text)
            keys = set()
            for line in logical:
                keys.update(re.findall(
                    r"(?<![A-Za-z0-9_])([A-Z][A-Z0-9_]{1,})\s*(?:\+=|-=|:=|=)", line
                ))
            self.assertEqual(s["rule_count"], len(logical), s["path"])
            self.assertEqual(s["physical_line_count"], physical, s["path"])
            self.assertEqual(s["rule_keys"], sorted(keys), s["path"])
            logical_total += s["rule_count"]
            physical_total += s["physical_line_count"]
        self.assertEqual(logical_total, 874)
        self.assertEqual(physical_total, 955)
        by_path = {s["path"]: s for s in udev}
        self.assertEqual((by_path["/usr/lib/udev/rules.d/60-evdev.rules"]["rule_count"],
                          by_path["/usr/lib/udev/rules.d/60-evdev.rules"]["physical_line_count"]), (8, 16))
        self.assertEqual((by_path["/usr/lib/udev/rules.d/71-seat.rules"]["rule_count"],
                          by_path["/usr/lib/udev/rules.d/71-seat.rules"]["physical_line_count"]), (24, 32))
        self.assertEqual((by_path["/usr/lib/udev/rules.d/70-uaccess.rules"]["rule_count"],
                          by_path["/usr/lib/udev/rules.d/70-uaccess.rules"]["physical_line_count"]), (44, 45))

    def test_service_config_omissions_and_primary_payload_parsing(self):
        by_path: dict[str, list[dict]] = {}
        for s in self.services:
            by_path.setdefault(s["path"], []).append(s)
        # Direct systemd unit alias/mask symlinks.
        unit_dirs = ("/usr/lib/systemd/system/", "/lib/systemd/system/", "/etc/systemd/system/",
                     "/usr/lib/systemd/user/", "/etc/systemd/user/")
        unit_suffixes = (".service", ".socket", ".target", ".timer", ".path", ".mount",
                         ".automount", ".slice", ".scope", ".device", ".swap")
        unit_links = [
            f for f in self.files
            if f["type"] == "symlink" and any(
                f["path"].startswith(b) and "/" not in f["path"][len(b):]
                and f["path"].endswith(unit_suffixes)
                for b in unit_dirs
            )
        ]
        self.assertEqual(len(unit_links), 14)
        for f in unit_links:
            recs = [s for s in by_path.get(f["path"], []) if s["kind"] == "systemd-unit-link"]
            self.assertEqual(len(recs), 1, f["path"])
            self.assertEqual(recs[0]["inventory_id"], f["inventory_id"])
            self.assertEqual(recs[0]["link_target"], f["link_target"])
            self.assertEqual(recs[0]["is_mask"], f["link_target"] == "/dev/null")
        gdm_link = by_path["/usr/lib/systemd/system/gdm3.service"][0]
        self.assertEqual(gdm_link["kind"], "systemd-unit-link")
        self.assertEqual(gdm_link["link_target"], "gdm.service")
        self.assertEqual(gdm_link["resolved_target"], "/usr/lib/systemd/system/gdm.service")
        default_target = by_path["/usr/lib/systemd/system/default.target"][0]
        self.assertEqual(default_target["link_target"], "graphical.target")
        cryptdisks = by_path["/usr/lib/systemd/system/cryptdisks.service"][0]
        self.assertTrue(cryptdisks["is_mask"])
        self.assertEqual(cryptdisks["link_target"], "/dev/null")

        # Polkit .rules files (regular + symlink) and raw content semantics.
        polkit_files = [f for f in self.files if f["path"].startswith("/usr/share/polkit-1/rules.d/")]
        self.assertEqual(len(polkit_files), 5)
        for f in polkit_files:
            self.assertIn(f["path"], by_path)
        raw_polkit = read_payload_paths([
            ("gdm3|50.3-0ubuntu0.2|amd64", "/usr/share/polkit-1/rules.d/20-gdm.rules"),
            ("systemd|259.9-0ubuntu0.1|amd64",
             "/usr/share/polkit-1/rules.d/10-systemd-logind-root-ignore-inhibitors.rules"),
            ("systemd|259.9-0ubuntu0.1|amd64", "/usr/share/polkit-1/rules.d/empower.rules"),
        ])
        gdm_rules = by_path["/usr/share/polkit-1/rules.d/20-gdm.rules"][0]
        self.assertEqual(gdm_rules["kind"], "polkit-rules")
        self.assertEqual(gdm_rules["add_rule_count"], 1)
        self.assertIn("org.gnome.displaymanager.displayfactory.manage-user-displays",
                      gdm_rules["action_ids"])
        self.assertEqual(gdm_rules["subject_groups"], ["gdm"])
        gdm_raw = raw_polkit[("gdm3|50.3-0ubuntu0.2|amd64",
                              "/usr/share/polkit-1/rules.d/20-gdm.rules")]["bytes"].decode()
        self.assertEqual(gdm_rules["action_ids"], sorted(set(re.findall(
            r"action\.id\s*={1,3}\s*[\"']([^\"']+)[\"']", gdm_raw
        ))))
        example_rec = by_path["/usr/share/polkit-1/rules.d/10-systemd-logind-root-ignore-inhibitors.rules.example"][0]
        self.assertEqual(example_rec["kind"], "polkit-rules")
        self.assertTrue(example_rec["is_example"])
        self.assertIn("org.freedesktop.login1.reboot-ignore-inhibit", example_rec["action_ids"])
        rules_link = by_path["/usr/share/polkit-1/rules.d/10-systemd-logind-root-ignore-inhibitors.rules"][0]
        self.assertEqual(rules_link["kind"], "polkit-rules-link")
        self.assertEqual(rules_link["link_target"],
                         "10-systemd-logind-root-ignore-inhibitors.rules.example")
        self.assertTrue(rules_link["is_example"])

        # D-Bus main bus configs with policy blocks/includes.
        main_configs = [f for f in self.files
                        if f["path"] in ("/usr/share/dbus-1/system.conf", "/usr/share/dbus-1/session.conf")]
        self.assertEqual(len(main_configs), 2)
        raw_dbus = read_payload_paths([(f["inventory_id"], f["path"]) for f in main_configs])
        expected_policies = {"/usr/share/dbus-1/system.conf": 4, "/usr/share/dbus-1/session.conf": 1}
        for f in main_configs:
            rec = by_path[f["path"]][0]
            self.assertEqual(rec["kind"], "dbus-main-config")
            self.assertEqual(rec["config_kind"], "main-config")
            root = ET.fromstring(raw_dbus[(f["inventory_id"], f["path"])]["bytes"])
            policies = [e for e in root if e.tag.split("}", 1)[-1] == "policy"]
            self.assertEqual(rec["policy_count"], len(policies))
            self.assertEqual(rec["policy_count"], expected_policies[f["path"]])
            rule_count = sum(
                1 for p in policies for e in p if e.tag.split("}", 1)[-1] in ("allow", "deny")
            )
            self.assertEqual(rec["rule_count"], rule_count)
            includes = [e.text.strip() for e in root
                        if e.tag.split("}", 1)[-1] == "include" and e.text]
            self.assertEqual([i["text"] for i in rec["includes"]], includes)
        sys_conf = by_path["/usr/share/dbus-1/system.conf"][0]
        self.assertEqual(sys_conf["listen"], ["unix:path=/run/dbus/system_bus_socket"])
        self.assertEqual(sys_conf["auth"], ["EXTERNAL"])
        self.assertEqual(sys_conf["pidfile"], "/run/dbus/pid")
        self.assertEqual(sys_conf["servicehelper"],
                         "/usr/lib/dbus-1.0/dbus-daemon-launch-helper")
        self.assertEqual(sys_conf["user"], "messagebus")
        sess_conf = by_path["/usr/share/dbus-1/session.conf"][0]
        self.assertEqual(sess_conf["listen"], ["unix:tmpdir=/tmp"])
        self.assertIn("session.d", sess_conf["includedirs"])
        self.assertTrue(any(limit["name"] == "max_message_size" for limit in sess_conf["limits"]))

        # GSettings overrides.
        overrides = [f for f in self.files
                     if f["path"].startswith("/usr/share/glib-2.0/schemas/")
                     and f["path"].endswith(".gschema.override")]
        self.assertEqual(len(overrides), 3)
        raw_overrides = read_payload_paths([(f["inventory_id"], f["path"]) for f in overrides])
        for f in overrides:
            rec = by_path[f["path"]][0]
            self.assertEqual(rec["kind"], "gsettings-override")
            text = raw_overrides[(f["inventory_id"], f["path"])]["bytes"].decode()
            assignments = [line for line in text.splitlines()
                           if "=" in line and not line.strip().startswith(("#", "["))]
            self.assertEqual(rec["override_count"], len(assignments))
            self.assertTrue(rec["schema_ids"])
        mutter_override = by_path["/usr/share/glib-2.0/schemas/10_mutter-common.gschema.override"][0]
        self.assertIn("org.gnome.mutter", mutter_override["schema_ids"])
        self.assertIn("GNOME", mutter_override["profiles"])
        self.assertEqual(mutter_override["overrides"][0]["key"], "experimental-features")
        shell_override = by_path["/usr/share/glib-2.0/schemas/10_gnome-shell.gschema.override"][0]
        self.assertIn("favorite-apps", [o["key"] for o in shell_override["overrides"]])

        # Config-fragment symlink.
        config_symlinks = [
            f for f in self.files
            if f["type"] == "symlink"
            and re.match(r"^/(usr/lib|etc)/(modules-load|sysctl|tmpfiles|sysusers|binfmt)\.d/", f["path"])
        ]
        self.assertEqual(len(config_symlinks), 1)
        conf_link = by_path["/etc/modules-load.d/modules.conf"][0]
        self.assertEqual(conf_link["kind"], "config-fragment-link")
        self.assertEqual(conf_link["fragment_type"], "modules-load")
        self.assertEqual(conf_link["link_target"], "../modules")
        self.assertEqual(conf_link["resolved_target"], "/etc/modules")

    def test_service_exec_references_and_path_resolver(self):
        refs = self.summary["counts"]["service_exec_references"]
        self.assertEqual(refs["total"], refs["resolved_in_slice"] + refs["unresolved_in_slice"])
        self.assertEqual(len(refs["unresolved_references"]), refs["unresolved_in_slice"])
        self.assertEqual(refs["unresolved_in_slice"], 14)
        unresolved_paths = {r["exec_path"] for r in refs["unresolved_references"]}
        for expected in ("/bin/kill", "/usr/bin/gjs", "/usr/bin/gnome-extensions-app",
                         "/usr/sbin/agetty", "/etc/rc.local"):
            self.assertIn(expected, unresolved_paths)
        for ref in refs["unresolved_references"]:
            self.assertFalse(ref["resolved_in_slice"])
            self.assertFalse(ref["resolved_path"] and any(
                f["type"] in ("regular", "hardlink")
                for f in self.by_path.get(ref["resolved_path"], [])
            ))
        # Every resolved reference points at an actual payload file and portal activation resolves.
        resolved_portal = 0
        for s in self.services:
            tokens = []
            if s["kind"] == "dbus-service" and s.get("exec"):
                tokens = [s["exec"].split()[0]]
            elif s["kind"] == "systemd-unit":
                tokens = list(s.get("exec_paths", []))
            for tok in tokens:
                if not tok.startswith("/"):
                    continue
                match = [r for r in refs["unresolved_references"]
                         if r["service_inventory_id"] == s["inventory_id"]
                         and r["service_path"] == s["path"] and r["exec_path"] == tok]
                resolved = build_interfaces.resolve_payload_path(tok, self.by_path)
                if match:
                    self.assertFalse(any(
                        f["type"] in ("regular", "hardlink")
                        for f in self.by_path.get(resolved or "", [])
                    ))
                else:
                    self.assertIsNotNone(resolved, tok)
                    self.assertTrue(any(
                        f["type"] in ("regular", "hardlink")
                        for f in self.by_path[resolved]
                    ), tok)
                    if s["kind"] == "dbus-service" and "portal" in s["path"]:
                        resolved_portal += 1
        self.assertGreater(resolved_portal, 0)
        self.assertEqual(
            build_interfaces.resolve_payload_path("/bin/systemctl", self.by_path),
            "/usr/bin/systemctl",
        )
        self.assertEqual(
            build_interfaces.resolve_payload_path("/sbin/init", self.by_path),
            "/usr/lib/systemd/systemd",
        )
        self.assertEqual(
            build_interfaces.resolve_payload_path("/lib64/ld-linux-x86-64.so.2", self.by_path),
            "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
        )
        self.assertIsNone(build_interfaces.resolve_payload_path("/bin/kill", self.by_path))
        self.assertEqual(self.coverage["metrics"]["service_exec_references"],
                         {k: refs[k] for k in ("total", "resolved_in_slice", "unresolved_in_slice")})
        scope_gap = next(g for g in self.coverage["gaps"] if g["id"] == "C-GAP-SCOPE-01")
        self.assertEqual(scope_gap["observed"]["service_exec_references"]["unresolved_in_slice"],
                         refs["unresolved_in_slice"])

    def test_license_attribution_and_resolution(self):
        for lic in self.licenses:
            self.assertRegex(lic["path"], r"^/usr/share/doc/[^/]+/copyright$")
            self.assertEqual(lic["sha256"], sha256_file(DIST / lic["stored_path"]))
            self.assertEqual(lic["bytes"], (DIST / lic["stored_path"]).stat().st_size)
            f = self.file_by_key[(lic["inventory_id"], lic["path"])]
            self.assertEqual(f["sha256"], lic["sha256"])
            self.assertEqual(f["size"], lic["bytes"])
            self.assertIn(lic["format"], ("dep5", "freeform"))
        for p in self.packages:
            self.assertTrue(p["license_files"] or p["resolved_license_attribution"],
                            p["inventory_id"])
            if p["license_files"]:
                self.assertEqual(len(p["license_files"]), p["counts"]["license_files"])
        libstdcxx = self.package_by_id["libstdc++6|16-20260322-1ubuntu1.1|amd64"]
        resolved = libstdcxx["resolved_license_attribution"]
        self.assertEqual(len(resolved), 1)
        self.assertEqual(resolved[0]["copyright_path"], "/usr/share/doc/gcc-16-base/copyright")
        self.assertEqual(resolved[0]["source_package"], "gcc-16-base")
        self.assertIn(resolved[0]["stored_path"], self.build_lock["outputs"])
        self.assertTrue(any(lic["license_expressions"] for lic in self.licenses))
        freeform = [lic for lic in self.licenses if lic["format"] == "freeform"]
        self.assertEqual(len(freeform), 10)
        self.assertTrue(all(lic["copyright_lines"] for lic in freeform))
        self.assertEqual(self.summary["counts"]["licenses"]["freeform_with_copyright_lines"],
                         len(freeform))
        self.assertEqual(self.summary["counts"]["licenses"]["freeform_copyright_line_total"],
                         sum(len(lic["copyright_lines"]) for lic in freeform))
        raw_free = read_payload_paths([(lic["inventory_id"], lic["path"]) for lic in freeform])
        for lic in freeform:
            raw = raw_free[(lic["inventory_id"], lic["path"])]["bytes"]
            self.assertEqual(raw, (DIST / lic["stored_path"]).read_bytes())
        free_by_pkg = {lic["package"]: lic for lic in freeform}
        for pkg, needle in (
            ("gcc-16-base", "GCC is Copyright (C) 1986-2025 Free Software Foundation, Inc."),
            ("gdm3", "Copyright © 2002-2018  Red Hat Inc."),
            ("gnome-shell", "© 2000 Helix Code, Inc."),
            ("gnome-shell-common", "© 2000 Helix Code, Inc."),
            ("gnome-session", "Copyright © 1998-2018  Free Software Foundation, Inc."),
            ("gnome-session-bin", "Copyright © 1998-2018  Free Software Foundation, Inc."),
            ("libcrypt1", "* Copyright Thorsten Kukuk, Björn Esser, Zack Weinberg; LGPL (v2.1 or later):"),
            ("linux-libc-dev", "Linux is copyrighted by Linus Torvalds and others."),
            ("xserver-common", "Copyright © 2011 Dave Airlie"),
            ("xwayland", "Copyright © 2011 Dave Airlie"),
        ):
            self.assertIn(needle, free_by_pkg[pkg]["copyright_lines"], pkg)
        gap = next(g for g in self.coverage["gaps"] if g["id"] == "C-GAP-LICENSE-01")
        self.assertEqual(gap["observed"]["freeform_with_copyright_lines"], len(freeform))

    def test_behavior_criteria_cover_categories_and_reference_real_interfaces(self):
        self.assertFalse(self.criteria["executed"])
        self.assertFalse(self.coverage["metrics"]["behavioral_tests_executed"])
        self.assertFalse(self.coverage["metrics"]["abi_verdicts_computed"])
        datasets = {
            "packages": self.packages, "files": self.files, "elf": self.elfs,
            "symbols": self.symbols, "headers": self.headers,
            "services": self.services, "licenses": self.licenses,
        }
        stats = build_interfaces.validate_criteria(self.criteria, datasets)
        self.assertEqual(stats["criteria_count"], len(self.criteria["criteria"]))
        self.assertEqual(stats["reference_count"],
                         sum(len(c["interface_refs"]) for c in self.criteria["criteria"]))
        covered = {c["category"] for c in self.criteria["criteria"]}
        self.assertTrue(set(self.selection["categories"]) <= covered)
        self.assertIn("license-attribution", covered)

    def test_coverage_gaps_are_structured_and_reference_metrics(self):
        self.assertEqual(self.coverage["type"], "compatibility_coverage")
        self.assertFalse(self.coverage["package_code_executed"])
        self.assertFalse(self.coverage["coverage_unit"].startswith("installed"))
        ids = [g["id"] for g in self.coverage["gaps"]]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(ids, [
            "C-GAP-SCOPE-01", "C-GAP-FILES-01", "C-GAP-ABI-01", "C-GAP-SERVICES-01",
            "C-GAP-LICENSE-01", "C-GAP-METADATA-01", "C-GAP-AUTH-01", "C-GAP-TOOLING-01",
        ])
        for gap in self.coverage["gaps"]:
            self.assertTrue(gap["id"] and gap["root_cause"] and gap["closure"])
            self.assertTrue(gap["observed"])
        self.assertEqual(self.summary["counts"]["packages"], len(self.packages))
        self.assertEqual(self.summary["counts"]["files"], len(self.files))
        self.assertEqual(self.summary["counts"]["services"], len(self.services))
        self.assertEqual(self.summary["counts"]["licenses"]["copyright_files"], len(self.licenses))
        self.assertEqual(self.summary["counts"]["licenses"]["packages_with_resolved_copyright"],
                         len(self.packages))

    def test_build_is_byte_deterministic(self):
        with scratch_tmpdir() as td:
            out = Path(td) / "dist"
            lock = build_interfaces.build(out, INVENTORY)
            self.assertEqual((out / "build.lock.json").read_bytes(),
                             (DIST / "build.lock.json").read_bytes())
            self.assertEqual(lock, self.build_lock)
            for rel in self.build_lock["outputs"]:
                self.assertEqual((out / rel).read_bytes(), (DIST / rel).read_bytes(), rel)


if __name__ == "__main__":
    unittest.main()
