#!/usr/bin/env python3
"""Tests for the safe static fixture extractor (no package/guest execution)."""
from __future__ import annotations

import ast
import copy
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
LANE = Path(__file__).resolve().parents[1]
SCRIPT = LANE / "scripts" / "extract_fixtures.py"
MANIFEST = LANE / "fixtures" / "examples.json"


def load_module():
    spec = importlib.util.spec_from_file_location("elf_extract_fixtures", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


class ExtractFixturesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_module()
        cls.doc = json.loads(MANIFEST.read_text(encoding="utf-8"))

    def test_manifest_pins_extract_real_prefixes(self):
        extracted = self.mod.verify_and_extract(ROOT, self.doc["fixtures"])
        self.assertEqual(len(extracted), len(self.doc["fixtures"]))
        for record in extracted:
            item = record["manifest"]
            prefix = record["prefix"]
            self.assertEqual(len(prefix), item["metadata_bytes"])
            self.assertLessEqual(len(prefix), self.mod.MAX_METADATA_BYTES)
            self.assertEqual(prefix[:4], b"\x7fELF")
            self.assertLessEqual(len(prefix), item["elf_bytes"])
            if item["interpreter"] is not None:
                start = item["interpreter_offset"]
                end = start + len(item["interpreter"])
                self.assertEqual(prefix[start:end], item["interpreter"].encode("ascii"))
                self.assertEqual(prefix[end], 0)

    def test_tampered_manifest_pins_are_rejected(self):
        cases = [
            ("elf_sha256", "0" * 64),
            ("deb_sha256", "0" * 64),
            ("deb_bytes", 1),
            ("metadata_bytes", 913),
            ("payload_path", "/usr/bin/not-dash"),
        ]
        for key, value in cases:
            with self.subTest(key=key):
                fixtures = copy.deepcopy(self.doc["fixtures"])
                fixtures[0][key] = value
                with self.assertRaises(self.mod.FixtureError):
                    self.mod.verify_and_extract(ROOT, fixtures)

    def test_ar_reader_rejects_malformed_archives(self):
        with self.assertRaises(self.mod.FixtureError):
            self.mod.parse_ar(b"not an archive")
        with self.assertRaises(self.mod.FixtureError):
            self.mod.parse_ar(b"!<arch>\nshort")
        with self.assertRaises(self.mod.FixtureError):
            self.mod.extract_payload(b"!<arch>\n", "/usr/bin/dash")

    def test_source_has_no_package_code_execution_primitives(self):
        tree = ast.parse(SCRIPT.read_text(encoding="utf-8"))
        forbidden_imports = {"subprocess", "os", "ctypes", "pty", "shutil"}
        forbidden_names = {"eval", "exec", "compile", "__import__", "system", "popen"}
        forbidden_attrs = {"extractall", "system", "popen", "fork", "spawn"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], forbidden_imports)
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    self.assertNotIn(node.module.split(".")[0], forbidden_imports)
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    self.assertNotIn(node.func.id, forbidden_names)
                elif isinstance(node.func, ast.Attribute):
                    self.assertNotIn(node.func.attr, forbidden_attrs)
            elif isinstance(node, ast.Attribute):
                self.assertNotIn(node.attr, forbidden_attrs)


if __name__ == "__main__":
    unittest.main()
