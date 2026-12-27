#!/usr/bin/env python3
"""Minimal regressions for runtime-lane source corrections and invariants."""
from __future__ import annotations

import re
import unittest
from pathlib import Path

LANE = Path(__file__).resolve().parents[1]
SOURCE = LANE / "source"


class DemoStandaloneRegressionTests(unittest.TestCase):
    def test_demo_uses_fixed_array_path_const_not_slice_literal(self) -> None:
        text = (SOURCE / "demo.blood").read_text(encoding="utf-8")
        self.assertIn('priv const DEMO_PATH: [u8; 5] = b"a/b/f";', text)
        self.assertIn("vfs.Path.from_bytes(DEMO_PATH)", text)
        code = "\n".join(
            line for line in text.splitlines()
            if not line.lstrip().startswith("///")
        )
        self.assertNotRegex(code, r'from_bytes\(\s*b"')
        # Only the fixed-array constant declaration keeps a byte-string literal.
        exprs = [line for line in code.splitlines()
                 if 'b"' in line and "priv const" not in line]
        self.assertEqual(exprs, [])

    def test_archive_bounds_and_ownership_invariants_retained(self) -> None:
        core = (SOURCE / "init_vfs.blood").read_text(encoding="utf-8")
        self.assertIn("archive.len > init_archive.MAX_ARCHIVE_BYTES", core)
        self.assertIn("end_offset > archive.len", core)
        self.assertIn("vfs.Vfs.new(owner, config)", core)
        self.assertIn("counts.handles != 1u64", core)
        self.assertNotRegex(core, r"pub fn stage_(?:archive|records)\([^)]*\bdest\b")
        tests = (SOURCE / "init_vfs_tests.blood").read_text(encoding="utf-8")
        self.assertGreaterEqual(tests.count("assert dest.counts() == before"), 1)
        self.assertGreaterEqual(tests.count("assert dest.audit() == before_audit"), 1)

    def test_nine_native_test_identities(self) -> None:
        tests = (SOURCE / "init_vfs_tests.blood").read_text(encoding="utf-8")
        cleaned = "\n".join(line.split("//", 1)[0] for line in tests.splitlines())
        names = re.findall(r'^\s*test\s+"([^"]+)"\s*\{', cleaned, re.MULTILINE)
        self.assertEqual(len(names), 9)
        self.assertEqual(len(set(names)), 9)


if __name__ == "__main__":
    unittest.main()
