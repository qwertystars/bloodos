#!/usr/bin/env python3
"""Python checks for the independent ELF load-plan oracle and verification tooling."""
from __future__ import annotations

import ast
import importlib.util
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
VERIF = HERE.parent
ROOT = VERIF.parents[1]
TOOL = VERIF / "tools" / "elf_oracle.py"
GENERATED = HERE / "generated_conformance_tests.blood"


def load_oracle():
    spec = importlib.util.spec_from_file_location("verification_elf_oracle", TOOL)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


class OracleChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.o = load_oracle()

    def test_component_fixture_pins_match_independent_extraction_and_blood_source(self):
        fixtures = self.o.verify_pinned_fixtures()
        self.assertEqual([r["id"] for r in fixtures], ["dash", "bash", "zlib1g", "libstdcxx6"])
        for rec in fixtures:
            self.assertLessEqual(len(rec["prefix"]), 4096)
            self.assertEqual(rec["item"]["metadata_bytes"], len(rec["prefix"]))
            if rec["id"] == "dash":
                self.assertEqual(rec["plan"]["kind"], "Dyn")
                self.assertTrue(rec["plan"]["has_entry"])
                self.assertEqual(rec["plan"]["entry"], 0x4FB0)
                self.assertEqual(rec["plan"]["interpreter"], {"present": True, "file_offset": 884, "length": 27})
                self.assertEqual(rec["plan"]["segment_count"], 4)
            if rec["id"] == "zlib1g":
                self.assertEqual(rec["plan"]["kind"], "Dyn")
                self.assertFalse(rec["plan"]["has_entry"])
                self.assertFalse(rec["plan"]["interpreter"]["present"])
            if rec["id"] == "libstdcxx6":
                self.assertEqual(rec["plan"]["osabi"], 3)
                self.assertFalse(rec["plan"]["has_entry"])
        self.o.verify_component_fixture_source(fixtures)

    def test_all_pinned_compatibility_elves_checked_independently(self):
        scan = self.o.scan_all_pinned_elves()
        self.assertEqual(scan["records"], 356)
        self.assertEqual(scan["checked"], 356)
        self.assertEqual(scan["accepted"], 347)
        self.assertEqual(scan["refused"], 9)
        self.assertEqual(scan["refused_by_error"], {"UnsupportedType": 9})
        self.assertEqual(scan["types"], {"ET_EXEC": 0, "ET_DYN": 347, "ET_REL": 9, "other": 0})
        self.assertEqual(scan["interp_count"], 291)
        self.assertEqual(
            scan["interp_labels"],
            {"with_interp": 291, "no_interp_entry": 2, "no_interp_zero_entry": 54},
        )

    def test_generated_blood_suite_is_current_and_covers_requested_areas(self):
        expected = self.o.render_full()
        self.assertEqual(GENERATED.read_text(encoding="utf-8"), expected)
        cases = self.o.build_cases()
        self.assertGreaterEqual(len(cases), 90)
        accepted = [c for c in cases if c["error"] is None]
        refused = [c for c in cases if c["error"] is not None]
        self.assertGreater(len(accepted), 15)
        self.assertGreater(len(refused), 60)
        self.assertEqual({c["category"] for c in cases}, {
            "classification", "header", "bounds", "segments", "alignment", "entry", "interpreter"
        })
        errors = {c["error"] for c in refused}
        for required in (
            "UnsupportedType",
            "UnsupportedMachine",
            "BadProgramHeaderRange",
            "MetadataTruncated",
            "TooManyLoadSegments",
            "BadSegmentPermissions",
            "WritableExecutableSegment",
            "EmptySegment",
            "BadSegmentSizes",
            "SegmentFileRange",
            "SegmentAddressOverflow",
            "SegmentAddressLimit",
            "BadSegmentAlignment",
            "MisalignedSegment",
            "UnsortedSegments",
            "OverlappingSegments",
            "NoExecutableSegment",
            "MissingEntry",
            "EntryOutsideSegment",
            "BadInterpreterSize",
            "InterpreterRange",
            "BadInterpreterPath",
            "DuplicateInterpreter",
            "NoLoadSegments",
        ):
            self.assertIn(required, errors)
        self.assertIn("Exec", {c["plan"]["kind"] for c in accepted})
        self.assertIn("Dyn", {c["plan"]["kind"] for c in accepted})
        self.assertTrue(any(c["plan"]["has_entry"] for c in accepted))
        self.assertTrue(any(not c["plan"]["has_entry"] for c in accepted))
        # Pinned real-header cases are embedded too.
        pinned = self.o.load_component_records()
        self.assertGreaterEqual(len(pinned), 20)
        self.assertTrue(any(r["plan"] is not None and r["plan"]["interpreter"]["present"] for r in pinned))
        self.assertTrue(any(r["plan"] is not None and not r["plan"]["has_entry"] for r in pinned))
        self.assertTrue(any(r["error"] == "UnsupportedType" for r in pinned))
        self.assertTrue(any(r["error"] == "MetadataTruncated" for r in pinned))

    def test_oracle_model_accepts_minimal_and_rejects_documented_controls(self):
        o = self.o
        b, fl = o.valid_exec()
        err, plan = o.validate(b, fl)
        self.assertIsNone(err)
        self.assertEqual(plan["kind"], "Exec")
        self.assertEqual(plan["segment_count"], 2)
        self.assertEqual(plan["total_mem_bytes"], 0x300)
        self.assertEqual(plan["span_start"], 0x400000)
        self.assertEqual(plan["span_end"], 0x402000)

        b, fl = o.valid_pie()
        err, plan = o.validate(b, fl)
        self.assertIsNone(err)
        self.assertTrue(plan["has_entry"])
        self.assertEqual(plan["interpreter"], {"present": True, "file_offset": 0x200, "length": 27})

        shared, shared_len = o.valid_shared()
        for data, file_len, want in (
            (b"", 0, "TruncatedHeader"),
            (b, 63, "TruncatedHeader"),
            (b, 0x100, "InvalidFileLength"),
            (b[:32], fl, "MetadataTruncated"),
            (shared, 0x10FF, "SegmentFileRange"),
            (shared, 0x1100, None),
        ):
            err, plan = o.validate(data, file_len)
            self.assertEqual(err, want)
            self.assertEqual(plan is None, want is not None)

        self.assertIsNone(o.validate(*o.valid_pie(path=b"/a"))[0])
        self.assertIsNone(o.validate(*o.valid_pie(path=b"/..."))[0])
        err, plan = o.validate(*o.valid_pie(path=b""))
        self.assertEqual(err, "BadInterpreterSize")
        self.assertIsNone(plan)
        for path in (
            b"lib64/ld.so",
            b"/",
            b"/lib/./ld.so",
            b"/lib/../ld.so",
            b"/lib//ld.so",
            b"/lib/ld.so/",
            b"/lib/ld so",
            b"/lib\\ld.so",
            b"/lib/\x80ld.so",
        ):
            err, plan = o.validate(*o.valid_pie(path=path))
            self.assertEqual(err, "BadInterpreterPath", msg=repr(path))
            self.assertIsNone(plan)

    def test_safe_deb_reader_rejects_malformed_inputs(self):
        o = self.o
        for bad in (b"", b"!<arch>\nshort", b"not an archive"):
            with self.assertRaises(o.OracleError):
                o.parse_ar(bad)
        self.assertEqual(o.parse_ar(b"!<arch>\n"), {})
        with self.assertRaises(o.OracleError):
            o.read_deb_payloads(b"!<arch>\n", {"/usr/bin/dash"})

    def test_tooling_has_no_package_code_execution_primitives(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        forbidden_imports = {"subprocess", "os", "ctypes", "pty", "shutil"}
        forbidden_names = {"eval", "exec", "compile", "__import__", "system", "popen"}
        forbidden_attrs = {"extractall", "system", "popen", "fork", "spawn", "run"}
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
        run_sh = (VERIF / "run.sh").read_text(encoding="utf-8")
        for forbidden in ("dpkg-deb", "apt ", "sudo ", "qemu-system", "systemctl ", "dpkg "):
            self.assertNotIn(forbidden, run_sh)
        # The independent Blood tests never reference package paths or host services.
        for name in ("adversarial_tests.blood", "generated_conformance_tests.blood"):
            source = (HERE / name).read_text(encoding="utf-8")
            self.assertNotIn("std.", source)
            self.assertNotIn("compatibility/", source)


if __name__ == "__main__":
    unittest.main()
