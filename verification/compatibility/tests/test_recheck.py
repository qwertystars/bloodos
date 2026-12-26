#!/usr/bin/env python3
"""Independent recheck assertions for regenerated compatibility/.

Run from repo root:
  python3 -B -m unittest discover -s verification/compatibility/tests -v
Read-only; never executes package code.
"""
from __future__ import annotations

import collections
import gzip
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

HERE = Path(__file__).resolve()
ROOT = HERE.parents[3]
DIST = ROOT / "compatibility" / "dist"
REC = HERE.parent.parent / "recheck-evidence" / "historical-hashes.sha256"


def sha_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()


def rjson(p: Path):
    return json.loads(p.read_text(encoding="utf-8"))


def rjsonl_gz(p: Path):
    with gzip.open(p, "rt", encoding="utf-8") as f:
        return [json.loads(line) for line in f]


def load_recheck():
    spec = importlib.util.spec_from_file_location(
        "compat_recheck", HERE.parent.parent / "scripts" / "recheck.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def load_privacy_check():
    spec = importlib.util.spec_from_file_location(
        "compat_privacy_check", HERE.parent.parent / "privacy_redaction_check.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class HistoricalEvidenceTests(unittest.TestCase):
    def test_historical_report_evidence_and_old_verifier_preserved(self):
        self.assertTrue(REC.is_file(), REC)
        privacy = load_privacy_check()
        results = privacy.verify_manifest(ROOT, REC, privacy.load_mapping())
        self.assertGreaterEqual(len(results), 10)
        failed = [(rel, reason) for rel, ok, reason in results if not ok]
        self.assertEqual([], failed)
        self.assertTrue((ROOT / "verification/compatibility/scripts/run-historical.sh").is_file())


class OriginalFindingsClosureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.elfs = rjsonl_gz(DIST / "elf.jsonl.gz")
        cls.symbols = rjsonl_gz(DIST / "symbols.jsonl.gz")
        cls.services = rjsonl_gz(DIST / "services.jsonl.gz")
        cls.files = rjsonl_gz(DIST / "files.jsonl.gz")
        cls.licenses = rjsonl_gz(DIST / "licenses.jsonl.gz")
        cls.packages = rjsonl_gz(DIST / "packages.jsonl.gz")
        cls.summary = rjson(DIST / "summary.json")
        cls.coverage = rjson(DIST / "coverage.json")

    def test_finding1_pie_flags_and_classification(self):
        pie = [e for e in self.elfs if e["elf_classification"] == "pie-executable"]
        self.assertEqual(len(pie), 291)
        for e in pie:
            self.assertIn("PIE", e["dynamic_flags_1"], e["path"])
        for e in self.elfs:
            if e["elf_classification"] != "pie-executable":
                self.assertNotIn("PIE", e["dynamic_flags_1"], e["path"])
        libc = next(e for e in self.elfs if e["path"] == "/usr/lib/x86_64-linux-gnu/libc.so.6")
        self.assertEqual(libc["elf_classification"], "shared-object")
        self.assertIn(libc["interpreter"], ("/lib64/ld-linux-x86-64.so.2",))
        ldconfig = next(e for e in self.elfs if e["path"] == "/usr/sbin/ldconfig")
        self.assertEqual(ldconfig["elf_classification"], "pie-executable")
        self.assertIsNone(ldconfig["interpreter"])
        self.assertNotIn("pie_or_dynamic_loader_interpreter", self.summary["counts"]["elf"])

    def test_finding2_copy_relocation_schema_and_versions(self):
        sym = self.summary["counts"]["symbols"]
        copy = [s for s in self.symbols if s["copy_relocation"]]
        self.assertEqual(len(copy), 1633)
        self.assertEqual(sym["defined_copy_relocations"], 1633)
        self.assertEqual(sym["defined_versioned_by_source"]["verneed"], 1633)
        for s in copy:
            self.assertTrue(s["defined"])
            self.assertEqual(s["version_source"], "verneed")
            self.assertTrue(s["version"] and s["version_file"])
            self.assertFalse(s["version_hidden"])
        for s in self.symbols:
            self.assertIn(s["version_source"], (None, "verdef", "verneed"))
            if s["defined"] and s["version_source"] == "verneed":
                self.assertTrue(s["copy_relocation"])
            if s["version_definition_symbol"]:
                self.assertTrue(s["defined"])
                self.assertIsNone(s["version"])
                self.assertFalse(s["copy_relocation"])
        locale = [s for s in self.symbols if s["package"] == "base-files" and s["path"] == "/usr/bin/locale-check" and s["name"] == "stderr"]
        self.assertEqual(len(locale), 1)
        self.assertEqual(locale[0]["version"], "GLIBC_2.2.5")
        self.assertEqual(locale[0]["version_file"], "libc.so.6")
        self.assertTrue(locale[0]["copy_relocation"])
        bash_bc = [s for s in self.symbols if s["package"] == "bash" and s["path"] == "/usr/bin/bash" and s["name"] == "BC"]
        self.assertEqual(bash_bc[0]["version"], "NCURSES6_TINFO_5.0.19991023")
        self.assertEqual(bash_bc[0]["version_file"], "libtinfo.so.6")
        self.assertEqual(sym["exported_unversioned"], sum(1 for s in self.symbols if s["defined"] and not s["version"]))
        self.assertEqual(sym["exported_versioned"], sum(1 for s in self.symbols if s["defined"] and s["version"]))

    def test_finding3_udev_logical_and_physical_counts(self):
        udev = [s for s in self.services if s["kind"] == "udev-rules"]
        self.assertEqual(len(udev), 50)
        self.assertEqual(sum(s["rule_count"] for s in udev), 874)
        self.assertEqual(sum(s["physical_line_count"] for s in udev), 955)
        by = {s["path"]: s for s in udev}
        self.assertEqual((by["/usr/lib/udev/rules.d/60-evdev.rules"]["rule_count"],
                          by["/usr/lib/udev/rules.d/60-evdev.rules"]["physical_line_count"]), (8, 16))
        self.assertEqual((by["/usr/lib/udev/rules.d/71-seat.rules"]["rule_count"],
                          by["/usr/lib/udev/rules.d/71-seat.rules"]["physical_line_count"]), (24, 32))
        self.assertEqual((by["/usr/lib/udev/rules.d/70-uaccess.rules"]["rule_count"],
                          by["/usr/lib/udev/rules.d/70-uaccess.rules"]["physical_line_count"]), (44, 45))
        for s in udev:
            self.assertLessEqual(s["rule_count"], s["physical_line_count"], s["path"])

    def test_finding4_service_descriptor_coverage(self):
        kinds = collections.Counter(s["kind"] for s in self.services)
        expected = {
            "systemd-unit-link": 14, "dbus-main-config": 2, "polkit-rules": 4,
            "polkit-rules-link": 1, "gsettings-override": 3, "config-fragment-link": 1,
        }
        for k, n in expected.items():
            self.assertEqual(kinds[k], n, k)
        self.assertEqual(self.summary["counts"]["service_kinds"], dict(sorted(kinds.items())))
        by = collections.defaultdict(list)
        for s in self.services:
            by[s["path"]].append(s)
        self.assertEqual(by["/usr/lib/systemd/system/gdm3.service"][0]["kind"], "systemd-unit-link")
        self.assertEqual(by["/usr/lib/systemd/system/gdm3.service"][0]["resolved_target"],
                         "/usr/lib/systemd/system/gdm.service")
        self.assertTrue(by["/usr/lib/systemd/system/cryptdisks.service"][0]["is_mask"])
        for path, count in (("/usr/share/dbus-1/system.conf", 4), ("/usr/share/dbus-1/session.conf", 1)):
            rec = by[path][0]
            self.assertEqual(rec["kind"], "dbus-main-config")
            self.assertEqual(rec["policy_count"], count)
            self.assertTrue(rec["policies"])
        gdm_rules = by["/usr/share/polkit-1/rules.d/20-gdm.rules"][0]
        self.assertEqual(gdm_rules["kind"], "polkit-rules")
        self.assertIn("org.gnome.displaymanager.displayfactory.manage-user-displays", gdm_rules["action_ids"])
        self.assertTrue(by["/usr/share/polkit-1/rules.d/10-systemd-logind-root-ignore-inhibitors.rules"][0]["is_example"])
        self.assertEqual(by["/usr/share/glib-2.0/schemas/00_org.gnome.shell.gschema.override"][0]["override_count"], 5)
        self.assertEqual(by["/usr/share/glib-2.0/schemas/10_mutter-common.gschema.override"][0]["override_count"], 1)
        self.assertEqual(by["/etc/modules-load.d/modules.conf"][0]["kind"], "config-fragment-link")
        # no old omission remains unclassified
        self.assertEqual(len([f for f in self.files if f["path"].startswith("/usr/share/polkit-1/rules.d/")]), 5)

    def test_finding5_and_finding6_and_residuals(self):
        e = self.summary["counts"]["elf"]
        self.assertEqual((e["pie_executables"], e["shared_objects"], e["relocatable_objects"],
                          e["pie_with_interpreter"], e["shared_objects_with_interpreter"]),
                         (291, 56, 9, 290, 1))
        self.assertEqual((e["pie_without_interpreter"], e["shared_objects_with_soname"],
                          e["shared_objects_without_soname"]), (1, 42, 14))
        free = [l for l in self.licenses if l["format"] == "freeform"]
        self.assertEqual(len(free), 10)
        self.assertTrue(all(l["copyright_lines"] for l in free))
        self.assertEqual(self.summary["counts"]["licenses"]["freeform_with_copyright_lines"], 10)
        self.assertEqual(self.summary["counts"]["licenses"]["freeform_copyright_line_total"], 501)
        self.assertTrue(all(l["copyright_lines"] == sorted(set(l["copyright_lines"])) for l in free))
        # config-fragment target is outside the selected slice (residual limitation)
        target_present = any(f["path"] == "/etc/modules" for f in self.files)
        self.assertFalse(target_present)

    def test_unresolved_service_references_and_provenance_limits(self):
        refs = self.summary["counts"]["service_exec_references"]
        self.assertEqual((refs["total"], refs["resolved_in_slice"], refs["unresolved_in_slice"]),
                         (117, 103, 14))
        self.assertEqual(len(refs["unresolved_references"]), 14)
        paths = {r["exec_path"] for r in refs["unresolved_references"]}
        self.assertEqual(paths, {"/bin/kill", "/usr/bin/gjs", "/usr/bin/gnome-extensions-app",
                                 "/usr/sbin/agetty", "/usr/bin/kmod", "/usr/sbin/quotaon", "/etc/rc.local"})
        for r in refs["unresolved_references"]:
            self.assertFalse(r["resolved_in_slice"])
            self.assertIsNone(r["resolved_path"])
        self.assertEqual(self.coverage["metrics"]["service_exec_references"],
                         {k: refs[k] for k in ("total", "resolved_in_slice", "unresolved_in_slice")})
        # portal activation Exec references must all resolve
        by_path = collections.defaultdict(list)
        for f in self.files:
            by_path[f["path"]].append(f)
        for s in self.services:
            if s["kind"] == "dbus-service" and "portal" in s["path"]:
                tok = s["exec"].split()[0]
                self.assertTrue(any(f["type"] in ("regular", "hardlink") for f in by_path.get(tok, [])), tok)


class RecheckHelperTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rc = load_recheck()

    def test_udev_independent_fold_contination_edge(self):
        text = "# comment\nACTION==\"add\", \\\n  SUBSYSTEM==\"usb\", \\\n# inner comment\n  NAME=\"x\"\n\nATTR==\"y\"\n"
        logical, physical, keys = self.rc.fold_udev_independent(text)
        self.assertEqual(len(logical), 2)
        self.assertEqual(physical, 4)
        self.assertEqual(keys, ["ACTION", "ATTR", "NAME", "SUBSYSTEM"])

    def test_independent_resolver_and_summary_schema(self):
        files = rjsonl_gz(DIST / "files.jsonl.gz")
        by = collections.defaultdict(list)
        for f in files:
            by[f["path"]].append(f)
        resolve = self.rc.make_resolver(by)
        self.assertEqual(resolve("/sbin/init"), "/usr/lib/systemd/systemd")
        self.assertEqual(resolve("/lib64/ld-linux-x86-64.so.2"), "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2")
        self.assertEqual(resolve("/bin/kill"), "/usr/bin/kill")
        self.assertIn("/bin", by)
        # Old misleading fields absent; new classification fields complete
        summary = rjson(DIST / "summary.json")
        self.assertNotIn("pie_or_dynamic_loader_interpreter", summary["counts"]["elf"])
        self.assertNotIn("shared_libraries_with_soname", summary["counts"]["elf"])
        for p in self.rc.rjsonl_gz(DIST / "packages.jsonl.gz"):
            self.assertIn("elf_classifications", p["counts"])
            self.assertIn("symbols_defined_copy_relocations", p["counts"])
            self.assertIn("symbols_defined_version_definition_markers", p["counts"])


if __name__ == "__main__":
    unittest.main()
