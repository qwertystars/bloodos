#!/usr/bin/env python3
"""Lightweight contract tests for the team-fd-table lane evidence and source."""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
LANE = HERE.parent
ROOT = LANE.parents[2]
SCRIPTS = LANE / "scripts"
sys.path.insert(0, str(SCRIPTS))
import fd_model as fm  # noqa: E402
import make_pins  # noqa: E402


class FdTableContractTests(unittest.TestCase):
    def _env(self):
        env = dict(os.environ)
        env.update({
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONHASHSEED": "0",
            "TMPDIR": str(LANE / "tmp"),
            "TMP": str(LANE / "tmp"),
            "TEMP": str(LANE / "tmp"),
        })
        env.pop("BLOOD_CACHE_DIR", None)
        env.pop("BLOOD_PKG_CACHE", None)
        return env

    def test_oracle_evidence_contract(self):
        evidence_path = LANE / "evidence" / "oracle.json"
        self.assertTrue(evidence_path.is_file())
        data = json.loads(evidence_path.read_text(encoding="utf-8"))
        self.assertEqual(data["schema"], 1)
        self.assertEqual(data["status"], "PASS")
        self.assertEqual(data["published_vfs"]["path"], "components/vfs/vfs.blood")
        self.assertEqual(
            data["published_vfs"]["sha256"],
            hashlib.sha256((ROOT / "components/vfs/vfs.blood").read_bytes()).hexdigest(),
        )
        self.assertEqual(data["source_sha256"],
                         hashlib.sha256((LANE / "fdtable.blood").read_bytes()).hexdigest())
        self.assertEqual(data["totals"]["scenarios"], 12)
        self.assertEqual(len(data["scenarios"]), 12)
        self.assertGreater(data["totals"]["scenario_assertions"], 150)
        self.assertGreater(data["sweep"]["sequences"], 500)
        self.assertGreater(data["totals"]["assertions"], 40000)
        self.assertIn("host Python model/static oracle only", data["scope"])
        joined = " ".join(data["non_claims"]).lower()
        for term in ("not a blood compiler", "not kernel", "not booted-os"):
            self.assertIn(term, joined)
        raw = evidence_path.read_text(encoding="utf-8")
        self.assertNotIn("/home/", raw)
        self.assertNotIn(".bloodos/private", raw)

    def test_fixtures_final_and_earliest_baseline(self):
        final = subprocess.run(
            [sys.executable, "-B", str(SCRIPTS / "run_fixtures.py")],
            cwd=str(ROOT), env=self._env(), text=True,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        )
        self.assertEqual(final.returncode, 0, final.stdout)
        self.assertIn("fixtures: PASS pass=23 fail=0", final.stdout)
        baseline = subprocess.run(
            [sys.executable, "-B", str(SCRIPTS / "run_fixtures.py"),
             "--model", str(LANE / "evidence/pre_correction/fd_model_baseline.py")],
            cwd=str(ROOT), env=self._env(), text=True,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        )
        self.assertEqual(baseline.returncode, 1)
        self.assertIn("fixtures: FAIL pass=3 fail=20", baseline.stdout)
        preserved = (LANE / "evidence" / "earliest_failures.txt").read_text(encoding="utf-8")
        self.assertEqual(baseline.stdout, preserved)
        self.assertEqual(final.stdout, (LANE / "evidence" / "fixtures.txt").read_text(encoding="utf-8"))
        for label in (
            "dup-shares-ofd-offset-but-not-fd-flags",
            "dup2-invalid-source-preserves-target",
            "dup3-invalid-flags-preserves-target",
            "exec-closes-only-cloexec-and-releases-orphaned-ofd",
            "backing-handle-revocation-audit-and-fail-closed",
            "generation-exhaustion-open-fd-atomic",
        ):
            self.assertIn(f"FAIL {label}", preserved)
            self.assertIn(f"PASS {label}", final.stdout)

    def test_pins_and_preserved_inputs(self):
        expected = make_pins.expected()
        actual = json.loads((LANE / "pins.json").read_text(encoding="utf-8"))
        self.assertEqual(actual, expected)
        self.assertEqual(len(expected["read_only_inputs"]), 4)
        self.assertEqual(expected["read_only_inputs"]["components/vfs/vfs.blood"],
                         "5705fffdab608e36726a835f4b7dc86cb84ba0bbeb7b5bb095031bfcce99d184")
        for rel, digest in expected["lane_sources"].items():
            self.assertEqual(hashlib.sha256((LANE / rel).read_bytes()).hexdigest(), digest)
        for rel, digest in expected["preserved_baseline"].items():
            self.assertEqual(hashlib.sha256((LANE / rel).read_bytes()).hexdigest(), digest)

    def test_source_package_and_test_contract(self):
        pkg = (LANE / "package.blood").read_text(encoding="utf-8")
        self.assertIn('name: "fdtable"', pkg)
        self.assertIn('entry: "fdtable.demo.main"', pkg)
        self.assertIn("caps: []", pkg)
        core = (LANE / "fdtable.blood").read_text(encoding="utf-8")
        self.assertIn("pub const MAX_FDS: u64 = 16u64;", core)
        self.assertIn("pub const MAX_OFDS: u64 = 16u64;", core)
        self.assertIn("pub fn FdTable.dup(", core)
        self.assertIn("pub fn FdTable.dup2(", core)
        self.assertIn("pub fn FdTable.dup3(", core)
        self.assertIn("pub fn FdTable.close(", core)
        self.assertIn("pub fn FdTable.exec(", core)
        self.assertIn("pub fn FdTable.audit(", core)
        self.assertIn("let masked = flags & FD_CLOEXEC", core)
        self.assertIn("store.close_handle(t.owner, ofd_rec.handle)?", core)
        self.assertIn("vfs.VfsError", core)
        self.assertNotIn("std.", core)
        self.assertNotIn("Vec", core)
        self.assertNotIn("Box", core)
        self.assertNotIn("String", core)
        tests = (LANE / "fdtable_tests.blood").read_text(encoding="utf-8")
        self.assertEqual(tests.count('test "'), 12)
        self.assertIn("backing VFS revocation is reported by audit and fails closed", tests)
        self.assertNotIn("set_fd_flags(mut t", tests)
        demo = (LANE / "demo.blood").read_text(encoding="utf-8")
        self.assertIn("namespace fdtable.demo;", demo)
        self.assertIn("pub fn main() -> u8", demo)
        baseline = (LANE / "evidence/pre_correction/fdtable_baseline.blood").read_text(encoding="utf-8")
        diff = (LANE / "evidence/source-correction.diff").read_text(encoding="utf-8")
        self.assertNotEqual(baseline, core)
        self.assertIn("--- evidence/pre_correction/fdtable_baseline.blood", diff)
        self.assertIn("+++ fdtable.blood", diff)
        self.assertIn("+        store.close_handle(t.owner, ofd_rec.handle)?", diff)
        self.assertIn("-        // Pre-correction draft: freed OFD record without releasing VFS handle.", diff)

    def test_primary_source_and_nonclaims_docs(self):
        primary = (LANE / "PRIMARY-SOURCE.md").read_text(encoding="utf-8")
        for anchor in (
            "dup(2)", "dup2(2)", "dup3", "close(2)", "fcntl(2)",
            "F_DUPFD", "F_DUPFD_CLOEXEC", "F_GETFD", "F_SETFD",
            "open(2)", "fork(2)", "execve(2)", "getrlimit(2)",
            "RLIMIT_NOFILE", "a79543c10b2022bbe6bc557a4c2f945f3b959e9e",
            "fs/file.c", "fs/fcntl.c", "fs/open.c", "fs/exec.c",
            "ksys_dup3", "f_dupfd", "do_dup2", "set_close_on_exec(fd, argi & FD_CLOEXEC)",
        ):
            self.assertIn(anchor, primary)
        for doc in ("README.md", "STATUS.md", "HANDOFF.md", "INVARIANTS.md", "FAILURES.md"):
            text = (LANE / doc).read_text(encoding="utf-8")
            self.assertNotIn("/home/", text)
            self.assertNotIn(".bloodos/private", text)
        failures = (LANE / "FAILURES.md").read_text(encoding="utf-8")
        for cls in ("F1", "F2", "F3", "F4", "F5", "F6", "F7", "F8", "F9", "F10", "F11"):
            self.assertIn(cls, failures)
        status = (LANE / "STATUS.md").read_text(encoding="utf-8")
        self.assertIn("lightweight", status.lower())
        self.assertIn("deferred", status.lower())
        self.assertIn("no compiler", status.lower())
        self.assertIn("earliest", status.lower())


if __name__ == "__main__":
    unittest.main()
