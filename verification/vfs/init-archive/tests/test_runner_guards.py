#!/usr/bin/env python3
"""Cheap regressions for the public package gated runner and identity gate."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
from root import find_checkout_root  # noqa: E402

LANE = Path(__file__).resolve().parents[1]
ROOT = find_checkout_root(LANE)
SCRIPTS = LANE / "scripts"
RUNNER = SCRIPTS / "run_gated.sh"
CHECKER = SCRIPTS / "check_gate_output.py"


class RunnerIsolationTests(unittest.TestCase):
    def test_runner_private_checkout_bloodos_scratch_and_cache(self) -> None:
        text = RUNNER.read_text(encoding="utf-8")
        for marker in (
            "set -euo pipefail", "umask 077", "PROJECT.md",
            "BLOODOS_HEAVY_SERIAL:-", "bloodos-heavy-${uid}.scope",
            "norm_under_bloodos", 'stat -c %a "$d"',
            'export BLOOD_CACHE_DIR="$CACHE"',
            'export TMPDIR="$WORK/tmp"', 'export HOME="$WORK/home"',
            'export XDG_CACHE_HOME="$CACHE/xdg"',
            'export TMPDIR="$WORK/tmp" TMP="$WORK/tmp"',
            "ignoring cache directory",
            "coordination/scripts/heavy_job.py",
        ):
            self.assertIn(marker, text, marker)
        self.assertNotIn("parents[2]", text)
        self.assertNotIn(".bloodos/work/team-init-vfs", text)
        self.assertNotIn("BLOODOS_INIT_VFS_READY", text)

    def test_runner_requires_identity_stage_and_standalone_checks(self) -> None:
        text = RUNNER.read_text(encoding="utf-8")
        for marker in (
            "privacy_scan.py", "sha256sum -c MANIFEST.sha256",
            "check_gate_output.py", "test-list.log", "test-vm.log",
            "BLOOD_DEV_STANDALONE=1", "statically linked",
            "no dynamic section", "LOAD.*RW", "libc\\.so",
            ".team-init-vfs-public-stage",
        ):
            self.assertIn(marker, text, marker)

    def test_identity_checker_accepts_pins_identities_and_rejects_drift(self) -> None:
        pins_path = LANE / "pins.json"
        names = json.loads(pins_path.read_text(encoding="utf-8"))[
            "test_identities"]["qualified_sorted"]
        self.assertEqual(len(names), 9)
        tmp = LANE / ".tmp-identity-check"
        try:
            tmp.mkdir()
            good = "".join(
                f"{name} (depth 0, Direct) native\n" for name in names
            ) + "ok listed=9 picked=9 executed=0 passed=0 failed=0 skipped=0 refused=0\n"
            good_path = tmp / "good.log"
            good_path.write_text(good, encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, "-B", str(CHECKER), "list",
                 str(good_path), str(pins_path)],
                cwd=LANE, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            missing = "".join(
                f"{name} (depth 0, Direct) native\n" for name in names[:-1]
            ) + "ok listed=8 picked=8 executed=0 passed=0 failed=0 skipped=0 refused=0\n"
            bad_path = tmp / "bad.log"
            bad_path.write_text(missing, encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, "-B", str(CHECKER), "list",
                 str(bad_path), str(pins_path)],
                cwd=LANE, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(proc.returncode, 1)
        finally:
            if tmp.exists():
                for child in tmp.iterdir():
                    child.unlink()
                tmp.rmdir()
        self.assertFalse(tmp.exists())


if __name__ == "__main__":
    unittest.main()
