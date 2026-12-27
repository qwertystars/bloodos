#!/usr/bin/env python3
"""Run the lightweight static/negative-contract audit for boot/vfs-guest-v1.

No Blood compiler, build, QEMU, host scope, network, Git write, or external scratch.
Read-only checks run first; fixtures/patch/staging/evidence are checked, not rewritten.
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent


def run(argv):
    print("+", " ".join(str(x) for x in argv), flush=True)
    rc = subprocess.run([sys.executable, "-B", *map(str, argv[1:])]).returncode
    return rc


def main() -> int:
    steps = [
        [sys.executable, BASE / "scripts" / "write_provenance.py", "--check"],
        [sys.executable, BASE / "scripts" / "check_prior_evidence.py"],
        [sys.executable, BASE / "scripts" / "gen_fixtures.py", "--check"],
        [sys.executable, BASE / "scripts" / "make_patch.py", "--check"],
        [sys.executable, BASE / "scripts" / "gen_negative_fixtures.py", "--check"],
        [sys.executable, BASE / "scripts" / "stage.py",
         "--stage-dir", BASE / "staging", "--check"],
        [sys.executable, BASE / "scripts" / "static_tests.py"],
        [sys.executable, "-B", "-m", "unittest", "discover",
         "-s", str(BASE / "tests"), "-p", "test_*.py", "-v"],
    ]
    for step in steps:
        rc = run(step)
        if rc != 0:
            return rc
    print("verify_lightweight: PASS (source/fixtures/patch/staging/prior-evidence/"
          "negative audit only; no build/QEMU)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
