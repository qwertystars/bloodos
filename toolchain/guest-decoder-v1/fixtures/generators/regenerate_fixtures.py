#!/usr/bin/env python3
"""Deterministically regenerate all frozen fixture sets in this package copy.

The four generators write only under their sibling `fixtures/<set>/` directories;
frozen real payloads are inputs and are never rewritten. Running this script on a
fresh copy of `fixtures/` reproduces every generated case and manifest byte-for-byte.
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
GENERATORS = [
    "make_regression_payloads.py",
    "make_review_fixtures.py",
    "make_oracle_fixtures.py",
    "make_got_prefix_fixtures.py",
]


def main() -> int:
    for name in GENERATORS:
        script = HERE / name
        if not script.is_file() or script.is_symlink():
            print(f"regenerate_fixtures: missing/symlinked generator {name}", file=sys.stderr)
            return 2
        proc = subprocess.run([sys.executable, "-B", str(script)], text=True)
        if proc.returncode != 0:
            print(f"regenerate_fixtures: {name} failed rc={proc.returncode}", file=sys.stderr)
            return proc.returncode
    print(f"regenerate_fixtures: {len(GENERATORS)} generators complete")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
