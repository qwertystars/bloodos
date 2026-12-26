#!/usr/bin/env python3
"""Deterministically regenerate all derived package artifacts in this package copy.

Runs the four fixture generators, rebuilds patches 00-03 and the combined
patch from the clean published source root + overlay, and regenerates
manifest/derived checksums.
No Git writes, sibling lanes, or absolute host paths in outputs.
"""
from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE / "scripts"))
import package_lib as pl


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=None, help="clean published source root")
    args = ap.parse_args()
    root = Path(args.root).resolve() if args.root else pl.find_checkout(HERE)
    steps = [
        [sys.executable, "-B", str(HERE / "fixtures/generators/regenerate_fixtures.py")],
        [sys.executable, "-B", str(HERE / "scripts/make_patches.py"), "--root", str(root)],
        [sys.executable, "-B", str(HERE / "scripts/make_package_manifest.py"), "--root", str(root)],
    ]
    for step in steps:
        proc = subprocess.run(step, text=True)
        if proc.returncode != 0:
            print(f"regenerate: step failed rc={proc.returncode}: {step[2:]}", file=sys.stderr)
            return proc.returncode
    print("regenerate: deterministic package outputs complete")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
