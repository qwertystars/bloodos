#!/usr/bin/env python3
"""Generate or check SHA-256 pins for read-only published inputs and lane files.

No compiler, scratch, network, or Git write is used. `--check` verifies
`pins.json`; default rewrites deterministically.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
LANE = HERE.parent
ROOT = LANE.parents[2]
PINS = LANE / "pins.json"

READ_ONLY = [
    "components/vfs/vfs.blood",
    "components/vfs/package.blood",
    "components/vfs/README.md",
    "components/vfs/AGENTS.md",
]
LANE_SOURCES = [
    "fdtable.blood",
    "fdtable_tests.blood",
    "demo.blood",
    "package.blood",
    "blood-lint.json",
    "fixtures/regressions.json",
    "PRIMARY-SOURCE.md",
    "INVARIANTS.md",
    "FAILURES.md",
    "scripts/fd_model.py",
    "scripts/oracle.py",
    "scripts/run_fixtures.py",
    "scripts/static_check.py",
    "scripts/make_pins.py",
    "scripts/stage.py",
    "scripts/verify_lightweight.py",
    "tests/test_oracle.py",
]
PRESERVED_BASELINE = [
    "evidence/pre_correction/fd_model_baseline.py",
    "evidence/pre_correction/fdtable_baseline.blood",
]


def sha_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def expected() -> dict:
    return {
        "schema": 1,
        "scope": "team-fd-table read-only published VFS inputs, lane sources, and preserved pre-correction baseline",
        "read_only_inputs": {rel: sha_file(ROOT / rel) for rel in sorted(READ_ONLY)},
        "lane_sources": {rel: sha_file(LANE / rel) for rel in sorted(LANE_SOURCES)},
        "preserved_baseline": {rel: sha_file(LANE / rel) for rel in sorted(PRESERVED_BASELINE)},
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    data = expected()
    text = json.dumps(data, indent=2, sort_keys=True) + "\n"
    if args.check:
        if not PINS.is_file():
            print("pins: MISSING pins.json", file=sys.stderr)
            return 1
        if PINS.read_text(encoding="utf-8") != text:
            print("pins: MISMATCH pins.json; regenerate with make_pins.py", file=sys.stderr)
            return 1
        print(f"pins: PASS read_only={len(data['read_only_inputs'])} "
              f"lane_sources={len(data['lane_sources'])} "
              f"preserved_baseline={len(data['preserved_baseline'])}")
        return 0
    PINS.write_text(text, encoding="utf-8")
    print(f"pins: wrote {len(data['read_only_inputs'])} read-only, "
          f"{len(data['lane_sources'])} lane-source, "
          f"{len(data['preserved_baseline'])} preserved-baseline hashes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
