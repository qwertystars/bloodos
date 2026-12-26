#!/usr/bin/env python3
"""Generate or check package pins for the verification/ipc/waitset candidate.

Pins only the exact published dependencies (scheduler/IPC sources plus the
published lightweight host reference model) and the five lane sources/config.
No compiler, scope, QEMU, external scratch, Git write, delegation, or wait.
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

READ_ONLY = [
    "components/scheduler/scheduler.blood",
    "components/ipc/ipc.blood",
    "boot/task-guest-v1/tools/blood_model.py",
]

LANE_SOURCES = [
    "waitset.blood",
    "waitset_tests.blood",
    "demo.blood",
    "package.blood",
    "blood-lint.json",
]


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build() -> dict:
    read_only = {}
    for rel in READ_ONLY:
        path = ROOT / rel
        if not path.is_file() or path.is_symlink():
            raise SystemExit(f"missing or symlinked read-only input: {rel}")
        read_only[rel] = digest(path)
    lane_sources = {}
    for rel in LANE_SOURCES:
        path = LANE / rel
        if not path.is_file() or path.is_symlink():
            raise SystemExit(f"missing or symlinked lane source: {rel}")
        lane_sources[rel] = digest(path)
    return {
        "schema": 1,
        "scope": "verification/ipc/waitset independently reproduced waitset read-only published inputs and lane sources",
        "read_only_inputs": read_only,
        "lane_sources": lane_sources,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    pins_path = LANE / "pins.json"
    current = build()
    if args.check:
        if not pins_path.is_file() or pins_path.is_symlink():
            print("pins.json missing or symlinked", file=sys.stderr)
            return 2
        stored = json.loads(pins_path.read_text(encoding="utf-8"))
        if stored != current:
            for section in ("read_only_inputs", "lane_sources"):
                for key in sorted(set(stored.get(section, {})) | set(current[section])):
                    if stored.get(section, {}).get(key) != current[section].get(key):
                        print(f"pin drift: {section}:{key}", file=sys.stderr)
            return 1
        print(f"pins: PASS read_only={len(current['read_only_inputs'])} "
              f"lane_sources={len(current['lane_sources'])}")
        return 0
    pins_path.write_text(json.dumps(current, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"pins: WROTE read_only={len(current['read_only_inputs'])} "
          f"lane_sources={len(current['lane_sources'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
