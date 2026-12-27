#!/usr/bin/env python3
"""Generate/check portable publication pins to published 905bbda waitset and corrected scheduler paths."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import timed_common as tc  # noqa: E402


def _verify_actual(rel: str, expected: str) -> str:
    path = tc.ROOT / rel
    if path.is_symlink() or not path.is_file():
        raise SystemExit(f"missing or symlinked published input: {rel}")
    actual = tc.sha_path(path)
    if actual != expected:
        raise SystemExit(f"published input drift: {rel} {actual} != {expected}")
    return actual


def build_pins() -> dict:
    reviewed = {}
    for rel, expected in tc.ACTUAL.items():
        reviewed[rel] = _verify_actual(rel, expected)

    published_waitset_pins = json.loads(
        (tc.ROOT / tc.PUBLISHED_WAITSET_PACKAGE / "pins.json").read_text(encoding="utf-8"))
    for name in ("waitset.blood", "waitset_tests.blood", "demo.blood",
                 "package.blood", "blood-lint.json"):
        current = tc.sha_path(tc.ROOT / tc.PUBLISHED_WAITSET_PACKAGE / name)
        if published_waitset_pins.get("lane_sources", {}).get(name) != current:
            raise SystemExit(f"published 905bbda waitset pin drift: {name}")

    lane_sources = {}
    for name in tc.LANE_SOURCES:
        path = tc.SOURCE / name
        if path.is_symlink() or not path.is_file():
            raise SystemExit(f"missing or symlinked source: {name}")
        lane_sources[name] = tc.sha_path(path)

    deps = {}
    for target, info in tc.STAGE_DEPENDENCIES.items():
        actual = _verify_actual(info["source"], info["sha256"])
        deps[target] = {
            "source": info["source"],
            "identity": info["identity"],
            "sha256": actual,
        }

    vendor = {}
    for rel, info in tc.VENDOR_MODELS.items():
        path = tc.LANE / rel
        if path.is_symlink() or not path.is_file():
            raise SystemExit(f"missing or symlinked vendor model: {rel}")
        actual = tc.sha_path(path)
        if actual != info["sha256"]:
            raise SystemExit(f"vendor model drift: {rel} {actual} != {info['sha256']}")
        _verify_actual(info["upstream"], actual)
        vendor[rel] = {"upstream": info["upstream"], "sha256": actual}

    return {
        "schema": 1,
        "scope": (
            "verification/ipc/waitset-timed portable publication candidate pins; "
            "published verification/ipc/waitset@905bbda, published corrected "
            "verification/scheduler/deadline-queue@383c135 (inputs fixed at "
            "1478fe0), published ipc/host model inputs; no compiler run"
        ),
        "published_waitset_commit": tc.PUBLISHED_WAITSET_COMMIT,
        "published_waitset_package": tc.PUBLISHED_WAITSET_PACKAGE,
        "published_scheduler_commit": tc.PUBLISHED_SCHEDULER_COMMIT,
        "published_scheduler_runtime_commit": tc.PUBLISHED_SCHEDULER_RUNTIME_COMMIT,
        "published_scheduler_package": tc.PUBLISHED_SCHEDULER_PACKAGE,
        "reviewed_source_pins": dict(sorted(reviewed.items())),
        "lane_sources": dict(sorted(lane_sources.items())),
        "stage_dependencies": dict(sorted(deps.items())),
        "vendor_model_pins": dict(sorted(vendor.items())),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    pins = build_pins()
    text = json.dumps(pins, indent=2, sort_keys=True) + "\n"
    if args.check:
        if not tc.PINS.is_file() or tc.PINS.is_symlink():
            print("pins.json missing or symlinked", file=sys.stderr)
            return 2
        if tc.PINS.read_text(encoding="utf-8") != text:
            print("pins.json stale or contains unpublished/host provenance", file=sys.stderr)
            return 1
        print(
            "pins: PASS reviewed={} lane={} deps={} vendor={}".format(
                len(pins["reviewed_source_pins"]), len(pins["lane_sources"]),
                len(pins["stage_dependencies"]), len(pins["vendor_model_pins"])))
        return 0
    tc.PINS.write_text(text, encoding="utf-8")
    print(
        "pins: WROTE reviewed={} lane={} deps={} vendor={}".format(
            len(pins["reviewed_source_pins"]), len(pins["lane_sources"]),
            len(pins["stage_dependencies"]), len(pins["vendor_model_pins"])))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
