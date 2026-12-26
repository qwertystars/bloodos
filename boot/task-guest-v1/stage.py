#!/usr/bin/env python3
"""Build or verify the clean isolated stage for the boot/task-guest-v1 overlay.

Stages pinned published inputs and the explicit overlay into lane-local stage/
only. No compiler, emitter build, QEMU, heavy gate, network, or sibling-lane
access.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import task_lib as tl  # noqa: E402


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=str(HERE.parents[1]))
    ap.add_argument("--lane", default=str(HERE))
    ap.add_argument("--verify-only", action="store_true")
    args = ap.parse_args(argv)
    root = Path(args.root).resolve()
    lane = Path(args.lane).resolve()
    try:
        pins = tl.load_json(tl.safe_path(lane, "pins.json", label="pins.json"))
        counts = tl.verify_layout_and_pins(root, lane, pins)
        strict = tl.validate_strict_sources(tl.overlay_dir(lane))
        if args.verify_only:
            info = tl.verify_stage(root, lane, pins)
            print(f"stage: PASS verify-only entries={info['entries']} "
                  f"manifest_sha256={info['manifest_sha256']}")
        else:
            info = tl.build_stage(root, lane, pins)
            print(f"stage: PASS clean entries={len(info['staged_files'])} "
                  f"manifest_sha256={info['manifest_sha256']}")
        print(f"stage: inputs published={counts['published_files']} "
              f"overlay={counts['overlay_files']} tools={counts['tool_files']} "
              f"runtime_evidence={counts['runtime_evidence_files']} "
              f"preserved={counts['preserved_files']} "
              f"startup_tail={strict['startup_tail_instructions']}u64 "
              f"strict_scan={strict['strict_scan_present']} "
              f"relaxed_marker={not strict['relaxed_marker_absent']}")
        print("stage: scope host-static portable overlay staging only; no build/QEMU")
        return 0
    except (tl.ReleaseError, OSError, ValueError, KeyError) as exc:
        print(f"stage[{'verify' if args.verify_only else 'build'}]: FAIL: "
              f"{type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
