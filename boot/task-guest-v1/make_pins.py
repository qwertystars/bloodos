#!/usr/bin/env python3
"""Generate or check pins.json and the sanitized runtime evidence manifest for
the portable boot/task-guest-v1 scheduler/IPC overlay.

Reads only checked-out published inputs, preserved version pins, this lane's
overlay/tools/evidence, and frozen sanitized runtime evidence. Refuses stale
startup-tail, relaxed validation, unlisted overlay/evidence files, private host
paths, symlinks, and changed preserved v3/v2/legacy pins. No sibling-lane
reads, compiler/emitter build, QEMU, heavy gate, network, or Git writes.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import task_lib as tl  # noqa: E402


def build_manifest_text(lane: Path) -> str:
    return json.dumps(tl.runtime_manifest(lane), indent=2, sort_keys=True) + "\n"


def generate(root: Path, lane: Path) -> tuple[dict, str]:
    root = Path(root).resolve()
    lane = Path(lane).resolve()
    odir = tl.overlay_dir(lane)
    tl.validate_strict_sources(odir)
    actual_overlay = tl.list_tree_files(odir, label="overlay")
    tl.require(actual_overlay == sorted(tl.OVERLAY_FILES),
               "overlay file set mismatch during pin generation")

    published = {}
    for rel in tl.PUBLISHED_FILES:
        published[rel] = tl.sha256(tl.safe_path(root, rel, label="published input"))
    tl.verify_preserved_versions(root)
    preserved = dict(tl.PRESERVED_FILES)

    overlay = {}
    for rel in tl.OVERLAY_FILES:
        overlay[rel] = tl.sha256(tl.safe_path(odir, rel, label="overlay input"))

    tools = {}
    for rel in tl.TOOL_FILES:
        tools[rel] = tl.sha256(tl.safe_path(lane, f"tools/{rel}", label="tool"))

    evid = lane / "evidence/runtime"
    actual_rt = tl.list_tree_files(evid, label="runtime evidence")
    allowed_with_manifest = sorted(list(tl.RUNTIME_EVIDENCE_FILES) + ["MANIFEST.json"])
    tl.require(actual_rt == sorted(tl.RUNTIME_EVIDENCE_FILES)
               or actual_rt == allowed_with_manifest,
               "runtime evidence missing/extra/unlisted files")
    manifest = tl.runtime_manifest(lane)
    manifest_text = json.dumps(manifest, indent=2, sort_keys=True) + "\n"
    runtime_files = dict(manifest["files"])

    pins = {
        "schema": 1,
        "type": "task_guest_v1_pins",
        "description": (
            "Pinned published inputs, preserved v3/v2/legacy pins, explicit opt-in "
            "scheduler/IPC overlay (including canonical startup-tail patch 0004), "
            "vendored independent model/audit/stack tools, sanitized frozen "
            "team-task-runtime passing evidence, and expected static/QEMU-observable "
            "summaries for boot/task-guest-v1."
        ),
        "published_files": published,
        "preserved_files": preserved,
        "overlay_files": overlay,
        "tool_files": tools,
        "runtime_evidence_files": runtime_files,
        "runtime_manifest_sha256": hashlib.sha256(manifest_text.encode()).hexdigest(),
        "expected": copy.deepcopy(tl.EXPECTED),
    }
    return pins, manifest_text


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=str(HERE.parents[1]))
    ap.add_argument("--lane", default=str(HERE))
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args(argv)
    root = Path(args.root).resolve()
    lane = Path(args.lane).resolve()
    pins_path = lane / "pins.json"
    manifest_path = lane / "evidence/runtime/MANIFEST.json"
    try:
        tl.require(lane == root / tl.WORK_REL,
                   f"lane must be {tl.WORK_REL} under checkout root")
        pins, manifest_text = generate(root, lane)
        pins_text = json.dumps(pins, indent=2, sort_keys=True) + "\n"
        if args.check:
            existing = tl.load_json(
                tl.safe_path(lane, "pins.json", label="pins.json"))
            tl.require(existing == pins,
                       "pins.json is stale/different from regenerated inputs")
            existing_manifest = tl.safe_path(
                lane, "evidence/runtime/MANIFEST.json",
                label="runtime evidence MANIFEST.json")
            tl.require(existing_manifest.is_file(),
                       "runtime evidence MANIFEST.json missing")
            tl.require(existing_manifest.read_text() == manifest_text,
                       "runtime evidence MANIFEST.json is stale/different")
            tl.verify_layout_and_pins(root, lane, existing)
            print(f"make_pins: PASS current ({len(pins['published_files'])} published, "
                  f"{len(pins['overlay_files'])} overlay, "
                  f"{len(pins['tool_files'])} tools, "
                  f"{len(pins['runtime_evidence_files'])} runtime evidence, "
                  f"{len(pins['preserved_files'])} preserved pins)")
            return 0
        tl.safe_path(lane, "evidence", label="evidence dir")
        manifest_path.parent.mkdir(parents=True, exist_ok=True)
        manifest_path.write_text(manifest_text)
        pins_path.write_text(pins_text)
        print(f"make_pins: PASS wrote pins.json and evidence/runtime/MANIFEST.json "
              f"({len(pins['published_files'])} published, "
              f"{len(pins['overlay_files'])} overlay, "
              f"{len(pins['tool_files'])} tools, "
              f"{len(pins['runtime_evidence_files'])} runtime evidence, "
              f"{len(pins['preserved_files'])} preserved pins)")
        return 0
    except (tl.ReleaseError, OSError, ValueError, KeyError) as exc:
        print(f"make_pins[{'check' if args.check else 'write'}]: FAIL: "
              f"{type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
