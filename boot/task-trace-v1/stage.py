#!/usr/bin/env python3
"""Build or verify the clean isolated source-only stage for boot/task-trace-v1.

Stages a complete self-contained overlay workspace from published boot/task-guest-v1
sources, published toolchain/guest-decoder-v1 sources, shared published components/toolchain
support files, and this lane's frozen-source delta overlay/reservation files. No compiler,
emitter build, QEMU, GDB, heavy gate, network, external scratch, or sibling-lane reads/writes.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE / "tools"))
import make_pins  # noqa: E402
import trace_paths  # noqa: E402

ROOT_DEFAULT = trace_paths.find_root(HERE)
STAGE = HERE / "stage"
MARKER = ".task-trace-v1-stage"
LANE_REL = make_pins.LANE_REL

# dst -> (origin package, source relative to that package root)
COPY_MAP = {
    # Published task-guest-v1 base overlay sources.
    "guest/package.blood": ("task_guest", "overlay/guest/source/guest/package.blood"),
    "guest/ipc_guest.blood": ("task_guest", "overlay/guest/source/guest/ipc_guest.blood"),
    "guest/scheduler_guest.blood": (
        "task_guest", "overlay/guest/source/guest/scheduler_guest.blood"),
    "guard/guard.blood": ("task_guest", "overlay/guest/source/guard/guard.blood"),
    "guard/package.blood": ("task_guest", "overlay/guest/source/guard/package.blood"),
    "reference/frozen-baseline-main.blood": (
        "task_guest", "overlay/guest/source/guest/main.blood"),
    # Published guest-decoder-v1 base overlay sources.
    "toolchain/boot_emit/x86.blood": (
        "decoder", "overlay/toolchain/boot_emit/x86.blood"),
    "toolchain/boot_emit/x86_decode_tests.blood": (
        "decoder", "overlay/toolchain/boot_emit/x86_decode_tests.blood"),
    # Shared published components/toolchain support inputs.
    "guest/ipc.blood": ("support", "components/ipc/ipc.blood"),
    "guest/scheduler.blood": ("support", "components/scheduler/scheduler.blood"),
    "reservation/guest/memory.blood": ("support", "components/memory/memory.blood"),
    "toolchain/boot_emit/package.blood": ("support", "toolchain/boot_emit/package.blood"),
    # This lane's delta overlay and reservation fixture.
    "guest/main.blood": ("lane", "overlay/guest/source/guest/main.blood"),
    "guest/trace.blood": ("lane", "overlay/guest/source/guest/trace.blood"),
    "toolchain/boot_emit/main.blood": ("lane", "overlay/toolchain/boot_emit/main.blood"),
    "reservation/guest/main.blood": ("lane", "reservation/guest/main.blood"),
    "reservation/guest/package.blood": ("lane", "reservation/guest/package.blood"),
    "reference/trace_abi.json": ("lane", "overlay/trace_abi.json"),
    "reference/stack-layout.json": ("lane", "overlay/stack/v3-guest.json"),
}


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha_file(path: Path) -> str:
    return sha(path.read_bytes())


def _source_and_pin_key(root: Path, lane: Path, origin: str, rel: str):
    pp = Path(rel)
    if pp.is_absolute() or ".." in pp.parts or "\\" in rel:
        raise AssertionError(f"unsafe source path: {rel!r}")
    if origin == "lane":
        base, key = lane, f"{LANE_REL}/{rel}"
    elif origin == "task_guest":
        base, key = root / "boot/task-guest-v1", f"boot/task-guest-v1/{rel}"
    elif origin == "decoder":
        base, key = root / "toolchain/guest-decoder-v1", f"toolchain/guest-decoder-v1/{rel}"
    elif origin == "support":
        base, key = root, rel
    else:
        raise AssertionError(f"unknown source origin: {origin}")
    cur = base
    for part in pp.parts:
        cur = cur / part
        if cur.is_symlink():
            raise AssertionError(f"symlink refused: {origin}:{rel}")
    if not cur.is_file():
        raise AssertionError(f"missing source: {origin}:{rel}")
    if origin == "lane":
        if not cur.resolve().is_relative_to(lane.resolve()):
            raise AssertionError(f"lane source escapes lane: {rel}")
    elif not cur.resolve().is_relative_to(root.resolve()):
        raise AssertionError(f"published source escapes checkout: {rel}")
    return cur, key


def verify_pins(root: Path, lane: Path) -> dict:
    path = lane / "pins.json"
    if not path.is_file() or path.is_symlink():
        raise AssertionError("pins.json missing/symlink")
    pins = json.loads(path.read_text())
    rebuilt = make_pins.build(root, lane)
    if pins != rebuilt:
        raise AssertionError("pins.json stale/different from regenerated inputs")
    return pins


def list_files(stage: Path):
    out = []
    for p in stage.rglob("*"):
        if p.is_symlink():
            raise AssertionError(f"symlink in stage: {p.relative_to(stage)}")
        if p.is_dir():
            continue
        if not p.is_file():
            raise AssertionError(f"non-file in stage: {p.relative_to(stage)}")
        out.append(p.relative_to(stage).as_posix())
    return sorted(out)


def _stage_path(root: Path, lane: Path, stage_dir):
    stage = Path(stage_dir) if stage_dir is not None else STAGE
    try:
        stage = trace_paths.ensure_owned_output(
            stage, root, lane, relative_to=Path.cwd())
    except ValueError as exc:
        raise AssertionError(f"stage path refused: {exc}") from exc
    if stage.name in (".", ".."):
        raise AssertionError("unsafe stage path")
    return stage


def build(root: Path, lane: Path, stage_dir=None) -> dict:
    root = root.resolve()
    lane = lane.resolve()
    stage = _stage_path(root, lane, stage_dir)
    pins = verify_pins(root, lane)
    if stage.exists():
        if stage.is_symlink() or not stage.is_dir():
            raise AssertionError("stage symlink/non-dir refused")
        if any(stage.iterdir()) and not (stage / MARKER).is_file():
            raise AssertionError("refusing unmarked preexisting stage")
        shutil.rmtree(stage)
    stage.mkdir(mode=0o700)
    staged = {}
    provenance = {}
    for dst_rel, (origin, src_rel) in sorted(COPY_MAP.items()):
        src, pin_key = _source_and_pin_key(root, lane, origin, src_rel)
        data = src.read_bytes()
        if pins["files"].get(pin_key) != sha(data):
            raise AssertionError(f"staged source not matching pins: {origin}:{src_rel}")
        dst = stage / dst_rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(data)
        staged[dst_rel] = sha(data)
        provenance[dst_rel] = {"origin": origin, "source": src_rel, "pin_key": pin_key}
    (stage / "MANIFEST.sha256").write_text(
        "".join(f"{staged[rel]}  {rel}\n" for rel in sorted(staged)))
    info = {
        "schema": 1,
        "type": "task_trace_v1_stage",
        "scope": "source-only isolated stage staged from published task-guest-v1 and "
                 "guest-decoder-v1 plus boot/task-trace-v1 delta; no build/QEMU/GDB executed",
        "pins_sha256": sha_file(lane / "pins.json"),
        "copy_map": {k: list(v) for k, v in sorted(COPY_MAP.items())},
        "source_provenance": provenance,
        "staged_files": staged,
        "entries": len(staged),
    }
    (stage / "stage.json").write_text(json.dumps(info, indent=2, sort_keys=True) + "\n")
    (stage / MARKER).write_text("task-trace-v1-stage\n")
    return info


def verify_stage(root: Path, lane: Path, stage_dir=None) -> dict:
    root = root.resolve()
    lane = lane.resolve()
    stage = _stage_path(root, lane, stage_dir)
    pins = verify_pins(root, lane)
    if not stage.is_dir() or stage.is_symlink():
        raise AssertionError("stage missing/symlink")
    actual = list_files(stage)
    expected = sorted(list(COPY_MAP) + ["MANIFEST.sha256", "stage.json", MARKER])
    if actual != expected:
        raise AssertionError(f"stage missing/extra files: {actual}")
    manifest = {}
    for line in (stage / "MANIFEST.sha256").read_text().splitlines():
        if not line.strip():
            continue
        digest, name = line.split(None, 1)
        if name in manifest:
            raise AssertionError(f"duplicate manifest entry: {name}")
        manifest[name] = digest
    if sorted(manifest) != sorted(COPY_MAP):
        raise AssertionError("stage manifest set mismatch")
    expected_staged = {}
    expected_provenance = {}
    for dst_rel, (origin, src_rel) in sorted(COPY_MAP.items()):
        src, pin_key = _source_and_pin_key(root, lane, origin, src_rel)
        src_sha = sha_file(src)
        got = sha((stage / dst_rel).read_bytes())
        if got != manifest[dst_rel] or got != src_sha:
            raise AssertionError(f"stale/tampered staged file: {dst_rel}")
        if pins["files"].get(pin_key) != src_sha:
            raise AssertionError(f"source/pin mismatch: {dst_rel}")
        expected_staged[dst_rel] = src_sha
        expected_provenance[dst_rel] = {
            "origin": origin,
            "source": src_rel,
            "pin_key": pin_key,
        }
    expected_manifest = "".join(
        f"{expected_staged[rel]}  {rel}\n" for rel in sorted(expected_staged))
    if (stage / "MANIFEST.sha256").read_text() != expected_manifest:
        raise AssertionError("stage manifest content/order mismatch")
    info = json.loads((stage / "stage.json").read_text())
    expected_info = {
        "schema": 1,
        "type": "task_trace_v1_stage",
        "scope": "source-only isolated stage staged from published task-guest-v1 and "
                 "guest-decoder-v1 plus boot/task-trace-v1 delta; no build/QEMU/GDB executed",
        "pins_sha256": sha_file(lane / "pins.json"),
        "copy_map": {k: list(v) for k, v in sorted(COPY_MAP.items())},
        "source_provenance": expected_provenance,
        "staged_files": expected_staged,
        "entries": len(COPY_MAP),
    }
    if info != expected_info:
        raise AssertionError("stage.json stale or tampered metadata mismatch")
    if (stage / MARKER).read_text() != "task-trace-v1-stage\n":
        raise AssertionError("stage marker mismatch")
    return {
        "entries": info["entries"],
        "manifest_sha256": sha_file(stage / "MANIFEST.sha256"),
        "pins_sha256": sha_file(lane / "pins.json"),
    }


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=str(ROOT_DEFAULT))
    ap.add_argument("--lane", default=str(HERE))
    ap.add_argument("--verify-only", action="store_true")
    args = ap.parse_args(argv)
    root = Path(args.root).resolve()
    lane = Path(args.lane).resolve()
    try:
        if lane != root / LANE_REL:
            raise AssertionError("unexpected lane directory")
        if args.verify_only:
            info = verify_stage(root, lane)
            print(f"stage: PASS verify-only entries={info['entries']} "
                  f"manifest_sha256={info['manifest_sha256']}")
        else:
            info = build(root, lane)
            print(f"stage: PASS clean entries={info['entries']} "
                  f"manifest_sha256={sha_file(STAGE / 'MANIFEST.sha256')}")
        return 0
    except (AssertionError, OSError, ValueError, KeyError) as exc:
        print(f"stage[{'verify' if args.verify_only else 'build'}]: FAIL: {exc}",
              file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
