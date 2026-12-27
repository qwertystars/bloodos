#!/usr/bin/env python3
"""Build or verify the clean portable byte-pipe stage for components/pipe.

The stage contains only the lane Blood sources, lint allowances, the exact
pinned published IPC source, MANIFEST.sha256, and stage.json. No compiler is
run by this script.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
LANE = HERE.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import public_paths as pp  # noqa: E402

ROOT = pp.find_checkout_root(HERE)
STAGE = LANE / "stage"

LANE_FILES = [
    "pipe.blood",
    "pipe_tests.blood",
    "demo.blood",
    "package.blood",
    "blood-lint.json",
]
DEPENDENCY_SOURCES = {
    "ipc.blood": "components/ipc/ipc.blood",
}
SCOPE = (
    "components/pipe portable public candidate clean Blood byte pipe stage over "
    "published IPC concepts; no compiler run by stage.py"
)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def ensure_lane(path: Path) -> Path:
    resolved = path.resolve(strict=False)
    lane = LANE.resolve()
    if resolved != lane and lane not in resolved.parents:
        raise SystemExit(f"refusing path outside lane: {path}")
    return resolved


def load_pins() -> dict:
    path = LANE / "pins.json"
    if path.is_symlink() or not path.is_file():
        raise SystemExit("missing pins.json")
    return json.loads(path.read_text(encoding="utf-8"))


def expected_bytes() -> dict[str, bytes]:
    pins = load_pins()
    out = {}
    for name in LANE_FILES:
        path = LANE / name
        if path.is_symlink() or not path.is_file():
            raise SystemExit(f"missing/symlinked lane source: {name}")
        data = path.read_bytes()
        if pins["lane_sources"].get(name) != sha(data):
            raise SystemExit(f"lane source differs from pins.json: {name}")
        out[name] = data
    for target, rel in DEPENDENCY_SOURCES.items():
        root_path = ROOT / rel
        if root_path.is_symlink() or not root_path.is_file():
            raise SystemExit(f"missing/symlinked published dependency: {rel}")
        data = root_path.read_bytes()
        expected = pins["stage_dependencies"][target]["sha256"]
        if sha(data) != expected:
            raise SystemExit(f"pinned dependency mismatch: {target}")
        out[target] = data
    return out


def manifest_text(files: dict[str, bytes]) -> str:
    return "\n".join(f"{sha(files[name])}  {name}" for name in sorted(files)) + "\n"


def build() -> dict:
    ensure_lane(STAGE)
    if STAGE.is_symlink():
        raise SystemExit("stage path is a symlink")
    files = expected_bytes()
    if STAGE.exists():
        shutil.rmtree(STAGE)
    STAGE.mkdir(parents=True, mode=0o700)
    for name, data in files.items():
        (STAGE / name).write_bytes(data)
    manifest = manifest_text(files)
    (STAGE / "MANIFEST.sha256").write_text(manifest, encoding="utf-8")
    info = {
        "schema": 1,
        "scope": SCOPE,
        "files": {name: sha(data) for name, data in sorted(files.items())},
        "read_only_sources": dict(sorted(DEPENDENCY_SOURCES.items())),
        "manifest_sha256": sha(manifest.encode()),
    }
    (STAGE / "stage.json").write_text(
        json.dumps(info, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return info


def verify() -> dict:
    ensure_lane(STAGE)
    if STAGE.is_symlink() or not STAGE.is_dir():
        raise SystemExit("stage missing or symlinked")
    pins = load_pins()
    expected = {}
    for name in LANE_FILES:
        path = LANE / name
        if path.is_symlink() or not path.is_file():
            raise SystemExit(f"missing/symlinked lane source: {name}")
        data = path.read_bytes()
        if pins["lane_sources"].get(name) != sha(data):
            raise SystemExit(f"lane source differs from pins.json: {name}")
        expected[name] = data
    for target, rel in DEPENDENCY_SOURCES.items():
        root_path = ROOT / rel
        if root_path.is_symlink() or not root_path.is_file():
            raise SystemExit(f"missing/symlinked published dependency: {rel}")
        data = root_path.read_bytes()
        if pins["stage_dependencies"][target]["sha256"] != sha(data):
            raise SystemExit(f"published dependency drift: {target}")
        path = STAGE / target
        if path.is_symlink() or not path.is_file() or path.read_bytes() != data:
            raise SystemExit(f"stage dependency mismatch: {target}")
        expected[target] = data
    actual_entries = sorted(p.name for p in STAGE.iterdir())
    allowed = sorted(list(expected) + ["MANIFEST.sha256", "stage.json"])
    if actual_entries != allowed:
        raise SystemExit(f"stage entries differ: {actual_entries} != {allowed}")
    for name, data in expected.items():
        path = STAGE / name
        if path.is_symlink() or not path.is_file() or path.read_bytes() != data:
            raise SystemExit(f"stage byte mismatch: {name}")
    manifest = (STAGE / "MANIFEST.sha256").read_text(encoding="utf-8")
    if manifest != manifest_text(expected):
        raise SystemExit("stage MANIFEST.sha256 mismatch")
    info = json.loads((STAGE / "stage.json").read_text(encoding="utf-8"))
    if info.get("schema") != 1 or info.get("scope") != SCOPE:
        raise SystemExit("stage.json scope/schema mismatch")
    if info.get("files") != {name: sha(data) for name, data in sorted(expected.items())}:
        raise SystemExit("stage.json file hashes mismatch")
    if info.get("read_only_sources") != dict(sorted(DEPENDENCY_SOURCES.items())):
        raise SystemExit("stage.json dependency set mismatch")
    if info.get("manifest_sha256") != sha(manifest.encode()):
        raise SystemExit("stage.json manifest hash mismatch")
    return info


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--verify-only", action="store_true")
    args = parser.parse_args()
    if args.verify_only:
        info = verify()
        print(f"stage: PASS files={len(info['files'])} manifest={info['manifest_sha256'][:12]}")
        return 0
    info = build()
    verify()
    print(f"stage: WROTE files={len(info['files'])} manifest={info['manifest_sha256'][:12]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
