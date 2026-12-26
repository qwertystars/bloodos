#!/usr/bin/env python3
"""Build or verify the clean portable waitset publication stage.

Stages the five lane sources/config files beside byte-identical copies of the
exact published dependencies `components/scheduler/scheduler.blood` and
`components/ipc/ipc.blood` only. Guest shims are not dependencies and are not
staged. No compiler, build, VM/native run, QEMU, scope, Git write, external
scratch, delegation, or wait is executed.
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
ROOT = LANE.parents[2]
STAGE = LANE / "stage"

LANE_FILES = {
    "waitset.blood": LANE / "waitset.blood",
    "waitset_tests.blood": LANE / "waitset_tests.blood",
    "demo.blood": LANE / "demo.blood",
    "package.blood": LANE / "package.blood",
    "blood-lint.json": LANE / "blood-lint.json",
}
READ_ONLY_FILES = {
    "scheduler.blood": ROOT / "components/scheduler/scheduler.blood",
    "ipc.blood": ROOT / "components/ipc/ipc.blood",
}
SCOPE = (
    "verification/ipc/waitset independently reproduced waitset stage against "
    "published scheduler/IPC; corrected call sites and scoped lint config"
)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def ensure_lane(path: Path) -> Path:
    resolved = path.resolve(strict=False)
    lane = LANE.resolve()
    if resolved != lane and lane not in resolved.parents:
        raise SystemExit(f"refusing path outside lane: {path}")
    return resolved


def expected() -> dict[str, bytes]:
    out = {}
    for target, src in {**LANE_FILES, **READ_ONLY_FILES}.items():
        if not src.is_file() or src.is_symlink():
            raise SystemExit(f"missing or symlinked input: {src}")
        out[target] = src.read_bytes()
    return out


def manifest_text(files: dict[str, bytes]) -> str:
    lines = [f"{sha(files[name])}  {name}" for name in sorted(files)]
    return "\n".join(lines) + "\n"


def build() -> dict:
    ensure_lane(STAGE)
    if STAGE.is_symlink():
        raise SystemExit("stage path is a symlink")
    files = expected()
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
        "read_only_sources": {
            name: str(Path(src).relative_to(ROOT)) for name, src in sorted(READ_ONLY_FILES.items())
        },
        "manifest_sha256": sha(manifest.encode()),
    }
    (STAGE / "stage.json").write_text(json.dumps(info, indent=2, sort_keys=True) + "\n",
                                      encoding="utf-8")
    return info


def verify() -> dict:
    ensure_lane(STAGE)
    if STAGE.is_symlink() or not STAGE.is_dir():
        raise SystemExit("stage missing or symlinked")
    files = expected()
    actual = sorted(p.name for p in STAGE.iterdir())
    allowed = sorted(list(files) + ["MANIFEST.sha256", "stage.json"])
    if actual != allowed:
        raise SystemExit(f"stage entries differ: {actual} != {allowed}")
    for name, data in files.items():
        p = STAGE / name
        if p.is_symlink() or not p.is_file() or p.read_bytes() != data:
            raise SystemExit(f"stage byte mismatch: {name}")
    manifest = (STAGE / "MANIFEST.sha256").read_text(encoding="utf-8")
    if manifest != manifest_text(files):
        raise SystemExit("stage MANIFEST.sha256 mismatch")
    info = json.loads((STAGE / "stage.json").read_text(encoding="utf-8"))
    if info.get("schema") != 1 or info.get("scope") != SCOPE:
        raise SystemExit("stage.json scope/schema mismatch")
    if info.get("files") != {name: sha(data) for name, data in sorted(files.items())}:
        raise SystemExit("stage.json file hashes mismatch")
    expected_deps = {
        name: str(Path(src).relative_to(ROOT)) for name, src in sorted(READ_ONLY_FILES.items())
    }
    if info.get("read_only_sources") != expected_deps:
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
