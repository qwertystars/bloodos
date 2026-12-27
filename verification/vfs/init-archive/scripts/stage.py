#!/usr/bin/env python3
"""Build/check the portable isolated stage for the init_vfs package.

Copies only this lane's sources plus read-only pinned inputs (corrected
init_archive source and published VFS API) into ``stage/package/``. Writes
nowhere outside this lane; validates input hashes before copying. ``--check``
verifies the stage is byte-current without modifying it.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from root import find_checkout_root  # noqa: E402

BASE = Path(__file__).resolve().parent.parent
ROOT = find_checkout_root(BASE)
SRC = BASE / "source"
DEFAULT_STAGE = BASE / "stage"
MARKER = ".team-init-vfs-public-stage"
SCHEMA = "team-init-vfs-public-stage-v1"
PINS = SRC / "pins.json"
OWN_FILES = (
    "package.blood",
    "init_vfs.blood",
    "init_vfs_tests.blood",
    "init_vfs_fixtures.blood",
    "demo.blood",
    "blood-lint.json",
)
DEP_NAMES = ("init_archive", "vfs")


def sha256_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def sha256(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def load_pins() -> dict:
    return json.loads(PINS.read_text(encoding="utf-8"))


def dep_input_path(name: str, pin: dict) -> Path:
    rel = pin["source"]
    path = (BASE / rel).resolve()
    try:
        path.relative_to(BASE.resolve())
    except ValueError as exc:
        raise ValueError(f"dependency escapes package: {rel}") from exc
    return path


def display(path: Path) -> str:
    try:
        return path.resolve().relative_to(BASE.resolve()).as_posix()
    except ValueError:
        return path.name


def package_files() -> list[str]:
    return (
        list(OWN_FILES)
        + [f"{name}.blood" for name in DEP_NAMES]
    )


def expected_stage_json() -> str:
    pins = load_pins()
    deps = {}
    for name in DEP_NAMES:
        pin = pins["dependencies"][name]
        path = dep_input_path(name, pin)
        if not path.is_file():
            raise FileNotFoundError(path)
        actual = sha256(path)
        if actual != pin["sha256"]:
            raise ValueError(
                f"pinned input hash mismatch for {name}: {actual} != {pin['sha256']}"
            )
        deps[name] = {
            "source": pin["source"],
            "sha256": actual,
            "staged": f"package/{name}.blood",
            "note": pin["note"],
        }
    data = {
        "schema": SCHEMA,
        "scope": (
            "uncompiled pure-Blood bounded newc -> isolated VFS staging adapter; "
            "no compiler/build/QEMU/booted-OS claim"
        ),
        "package": "init_vfs",
        "files": package_files(),
        "source_sha256": {name: sha256(SRC / name) for name in OWN_FILES},
        "dependencies": deps,
        "future_compile": {
            "owner_slot": "authorized serial heavy_job.py slot only",
            "commands": [
                "blood check .",
                "blood lint .",
                "blood test --engine vm .",
                "standalone direct-x64 init_vfs.demo.main build/run",
            ],
            "note": "authoritative pin inputs are staged read-only byte copies",
        },
    }
    return json.dumps(data, indent=2, sort_keys=True) + "\n"


def manifest_text(stage_dir: Path) -> str:
    rels = [f"package/{name}" for name in package_files()] + ["stage.json"]
    lines = []
    for rel in sorted(rels):
        path = stage_dir / rel
        lines.append(f"{sha256(path)}  {rel}\n")
    return "".join(lines)


def check(stage_dir: Path) -> list[str]:
    errors = []
    if not (stage_dir / MARKER).is_file():
        return [f"missing stage marker: {stage_dir / MARKER}"]
    if not stage_dir.resolve().is_relative_to(BASE.resolve()):
        return [f"stage outside lane: {stage_dir}"]
    for name in OWN_FILES:
        src = SRC / name
        dst = stage_dir / "package" / name
        if not src.is_file() or not dst.is_file():
            errors.append(f"missing {name}")
        elif src.read_bytes() != dst.read_bytes():
            errors.append(f"stale staged source: {name}")
    try:
        pins = load_pins()
    except Exception as exc:  # pragma: no cover - defensive
        return [f"cannot load pins: {exc}"]
    for name in DEP_NAMES:
        dst = stage_dir / "package" / f"{name}.blood"
        if not dst.is_file():
            errors.append(f"missing dependency {name}.blood")
            continue
        try:
            pin = pins["dependencies"][name]
            input_path = dep_input_path(name, pin)
            raw = input_path.read_bytes()
        except Exception as exc:
            errors.append(f"dependency input {name}: {exc}")
            continue
        if sha256_bytes(raw) != pin["sha256"]:
            errors.append(f"pinned input changed: {name}")
        if dst.read_bytes() != raw:
            errors.append(f"staged dependency differs from pinned input: {name}")
    try:
        expected_json = expected_stage_json()
    except Exception as exc:
        errors.append(f"cannot compute stage.json: {exc}")
        expected_json = None
    stage_json_path = stage_dir / "stage.json"
    if not stage_json_path.is_file():
        errors.append("missing stage.json")
    elif expected_json is not None and stage_json_path.read_text(encoding="utf-8") != expected_json:
        errors.append("stale stage.json")
    manifest_path = stage_dir / "MANIFEST.sha256"
    if not manifest_path.is_file():
        errors.append("missing MANIFEST.sha256")
    else:
        try:
            expected_manifest = manifest_text(stage_dir)
        except FileNotFoundError:
            expected_manifest = None
        if expected_manifest is not None and manifest_path.read_text(encoding="utf-8") != expected_manifest:
            errors.append("stale MANIFEST.sha256")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--stage-dir", type=Path, default=DEFAULT_STAGE)
    parser.add_argument("--replace", action="store_true")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    stage_dir = args.stage_dir.resolve()
    if not stage_dir.is_relative_to(BASE.resolve()):
        print(f"stage: refusing stage outside lane: {stage_dir}", file=sys.stderr)
        return 2
    if args.check:
        errors = check(stage_dir)
        if errors:
            for err in errors:
                print(f"stage-check: FAIL: {err}", file=sys.stderr)
            return 1
        print(f"stage-check: PASS {display(stage_dir)}")
        return 0

    for name in OWN_FILES:
        if not (SRC / name).is_file():
            print(f"stage: missing source/{name}", file=sys.stderr)
            return 2
    try:
        pins = load_pins()
        stage_json = expected_stage_json()
    except Exception as exc:
        print(f"stage: invalid pinned inputs: {exc}", file=sys.stderr)
        return 2
    if stage_dir.exists():
        if not (stage_dir / MARKER).is_file():
            print(f"stage: refusing to replace unmarked directory: {stage_dir}", file=sys.stderr)
            return 2
        if not args.replace:
            print(f"stage: exists (use --replace or --check): {stage_dir}", file=sys.stderr)
            return 2
        shutil.rmtree(stage_dir)
    (stage_dir / "package").mkdir(parents=True)
    for name in OWN_FILES:
        shutil.copyfile(SRC / name, stage_dir / "package" / name)
    for name in DEP_NAMES:
        pin = pins["dependencies"][name]
        shutil.copyfile(dep_input_path(name, pin), stage_dir / "package" / f"{name}.blood")
    (stage_dir / "stage.json").write_text(stage_json, encoding="utf-8")
    (stage_dir / MARKER).write_text("team-init-vfs-public-stage isolated portable stage\n", encoding="utf-8")
    (stage_dir / "MANIFEST.sha256").write_text(manifest_text(stage_dir), encoding="utf-8")
    errors = check(stage_dir)
    if errors:
        for err in errors:
            print(f"stage: FAIL: {err}", file=sys.stderr)
        return 1
    print(f"stage: wrote {len(package_files())} package files to {display(stage_dir)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
