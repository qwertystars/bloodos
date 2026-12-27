#!/usr/bin/env python3
"""Build or verify the clean 10-entry timed-waitset stage with privacy checks."""
from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import timed_common as tc  # noqa: E402


def load_pins() -> dict:
    if not tc.PINS.is_file() or tc.PINS.is_symlink():
        raise SystemExit("missing/symlinked pins.json")
    return json.loads(tc.PINS.read_text(encoding="utf-8"))


def expected_bytes() -> dict[str, bytes]:
    pins = load_pins()
    out = {}
    for name in tc.LANE_SOURCES:
        path = tc.SOURCE / name
        if path.is_symlink() or not path.is_file():
            raise SystemExit(f"missing/symlinked source: {name}")
        data = path.read_bytes()
        if pins.get("lane_sources", {}).get(name) != tc.sha_bytes(data):
            raise SystemExit(f"source differs from pins: {name}")
        out[name] = data
    for target in sorted(tc.STAGE_DEPENDENCIES):
        info = pins.get("stage_dependencies", {}).get(target, {})
        rel = info.get("source", "")
        path = tc.ROOT / rel
        if rel not in tc.ACTUAL or ".." in Path(rel).parts:
            raise SystemExit(f"stage dependency not a published path: {target}: {rel}")
        if path.is_symlink() or not path.is_file():
            raise SystemExit(f"missing/symlinked published dependency: {rel}")
        data = path.read_bytes()
        if tc.sha_bytes(data) != info.get("sha256"):
            raise SystemExit(f"dependency source drift: {target}")
        out[target] = data
    return out


def manifest_text(files: dict[str, bytes]) -> str:
    return "".join(f"{tc.sha_bytes(files[name])}  {name}\n" for name in sorted(files))


def stage_info(files: dict[str, bytes]) -> dict:
    pins = load_pins()
    manifest = manifest_text(files)
    return {
        "schema": 1,
        "scope": tc.STAGE_SCOPE,
        "files": {name: tc.sha_bytes(files[name]) for name in sorted(files)},
        "dependency_identities": {
            target: {
                "identity": pins["stage_dependencies"][target]["identity"],
                "sha256": pins["stage_dependencies"][target]["sha256"],
            }
            for target in sorted(tc.STAGE_DEPENDENCIES)
        },
        "published_waitset_commit": tc.PUBLISHED_WAITSET_COMMIT,
        "published_waitset_package": tc.PUBLISHED_WAITSET_PACKAGE,
        "published_scheduler_commit": tc.PUBLISHED_SCHEDULER_COMMIT,
        "published_scheduler_package": tc.PUBLISHED_SCHEDULER_PACKAGE,
        "manifest_sha256": tc.sha_bytes(manifest.encode()),
    }


def privacy_check(stage: Path) -> None:
    findings = tc.privacy_findings_tree(stage)
    if findings:
        raise SystemExit("stage privacy failure: " + "; ".join(findings[:5]))


def build() -> dict:
    if tc.STAGE.is_symlink():
        raise SystemExit("stage symlink forbidden")
    files = expected_bytes()
    if tc.STAGE.exists():
        shutil.rmtree(tc.STAGE)
    tc.STAGE.mkdir(parents=True, mode=0o700)
    for name, data in files.items():
        (tc.STAGE / name).write_bytes(data)
    manifest = manifest_text(files)
    (tc.STAGE / "MANIFEST.sha256").write_text(manifest, encoding="utf-8")
    info = stage_info(files)
    (tc.STAGE / "stage.json").write_text(
        json.dumps(info, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    privacy_check(tc.STAGE)
    return info


def verify() -> dict:
    if tc.STAGE.is_symlink() or not tc.STAGE.is_dir():
        raise SystemExit("stage missing or symlinked")
    files = expected_bytes()
    expected_entries = sorted(list(files) + ["MANIFEST.sha256", "stage.json"])
    entries = sorted(p.name for p in tc.STAGE.iterdir())
    if entries != expected_entries:
        raise SystemExit(f"stage entries mismatch: {entries} != {expected_entries}")
    for name, data in files.items():
        path = tc.STAGE / name
        if path.is_symlink() or not path.is_file() or path.read_bytes() != data:
            raise SystemExit(f"staged byte mismatch: {name}")
    manifest = (tc.STAGE / "MANIFEST.sha256").read_text(encoding="utf-8")
    if manifest != manifest_text(files):
        raise SystemExit("staged MANIFEST.sha256 mismatch")
    info = json.loads((tc.STAGE / "stage.json").read_text(encoding="utf-8"))
    if info != stage_info(files):
        raise SystemExit("staged stage.json mismatch")
    privacy_check(tc.STAGE)
    return info


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--verify-only", action="store_true")
    args = parser.parse_args()
    if args.verify_only:
        info = verify()
        print(
            "stage: PASS files={} entries={} manifest={} privacy=clean".format(
                len(info["files"]), len(info["files"]) + 2,
                info["manifest_sha256"][:12]))
        return 0
    info = build()
    verify()
    print(
        "stage: WROTE files={} entries={} manifest={} privacy=clean".format(
            len(info["files"]), len(info["files"]) + 2,
            info["manifest_sha256"][:12]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
