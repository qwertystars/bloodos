#!/usr/bin/env python3
"""Generate the clean immutable snapshot manifest and pins for this verification package."""
from __future__ import annotations

import hashlib
import json
import pathlib
import sys

PACKAGE = pathlib.Path(__file__).resolve().parents[1]
REPO = pathlib.Path(__file__).resolve().parents[4]
SNAPSHOT_ROOTS = (
    "inputs",
    "prototype",
    "scripts",
    "tests",
    "evidence/runtime-run1",
    "evidence/runtime-run2",
    "evidence/runtime-runner",
)
RUNTIME_EVIDENCE_FILES = ("evidence/runtime-binding.json",)


def sha256(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def snapshot_files() -> list[pathlib.Path]:
    files = []
    for root in SNAPSHOT_ROOTS:
        base = PACKAGE / root
        if not base.is_dir():
            raise SystemExit(f"missing snapshot root: {root}")
        for path in sorted(base.rglob("*")):
            if path.is_dir():
                continue
            if "__pycache__" in path.parts or path.suffix in {".pyc", ".pyo"}:
                raise SystemExit(f"refusing generated artifact in snapshot inputs: {path.relative_to(PACKAGE)}")
            if path.is_symlink():
                raise SystemExit(f"refusing symlink in snapshot inputs: {path.relative_to(PACKAGE)}")
            files.append(path)
    for rel in RUNTIME_EVIDENCE_FILES:
        path = PACKAGE / rel
        if not path.is_file() or path.is_symlink():
            raise SystemExit(f"missing or symlinked snapshot ledger: {rel}")
        files.append(path)
    return sorted(files, key=lambda p: p.relative_to(PACKAGE).as_posix())


def main() -> int:
    snap_dir = PACKAGE / "snapshot"
    snap_dir.mkdir(parents=True, exist_ok=True)
    files = snapshot_files()
    lines = []
    hashes = {}
    for path in files:
        rel = path.relative_to(PACKAGE).as_posix()
        digest = sha256(path)
        lines.append(f"{digest}  {rel}\n")
        hashes[rel] = digest
    manifest = snap_dir / "MANIFEST.sha256"
    manifest.write_text("".join(lines), encoding="utf-8")
    production = {}
    for rel in (
        "components/scheduler/scheduler.blood",
        "components/scheduler/scheduler_tests.blood",
        "components/scheduler/test.sh",
        "components/scheduler/scripts/static_check.py",
        "components/scheduler/package.blood",
        "components/scheduler/demo.blood",
    ):
        p = REPO / rel
        production[rel] = sha256(p) if p.is_file() else None
    pins = {
        "schema": 1,
        "scope": "clean isolated comparison snapshot; source inputs copied verbatim from the "
                 "frozen and fixed staging handoffs; portable cache guards, permanent "
                 "regressions, and sanitized runtime evidence binding included; no generated "
                 "build artifacts",
        "manifest": "snapshot/MANIFEST.sha256",
        "manifest_sha256": sha256(manifest),
        "inputs": {k: v for k, v in hashes.items() if k.startswith("inputs/")},
        "prototype": {k: v for k, v in hashes.items() if k.startswith("prototype/")},
        "scripts": {k: v for k, v in hashes.items() if k.startswith("scripts/")},
        "tests": {k: v for k, v in hashes.items() if k.startswith("tests/")},
        "runtime_evidence": {k: v for k, v in hashes.items() if k.startswith("evidence/runtime-")},
        "production_scheduler": production,
    }
    (PACKAGE / "pins.json").write_text(json.dumps(pins, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"wrote snapshot/MANIFEST.sha256 ({len(files)} files) and pins.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
