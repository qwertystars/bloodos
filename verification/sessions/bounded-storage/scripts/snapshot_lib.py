#!/usr/bin/env python3
"""Shared clean-snapshot manifest helpers (stdlib-only, no external writes)."""
from __future__ import annotations

import hashlib
import re
from pathlib import Path

LANE = Path(__file__).resolve().parent.parent
MANIFEST = LANE / "snapshot" / "MANIFEST.sha256"
PUBLISHED_HOST_FILES = [
    "components/sessions/AGENTS.md",
    "components/sessions/README.md",
    "components/sessions/blood-lint.json",
    "components/sessions/demo.blood",
    "components/sessions/package.blood",
    "components/sessions/sessions.blood",
    "components/sessions/sessions_tests.blood",
]
LANE_TREES = ["inputs", "fixtures", "scripts", "tests"]
HEX64 = re.compile(r"^[0-9a-f]{64}$")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def scan_entries(lane_root: Path, repo_root: Path) -> tuple[dict[str, Path], list[str]]:
    entries: dict[str, Path] = {}
    failures: list[str] = []
    for rel in PUBLISHED_HOST_FILES:
        path = repo_root / rel
        if path.is_symlink() or not path.is_file():
            failures.append(f"missing/symlink published host input: {rel}")
            continue
        entries[f"@repo/{rel}"] = path
    for tree in LANE_TREES:
        base = lane_root / tree
        if base.is_symlink() or not base.is_dir():
            failures.append(f"missing/symlink lane snapshot tree: {tree}")
            continue
        for path in sorted(base.rglob("*")):
            if path.is_symlink():
                failures.append(f"symlink in snapshot tree: {path.relative_to(lane_root).as_posix()}")
                continue
            if path.is_file():
                entries[f"@lane/{path.relative_to(lane_root).as_posix()}"] = path
    return dict(sorted(entries.items())), failures


def build_manifest_text(lane_root: Path, repo_root: Path) -> tuple[str, int, list[str]]:
    entries, failures = scan_entries(lane_root, repo_root)
    lines = [f"{sha256_file(path)}  {key}" for key, path in entries.items()]
    return "".join(line + "\n" for line in lines), len(entries), failures


def parse_manifest_text(text: str) -> tuple[dict[str, str], list[str]]:
    entries: dict[str, str] = {}
    failures: list[str] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        parts = line.split(None, 1)
        if len(parts) != 2 or not HEX64.fullmatch(parts[0]):
            failures.append(f"malformed snapshot manifest line {lineno}")
            continue
        key = parts[1].strip()
        if not (key.startswith("@lane/") or key.startswith("@repo/")):
            failures.append(f"unsafe snapshot key line {lineno}: {key}")
            continue
        rel = key.split("/", 1)[1]
        p = Path(rel)
        if p.is_absolute() or ".." in p.parts or rel != p.as_posix():
            failures.append(f"unsafe snapshot relative path line {lineno}: {key}")
            continue
        if key in entries:
            failures.append(f"duplicate snapshot key: {key}")
            continue
        entries[key] = parts[0]
    if not entries:
        failures.append("snapshot manifest is empty")
    return entries, failures


def verify_snapshot(lane_root: Path = LANE, repo_root: Path | None = None) -> list[str]:
    repo_root = LANE.parents[2] if repo_root is None else repo_root
    if lane_root.is_symlink():
        return ["lane root is a symlink"]
    manifest = lane_root / "snapshot" / "MANIFEST.sha256"
    if manifest.is_symlink() or not manifest.is_file():
        return ["snapshot/MANIFEST.sha256 missing or symlink"]
    try:
        text = manifest.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return [f"snapshot manifest unreadable: {type(exc).__name__}"]
    listed, failures = parse_manifest_text(text)
    actual, scan_failures = scan_entries(lane_root, repo_root)
    failures.extend(scan_failures)
    listed_keys = set(listed)
    actual_keys = set(actual)
    for key in sorted(listed_keys - actual_keys):
        failures.append(f"snapshot missing file: {key}")
    for key in sorted(actual_keys - listed_keys):
        failures.append(f"snapshot untracked file: {key}")
    for key in sorted(listed_keys & actual_keys):
        path = actual[key]
        if path.is_symlink() or not path.is_file():
            failures.append(f"snapshot non-regular file: {key}")
            continue
        try:
            digest = sha256_file(path)
        except OSError:
            failures.append(f"snapshot unreadable file: {key}")
            continue
        if digest != listed[key]:
            failures.append(f"snapshot hash mismatch: {key}")
    return failures
