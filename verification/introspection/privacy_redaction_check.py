#!/usr/bin/env python3
"""Verify verification/introspection historical hash manifests after privacy redaction.

Historical hash-claim manifests stay byte-for-byte unchanged. This checker accepts
only an exact path-keyed transition from the manifest's historical old SHA-256 to
the current public new SHA-256, as pinned by the SHA-256 of the lane-local public
transition manifest. Unmapped changes, tampered files, tampered transition maps,
unsafe paths, and duplicate manifest entries fail closed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path, PurePosixPath

HERE = Path(__file__).resolve().parent
DEFAULT_ROOT = HERE.parents[1]
DEFAULT_MAPPING = HERE / "privacy-redaction-transitions.json"
MAPPING_ID = "verification-introspection-redaction-transitions-20261226"
PINNED_MAPPING_SHA256 = "97433541422fd548c3c06a7d4a23d4c14cd3a7854caf0c0f1cc3d1c2751101b4"
LANE_PREFIX = "verification/introspection/"
# Exact component docs pinned by evidence-r2/run-inputs.sha256; no directory-wide allowance.
EXTRA_AUTHORIZED_PATHS = frozenset({
    "components/introspection/README.md",
    "components/introspection/AGENTS.md",
})
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
EXPECTED_TOP_KEYS = {"schema", "type", "mapping_id", "date", "scope", "transitions"}
EXPECTED_ENTRY_KEYS = {"path", "old_sha256", "new_sha256", "old_bytes", "new_bytes"}


class CheckError(RuntimeError):
    """Fail-closed integrity or mapping error."""


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _strict_json(raw: bytes, label: str):
    def no_duplicate_keys(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise CheckError(f"{label}: duplicate JSON key {key!r}")
            obj[key] = value
        return obj

    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=no_duplicate_keys)
    except CheckError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CheckError(f"{label}: invalid JSON: {exc}") from exc


def _safe_rel_path(rel: object, *, prefix: str | None = None,
                   extra_paths: frozenset[str] = frozenset()) -> str:
    if not isinstance(rel, str) or not rel:
        raise CheckError("unsafe empty/non-string path")
    if rel.startswith("/") or "\\" in rel or "\x00" in rel or "/home/" in rel:
        raise CheckError(f"unsafe path field {rel!r}")
    parsed = PurePosixPath(rel)
    if parsed.is_absolute() or str(parsed) != rel:
        raise CheckError(f"non-normalized path field {rel!r}")
    if any(part in ("", ".", "..") for part in parsed.parts):
        raise CheckError(f"unsafe path component in {rel!r}")
    if prefix is not None and not (rel.startswith(prefix) or rel in extra_paths):
        raise CheckError(f"path outside lane prefix {prefix!r}: {rel!r}")
    return rel


def load_mapping(
    mapping_path: Path = DEFAULT_MAPPING,
    *,
    pinned_sha256: str = PINNED_MAPPING_SHA256,
    expected_mapping_id: str = MAPPING_ID,
    lane_prefix: str = LANE_PREFIX,
) -> dict[str, dict]:
    try:
        raw = mapping_path.read_bytes()
    except OSError as exc:
        raise CheckError(f"missing transition manifest {mapping_path}: {exc}") from exc
    actual = hashlib.sha256(raw).hexdigest()
    if not SHA256_RE.fullmatch(pinned_sha256):
        raise CheckError("invalid pinned mapping SHA-256 constant")
    if actual != pinned_sha256:
        raise CheckError(
            f"transition manifest tampered: SHA-256 {actual} != pinned {pinned_sha256}"
        )
    doc = _strict_json(raw, str(mapping_path))
    if not isinstance(doc, dict) or set(doc) != EXPECTED_TOP_KEYS:
        raise CheckError("transition manifest top-level schema mismatch")
    if (
        doc.get("schema") != 1
        or doc.get("type") != "verification_redaction_transition_manifest"
        or doc.get("mapping_id") != expected_mapping_id
        or doc.get("date") != "2026-12-26"
        or not isinstance(doc.get("scope"), str)
        or not doc.get("scope")
        or "/home/" in doc.get("scope", "")
    ):
        raise CheckError("transition manifest identity/schema mismatch")
    transitions = doc.get("transitions")
    if not isinstance(transitions, list) or not transitions:
        raise CheckError("transition manifest has no transitions")
    mapping: dict[str, dict] = {}
    extra_paths = EXTRA_AUTHORIZED_PATHS if lane_prefix == LANE_PREFIX else frozenset()
    for index, entry in enumerate(transitions):
        if not isinstance(entry, dict) or set(entry) != EXPECTED_ENTRY_KEYS:
            raise CheckError(f"transition entry {index} schema mismatch")
        rel = _safe_rel_path(entry.get("path"), prefix=lane_prefix, extra_paths=extra_paths)
        if rel in mapping:
            raise CheckError(f"duplicate transition path {rel}")
        old_sha = entry.get("old_sha256")
        new_sha = entry.get("new_sha256")
        old_bytes = entry.get("old_bytes")
        new_bytes = entry.get("new_bytes")
        if (
            not isinstance(old_sha, str)
            or not isinstance(new_sha, str)
            or not SHA256_RE.fullmatch(old_sha)
            or not SHA256_RE.fullmatch(new_sha)
            or old_sha == new_sha
        ):
            raise CheckError(f"invalid old/new SHA-256 transition for {rel}")
        if (
            not isinstance(old_bytes, int)
            or isinstance(old_bytes, bool)
            or not isinstance(new_bytes, int)
            or isinstance(new_bytes, bool)
            or old_bytes < 0
            or new_bytes < 0
        ):
            raise CheckError(f"invalid byte transition for {rel}")
        mapping[rel] = entry
    return mapping


def _parse_manifest(manifest_path: Path) -> list[tuple[str, str]]:
    try:
        text = manifest_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise CheckError(f"cannot read hash manifest {manifest_path}: {exc}") from exc
    entries: list[tuple[str, str]] = []
    seen: set[str] = set()
    for lineno, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) != 2 or not SHA256_RE.fullmatch(parts[0]):
            raise CheckError(f"malformed hash entry at {manifest_path}:{lineno}")
        rel = _safe_rel_path(parts[1].strip())
        if rel in seen:
            raise CheckError(f"duplicate hash entry for {rel} in {manifest_path}")
        seen.add(rel)
        entries.append((parts[0], rel))
    if not entries:
        raise CheckError(f"empty hash manifest {manifest_path}")
    return entries


def verify_manifest(
    root: Path,
    manifest_path: Path,
    transitions: dict[str, dict],
) -> list[tuple[str, bool, str]]:
    root_resolved = root.resolve()
    results: list[tuple[str, bool, str]] = []
    for expected, rel in _parse_manifest(manifest_path):
        target = root / rel
        try:
            resolved = target.resolve(strict=True)
        except OSError:
            results.append((rel, False, "missing file"))
            continue
        if not resolved.is_relative_to(root_resolved):
            results.append((rel, False, "path escapes repository root"))
            continue
        if target.is_symlink() or not resolved.is_file():
            results.append((rel, False, "missing or symlink file"))
            continue
        actual = sha256_file(target)
        actual_bytes = target.stat().st_size
        if actual == expected:
            results.append((rel, True, "unchanged historical hash"))
            continue
        transition = transitions.get(rel)
        if transition is None:
            results.append((rel, False, "changed without pinned transition"))
            continue
        if expected != transition["old_sha256"]:
            results.append((rel, False, "manifest claim does not match transition old hash"))
            continue
        if actual != transition["new_sha256"] or actual_bytes != transition["new_bytes"]:
            results.append((rel, False, "current file does not match pinned new hash/size"))
            continue
        results.append((rel, True, "pinned old->new transition"))
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--mapping", default=DEFAULT_MAPPING, type=Path)
    parser.add_argument("--root", default=DEFAULT_ROOT, type=Path)
    args = parser.parse_args(argv)
    try:
        transitions = load_mapping(args.mapping)
        results = verify_manifest(args.root, args.manifest, transitions)
    except CheckError as exc:
        print(f"privacy_redaction_check: {exc}", file=sys.stderr)
        return 2
    failed = False
    for rel, ok, reason in results:
        if ok:
            print(f"{rel}: OK")
        else:
            failed = True
            print(f"{rel}: FAILED")
            print(f"privacy_redaction_check: {rel}: {reason}", file=sys.stderr)
    if failed:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
