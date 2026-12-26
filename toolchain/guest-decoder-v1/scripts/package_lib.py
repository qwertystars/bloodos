#!/usr/bin/env python3
"""Shared fail-closed helpers for the self-contained guest-decoder overlay package."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
from pathlib import Path

PKG = Path(__file__).resolve().parents[1]
PACKAGE_NAME = "guest-decoder-v1"


def sha_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha_path(path: Path) -> str:
    return sha_bytes(path.read_bytes())


def git_blob_sha1(data: bytes) -> str:
    return hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()


def find_checkout(start: Path = PKG) -> Path:
    for p in [start.resolve(), *start.resolve().parents]:
        if (p / "PROJECT.md").is_file():
            return p
    raise RuntimeError("cannot locate checkout root (PROJECT.md)")


def valid_rel(rel: str) -> bool:
    if not isinstance(rel, str) or not rel or rel.startswith("/"):
        return False
    parts = rel.split("/")
    return all(part not in ("", ".", "..") for part in parts)


def _checked_dir_chain(base: Path, parts: tuple[str, ...]) -> Path:
    cur = base
    for part in parts:
        if not part or part in (".", "..") or "/" in part or "\\" in part:
            raise RuntimeError("unsafe scratch path component")
        nxt = cur / part
        if nxt.is_symlink():
            raise RuntimeError(f"scratch path must not traverse a symlink: {nxt}")
        if nxt.exists() and not nxt.is_dir():
            raise RuntimeError(f"scratch path component is not a directory: {nxt}")
        cur = nxt
    return cur


def scratch_base() -> Path:
    """Return the validated scratch base under checkout .bloodos/{tmp,work}."""
    checkout = find_checkout(PKG)
    env = os.environ.get("BLOODOS_DECODER_SCRATCH")
    if env:
        raw = Path(env)
        if not raw.is_absolute():
            raw = checkout / raw
        norm = Path(os.path.normpath(str(raw)))
        try:
            rel = norm.relative_to(checkout)
        except ValueError:
            raise RuntimeError("BLOODOS_DECODER_SCRATCH escapes checkout")
        if (
            len(rel.parts) < 2
            or rel.parts[0] != ".bloodos"
            or rel.parts[1] not in ("tmp", "work")
        ):
            raise RuntimeError(
                "BLOODOS_DECODER_SCRATCH must stay under checkout .bloodos/{tmp,work}"
            )
        base = _checked_dir_chain(checkout, rel.parts)
    else:
        base = _checked_dir_chain(checkout, (".bloodos", "tmp", "guest-decoder-v1"))
    base.mkdir(parents=True, exist_ok=True)
    base = base.resolve()
    base.chmod(0o700)
    return base


def scratch_path(name: str) -> Path:
    if (
        not isinstance(name, str)
        or not name
        or name in (".", "..")
        or "/" in name
        or "\\" in name
    ):
        raise RuntimeError(f"invalid scratch entry name: {name!r}")
    p = scratch_base() / name
    if p.is_symlink():
        raise RuntimeError(f"scratch path is a symlink: {p}")
    return p


def fresh_scratch(name: str) -> Path:
    p = scratch_path(name)
    if p.exists():
        if p.is_symlink() or not p.is_dir():
            raise RuntimeError(f"scratch path is not a plain directory: {p}")
        shutil.rmtree(p)
    p.mkdir(mode=0o700)
    return p


def parse_sums(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in path.read_text().splitlines():
        if not line.strip():
            continue
        sha, rel = line.split(None, 1)
        rel = rel.strip()
        if rel in out:
            raise ValueError(f"duplicate checksum entry {rel}")
        if len(sha) != 64 or any(c not in "0123456789abcdef" for c in sha):
            raise ValueError(f"invalid sha256 for {rel}")
        out[rel] = sha
    return out


def verify_fixture_tree() -> list[str]:
    problems: list[str] = []
    manifest = json.loads((PKG / "manifest.json").read_text())
    fixtures = PKG / "fixtures"
    sums_path = fixtures / "SHA256SUMS"
    try:
        sums = parse_sums(sums_path)
    except Exception as exc:
        return [f"fixtures/SHA256SUMS invalid: {exc}"]
    expected: dict[str, str] = {}
    for p in sorted(fixtures.rglob("*")):
        if p.is_symlink():
            problems.append(f"fixture symlink: {p.relative_to(PKG)}")
            continue
        if not p.is_file():
            continue
        rel = p.relative_to(fixtures).as_posix()
        if rel == "SHA256SUMS":
            continue
        expected[f"fixtures/{rel}"] = sha_path(p)
    if set(sums) != set(expected):
        missing = sorted(set(expected) - set(sums))
        extra = sorted(set(sums) - set(expected))
        problems.append(f"fixture sums coverage mismatch missing={missing[:3]} extra={extra[:3]}")
    for rel, want in expected.items():
        if sums.get(rel) != want:
            problems.append(f"fixture hash mismatch: {rel}")
    if sha_path(sums_path) != manifest.get("fixture_sums", {}).get("sha256"):
        problems.append("fixtures/SHA256SUMS package pin mismatch")
    if len(sums) != manifest.get("fixture_sums", {}).get("file_count"):
        problems.append("fixtures/SHA256SUMS file_count mismatch")
    return problems


def verify_package_pins(verify_fixtures: bool = True) -> list[str]:
    """Fail closed on any tamper in overlay, patches, fixture pins or derived sums."""
    problems: list[str] = []
    manifest_path = PKG / "manifest.json"
    if not manifest_path.is_file() or manifest_path.is_symlink():
        return ["manifest.json missing or symlinked"]
    try:
        manifest = json.loads(manifest_path.read_text())
    except Exception as exc:
        return [f"manifest.json invalid: {exc}"]
    if manifest.get("schema") != 1 or manifest.get("package") != PACKAGE_NAME:
        problems.append("manifest identity/schema mismatch")

    for rel, info in manifest.get("overlay_files", {}).items():
        if not valid_rel(rel):
            problems.append(f"invalid overlay path: {rel!r}")
            continue
        p = PKG / "overlay" / rel
        if not p.is_file() or p.is_symlink():
            problems.append(f"overlay file missing/symlinked: {rel}")
            continue
        if sha_path(p) != info.get("sha256"):
            problems.append(f"overlay hash mismatch: {rel}")
    overlay_dir = PKG / "overlay"
    actual_overlay = {
        p.relative_to(overlay_dir).as_posix()
        for p in overlay_dir.rglob("*")
        if p.is_file() or p.is_symlink()
    }
    if actual_overlay != set(manifest.get("overlay_files", {})):
        problems.append("unexpected or missing overlay files")
    try:
        overlay_sums = parse_sums(PKG / "overlay.sha256")
        want_overlay_sums = {
            f"overlay/{rel}": info["sha256"]
            for rel, info in manifest.get("overlay_files", {}).items()
        }
        if overlay_sums != want_overlay_sums:
            problems.append("overlay.sha256 drift")
    except Exception as exc:
        problems.append(f"overlay.sha256 invalid: {exc}")

    expected_patches = {f"patches/{p['name']}": p["sha256"] for p in manifest.get("patches", [])}
    actual_patches = {
        f"patches/{p.name}": sha_path(p)
        for p in (PKG / "patches").glob("*.patch")
    }
    if actual_patches != expected_patches:
        problems.append("patch set/hash mismatch")
    try:
        if parse_sums(PKG / "patches" / "SHA256SUMS") != expected_patches:
            problems.append("patches/SHA256SUMS drift")
    except Exception as exc:
        problems.append(f"patches/SHA256SUMS invalid: {exc}")

    for name, info in manifest.get("fixture_sets", {}).items():
        mpath = PKG / info.get("manifest", "")
        if not valid_rel(info.get("manifest", "")) or not mpath.is_file() or mpath.is_symlink():
            problems.append(f"fixture manifest missing/symlinked: {name}")
            continue
        if sha_path(mpath) != info.get("manifest_sha256"):
            problems.append(f"fixture manifest hash mismatch: {name}")
        try:
            cases = json.loads(mpath.read_text()).get("cases", [])
        except Exception as exc:
            problems.append(f"fixture manifest invalid {name}: {exc}")
            continue
        if len(cases) != info.get("case_count"):
            problems.append(f"fixture case count mismatch: {name}")
    for rel, info in manifest.get("real_fixtures", {}).items():
        if not valid_rel(rel):
            problems.append(f"invalid real fixture path: {rel!r}")
            continue
        p = PKG / "fixtures" / rel
        if not p.is_file() or p.is_symlink() or sha_path(p) != info.get("sha256"):
            problems.append(f"real fixture missing/mismatch: {rel}")

    if verify_fixtures:
        problems.extend(verify_fixture_tree())
    return problems


def load_manifest() -> dict:
    return json.loads((PKG / "manifest.json").read_text())
