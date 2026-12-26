#!/usr/bin/env python3
"""Fail-closed check/apply of this self-contained pinned overlay.

Usage:
  python3 -B scripts/apply_overlay.py --root <checkout-or-.bloodos-root>
  python3 -B scripts/apply_overlay.py --root <checkout-or-.bloodos-root> --apply

Without --apply it is read-only. --apply overwrites only the six pinned target
files, only when each destination still matches its pinned clean baseline (or
already matches the overlay), and only after package and baseline pins pass.
Symlinked/unknown/private paths fail closed. No Git metadata is touched.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import package_lib as pl

PKG = pl.PKG


def fail(msg: str) -> int:
    print(f"apply_overlay: FAIL: {msg}", file=sys.stderr)
    return 2


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", required=True)
    ap.add_argument("--apply", action="store_true")
    args = ap.parse_args()

    checkout = pl.find_checkout(PKG)
    pkg_problems = pl.verify_package_pins()
    if pkg_problems:
        return fail("package pin refusal: " + "; ".join(pkg_problems[:4]))

    manifest = pl.load_manifest()
    root = Path(args.root)
    if not root.is_absolute():
        root = Path.cwd() / root
    if not root.exists() or root.is_symlink() or not root.is_dir():
        return fail("root missing, symlinked, or not a directory")
    root = root.resolve()
    checkout_real = checkout.resolve()
    if root != checkout_real:
        try:
            rel_root = root.relative_to(checkout_real)
        except ValueError:
            return fail("root escapes checkout workspace")
        if rel_root.parts[0] != ".bloodos":
            return fail("root must be clean checkout or under checkout .bloodos")
        if len(rel_root.parts) >= 2 and rel_root.parts[1] == "private":
            return fail("private root is forbidden")
    display = "." if root == checkout_real else root.relative_to(checkout_real).as_posix()

    plan = []
    for rel in manifest["target_root_relative_paths"]:
        base = manifest["base_files"][rel]
        info = manifest["overlay_files"][rel]
        src = PKG / "overlay" / rel
        dest = root / rel
        if dest.is_symlink():
            return fail(f"destination is a symlink: {rel}")
        cur = None
        if dest.exists():
            if not dest.is_file():
                return fail(f"destination is not a regular file: {rel}")
            cur = pl.sha_path(dest)
        if base["exists"]:
            if cur not in (base["sha256"], info["sha256"]):
                return fail(
                    f"destination baseline mismatch (refusing overwrite): {rel}: "
                    f"got {cur}, expected {base['sha256']} or {info['sha256']}"
                )
        else:
            if cur not in (None, info["sha256"]):
                return fail(f"unexpected pre-existing new-file destination: {rel}")
        plan.append((rel, src, dest, cur, info["sha256"], info["mode"]))

    for rel, info in manifest.get("support_files", {}).items():
        dest = root / rel
        if dest.is_symlink() or not dest.is_file():
            return fail(f"support file missing/symlinked: {rel}")
        got = pl.sha_path(dest)
        if got != info["sha256"]:
            return fail(f"support file hash mismatch: {rel}: got {got}")
        if info.get("git_blob_sha1") and pl.git_blob_sha1(dest.read_bytes()) != info["git_blob_sha1"]:
            return fail(f"support file blob pin mismatch: {rel}")

    if not args.apply:
        print(json.dumps({
            "mode": "check",
            "root": display,
            "targets": [rel for rel, *_ in plan],
            "valid": True,
        }, sort_keys=True))
        return 0

    applied, unchanged = [], []
    for rel, src, dest, cur, want, mode in plan:
        if cur == want:
            unchanged.append(rel)
            continue
        data = src.read_bytes()
        if hashlib.sha256(data).hexdigest() != want:
            return fail(f"source changed during apply: {rel}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest.parent / f".{dest.name}.decoder-release.tmp-{os.getpid()}"
        try:
            with open(tmp, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp, int(mode, 8))
            os.replace(tmp, dest)
        finally:
            if tmp.exists():
                tmp.unlink()
        applied.append(rel)
    for rel, _src, dest, _cur, want, mode in plan:
        if dest.is_symlink() or not dest.is_file() or pl.sha_path(dest) != want:
            return fail(f"post-apply verification failed: {rel}")
        if oct(dest.stat().st_mode & 0o777) != mode:
            os.chmod(dest, int(mode, 8))
    print(json.dumps({
        "mode": "apply",
        "root": display,
        "applied": applied,
        "unchanged": unchanged,
        "valid": True,
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
