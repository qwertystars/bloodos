#!/usr/bin/env python3
"""Generate or check contract acceptance fixtures in this lane.

Reads published recovery sources, journal pins, and candidate manifest read-only;
writes only generated fixture files under the lane/scratch. No compiler, QEMU,
build, provisioning, Git, or external scratch.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

LANE = Path(__file__).resolve().parent
sys.path.insert(0, str(LANE))
import fixtures as F  # noqa: E402


def safe_path(base: Path, raw: Path, label: str) -> Path:
    p = raw if raw.is_absolute() else base / raw
    text = os.path.normpath(str(p))
    if text != str(p):
        raise F.FixtureError(f"non-canonical {label} path")
    try:
        rel = Path(text).relative_to(base)
    except ValueError as exc:
        raise F.FixtureError(f"{label} path escapes allowed base") from exc
    cur = base
    for part in rel.parts:
        cur = cur / part
        if cur.is_symlink():
            raise F.FixtureError(f"{label} path contains a symlink")
    return Path(text)


def load_inputs(root: Path) -> tuple[bytes, bytes, dict, dict]:
    journal_pins = json.loads((root / "boot/journal-guest-v1/pins.json").read_text())
    candidate_manifest = json.loads(
        (root / "toolchain/contract-provider-candidate/manifest.json").read_text()
    )
    recovery = (root / "components/recovery/recovery.blood").read_bytes()
    recovery_tests = (root / "components/recovery/recovery_tests.blood").read_bytes()
    return recovery, recovery_tests, journal_pins, candidate_manifest


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--root", default=str(Path.cwd()))
    ap.add_argument("--out", default=str(LANE / "fixtures"))
    args = ap.parse_args(argv)
    if args.write == args.check:
        print("generate_fixtures: choose exactly one of --write or --check", file=sys.stderr)
        return 2
    try:
        root = Path(args.root)
        if not root.is_absolute():
            root = Path.cwd() / root
        text = os.path.normpath(str(root))
        if text != str(root) or not root.is_dir() or root.is_symlink():
            raise F.FixtureError("root must be a real canonical directory")
        if os.path.realpath(text) != text:
            raise F.FixtureError("root must not contain symlinks")
        allowed = [LANE]
        bloodos = root / ".bloodos"
        if bloodos.is_dir() and not bloodos.is_symlink() and os.path.realpath(str(bloodos)) == str(bloodos):
            allowed.append(bloodos)
        out_raw = Path(args.out)
        out = out_raw if out_raw.is_absolute() else Path.cwd() / out_raw
        out = Path(os.path.normpath(str(out)))
        if os.path.realpath(str(out)) != str(out):
            raise F.FixtureError("out path must not contain symlinks")
        if not any(out == base or base in out.parents for base in allowed):
            raise F.FixtureError("out path must stay in this lane or checkout .bloodos")
        rel_to_root = None
        for base in allowed:
            try:
                rel_to_root = out.relative_to(base)
                break
            except ValueError:
                continue
        if rel_to_root is not None and out != LANE:
            safe_path(base, Path(".") / rel_to_root, "out")
        if out == LANE or out == root or out == bloodos or out.name == "private":
            raise F.FixtureError("refusing overly broad out path")
        if any(part == "private" for part in out.parts):
            raise F.FixtureError("refusing private out path")
        recovery, recovery_tests, pins, manifest = load_inputs(root)
        files, _ = F.build_files(recovery, recovery_tests, pins, manifest)
        identity = F.fixture_identity(files)
        if args.write:
            F.write_files(out, files)
            F.check_files(out, files)
            print(
                f"generate_fixtures: wrote {len(files)} files fixtures=3 "
                f"golden_checksum=0x{F.GOLDEN_CHECKSUM:016x} "
                f"manifest_sha256={identity['manifest_sha256']} "
                f"identity_sha256={identity['identity_sha256']} scope=static-fixtures-no-build"
            )
        else:
            F.check_files(out, files)
            print(
                f"generate_fixtures: check PASS files={len(files)} fixtures=3 "
                f"golden_checksum=0x{F.GOLDEN_CHECKSUM:016x} "
                f"manifest_sha256={identity['manifest_sha256']} "
                f"identity_sha256={identity['identity_sha256']} scope=static-fixtures-no-build"
            )
        return 0
    except (F.FixtureError, OSError, json.JSONDecodeError) as exc:
        print(f"generate_fixtures: FAIL: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
