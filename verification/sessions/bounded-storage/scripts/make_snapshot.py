#!/usr/bin/env python3
"""Generate or check the clean packaged-input snapshot manifest."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import compare_lib as lib  # noqa: E402
import snapshot_lib as snap  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="verify existing snapshot manifest bytes")
    args = parser.parse_args()
    if lib.WORK != lib.ROOT / "verification" / "sessions" / "bounded-storage" or lib.WORK.is_symlink():
        print("make_snapshot: unexpected or symlinked lane path", file=sys.stderr)
        return 2
    text, count, failures = snap.build_manifest_text(lib.WORK, lib.ROOT)
    if failures:
        for failure in failures:
            print(f"FAIL {failure}", file=sys.stderr)
        return 2
    if args.check:
        path = snap.MANIFEST
        if path.is_symlink() or not path.is_file():
            print("make_snapshot: snapshot manifest missing/symlink", file=sys.stderr)
            return 2
        if path.read_text(encoding="utf-8") != text:
            print("make_snapshot: snapshot manifest is stale; rerun make_snapshot.py", file=sys.stderr)
            return 1
        print(f"make_snapshot: fresh snapshot/MANIFEST.sha256 files={count} sha256={lib.sha256_file(path)}")
        return 0
    path = snap.MANIFEST
    if path.is_symlink():
        print("make_snapshot: refusing symlink output", file=sys.stderr)
        return 2
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    print(f"make_snapshot: wrote snapshot/MANIFEST.sha256 files={count} sha256={lib.sha256_file(path)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
