#!/usr/bin/env python3
"""Generate the isolated unified patch from pinned published vfs.blood to this
overlay's in-place adapted source. Read-only on tracked inputs; writes only this
overlay's patches/vfs-inplace.patch. Supports --check (no writes)."""
from __future__ import annotations

import difflib
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
ROOT = BASE.resolve()
while ROOT != Path("/") and not (ROOT / "components" / "vfs" / "vfs.blood").is_file():
    ROOT = ROOT.parent
ORIG = ROOT / "components" / "vfs" / "vfs.blood"
ADAPTED = BASE / "source" / "vfs.blood"
OUT = BASE / "patches" / "vfs-inplace.patch"


def main(argv) -> int:
    check = "--check" in argv[1:]
    if any(a not in ("--check",) for a in argv[1:]):
        print("usage: make_patch.py [--check]", file=sys.stderr)
        return 2
    old = ORIG.read_text(encoding="utf-8").splitlines(keepends=True)
    new = ADAPTED.read_text(encoding="utf-8").splitlines(keepends=True)
    diff = list(difflib.unified_diff(
        old, new,
        fromfile="a/components/vfs/vfs.blood",
        tofile="b/components/vfs/vfs.blood",
        n=3,
    ))
    text = "".join(diff)
    if not text:
        print("make_patch: adapted source equals published source", file=sys.stderr)
        return 1
    if check:
        if not OUT.is_file() or OUT.read_text(encoding="utf-8") != text:
            print("make_patch: FAIL patch drift", file=sys.stderr)
            return 1
        print(f"make_patch: CHECK PASS ({len(diff)} diff lines)")
        return 0
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(text, encoding="utf-8")
    print(f"make_patch: wrote patches/vfs-inplace.patch ({len(diff)} diff lines)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
