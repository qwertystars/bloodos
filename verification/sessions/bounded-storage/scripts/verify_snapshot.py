#!/usr/bin/env python3
"""Verify the clean packaged-input snapshot manifest (stdlib-only, read-only)."""
from __future__ import annotations

import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import compare_lib as lib  # noqa: E402
import snapshot_lib as snap  # noqa: E402


def main() -> int:
    if lib.WORK != lib.ROOT / "verification" / "sessions" / "bounded-storage" or lib.WORK.is_symlink():
        print("verify_snapshot: unexpected or symlinked lane path", file=sys.stderr)
        return 2
    failures = snap.verify_snapshot(lib.WORK, lib.ROOT)
    if failures:
        for failure in failures:
            print(f"FAIL {failure}")
        return 1
    print(
        "PASS clean snapshot manifest matches published host inputs + packaged Blood deltas/scripts/fixtures/tests "
        f"sha256={lib.sha256_file(snap.MANIFEST)}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
