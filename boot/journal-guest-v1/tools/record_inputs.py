#!/usr/bin/env python3
"""Record canonical SHA-256 input labels for runner/checker hash-key alignment."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BASE / "tools"))
import overlay_common as C  # noqa: E402


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default=None)
    parser.add_argument("--base", default=None)
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)
    try:
        base = Path(args.base).resolve() if args.base else BASE
        root = Path(args.root).resolve() if args.root else C.find_checkout_root(base)
        entries = C.write_input_log(root, base, Path(args.out))
    except C.OverlayError as exc:
        print(f"record_inputs: FAIL: {exc}", file=sys.stderr)
        return 1
    print(f"record_inputs: PASS entries={len(entries)} keys=canonical")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
