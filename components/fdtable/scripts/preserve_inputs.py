#!/usr/bin/env python3
"""Generate or verify SHA-256 manifests for preserved public snapshot trees.

Exact historical snapshot manifests are kept unchanged under
`provenance/manifests/`. The public copies under `provenance/` are verified
against `provenance/public-manifests/` generated from their stored bytes; the
only public-copy differences from the historical manifests are sanitized
numeric uid/caller-scope tokens in preflight logs and the sanitized research
path prefixes in the failed-tested heavy result. This script never rewrites
preserved snapshot inputs.
"""
from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
LANE = HERE.parent
SNAPSHOTS = [
    ("provenance/reviewed-lane", "provenance/public-manifests/REVIEWED-LANE.sha256"),
    ("provenance/reviewed-inputs", "provenance/public-manifests/REVIEWED-INPUTS.sha256"),
    ("provenance/runtime", "provenance/public-manifests/RUNTIME.sha256"),
    ("provenance/pre-propagation", "provenance/public-manifests/PRE-PROPAGATION.sha256"),
    ("provenance/failed-tested", "provenance/public-manifests/FAILED-TESTED.sha256"),
]


def sha_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def manifest_for(base: Path) -> str:
    rows = []
    for path in sorted(base.rglob("*")):
        if path.is_symlink():
            raise SystemExit(f"symlink in preserved snapshot: {path}")
        if path.is_file():
            rows.append(f"{sha_file(path)}  {path.relative_to(base).as_posix()}")
    return "\n".join(rows) + "\n"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    ok = True
    for base_rel, manifest_rel in SNAPSHOTS:
        base = LANE / base_rel
        manifest = LANE / manifest_rel
        if not base.is_dir() or base.is_symlink():
            print(f"preserve-inputs: FAIL missing snapshot {base_rel}", file=sys.stderr)
            ok = False
            continue
        text = manifest_for(base)
        if args.write and not args.check:
            manifest.parent.mkdir(parents=True, exist_ok=True)
            manifest.write_text(text, encoding="utf-8")
            print(f"preserve-inputs: WROTE {manifest_rel} entries={len(text.splitlines())}")
        else:
            if not manifest.is_file() or manifest.read_text(encoding="utf-8") != text:
                print(f"preserve-inputs: FAIL manifest mismatch {manifest_rel}", file=sys.stderr)
                ok = False
            else:
                print(f"preserve-inputs: PASS {manifest_rel} entries={len(text.splitlines())}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
