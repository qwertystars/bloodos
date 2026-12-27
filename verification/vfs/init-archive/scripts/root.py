#!/usr/bin/env python3
"""Locate the containing checkout root by walking up to PROJECT.md.

The package must not assume a fixed lane depth: a public location such as
components/init-vfs (two path components) and a verification location such as
verification/vfs/init-vfs (three components) both resolve to the same root.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.dont_write_bytecode = True


def find_checkout_root(start: Path) -> Path:
    path = Path(start).resolve()
    if path.is_file():
        path = path.parent
    for candidate in (path, *path.parents):
        if (candidate / "PROJECT.md").is_file():
            return candidate
    raise RuntimeError(f"PROJECT.md not found above {path}")


def package_root() -> Path:
    return Path(__file__).resolve().parent.parent
