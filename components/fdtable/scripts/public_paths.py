#!/usr/bin/env python3
"""Shared path/scratch helpers for the portable fdtable candidate.

Root discovery walks upward to PROJECT.md so the same candidate tree works in
its scratch lane or after relocation to `components/fdtable/`. All temporary
scratch lives under a validated checkout `.bloodos` directory and is removed by
callers.
"""
from __future__ import annotations

import os
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path

sys.dont_write_bytecode = True


def find_checkout_root(start: Path | None = None) -> Path:
    here = (start or Path(__file__)).resolve()
    cur = here if here.is_dir() else here.parent
    for cand in (cur, *cur.parents):
        if (cand / "PROJECT.md").is_file():
            return cand
    raise SystemExit(f"cannot locate checkout root with PROJECT.md above {here}")


def _validated_scratch_dir(raw: str, root: Path) -> Path:
    bloodos = (root / ".bloodos").resolve()
    cand = Path(raw)
    if not cand.is_absolute():
        raise SystemExit(f"scratch path must be absolute: {raw}")
    if ".." in cand.parts or "." in cand.parts[1:]:
        raise SystemExit(f"scratch path may not contain traversal: {raw}")
    if cand.is_symlink():
        raise SystemExit(f"scratch path may not be a symlink: {raw}")
    resolved = cand.resolve()
    if not resolved.is_relative_to(bloodos):
        raise SystemExit(f"scratch path must stay under checkout .bloodos: {raw}")
    rel = resolved.relative_to(bloodos)
    if not rel.parts or rel.parts[0] == "private":
        raise SystemExit(f"scratch path must not be .bloodos or .bloodos/private: {raw}")
    resolved.mkdir(parents=True, exist_ok=True, mode=0o700)
    resolved.chmod(0o700)
    return resolved


def scratch_parent(lane: Path, root: Path) -> Path:
    override = os.environ.get("BLOODOS_FDTABLE_TMP")
    if override:
        return _validated_scratch_dir(override, root)
    return _validated_scratch_dir(str(root / ".bloodos" / "tmp"), root)


@contextmanager
def temp_scratch(lane: Path, root: Path, prefix: str):
    base = scratch_parent(lane, root)
    with tempfile.TemporaryDirectory(prefix=prefix, dir=str(base)) as td:
        yield Path(td)


def base_env(tmpdir: Path) -> dict[str, str]:
    env = dict(os.environ)
    env.update({
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONHASHSEED": "0",
        "TMPDIR": str(tmpdir),
        "TMP": str(tmpdir),
        "TEMP": str(tmpdir),
        "XDG_CACHE_HOME": str(tmpdir),
    })
    for key in ("BLOOD_CACHE_DIR", "BLOOD_PKG_CACHE", "BLOOD_OBJ_CACHE"):
        env.pop(key, None)
    return env
