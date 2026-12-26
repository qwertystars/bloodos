#!/usr/bin/env python3
"""Portable path discovery and containment helpers for boot/task-trace-v1.

The overlay lives at `boot/task-trace-v1/`. All mutable scratch/output paths
must stay inside the overlay or checkout-local
`.bloodos/work/team-trace-integration/`, never an external/private/symlinked
location. No compiler, build, QEMU, GDB, network, or Git write is used here.
"""
from __future__ import annotations

from pathlib import Path

LANE_REL = "boot/task-trace-v1"
SCRATCH_REL = ".bloodos/work/team-trace-integration"


def find_root(start: Path) -> Path:
    """Locate the checkout root from a lane/tools path or explicit start dir."""
    p = Path(start).resolve()
    for cand in (p, *p.parents):
        if ((cand / "boot/task-guest-v1/overlay").is_dir()
                and (cand / "toolchain/guest-decoder-v1/overlay").is_dir()):
            return cand
    raise RuntimeError(
        "cannot locate checkout root containing published task-guest-v1 and guest-decoder-v1")


def lane_from_tools(tools_dir: Path) -> Path:
    return Path(tools_dir).resolve().parent


def scratch_root(root: Path) -> Path:
    return Path(root).resolve() / SCRATCH_REL


def validate_scratch_root(root: Path) -> Path:
    """Refuse symlinked/non-directory/private scratch path components."""
    root = Path(root).resolve()
    for rel in (".bloodos", ".bloodos/work", SCRATCH_REL):
        cur = root / rel
        if cur.is_symlink():
            raise ValueError(f"symlinked scratch path refused: {rel}")
        if cur.exists() and not cur.is_dir():
            raise ValueError(f"scratch path is not a directory: {rel}")
    raw = root / SCRATCH_REL
    scratch = raw.resolve(strict=False)
    if scratch != raw:
        raise ValueError("scratch path resolves through symlink/redirect")
    if not scratch.is_relative_to(root) or "private" in scratch.parts:
        raise ValueError("scratch path escapes checkout or enters private")
    return scratch


def _has_symlink_component(base: Path, path: Path) -> bool:
    try:
        rel = Path(path).relative_to(base)
    except ValueError:
        return True
    cur = base
    for part in rel.parts:
        cur = cur / part
        if cur.is_symlink():
            return True
    return False


def ensure_owned_output(path: Path, root: Path, lane: Path, *,
                        relative_to: Path | None = None) -> Path:
    """Return resolved output path inside the lane or allowed checkout scratch."""
    root = Path(root).resolve()
    lane = Path(lane).resolve()
    p = Path(path)
    if not p.is_absolute():
        base = Path(relative_to) if relative_to is not None else root
        p = base / p
    if p.is_symlink():
        raise ValueError("output path symlink refused")
    real = p.resolve(strict=False)
    allowed = [lane, validate_scratch_root(root)]
    try:
        lane_checkout = find_root(lane)
    except RuntimeError:
        lane_checkout = None
    if lane_checkout is not None:
        lane_scratch = validate_scratch_root(lane_checkout)
        if lane_scratch not in allowed:
            allowed.append(lane_scratch)
    for base in allowed:
        base = Path(base).resolve(strict=False)
        if real.is_relative_to(base):
            if _has_symlink_component(base, p if p.is_absolute() else base / p):
                raise ValueError("symlink component in output path refused")
            return real
    raise ValueError(
        "output path must stay inside boot/task-trace-v1 or "
        ".bloodos/work/team-trace-integration")
