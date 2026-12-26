#!/usr/bin/env python3
"""Clean byte-identical staging for the standalone map-guest-v1 overlay.

Stages only overlay runtime sources plus the pinned tracked memory component into a
scratch overlay-layout directory under checkout `.bloodos` task scratch, verifies
preserved v3/v2 pins, overlay manifests, exact staged tree, and writes a deterministic
staged MANIFEST.sha256. No compiler, build, QEMU, Git, or external scratch is used.
"""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True
SCRIPT = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT))
import overlay_common as C  # noqa: E402

ANCHOR = C.find_checkout_root(SCRIPT.parent)
BASE = SCRIPT.parent
MARKER = ".map-guest-v1-stage"
MANIFEST = "MANIFEST.sha256"

STAGE_PREFIXES = (
    "workspace.blood",
    "kernel/early.blood",
    "kernel/main.blood",
    "kernel/package.blood",
    "tests/early_map/",
    "tests/hardening/",
    "hardening-fixtures/",
    "emitter/",
    "oracle.py",
    "scripts/gated_acceptance.sh",
)


def rel_or_name(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.name


def should_stage(rel: str) -> bool:
    if rel == "kernel/memory.blood":
        return False
    if rel in ("oracle.py", "scripts/gated_acceptance.sh"):
        return True
    for prefix in STAGE_PREFIXES:
        if prefix.endswith("/") and rel.startswith(prefix):
            return True
        if rel == prefix:
            return True
    return False


def origin_map(root: Path, base: Path) -> dict[str, Path]:
    files = C.overlay_source_files(base)
    for rel in files:
        if rel == "pins.json" and not (base / rel).exists():
            continue
        p = base / rel
        if p.is_symlink() or not p.is_file():
            raise C.OverlayError(f"overlay source missing/symlink: {rel}")
    origins: dict[str, Path] = {}
    for rel in files:
        if not should_stage(rel):
            continue
        origins[rel] = base / rel
    origins["kernel/memory.blood"] = root / "components/memory/memory.blood"
    return origins


def build_manifest(staged: Path, owners: dict[str, str]) -> str:
    lines = []
    for p in sorted(staged.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(staged).as_posix()
        if rel in (MANIFEST, MARKER):
            continue
        lines.append(f"{C.sha_file(p)}  {rel}  owner={owners[rel]}")
    return "\n".join(lines) + "\n"


def verify_manifests(root: Path, base: Path) -> None:
    C.verify_preserved_pins(root)
    gen = base / "scripts" / "generate_manifests.py"
    proc = subprocess.run([sys.executable, "-B", str(gen), "--check"],
                          cwd=str(root), capture_output=True, text=True,
                          timeout=30, check=False)
    if proc.returncode != 0:
        raise C.OverlayError(
            f"overlay manifest check failed: {(proc.stderr or proc.stdout).strip()}")
    # Explicitly verify no staged path overlaps preserved v3/v2 or private trees.
    for rel in origin_map(root, base):
        if rel.startswith("boot/out/") or rel.startswith("boot/expected-sha256sums") \
                or rel.startswith(".bloodos/") or rel.startswith(".git/"):
            raise C.OverlayError(f"staging path collides with preserved/private path: {rel}")


def check_stage(root: Path, base: Path, staged: Path) -> int:
    if staged.is_symlink() or not staged.is_dir():
        raise C.OverlayError(f"missing/symlink stage directory: {staged}")
    if not (staged / MARKER).is_file():
        raise C.OverlayError("stage marker missing; refusing to treat as owned stage")
    origins = origin_map(root, base)
    if (staged / "kernel/memory.blood").read_bytes() != (
        root / "components/memory/memory.blood"
    ).read_bytes():
        raise C.OverlayError("staged memory.blood differs from tracked component")
    owners = {}
    for rel, origin in origins.items():
        owners[rel] = origin.resolve().relative_to(root.resolve()).as_posix()
    manifest = staged / MANIFEST
    if manifest.is_symlink() or not manifest.is_file():
        raise C.OverlayError("missing staged manifest")
    if manifest.read_text(encoding="utf-8") != build_manifest(staged, owners):
        raise C.OverlayError("staged manifest stale or staged tree tampered/extra")
    expected = set(origins) | {MANIFEST, MARKER}
    actual = {p.relative_to(staged).as_posix() for p in staged.rglob("*") if p.is_file()}
    for p in staged.rglob("*"):
        if p.is_symlink():
            raise C.OverlayError(f"symlink leaked into staged tree: {p.relative_to(staged)}")
    if actual != expected:
        raise C.OverlayError(
            f"staged tree drift: extra={sorted(actual - expected)} "
            f"missing={sorted(expected - actual)}")
    for rel, origin in origins.items():
        target = staged / rel
        if target.read_bytes() != origin.read_bytes():
            raise C.OverlayError(f"staged bytes differ from owner: {rel}")
    print(f"stage: PASS staged={rel_or_name(staged, root)} files={len(origins)} "
          f"manifest_entries={len(origins)} (clean tracked/overlay inputs; no build/QEMU)")
    return 0


def write_stage(root: Path, base: Path, staged: Path, replace: bool) -> int:
    if staged.exists() or staged.is_symlink():
        if staged.is_symlink() or not staged.is_dir():
            raise C.OverlayError("refusing symlink/non-directory stage path")
        if not replace:
            raise C.OverlayError("stage path already exists (use --replace for a marked stage)")
        if not (staged / MARKER).is_file():
            raise C.OverlayError("refusing to replace directory without stage marker")
        shutil.rmtree(staged)
    origins = origin_map(root, base)
    # Overlay memory mirror, when present, must equal pinned tracked component.
    mirror = base / "kernel" / "memory.blood"
    comp = root / "components" / "memory" / "memory.blood"
    if mirror.is_symlink() or not mirror.is_file():
        raise C.OverlayError("overlay kernel/memory.blood mirror missing/symlink")
    if mirror.read_bytes() != comp.read_bytes():
        raise C.OverlayError("overlay kernel/memory.blood differs from tracked component")
    owners: dict[str, str] = {}
    for rel, origin in origins.items():
        if origin.is_symlink() or not origin.is_file():
            raise C.OverlayError(f"staging origin missing/symlink: {rel}")
        owners[rel] = origin.resolve().relative_to(root.resolve()).as_posix()
    staged.mkdir(parents=True, exist_ok=False)
    for rel, origin in sorted(origins.items()):
        target = staged / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(origin.read_bytes())
        os.chmod(target, origin.stat().st_mode & 0o777)
        if target.read_bytes() != origin.read_bytes():
            raise C.OverlayError(f"staged byte mismatch: {rel}")
    (staged / MANIFEST).write_text(build_manifest(staged, owners), encoding="utf-8")
    (staged / MARKER).write_text("map-guest-v1 clean stage\n", encoding="utf-8")
    return check_stage(root, base, staged)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default=None)
    parser.add_argument("--stage-dir", default=".bloodos/work/team-map-final/stage")
    parser.add_argument("--replace", action="store_true")
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--clean", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.root and Path(args.root).is_symlink():
            raise C.OverlayError("--root must not be a symlink")
        root = Path(args.root).resolve() if args.root else ANCHOR
        if not (root / "PROJECT.md").is_file():
            raise C.OverlayError("root is not a checkout root")
        root = C.validate_root(ANCHOR, root)
        base = root / C.OVERLAY_REL
        if base.is_symlink() or not base.is_dir():
            raise C.OverlayError(f"missing overlay directory {C.OVERLAY_REL}")
        verify_manifests(root, base)
        staged = C.validate_scratch_path(root, args.stage_dir, "stage", min_depth=2)
        if staged.is_symlink():
            raise C.OverlayError("stage path must not be a symlink")
        if args.clean:
            if staged.exists():
                if staged.is_symlink() or not staged.is_dir():
                    raise C.OverlayError("refusing clean of non-directory stage path")
                if not (staged / MARKER).is_file():
                    raise C.OverlayError("refusing clean of directory without stage marker")
                shutil.rmtree(staged)
            print(f"staging_clean=PASS dir={rel_or_name(staged, root)}")
            print("stage_absent=true")
            return 0
        if args.check:
            return check_stage(root, base, staged)
        return write_stage(root, base, staged, args.replace)
    except C.OverlayError as exc:
        print(f"stage: FAIL: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
