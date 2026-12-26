#!/usr/bin/env python3
"""Stage the standalone guest package from clean tracked inputs and own sources.

Owns staging/{guest/*,run.sh,MANIFEST.sha256}. Verifies every published and preserved
pin before staging or checking; refuses stale, missing, extra, or tampered files.
Does not build or run anything.
"""
from __future__ import annotations

import argparse
import shutil
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BASE / "tools"))
import gen_frames  # noqa: E402
import overlay_common as C  # noqa: E402


def rel_or_name(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.name


def origin_map(root: Path) -> dict[str, Path]:
    return {
        "guest/package.blood": BASE / "source/guest/package.blood",
        "guest/main.blood": BASE / "source/guest/main.blood",
        "guest/frames.blood": BASE / "source/guest/frames.blood",
        "guest/journal.blood": root / "components/journal/journal.blood",
        "guest/recovery.blood": root / "components/recovery/recovery.blood",
        "run.sh": BASE / "tools/run_gated.sh",
    }


def build_manifest(staging: Path) -> str:
    lines = []
    for path in sorted(p for p in staging.rglob("*") if p.is_file()):
        rel = path.relative_to(staging).as_posix()
        if rel == "MANIFEST.sha256":
            continue
        lines.append(f"{C.sha256_file(path)}  {rel}")
    return "\n".join(lines) + "\n"


def _contains(parent: Path, child: Path) -> bool:
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def validate_root(anchor: Path, root: Path) -> Path:
    root_real = root.resolve()
    anchor_real = anchor.resolve()
    if root_real == anchor_real:
        return root_real
    scratch = anchor_real / ".bloodos"
    if scratch.is_symlink():
        raise C.OverlayError("checkout .bloodos must not be a symlink")
    if _contains(scratch, root_real):
        rel = root_real.relative_to(scratch)
        if rel.parts and rel.parts[0] != "private":
            return root_real
        raise C.OverlayError("--root under .bloodos must not be private")
    raise C.OverlayError(
        "--root must be this checkout root or an isolated copy under checkout .bloodos"
    )


def validate_stage_dir(base: Path, root: Path, stage_dir: Path) -> Path:
    base_real = base.resolve()
    root_real = root.resolve()
    if stage_dir.is_symlink():
        raise C.OverlayError("staging path must not be a symlink")
    resolved = stage_dir.resolve()
    if resolved == base_real:
        raise C.OverlayError("staging directory must not be the overlay root")
    if _contains(base_real, resolved):
        return resolved
    scratch = root_real / ".bloodos"
    if scratch.is_symlink():
        raise C.OverlayError("checkout .bloodos must not be a symlink")
    if _contains(scratch, resolved):
        rel = resolved.relative_to(scratch)
        if not rel.parts or rel.parts[0] == "private" or len(rel.parts) < 2:
            raise C.OverlayError(
                "staging directory under .bloodos must be a task scratch subdir (not private/shared root)"
            )
        return resolved
    raise C.OverlayError(
        "staging directory must stay inside overlay tree or checkout .bloodos scratch"
    )


def check(root: Path, staged: Path) -> int:
    pins = C.load_pins(BASE)
    pinned = C.verify_pins(root, pins)
    blood, manifest_doc = gen_frames.expected_outputs(root)
    if (BASE / "source/guest/frames.blood").read_text() != blood:
        raise C.OverlayError("source/guest/frames.blood stale vs generator")
    if (BASE / "generated/frames.json").read_text() != manifest_doc:
        raise C.OverlayError("generated/frames.json stale vs generator")
    manifest = staged / "MANIFEST.sha256"
    if not manifest.is_file():
        raise C.OverlayError("missing staging manifest")
    if manifest.read_text() != build_manifest(staged):
        raise C.OverlayError("staging manifest stale or staging has extra/tampered files")
    origins = origin_map(root)
    for rel, origin in sorted(origins.items()):
        target = staged / rel
        if origin.is_symlink() or not origin.is_file():
            raise C.OverlayError(f"missing origin {rel_or_name(origin, root)}")
        if target.is_symlink() or not target.is_file():
            raise C.OverlayError(f"missing staged file {rel}")
        if target.read_bytes() != origin.read_bytes():
            raise C.OverlayError(f"stale staged copy {rel}")
    if not ((staged / "run.sh").stat().st_mode & 0o111):
        raise C.OverlayError("staged run.sh is not executable")
    print(
        f"stage: PASS staged={rel_or_name(staged, BASE)} files={len(origins)} "
        f"pinned={pinned} (clean tracked inputs; no build/QEMU run)"
    )
    return 0


def write(root: Path, staged: Path) -> int:
    pins = C.load_pins(BASE)
    pinned = C.verify_pins(root, pins)
    blood, manifest_doc = gen_frames.expected_outputs(root)
    if (BASE / "source/guest/frames.blood").read_text() != blood:
        raise C.OverlayError("source/guest/frames.blood stale vs generator")
    if (BASE / "generated/frames.json").read_text() != manifest_doc:
        raise C.OverlayError("generated/frames.json stale vs generator")
    origins = origin_map(root)
    for rel, origin in origins.items():
        if origin.is_symlink() or not origin.is_file():
            raise C.OverlayError(f"missing staging origin {rel_or_name(origin, root)}")
    if staged.exists():
        for child in list(staged.iterdir()):
            if child.is_dir() and not child.is_symlink():
                shutil.rmtree(child)
            else:
                child.unlink()
    staged.mkdir(parents=True, exist_ok=True)
    for rel, origin in origins.items():
        target = staged / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(origin, target)
    (staged / "run.sh").chmod(0o755)
    (staged / "MANIFEST.sha256").write_text(build_manifest(staged))
    print(
        f"stage: wrote {rel_or_name(staged, BASE)} ({len(origins)} files + MANIFEST.sha256) "
        f"pinned={pinned} (no build/QEMU run)"
    )
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default=None)
    parser.add_argument("--stage-dir", default=None)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.root and Path(args.root).is_symlink():
            raise C.OverlayError("--root must not be a symlink")
        anchor = C.find_checkout_root(BASE)
        root = Path(args.root).resolve() if args.root else anchor
        if not (root / "PROJECT.md").is_file():
            raise C.OverlayError("root is not a checkout root")
        root = validate_root(anchor, root)
        default_stage = BASE / "staging"
        staged = Path(args.stage_dir) if args.stage_dir else default_stage
        staged = validate_stage_dir(BASE, anchor, staged)
        if args.check:
            return check(root, staged)
        return write(root, staged)
    except C.OverlayError as exc:
        print(f"stage: FAIL: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
