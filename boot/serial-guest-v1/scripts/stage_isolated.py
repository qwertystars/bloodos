#!/usr/bin/env python3
"""Create a fresh isolated staging copy with the serial-guest-v1 overlay applied.

Read-only with respect to the tracked checkout: copies tracked boot/toolchain/components/
verification inputs into a scratch directory under checkout `.bloodos`, overlays the tracked
overlay files, installs the accepted artifacts and pin at the intended isolated namespace
paths, and re-verifies all hashes and preserved v3/v2/legacy-v1 pins. No build or QEMU runs.
"""
from __future__ import annotations

import argparse
import os
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from overlay_common import (  # noqa: E402
    OverlayError,
    SERIAL_V1_FILES,
    parse_manifest,
    sha_file,
    validate_scratch_path,
    verify_overlay_integrity,
)


def copy_tree_no_symlinks(src: Path, dst: Path) -> None:
    if not src.is_dir() or src.is_symlink():
        raise OverlayError(f"source tree missing or symlink: {src}")
    for p in src.rglob("*"):
        if p.is_symlink():
            raise OverlayError(f"symlink rejected in source tree: {p}")
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.exists():
        raise OverlayError(f"stage destination already exists: {dst}")
    shutil.copytree(src, dst, symlinks=False, copy_function=shutil.copy2)


def prepare_stage(root: Path, raw: str | None, replace: bool) -> Path:
    if raw is None:
        raw = str(root / ".bloodos/tmp" / f"serial-guest-v1-stage-{os.getpid()}")
    stage = validate_scratch_path(root, raw, "stage", min_depth=2)
    if stage.exists():
        if not replace:
            raise OverlayError(f"stage path already exists (use --replace for a prior stage): {stage}")
        marker = stage / ".serial-guest-v1-stage"
        if not stage.is_dir() or stage.is_symlink() or not marker.is_file():
            raise OverlayError("refusing to replace a directory without the stage marker")
        shutil.rmtree(stage)
    stage.mkdir(parents=True, exist_ok=False)
    return stage


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--root", default=None, help="checkout root containing boot/serial-guest-v1")
    ap.add_argument("--stage-dir", default=None, help="scratch stage directory under checkout .bloodos")
    ap.add_argument("--replace", action="store_true", help="replace a prior marked stage directory")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()

    here = Path(__file__).resolve().parent
    base = here.parent
    root = Path(args.root).resolve() if args.root else here.parents[2]
    base = root / "boot/serial-guest-v1"
    if not base.is_dir():
        print("FAIL overlay directory missing under root", file=sys.stderr)
        return 2

    try:
        info = verify_overlay_integrity(root, base, verbose=not args.quiet)
        stage = prepare_stage(root, args.stage_dir, args.replace)
        for rel in ("boot", "toolchain", "components/memory", "components/serial"):
            copy_tree_no_symlinks(root / rel, stage / rel)
        v3_ver = stage / "verification/boot/v3/verify_static.py"
        v3_ver.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(root / "verification/boot/v3/verify_static.py", v3_ver)
        for name in ("tmp", "cache", "toolchains"):
            d = stage / ".bloodos" / name
            d.mkdir(parents=True, exist_ok=True)
            d.chmod(0o700)

        overlay_manifest = parse_manifest(base / "provenance/overlay-files.sha256",
                                         "overlay-files manifest")
        for rel in sorted(overlay_manifest):
            dst_rel = rel[len("overlay/"):]
            src = base / rel
            dst = stage / dst_rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            if dst.is_symlink():
                raise OverlayError(f"destination symlink rejected: {dst_rel}")
            shutil.copy2(src, dst)
            if sha_file(dst) != overlay_manifest[rel]:
                raise OverlayError(f"staged overlay hash mismatch: {dst_rel}")
        (stage / "boot/test.sh").chmod(0o755)

        out_dir = stage / "boot/out/serial-guest-v1"
        out_dir.mkdir(parents=True, exist_ok=True)
        for name, mode in (("boot-image.elf", 0o644), ("kernel-payload.elf", 0o755),
                           ("SHA256SUMS", 0o644)):
            src = base / "artifacts" / name
            dst = out_dir / name
            if dst.exists() or dst.is_symlink():
                raise OverlayError(f"stage artifact destination exists/symlink: {name}")
            shutil.copy2(src, dst)
            dst.chmod(mode)
            if sha_file(dst) != SERIAL_V1_FILES.get(name, sha_file(src)):
                raise OverlayError(f"staged artifact hash mismatch: {name}")
        pin_dst = stage / "boot/expected-sha256sums.serial-guest-v1"
        shutil.copy2(base / "expected-sha256sums.serial-guest-v1", pin_dst)
        pin_dst.chmod(0o644)
        if pin_dst.read_bytes() != (base / "expected-sha256sums.serial-guest-v1").read_bytes():
            raise OverlayError("staged pin bytes differ")
        if sha_file(pin_dst) != info["pin_sha256"]:
            raise OverlayError("staged pin hash differs")

        # Re-run the full integrity checker against the staged tree itself.
        verify_overlay_integrity(stage, stage / "boot/serial-guest-v1", verbose=False)

        # Explicit intent checks on the staged paths used by patched boot/test.sh.
        if (stage / "boot/kernel/serial.blood").read_bytes() != (
            stage / "components/serial/serial.blood"
        ).read_bytes():
            raise OverlayError("staged boot/kernel/serial.blood is not the published driver")
        if (stage / "boot/test.sh").read_bytes() != (base / "overlay/boot/test.sh").read_bytes():
            raise OverlayError("staged boot/test.sh differs from overlay publication script")
        if not (stage / "boot/tests/hardening/check_serial_v1_artifact.py").is_file():
            raise OverlayError("staged namespace checker missing")
        if (stage / "boot/expected-sha256sums.v3").read_bytes() != (
            root / "boot/expected-sha256sums.v3"
        ).read_bytes():
            raise OverlayError("staged preserved v3 pin differs")
        if (stage / "boot/out/v3/SHA256SUMS").read_bytes() != (
            root / "boot/out/v3/SHA256SUMS"
        ).read_bytes():
            raise OverlayError("staged preserved v3 manifest differs")

        marker = stage / ".serial-guest-v1-stage"
        marker.write_text("serial-guest-v1 isolated stage\n", encoding="utf-8")
        if not args.quiet:
            print("PASS isolated stage copied, overlaid, artifacts/pin installed, v3/v2 preserved")
            print(f"STAGED {stage}")
        else:
            print(f"STAGED {stage}")
        return 0
    except OverlayError as exc:
        print(f"FAIL {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
