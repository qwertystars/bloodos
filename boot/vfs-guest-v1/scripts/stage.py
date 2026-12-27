#!/usr/bin/env python3
"""Clean byte-identical staging for the standalone opt-in vfs-guest-v1 overlay.

Stages only tracked overlay sources/fixtures/scripts plus published owner files
(`components/vfs/*`, `toolchain/boot_emit/*`) into an allowed staging directory
either this overlay's `staging/` tree or checkout `.bloodos/work/vfs-guest-v1/`
scratch. Verifies preserved v3/v2 pins, overlay host-mirror byte parity with published
owners, exact staged tree, and writes a deterministic MANIFEST.sha256 with owner/parity
provenance. No compiler, build, QEMU, Git, or external scratch is used.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import sys
from pathlib import Path

sys.dont_write_bytecode = True
SCRIPT = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT))
import overlay_common as C  # noqa: E402

BASE = SCRIPT.parent
ROOT = C.find_checkout_root(BASE)
SCRATCH = ROOT / C.SCRATCH_REL
MANIFEST = "MANIFEST.sha256"

OVERLAY_FILES = (
    "source/vfs.blood",
    "source/guest/main.blood",
    "source/guest/package.blood",
    "source/guest/vfs.blood",
    "source/host/vfs_tests.blood",
    "source/host/package.blood",
    "source/host/blood-lint.json",
    "source/published-vfs.sha256",
    "source/v3-pins.sha256",
    "fixtures/layout.json",
    "fixtures/workspace-cases.json",
    "fixtures/failure-paths.json",
    "fixtures/MANIFEST.sha256",
    "patches/vfs-inplace.patch",
    "scripts/check_disassembly.py",
    "scripts/check_evidence.py",
    "scripts/check_warm_cache.py",
    "scripts/gen_fixtures.py",
    "scripts/geometry.py",
    "scripts/inspect_generated.py",
    "scripts/overlay_common.py",
    "scripts/run_gated.sh",
)

OWNER_FILES = {
    "source/host/demo.blood": "components/vfs/demo.blood",
    "host/demo.blood": "components/vfs/demo.blood",
    "emit/main.blood": "toolchain/boot_emit/main.blood",
    "emit/package.blood": "toolchain/boot_emit/package.blood",
}

# Copies derived from overlay files (with published parity where applicable).
COPIES = {
    "host/vfs.blood": ("source/vfs.blood", None),
    "host/vfs_tests.blood": ("source/host/vfs_tests.blood", "components/vfs/vfs_tests.blood"),
    "host/package.blood": ("source/host/package.blood", "components/vfs/package.blood"),
    "host/blood-lint.json": ("source/host/blood-lint.json", "components/vfs/blood-lint.json"),
    "guest/vfs.blood": ("source/guest/vfs.blood", None),
    "guest/main.blood": ("source/guest/main.blood", None),
    "guest/package.blood": ("source/guest/package.blood", None),
}


def resolve_stage_dir(raw: str) -> Path:
    p = Path(raw)
    if not p.is_absolute():
        p = ROOT / p
    # Walk existing ancestors to reject symlinks or traversal escaping.
    text = os.path.normpath(str(p))
    if text != str(p):
        raise C.OverlayError("stage-dir must be canonical")
    allowed_overlay = BASE / "staging"
    try:
        real = Path(os.path.realpath(text))
    except OSError as exc:
        raise C.OverlayError("cannot resolve stage-dir") from exc
    if real != Path(text):
        # Destination may not exist yet; validate existing ancestor symlinks manually.
        cur = Path(text).parent
        while not cur.exists() and cur != cur.parent:
            cur = cur.parent
        if cur.is_symlink() or cur.resolve() != cur:
            raise C.OverlayError("stage-dir traverses a symlink")
    dest = Path(text)
    if dest == allowed_overlay:
        return dest
    if dest != SCRATCH and SCRATCH in dest.parents:
        return dest
    raise C.OverlayError(
        f"stage-dir must be exact overlay staging/ or a subdirectory below "
        f"checkout {C.SCRATCH_REL} scratch")


def expected_files() -> dict[str, tuple[str, str]]:
    """Map staged rel -> (sha256, provenance line suffix)."""
    C.verify_preserved_pins(ROOT)
    C.verify_host_parity(ROOT, BASE)
    out: dict[str, tuple[str, str]] = {}

    def add_bytes(rel: str, data: bytes, provenance: str) -> None:
        out[rel] = (hashlib.sha256(data).hexdigest(), provenance)

    for rel in OVERLAY_FILES:
        p = BASE / rel
        if p.is_symlink() or not p.is_file():
            raise C.OverlayError(f"missing overlay staged input: {rel}")
        prov = f"overlay:{rel}"
        if rel in C.HOST_OWNER_PARITY:
            owner = C.HOST_OWNER_PARITY[rel]
            if p.read_bytes() != (ROOT / owner).read_bytes():
                raise C.OverlayError(f"host mirror parity failed: {rel} != {owner}")
            prov += f" parity={owner}"
        add_bytes(rel, p.read_bytes(), prov)
    for rel, (src_rel, parity) in COPIES.items():
        data = (BASE / src_rel).read_bytes()
        prov = f"overlay:{src_rel}"
        if parity:
            if data != (ROOT / parity).read_bytes():
                raise C.OverlayError(f"staged parity failed: {rel} != {parity}")
            prov += f" parity={parity}"
        add_bytes(rel, data, prov)
    for rel, owner in OWNER_FILES.items():
        p = ROOT / owner
        if p.is_symlink() or not p.is_file():
            raise C.OverlayError(f"missing published owner for staging: {owner}")
        add_bytes(rel, p.read_bytes(), f"owner={owner}")
    return out


def manifest_text(files: dict[str, tuple[str, str]]) -> str:
    lines = [
        f"{digest}  {rel}  {prov}"
        for rel, (digest, prov) in sorted(files.items())
    ]
    return "\n".join(lines) + "\n"


def build_stage(dest: Path, files: dict[str, tuple[str, str]]) -> None:
    if dest.is_symlink():
        raise C.OverlayError("stage-dir itself is a symlink")
    if dest.exists():
        if not dest.is_dir():
            raise C.OverlayError("stage-dir exists and is not a directory")
        shutil.rmtree(dest)
    dest.mkdir(parents=True, exist_ok=False)
    for rel in sorted(files):
        dst = dest / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        # Re-derive bytes from the exact source mapping.
        if rel in OVERLAY_FILES:
            data = (BASE / rel).read_bytes()
        elif rel in COPIES:
            data = (BASE / COPIES[rel][0]).read_bytes()
        elif rel in OWNER_FILES:
            data = (ROOT / OWNER_FILES[rel]).read_bytes()
        else:
            raise C.OverlayError(f"unknown staged file {rel}")
        dst.write_bytes(data)
    (dest / MANIFEST).write_text(manifest_text(files), encoding="utf-8")


def check_stage(dest: Path, files: dict[str, tuple[str, str]]) -> None:
    if dest.is_symlink() or not dest.is_dir():
        raise C.OverlayError("missing/symlink stage directory")
    if not (dest / MANIFEST).is_file() or (dest / MANIFEST).is_symlink():
        raise C.OverlayError("staged manifest missing/symlink")
    expected_text = manifest_text(files)
    if (dest / MANIFEST).read_text(encoding="utf-8") != expected_text:
        raise C.OverlayError("staged manifest drift")
    expected_names = set(files) | {MANIFEST}
    actual_names = set()
    for p in dest.rglob("*"):
        rel = p.relative_to(dest).as_posix()
        if p.is_symlink():
            raise C.OverlayError(f"symlink in staged tree: {rel}")
        if p.is_file():
            actual_names.add(rel)
        elif not p.is_dir():
            raise C.OverlayError(f"non-regular entry in staged tree: {rel}")
    if actual_names != expected_names:
        raise C.OverlayError(
            f"staged tree mismatch: extra={sorted(actual_names - expected_names)[:5]} "
            f"missing={sorted(expected_names - actual_names)[:5]}")
    for rel, (digest, _prov) in files.items():
        data = (dest / rel).read_bytes()
        if hashlib.sha256(data).hexdigest() != digest:
            raise C.OverlayError(f"staged file hash mismatch: {rel}")
        if rel in OVERLAY_FILES and data != (BASE / rel).read_bytes():
            raise C.OverlayError(f"staged source parity mismatch: {rel}")
        if rel in COPIES:
            src_rel, parity = COPIES[rel]
            if data != (BASE / src_rel).read_bytes():
                raise C.OverlayError(f"staged source parity mismatch: {rel}")
            if parity and data != (ROOT / parity).read_bytes():
                raise C.OverlayError(f"staged published parity mismatch: {rel}")
        if rel in OWNER_FILES and data != (ROOT / OWNER_FILES[rel]).read_bytes():
            raise C.OverlayError(f"staged owner parity mismatch: {rel}")
    # No empty/extra directories unexpected in exact tree.
    expected_dirs = {MANIFEST}
    for rel in expected_names:
        parts = Path(rel).parts
        for i in range(1, len(parts)):
            expected_dirs.add("/".join(parts[:i]))
    for p in dest.rglob("*"):
        rel = p.relative_to(dest).as_posix()
        if p.is_dir() and rel not in expected_dirs:
            raise C.OverlayError(f"extra staged directory: {rel}")


def main(argv) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--stage-dir", default=str(BASE / "staging"))
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv[1:])
    try:
        dest = resolve_stage_dir(args.stage_dir)
        files = expected_files()
        rel_dest = dest.relative_to(ROOT).as_posix() if dest.is_relative_to(ROOT) else "staging"
        if args.check:
            check_stage(dest, files)
            print(f"stage: CHECK PASS files={len(files)} dest={rel_dest}")
            return 0
        build_stage(dest, files)
        check_stage(dest, files)
        print(f"stage: PASS files={len(files)} dest={rel_dest}")
        return 0
    except C.OverlayError as exc:
        print(f"stage: FAIL: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
