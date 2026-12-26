#!/usr/bin/env python3
"""Reproducible byte-identical staging for the vm-guest-v1 guest overlay.

Copies the published owning-lane Blood sources beside the tracked guest entry in
checkout-local `.bloodos/work/team-vm-evidence-fix/<stage>/`, verifies every staged
file matches its owner byte-for-byte, writes a deterministic SHA-256 manifest, and
verifies the staged tree has exactly the expected files (no hidden/private siblings
or symlinks). No compiler, QEMU, build, Git operation, network, or external scratch.
"""

from __future__ import annotations

import argparse
import shutil
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from overlay_paths import (  # noqa: E402
    EMITTER_FILES,
    GUEST_FILES,
    OVERLAY_REL,
    PUBLISHED,
    SCRATCH_REL,
    base_from_script,
    resolve_contained_scratch_dir,
    sha256_file,
)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--stage-dir", default="stage")
    parser.add_argument("--clean", action="store_true")
    args = parser.parse_args()

    script = Path(__file__).resolve()
    base = base_from_script(script)
    repo = next(
        (cand for cand in (base, *base.parents)
         if all((cand / rel).is_file() for rel, _ in PUBLISHED)
         and all((cand / rel).is_file() for rel, _ in EMITTER_FILES)
         and (cand / "boot/expected-sha256sums.v3").is_file()),
        None,
    )
    if repo is None:
        raise SystemExit(f"stage: cannot locate checkout root from {base}")
    if base != repo / OVERLAY_REL:
        raise SystemExit(f"stage: unexpected overlay location {base}")
    stage = resolve_contained_scratch_dir(repo, args.stage_dir)
    root = repo / SCRATCH_REL

    if stage.exists():
        if stage.is_symlink():
            raise SystemExit(f"stage: refusing symlink stage dir {stage}")
        if not stage.is_dir():
            raise SystemExit(f"stage: refusing to remove non-directory stage path {stage}")
        shutil.rmtree(stage)
    if args.clean:
        print(f"staging_clean=PASS dir={stage.relative_to(root).as_posix()}")
        print("stage_absent=true")
        return 0

    guest_dir = base / "source" / "guest"
    if guest_dir.is_symlink() or not guest_dir.is_dir():
        raise SystemExit("stage: missing/private guest source directory")
    entries = sorted(p.name for p in guest_dir.iterdir())
    if entries != sorted(GUEST_FILES):
        raise SystemExit(
            f"stage: guest directory must contain exactly the tracked guest files "
            f"(no hidden/private siblings): {entries}")
    for name in GUEST_FILES:
        p = guest_dir / name
        if p.is_symlink() or not p.is_file():
            raise SystemExit(f"stage: guest source must be a regular non-symlink file: {name}")

    pkg = stage / "pkg"
    emit = stage / "emit"
    pkg.mkdir(parents=True)
    emit.mkdir(parents=True)
    manifest: list[str] = []

    def copy_verified(owner: Path, owner_rel: str, dest: Path, label: str) -> None:
        if owner.is_symlink() or not owner.is_file():
            raise SystemExit(f"stage: missing/symlink owner source {owner_rel}")
        data = owner.read_bytes()
        if dest.exists() and dest.is_symlink():
            raise SystemExit(f"stage: refusing symlink destination {dest}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        if dest.read_bytes() != data:
            raise SystemExit(f"stage: byte mismatch after staging {owner_rel}")
        digest = sha256_file(dest)
        rel = dest.relative_to(stage).as_posix()
        manifest.append(f"{digest}  {rel}  owner={owner_rel}")
        print(f"staged {label} sha256={digest} owner={owner_rel}")

    for owner_rel, name in PUBLISHED:
        copy_verified(repo / owner_rel, owner_rel, pkg / name, f"published:{name}")
    for name in GUEST_FILES:
        overlay_rel = f"{OVERLAY_REL.as_posix()}/source/guest/{name}"
        copy_verified(guest_dir / name, overlay_rel, pkg / name, f"guest:{name}")
    for owner_rel, name in EMITTER_FILES:
        copy_verified(repo / owner_rel, owner_rel, emit / name, f"v3-emitter:{name}")

    expected_files = (
        {f"pkg/{name}" for _, name in PUBLISHED}
        | {f"pkg/{name}" for name in GUEST_FILES}
        | {f"emit/{name}" for _, name in EMITTER_FILES}
    )
    for owner_rel, name in PUBLISHED:
        if (pkg / name).read_bytes() != (repo / owner_rel).read_bytes():
            raise SystemExit(f"stage: staged owner mismatch {owner_rel}")
    for name in GUEST_FILES:
        if (pkg / name).read_bytes() != (guest_dir / name).read_bytes():
            raise SystemExit(f"stage: guest staging mismatch {name}")
    for owner_rel, name in EMITTER_FILES:
        if (emit / name).read_bytes() != (repo / owner_rel).read_bytes():
            raise SystemExit(f"stage: emitter staging mismatch {owner_rel}")

    manifest_path = stage / "MANIFEST.sha256"
    manifest_path.write_text("\n".join(manifest) + "\n", encoding="utf-8")
    actual_entries = sorted(p.relative_to(stage).as_posix() for p in stage.rglob("*") if p.is_file())
    if actual_entries != sorted(expected_files | {"MANIFEST.sha256"}):
        raise SystemExit(f"stage: unexpected staged tree entries: {actual_entries}")
    for p in stage.rglob("*"):
        if p.is_symlink():
            raise SystemExit(f"stage: symlink leaked into staged tree: {p}")
    for line in manifest_path.read_text(encoding="utf-8").splitlines():
        digest, rel, owner = line.split("  ", 2)
        staged = stage / rel
        if sha256_file(staged) != digest or not owner.startswith("owner="):
            raise SystemExit(f"stage: manifest verification failed for {rel}")
    if len(manifest) != 11:
        raise SystemExit(f"stage: expected 11 manifest entries, got {len(manifest)}")
    print(f"manifest={manifest_path.relative_to(root).as_posix()} entries={len(manifest)}")
    print("staging_result=PASS")
    print("scope=byte-identical source staging only; no compiler/build/QEMU/Git/external scratch")
    return 0


if __name__ == "__main__":
    sys.exit(main())
