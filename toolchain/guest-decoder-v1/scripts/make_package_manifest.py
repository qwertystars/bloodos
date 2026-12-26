#!/usr/bin/env python3
"""Generate deterministic public-safe package pins from clean published v3 sources.

Outputs only inside this package: manifest.json, overlay.sha256,
patches/SHA256SUMS, fixtures/SHA256SUMS. No absolute host path, sibling lane,
private scratch, or Git write is used; Git metadata is read-only and optional.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
OVERLAY = HERE / "overlay"
PATCHES = HERE / "patches"
FIXTURES = HERE / "fixtures"

TARGETS = [
    "toolchain/boot_emit/main.blood",
    "toolchain/boot_emit/x86.blood",
    "toolchain/boot_emit/x86_decode_tests.blood",
    "boot/test.sh",
    "evaluation/bloodos_eval/blood_smoke.py",
    "evaluation/bloodos_eval/x86_code_purity.py",
]
SUPPORT_FILES = [
    "toolchain/boot_emit/package.blood",
    "toolchain/scripts/provision_patched_toolchain.sh",
    "toolchain/patches/blood-freestanding.patch",
]
HISTORICAL_CONTROLS = [
    "architecture/check_references.py",
    "verification/boot/v3/verify_static.py",
    "boot/hardening-fixtures/validate_fixtures.py",
    "boot/tests/hardening/make_probe_fixtures.py",
    "toolchain/patches/blood-freestanding.patch",
]
VERSIONED_PUBLISHED_FILES = [
    "boot/expected-sha256sums.v3",
    "boot/out/v3/boot-image.elf",
    "boot/out/v3/kernel-payload.elf",
    "boot/out/v3/SHA256SUMS",
    "boot/expected-sha256sums",
    "boot/out/boot-image.elf",
    "boot/out/kernel-payload.elf",
    "boot/out/SHA256SUMS",
    "boot/out/legacy-v1/boot-image.elf",
    "boot/out/legacy-v1/kernel-payload.elf",
    "boot/out/legacy-v1/SHA256SUMS",
]
FIXTURE_SETS = [
    "candidate",
    "review",
    "oracle",
    "got_prefix",
]
REAL_FIXTURES = [
    "candidate/real_guest_tasks_payload.elf",
    "real/guest-guard-payload.elf",
]


def sha_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha_path(path: Path) -> str:
    return sha_bytes(path.read_bytes())


def git_blob_sha1(data: bytes) -> str:
    return hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()


def find_root(start: Path) -> Path:
    for p in [start, *start.parents]:
        if (p / "PROJECT.md").is_file():
            return p
    raise SystemExit("make_package_manifest: cannot locate checkout root")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=None, help="clean published source root")
    args = ap.parse_args()
    root = Path(args.root).resolve() if args.root else find_root(HERE)

    existing_path = HERE / "manifest.json"
    existing = json.loads(existing_path.read_text()) if existing_path.is_file() else {}
    try:
        head = subprocess.check_output(
            ["git", "-C", str(root), "rev-parse", "HEAD"], text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
    except Exception:
        head = existing.get("base_git_head")
    if not head:
        print("make_package_manifest: cannot determine base commit", file=sys.stderr)
        return 2

    base_files = {}
    for rel in TARGETS:
        p = root / rel
        if p.is_file() and not p.is_symlink():
            data = p.read_bytes()
            base_files[rel] = {
                "exists": True,
                "git_blob_sha1": git_blob_sha1(data),
                "sha256": sha_bytes(data),
            }
        else:
            base_files[rel] = {"exists": False, "git_blob_sha1": None, "sha256": None}

    overlay_files = {}
    for rel in TARGETS:
        p = OVERLAY / rel
        if not p.is_file() or p.is_symlink():
            print(f"make_package_manifest: missing overlay file {rel}", file=sys.stderr)
            return 2
        overlay_files[rel] = {
            "sha256": sha_path(p),
            "mode": oct(p.stat().st_mode & 0o777),
        }

    support_files = {}
    for rel in SUPPORT_FILES:
        p = root / rel
        if not p.is_file() or p.is_symlink():
            print(f"make_package_manifest: missing support file {rel}", file=sys.stderr)
            return 2
        data = p.read_bytes()
        support_files[rel] = {"sha256": sha_bytes(data), "git_blob_sha1": git_blob_sha1(data)}

    historical_controls = {}
    for rel in HISTORICAL_CONTROLS:
        p = root / rel
        if not p.is_file() or p.is_symlink():
            print(f"make_package_manifest: missing historical control {rel}", file=sys.stderr)
            return 2
        data = p.read_bytes()
        historical_controls[rel] = {"sha256": sha_bytes(data), "git_blob_sha1": git_blob_sha1(data)}

    published_files = {}
    for rel in VERSIONED_PUBLISHED_FILES:
        p = root / rel
        if not p.is_file() or p.is_symlink():
            print(f"make_package_manifest: missing published file {rel}", file=sys.stderr)
            return 2
        published_files[rel] = {"sha256": sha_path(p)}

    patch_entries = []
    for patch in sorted(PATCHES.glob("*.patch")):
        patch_entries.append({"name": patch.name, "sha256": sha_path(patch)})
    (PATCHES / "SHA256SUMS").write_text(
        "".join(f"{p['sha256']}  patches/{p['name']}\n" for p in patch_entries)
    )

    fixture_sets = {}
    for name in FIXTURE_SETS:
        manifest_rel = f"fixtures/{name}/manifest.json"
        manifest_path = HERE / manifest_rel
        cases = json.loads(manifest_path.read_text())["cases"]
        fixture_sets[name] = {
            "manifest": manifest_rel,
            "manifest_sha256": sha_path(manifest_path),
            "case_count": len(cases),
            "cases_dir": f"fixtures/{name}/cases",
        }

    real_fixtures = {}
    for rel in REAL_FIXTURES:
        p = HERE / "fixtures" / rel
        if not p.is_file() or p.is_symlink():
            print(f"make_package_manifest: missing real fixture {rel}", file=sys.stderr)
            return 2
        real_fixtures[rel] = {"sha256": sha_path(p)}

    fixture_lines = []
    for p in sorted(FIXTURES.rglob("*")):
        if not p.is_file():
            continue
        if p.is_symlink():
            print(f"make_package_manifest: symlinked fixture file {p}", file=sys.stderr)
            return 2
        rel = p.relative_to(FIXTURES).as_posix()
        if rel == "SHA256SUMS":
            continue
        fixture_lines.append(f"{sha_path(p)}  fixtures/{rel}")
    (FIXTURES / "SHA256SUMS").write_text("".join(line + "\n" for line in fixture_lines))

    manifest = {
        "schema": 1,
        "package": "guest-decoder-v1",
        "package_version": "1.0.0",
        "base_git_head": head,
        "target_root_relative_paths": TARGETS,
        "base_files": base_files,
        "overlay_files": overlay_files,
        "support_files": support_files,
        "historical_controls": historical_controls,
        "published_files": published_files,
        "patches": patch_entries,
        "fixture_sets": fixture_sets,
        "real_fixtures": real_fixtures,
        "fixture_sums": {
            "path": "fixtures/SHA256SUMS",
            "sha256": sha_path(FIXTURES / "SHA256SUMS"),
            "file_count": len(fixture_lines),
        },
    }
    existing_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    (HERE / "overlay.sha256").write_text(
        "".join(
            f"{overlay_files[rel]['sha256']}  overlay/{rel}\n"
            for rel in sorted(overlay_files)
        )
    )

    counts = "+".join(str(fixture_sets[n]["case_count"]) for n in FIXTURE_SETS)
    print(
        f"manifest: head={head} targets={len(TARGETS)} patches={len(patch_entries)} "
        f"fixtures={counts} files={len(fixture_lines)}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
