#!/usr/bin/env python3
"""Deterministically regenerate patch series 00-03 and combined 00-03-integrated.

Reads the clean published baseline from the source root and the pinned overlay,
reconstructs the pre-03 decoder/scanner state by reverse-applying frozen patch 03
(the semantic split boundary), and emits GNU unified diffs for the four-series
patches plus the combined patch. Writes only inside the package patches/ directory;
all temporary trees stay in validated checkout scratch and are removed on exit.
"""
from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE / "scripts"))
import package_lib as pl

OVERLAY = HERE / "overlay"
PATCHES = HERE / "patches"
TARGETS = [
    "toolchain/boot_emit/main.blood",
    "toolchain/boot_emit/x86.blood",
    "toolchain/boot_emit/x86_decode_tests.blood",
    "boot/test.sh",
    "evaluation/bloodos_eval/blood_smoke.py",
    "evaluation/bloodos_eval/x86_code_purity.py",
]
SPLIT_03 = "03-got-legacy-prefix-guard.patch"
SERIES = [
    (
        "00-toolchain-boot-emit-decode.patch",
        ["toolchain/boot_emit/main.blood", "toolchain/boot_emit/x86.blood", "toolchain/boot_emit/x86_decode_tests.blood"],
        "base",
        "pre",
    ),
    ("01-boot-test-payload-purity.patch", ["boot/test.sh"], "base", "pre"),
    (
        "02-evaluation-code-purity.patch",
        ["evaluation/bloodos_eval/blood_smoke.py", "evaluation/bloodos_eval/x86_code_purity.py"],
        "base",
        "pre",
    ),
    (
        SPLIT_03,
        [
            "toolchain/boot_emit/x86.blood",
            "toolchain/boot_emit/x86_decode_tests.blood",
            "evaluation/bloodos_eval/x86_code_purity.py",
        ],
        "pre",
        "final",
    ),
    ("00-03-integrated.patch", TARGETS, "base", "final"),
]


def unified(old: Path | None, new: Path, rel: str) -> str:
    if not new.is_file() or new.is_symlink():
        raise RuntimeError(f"missing/symlinked overlay target {rel}")
    if old is not None and old.is_file():
        old_label = f"a/{rel}"
        old_path = str(old)
        if old.read_bytes() == new.read_bytes():
            return ""
    else:
        old_label = "/dev/null"
        old_path = "/dev/null"
    proc = subprocess.run(
        ["diff", "-u", "--label", old_label, "--label", f"b/{rel}", old_path, str(new)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    if proc.returncode not in (0, 1):
        raise RuntimeError(f"diff failed for {rel}: rc={proc.returncode}: {proc.stderr.strip()}")
    return proc.stdout


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=None, help="clean published source root")
    args = ap.parse_args()
    root = Path(args.root).resolve() if args.root else pl.find_checkout(HERE)
    scratch = pl.fresh_scratch("make-patches")
    try:
        trees = {name: scratch / name for name in ("base", "pre", "final")}
        for tree in trees.values():
            tree.mkdir()
        for rel in TARGETS:
            src = root / rel
            if src.is_symlink():
                raise RuntimeError(f"symlinked baseline target: {rel}")
            if src.is_file():
                old = trees["base"] / rel
                old.parent.mkdir(parents=True, exist_ok=True)
                old.write_bytes(src.read_bytes())
            ov = OVERLAY / rel
            if not ov.is_file() or ov.is_symlink():
                raise RuntimeError(f"missing/symlinked overlay target: {rel}")
            for label in ("pre", "final"):
                dst = trees[label] / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes(ov.read_bytes())

        split = PATCHES / SPLIT_03
        if not split.is_file() or split.is_symlink():
            raise RuntimeError(f"missing/symlinked split-boundary patch {SPLIT_03}")
        proc = subprocess.run(
            ["patch", "-R", "-p1", "--batch", "--forward", "-i", str(split)],
            cwd=trees["pre"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"reverse-apply split patch failed: {proc.stdout.strip()}")

        outputs = {}
        for name, rels, old_label, new_label in SERIES:
            chunks = []
            for rel in rels:
                old = trees[old_label] / rel
                new = trees[new_label] / rel
                if old_label == "base" and not old.exists():
                    old = None
                chunks.append(unified(old, new, rel))
            outputs[name] = "".join(chunks)
        for name, text in outputs.items():
            (PATCHES / name).write_text(text)
            print(f"wrote patches/{name} bytes={len(text)}")
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
