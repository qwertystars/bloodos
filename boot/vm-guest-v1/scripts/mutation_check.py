#!/usr/bin/env python3
"""Mutation-rejection checks for the integrated vm-guest-v1 overlay.

Copies the overlay into checkout-local `.bloodos/work/team-vm-evidence-fix/`
scratch, mutates one guest poststate assertion or model rule at a time, and
requires the overlay's static review / reference model to reject each mutation.
Also checks staging rejects out-of-lane destinations. No compiler, build, QEMU,
scope, Git write, network, or external scratch is used.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True
SCRIPT = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT))
from overlay_paths import (  # noqa: E402
    base_from_script,
    ensure_scratch_root,
    find_repo_root,
    resolve_contained_scratch_dir,
)

REAL_BASE = base_from_script(Path(__file__).resolve())
REPO = find_repo_root(REAL_BASE)


def run(argv: list[str], cwd: Path | None = None):
    return subprocess.run(argv, cwd=str(cwd) if cwd else None, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)


def main() -> int:
    failures: list[str] = []
    root = ensure_scratch_root(REPO)
    scratch = resolve_contained_scratch_dir(REPO, "mutation-root")
    if scratch.exists():
        shutil.rmtree(scratch)
    copy_base = scratch / "boot" / "vm-guest-v1"
    copy_base.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(REAL_BASE, copy_base, symlinks=False)

    guest = copy_base / "source" / "guest" / "vm_guest.blood"
    model = copy_base / "scripts" / "reference_model_test.py"
    static = copy_base / "scripts" / "static_review.py"
    prov = copy_base / "PROVENANCE.json"
    stage = REAL_BASE / "scripts" / "stage.py"
    try:
        originals = {guest: guest.read_bytes(), model: model.read_bytes(),
                     prov: prov.read_bytes()}

        def mutate(path: Path, old: str, new: str) -> bool:
            text = originals[path].decode("utf-8")
            if old not in text:
                failures.append(f"mutation target missing in {path.name}: {old}")
                return False
            path.write_text(text.replace(old, new), encoding="utf-8")
            return True

        def restore() -> None:
            for path, data in originals.items():
                path.write_bytes(data)

        def refresh_guest_provenance() -> None:
            data = json.loads(originals[prov].decode("utf-8"))
            data["overlay_files"]["source/guest/vm_guest.blood"] = \
                hashlib.sha256(guest.read_bytes()).hexdigest()
            prov.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")

        guest_mutations = [
            ("rollback word poststate", "state_w[0] == corrupted_w0 && state_w[1] == corrupted_w1",
             "state_w[0] == corrupted_w0"),
            ("sentinel poststate call", "need_page_sentinel(bad_dyn_pages[0], 14u8)?",
             "need(bad_dyn_pages[0].vaddr == 0u64, 14u8)?"),
            ("ET_DYN bias poststate", "dyn_pages[0].vaddr == 0x301000u64",
             "dyn_pages[0].vaddr == 0x0u64"),
            ("zero-fill prefix accounting", "u_pages[0].zero_prefix == 0x123u64",
             "u_pages[0].zero_prefix == 0u64"),
            ("guard exact-16 boundary", "g16_guards[0].start == 0x3f8000u64",
             "g16_guards[0].start == 0x0u64"),
            ("permission/zero-fill poststate", "rw_pages[1].zero_suffix == 0xf00u64",
             "rw_pages[1].zero_suffix == 0u64"),
            ("overflow fixture call", "forged_span_plan(), forged_span_placement(), 0x100u64, window",
             "dyn_plan, dyn_placed, 0x100u64, window"),
        ]
        for label, old, new in guest_mutations:
            restore()
            if not mutate(guest, old, new):
                continue
            refresh_guest_provenance()
            proc = run([sys.executable, "-B", str(static)], cwd=REPO)
            out = proc.stdout.decode("utf-8", "replace")
            ok = proc.returncode != 0 and "checks=FAIL" in out
            print(f"mutation guest {label}: rejected={ok} rc={proc.returncode}")
            if not ok:
                failures.append(f"guest mutation not rejected: {label}")

        model_mutations = [
            ("Dyn map_end validation", 'or placement["map_end"] != placement["bias"] + plan["span_end"]',
             "or False"),
            ("Dyn entry validation", 'expected_entry = placement["bias"] + plan["entry"] if plan["has_entry"] else 0',
             'expected_entry = placement["entry"]'),
        ]
        for label, old, new in model_mutations:
            restore()
            if not mutate(model, old, new):
                continue
            proc = run([sys.executable, "-B", str(model)], cwd=scratch)
            out = proc.stdout.decode("utf-8", "replace")
            ok = proc.returncode != 0 and "FAIL" in out
            print(f"mutation model {label}: rejected={ok} rc={proc.returncode}")
            if not ok:
                failures.append(f"model mutation not rejected: {label}")

        restore()
        for bad in ("../escape", "private/stage", "/tmp/vm-guest-stage"):
            proc = run([sys.executable, "-B", str(stage), "--stage-dir", bad], cwd=REAL_BASE)
            out = proc.stdout.decode("utf-8", "replace")
            ok = proc.returncode != 0
            print(f"mutation staging path {bad}: rejected={ok} rc={proc.returncode}")
            if not ok:
                failures.append(f"staging escape path not rejected: {bad}")
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    if failures:
        for msg in failures:
            print(f"FAIL {msg}")
        print("mutation_check=FAIL")
        return 1
    print("mutation_check=PASS guest_mutations=7 model_mutations=2 staging_escapes=3")
    print("scope=lightweight mutation rejection only; no Blood compiler/build/QEMU/scope/Git")
    return 0


if __name__ == "__main__":
    sys.exit(main())
