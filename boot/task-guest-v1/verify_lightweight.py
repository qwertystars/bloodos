#!/usr/bin/env python3
"""Run lightweight clean-staging, parity, tamper, and provenance checks.

Writes evidence/lightweight.txt and evidence/experiment.json (the latter from
experiment.py). Scratch stays under checkout `.bloodos/work/team-task-integration`
and is removed. No compiler/emitter build, QEMU, heavy gate, network, or
sibling-lane access.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BASE = "boot/task-guest-v1"
SCRATCH_REL = ".bloodos/work/team-task-integration"


def main():
    root = ROOT.resolve()
    lane = HERE.resolve()
    if lane != root / BASE:
        print(f"verify_lightweight: FAIL: lane must be {BASE} under checkout root",
              file=sys.stderr)
        return 1
    scratch = root / SCRATCH_REL
    if scratch.is_symlink() or any(
            p.is_symlink() for p in (root / ".bloodos", root / ".bloodos/work")):
        print("verify_lightweight: FAIL: symlinked scratch path refused", file=sys.stderr)
        return 1
    tmp = scratch / "tmp"
    cache = scratch / "cache"
    shutil.rmtree(scratch, ignore_errors=True)
    tmp.mkdir(parents=True, exist_ok=True)
    cache.mkdir(parents=True, exist_ok=True)
    evidence = lane / "evidence"
    evidence.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env.update({
        "TMPDIR": str(tmp), "TMP": str(tmp), "TEMP": str(tmp),
        "XDG_CACHE_HOME": str(cache),
        "PYTHONDONTWRITEBYTECODE": "1",
    })
    env.pop("BLOOD_CACHE_DIR", None)
    env.pop("BLOOD_PKG_CACHE", None)

    steps = [
        ("pins-check", ["python3", "-B", f"{BASE}/make_pins.py", "--check"]),
        ("clean-stage", ["python3", "-B", f"{BASE}/stage.py"]),
        ("stage-verify", ["python3", "-B", f"{BASE}/stage.py", "--verify-only"]),
        ("experiment", ["python3", "-B", f"{BASE}/experiment.py"]),
        ("mutation-and-provenance-tests", [
            "python3", "-B", "-m", "unittest", "discover", "-s", f"{BASE}/tests", "-v"]),
    ]
    transcript = [
        "# boot/task-guest-v1 lightweight verification",
        "# portable opt-in host-static scheduler/IPC overlay; no build/QEMU/heavy scope/Git writes",
        "",
    ]
    failed = False
    try:
        for label, cmd in steps:
            proc = subprocess.run(cmd, cwd=root, env=env, text=True,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            out = proc.stdout.replace(str(root), "<checkout>")
            transcript.extend([
                f"== {label} ==",
                "$ " + " ".join(cmd),
                f"exit={proc.returncode}",
                out.rstrip("\n"),
                "",
            ])
            if proc.returncode != 0:
                failed = True
                break
        exp_path = evidence / "experiment.json"
        if not failed and exp_path.is_file():
            result = json.loads(exp_path.read_text())
            summary = {
                "schema": 1,
                "type": "task_guest_v1_lightweight_summary",
                "status": result.get("status"),
                "scope": result.get("scope"),
                "pins_sha256": result.get("inputs", {}).get("pins_sha256"),
                "stage_manifest_sha256": result.get("inputs", {}).get("stage_manifest_sha256"),
                "strict_sources": result.get("inputs", {}).get("strict_sources"),
                "parity": result.get("parity"),
                "semantic_model": result.get("semantic_model"),
                "qemu_observable_evidence": result.get("qemu_observable_evidence"),
                "recorded_overlay_canary_evidence":
                    result.get("recorded_overlay_canary_evidence"),
                "static_stack": result.get("static_stack"),
                "separation": result.get("separation"),
                "nonclaims": result.get("nonclaims"),
            }
            transcript.extend([
                "== direct summary ==",
                json.dumps(summary, indent=2, sort_keys=True),
                f"experiment_sha256={hashlib.sha256(exp_path.read_bytes()).hexdigest()}",
                "",
            ])
        else:
            if not failed:
                failed = True
                transcript.append("experiment.json missing after experiment step")
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
        for p in (lane / "__pycache__", lane / "tools/__pycache__", lane / "tests/__pycache__"):
            shutil.rmtree(p, ignore_errors=True)
    (evidence / "lightweight.txt").write_text("\n".join(transcript).rstrip("\n") + "\n")
    if failed:
        print((evidence / "lightweight.txt").read_text(), file=sys.stderr)
        return 1
    print("verify_lightweight: PASS evidence/lightweight.txt")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
