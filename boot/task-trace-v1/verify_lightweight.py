#!/usr/bin/env python3
"""Run lightweight clean-staging, provenance, reservation, capture-sequencing,
reproduced-evidence, and negative-fixture checks for boot/task-trace-v1.

Writes evidence/lightweight.txt. Scratch stays under checkout
`.bloodos/work/team-trace-integration/` and temporary files are removed. No
compiler/emitter build, Blood VM execution, QEMU, GDB, heavy gate, network,
external scratch, sibling-lane reads, or Git writes occur.
"""
from __future__ import annotations

import ast
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "tools"))
import trace_paths  # noqa: E402

ROOT = trace_paths.find_root(HERE)
BASE = trace_paths.LANE_REL
SCRATCH_REL = trace_paths.SCRATCH_REL


def sha_file(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main() -> int:
    root = ROOT.resolve()
    lane = HERE.resolve()
    BASE_PATH = root / BASE
    if lane != BASE_PATH:
        print(f"verify_lightweight: FAIL: lane must be {BASE} under checkout root",
              file=sys.stderr)
        return 1
    try:
        scratch = trace_paths.validate_scratch_root(root)
    except ValueError as exc:
        print(f"verify_lightweight: FAIL: {exc}", file=sys.stderr)
        return 1
    tmp = scratch / "tmp"
    cache = scratch / "cache"
    for sub in (tmp, cache):
        if sub.is_symlink():
            print(f"verify_lightweight: FAIL: symlinked scratch subpath refused: {sub.name}",
                  file=sys.stderr)
            return 1
        if sub.exists() and not sub.is_dir():
            print(f"verify_lightweight: FAIL: scratch subpath not a directory: {sub.name}",
                  file=sys.stderr)
            return 1
    shutil.rmtree(tmp, ignore_errors=True)
    shutil.rmtree(cache, ignore_errors=True)
    tmp.mkdir(parents=True, exist_ok=True, mode=0o700)
    cache.mkdir(parents=True, exist_ok=True, mode=0o700)
    if tmp.is_symlink() or cache.is_symlink() or tmp.resolve() != tmp or cache.resolve() != cache:
        print("verify_lightweight: FAIL: scratch subpath redirect refused", file=sys.stderr)
        return 1
    evidence = lane / "evidence"
    if evidence.is_symlink():
        print("verify_lightweight: FAIL: symlinked evidence directory refused", file=sys.stderr)
        return 1
    evidence.mkdir(parents=True, exist_ok=True)
    try:
        out_path = trace_paths.ensure_owned_output(
            evidence / "lightweight.txt", root, lane)
    except ValueError as exc:
        print(f"verify_lightweight: FAIL: {exc}", file=sys.stderr)
        return 1
    env = dict(os.environ)
    env.update({
        "TMPDIR": str(tmp), "TMP": str(tmp), "TEMP": str(tmp),
        "XDG_CACHE_HOME": str(cache),
        "PYTHONDONTWRITEBYTECODE": "1",
    })
    env.pop("BLOOD_CACHE_DIR", None)
    env.pop("BLOOD_PKG_CACHE", None)
    env.pop("BLOODOS_HEAVY_SERIAL", None)
    env.pop("BLOODOS_BUILD_JOBS", None)

    def sanitize(text: str) -> str:
        return text.replace(str(root), "<checkout>")

    transcript = [
        "# boot/task-trace-v1 lightweight verification",
        "# portable opt-in trace/reservation overlay over published task-guest-v1 and "
        "guest-decoder-v1 plus archived sanitized reproduced warm runtime evidence; "
        "no build/QEMU/GDB/heavy scope/external scratch/Git writes",
        "",
    ]
    failed = False

    def record(label: str, cmd: list[str], proc: subprocess.CompletedProcess):
        nonlocal failed
        transcript.extend([
            f"== {label} ==",
            "$ " + " ".join(cmd),
            f"exit={proc.returncode}",
            sanitize(proc.stdout).rstrip("\n"),
            "",
        ])
        if proc.returncode != 0:
            failed = True

    try:
        # Python syntax check for lane scripts (excluding generated/cache dirs).
        syntax_ok = True
        syntax_lines = []
        for p in sorted(lane.rglob("*.py")):
            rel = p.relative_to(lane)
            if any(part in ("tmp", "stage", "__pycache__") for part in rel.parts):
                continue
            try:
                ast.parse(p.read_text(encoding="utf-8"), filename=str(rel))
                syntax_lines.append(f"syntax: PASS {rel}")
            except SyntaxError as exc:
                syntax_ok = False
                syntax_lines.append(f"syntax: FAIL {rel}: {exc}")
        transcript.extend([
            "== Python syntax ==",
            "exit=0" if syntax_ok else "exit=1",
            "\n".join(syntax_lines),
            "",
        ])
        if not syntax_ok:
            failed = True

        steps = [
            ("pins-and-provenance-check",
             ["python3", "-B", f"{BASE}/make_pins.py", "--check"]),
            ("stage-build", ["python3", "-B", f"{BASE}/stage.py"]),
            ("stage-verify", ["python3", "-B", f"{BASE}/stage.py", "--verify-only"]),
            ("static-source-audit",
             ["python3", "-B", f"{BASE}/tools/source_audit.py", "--root", ".", "--pins",
              f"{BASE}/pins.json"]),
            ("reservation-allocator-and-order",
             ["python3", "-B", f"{BASE}/tools/reservation_check.py"]),
            ("preservation-and-stack-baseline",
             ["python3", "-B", f"{BASE}/tools/preserve.py", "--root", "."]),
            ("frozen-oracle",
             ["python3", "-B", f"{BASE}/tools/compare_oracle.py", "--root", ".",
              "--pins", f"{BASE}/pins.json"]),
            ("reproduced-runtime-evidence-independent-verify",
             ["python3", "-B", f"{BASE}/tools/verify_reproduced_evidence.py"]),
            ("warm-only-read-only-preflight",
             ["python3", "-B", f"{BASE}/tools/warm_preflight.py", "--root", ".",
              "--lane", BASE]),
            ("runner-syntax", ["bash", "-n", f"{BASE}/runner/gated_run.sh"]),
            ("static-mutation-and-integration-tests",
             ["python3", "-B", "-m", "unittest", "discover", "-s", f"{BASE}/tests", "-v"]),
        ]
        for label, cmd in steps:
            proc = subprocess.run(cmd, cwd=root, env=env, text=True,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            record(label, cmd, proc)
            if failed:
                break

        if not failed:
            # Direct runner refusal must exit 2 before any writes.
            runner = lane / "runner/gated_run.sh"
            probe = subprocess.run([str(runner), "probe"], cwd=root, env=env,
                                   text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            ok = (probe.returncode == 2 and "heavy_job.py preflight" in probe.stdout
                  and "heavy_job.py run --" in probe.stdout)
            transcript.extend([
                "== runner-direct-refusal ==",
                f"exit={probe.returncode}",
                sanitize(probe.stdout).rstrip("\n"),
                f"runner direct refusal: {'PASS rc=2 (no writes)' if ok else 'FAIL'}",
                "",
            ])
            if not ok:
                failed = True

        if not failed:
            artifacts = [
                "pins.json", "PROVENANCE.json", "stage/MANIFEST.sha256",
                "evidence/frozen-team-trace-public/README.md",
                "evidence/frozen-team-trace-public/STATUS.md",
                "evidence/frozen-team-trace-public/REPORT.md",
                "evidence/frozen-team-trace-public/pins.json",
                "evidence/frozen-team-trace-public/lightweight.txt",
                "evidence/runtime/README.md",
                "evidence/runtime/capture/capture.json",
                "evidence/runtime/capture/gdb.log",
                "evidence/runtime/capture/raw-exit.txt",
                "evidence/runtime/capture/trace.bin",
                "evidence/runtime/stack.json",
                "evidence/runtime/independent-verify.json",
                "overlay/guest/source/guest/main.blood",
                "overlay/guest/source/guest/trace.blood",
                "overlay/toolchain/boot_emit/main.blood",
                "overlay/trace_abi.json",
                "overlay/stack/v3-guest.json",
            ]
            lines = []
            for rel in artifacts:
                p = lane / rel
                if not p.is_file() or p.is_symlink():
                    failed = True
                    lines.append(f"MISSING {rel}")
                else:
                    lines.append(f"{sha_file(p)}  {rel}")
            transcript.extend([
                "== generated-and-frozen-hashes ==",
                f"exit={1 if failed else 0}",
                "\n".join(lines),
                "",
            ])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        shutil.rmtree(cache, ignore_errors=True)
        for p in (lane / "__pycache__", lane / "tools/__pycache__",
                  lane / "tests/__pycache__"):
            shutil.rmtree(p, ignore_errors=True)

    out = out_path
    if out.is_symlink():
        print("verify_lightweight: FAIL: symlinked evidence output refused", file=sys.stderr)
        return 1
    out.write_text("\n".join(transcript).rstrip("\n") + "\n", encoding="utf-8")
    if failed:
        print(out.read_text(encoding="utf-8"), file=sys.stderr)
        return 1
    print(f"verify_lightweight: PASS evidence/lightweight.txt "
          f"sha256={sha_file(out)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
