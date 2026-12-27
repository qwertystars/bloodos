#!/usr/bin/env python3
"""Lightweight verification harness for the team-fd-table lane.

No Blood compiler/build/VM/native execution, QEMU, scope, external scratch,
Git write, delegation, or wait. Runs static checks, pin/stage verification,
final and preserved-baseline fixtures, deterministic oracle rerun, source
correction diff regeneration, unittest suite, and a clean-tree check; writes
`evidence/lightweight.txt`.
"""
from __future__ import annotations

import hashlib
import os
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
LANE = HERE.parent
ROOT = LANE.parents[2]
LANE_REL = LANE.relative_to(ROOT).as_posix()
EVIDENCE = LANE / "evidence"
ORACLE_EVIDENCE = EVIDENCE / "oracle.json"
FIXTURES_EVIDENCE = EVIDENCE / "fixtures.txt"
EARLIEST = EVIDENCE / "earliest_failures.txt"
DIFF_EVIDENCE = EVIDENCE / "source-correction.diff"
TRANSCRIPT = EVIDENCE / "lightweight.txt"
BASELINE_MODEL = "evidence/pre_correction/fd_model_baseline.py"
FAILURES: list[str] = []
LINES: list[str] = []


def record(ok: bool, label: str, detail: str = ""):
    line = f"{'PASS' if ok else 'FAIL'} {label}" + (f" {detail}" if detail else "")
    LINES.append(line)
    print(line)
    if not ok:
        FAILURES.append(line)


def run_step(label: str, args: list[str], cwd: Path | None = None):
    env = dict(os.environ)
    env.update({
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONHASHSEED": "0",
        "TMPDIR": str(LANE / "tmp"),
        "TMP": str(LANE / "tmp"),
        "TEMP": str(LANE / "tmp"),
    })
    env.pop("BLOOD_CACHE_DIR", None)
    env.pop("BLOOD_PKG_CACHE", None)
    proc = subprocess.run(
        [sys.executable, "-B", *args], cwd=str(cwd or ROOT), env=env,
        text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )
    record(proc.returncode == 0, label, f"rc={proc.returncode}")
    for line in proc.stdout.rstrip("\n").splitlines():
        LINES.append("  " + line)
    return proc


def main() -> int:
    (LANE / "tmp").mkdir(parents=True, exist_ok=True)
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    LINES.append("team-fd-table lightweight verification")
    LINES.append(
        "scope: host-static model/static checks only; no Blood compiler/VM/native, "
        "QEMU, scope, Git writes, external scratch, or delegation")
    LINES.append("")

    run_step("static_check", [f"{LANE_REL}/scripts/static_check.py"])
    run_step("pins_check", [f"{LANE_REL}/scripts/make_pins.py", "--check"])
    run_step("stage_verify", [f"{LANE_REL}/scripts/stage.py", "--verify-only"])

    # Preserved pre-correction earliest failures: deterministic rerun matches file.
    baseline_env = dict(os.environ)
    baseline_env.update({
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONHASHSEED": "0",
        "TMPDIR": str(LANE / "tmp"),
        "TMP": str(LANE / "tmp"),
        "TEMP": str(LANE / "tmp"),
    })
    baseline_env.pop("BLOOD_CACHE_DIR", None)
    baseline_env.pop("BLOOD_PKG_CACHE", None)
    baseline = subprocess.run(
        [sys.executable, "-B", f"{LANE_REL}/scripts/run_fixtures.py",
         "--model", f"{LANE_REL}/{BASELINE_MODEL}"],
        cwd=str(ROOT), env=baseline_env, text=True,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )
    record(baseline.returncode == 1 and "fixtures: FAIL" in baseline.stdout,
           "baseline_fixtures_expected_failure", f"rc={baseline.returncode}")
    for line in baseline.stdout.rstrip("\n").splitlines():
        LINES.append("  " + line)
    preserved = EARLIEST.read_text(encoding="utf-8") if EARLIEST.is_file() else ""
    record(baseline.stdout == preserved and bool(preserved),
           "earliest_failures_preserved",
           "matches evidence/earliest_failures.txt")

    first = run_step(
        "fixtures_run",
        [f"{LANE_REL}/scripts/run_fixtures.py", "--out", f"{LANE_REL}/evidence/fixtures.txt"],
    )
    fixtures_hash_1 = hashlib.sha256(FIXTURES_EVIDENCE.read_bytes()).hexdigest() \
        if FIXTURES_EVIDENCE.is_file() else ""
    second = run_step(
        "fixtures_rerun",
        [f"{LANE_REL}/scripts/run_fixtures.py", "--out", f"{LANE_REL}/evidence/fixtures.txt"],
    )
    fixtures_hash_2 = hashlib.sha256(FIXTURES_EVIDENCE.read_bytes()).hexdigest() \
        if FIXTURES_EVIDENCE.is_file() else ""
    record(first.stdout == second.stdout and fixtures_hash_1 == fixtures_hash_2
           and bool(fixtures_hash_2), "fixtures_deterministic",
           f"sha256={fixtures_hash_2[:12]}")

    oracle_first = run_step(
        "oracle_run", [f"{LANE_REL}/scripts/oracle.py", "--write"])
    oracle_hash_1 = hashlib.sha256(ORACLE_EVIDENCE.read_bytes()).hexdigest() \
        if ORACLE_EVIDENCE.is_file() else ""
    oracle_second = run_step("oracle_rerun", [f"{LANE_REL}/scripts/oracle.py"])
    oracle_hash_2 = hashlib.sha256(ORACLE_EVIDENCE.read_bytes()).hexdigest() \
        if ORACLE_EVIDENCE.is_file() else ""
    record(oracle_first.stdout == oracle_second.stdout
           and oracle_hash_1 == oracle_hash_2 and bool(oracle_hash_1),
           "oracle_deterministic", f"sha256={oracle_hash_1[:12]}")

    # Regenerate source-correction diff from preserved baseline -> corrected source.
    diff_env = dict(os.environ)
    diff_env.update({"PYTHONDONTWRITEBYTECODE": "1", "TMPDIR": str(LANE / "tmp")})
    diff = subprocess.run(
        ["diff", "-u",
         "--label", "evidence/pre_correction/fdtable_baseline.blood",
         "--label", "fdtable.blood",
         "evidence/pre_correction/fdtable_baseline.blood", "fdtable.blood"],
        cwd=str(LANE), env=diff_env, text=True,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )
    diff_text = diff.stdout
    DIFF_EVIDENCE.write_text(diff_text, encoding="utf-8")
    record(diff.returncode == 1 and diff_text.startswith("--- evidence/pre_correction/")
           and "\n+++ fdtable.blood\n" in diff_text and "\n+" in diff_text,
           "source_correction_diff", f"bytes={len(diff_text)}")

    run_step("unittest", ["-m", "unittest", "discover", "-s", f"{LANE_REL}/tests", "-v"])

    clutter: list[str] = []
    for path in LANE.rglob("*"):
        if path.is_dir() and path.name == "__pycache__":
            clutter.append(str(path.relative_to(LANE)))
        if path.is_file() and path.suffix in {".pyc", ".o", ".so", ".a"}:
            clutter.append(str(path.relative_to(LANE)))
    tmp = LANE / "tmp"
    if tmp.exists() and any(tmp.iterdir()):
        clutter.extend(f"tmp/{p.name}" for p in tmp.iterdir())
    record(not clutter, "clean_tree",
           f"clutter={clutter}" if clutter else "no_pycache_binaries_or_tmp_files")

    LINES.append("")
    LINES.append(f"team-fd-table lightweight verification: {'PASS' if not FAILURES else 'FAIL'}")
    if FAILURES:
        LINES.append("failures:")
        for failure in FAILURES:
            LINES.append("  " + failure)
    TRANSCRIPT.write_text("\n".join(LINES) + "\n", encoding="utf-8")
    return 0 if not FAILURES else 1


if __name__ == "__main__":
    raise SystemExit(main())
