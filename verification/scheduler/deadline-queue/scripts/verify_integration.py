#!/usr/bin/env python3
"""Run and record the package's clean lightweight integration checks.

Runs snapshot/pins verification, runtime-evidence binding verification, and
permanent inert-mock/guard regressions, then writes deterministic generated
summary evidence under evidence/. Host shell/Python only: no compiler, build,
VM, QEMU, heavy scope, or Git write.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
PACKAGE = HERE.parent
EVID = PACKAGE / "evidence"


def clean_env() -> dict[str, str]:
    env = dict(os.environ)
    for key in (
        "BLOOD_CACHE_DIR", "BLOOD_PKG_CACHE", "BLOOD_OBJ_CACHE",
        "MOCK_INVOCATION_MARKER", "MOCK_FORCE_WARNING",
    ):
        env.pop(key, None)
    env.update({"PYTHONDONTWRITEBYTECODE": "1", "PYTHONHASHSEED": "0"})
    return env


def run(cmd: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd, cwd=str(PACKAGE), env=clean_env(), text=True,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )


def write(path: Path, text: str) -> None:
    if path.is_symlink() or path.resolve().parent != EVID.resolve():
        raise SystemExit(f"refusing integration evidence write: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def main() -> int:
    failures: list[str] = []
    snapshot = run([sys.executable, "-B", str(PACKAGE / "prototype/verify_snapshot.py")])
    snapshot_out = snapshot.stdout.strip()
    if snapshot.returncode != 0:
        failures.append("snapshot verification failed")

    runtime = run([sys.executable, "-B", str(HERE / "verify_runtime_evidence.py")])
    runtime_out = runtime.stdout.strip()
    if runtime.returncode != 0:
        failures.append("runtime evidence verification failed")

    tests = run([
        sys.executable, "-B", "-m", "unittest", "discover",
        "-s", str(PACKAGE / "tests"), "-v",
    ])
    test_lines = sorted(
        line.rsplit(" ... ok", 1)[0].strip()
        for line in tests.stdout.splitlines()
        if line.rstrip().endswith("... ok")
    )
    ran = re.search(r"^Ran (\d+) tests? in ", tests.stdout, re.MULTILINE)
    test_count = int(ran.group(1)) if ran else 0
    if tests.returncode != 0 or test_count == 0 or test_count != len(test_lines):
        failures.append("permanent guard regressions failed or incomplete")

    binding = json.loads((EVID / "runtime-binding.json").read_text(encoding="utf-8"))
    summary = {
        "schema": 1,
        "status": "PASS" if not failures else "FAIL",
        "failures": failures,
        "scope": (
            "clean lightweight host static/Python-model/inert-mock checks and "
            "imported evidence binding only; no compiler/build/VM/QEMU/heavy scope/Git write"
        ),
        "snapshot": {"returncode": snapshot.returncode, "output": snapshot_out},
        "runtime_evidence": {"returncode": runtime.returncode, "output": runtime_out},
        "guard_regressions": {
            "returncode": tests.returncode,
            "ran": test_count,
            "passed": len(test_lines),
            "tests": test_lines,
        },
        "binding": {
            "stage_manifest_sha256": binding["tested_sources"]["stage_manifest_sha256"],
            "run2_runner_original_sha256":
                binding["tested_runner"]["run2_corrected_runner"]["original_sha256"],
            "run2_prepare_original_sha256":
                binding["tested_runner"]["run2_corrected_prepare"]["original_sha256"],
            "run1_pre_correction_runner_original_sha256":
                binding["tested_runner"]["run1_pre_correction_runner"]["original_sha256"],
            "later_guard_changes_status": binding["later_guard_changes"]["status"],
            "earliest_failures": [
                item["id"] for item in binding["preserved_earliest_failures"]
            ],
            "model_only_exhaustion_scope": binding["model_only_exhaustion"]["scope"],
        },
        "evidence_hashes": {
            "results.json": __import__("hashlib").sha256(
                (EVID / "results.json").read_bytes()).hexdigest(),
            "lightweight.txt": __import__("hashlib").sha256(
                (EVID / "lightweight.txt").read_bytes()).hexdigest(),
            "runtime-binding.json": __import__("hashlib").sha256(
                (EVID / "runtime-binding.json").read_bytes()).hexdigest(),
        },
    }
    write(EVID / "integration.json", json.dumps(summary, indent=2, sort_keys=True) + "\n")
    text_lines = [
        f"status={summary['status']} failures={len(failures)}",
        f"snapshot={snapshot_out}",
        f"runtime_evidence={runtime_out}",
        f"guard_regressions={len(test_lines)}/{test_count} passed={tests.returncode == 0}",
        f"stage_manifest_sha256={summary['binding']['stage_manifest_sha256']}",
        f"run2_runner_sha256={summary['binding']['run2_runner_original_sha256']}",
        f"run2_prepare_sha256={summary['binding']['run2_prepare_original_sha256']}",
        "later_guard_changes="
        "static/inert-mock only; not compiled or executed in run2",
        "model_only_exhaustion=near-u64::MAX FIFO next_order private-state injection only",
        "scope=host shell/Python-model/inert-mock and imported evidence binding only; "
        "no compiler/build/VM/QEMU/heavy scope/Git write",
    ]
    text_lines.extend(f"FAIL {item}" for item in failures)
    write(EVID / "integration.txt", "\n".join(text_lines) + "\n")
    if failures:
        for item in failures:
            print(f"FAIL {item}")
        return 1
    print(
        f"PASS verify_integration snapshot=PASS runtime_evidence=PASS "
        f"guard_regressions={len(test_lines)}/{test_count}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
