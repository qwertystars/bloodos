#!/usr/bin/env python3
"""Reproduce orchestration boundary checks against throwaway fixture repositories.

Writes only under verification/orchestration/evidence/diagnostics/fixtures/ in
the repository and a private scratch area under
~/.cache/tmp/opencode/orch-verify-20261226/fixture-runs/ (removed on completion).
Run with: python3 -B verification/orchestration/reproduce_fixture_checks.py
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
EVID = REPO / "verification/orchestration/evidence/diagnostics/fixtures"
TASK = Path.home() / ".cache/tmp/opencode/orch-verify-20261226/fixture-runs"
ORCH = REPO / "coordination/scripts/orchestrate.py"


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def make_fixture(root: Path) -> Path:
    """Create a minimal fixture repository with boot pins and test suites."""
    (root / "components/dummy").mkdir(parents=True)
    (root / "components/dummy/source.txt").write_text("fixture\n", encoding="utf-8")
    out = root / "boot/out"
    out.mkdir(parents=True)
    files = {
        "boot-image.elf": b"fixture-boot-image",
        "kernel-payload.elf": b"fixture-kernel-payload",
    }
    pins = {}
    lines = []
    for name, data in sorted(files.items()):
        (out / name).write_bytes(data)
        pins[name] = sha(data)
        lines.append(f"{sha(data)}  {name}")
    manifest_bytes = ("\n".join(lines) + "\n").encode()
    (out / "SHA256SUMS").write_bytes(manifest_bytes)
    base_suite = {
        "kind": "isolated_copy_commands",
        "default_enabled": True,
        "copies": ["components/dummy"],
        "preserve_paths": ["components/dummy"],
        "workdir": "{repo}/components/dummy",
        "required_prerequisites": ["tool:python3"],
        "optional_prerequisites": [],
        "env": {},
    }
    config = {
        "schema": 1,
        "type": "orchestration_config",
        "config_version": 1,
        "orchestrator_version": "1.0.0",
        "bounds": {
            "default_timeout_s": 5,
            "max_timeout_s": 10,
            "max_total_duration_s": 0.4,
            "max_output_bytes": 200000,
            "max_log_tail_chars": 4000,
        },
        "scratch": {"default_root": str(TASK / "unused-default")},
        "boot_artifacts": {
            "out_dir": "boot/out",
            "manifest": "SHA256SUMS",
            "manifest_sha256": sha(manifest_bytes),
            "files": pins,
        },
        "suites": [
            {
                **base_suite,
                "id": "two-step",
                "title": "two steps exceed max_total_duration_s",
                "timeout_s": 5,
                "steps": [
                    {"name": "sleep-1", "argv": ["{python}", "-c", "import time; time.sleep(0.25)"]},
                    {"name": "sleep-2", "argv": ["{python}", "-c", "import time; time.sleep(0.25)"]},
                ],
            },
            {
                **base_suite,
                "id": "quick",
                "title": "quick passing suite",
                "timeout_s": 5,
                "steps": [{"name": "print-pass", "argv": ["{python}", "-c", "print('quick')"]}],
            },
            {
                **base_suite,
                "id": "big-output",
                "title": "oversized output bound check",
                "timeout_s": 5,
                "steps": [
                    {
                        "name": "write-big",
                        "argv": [
                            "{python}",
                            "-c",
                            "import sys; sys.stdout.write('x' * 2000000); sys.stdout.flush()",
                        ],
                    }
                ],
            },
            {
                **base_suite,
                "id": "child-timeout",
                "title": "timeout kills process group child",
                "timeout_s": 0.3,
                "steps": [
                    {
                        "name": "spawn-child",
                        "argv": [
                            "{python}",
                            "-c",
                            "import subprocess, sys, time; "
                            "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(10)', 'orch-verify-child-token']); "
                            "time.sleep(10)",
                        ],
                    }
                ],
            },
        ],
    }
    cfg = root / "coordination/orchestration.json"
    cfg.parent.mkdir(parents=True)
    cfg.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
    return cfg


def run_cli(args: list[str]) -> tuple[int, str]:
    proc = subprocess.run(
        [sys.executable, "-B", str(ORCH), *args],
        cwd=REPO,
        capture_output=True,
        text=True,
    )
    return proc.returncode, proc.stdout + proc.stderr


def main() -> int:
    EVID.mkdir(parents=True, exist_ok=True)
    if TASK.exists():
        shutil.rmtree(TASK)
    TASK.mkdir(parents=True)

    fixture = TASK / "fixture-repo"
    cfg = make_fixture(fixture)
    scratch = TASK / "scratch"
    results: dict = {}

    # 1. Global/per-suite timeout overrun: two 0.25s steps pass while max_total is 0.4s.
    out = EVID / "budget-overrun.json"
    log = EVID / "budget-overrun.log"
    rc, stdout = run_cli(
        [
            "--root", str(fixture), "--config", str(cfg), "run", "--suite", "two-step",
            "--scratch-root", str(scratch), "--out", str(out), "--log", str(log),
        ]
    )
    doc = json.loads(out.read_text(encoding="utf-8"))
    r = doc["results"][0]
    results["budget_overrun"] = {
        "cli_rc": rc,
        "overall_status": doc["overall_status"],
        "max_total_duration_s": doc["bounds"]["max_total_duration_s"],
        "total_duration_ms": doc["bounds"]["total_duration_ms"],
        "suite_timeout_s": r["timeout_s"],
        "suite_duration_ms": r["duration_ms"],
        "suite_status": r["status"],
        "step_statuses": [s["status"] for s in r["steps"]],
        "step_timeouts_s": [s["timeout_s"] for s in r["steps"]],
        "scratch_removed": r["scratch_removed"],
        "stdout": stdout,
    }

    # 2. Output limit is only checked after the process completes; 2MB is written under a 200KB bound.
    out2 = EVID / "output-limit.json"
    log2 = EVID / "output-limit.log"
    rc2, stdout2 = run_cli(
        [
            "--root", str(fixture), "--config", str(cfg), "run", "--suite", "big-output",
            "--scratch-root", str(scratch), "--out", str(out2), "--log", str(log2),
        ]
    )
    doc2 = json.loads(out2.read_text(encoding="utf-8"))
    r2 = doc2["results"][0]
    s2 = r2["steps"][0]
    results["output_limit"] = {
        "cli_rc": rc2,
        "overall_status": doc2["overall_status"],
        "suite_status": r2["status"],
        "reason": r2["reason"],
        "step_exit_code": s2["exit_code"],
        "output_limit_bytes": s2["output_limit_bytes"],
        "output_bytes": s2["output_bytes"],
        "output_limit_exceeded": s2["output_limit_exceeded"],
        "output_truncated": s2["output_truncated"],
        "scratch_removed": r2["scratch_removed"],
    }

    # 3. Boot verification ignores unlisted files and modified extra-directory files.
    out3 = EVID / "boot-extra-before.json"
    rc3, stdout3 = run_cli(
        ["--root", str(fixture), "--config", str(cfg), "verify-boot", "--json", "--out", str(out3)]
    )
    before = json.loads(out3.read_text(encoding="utf-8"))
    extra = fixture / "boot/out/extra-unlisted.elf"
    extra.write_bytes(b"unlisted-extra")
    legacy = fixture / "boot/out/legacy-v1"
    legacy.mkdir()
    (legacy / "boot-image.elf").write_bytes(b"modified-legacy")
    (legacy / "kernel-payload.elf").write_bytes(b"modified-legacy")
    out4 = EVID / "boot-extra-after.json"
    rc4, stdout4 = run_cli(
        ["--root", str(fixture), "--config", str(cfg), "verify-boot", "--json", "--out", str(out4)]
    )
    after = json.loads(out4.read_text(encoding="utf-8"))
    results["boot_extra_scope"] = {
        "before_cli_rc": rc3,
        "before_status": before["overall_status"],
        "before_reason": before["boot_verification"]["reason"],
        "after_extra_unlisted_file_and_modified_legacy_dir_cli_rc": rc4,
        "after_status": after["overall_status"],
        "after_reason": after["boot_verification"]["reason"],
        "extra_unlisted_file": str(extra),
        "legacy_modified_files": ["boot/out/legacy-v1/boot-image.elf", "boot/out/legacy-v1/kernel-payload.elf"],
    }

    # 4. Pre-existing empty scratch root is removed despite the "if_created" field name.
    empty_root = TASK / "preexisting-empty"
    empty_root.mkdir()
    os.chmod(empty_root, 0o755)
    out5 = EVID / "scratch-existing-empty.json"
    rc5, stdout5 = run_cli(
        [
            "--root", str(fixture), "--config", str(cfg), "run", "--suite", "quick",
            "--scratch-root", str(empty_root), "--out", str(out5), "--log", str(EVID / "scratch-existing-empty.log"),
        ]
    )
    doc5 = json.loads(out5.read_text(encoding="utf-8"))
    results["scratch_existing_empty"] = {
        "cli_rc": rc5,
        "overall_status": doc5["overall_status"],
        "scratch": doc5["scratch"],
        "exists_after": empty_root.exists(),
    }

    # 5. Pre-existing non-empty scratch root is retained but its mode is changed to 0700.
    keep_root = TASK / "preexisting-nonempty"
    keep_root.mkdir()
    os.chmod(keep_root, 0o755)
    sentinel = keep_root / "sentinel.txt"
    sentinel.write_text("keep\n", encoding="utf-8")
    mode_before = oct(stat.S_IMODE(keep_root.stat().st_mode))
    out6 = EVID / "scratch-existing-nonempty.json"
    rc6, stdout6 = run_cli(
        [
            "--root", str(fixture), "--config", str(cfg), "run", "--suite", "quick",
            "--scratch-root", str(keep_root), "--out", str(out6), "--log", str(EVID / "scratch-existing-nonempty.log"),
        ]
    )
    doc6 = json.loads(out6.read_text(encoding="utf-8"))
    results["scratch_existing_nonempty"] = {
        "cli_rc": rc6,
        "overall_status": doc6["overall_status"],
        "scratch": doc6["scratch"],
        "exists_after": keep_root.exists(),
        "sentinel_intact": sentinel.read_text(encoding="utf-8") == "keep\n",
        "mode_before": mode_before,
        "mode_after": oct(stat.S_IMODE(keep_root.stat().st_mode)),
    }

    # 6. Timeout kills the spawned child process as well as the direct step process.
    out7 = EVID / "child-timeout.json"
    rc7, stdout7 = run_cli(
        [
            "--root", str(fixture), "--config", str(cfg), "run", "--suite", "child-timeout",
            "--scratch-root", str(scratch), "--out", str(out7), "--log", str(EVID / "child-timeout.log"),
        ]
    )
    doc7 = json.loads(out7.read_text(encoding="utf-8"))
    r7 = doc7["results"][0]
    pg = subprocess.run(["pgrep", "-af", "orch-verify-child-token"], capture_output=True, text=True)
    results["child_timeout"] = {
        "cli_rc": rc7,
        "overall_status": doc7["overall_status"],
        "suite_status": r7["status"],
        "reason": r7["reason"],
        "timed_out": r7["steps"][0]["timed_out"],
        "duration_ms": r7["duration_ms"],
        "remaining_child_matches": pg.stdout.strip(),
        "scratch_removed": r7["scratch_removed"],
    }

    (EVID / "checks.json").write_text(json.dumps(results, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    shutil.rmtree(TASK)
    print(json.dumps(results, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
