#!/usr/bin/env python3
"""Static script-path and destination-shape checks for components/pipe."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
LANE = HERE.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import public_paths as pp  # noqa: E402


def run_checks(lane: Path, root: Path) -> tuple[list[str], list[str]]:
    checks: list[str] = []
    errors: list[str] = []
    forbidden = [
        "parents[" + "2]",
        "LANE.parents[" + "2]",
        "." + "bloodos/" + "work/",
        "BLOODOS_PIPE_" + "BLOOD_SRC",
    ]
    for path in sorted((lane / "scripts").glob("*.py")):
        rel = path.relative_to(lane).as_posix()
        if path.is_symlink() or not path.is_file():
            errors.append(f"script missing or symlinked: {rel}")
            continue
        text = path.read_text(encoding="utf-8")
        for token in forbidden:
            if token in text:
                errors.append(f"{rel}: forbidden fixed/private path token {token!r}")
    checks.append("scripts_no_fixed_depth_or_private_path_tokens")

    required = [
        "pipe.blood", "pipe_tests.blood", "demo.blood", "package.blood",
        "blood-lint.json", "test.sh", "pins.json", "README.md", "AGENTS.md",
        "INVARIANTS.md", "REFERENCES.md", "PROVENANCE.md", "UNREACHABLE.md",
        "STATUS.md", "HANDOFF.md", "stage/ipc.blood", "stage/MANIFEST.sha256",
        "stage/stage.json", "fixture/input.json", "fixture/expected-current.json",
        "fixture/expected-intended.json", "fixture/README.md",
        "references/compiler_language_reconciliation.json",
        "provenance/frozen/pipe_model.py",
        "provenance/failed-evidence/README.md",
        "evidence/warm-only/heavy_run.txt",
        "evidence/independent-repro/README.md",
        "evidence/independent-repro/heavy_run.txt",
        "evidence/independent-repro/precheck.json",
        "evidence/independent-repro/precheck.txt",
        "evidence/independent-repro/vm_identities.json",
        "evidence/independent-repro/vm_identities.txt",
        "evidence/independent-repro/log_comparison.json",
        "evidence/independent-repro/log_comparison.txt",
        "evidence/independent-repro/repro_result.json",
        "evidence/independent-repro/repro_result.txt",
        "evidence/independent-repro/post_run_check.txt",
        "scripts/verify.py", "scripts/privacy_check.py", "scripts/check_paths.py",
        "scripts/repro_check.py",
    ]
    for rel in required:
        if not (lane / rel).is_file() or (lane / rel).is_symlink():
            errors.append(f"missing/symlinked required path: {rel}")
    checks.append("required_public_paths_present")

    test_sh = (lane / "test.sh").read_text(encoding="utf-8")
    for token in [
        "BLOODOS_PIPE_STATIC_ONLY", "pipe.demo.main", "bloodos-pipe-lane",
        "scripts/static_check.py", "stage/ipc.blood",
    ]:
        if token not in test_sh:
            errors.append(f"test.sh missing path/token: {token}")
    checks.append("test_sh_script_and_stage_paths")

    found_root = pp.find_checkout_root(HERE)
    if found_root != root.resolve():
        errors.append(f"checkout root discovery mismatch: {found_root} != {root.resolve()}")
    checks.append("checkout_root_discovery")

    stage_info = (lane / "stage" / "stage.json").read_text(encoding="utf-8")
    if "components/pipe" not in stage_info:
        errors.append("stage.json scope does not name components/pipe")
    checks.append("stage_scope_names_components_pipe")

    return checks, errors


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--lane", type=Path, default=LANE)
    args = parser.parse_args()
    lane = args.lane.resolve()
    root = pp.find_checkout_root(HERE)
    checks, errors = run_checks(lane, root)
    lines = [f"script-paths: {'PASS' if not errors else 'FAIL'}"]
    for name in checks:
        lines.append(f"PASS {name}")
    for err in errors:
        lines.append(f"FAIL {err}")
    text = "\n".join(lines) + "\n"
    evidence = lane / "evidence"
    if evidence.is_dir():
        (evidence / "script_paths.txt").write_text(text, encoding="utf-8")
    print(text, end="")
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
