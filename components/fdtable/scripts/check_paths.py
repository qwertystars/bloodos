#!/usr/bin/env python3
"""Static script-path and destination-shape checks for components/fdtable."""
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
        "BLOODOS_FDTABLE_" + "BLOOD_SRC",
        "resume-fd-" + "standalone",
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
        "fdtable.blood", "fdtable_tests.blood", "demo.blood", "package.blood",
        "blood-lint.json", "test.sh", "pins.json", "README.md", "AGENTS.md",
        "INVARIANTS.md", "REFERENCES.md", "PROVENANCE.md", "FAILURES.md",
        "UNREACHABLE.md", "STATUS.md", "HANDOFF.md", "stage/vfs.blood",
        "stage/MANIFEST.sha256", "stage/stage.json",
        "fixtures/regressions.json", "fixtures/ownership_regressions.json",
        "references/propagation_grammar.json", "references/standalone_glue.json",
        "scripts/verify.py", "scripts/privacy_check.py", "scripts/check_paths.py",
        "scripts/evidence_check.py", "scripts/repro_check.py",
        "scripts/preserve_inputs.py",
        "scripts/make_pins.py", "scripts/heavy_result.py", "scripts/static_check.py",
        "tests/test_fdtable.py",
        "evidence/earliest_failures.txt", "evidence/source-correction.diff",
        "evidence/pre_correction/fd_model_baseline.py",
        "evidence/pre_correction/fdtable_baseline.blood",
        "evidence/warm-only/README.md", "evidence/warm-only/heavy_run.txt",
        "evidence/warm-only/heavy_preflight.txt", "evidence/warm-only/heavy_run.rc",
        "evidence/warm-only/heavy_preflight.rc",
        "evidence/warm-only/heavy_pre_manifest.sha256",
        "evidence/warm-only/heavy_post_manifest.sha256",
        "evidence/warm-only/heavy_cleanup.txt",
        "evidence/warm-only/heavy_result.json",
        "evidence/warm-only/heavy_result.txt",
        "evidence/independent-repro/README.md",
        "evidence/independent-repro/heavy_run.txt",
        "evidence/independent-repro/heavy_preflight.txt",
        "evidence/independent-repro/heavy_run.rc",
        "evidence/independent-repro/heavy_preflight.rc",
        "evidence/independent-repro/heavy_pre_manifest.sha256",
        "evidence/independent-repro/heavy_post_manifest.sha256",
        "evidence/independent-repro/precheck.json",
        "evidence/independent-repro/precheck.txt",
        "evidence/independent-repro/vm_identities.json",
        "evidence/independent-repro/vm_identities.txt",
        "evidence/independent-repro/log_comparison.json",
        "evidence/independent-repro/log_comparison.txt",
        "evidence/independent-repro/repro_result.json",
        "evidence/independent-repro/repro_result.txt",
        "evidence/independent-repro/post_run_check.txt",
        "evidence/independent-repro/repro_pins.json",
        "provenance/manifests/REPRO-PRESERVED-ORIGINAL.sha256",
        "provenance/manifests/REVIEWED-LANE.sha256",
        "provenance/manifests/REVIEWED-INPUTS.sha256",
        "provenance/manifests/RUNTIME.sha256",
        "provenance/manifests/PRE-PROPAGATION.sha256",
        "provenance/manifests/FAILED-TESTED.sha256",
        "provenance/public-manifests/REVIEWED-LANE.sha256",
        "provenance/public-manifests/REVIEWED-INPUTS.sha256",
        "provenance/public-manifests/RUNTIME.sha256",
        "provenance/public-manifests/PRE-PROPAGATION.sha256",
        "provenance/public-manifests/FAILED-TESTED.sha256",
        "provenance/reviewed-lane/fdtable.blood",
        "provenance/reviewed-inputs/components/vfs/vfs.blood",
        "provenance/runtime/REPORT.md", "provenance/runtime/heavy-run.log",
        "provenance/failed-tested/demo.blood",
        "provenance/failed-tested/heavy_run.log",
        "provenance/failed-tested/heavy_result.json",
        "provenance/pre-propagation/fdtable.blood",
    ]
    for rel in required:
        if not (lane / rel).is_file() or (lane / rel).is_symlink():
            errors.append(f"missing/symlinked required path: {rel}")
    checks.append("required_public_paths_present")

    test_sh = (lane / "test.sh").read_text(encoding="utf-8")
    for token in [
        "BLOODOS_FDTABLE_STATIC_ONLY", "fdtable.demo.main", "bloodos-fdtable",
        "scripts/static_check.py", "stage/vfs.blood", "scripts/standalone_glue.py",
        "scripts/make_standalone_reference.py",
    ]:
        if token not in test_sh:
            errors.append(f"test.sh missing path/token: {token}")
    checks.append("test_sh_script_and_stage_paths")

    found_root = pp.find_checkout_root(HERE)
    if found_root != root.resolve():
        errors.append(f"checkout root discovery mismatch: {found_root} != {root.resolve()}")
    checks.append("checkout_root_discovery")

    import json
    stage_info = json.loads((lane / "stage" / "stage.json").read_text(encoding="utf-8"))
    scope = str(stage_info.get("scope", ""))
    if "fdtable" not in scope and "components/fdtable" not in scope:
        errors.append("stage.json scope does not name fdtable")
    if "components/vfs/vfs.blood" not in stage_info.get("read_only_sources", {}).values():
        errors.append("stage.json read_only_sources missing components/vfs/vfs.blood")
    checks.append("stage_scope_names_fdtable_and_pinned_vfs")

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
