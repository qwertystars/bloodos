#!/usr/bin/env python3
"""Import sanitized runtime evidence and generate the public binding ledger.

The runtime lane path, runner paths, and path-token replacements are explicit
CLI arguments so this owner script contains no private host or scratch tokens.
Only host file reads/hashes and public-safe copies are performed; no compiler,
build, VM, QEMU, scope, or Git write is invoked.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
PACKAGE = HERE.parent
sys.path.insert(0, str(PACKAGE / "prototype"))

import verify_snapshot  # noqa: E402


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_replacements(items: list[str]) -> list[tuple[str, str, str]]:
    out = []
    for item in items:
        parts = item.split("|", 2)
        if len(parts) != 3 or not parts[0] or not parts[1]:
            raise SystemExit(f"invalid --replace (want LABEL|OLD|NEW): {item!r}")
        out.append((parts[0], parts[1], parts[2]))
    return out


def sanitize(data: bytes, replacements: list[tuple[str, str, str]]) -> str:
    text = data.decode("utf-8")
    for _label, old, new in replacements:
        text = text.replace(old, new)
    for label, pattern in verify_snapshot.PRIVACY_PATTERNS:
        if pattern.search(text):
            raise SystemExit(f"privacy scan matched {label} after sanitization")
    return text


def write_public(path: Path, text: str) -> None:
    if path.is_symlink() or PACKAGE.resolve() not in path.resolve().parents:
        raise SystemExit(f"refusing evidence write outside package: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def import_tree(src: Path, dst: Path, replacements: list[tuple[str, str, str]]) -> dict:
    if src.is_symlink() or not src.is_dir():
        raise SystemExit(f"source evidence directory missing or symlink: {src}")
    if dst.is_symlink():
        raise SystemExit(f"destination evidence directory is a symlink: {dst}")
    if dst.exists():
        shutil.rmtree(dst)
    files = {}
    for path in sorted(src.iterdir(), key=lambda p: p.name):
        if path.is_symlink() or not path.is_file():
            raise SystemExit(f"unexpected evidence entry: {path.name}")
        original = path.read_bytes()
        public = sanitize(original, replacements)
        out = dst / path.name
        write_public(out, public)
        files[path.name] = {
            "bytes": out.stat().st_size,
            "original_sha256": sha(original),
            "public_sha256": sha(out.read_bytes()),
        }
    return files


def import_file(src: Path, dst: Path, replacements: list[tuple[str, str, str]]) -> dict:
    if src.is_symlink() or not src.is_file():
        raise SystemExit(f"source script missing or symlink: {src}")
    original = src.read_bytes()
    public = sanitize(original, replacements)
    write_public(dst, public)
    return {
        "bytes": dst.stat().st_size,
        "original_sha256": sha(original),
        "public_sha256": sha(dst.read_bytes()),
    }


def parse_later(items: list[str]) -> dict[str, dict]:
    out = {}
    for item in items:
        if "=" not in item:
            raise SystemExit(f"invalid --later-fix (want LABEL=PATH): {item!r}")
        label, raw_path = item.split("=", 1)
        path = Path(raw_path)
        if path.is_symlink() or not path.is_file():
            raise SystemExit(f"later-fix source missing or symlink: {label}")
        data = path.read_bytes()
        out[label] = {"bytes": len(data), "sha256": sha(data)}
    return out


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--run1-dir", required=True)
    parser.add_argument("--run2-dir", required=True)
    parser.add_argument("--runner", required=True)
    parser.add_argument("--prepare", required=True)
    parser.add_argument("--pre-correction-runner", required=True)
    parser.add_argument("--stage-json", required=True)
    parser.add_argument("--runtime-pins", required=True)
    parser.add_argument("--later-fix", action="append", default=[])
    parser.add_argument("--replace", action="append", default=[])
    parser.add_argument("--evidence-dir", default=str(PACKAGE / "evidence"))
    args = parser.parse_args()

    evidence = Path(args.evidence_dir)
    if evidence.is_symlink() or evidence.resolve() != (PACKAGE / "evidence").resolve():
        raise SystemExit("evidence directory must be the package evidence directory")
    replacements = parse_replacements(args.replace)
    if not replacements:
        raise SystemExit("at least one --replace is required to sanitize host tokens")

    stage = json.loads(Path(args.stage_json).read_text(encoding="utf-8"))
    runtime_pins = json.loads(Path(args.runtime_pins).read_text(encoding="utf-8"))
    if stage.get("published_fixed_inputs") is None or stage.get("files") is None:
        raise SystemExit("stage.json missing tested source pins")
    if runtime_pins.get("published_commit") is None:
        raise SystemExit("runtime pins missing published commit")

    run1 = import_tree(Path(args.run1_dir), evidence / "runtime-run1", replacements)
    run2 = import_tree(Path(args.run2_dir), evidence / "runtime-run2", replacements)
    runner = import_file(Path(args.runner), evidence / "runtime-runner/run2-tested-run_gated.sh",
                         replacements)
    prepare = import_file(Path(args.prepare),
                          evidence / "runtime-runner/run2-tested-prepare_scratch.sh",
                          replacements)
    pre_runner = import_file(
        Path(args.pre_correction_runner),
        evidence / "runtime-runner/run1-pre-correction-run_gated.sh",
        replacements,
    )

    integrated = {}
    for rel in (
        "scripts/cache_guard.sh",
        "scripts/prepare_scratch.sh",
        "scripts/mock_blood.sh",
        "scripts/import_runtime_evidence.py",
        "scripts/verify_runtime_evidence.py",
        "scripts/verify_integration.py",
        "tests/test_cache_guards.py",
    ):
        path = PACKAGE / rel
        if path.is_file() and not path.is_symlink():
            data = path.read_bytes()
            integrated[rel] = {"bytes": len(data), "sha256": sha(data)}

    binding = {
        "schema": 1,
        "scope": (
            "public binding ledger for sanitized runtime lane evidence; runtime "
            "evidence is warm host-process VM/native and standalone demo only; "
            "import itself performs no compiler/build/VM/QEMU/scope run"
        ),
        "published_baseline_commit": runtime_pins["published_commit"],
        "sanitization": {
            "method": "explicit token replacement applied before privacy-pattern scan",
            "tokens": [label for label, _old, _new in replacements],
        },
        "tested_sources": {
            "stage_manifest_sha256": stage["manifest_sha256"],
            "stage_files": stage["files"],
            "source_baseline_pinned": stage["source_baseline_pinned"],
            "published_fixed_inputs": stage["published_fixed_inputs"],
            "runtime_pins_production_baseline": runtime_pins["production_baseline"],
            "runtime_pins_stage_manifest_sha256": runtime_pins["stage_manifest_sha256"],
        },
        "tested_runner": {
            "run2_corrected_runner": runner,
            "run2_corrected_prepare": prepare,
            "run1_pre_correction_runner": pre_runner,
            "run2_binding_basis": (
                "runtime lane handoff and preserved corrected runner/prepare scripts; "
                "run2 logs record the exact stage manifest/source hashes but do not "
                "embed script hashes"
            ),
            "run1_binding_basis": (
                "preserved pre-correction runner is the uncorrected runner that passed "
                "run1 despite the emitted cache-fallback warning"
            ),
        },
        "later_guard_changes": {
            "run2_tested_guards": (
                "runtime correction only: umask 077, chmod 700 scratch tree, partial "
                "scratch cache mode assertion, and exact fallback warning grep"
            ),
            "review_staged_later_fixes": parse_later(args.later_fix),
            "integrated_portable_guards": integrated,
            "status": (
                "later review fixes and integrated portable guards are static/inert-mock "
                "lightweight checks only; they were not compiled or executed in run2"
            ),
        },
        "run1": {
            "run": "earliest preserved gated runtime failure",
            "files": run1,
            "classification": (
                "harness scratch-isolation defect: nested mkdir -p -m 0700 under umask 002 "
                "left an intermediate cache directory 0775; pinned compiler rejects "
                "mode & 022 and falls back externally while commands exit 0; not a Blood "
                "source defect"
            ),
        },
        "run2": {
            "run": "warm-only gated runtime pass after runner/prepare correction",
            "files": run2,
        },
        "preserved_earliest_failures": [
            {
                "id": "scheduler-frozen-false-counteroverflow",
                "kind": "source/model failure in published frozen baseline",
                "observation": (
                    "frozen tick prevalidates broad due_count and falsely fails "
                    "CounterOverflow on a generic due deadline at injected "
                    "next_order=u64::MAX while explicit expiry succeeds"
                ),
                "classification": "over-broad FIFO order prevalidation count",
                "preserved": [
                    "inputs/frozen/scheduler.blood",
                    "evidence/results.json",
                ],
                "correction": (
                    "fixed tick prevalidates due_wake_count over attached Blocked due "
                    "deadlines only; injected near-max order remains model-only"
                ),
            },
            {
                "id": "runtime-run1-cache-0775-fallback",
                "kind": "gated runtime harness isolation failure",
                "observation": (
                    "compiler warned ignoring cache directory writable by group or others "
                    "and fell back externally while all Blood steps exited 0"
                ),
                "classification": "harness scratch-isolation defect, not Blood source defect",
                "preserved": [
                    "evidence/runtime-run1/check.log",
                    "evidence/runtime-run1/status.txt",
                    "evidence/runtime-run1/run.txt",
                ],
                "correction": (
                    "run2 used corrected prepare/runner; later portable guards and "
                    "permanent inert-mock regressions remain lightweight only"
                ),
            },
        ],
        "model_only_exhaustion": {
            "scope": "host Python model private-state injection only",
            "detail": (
                "near-u64::MAX FIFO next_order exhaustion is not public-API reachable in "
                "bounded tests and is absent from compiled native Blood tests"
            ),
            "compiled_run2_coverage": (
                "reachable deadline-queue capacity exhaustion, mixed due deadlines, and "
                "atomic tick retry only"
            ),
            "evidence": ["prototype/checks.py", "evidence/results.json"],
        },
    }
    binding_path = evidence / "runtime-binding.json"
    write_public(binding_path, json.dumps(binding, indent=2, sort_keys=True) + "\n")
    print(
        "import: PASS "
        f"run1_files={len(run1)} run2_files={len(run2)} "
        f"runner={runner['original_sha256'][:12]} prepare={prepare['original_sha256'][:12]}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
