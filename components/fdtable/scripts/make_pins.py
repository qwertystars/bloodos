#!/usr/bin/env python3
"""Generate or check pins.json for the public components/fdtable candidate.

Pins active docs/tests/scripts/fixtures/references, preserved pre-correction
baseline evidence, the published VFS stage dependency, reviewed VFS input
snapshot, exact historical and sanitized public snapshot manifests, preserved
runtime/F19 failed evidence, and carried warm-only host heavy evidence.
No compiler, network, or Git write is used.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
LANE = HERE.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import public_paths as pp  # noqa: E402

ROOT = pp.find_checkout_root(HERE)
PINS = LANE / "pins.json"

STAGE_DEPENDENCIES = {
    "vfs.blood": {
        "source": "components/vfs/vfs.blood",
        "sha256": "5705fffdab608e36726a835f4b7dc86cb84ba0bbeb7b5bb095031bfcce99d184",
    },
}

LANE_SOURCES = [
    "AGENTS.md",
    "FAILURES.md",
    "HANDOFF.md",
    "INVARIANTS.md",
    "PRIMARY-SOURCE.md",
    "PROVENANCE.md",
    "README.md",
    "REFERENCES.md",
    "STATUS.md",
    "UNREACHABLE.md",
    "blood-lint.json",
    "demo.blood",
    "fdtable.blood",
    "fdtable_tests.blood",
    "fixtures/ownership_regressions.json",
    "fixtures/regressions.json",
    "package.blood",
    "references/propagation_grammar.json",
    "references/standalone_glue.json",
    "scripts/check_heavy.py",
    "scripts/check_paths.py",
    "scripts/compile_conventions.py",
    "scripts/demo_contract.py",
    "scripts/evidence_check.py",
    "scripts/fd_model.py",
    "scripts/heavy_result.py",
    "scripts/make_pins.py",
    "scripts/make_reference.py",
    "scripts/make_standalone_reference.py",
    "scripts/native_assertions.py",
    "scripts/negative_controls.py",
    "scripts/oracle.py",
    "scripts/preserve_inputs.py",
    "scripts/privacy_check.py",
    "scripts/public_paths.py",
    "scripts/reconcile_runtime.py",
    "scripts/repro_check.py",
    "scripts/run_fixtures.py",
    "scripts/stage.py",
    "scripts/standalone_glue.py",
    "scripts/static_check.py",
    "scripts/unused_bindings_check.py",
    "scripts/verify.py",
    "test.sh",
    "tests/test_fdtable.py",
]

BASELINE_EVIDENCE = [
    "evidence/pre_correction/fd_model_baseline.py",
    "evidence/pre_correction/fdtable_baseline.blood",
    "evidence/earliest_failures.txt",
    "evidence/source-correction.diff",
]

REVIEWED_INPUTS = [
    "provenance/reviewed-inputs/components/vfs/vfs.blood",
    "provenance/reviewed-inputs/components/vfs/package.blood",
    "provenance/reviewed-inputs/components/vfs/README.md",
    "provenance/reviewed-inputs/components/vfs/AGENTS.md",
]

HISTORICAL_MANIFESTS = [
    "provenance/manifests/REPRO-PRESERVED-ORIGINAL.sha256",
    "provenance/manifests/REVIEWED-LANE.sha256",
    "provenance/manifests/REVIEWED-INPUTS.sha256",
    "provenance/manifests/RUNTIME.sha256",
    "provenance/manifests/PRE-PROPAGATION.sha256",
    "provenance/manifests/FAILED-TESTED.sha256",
]

PUBLIC_MANIFESTS = [
    "provenance/public-manifests/REVIEWED-LANE.sha256",
    "provenance/public-manifests/REVIEWED-INPUTS.sha256",
    "provenance/public-manifests/RUNTIME.sha256",
    "provenance/public-manifests/PRE-PROPAGATION.sha256",
    "provenance/public-manifests/FAILED-TESTED.sha256",
]

PRESERVED_RUNTIME_EVIDENCE = [
    "provenance/failed-evidence/README.md",
    "provenance/runtime/REPORT.md",
    "provenance/runtime/correction-source.patch",
    "provenance/runtime/heavy-run.log",
    "provenance/runtime/isolated-correction/fdtable.blood",
    "provenance/runtime/isolated-correction/fdtable_tests.blood",
    "provenance/runtime/heavy-run.rc",
    "provenance/runtime/preflight.log",
    "provenance/runtime/isolated-verify.log",
    "provenance/runtime/candidate-before.sha256",
    "provenance/runtime/candidate-after.sha256",
    "provenance/runtime/candidate-after-correction.sha256",
    "provenance/runtime/review-verify.log",
    "provenance/runtime/isolated-make_pins.log",
    "provenance/runtime/isolated-stage.log",
]

PRESERVED_FAILED_TESTED_EVIDENCE = [
    "provenance/failed-tested/demo.blood",
    "provenance/failed-tested/fdtable.blood",
    "provenance/failed-tested/fdtable_tests.blood",
    "provenance/failed-tested/package.blood",
    "provenance/failed-tested/test.sh",
    "provenance/failed-tested/pins.json",
    "provenance/failed-tested/stage/MANIFEST.sha256",
    "provenance/failed-tested/stage/stage.json",
    "provenance/failed-tested/heavy_preflight.log",
    "provenance/failed-tested/heavy_preflight.rc",
    "provenance/failed-tested/heavy_run.log",
    "provenance/failed-tested/heavy_run.rc",
    "provenance/failed-tested/heavy_pre_manifest.sha256",
    "provenance/failed-tested/heavy_post_manifest.sha256",
    "provenance/failed-tested/heavy_cleanup.txt",
    "provenance/failed-tested/heavy_result.json",
    "provenance/failed-tested/heavy_result.txt",
]

WARM_EVIDENCE = [
    "evidence/warm-only/README.md",
    "evidence/warm-only/heavy_cleanup.txt",
    "evidence/warm-only/heavy_post_manifest.sha256",
    "evidence/warm-only/heavy_pre_manifest.sha256",
    "evidence/warm-only/heavy_preflight.rc",
    "evidence/warm-only/heavy_preflight.txt",
    "evidence/warm-only/heavy_result.json",
    "evidence/warm-only/heavy_result.txt",
    "evidence/warm-only/heavy_run.rc",
    "evidence/warm-only/heavy_run.txt",
]

INDEPENDENT_REPRO_EVIDENCE = [
    "evidence/independent-repro/README.md",
    "evidence/independent-repro/heavy_post_manifest.sha256",
    "evidence/independent-repro/heavy_pre_manifest.sha256",
    "evidence/independent-repro/heavy_preflight.rc",
    "evidence/independent-repro/heavy_preflight.txt",
    "evidence/independent-repro/heavy_run.rc",
    "evidence/independent-repro/heavy_run.txt",
    "evidence/independent-repro/log_comparison.json",
    "evidence/independent-repro/log_comparison.txt",
    "evidence/independent-repro/post_run_check.txt",
    "evidence/independent-repro/precheck.json",
    "evidence/independent-repro/precheck.txt",
    "evidence/independent-repro/repro_pins.json",
    "evidence/independent-repro/repro_result.json",
    "evidence/independent-repro/repro_result.txt",
    "evidence/independent-repro/vm_identities.json",
    "evidence/independent-repro/vm_identities.txt",
]

REPRO_PRESERVED_ORIGINAL = [
    "provenance/manifests/REPRO-PRESERVED-ORIGINAL.sha256",
]


def sha_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require_file(path: Path, label: str) -> str:
    if path.is_symlink() or not path.is_file():
        raise SystemExit(f"missing or symlinked {label}: {path}")
    return sha_file(path)


def verify_manifest(manifest_rel: str, base_rel: str) -> None:
    manifest = LANE / manifest_rel
    base = LANE / base_rel
    if not manifest.is_file():
        raise SystemExit(f"missing snapshot manifest: {manifest_rel}")
    seen = set()
    for line in manifest.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        digest, rel = line.split("  ", 1)
        target = base / rel
        if not target.is_file() or target.is_symlink():
            raise SystemExit(f"snapshot file missing/symlink: {base_rel}/{rel}")
        got = sha_file(target)
        if got != digest:
            raise SystemExit(f"snapshot hash mismatch: {base_rel}/{rel} {got} != {digest}")
        seen.add(rel)
    actual = {
        p.relative_to(base).as_posix()
        for p in base.rglob("*")
        if p.is_file() or p.is_symlink()
    }
    if any((base / rel).is_symlink() for rel in actual):
        raise SystemExit(f"symlink in snapshot {base_rel}")
    if actual != seen:
        extra = sorted(actual - seen)
        missing = sorted(seen - actual)
        raise SystemExit(f"snapshot manifest set mismatch for {base_rel}: extra={extra} missing={missing}")


def expected() -> dict:
    deps = {}
    for target, info in sorted(STAGE_DEPENDENCIES.items()):
        got = require_file(ROOT / info["source"], "published stage dependency")
        if got != info["sha256"]:
            raise SystemExit(
                f"published dependency hash mismatch: {info['source']} {got} != {info['sha256']}")
        deps[target] = {"source": info["source"], "sha256": got}
    verify_manifest("provenance/public-manifests/REVIEWED-LANE.sha256", "provenance/reviewed-lane")
    verify_manifest("provenance/public-manifests/REVIEWED-INPUTS.sha256", "provenance/reviewed-inputs")
    verify_manifest("provenance/public-manifests/RUNTIME.sha256", "provenance/runtime")
    verify_manifest("provenance/public-manifests/PRE-PROPAGATION.sha256", "provenance/pre-propagation")
    verify_manifest("provenance/public-manifests/FAILED-TESTED.sha256", "provenance/failed-tested")
    return {
        "schema": 2,
        "scope": (
            "components/fdtable portable public candidate pins: active source/docs/tests/"
            "scripts/fixtures/references, preserved pre-correction baseline evidence, "
            "pinned published VFS stage dependency, reviewed VFS input snapshot, exact "
            "historical and sanitized public provenance manifests, preserved runtime F17 "
            "F19 failed-tested evidence, carried warm-only host heavy evidence, exact "
            "preserved original manifest, and sanitized independent reproduction evidence"
        ),
        "lane_sources": {rel: require_file(LANE / rel, "lane source") for rel in sorted(LANE_SOURCES)},
        "preserved_baseline_evidence": {
            rel: require_file(LANE / rel, "preserved baseline evidence")
            for rel in sorted(BASELINE_EVIDENCE)
        },
        "stage_dependencies": deps,
        "reviewed_inputs_snapshot": {
            rel: require_file(LANE / rel, "reviewed input snapshot")
            for rel in sorted(REVIEWED_INPUTS)
        },
        "preserved_snapshot_manifests": {
            rel: require_file(LANE / rel, "historical snapshot manifest")
            for rel in sorted(HISTORICAL_MANIFESTS)
        },
        "public_snapshot_manifests": {
            rel: require_file(LANE / rel, "public snapshot manifest")
            for rel in sorted(PUBLIC_MANIFESTS)
        },
        "preserved_failure_evidence": {
            rel: require_file(LANE / rel, "preserved runtime failure evidence")
            for rel in sorted(PRESERVED_RUNTIME_EVIDENCE)
        },
        "preserved_failed_tested_evidence": {
            rel: require_file(LANE / rel, "preserved F19 failed tested evidence")
            for rel in sorted(PRESERVED_FAILED_TESTED_EVIDENCE)
        },
        "warm_evidence": {
            rel: require_file(LANE / rel, "carried warm-only evidence")
            for rel in sorted(WARM_EVIDENCE)
        },
        "independent_repro_evidence": {
            rel: require_file(LANE / rel, "independent reproduction evidence")
            for rel in sorted(INDEPENDENT_REPRO_EVIDENCE)
        },
        "repro_preserved_original": {
            rel: require_file(LANE / rel, "repro preserved original manifest")
            for rel in sorted(REPRO_PRESERVED_ORIGINAL)
        },
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    data = expected()
    text = json.dumps(data, indent=2, sort_keys=True) + "\n"
    if args.check:
        if PINS.is_symlink() or not PINS.is_file():
            print("pins: MISSING pins.json", file=sys.stderr)
            return 1
        if PINS.read_text(encoding="utf-8") != text:
            print("pins: MISMATCH pins.json; regenerate with make_pins.py", file=sys.stderr)
            return 1
        print(f"pins: PASS lane_sources={len(data['lane_sources'])} "
              f"baseline={len(data['preserved_baseline_evidence'])} "
              f"deps={len(data['stage_dependencies'])} "
              f"reviewed_inputs={len(data['reviewed_inputs_snapshot'])} "
              f"historical_manifests={len(data['preserved_snapshot_manifests'])} "
              f"public_manifests={len(data['public_snapshot_manifests'])} "
              f"preserved_failure={len(data['preserved_failure_evidence'])} "
              f"preserved_failed_tested={len(data['preserved_failed_tested_evidence'])} "
              f"warm={len(data['warm_evidence'])} "
              f"independent_repro={len(data['independent_repro_evidence'])}")
        return 0
    PINS.write_text(text, encoding="utf-8")
    print(f"pins: wrote lane_sources={len(data['lane_sources'])} "
          f"baseline={len(data['preserved_baseline_evidence'])} "
          f"deps={len(data['stage_dependencies'])} "
          f"reviewed_inputs={len(data['reviewed_inputs_snapshot'])} "
          f"warm={len(data['warm_evidence'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
