#!/usr/bin/env python3
"""Generate/verify pins.json for the public components/pipe candidate."""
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

# Verified candidate source identities reused from the reviewed correction lane.
LANE_SOURCES = {
    "pipe.blood": "3f5a3e5fc15c7711988662dd8d4fc38980086af5736ba9f83f2db8e009bc0839",
    "pipe_tests.blood": "ded9b018e111f22a6a7551333c23cfeb68c2c7006f31005b8bb49c0863f84f08",
    "demo.blood": "710a06528a445e9e0ec9ebacc969459aa01d71acc2bf77ae0d961f12afe29896",
    "package.blood": "90531cfb577f54f145f02b520700adf7075b719e68858721bd1606993427addb",
    "blood-lint.json": "8238e13a2e7a6e25349eea29bbc67d07847957bf47a423a9429fe913eb364d1e",
}
STAGE_DEPENDENCIES = {
    "ipc.blood": {
        "source": "components/ipc/ipc.blood",
        "sha256": "a36f1a1c9aad3e808d48bde1d207d51c1bde9ad0533f965e9b4231ea1569a022",
    }
}
FIXTURE_SOURCES = {
    "fixture/README.md": "abcea2a87ca2d90e512c49da2a278042da7feb4a0da73af3e43921bfd3d10f4e",
    "fixture/expected-current.json": "165d04b331c5fb0e022d2a0c1094aaf9d505346094945ee0a4a9b844827ee190",
    "fixture/expected-intended.json": "40c66001920efe9768099db2e8294c77021c23b3b976c9b7e9c272b7b847594a",
    "fixture/input.json": "b2db5237f6fbc9a6de8c1e3cc69f3dcf9df51d62ee7a35df1f058f45151bea55",
}
REFERENCE_SOURCES = {
    "references/compiler_language_reconciliation.json":
        "bb6a1d94c6f584c4a8230a264c76d38d2285f0a73928b8fa5c518d80bdc9474b",
}
FROZEN_MODEL = {
    "provenance/frozen/pipe_model.py":
        "e29406ae4c375ce028bf5b8ceda0dcd55340332d8ac4e743a79dcadd1e53e6a1",
}
PROVENANCE_MANIFESTS = {
    "provenance/manifests/AUDIT-LANE.sha256":
        "d22a2f5504ca87fbf5b50d7bf0d9ab8acf36161d89b315dd37f81b554b4f7903",
    "provenance/manifests/COMPILE-FIX.sha256":
        "2a7732939bc5f392dc9ffb1a85362a27929f0fd6de8cdd031920c13dae6f9efc",
    "provenance/manifests/FAILED-CANDIDATE.sha256":
        "4e2d7296b9b88ae0f2a239485173383ac073f67ff8ce055eb7a17213a189157e",
    "provenance/manifests/REVIEWED-INPUTS.sha256":
        "7d093c3b97b9695f5afc9be0cf35bf1aa91bb67a6595b34325f13dd6a69a80a7",
    "provenance/manifests/REVIEWED-LANE.sha256":
        "4df9b163c68068b85a8ff0158a44f359d741de49c47a56a4fe9c6c781ef98e81",
    "provenance/manifests/RUNTIME.sha256":
        "58c81c29e8d4f12175d5d97ac4a5907c50ba168b0d7a6755476d899fc142d95a",
}
FAILED_EVIDENCE = {
    "provenance/failed-evidence/README.md":
        "bd3fc8244cae49d639fb47035383e2c8df106db6acde072c233628918b632f86",
    "provenance/failed-evidence/compile-fix-STATUS.md":
        "0823aab75c4cec8b20f6019565063bca0a3d2b649a2c0be92b28449eb38c4a68",
    "provenance/failed-evidence/compile-fix-heavy-run.log":
        "e45015926d3fe373e705b77153ac2913491fc12f6f3a0b47a0518a2ec884844b",
    "provenance/failed-evidence/compile-fix-next-fix-demo.patch":
        "998e658a496cdc350556cb3b25a7cc7a3ccac645aff5a4f19bcf7d09960cbd2c",
    "provenance/failed-evidence/compile-fix-next-fix-regression.txt":
        "86b6edd746f1bdcfdaf950ba9d533aad11700502d779485438c8f103d387e123",
    "provenance/failed-evidence/failed-candidate-STATUS.md":
        "c16b96d7cd6283fb46ca9c9d315b52d233cc53077cd5fe891095c322d2a7dd8a",
    "provenance/failed-evidence/runtime-HANDOFF.md":
        "62fd8b613343341579f9c8850fd4376794567da5d9bd5761747abe1d660796e9",
    "provenance/failed-evidence/runtime-fix.patch":
        "028046e92b619548347adbd566e34fb58c1178e1deb974fcf180eaa9b1946f7d",
    "provenance/failed-evidence/runtime-heavy-run.log":
        "8d53af5e0de0e2febeb18061ffdd909937d59a7e7ba1ece24087432d509b8984",
}
WARM_EVIDENCE = {
    "evidence/warm-only/README.md":
        "81374349046c9ec502037d763079550948b3b1ce79b25f91016f78478c279201",
    "evidence/warm-only/heavy_run.txt":
        "84b52da2c1585c963ea99acfc8f30bbe8ae9b6ca8f356a6ef95215c2191768af",
}
INDEPENDENT_REPRO_EVIDENCE = {
    "evidence/independent-repro/README.md":
        "99c4b141599d4da572a62a43edd9f90dcf259132805ec2b765dff2e8ca5a30ef",
    "evidence/independent-repro/heavy_run.txt":
        "820ca86b00649423436d551aee2750f5561914af5d2edda5f9e5ec8cc8fa035a",
    "evidence/independent-repro/log_comparison.json":
        "446eb29474e52e86a5ca68c2dcd9491faa82aaa1bebcbde45768086004db8fc8",
    "evidence/independent-repro/log_comparison.txt":
        "5d1a6be12e60b12e6938a308c1a545c0d4afb44faacf38ea0e3c9090b50a823a",
    "evidence/independent-repro/post_run_check.txt":
        "2a3aef2335e2aaf90f99ecc5b7e59b6658017cf99945d475d1717479f686be05",
    "evidence/independent-repro/precheck.json":
        "9c4a82f88d9d482a382e34fd808f5d2a33dc87a76091992ba7c899a5c7aedb3d",
    "evidence/independent-repro/precheck.txt":
        "c51cf3f8a707cf90db7c7448d5845ddb961029b74b4005d41957b694a2f29091",
    "evidence/independent-repro/repro_result.json":
        "9332085e727c9ba992e6c3c239763fbde2180d587f669841bf50d5213281b198",
    "evidence/independent-repro/repro_result.txt":
        "badb592d6840f2502bd320223696cf8b4cd811ae0e07b3ffa7904774369e3d30",
    "evidence/independent-repro/vm_identities.json":
        "1bea37f7322836e3b0ad2ed53077ea3797696d2ce09bc16e8bfbdabe4de347ff",
    "evidence/independent-repro/vm_identities.txt":
        "40de9649aa8c54742633341068bc55f443baf6624b18f47a297463e7f2ce61bc",
}


def sha_path(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require(path: Path, label: str) -> str:
    if path.is_symlink() or not path.is_file():
        raise SystemExit(f"missing or symlinked {label}: {path}")
    return sha_path(path)


def check_expected(expected: dict[str, str], label: str) -> dict[str, str]:
    out = {}
    for rel, want in sorted(expected.items()):
        got = require(LANE / rel, label)
        if got != want:
            raise SystemExit(f"{label} hash mismatch: {rel} {got} != {want}")
        out[rel] = got
    return out


def build_pins() -> dict:
    lane_sources = check_expected(LANE_SOURCES, "lane source")
    fixture_sources = check_expected(FIXTURE_SOURCES, "fixture source")
    reference_sources = check_expected(REFERENCE_SOURCES, "reference source")
    frozen_model = check_expected(FROZEN_MODEL, "frozen model")
    manifests = check_expected(PROVENANCE_MANIFESTS, "provenance manifest")
    failed = check_expected(FAILED_EVIDENCE, "failed evidence")
    warm = check_expected(WARM_EVIDENCE, "warm evidence")
    repro = check_expected(INDEPENDENT_REPRO_EVIDENCE, "independent repro evidence")

    deps = {}
    for target, info in sorted(STAGE_DEPENDENCIES.items()):
        root_dep = ROOT / info["source"]
        got = require(root_dep, "published dependency")
        if got != info["sha256"]:
            raise SystemExit(
                f"published dependency hash mismatch: {info['source']} {got} != {info['sha256']}")
        deps[target] = {"source": info["source"], "sha256": got}

    models = {}
    for path in sorted((LANE / "scripts").glob("*.py")):
        rel = path.relative_to(LANE).as_posix()
        models[rel] = require(path, "model source")
    tests = {}
    for path in sorted((LANE / "tests").glob("*.py")):
        rel = path.relative_to(LANE).as_posix()
        tests[rel] = require(path, "test source")

    return {
        "schema": 2,
        "scope": (
            "components/pipe portable public candidate pins: verified corrected "
            "sources, published IPC stage dependency, frozen lineage fixture, "
            "provenance manifests and key failed evidence, warm-only host evidence"
        ),
        "lane_sources": lane_sources,
        "stage_dependencies": deps,
        "fixture_sources": fixture_sources,
        "reference_sources": reference_sources,
        "frozen_model": frozen_model,
        "provenance_manifests": manifests,
        "provenance_failed_evidence": failed,
        "warm_evidence": warm,
        "independent_repro_evidence": repro,
        "model_sources": models,
        "test_sources": tests,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    pins = build_pins()
    target = LANE / "pins.json"
    text = json.dumps(pins, indent=2, sort_keys=True) + "\n"
    if args.check:
        if target.is_symlink() or not target.is_file() or target.read_text(encoding="utf-8") != text:
            raise SystemExit("pins.json stale or missing")
        print(
            f"pins: PASS lane_sources={len(pins['lane_sources'])} "
            f"deps={len(pins['stage_dependencies'])} "
            f"models={len(pins['model_sources'])} tests={len(pins['test_sources'])} "
            f"manifests={len(pins['provenance_manifests'])} "
            f"failed_evidence={len(pins['provenance_failed_evidence'])} "
            f"repro_evidence={len(pins['independent_repro_evidence'])}")
        return 0
    target.write_text(text, encoding="utf-8")
    print(
        f"pins: WROTE lane_sources={len(pins['lane_sources'])} "
        f"deps={len(pins['stage_dependencies'])} "
        f"models={len(pins['model_sources'])} tests={len(pins['test_sources'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
