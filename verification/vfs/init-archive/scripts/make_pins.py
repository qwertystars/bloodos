#!/usr/bin/env python3
"""Generate or verify portable package pins from bundled snapshots.

No compiler/build/VM/QEMU. Reads only files inside this package and writes
source/pins.json and pins.json (or checks them). Dependency identities come
from the bundled input snapshots; the publication lane separately verifies
those snapshots against the actual upstream sources.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from root import find_checkout_root  # noqa: E402

BASE = Path(__file__).resolve().parent.parent
ROOT = find_checkout_root(BASE)
SOURCE = BASE / "source"
FIN = BASE / "fixtures"
EVIDENCE = BASE / "evidence"

DEPENDENCIES = {
    "init_archive": {
        "source": "inputs/init_archive.blood",
        "origin": "team-init-archive-fix corrected parser source snapshot",
        "note": (
            "byte-identical read-only corrected init_archive parser snapshot; "
            "no tracked parser path exists yet"
        ),
    },
    "vfs": {
        "source": "inputs/vfs.blood",
        "origin": "components/vfs/vfs.blood",
        "note": "byte-identical read-only published components/vfs host VFS API snapshot",
    },
}


def sha_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def sha_path(path: Path) -> str:
    return sha_bytes(path.read_bytes())


def tree(base: Path) -> dict[str, str]:
    if not base.is_dir():
        return {}
    out: dict[str, str] = {}
    for path in sorted(base.rglob("*")):
        if path.is_file() and not path.is_symlink():
            out[path.relative_to(base).as_posix()] = sha_path(path)
    return out


def source_pins() -> dict:
    deps = {}
    for name, meta in DEPENDENCIES.items():
        path = BASE / meta["source"]
        if not path.is_file() or path.is_symlink():
            raise FileNotFoundError(f"missing bundled dependency snapshot: {meta['source']}")
        deps[name] = {
            "source": meta["source"],
            "origin": meta["origin"],
            "sha256": sha_path(path),
            "note": meta["note"],
        }
    return {"schema": "team-init-vfs-pins-v1", "dependencies": deps}


def test_names() -> list[str]:
    text = (SOURCE / "init_vfs_tests.blood").read_text(encoding="utf-8")
    cleaned = "\n".join(line.split("//", 1)[0] for line in text.splitlines())
    return re.findall(r'^\s*test\s+"([^"]+)"\s*\{', cleaned, re.MULTILINE)


def top_pins() -> dict:
    sp = source_pins()
    stage = BASE / "stage"
    if not (stage / "MANIFEST.sha256").is_file() or not (stage / "stage.json").is_file():
        raise FileNotFoundError("stage missing; run scripts/stage.py --replace first")
    own = ("blood-lint.json", "demo.blood", "init_vfs.blood",
           "init_vfs_fixtures.blood", "init_vfs_tests.blood", "package.blood")
    source_hashes = {name: sha_path(SOURCE / name) for name in own}
    # source/pins.json is generated deterministically by this same script.
    source_pins_text = json.dumps(sp, indent=2, sort_keys=True) + "\n"
    source_hashes["pins.json"] = sha_bytes(source_pins_text.encode("utf-8"))
    names = test_names()
    if not names or len(names) != len(set(names)):
        raise ValueError("invalid native test identity discovery")
    demo_hash = source_hashes["demo.blood"]
    pkg_sha_path = EVIDENCE / "runtime-run2" / "pkg-sha256.txt"
    runtime_pkg = {}
    if pkg_sha_path.is_file():
        for line in pkg_sha_path.read_text(encoding="utf-8").splitlines():
            parts = line.split()
            if len(parts) == 2:
                runtime_pkg[parts[1].split("/")[-1]] = parts[0]
    demo_delta = {
        "correction": (
            "DEMO_PATH fixed array [u8; 5] const replaces materialized "
            "b\"a/b/f\" slice literal for direct-x64 standalone"
        ),
        "source_demo_sha256": demo_hash,
        "runtime_run2_demo_sha256": runtime_pkg.get("demo.blood"),
        "matches_runtime_run2": demo_hash == runtime_pkg.get("demo.blood"),
        "fixed_array_marker": 'priv const DEMO_PATH: [u8; 5] = b"a/b/f";'
        in (SOURCE / "demo.blood").read_text(encoding="utf-8"),
    }
    return {
        "schema": 1,
        "scope": (
            "isolated portable init_vfs public publication candidate derived from "
            "frozen team-init-vfs-ready plus team-init-vfs-runtime run2 fixed-array "
            "demo correction; warm host-process evidence carried, not rerun; no "
            "booted-OS/QEMU/kernel/extraction/device/security/compatibility claim"
        ),
        "dependency_sources": sp["dependencies"],
        "source_files": source_hashes,
        "fixtures": {
            "manifest_sha256": sha_path(FIN / "MANIFEST.json"),
            "manifest_sha256_file": sha_path(FIN / "MANIFEST.sha256"),
            "fixture_count": len(list(FIN.glob("*.newc"))),
        },
        "stage": {
            "schema": "team-init-vfs-public-stage-v1",
            "manifest_sha256": sha_path(stage / "MANIFEST.sha256"),
            "stage_json_sha256": sha_path(stage / "stage.json"),
            "marker_sha256": sha_path(stage / ".team-init-vfs-public-stage"),
            "package": tree(stage / "package"),
        },
        "test_identities": {
            "namespace": "init_vfs.tests",
            "count": len(names),
            "ordered": names,
            "qualified_sorted": sorted(f"init_vfs.tests.{n}" for n in names),
            "source_sha256": source_hashes["init_vfs_tests.blood"],
        },
        "demo_delta": demo_delta,
        "frozen_snapshots": tree(BASE / "inputs" / "frozen"),
        "preserved_evidence": tree(EVIDENCE / "preserved"),
        "runtime_evidence": {
            "run1": tree(EVIDENCE / "runtime-run1"),
            "run2": tree(EVIDENCE / "runtime-run2"),
            "binding_sha256": (
                sha_path(EVIDENCE / "runtime-binding.json")
                if (EVIDENCE / "runtime-binding.json").is_file() else None
            ),
        },
        "embedded_review_authorship": (
            "UNKNOWN: preserved REVIEW.md hashes are exact; authorship and "
            "independence are not established and are not claimed"
        ),
        "independent_runtime_reproduction": False,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--write-source-pins", action="store_true")
    args = ap.parse_args()
    sp = source_pins()
    sp_text = json.dumps(sp, indent=2, sort_keys=True) + "\n"
    if args.write_source_pins:
        (SOURCE / "pins.json").write_text(sp_text, encoding="utf-8")
        print(f"pins: WROTE source/pins.json dependencies={len(sp['dependencies'])}")
        return 0
    try:
        top = top_pins()
    except Exception as exc:
        print(f"pins: FAIL {exc}", file=sys.stderr)
        return 2
    top_text = json.dumps(top, indent=2, sort_keys=True) + "\n"
    src_path = SOURCE / "pins.json"
    top_path = BASE / "pins.json"
    if args.check:
        problems = []
        if not src_path.is_file() or src_path.is_symlink():
            problems.append("source/pins.json missing")
        elif src_path.read_text(encoding="utf-8") != sp_text:
            problems.append("source/pins.json drift")
        if not top_path.is_file() or top_path.is_symlink():
            problems.append("pins.json missing")
        elif top_path.read_text(encoding="utf-8") != top_text:
            problems.append("pins.json drift")
        if problems:
            print("pins: FAIL " + "; ".join(problems), file=sys.stderr)
            return 1
        print(
            "pins: PASS "
            f"dependencies={len(sp['dependencies'])} "
            f"source_files={len(top['source_files'])} "
            f"tests={top['test_identities']['count']} "
            f"runtime_demo_match={top['demo_delta']['matches_runtime_run2']}"
        )
        return 0
    src_path.write_text(sp_text, encoding="utf-8")
    top_path.write_text(top_text, encoding="utf-8")
    print(
        "pins: WROTE "
        f"dependencies={len(sp['dependencies'])} "
        f"source_files={len(top['source_files'])} "
        f"tests={top['test_identities']['count']} "
        f"runtime_demo_match={top['demo_delta']['matches_runtime_run2']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
