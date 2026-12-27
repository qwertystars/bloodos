#!/usr/bin/env python3
"""Verify clean snapshot identity, original hashes, production immutability, and privacy."""
from __future__ import annotations

import hashlib
import json
import pathlib
import re
import sys

PACKAGE = pathlib.Path(__file__).resolve().parents[1]
REPO = pathlib.Path(__file__).resolve().parents[4]

EXPECTED_INPUTS = {
    "inputs/frozen/clock.blood":
        "ea2a4678dc897708cf15de241033d2f763bd89f1d22e4a29a8f4082b47f41e85",
    "inputs/frozen/scheduler.blood":
        "0812d76eaf126f08dae810c57d218580a71640391a8c9fde46f1a70c57d6112c",
    "inputs/frozen/clock_tests.blood":
        "0fc380ad2318b6d7e1a26ff6dc50029986580371795e000585fa65095809151d",
    "inputs/fixed/clock.blood":
        "ea2a4678dc897708cf15de241033d2f763bd89f1d22e4a29a8f4082b47f41e85",
    "inputs/fixed/scheduler.blood":
        "81b6c3adfb2ca5c4ce12399602613a8f53852472b1b60d92230bb3a9086c6c79",
    "inputs/fixed/clock_tests.blood":
        "567c5de866f2c979d902023c2c9c382dba9866fffa1817140a11667480c392e8",
}
SNAPSHOT_ROOTS = (
    "inputs",
    "prototype",
    "scripts",
    "tests",
    "evidence/runtime-run1",
    "evidence/runtime-run2",
    "evidence/runtime-runner",
)
RUNTIME_EVIDENCE_FILES = ("evidence/runtime-binding.json",)
EXPECTED_PRODUCTION = {
    "components/scheduler/scheduler.blood":
        "4b8a60e0eb0894aac9d87e2c6945ff759ed91c27861ed7dbacdadde50e9005ef",
    "components/scheduler/scheduler_tests.blood":
        "bbb78980e545b137518f2a0316e39e6ff4ae3ef637ad29b2767c679ab5f84409",
    "components/scheduler/test.sh":
        "2c32c4aa450166c013e64ccfe59d733cfe3e11e5df8dac587e5fc19c72a5d96e",
    "components/scheduler/scripts/static_check.py":
        "57f20089f4ca459631be3ebcde3dda6ea1b9c868f71020c416b552a61eab0d78",
    "components/scheduler/package.blood":
        "58ae4a69ad8ae668bfec4c1a8078bab0129e429df71acb58feb1e72a4b7d7d2d",
    "components/scheduler/demo.blood":
        "d1e486c58df33285c991d34b5c8176a801203dcad132598a9e85763b8ca9023a",
}
PRIVACY_PATTERNS = [
    ("home path", re.compile("/" + "home" + "/")),
    ("owner username", re.compile("sri" + "jan", re.IGNORECASE)),
    ("ignored scratch root", re.compile(r"\." + "bloodos")),
    ("external scratch marker", re.compile("open" + "code|/" + "tmp/|\\." + "cache/")),
    ("private key block", re.compile("BEGIN [A-Z ]*" + "PRIVATE " + "KEY")),
]


def sha256(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify() -> tuple[list[str], dict]:
    errors: list[str] = []
    if not (PACKAGE / "snapshot" / "MANIFEST.sha256").is_file():
        return ["missing snapshot/MANIFEST.sha256"], {}
    if not (PACKAGE / "pins.json").is_file():
        return ["missing pins.json"], {}
    manifest_lines = (PACKAGE / "snapshot" / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
    manifest = {}
    order = []
    for line in manifest_lines:
        if not line.strip():
            continue
        if "  " not in line:
            errors.append(f"malformed manifest line: {line!r}")
            continue
        digest, rel = line.split("  ", 1)
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            errors.append(f"invalid manifest digest: {rel}")
        if rel in manifest:
            errors.append(f"duplicate manifest path: {rel}")
        manifest[rel] = digest
        order.append(rel)
    if order != sorted(order):
        errors.append("manifest paths are not sorted")
    actual = {}
    for root in SNAPSHOT_ROOTS:
        for path in sorted((PACKAGE / root).rglob("*")):
            if path.is_symlink():
                errors.append(f"symlink in snapshot tree: {path.relative_to(PACKAGE)}")
                continue
            if path.is_dir():
                if path.name == "__pycache__":
                    errors.append(f"generated __pycache__ present: {path.relative_to(PACKAGE)}")
                continue
            rel = path.relative_to(PACKAGE).as_posix()
            if "__pycache__" in path.parts or path.suffix in {".pyc", ".pyo"}:
                errors.append(f"generated artifact present: {rel}")
                continue
            actual[rel] = sha256(path)
    for rel in RUNTIME_EVIDENCE_FILES:
        path = PACKAGE / rel
        if path.is_symlink():
            errors.append(f"symlink in snapshot ledger: {rel}")
            continue
        if not path.is_file():
            errors.append(f"missing snapshot ledger: {rel}")
            continue
        actual[rel] = sha256(path)
    for rel in sorted(set(manifest) - set(actual)):
        errors.append(f"manifest lists missing file: {rel}")
    for rel in sorted(set(actual) - set(manifest)):
        errors.append(f"snapshot has unlisted file: {rel}")
    for rel in sorted(set(manifest) & set(actual)):
        if manifest[rel] != actual[rel]:
            errors.append(f"snapshot hash mismatch: {rel}")
    for rel, expected in EXPECTED_INPUTS.items():
        actual_hash = actual.get(rel)
        if actual_hash != expected:
            errors.append(f"original input hash mismatch for {rel}: {actual_hash}")
        if manifest.get(rel) != expected:
            errors.append(f"manifest does not pin original hash for {rel}")
    for rel, expected in EXPECTED_PRODUCTION.items():
        path = REPO / rel
        if not path.is_file():
            errors.append(f"production file missing: {rel}")
            continue
        digest = sha256(path)
        if digest != expected:
            errors.append(f"production scheduler baseline changed: {rel}")
    pins = json.loads((PACKAGE / "pins.json").read_text(encoding="utf-8"))
    if pins.get("schema") != 1:
        errors.append("pins.json schema mismatch")
    if pins.get("manifest") != "snapshot/MANIFEST.sha256":
        errors.append("pins.json manifest path mismatch")
    if pins.get("manifest_sha256") != sha256(PACKAGE / "snapshot" / "MANIFEST.sha256"):
        errors.append("pins.json manifest digest mismatch")
    pinned_inputs = pins.get("inputs", {})
    if pinned_inputs != {k: v for k, v in actual.items() if k.startswith("inputs/")}:
        errors.append("pins.json input hashes do not match snapshot")
    pinned_proto = pins.get("prototype", {})
    if pinned_proto != {k: v for k, v in actual.items() if k.startswith("prototype/")}:
        errors.append("pins.json prototype hashes do not match snapshot")
    pinned_scripts = pins.get("scripts", {})
    if pinned_scripts != {k: v for k, v in actual.items() if k.startswith("scripts/")}:
        errors.append("pins.json scripts hashes do not match snapshot")
    pinned_tests = pins.get("tests", {})
    if pinned_tests != {k: v for k, v in actual.items() if k.startswith("tests/")}:
        errors.append("pins.json tests hashes do not match snapshot")
    pinned_runtime = pins.get("runtime_evidence", {})
    if pinned_runtime != {k: v for k, v in actual.items() if k.startswith("evidence/runtime-")}:
        errors.append("pins.json runtime evidence hashes do not match snapshot")
    pinned_prod = pins.get("production_scheduler", {})
    if pinned_prod != EXPECTED_PRODUCTION:
        errors.append("pins.json production hashes do not match expected clean baseline")
    return errors, {"manifest_files": len(manifest), "actual_files": len(actual)}


def privacy_scan() -> list[str]:
    errors: list[str] = []
    for path in sorted(PACKAGE.rglob("*")):
        if path.is_dir():
            if path.name == "__pycache__":
                errors.append(f"generated __pycache__ present: {path.relative_to(PACKAGE)}")
            continue
        if path.is_symlink():
            errors.append(f"symlink present: {path.relative_to(PACKAGE)}")
            continue
        if path.suffix in {".pyc", ".pyo"}:
            errors.append(f"generated artifact present: {path.relative_to(PACKAGE)}")
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            errors.append(f"non-text file present: {path.relative_to(PACKAGE)}")
            continue
        rel = path.relative_to(PACKAGE).as_posix()
        for label, pattern in PRIVACY_PATTERNS:
            if pattern.search(text):
                errors.append(f"privacy scan matched {label} in {rel}")
    return errors


def main() -> int:
    errors, info = verify()
    errors.extend(privacy_scan())
    if errors:
        for err in errors:
            print(f"FAIL {err}")
        return 1
    print(f"PASS snapshot/verify: {info['manifest_files']} pinned files, original hashes, "
          "production baseline unchanged, pins consistent, privacy clean, no generated artifacts")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
