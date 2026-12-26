#!/usr/bin/env python3
"""Generate pins.json for verification/sessions/bounded-storage.

Hashes current read-only inputs, compiler pin, upstream provenance evidence,
and deterministic combined-oracle output bytes. Writes only this lane's
pins.json and a temporary lane-local stage directory that is removed.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import compare_lib as lib  # noqa: E402

WORK = lib.WORK
ROOT = lib.ROOT


def oracle_output_hashes(out_dir: Path) -> dict[str, str]:
    hashes: dict[str, str] = {}
    for path in sorted(out_dir.rglob("*")):
        if path.is_file() and not path.is_symlink():
            hashes[path.relative_to(out_dir).as_posix()] = lib.sha256_file(path)
    return dict(sorted(hashes.items()))


def main() -> int:
    comp = lib.load_manifest()
    if comp.get("schema") != lib.COMPARISON_SCHEMA:
        raise SystemExit("make_pins: comparison manifest schema mismatch")
    _identity_records, identity_failures = lib.expected_test_identities(comp)
    if identity_failures:
        raise SystemExit(
            "make_pins: comparison manifest test identities invalid: "
            + "; ".join(identity_failures[:5])
        )
    inputs = lib.collect_inputs(comp)
    provenance = lib.collect_provenance(comp)
    compiler = lib.current_compiler()
    if compiler is None:
        raise SystemExit(f"make_pins: missing pinned compiler {lib.COMPILER_REL}")

    tmp = lib.STAGE / "pins-oracle-tmp"
    if tmp.exists():
        shutil.rmtree(tmp)
    tmp.parent.mkdir(parents=True, exist_ok=True)
    try:
        proc = subprocess.run(
            [sys.executable, "-B", str(lib.SCRIPTS / "oracle.py"), "--out", str(tmp)],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise SystemExit(f"make_pins: oracle failed: {proc.stdout}\n{proc.stderr}")
        oracle_outputs = oracle_output_hashes(tmp)
        if "oracle.json" not in oracle_outputs:
            raise SystemExit("make_pins: oracle.json missing")
    finally:
        if tmp.exists():
            shutil.rmtree(tmp)

    pins = {
        "schema": lib.PINS_SCHEMA,
        "scope": "Pinned read-only inputs and deterministic oracle outputs for portable isolated host-first comparison",
        "policy_separation_mode": comp["policy_separation"]["mode"],
        "compiler": compiler,
        "expected_tests": {
            variant["name"]: variant["expected_tests"]
            for variant in comp["variants"]
        },
        "test_identities_sha256": lib.test_identities_sha(comp),
        "inputs_sha256": inputs,
        "provenance_sha256": provenance,
        "oracle_outputs_sha256": oracle_outputs,
    }
    lib.write_json(lib.PINS_PATH, pins)
    print(f"make_pins: wrote {lib.PINS_PATH.relative_to(ROOT)} inputs={len(inputs)} oracle_files={len(oracle_outputs)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
