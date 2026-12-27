#!/usr/bin/env python3
"""Permanent demo contract/regression for the fdtable candidate.

Checks the standalone demo's no-std invariants, single-failure main convention
(the original `match (try run())` was rejected because `run` declares two
failure types; wildcard catch defaults would trigger SilentCatch), traces every
demo `need(...)` assertion through the host model, and reproduces the old
demo rejection via the owning compile-conventions validator.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import re
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
LANE = HERE.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import compile_conventions as cc  # noqa: E402
import native_assertions as na  # noqa: E402

TOKENS = [
    "namespace fdtable.demo;",
    "pub fn main() -> u8",
    "priv fn run() -> () fails { fdtable.FdError, vfs.VfsError }",
    "priv fn run_checked() -> () fails { fdtable.FdError }",
    "match (try run_checked())",
    "run()?",
    "fdtable.FdError.InvalidConfig",
    "fdtable.FD_CLOEXEC",
    "let demo_name: [u8; 1] = [102u8]",
    "store.create_file(owner, root, demo_name)?",
    "vfs.Path.from_bytes(demo_name)?",
    "t.set_offset(store, fd0, 7u64)?",
    "let report = t.exec(mut store)?",
    "report.closed_fds == 2u64 && report.released_ofds == 1u64",
    "t.fd_count() == 0u64 && t.ofd_count() == 0u64",
    "t.audit(store).count == 0u64 && store.audit().count == 0u64",
]


def check_lane(lane: Path):
    lane = Path(lane)
    errors = []
    checks = {}
    path = lane / "demo.blood"
    if not path.is_file():
        payload = {"schema": 1, "ok": False, "checks": {"sources_present": False},
                   "errors": ["demo.blood missing"]}
        return {"sources_present": False}, ["demo.blood missing"], payload, [
            "FAIL sources_present", "ERROR demo.blood missing",
            "demo-contract: FAIL errors=1"]
    text = path.read_text(encoding="utf-8")
    code = cc.strip_comments_strings(text)
    missing = [t for t in TOKENS if t not in code]
    checks["demo_required_tokens"] = not missing
    if missing:
        errors.append(f"demo.blood missing tokens: {missing}")

    checks["old_multi_error_main_absent"] = "match (try run())" not in code
    if not checks["old_multi_error_main_absent"]:
        errors.append("demo.blood still uses multi-failure `match (try run())`")

    # F19: direct b"..." literal arguments under [u8] slots coerce to a temporary
    # str whose owning-buffer type glue direct-x64 standalone rejects.
    has_direct_byte_literal = bool(re.search(r'(?<![A-Za-z0-9_])b"', code))
    checks["demo_fixed_byte_array_no_direct_byte_literals"] = not has_direct_byte_literal
    if has_direct_byte_literal:
        errors.append(
            "demo.blood direct byte literal on standalone path risks temporary str/type glue (F19); "
            "use a fixed byte array local")

    # Catch arm must re-raise rather than silently return an exit code.
    catch_block = "catch {\n        _ => fail fdtable.FdError.InvalidConfig,"
    checks["run_checked_rethrows_typed_failure"] = catch_block in text
    if not checks["run_checked_rethrows_typed_failure"]:
        errors.append("demo.blood run_checked must re-raise typed failure, not swallow")

    for pattern, label in (
        (r"\bstd\.", "std"), (r"\bVec\b", "Vec"), (r"\bBox\b", "Box"),
        (r"\bString\b", "String"), (r"\bsyscall\b", "syscall"),
        (r"\blibc\b", "libc"),
    ):
        if re.search(pattern, code):
            errors.append(f"demo.blood forbidden token: {label}")

    # Trace all demo need(...) assertions with the model.
    payload, lines = na.run_all(lane)
    demo = [r for r in payload["results"] if r["file"] == "demo.blood"]
    demo_ok = bool(demo) and demo[0]["ok"] and demo[0]["assertions"] == 10
    checks["demo_need_model_trace_10_pass"] = demo_ok
    if not demo_ok:
        errors.append(f"demo model trace failed: {demo}")

    # Reproduce the original multi-error try rejection against preserved input.
    baseline = lane / "provenance" / "reviewed-lane"
    if (baseline / "demo.blood").is_file() and (baseline / "fdtable.blood").is_file():
        _bchecks, berrors, _defs = cc.check_lane(baseline)
        baseline_demo = [e for e in berrors if e.startswith("demo.blood:") and "failure types" in e]
        checks["preserved_baseline_demo_multi_try_rejected"] = bool(baseline_demo)
        if not baseline_demo:
            errors.append("compile conventions failed to reject preserved baseline demo")
    else:
        checks["preserved_baseline_demo_multi_try_rejected"] = None

    payload_out = {
        "schema": 1,
        "scope": "host-static demo contract and model-trace regression; not compiler/native evidence",
        "ok": not errors,
        "checks": checks,
        "errors": errors,
        "demo_assertions": demo[0]["trace"] if demo and demo[0].get("ok") else [],
        "demo_source_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "compile_conventions_demo_ok": checks["demo_need_model_trace_10_pass"],
    }
    out_lines = [
        f"{'PASS' if v else 'FAIL'} {k}" if isinstance(v, bool)
        else f"INFO {k}={v}"
        for k, v in checks.items()
    ] + [f"ERROR {e}" for e in errors] + [
        f"demo-contract: {'PASS' if not errors else 'FAIL'} errors={len(errors)}"
    ]
    return checks, errors, payload_out, out_lines


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--lane", type=Path, default=None)
    parser.add_argument("--no-evidence", action="store_true")
    args = parser.parse_args(argv)
    lane = (args.lane or LANE).resolve()
    _checks, errors, payload, lines = check_lane(lane)
    text = "\n".join(lines) + "\n"
    if not args.no_evidence:
        ev = lane / "evidence"
        ev.mkdir(parents=True, exist_ok=True)
        (ev / "demo_contract.json").write_text(
            json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        (ev / "demo_contract.txt").write_text(text, encoding="utf-8")
    print(text, end="")
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
