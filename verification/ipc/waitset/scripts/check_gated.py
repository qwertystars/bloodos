#!/usr/bin/env python3
"""Validate exact warm-only gated criteria for verification/ipc/waitset.

Checks the owning run's logs for exact check/lint/test-list/VM-test/standalone
demo criteria. No compiler or heavy work is performed here.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import candidate_lib as cl  # noqa: E402


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def check_step(ev: Path, step: str) -> list[str]:
    errors: list[str] = []
    if step == "check":
        text = read(ev / "check.log")
        if "ok: check" not in text:
            errors.append("check.log missing 'ok: check'")
    elif step == "lint":
        text = read(ev / "lint.log")
        if "ok: 0 lint findings" not in text:
            errors.append("lint.log missing 'ok: 0 lint findings'")
        if re.search(r"(warning|advice) lint\[", text):
            errors.append("lint.log contains lint findings")
    elif step == "test-list":
        text = read(ev / "test-list.log")
        expected_summary = (
            "ok listed=13 picked=13 executed=0 passed=0 failed=0 skipped=0 refused=0"
        )
        if expected_summary not in text:
            errors.append("test-list.log missing exact 13-test summary")
        names = re.findall(
            r"^waitset\.tests\.(.+) \(depth 0, Direct\) native$", text, re.MULTILINE
        )
        # `blood test --list` emits names in sorted order; static discovery
        # checks declaration order separately. Compare exact identity sets and
        # uniqueness here.
        if (len(names) != 13 or len(set(names)) != 13
                or sorted(names) != sorted(cl.EXPECTED_TEST_NAMES)):
            errors.append(
                f"test-list names differ: count={len(names)} unique={len(set(names))} "
                f"missing={[n for n in cl.EXPECTED_TEST_NAMES if n not in names]} "
                f"extra={[n for n in names if n not in cl.EXPECTED_TEST_NAMES]}"
            )
    elif step == "test-vm":
        text = read(ev / "test-vm.log")
        expected_summary = (
            "ok listed=0 picked=13 executed=13 passed=13 failed=0 skipped=0 refused=0"
        )
        if expected_summary not in text:
            errors.append("test-vm.log missing exact 13/13 VM summary")
    elif step == "build":
        text = read(ev / "build.log")
        if "ok: built waitset.demo.main" not in text:
            errors.append("build.log missing standalone demo build success")
        binary = read(ev / "binary.txt")
        if "ELF 64-bit LSB executable" not in binary:
            errors.append("binary is not ELF64 executable")
        if "statically linked" not in binary:
            errors.append("binary is not statically linked")
        if "There is no dynamic section" not in binary:
            errors.append("binary has a dynamic section")
        for line in binary.splitlines():
            parts = line.split()
            if parts and parts[0] == "LOAD":
                if len(parts) < 8:
                    errors.append(f"unparsed LOAD line: {line.strip()}")
                elif "W" in parts[-2]:
                    errors.append(f"writable LOAD segment: {line.strip()}")
    elif step == "demo-run":
        text = read(ev / "demo-run.log")
        if "demo_exit=0" not in text:
            errors.append("demo-run.log missing demo_exit=0")
    elif step == "status":
        text = read(ev / "status.txt")
        for needle in (
            "status=PASS",
            "check=ok",
            "lint_findings=0",
            "test_list=13",
            "vm_tests=13/13",
            "standalone_demo_exit=0",
            "scratch=cleaned",
        ):
            if needle not in text:
                errors.append(f"status.txt missing {needle}")
    else:
        errors.append(f"unknown step: {step}")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--ev", required=True)
    parser.add_argument("--step", required=True)
    args = parser.parse_args()
    errors = check_step(Path(args.ev), args.step)
    if errors:
        for err in errors:
            print(f"gated-criteria FAIL {args.step}: {err}", file=sys.stderr)
        return 1
    print(f"gated-criteria PASS {args.step}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
