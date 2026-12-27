#!/usr/bin/env python3
"""Validate exact native test-list and VM summaries from gated Blood output."""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("kind", choices=["list", "vm"])
    parser.add_argument("log")
    parser.add_argument("identities")
    args = parser.parse_args()
    log = Path(args.log).read_text(encoding="utf-8", errors="replace").splitlines()
    identities = json.loads(Path(args.identities).read_text(encoding="utf-8"))
    if "expected_qualified_sorted" in identities:
        expected = identities["expected_qualified_sorted"]
    else:
        expected = identities["test_identities"]["qualified_sorted"]
    expected = sorted(expected)
    if args.kind == "list":
        listed = []
        summary = None
        for line in log:
            match = re.match(r"^(.+?) \(depth \d+, .+\) native$", line.strip())
            if match:
                listed.append(match.group(1))
            if line.startswith("ok listed="):
                summary = line.strip()
        if summary is None:
            print("FAIL missing test --list summary", file=sys.stderr)
            return 1
        if listed != expected:
            missing = sorted(set(expected) - set(listed))
            extra = sorted(set(listed) - set(expected))
            print(
                f"FAIL test identities count={len(listed)} expected={len(expected)} "
                f"missing={missing[:5]} extra={extra[:5]}", file=sys.stderr
            )
            return 1
        wanted = (
            f"ok listed={len(expected)} picked={len(expected)} executed=0 passed=0 "
            "failed=0 skipped=0 refused=0"
        )
        if summary != wanted:
            print(f"FAIL list summary {summary!r} != {wanted!r}", file=sys.stderr)
            return 1
        print(f"PASS test-list identities={len(expected)} summary={summary}")
        return 0
    summary = None
    failed_lines = [line for line in log if re.match(r"^(FAIL|err|not ok)", line.strip())]
    for line in log:
        if line.startswith("ok listed="):
            summary = line.strip()
    if summary is None:
        print("FAIL missing VM summary", file=sys.stderr)
        return 1
    expected_summary = (
        f"ok listed=0 picked={len(expected)} executed={len(expected)} "
        f"passed={len(expected)} failed=0 skipped=0 refused=0"
    )
    if summary != expected_summary or failed_lines:
        print(
            f"FAIL VM summary {summary!r} expected {expected_summary!r} "
            f"failed_lines={failed_lines[:3]}", file=sys.stderr
        )
        return 1
    print(f"PASS VM tests={len(expected)} summary={summary}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
