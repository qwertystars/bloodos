#!/usr/bin/env python3
"""Enforce exact heavy-run check/lint/list/VM/demo summaries and binary hash.

Modes validate captured pinned Blood output:
- `check`: exactly `ok: check`
- `lint`: exactly `ok: 0 lint findings`
- `list`: exact sorted 16 qualified native identities plus exact
  `ok listed=16 picked=16 executed=0 passed=0 failed=0 skipped=0 refused=0`
- `vm`: exactly `ok listed=0 picked=16 executed=16 passed=16 failed=0 skipped=0 refused=0`
- `demo`: static ELF markers, one canonical `<sha256>  fdtable-demo-x64` line,
  and (when supplied) hash equality against the actual built binary/expected pin
- `selftest`: synthetic accept/tamper-reject regression suite (no compiler)

This is output verification, not compiler/native execution itself.
"""
from __future__ import annotations

import argparse
import hashlib
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
LANE = HERE.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import static_check  # noqa: E402

LIST_HEADER = "query-v2 test scope=reaching"
HASH_RE = re.compile(r"^([0-9a-f]{64})  fdtable-demo-x64$", re.MULTILINE)
SUMMARY_RE = re.compile(
    r"^ok listed=(\d+) picked=(\d+) executed=(\d+) passed=(\d+) failed=(\d+) "
    r"skipped=(\d+) refused=(\d+)$")
ELF_MARKERS = [
    "fdtable-demo-x64: ELF 64-bit LSB executable, x86-64, version 1 (SYSV), statically linked, stripped",
    "There is no dynamic section in this file.",
    "not a dynamic executable",
    "ldd_exit=1",
    "standalone_run_exit=0",
]


def expected_identities() -> list[str]:
    names = static_check.EXPECTED_TESTS
    if len(names) != 16 or len(set(names)) != 16:
        raise SystemExit(f"static_check.EXPECTED_TESTS must hold 16 unique names, got {len(names)}")
    return sorted(f"fdtable.tests.{name} (depth 0, Direct) native" for name in names)


def expected_list_summary() -> str:
    n = len(expected_identities())
    return f"ok listed={n} picked={n} executed=0 passed=0 failed=0 skipped=0 refused=0"


def expected_vm_summary() -> str:
    n = len(expected_identities())
    return f"ok listed=0 picked={n} executed={n} passed={n} failed=0 skipped=0 refused=0"


def _nonempty_lines(text: str) -> list[str]:
    return [line.strip() for line in text.splitlines() if line.strip()]


def validate_check(text: str) -> list[str]:
    lines = _nonempty_lines(text)
    if lines != ["ok: check"]:
        return [f"check output must be exactly ['ok: check'], got {lines[:5]}"]
    return []


def validate_lint(text: str) -> list[str]:
    lines = _nonempty_lines(text)
    if lines != ["ok: 0 lint findings"]:
        return [f"lint output must be exactly ['ok: 0 lint findings'], got {lines[:5]}"]
    return []


def validate_list(text: str) -> list[str]:
    errors = []
    lines = _nonempty_lines(text)
    if not lines:
        return ["empty test-list output"]
    expected = expected_identities()
    summary = expected_list_summary()
    if lines[-1] != summary:
        errors.append(f"list summary mismatch: last={lines[-1]!r} expected={summary!r}")
    body = lines[:-1]
    if body and body[0] == LIST_HEADER:
        body = body[1:]
    if body != expected:
        missing = sorted(set(expected) - set(body))
        extra = sorted(set(body) - set(expected))
        errors.append(
            f"test-list identity mismatch count={len(body)} expected={len(expected)} "
            f"missing={missing[:4]} extra={extra[:4]} ordered={body == expected}")
    if len(set(body)) != len(body):
        errors.append("test-list contains duplicate identities")
    if any(not line.endswith(" native") for line in body):
        errors.append("test-list contains malformed identity line")
    return errors


def validate_vm(text: str) -> list[str]:
    errors = []
    lines = _nonempty_lines(text)
    summary = expected_vm_summary()
    if lines != [summary]:
        bad = [ln for ln in lines if re.match(r"^(FAIL|err|not ok|error:)", ln)]
        errors.append(
            f"VM output must be exactly [{summary!r}], got {lines[:5]} bad={bad[:3]}")
    return errors


def validate_demo(text: str, binary: Path | None = None,
                  expected_hash: str | None = None) -> tuple[list[str], str | None]:
    errors = []
    hashes = HASH_RE.findall(text)
    if len(hashes) != 1:
        errors.append(f"demo binary hash lines must be exactly one, found {len(hashes)}")
    digest = hashes[0] if len(hashes) == 1 else None
    for marker in ELF_MARKERS:
        if marker not in text:
            errors.append(f"demo output missing marker {marker!r}")
    if "sha256" in text.lower() and "sha256sum" not in text.lower() and digest is None:
        pass
    if expected_hash is not None:
        if not re.fullmatch(r"[0-9a-f]{64}", expected_hash):
            errors.append("expected demo hash is not 64 lowercase hex")
        elif digest is not None and digest != expected_hash:
            errors.append(f"demo binary hash mismatch: {digest} != {expected_hash}")
    if binary is not None:
        if binary.is_symlink() or not binary.is_file():
            errors.append(f"demo binary missing or symlink: {binary.name}")
        else:
            actual = hashlib.sha256(binary.read_bytes()).hexdigest()
            if digest is not None and digest != actual:
                errors.append(f"demo log hash {digest} != built binary hash {actual}")
    return errors, digest


def selftest() -> tuple[bool, list[str]]:
    rows = []

    def add(name: str, ok: bool, detail: str = ""):
        rows.append({"name": name, "ok": bool(ok), "detail": detail})

    expected = expected_identities()
    add("expected_identities_16_unique",
        len(expected) == 16 and len(set(expected)) == 16)
    valid_list = "\n".join([LIST_HEADER, *expected, expected_list_summary()]) + "\n"
    add("list_valid_accepted", not validate_list(valid_list))
    # Header optional perhaps; test without header too.
    add("list_valid_no_header_accepted",
        not validate_list("\n".join([*expected, expected_list_summary()]) + "\n"))
    add("list_missing_identity_rejected",
        bool(validate_list("\n".join([*expected[:-1], expected_list_summary()]))))
    add("list_extra_identity_rejected",
        bool(validate_list("\n".join([*expected, "fdtable.tests.extra (depth 0, Direct) native",
                                      expected_list_summary()]))))
    add("list_wrong_order_rejected",
        bool(validate_list("\n".join([*list(reversed(expected)), expected_list_summary()]))))
    add("list_duplicate_identity_rejected",
        bool(validate_list("\n".join([*expected[:-1], expected[0], expected_list_summary()]))))
    add("list_wrong_summary_rejected",
        bool(validate_list("\n".join([*expected, "ok listed=15 picked=15 executed=0 passed=0 failed=0 skipped=0 refused=0"]))))
    add("list_extra_line_rejected",
        bool(validate_list(valid_list + "unexpected\n")))
    valid_vm = expected_vm_summary() + "\n"
    add("vm_valid_accepted", not validate_vm(valid_vm))
    add("vm_wrong_summary_rejected",
        bool(validate_vm("ok listed=0 picked=15 executed=15 passed=15 failed=0 skipped=0 refused=0\n")))
    add("vm_failure_line_rejected",
        bool(validate_vm("FAIL test\n" + valid_vm)))
    add("check_valid_accepted", not validate_check("ok: check\n"))
    add("check_extra_rejected", bool(validate_check("ok: check\nextra\n")))
    add("lint_valid_accepted", not validate_lint("ok: 0 lint findings\n"))
    add("lint_warning_rejected",
        bool(validate_lint("x: advice lint[unused_local]\nok: 0 lint findings\n")))
    demo_ok = "\n".join([
        ELF_MARKERS[0], ELF_MARKERS[1], ELF_MARKERS[2],
        "ldd_exit=1", "standalone_run_exit=0",
        "a" * 64 + "  fdtable-demo-x64",
    ]) + "\n"
    add("demo_valid_accepted",
        not validate_demo(demo_ok, expected_hash="a" * 64)[0])
    add("demo_wrong_hash_rejected",
        bool(validate_demo(demo_ok, expected_hash="b" * 64)[0]))
    add("demo_malformed_hash_rejected",
        bool(validate_demo(demo_ok.replace("a" * 64, "a" * 63))[0]))
    add("demo_duplicate_hash_rejected",
        bool(validate_demo(demo_ok + "b" * 64 + "  fdtable-demo-x64\n", expected_hash="a" * 64)[0]))
    add("demo_missing_marker_rejected",
        bool(validate_demo(demo_ok.replace("standalone_run_exit=0", "standalone_run_exit=1"))[0]))
    add("demo_missing_hash_rejected",
        bool(validate_demo("\n".join(ELF_MARKERS) + "\n")[0]))
    ok = all(r["ok"] for r in rows)
    lines = [f"{'PASS' if r['ok'] else 'FAIL'} {r['name']}" +
             (f" {r['detail']}" if r["detail"] and not r["ok"] else "") for r in rows]
    lines.append(f"check-heavy-selftest: {'PASS' if ok else 'FAIL'} controls={len(rows)}")
    return ok, lines


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["check", "lint", "list", "vm", "demo", "selftest"])
    parser.add_argument("path", nargs="?")
    parser.add_argument("--binary", type=Path)
    parser.add_argument("--expected")
    args = parser.parse_args(argv)
    if args.mode == "selftest":
        ok, lines = selftest()
        print("\n".join(lines))
        return 0 if ok else 1
    if not args.path:
        parser.error("path required")
    path = Path(args.path)
    if not path.is_file():
        print(f"FAIL missing output log: {path.name}", file=sys.stderr)
        return 1
    text = path.read_text(encoding="utf-8", errors="replace")
    if args.mode == "check":
        errors = validate_check(text)
        msg = "check summary exact"
    elif args.mode == "lint":
        errors = validate_lint(text)
        msg = "lint 0 findings exact"
    elif args.mode == "list":
        errors = validate_list(text)
        msg = f"test-list identities=16 summary={expected_list_summary()}"
    elif args.mode == "vm":
        errors = validate_vm(text)
        msg = f"VM tests=16 summary={expected_vm_summary()}"
    else:
        errors, digest = validate_demo(text, args.binary, args.expected)
        msg = f"demo binary hash={digest} markers=ok"
    if errors:
        for err in errors:
            print(f"FAIL {err}", file=sys.stderr)
        return 1
    print(f"PASS {msg}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
