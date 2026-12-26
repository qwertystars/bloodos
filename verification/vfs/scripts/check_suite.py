#!/usr/bin/env python3
"""Lightweight static checks for verification/vfs/.

This is a read-only source-hygiene audit, not a Blood compiler or test run. It
checks that the independent suite exists, stays in-memory/self-contained,
covers the requested semantic areas and typed errors, ends every test with a
clean audit assertion, and that the gated harness preserves checkout-private
.bloodos scratch containment. It never invokes the compiler or modifies files.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
LANE = HERE.parent
TESTS = LANE / "tests" / "independent_tests.blood"
HARNESS = LANE / "test.sh"
README = LANE / "README.md"
EVIDENCE = LANE / "evidence" / "README.md"

FORBIDDEN_CODE = re.compile(
    r"\b(Vec|Box|String|std\.|std::|libc|unsafe|extern|syscall|asm|ffi|malloc|open_file|read_file|write_file)\b"
)
HOST_PROBE_LITERAL = re.compile(
    r'b?"[^"\n]*/(?:proc|sys|dev|home|tmp|etc|var|usr)/'
)
REQUIRED_MARKERS = (
    "ResolveMode.Normal",
    "ResolveMode.Beneath",
    "ResolveMode.InRoot",
    "RootEscape",
    "MountBoundary",
    "SymlinkLoop",
    "SymlinksDenied",
    "MagicLinkDenied",
    "StaleHandle",
    "RevokedHandle",
    "WrongHolder",
    "RightMissing",
    "RightsEscalation",
    "InvalidRights",
    "NotDirectory",
    "NotFound",
    "EmptyPath",
    "NameTooLong",
    "PathTooLong",
    "InvalidPath",
    "InvalidName",
    "InvalidSymlink",
    "InvalidPolicy",
    "AlreadyExists",
    "InvalidConfig",
    "InvalidPrincipal",
    "NodeLimit",
    "HandleLimit",
    "MountLimit",
    "mount_crossings",
    "symlinks_followed",
    "MAX_SYMLINK_FOLLOWS",
    "follow_final_symlink",
    "require_directory",
    "no_xdev",
    "no_symlinks",
    "no_magic_links",
    "symlink_budget",
    "audit",
)


def strip_comments_and_strings(text: str) -> str:
    out: list[str] = []
    for line in text.splitlines():
        cleaned: list[str] = []
        i = 0
        in_string = False
        while i < len(line):
            ch = line[i]
            if in_string:
                if ch == "\\" and i + 1 < len(line):
                    i += 2
                    continue
                if ch == '"':
                    in_string = False
                i += 1
                continue
            if ch == '"':
                in_string = True
                i += 1
                continue
            if ch == "/" and i + 1 < len(line) and line[i + 1] == "/":
                break
            cleaned.append(ch)
            i += 1
        out.append("".join(cleaned))
    return "\n".join(out)


def check_delimiters(text: str) -> list[str]:
    pairs = {")": "(", "]": "[", "}": "{"}
    stack: list[str] = []
    errors: list[str] = []
    line = 1
    for ch in text:
        if ch == "\n":
            line += 1
        elif ch in "([{":
            stack.append(ch)
        elif ch in ")]}":
            if not stack or stack.pop() != pairs[ch]:
                errors.append(f"line {line}: unmatched {ch}")
                break
    if stack and not errors:
        errors.append("unclosed delimiters: " + "".join(stack))
    return errors


def main() -> int:
    errors: list[str] = []
    for path in (TESTS, HARNESS, README, EVIDENCE):
        if not path.is_file():
            errors.append(f"missing {path.relative_to(LANE.parent.parent)}")
    if errors:
        print("\n".join(f"FAIL {e}" for e in errors))
        return 1

    tests_raw = TESTS.read_text(encoding="utf-8")
    tests_code = strip_comments_and_strings(tests_raw)
    harness = HARNESS.read_text(encoding="utf-8")
    readme = README.read_text(encoding="utf-8")

    errors.extend(f"tests: {e}" for e in check_delimiters(tests_code))
    if not re.search(r"(?m)^namespace vfs\.verify;", tests_raw):
        errors.append("tests: missing namespace vfs.verify;")
    if not re.search(r"(?m)^priv fn path\(", tests_raw):
        errors.append("tests: missing bounded path fixture helper")
    if not re.search(r"(?m)^priv fn policy\(", tests_raw):
        errors.append("tests: missing bounded policy fixture helper")

    blocks = re.split(r'(?m)^test\s+"', tests_raw)[1:]
    test_count = len(blocks)
    if test_count < 8:
        errors.append(f"tests: expected at least 8 independent test blocks, found {test_count}")
    for index, block in enumerate(blocks, 1):
        title = block.split('"', 1)[0]
        if "audit().count == 0u64" not in block:
            errors.append(f"tests: block {index} ({title}) lacks clean audit assertion")

    for match in FORBIDDEN_CODE.finditer(tests_code):
        errors.append(f"tests: forbidden code token {match.group(0)!r}")
    for match in HOST_PROBE_LITERAL.finditer(tests_raw):
        errors.append(f"tests: host/external filesystem probe literal {match.group(0)!r}")

    for marker in REQUIRED_MARKERS:
        if marker not in tests_code:
            errors.append(f"tests: missing required marker {marker}")

    with_limits = ("NodeLimit" in tests_code and "HandleLimit" in tests_code
                   and "MountLimit" in tests_code and "counts()" in tests_code)
    if not with_limits:
        errors.append("tests: missing atomic limit/count checks")

    for token in (
        "BLOODOS_WORKSPACE_ROOT",
        "BLOODOS_VFS_VERIFY_WORK",
        "BLOODOS_VFS_VERIFY_CACHE",
        ".bloodos",
        "trap cleanup EXIT",
        "independent_tests.blood",
        "blood",
        "check_suite.py",
        "static_check.py",
    ):
        if token not in harness:
            errors.append(f"test.sh: missing containment/input token {token}")
    if "heavy_job.py" not in readme or "not yet" not in readme.lower():
        errors.append("README.md: missing deferred single-slot/no-pass-claim statement")
    if "no host filesystem" not in tests_raw.lower() and "no host filesystem" not in readme.lower():
        errors.append("README/tests: missing no-host-filesystem-probe statement")

    if errors:
        print("\n".join(f"FAIL {e}" for e in errors))
        print("RESULT: FAIL (verification/vfs static suite audit)")
        return 1

    print(f"PASS independent test blocks: {test_count}")
    print(f"PASS required typed/semantic markers: {len(REQUIRED_MARKERS)}")
    print("PASS balanced delimiters in independent_tests.blood")
    print("PASS no heap/std/FFI/syscall or host-filesystem probe tokens in suite")
    print("PASS every test block asserts clean audit")
    print("PASS harness preserves .bloodos scratch containment and pinned inputs")
    print("PASS README records deferred runtime and no-pass-claim status")
    print("SCOPE static suite/harness audit only; Blood compiler and VM tests are deferred")
    return 0


if __name__ == "__main__":
    sys.exit(main())
