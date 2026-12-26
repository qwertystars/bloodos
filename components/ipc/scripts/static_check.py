#!/usr/bin/env python3
"""Lightweight source-hygiene checks for components/ipc.

This is not a Blood compiler or type checker. It verifies lane-owned static boundaries:
no heap/std/FFI/syscall dependencies in the no-heap core and standalone demo, balanced
delimiters, unique public function names, empty package capabilities, and test/demo
presence. Compiler check/lint/tests and standalone build are run separately by test.sh
through the serial heavy gate, not by this script.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CORE = ROOT / "ipc.blood"
DEMO = ROOT / "demo.blood"
TESTS = ROOT / "ipc_tests.blood"
PACKAGE = ROOT / "package.blood"

FORBIDDEN = re.compile(
    r"\b(Vec|Box|String|std\.|libc|unsafe|extern|syscall|asm|include_str|include_bytes)\b"
)
FUNC_DEF = re.compile(r"^(?:pub\s+|priv\s+)?fn\s+([A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)?)\s*\(")
PUBLIC_FUNC = re.compile(r"^pub\s+fn\s+([A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)?)\s*\(")


def strip_line_comments_and_strings(text: str) -> str:
    out = []
    for line in text.splitlines():
        # Comments in this lane use //; strings are short and contain no //.
        line = line.split("//", 1)[0]
        line = re.sub(r'"(?:\\.|[^"\\])*"', '""', line)
        out.append(line)
    return "\n".join(out)


def check_delimiters(path: Path) -> list[str]:
    text = strip_line_comments_and_strings(path.read_text(encoding="utf-8"))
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
                errors.append(f"{path.name}:{line}: unmatched {ch}")
                break
    if stack and not errors:
        errors.append(f"{path.relative_to(ROOT)}: unclosed delimiters: {''.join(stack)}")
    return errors


def main() -> int:
    errors: list[str] = []
    for path in (CORE, DEMO, TESTS, PACKAGE):
        if not path.is_file():
            errors.append(f"missing {path.relative_to(ROOT)}")
    if errors:
        print("\n".join(f"FAIL {e}" for e in errors))
        return 1

    for path in (CORE, DEMO, TESTS, PACKAGE):
        errors.extend(check_delimiters(path))

    core_text = CORE.read_text(encoding="utf-8")
    demo_text = DEMO.read_text(encoding="utf-8")
    tests_text = TESTS.read_text(encoding="utf-8")
    package_text = PACKAGE.read_text(encoding="utf-8")

    for path, text in ((CORE, core_text), (DEMO, demo_text)):
        code = strip_line_comments_and_strings(text)
        for match in FORBIDDEN.finditer(code):
            errors.append(f"{path.relative_to(ROOT)}: forbidden token {match.group(0)!r}")
        if re.search(r"(?m)^test\s+\"", text):
            errors.append(f"{path.relative_to(ROOT)}: test syntax is host-test only")

    if not re.search(r"\bcaps\s*:\s*\[\s*\]", package_text):
        errors.append("package.blood: package must remain caps: []")
    if "entry: \"ipc.demo.main\"" not in package_text:
        errors.append("package.blood: missing ipc.demo.main entry")
    if not re.search(r"pub fn main\(\)\s*->\s*u8", demo_text):
        errors.append("demo.blood: missing standalone pub fn main() -> u8")
    if not re.search(r"(?m)^namespace ipc;", core_text):
        errors.append("ipc.blood: missing namespace ipc;")
    for path, text in ((CORE, core_text), (TESTS, tests_text), (DEMO, demo_text)):
        for line_no, line in enumerate(text.splitlines(), 1):
            if re.match(r"^fn\s", line):
                errors.append(f"{path.name}:{line_no}: top-level fn needs pub or priv")
    if len(re.findall(r'(?m)^test\s+"', tests_text)) < 9:
        errors.append("ipc_tests.blood: expected at least 9 tests")

    seen: dict[str, int] = {}
    for line_no, line in enumerate(core_text.splitlines(), 1):
        match = PUBLIC_FUNC.match(line)
        if match:
            name = match.group(1)
            if name in seen:
                errors.append(
                    f"ipc.blood:{line_no}: duplicate public function {name} (first at {seen[name]})"
                )
            seen[name] = line_no
    for required in (
        "Realm.create_endpoint",
        "Realm.grant",
        "Realm.revoke",
        "Realm.send",
        "Realm.receive",
        "Realm.wait",
        "Realm.cancel_wait",
        "Realm.wait_status",
        "Realm.close_endpoint",
        "Realm.audit",
    ):
        if required not in seen:
            errors.append(f"ipc.blood: missing required public operation {required}")

    # Required operations must be exercised by tests or demo (coarse static wiring).
    usage_text = tests_text + "\n" + demo_text
    for required in (
        "Realm.create_endpoint",
        "Realm.grant",
        "Realm.revoke",
        "Realm.send",
        "Realm.receive",
        "Realm.wait",
        "Realm.cancel_wait",
        "Realm.wait_status",
        "Realm.close_endpoint",
        "Realm.audit",
    ):
        method = required.split(".", 1)[-1]
        if re.search(rf"\.{re.escape(method)}\s*\(", usage_text) is None:
            errors.append(f"ipc.blood: required operation {required} not referenced by tests/demo")

    if errors:
        print("\n".join(f"FAIL {e}" for e in errors))
        return 1

    print("PASS files: package.blood ipc.blood ipc_tests.blood demo.blood")
    print(f"PASS delimiters balanced in {len((CORE, DEMO, TESTS, PACKAGE))} source files")
    print("PASS no heap/std/FFI/syscall tokens in ipc.blood and demo.blood")
    print("PASS package caps: [] and standalone demo main present")
    print(f"PASS unique public operations: {len(seen)}")
    print(f"PASS host test declarations: {len(re.findall(r'(?m)^test\s+\"', tests_text))}")
    print("PASS public operations referenced by tests/demo")
    print("SCOPE static source hygiene only; compiler check/lint/tests/build are run by test.sh")
    return 0


if __name__ == "__main__":
    sys.exit(main())
