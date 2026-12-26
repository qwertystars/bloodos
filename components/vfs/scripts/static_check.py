#!/usr/bin/env python3
"""Lightweight source-hygiene checks for components/vfs.

This is not a Blood compiler or type checker and does not run any Blood code.
It checks lane-owned static boundaries only: no heap/std/FFI/syscall tokens in
the no-heap core and standalone demo, balanced delimiters, unique public
functions, required model/test coverage markers, empty package capabilities,
and docs/evidence presence. Compiler check/lint/VM tests/standalone build are
run separately by test.sh through the serial heavy gate.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CORE = ROOT / "vfs.blood"
DEMO = ROOT / "demo.blood"
TESTS = ROOT / "vfs_tests.blood"
PACKAGE = ROOT / "package.blood"
LINT = ROOT / "blood-lint.json"
DOC_FILES = [
    "README.md",
    "AGENTS.md",
    "HANDOFF.md",
    "evidence/README.md",
    "test.sh",
    "scripts/static_check.py",
]

FORBIDDEN = re.compile(
    r"\b(Vec|Box|String|std\.|libc|unsafe|extern|syscall|asm|include_str|include_bytes|malloc|ffi)\b"
)
PUBLIC_FUNC = re.compile(r"^pub\s+fn\s+([A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)?)\s*\(")
TOP_FN = re.compile(r"^fn\s")


def strip_line_comments_and_strings(text: str) -> str:
    out = []
    for line in text.splitlines():
        cleaned = []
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
                    cleaned.append('"')
                    cleaned.append('"')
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
    for path in (CORE, DEMO, TESTS, PACKAGE, LINT):
        if not path.is_file():
            errors.append(f"missing {path.relative_to(ROOT)}")
    for rel in DOC_FILES:
        if not (ROOT / rel).is_file():
            errors.append(f"missing {rel}")
    if errors:
        print("\n".join(f"FAIL {e}" for e in errors))
        return 1

    for path in (CORE, DEMO, TESTS, PACKAGE):
        errors.extend(check_delimiters(path))

    core_text = CORE.read_text(encoding="utf-8")
    demo_text = DEMO.read_text(encoding="utf-8")
    tests_text = TESTS.read_text(encoding="utf-8")
    package_text = PACKAGE.read_text(encoding="utf-8")
    readme_text = (ROOT / "README.md").read_text(encoding="utf-8")
    lint_text = LINT.read_text(encoding="utf-8")

    for path, text in ((CORE, core_text), (DEMO, demo_text)):
        code = strip_line_comments_and_strings(text)
        for match in FORBIDDEN.finditer(code):
            errors.append(f"{path.relative_to(ROOT)}: forbidden token {match.group(0)!r}")
        if re.search(r'(?m)^test\s+"', text):
            errors.append(f"{path.relative_to(ROOT)}: test syntax is host-test only")
    for path, text in ((CORE, core_text), (DEMO, demo_text)):
        if re.search(r"\[\s*\]", strip_line_comments_and_strings(text)):
            errors.append(f"{path.relative_to(ROOT)}: empty slice literal is not standalone-safe")
    for path, text in ((CORE, core_text), (TESTS, tests_text), (DEMO, demo_text)):
        for line_no, line in enumerate(text.splitlines(), 1):
            if TOP_FN.match(line):
                errors.append(f"{path.name}:{line_no}: top-level fn needs pub or priv")
    if re.search(r"\bMap\b|\bSet\b|\bmalloc\b", strip_line_comments_and_strings(core_text)):
        errors.append("vfs.blood: forbidden heap/collection token")

    if not re.search(r"\bcaps\s*:\s*\[\s*\]", package_text):
        errors.append("package.blood: package must remain caps: []")
    if 'entry: "vfs.demo.main"' not in package_text:
        errors.append("package.blood: missing vfs.demo.main entry")
    if package_text.count("caps: []") < 1:
        errors.append("package.blood: missing capability declaration")
    if not re.search(r"pub fn main\(\)\s*->\s*u8", demo_text):
        errors.append("demo.blood: missing standalone pub fn main() -> u8")
    if not re.search(r"(?m)^namespace vfs;", core_text):
        errors.append("vfs.blood: missing namespace vfs;")
    if not re.search(r"(?m)^namespace vfs\.tests;", tests_text):
        errors.append("vfs_tests.blood: missing namespace vfs.tests;")
    if not re.search(r"(?m)^namespace vfs\.demo;", demo_text):
        errors.append("demo.blood: missing namespace vfs.demo;")
    if re.search(r"\bstd\.|\bVec\b|\bString\b", strip_line_comments_and_strings(tests_text)):
        errors.append("vfs_tests.blood: tests must stay bounded/no-heap")

    if '"large_copy_struct"' not in lint_text or '"unwired_export"' not in lint_text:
        errors.append("blood-lint.json: expected scoped large_copy_struct/unwired_export allowances")
    if re.search(r'"[^"]+"\s*,\s*"', lint_text):
        allow_block = re.search(r'"allow"\s*:\s*\[(.*?)\]', lint_text, re.S)
        if not allow_block:
            errors.append("blood-lint.json: missing allow list")
        else:
            allowed = set(re.findall(r'"([^"]+)"', allow_block.group(1)))
            if allowed - {"large_copy_struct", "unwired_export"}:
                errors.append(f"blood-lint.json: widened allowances {sorted(allowed)}")

    seen: dict[str, int] = {}
    for line_no, line in enumerate(core_text.splitlines(), 1):
        match = PUBLIC_FUNC.match(line)
        if match:
            name = match.group(1)
            if name in seen:
                errors.append(
                    f"vfs.blood:{line_no}: duplicate public function {name} "
                    f"(first at {seen[name]})"
                )
            seen[name] = line_no
    required_ops = (
        "Vfs.new",
        "Vfs.resolve_path",
        "Vfs.open_path",
        "Vfs.create_dir",
        "Vfs.create_file",
        "Vfs.create_symlink",
        "Vfs.create_magic_link",
        "Vfs.mount_dir",
        "Vfs.grant",
        "Vfs.close_handle",
        "Vfs.handle_info",
        "Vfs.audit",
        "Path.from_bytes",
        "ResolvePolicy.normal",
        "ResolvePolicy.beneath",
        "ResolvePolicy.in_root",
    )
    for required in required_ops:
        if required not in seen:
            errors.append(f"vfs.blood: missing required public operation {required}")
    usage_text = tests_text + "\n" + demo_text
    for required in required_ops:
        method = required.split(".", 1)[-1]
        if re.search(rf"\.{re.escape(method)}\s*\(", usage_text) is None:
            errors.append(f"vfs.blood: required operation {required} not referenced by tests/demo")

    test_count = len(re.findall(r'(?m)^test\s+"', tests_text))
    if test_count < 10:
        errors.append("vfs_tests.blood: expected at least 10 test blocks")
    for marker in (
        "ResolveMode.Beneath",
        "ResolveMode.InRoot",
        "ResolveMode.Normal",
        "RootEscape",
        "MountBoundary",
        "SymlinkLoop",
        "SymlinksDenied",
        "MagicLinkDenied",
        "RevokedHandle",
        "StaleHandle",
        "WrongHolder",
        "RightMissing",
        "RightsEscalation",
        "NotDirectory",
        "NotFound",
        "EmptyPath",
        "NameTooLong",
        "PathTooLong",
        "InvalidName",
        "InvalidSymlink",
        "InvalidPolicy",
        "AlreadyExists",
        "HandleLimit",
        "NodeLimit",
        "MountLimit",
        "mount_crossings",
        "symlinks_followed",
        "no_xdev",
        "no_symlinks",
        "no_magic_links",
        "follow_final_symlink",
        "require_directory",
        "symlink_budget",
        "audit",
    ):
        if marker not in tests_text:
            errors.append(f"vfs_tests.blood: missing behavioral coverage marker {marker}")

    for citation in (
        "path_resolution(7)",
        "openat2(2)",
        "symlink(7)",
        "open_by_handle_at(2)",
        "pathname lookup",
        "open_how",
    ):
        if citation not in readme_text:
            errors.append(f"README.md: missing primary-source citation {citation}")
    if "not" not in readme_text.lower():
        errors.append("README.md: missing explicit non-claims")

    if errors:
        print("\n".join(f"FAIL {e}" for e in errors))
        print("RESULT: FAIL (static source/interface audit)")
        return 1

    print("PASS files: package.blood vfs.blood vfs_tests.blood demo.blood")
    print("PASS delimiters balanced in 4 Blood source files")
    print("PASS no heap/std/FFI/syscall tokens in vfs.blood and demo.blood")
    print("PASS no test syntax or empty slice literals in guest core/demo")
    print("PASS package caps: [] and standalone vfs.demo.main present")
    print(f"PASS unique public functions: {len(seen)}")
    print(f"PASS required core operations and test/demo wiring: {len(required_ops)}")
    print(f"PASS host test declarations: {test_count} with behavioral markers")
    print("PASS primary-source citations and lane docs present")
    print("SCOPE static source hygiene only; compiler check/lint/tests/build run separately by test.sh")
    return 0


if __name__ == "__main__":
    sys.exit(main())
