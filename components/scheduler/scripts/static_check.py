#!/usr/bin/env python3
"""Lightweight, read-only static checks for components/scheduler.

This is not a Blood compiler/type checker and does not replace the deferred serial slot
`blood check`, `blood lint`, VM tests, or standalone build/run. It verifies lane structure,
forbidden no-heap/no-std tokens in core source (after stripping comments), delimiter balance,
guide size, and absence of generated clutter.
"""
from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]


def strip_line_comments(text: str) -> str:
    out = []
    for line in text.splitlines():
        out.append(line.split("//", 1)[0])
    return "\n".join(out)


def check_balance(path: pathlib.Path, text: str) -> list[str]:
    cleaned = strip_line_comments(text)
    pairs = {"{": "}", "[": "]", "(": ")"}
    stack: list[str] = []
    errors: list[str] = []
    for ch in cleaned:
        if ch in pairs:
            stack.append(ch)
        elif ch in pairs.values():
            if not stack or pairs[stack[-1]] != ch:
                errors.append(f"{path.name}: unmatched closing {ch!r}")
                return errors
            stack.pop()
    if stack:
        errors.append(f"{path.name}: unclosed delimiters {''.join(stack)}")
    return errors


def main() -> int:
    errors: list[str] = []
    required = [
        "scheduler.blood",
        "scheduler_tests.blood",
        "demo.blood",
        "package.blood",
        "test.sh",
        "README.md",
        "AGENTS.md",
        "HANDOFF.md",
        "blood-lint.json",
        "scripts/static_check.py",
    ]
    for rel in required:
        if not (ROOT / rel).is_file():
            errors.append(f"missing required file: {rel}")

    if (ROOT / "AGENTS.md").is_file() and (ROOT / "AGENTS.md").stat().st_size > 8192:
        errors.append("AGENTS.md exceeds 8 KiB guide cap")
    if (ROOT / "package.blood").is_file():
        pkg = (ROOT / "package.blood").read_text()
        if 'caps: []' not in pkg:
            errors.append("package.blood must declare caps: []")
        if 'entry: "scheduler.demo.main"' not in pkg:
            errors.append("package.blood must declare entry scheduler.demo.main")

    bloods = ["scheduler.blood", "scheduler_tests.blood", "demo.blood", "package.blood"]
    for name in bloods:
        path = ROOT / name
        if not path.is_file():
            continue
        text = path.read_text()
        errors.extend(check_balance(path, text))
        if "\t" in text:
            errors.append(f"{name}: tab character found")
        if path.suffix == ".blood" and "let mut" in strip_line_comments(text):
            errors.append(f"{name}: `let mut` is outside the lane style")

    core = ROOT / "scheduler.blood"
    if core.is_file():
        cleaned = strip_line_comments(core.read_text())
        forbidden = [
            (r"\bstd\.", "std service reference"),
            (r"\bVec\b", "Vec/heap type"),
            (r"\bBox\b", "Box/heap type"),
            (r"\bString\b", "String/heap type"),
            (r"\buse\b", "use import"),
            (r"\bextern\b", "extern/FFI"),
            (r"\bsyscall\b", "host syscall"),
            (r"\blibc\b", "libc reference"),
            (r"#\[", "attribute"),
        ]
        for pattern, label in forbidden:
            if re.search(pattern, cleaned):
                errors.append(f"scheduler.blood: forbidden {label} ({pattern})")

    for path in ROOT.rglob("*"):
        if path.is_dir() and path.name == "__pycache__":
            errors.append(f"generated __pycache__ present: {path.relative_to(ROOT)}")
        if path.is_file() and path.suffix in {".o", ".so", ".a"}:
            errors.append(f"generated binary present: {path.relative_to(ROOT)}")

    if errors:
        for err in errors:
            print(f"FAIL {err}", file=sys.stderr)
        return 1
    print("PASS scheduler static checks: lane files, package caps, delimiter balance, "
          "no-heap/no-std core tokens, guide size, and clean tree (not a compiler check)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
