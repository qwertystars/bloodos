#!/usr/bin/env python3
"""Lightweight read-only static checks for the team-fd-table lane.

Not a Blood compiler/type checker. Checks required lane structure, package
purity, delimiter balance, forbidden heap/std/FFI tokens in the core, API/test/
primary-source anchors, published VFS pin identity, and generated clutter.
"""
from __future__ import annotations

import hashlib
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
LANE = HERE.parent
ROOT = LANE.parents[2]

PUBLISHED_VFS = ROOT / "components" / "vfs" / "vfs.blood"
PUBLISHED_VFS_SHA = "5705fffdab608e36726a835f4b7dc86cb84ba0bbeb7b5bb095031bfcce99d184"

REQUIRED = [
    "package.blood",
    "fdtable.blood",
    "fdtable_tests.blood",
    "demo.blood",
    "blood-lint.json",
    "README.md",
    "PRIMARY-SOURCE.md",
    "INVARIANTS.md",
    "FAILURES.md",
    "STATUS.md",
    "HANDOFF.md",
    "scripts/static_check.py",
    "scripts/fd_model.py",
    "scripts/oracle.py",
    "scripts/run_fixtures.py",
    "scripts/make_pins.py",
    "scripts/stage.py",
    "scripts/verify_lightweight.py",
    "tests/test_oracle.py",
    "fixtures/regressions.json",
    "evidence/earliest_failures.txt",
    "evidence/pre_correction/fd_model_baseline.py",
    "evidence/pre_correction/fdtable_baseline.blood",
]


def strip_comments(text: str) -> str:
    out = []
    in_block = False
    for line in text.splitlines():
        buf = ""
        i = 0
        while i < len(line):
            if in_block:
                if line[i:i + 2] == "*/":
                    in_block = False
                    i += 2
                elif line[i:i + 2] == "/*":
                    i += 2
                else:
                    i += 1
            elif line[i:i + 2] == "/*":
                in_block = True
                i += 2
            elif line[i:i + 2] == "//":
                break
            else:
                buf += line[i]
                i += 1
        out.append(buf)
    return "\n".join(out)


def check_balance(path: Path, text: str) -> list[str]:
    cleaned = strip_comments(text)
    pairs = {"}": "{", "]": "[", ")": "("}
    stack: list[str] = []
    in_string = False
    i = 0
    while i < len(cleaned):
        ch = cleaned[i]
        if in_string:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
        elif ch in "{[(":
            stack.append(ch)
        elif ch in ")]}":
            if not stack or stack[-1] != pairs[ch]:
                return [f"{path.name}: unmatched closing {ch!r}"]
            stack.pop()
        i += 1
    if in_string:
        return [f"{path.name}: unterminated string"]
    if stack:
        return [f"{path.name}: unclosed delimiters {''.join(stack)}"]
    return []


def main() -> int:
    errors: list[str] = []
    for rel in REQUIRED:
        if not (LANE / rel).is_file():
            errors.append(f"missing required file: {rel}")

    if PUBLISHED_VFS.is_file():
        got = hashlib.sha256(PUBLISHED_VFS.read_bytes()).hexdigest()
        if got != PUBLISHED_VFS_SHA:
            errors.append(f"published components/vfs/vfs.blood changed: {got}")
    else:
        errors.append("published components/vfs/vfs.blood missing")

    pkg = LANE / "package.blood"
    if pkg.is_file():
        text = pkg.read_text(encoding="utf-8")
        if "caps: []" not in text:
            errors.append("package.blood must declare caps: []")
        if 'entry: "fdtable.demo.main"' not in text:
            errors.append("package.blood must declare entry fdtable.demo.main")
        if 'name: "fdtable"' not in text:
            errors.append("package.blood must declare name fdtable")

    bloods = ["fdtable.blood", "fdtable_tests.blood", "demo.blood", "package.blood"]
    for name in bloods:
        path = LANE / name
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8")
        errors.extend(check_balance(path, text))
        if "\t" in text:
            errors.append(f"{name}: tab character found")
        cleaned = strip_comments(text)
        if "let mut" in cleaned:
            errors.append(f"{name}: `let mut` is outside lane style")

    baseline_source = LANE / "evidence/pre_correction/fdtable_baseline.blood"
    if baseline_source.is_file():
        errors.extend(check_balance(baseline_source, baseline_source.read_text(encoding="utf-8")))

    core = LANE / "fdtable.blood"
    if core.is_file():
        text = core.read_text(encoding="utf-8")
        cleaned = strip_comments(text)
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
            (r"\.unwrap_or\(", "Option.unwrap_or outside subset"),
        ]
        for pattern, label in forbidden:
            if re.search(pattern, cleaned):
                errors.append(f"fdtable.blood: forbidden {label} ({pattern})")
        anchors = [
            "namespace fdtable;",
            "pub const MAX_FDS: u64 = 16u64;",
            "pub const MAX_OFDS: u64 = 16u64;",
            "pub const O_CLOEXEC: u64 = 524288u64;",
            "pub const FD_CLOEXEC: u64 = 1u64;",
            "pub enum FdError {",
            "pub struct FdTable {",
            "pub fn FdTable.new(",
            "pub fn FdTable.open(",
            "pub fn FdTable.attach(",
            "pub fn FdTable.dup(",
            "pub fn FdTable.dup2(",
            "pub fn FdTable.dup3(",
            "pub fn FdTable.dup_fd(",
            "pub fn FdTable.close(",
            "pub fn FdTable.get_fd_flags(",
            "pub fn FdTable.set_fd_flags(",
            "pub fn FdTable.offset(",
            "pub fn FdTable.set_offset(",
            "pub fn FdTable.advance_offset(",
            "pub fn FdTable.exec(",
            "pub fn FdTable.audit(",
            "let masked = flags & FD_CLOEXEC",
            "if flags != 0u64 && flags != O_CLOEXEC",
            "if current == U64_MAX {",
            "fail FdError.GenerationExhausted",
            "store.open_path(t.owner, dir, path, policy, rights)?",
            "store.close_handle(t.owner, ofd_rec.handle)?",
            "store.handle_info(t.owner, t.ofds[ofd_idx].handle)?",
            "if old.number == new_number {",
            "fail FdError.InvalidArgument",
            "fail FdError.HandleAlreadyOpen",
            "fail FdError.OffsetOverflow",
        ]
        for anchor in anchors:
            if anchor not in text:
                errors.append(f"fdtable.blood: missing anchor {anchor!r}")
        if "std" in cleaned.split("namespace")[1].split(";", 1)[1] and "std." in cleaned:
            errors.append("fdtable.blood: std reference")

    tests = LANE / "fdtable_tests.blood"
    if tests.is_file():
        text = tests.read_text(encoding="utf-8")
        names = re.findall(r'^test\s+"([^"]+)"', text, re.MULTILINE)
        if len(names) != 12:
            errors.append(f"fdtable_tests.blood: expected 12 tests, found {len(names)}")
        joined = " ".join(names).lower()
        for topic in ("config", "dup shares", "lowest free", "dup2", "dup3",
                      "f_dupfd", "fd_cloexec", "exec", "attach",
                      "backing", "generation reuse"):
            if topic not in joined:
                errors.append(f"fdtable_tests.blood: missing test topic {topic!r}")
        if "set_fd_flags(mut t" in text:
            errors.append("fdtable_tests.blood: malformed receiver passed to set_fd_flags")

    demo = LANE / "demo.blood"
    if demo.is_file():
        text = demo.read_text(encoding="utf-8")
        if "namespace fdtable.demo;" not in text:
            errors.append("demo.blood: missing namespace fdtable.demo")
        if "pub fn main() -> u8" not in text:
            errors.append("demo.blood: missing main entry")
        if "fdtable.demo.main" not in (pkg.read_text(encoding="utf-8") if pkg.is_file() else ""):
            errors.append("package.blood does not target demo main")

    primary = LANE / "PRIMARY-SOURCE.md"
    if primary.is_file():
        text = primary.read_text(encoding="utf-8")
        for anchor in (
            "dup(2)", "dup3", "close(2)", "fcntl(2)", "F_DUPFD",
            "open(2)", "execve(2)", "fork(2)", "RLIMIT_NOFILE",
            "a79543c10b2022bbe6bc557a4c2f945f3b959e9e",
            "fs/file.c", "fs/fcntl.c", "fs/open.c", "fs/exec.c",
            "ksys_dup3", "set_close_on_exec(fd, argi & FD_CLOEXEC)",
        ):
            if anchor not in text:
                errors.append(f"PRIMARY-SOURCE.md: missing source anchor {anchor!r}")

    for path in LANE.rglob("*"):
        if path.is_dir() and path.name == "__pycache__":
            errors.append(f"generated __pycache__ present: {path.relative_to(LANE)}")
        if path.is_file() and path.suffix in {".o", ".so", ".a", ".pyc"}:
            errors.append(f"generated binary present: {path.relative_to(LANE)}")
    tmp = LANE / "tmp"
    if tmp.exists() and any(tmp.iterdir()):
        errors.append(f"uncleaned lane tmp files: {[p.name for p in tmp.iterdir()]}")

    if errors:
        for err in errors:
            print(f"FAIL {err}", file=sys.stderr)
        return 1
    print("PASS fdtable static checks: lane files, package caps, delimiter balance, "
          "no-heap/no-std core tokens, API/test/primary anchors, published VFS pin, "
          "and clean tree (not a compiler check)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
