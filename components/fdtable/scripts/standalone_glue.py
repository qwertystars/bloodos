#!/usr/bin/env python3
"""Scan the standalone demo reachable path for direct-x64 type-glue needs.

Pinned direct-x64 standalone rejects any non-empty LLVM type-glue pool
(`compiler/emit/dev/x64.blood:155`). `dev_type_glue` interns owning-buffer
retain/drop glue for reachable register/slot types (`compiler/llvm/llvm_unit/
decls.blood:673-692`), and `str` owns a buffer (`compiler/codegen/ownership.
blood:589`). A UTF-8 `b"..."` literal directly under a `[u8]` slot coerces to a
temporary `str` (`compiler/check/expr/coerce.blood:604-609`).

This lightweight guard scans the package sources reachable from
`fdtable.demo.main` (`demo.blood`, `fdtable.blood`, staged pinned `vfs.blood`)
for byte/string literals, owning-buffer/heap/ambient tokens, and requires the
F19 fixed-array demo path. It is static/source evidence only, not a compiler
run.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
LANE = HERE.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

REACHABLE_FILES = ["demo.blood", "fdtable.blood", "stage/vfs.blood"]
BYTE_LITERAL_RE = re.compile(r'(?<![A-Za-z0-9_])b"(?:[^"\\]|\\.)*"')
STRING_LITERAL_RE = re.compile(r'"(?:[^"\\]|\\.)*"')
FORBIDDEN_TOKENS = [
    (r"\bstr\b", "owning str type"),
    (r"\bVec\b", "Vec/heap type"),
    (r"\bString\b", "String/heap type"),
    (r"\bBox\b", "Box/heap type"),
    (r"\bBuf\b", "owning Buf type"),
    (r"\bRuntimeCell\b", "RuntimeCell owning type"),
    (r"\bstd\b", "std service"),
    (r"\balloc\b", "allocator"),
    (r"\bunsafe\b", "unsafe"),
    (r"\bextern\b", "extern/FFI"),
    (r"\basm\b", "assembly"),
    (r"\buse\b", "use import"),
    (r"#\[", "attribute"),
]
FIXED_DEMO_RE = re.compile(
    r"(?m)^\s*let\s+([A-Za-z_][A-Za-z0-9_]*)\s*:\s*\[u8;\s*1\]\s*=\s*\[102u8\]\s*$")


def sha_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def mask_comments(text: str) -> str:
    out = []
    i = 0
    n = len(text)
    in_str = False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
            i += 1
            continue
        if c == '"':
            in_str = True
            out.append(c)
            i += 1
            continue
        if text[i:i + 2] == "//":
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if text[i:i + 2] == "/*":
            end = text.find("*/", i + 2)
            if end < 0:
                end = n - 2
            for ch in text[i:end + 2]:
                out.append("\n" if ch == "\n" else " ")
            i = end + 2
            continue
        out.append(c)
        i += 1
    return "".join(out)


def mask_literal_contents(code: str, spans: list[tuple[int, int]]) -> str:
    chars = list(code)
    for start, end in spans:
        for i in range(start + 1, end - 1):
            if chars[i] != "\n":
                chars[i] = " "
    return "".join(chars)


def line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def context_line(text: str, start: int, end: int) -> str:
    line_start = text.rfind("\n", 0, start) + 1
    line_end = text.find("\n", end)
    if line_end == -1:
        line_end = len(text)
    return text[line_start:line_end].strip()


def scan_source(path: Path) -> dict:
    text = path.read_text(encoding="utf-8")
    code = mask_comments(text)
    byte_matches = list(BYTE_LITERAL_RE.finditer(code))
    byte_sites = [{
        "line": line_of(code, m.start()),
        "literal": m.group(0),
        "context": context_line(text, m.start(), m.end()),
    } for m in byte_matches]
    # Remove byte literal spans before looking for ordinary string literals.
    code_without_bytes = list(code)
    for m in byte_matches:
        for i in range(m.start(), m.end()):
            if code_without_bytes[i] != "\n":
                code_without_bytes[i] = " "
    code_without_bytes_s = "".join(code_without_bytes)
    str_matches = list(STRING_LITERAL_RE.finditer(code_without_bytes_s))
    str_sites = [{
        "line": line_of(code, m.start()),
        "literal": m.group(0),
        "context": context_line(text, m.start(), m.end()),
    } for m in str_matches]
    all_spans = [(m.start(), m.end()) for m in byte_matches + str_matches]
    token_code = mask_literal_contents(code, all_spans)
    token_hits = {}
    for pattern, label in FORBIDDEN_TOKENS:
        lines = [line_of(token_code, m.start()) for m in re.finditer(pattern, token_code)]
        if lines:
            token_hits[label] = lines
    return {
        "path": path.name if path.parent == path.parents[0] else str(path),
        "sha256": sha_bytes(path.read_bytes()),
        "byte_literal_sites": byte_sites,
        "string_literal_sites": str_sites,
        "owning_or_ambient_tokens": token_hits,
        "_code": code,
    }


def check_lane(lane: Path):
    lane = Path(lane)
    errors = []
    files = {}
    for rel in REACHABLE_FILES:
        path = lane / rel
        if not path.is_file() or path.is_symlink():
            errors.append(f"missing/symlinked reachable standalone source: {rel}")
            continue
        row = scan_source(path)
        files[rel] = {k: v for k, v in row.items() if k != "_code"}
        files[rel]["path"] = rel
        for site in row["byte_literal_sites"]:
            errors.append(
                f"{rel}:{site['line']}: byte literal {site['literal']} on reachable "
                "standalone path risks temporary str/type glue")
        for site in row["string_literal_sites"]:
            errors.append(
                f"{rel}:{site['line']}: string literal on reachable standalone path "
                "risks owning str/type glue")
        for label, lines in row["owning_or_ambient_tokens"].items():
            errors.append(
                f"{rel}:{lines}: owning/heap/ambient token on reachable standalone "
                f"path: {label}")

    demo = lane / "demo.blood"
    demo_fixed = False
    demo_var = None
    if demo.is_file():
        code = mask_comments(demo.read_text(encoding="utf-8"))
        match = FIXED_DEMO_RE.search(code)
        if match:
            demo_var = match.group(1)
            uses_create = re.search(
                rf"create_file\(\s*owner\s*,\s*root\s*,\s*{re.escape(demo_var)}\s*\)",
                code)
            uses_path = re.search(
                rf"Path\.from_bytes\(\s*{re.escape(demo_var)}\s*\)", code)
            demo_fixed = bool(uses_create and uses_path)
    if not demo_fixed:
        errors.append(
            "demo.blood: missing F19 fixed byte array `[u8; 1] = [102u8]` passed to "
            "both create_file and Path.from_bytes")
    checks = {
        "reachable_sources_present": all(rel in files for rel in REACHABLE_FILES),
        "reachable_no_byte_literals": not any(
            row["byte_literal_sites"] for row in files.values()),
        "reachable_no_string_literals": not any(
            row["string_literal_sites"] for row in files.values()),
        "reachable_no_owning_or_ambient_tokens": not any(
            row["owning_or_ambient_tokens"] for row in files.values()),
        "demo_fixed_byte_array": demo_fixed,
        "ok": not errors,
    }
    payload = {
        "schema": 1,
        "scope": (
            "host-static reachable-path scan for direct-x64 standalone type-glue "
            "triggers: byte/string literals and owning-buffer/heap/ambient tokens; "
            "not a Blood compiler/native check"
        ),
        "reachable_entry": "fdtable.demo.main",
        "reachable_files": REACHABLE_FILES,
        "excluded_test_only": "fdtable_tests.blood (not reachable from demo main)",
        "ok": not errors,
        "checks": checks,
        "errors": errors,
        "files": files,
        "demo_fixed_byte_array_variable": demo_var,
        "pinned_vfs_sha256": "5705fffdab608e36726a835f4b7dc86cb84ba0bbeb7b5bb095031bfcce99d184",
    }
    lines = [f"{'PASS' if v else 'FAIL'} {k}" for k, v in checks.items()
             if k != "ok"] + [f"ERROR {e}" for e in errors]
    lines.append(
        f"standalone-glue: {'PASS' if not errors else 'FAIL'} "
        f"reachable={len(files)} errors={len(errors)}")
    return payload, lines


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--lane", type=Path, default=None)
    parser.add_argument("--no-evidence", action="store_true")
    args = parser.parse_args(argv)
    lane = (args.lane or LANE).resolve()
    payload, lines = check_lane(lane)
    text = "\n".join(lines) + "\n"
    if not args.no_evidence:
        ev = lane / "evidence"
        ev.mkdir(parents=True, exist_ok=True)
        (ev / "standalone_glue_scan.json").write_text(
            json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        (ev / "standalone_glue_scan.txt").write_text(text, encoding="utf-8")
    print(text, end="")
    return 0 if payload["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
