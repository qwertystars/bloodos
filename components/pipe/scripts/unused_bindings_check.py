#!/usr/bin/env python3
"""Lightweight unused local/private-function review for the pipe candidate.

This is not a Blood compiler or type checker. It tokenizes comments/strings out
and reports local `let` bindings that are never referenced in their function or
test body, plus private helpers never referenced in their file. It is a
pre-lint review aid and permanent regression guard against likely
unused_local/dead-helper findings.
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
EVIDENCE = LANE / "evidence"
FILES = ["pipe.blood", "demo.blood", "pipe_tests.blood"]


def strip_comments_strings(text: str) -> str:
    out = []
    i = 0
    n = len(text)
    while i < n:
        if text[i:i + 2] == "//":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if text[i:i + 2] == "/*":
            end = text.find("*/", i + 2)
            if end < 0:
                break
            i = end + 2
            continue
        if text[i] == '"':
            out.append('"')
            i += 1
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if text[i] == '"':
                    i += 1
                    break
                i += 1
            out.append('"')
            continue
        out.append(text[i])
        i += 1
    return "".join(out)


def blocks(text: str):
    """Yield (kind, name, header, body) for fn/test blocks."""
    code = strip_comments_strings(text)
    # Function declarations (non-method or namespaced methods).
    fn_re = re.compile(r"(?m)^\s*(pub|priv)?\s*fn\s+([A-Za-z0-9_.]+)\s*\(")
    test_re = re.compile(r'(?m)^\s*test\s+"([^"]+)"\s*\{')
    found = []
    for m in fn_re.finditer(code):
        brace = code.find("{", m.end())
        if brace < 0:
            continue
        found.append(("fn", m.group(2), brace))
    for m in test_re.finditer(code):
        found.append(("test", m.group(1), m.end() - 1))
    for kind, name, start in sorted(found, key=lambda r: r[2]):
        depth = 0
        i = start
        end = None
        while i < len(code):
            if code[i] == "{":
                depth += 1
            elif code[i] == "}":
                depth -= 1
                if depth == 0:
                    end = i + 1
                    break
            i += 1
        if end is None:
            continue
        yield kind, name, code[start:end]


def analyze_file(path: Path):
    raw = path.read_text(encoding="utf-8")
    code = strip_comments_strings(raw)
    unused_locals = []
    for kind, name, body in blocks(raw):
        decls = []
        for m in re.finditer(r"\blet\s+([A-Za-z_][A-Za-z0-9_]*)\b", body):
            ident = m.group(1)
            if ident == "_" or ident.startswith("_"):
                continue
            decls.append((ident, m.start(), m.end()))
        for ident, _s, end in decls:
            # Strip the declaration name occurrence itself, then count identifiers.
            rest = body[:end] + body[end:]
            # Avoid matching a much longer identifier.
            uses = len(re.findall(rf"\b{re.escape(ident)}\b", rest))
            # Declaration line's own name still remains in rest? body[:end] includes it;
            # replace from declaration keyword through name with spaces.
            decl_start = body.rfind("let", 0, end)
            masked = body[:decl_start] + (" " * (end - decl_start)) + body[end:]
            uses = len(re.findall(rf"\b{re.escape(ident)}\b", masked))
            if uses == 0:
                unused_locals.append({"kind": kind, "scope": name, "binding": ident})
    # Private helper references across the file (definition occurrence counted once).
    private_defs = re.findall(r"(?m)^\s*priv\s+fn\s+([A-Za-z0-9_]+)\s*\(", code)
    unused_private = []
    for fn in sorted(set(private_defs)):
        occurrences = len(re.findall(rf"\b{re.escape(fn)}\b", code))
        if occurrences <= 1:
            unused_private.append(fn)
    return {
        "path": path.name,
        "sha256": hashlib.sha256(raw.encode()).hexdigest(),
        "unused_locals": unused_locals,
        "unused_private_functions": unused_private,
    }


def analyze():
    return [analyze_file(LANE / name) for name in FILES]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    rows = analyze()
    unused_locals = [r for row in rows for r in row["unused_locals"]]
    unused_private = [(row["path"], fn) for row in rows
                      for fn in row["unused_private_functions"]]
    ok = not unused_locals and not unused_private
    payload = {
        "schema": 1,
        "scope": "lightweight lexical unused-binding/private-helper review; not Blood lint/compiler evidence",
        "ok": ok,
        "files": rows,
        "unused_locals": unused_locals,
        "unused_private_functions": unused_private,
    }
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    (EVIDENCE / "unused_bindings.json").write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    lines = [
        f"{'PASS' if row['sha256'] else 'FAIL'} {row['path']} "
        f"locals={len(row['unused_locals'])} "
        f"private={len(row['unused_private_functions'])}"
        for row in rows
    ]
    if unused_locals:
        lines.append("UNUSED LOCALS: " + json.dumps(unused_locals, sort_keys=True))
    if unused_private:
        lines.append("UNUSED PRIVATE: " + json.dumps(unused_private, sort_keys=True))
    lines.append(f"unused-bindings: {'PASS' if ok else 'FAIL'}")
    text = "\n".join(lines) + "\n"
    (EVIDENCE / "unused_bindings.txt").write_text(text, encoding="utf-8")
    print(text, end="")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
