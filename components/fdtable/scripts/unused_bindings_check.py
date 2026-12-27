#!/usr/bin/env python3
"""Permanent lightweight unused local/private-helper review for fdtable.

Not a Blood compiler or type checker. Tokenizes comments/strings out and reports
non-underscore local `let`/`for` bindings never read and private functions or
private constants never referenced in their file. Pre-lint guard against likely
unused_local/dead-helper findings; scoped to the lane Blood sources.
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
FILES = ["fdtable.blood", "fdtable_tests.blood", "demo.blood"]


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
                return "".join(out) + ";unclosed-block-comment"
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


def blocks(raw: str):
    code = strip_comments_strings(raw)
    fn_re = re.compile(r"(?m)^\s*(?:pub|priv)?\s*fn\s+([A-Za-z0-9_.]+)\s*\(")
    test_re = re.compile(r'(?m)^\s*test\s+"([^"]+)"\s*\{')
    found = []
    for m in fn_re.finditer(code):
        brace = code.find("{", m.end())
        if brace >= 0:
            found.append(("fn", m.group(1), brace))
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
        if end is not None:
            yield kind, name, code[start:end]


def analyze_file(path: Path):
    raw = path.read_text(encoding="utf-8")
    code = strip_comments_strings(raw)
    unused_locals = []
    for kind, name, body in blocks(raw):
        decls = []
        for m in re.finditer(r"\blet\s+(?:mut\s+)?([A-Za-z_][A-Za-z0-9_]*)", body):
            ident = m.group(1)
            if ident == "_" or ident.startswith("_"):
                continue
            decls.append(("let", ident, m.start(), m.end()))
        for m in re.finditer(r"\bfor\s+([A-Za-z_][A-Za-z0-9_]*)\s+in\b", body):
            ident = m.group(1)
            if ident == "_" or ident.startswith("_"):
                continue
            decls.append(("for", ident, m.start(), m.end()))
        for dkind, ident, start, end in decls:
            masked = body[:start] + (" " * (end - start)) + body[end:]
            uses = len(re.findall(rf"\b{re.escape(ident)}\b", masked))
            if uses == 0:
                unused_locals.append({"kind": kind, "scope": name, "binding_kind": dkind,
                                      "binding": ident})
    private_defs = re.findall(r"(?m)^\s*priv\s+fn\s+([A-Za-z0-9_]+)\s*\(", code)
    unused_private = []
    for fn in sorted(set(private_defs)):
        occurrences = len(re.findall(rf"\b{re.escape(fn)}\b", code))
        if occurrences <= 1:
            unused_private.append(fn)
    private_consts = re.findall(r"(?m)^\s*priv\s+const\s+([A-Za-z_][A-Za-z0-9_]*)", code)
    unused_priv_consts = []
    for cname in sorted(set(private_consts)):
        occurrences = len(re.findall(rf"\b{re.escape(cname)}\b", code))
        if occurrences <= 1:
            unused_priv_consts.append(cname)
    return {
        "path": path.name,
        "sha256": hashlib.sha256(raw.encode()).hexdigest(),
        "unused_locals": unused_locals,
        "unused_private_functions": unused_private,
        "unused_private_consts": unused_priv_consts,
    }


def analyze(lane: Path):
    lane = Path(lane)
    return [analyze_file(lane / name) for name in FILES if (lane / name).is_file()]


def check_lane(lane: Path):
    rows = analyze(lane)
    unused_locals = [r for row in rows for r in row["unused_locals"]]
    unused_private = [(row["path"], fn) for row in rows
                      for fn in row["unused_private_functions"]]
    unused_consts = [(row["path"], c) for row in rows
                     for c in row["unused_private_consts"]]
    ok = not unused_locals and not unused_private and not unused_consts
    payload = {
        "schema": 1,
        "scope": "lightweight lexical unused-binding/private-helper review; not Blood lint/compiler evidence",
        "ok": ok,
        "files": rows,
        "unused_locals": unused_locals,
        "unused_private_functions": unused_private,
        "unused_private_consts": unused_consts,
    }
    lines = [
        f"{'PASS' if not (row['unused_locals'] or row['unused_private_functions'] or row['unused_private_consts']) else 'FAIL'} "
        f"{row['path']} locals={len(row['unused_locals'])} "
        f"private={len(row['unused_private_functions'])} consts={len(row['unused_private_consts'])}"
        for row in rows
    ]
    if unused_locals:
        lines.append("UNUSED LOCALS: " + json.dumps(unused_locals, sort_keys=True))
    if unused_private:
        lines.append("UNUSED PRIVATE: " + json.dumps(unused_private, sort_keys=True))
    if unused_consts:
        lines.append("UNUSED PRIVATE CONSTS: " + json.dumps(unused_consts, sort_keys=True))
    lines.append(f"unused-bindings: {'PASS' if ok else 'FAIL'}")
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
        (ev / "unused_bindings.json").write_text(
            json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        (ev / "unused_bindings.txt").write_text(text, encoding="utf-8")
    print(text, end="")
    return 0 if payload["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
