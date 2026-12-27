#!/usr/bin/env python3
"""Permanent static guard for pinned Blood grammar/mut/try conventions.

This is not a Blood compiler or type checker. It shifts known failures left:
- no `let mut` / old binding syntax;
- every explicit `mut` parameter (and only those) is marked at call sites,
  with dot receivers handled automatically per pinned Blood docs;
- no `try` without catch over a multi-failure function (Blood wraps exactly one
  failure into Result<T, E>), no redundant `(try ...)?`;
- no wildcard catch arm that silently returns a default value;
- no unannotated local `let x = match ... Option.None ...` needing Option type.

Scoped to the fdtable candidate Blood sources and pinned VFS-facing calls.
Exits nonzero on any issue; writes evidence/compile_conventions.{json,txt} only
when invoked as the owning lane script.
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
import public_paths as pp  # noqa: E402

ROOT = pp.find_checkout_root(HERE)
VFS_SOURCE = ROOT / "components" / "vfs" / "vfs.blood"
FILES = ["fdtable.blood", "fdtable_tests.blood", "demo.blood"]

FN_RE = re.compile(
    r"(?m)^\s*(?:pub|priv)?\s*fn\s+([A-Za-z0-9_.]+)\s*\(([^)]*)\)\s*"
    r"(->[^{}\n]*?)?\s*(?:fails\s*\{([^}]*)\})?\s*\{",
    re.DOTALL,
)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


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


def line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def split_top(text: str, sep: str = ",") -> list[str]:
    parts = []
    start = 0
    depth = 0
    in_str = False
    i = 0
    while i < len(text):
        ch = text[i]
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                in_str = False
        else:
            if ch == '"':
                in_str = True
            elif ch in "([{":
                depth += 1
            elif ch in ")]}":
                depth -= 1
            elif ch == sep and depth == 0:
                parts.append(text[start:i])
                start = i + 1
        i += 1
    parts.append(text[start:])
    return parts


def parse_params(text: str):
    params = []
    if not text.strip():
        return params
    for raw in split_top(text):
        p = raw.strip()
        if not p:
            continue
        conv = "read"
        if p.startswith("mut "):
            conv = "mut"
            p = p[4:].strip()
        elif p.startswith("move "):
            conv = "move"
            p = p[5:].strip()
        name = p.split(":", 1)[0].strip()
        ty = p.split(":", 1)[1].strip() if ":" in p else ""
        params.append({"name": name, "ty": ty, "conv": conv})
    return params


def parse_fails(header: str) -> list[str]:
    m = re.search(r"\bfails\s*\{([^}]*)\}", header, re.DOTALL)
    if not m:
        return []
    return [x.strip() for x in m.group(1).split(",") if x.strip()]


def collect_defs(lane: Path):
    defs = {}
    method_short = {}
    for name in FILES:
        path = lane / name
        if not path.is_file():
            continue
        text = strip_comments_strings(path.read_text(encoding="utf-8"))
        for m in FN_RE.finditer(text):
            full = m.group(1)
            params = parse_params(m.group(2))
            header = (m.group(3) or "") + " " + (f"fails {{{m.group(4)}}}" if m.group(4) is not None else "")
            fails = parse_fails(header)
            is_method = False
            param_list = params
            if "." in full:
                recv_type = full.rsplit(".", 1)[0].split(".")[-1]
                if params:
                    first_ty = params[0]["ty"].split("<", 1)[0].strip()
                    first_base = first_ty.split(".")[-1]
                    if first_base == recv_type:
                        is_method = True
                        param_list = params[1:]
            entry = {
                "file": name,
                "full": full,
                "params": param_list,
                "fails": fails,
                "is_method": is_method,
            }
            defs.setdefault(full, entry)
            if is_method:
                method_short.setdefault(full.rsplit(".", 1)[1], entry)
            elif "." not in full:
                method_short.setdefault(full, entry)
    return defs, method_short


def arg_texts(text: str, open_paren: int):
    depth = 0
    in_str = False
    i = open_paren
    while i < len(text):
        ch = text[i]
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                inner = text[open_paren + 1:i]
                return [a.strip() for a in split_top(inner) if a.strip()] if inner.strip() else [], i
        i += 1
    return None, None


def check_calls(lane: Path, defs, method_short):
    errors = []
    mut_stats = {"calls_checked": 0, "mut_params": 0}
    for name in FILES:
        path = lane / name
        if not path.is_file():
            continue
        text = strip_comments_strings(path.read_text(encoding="utf-8"))
        # Method / associated calls by short name: .name(
        for m in re.finditer(r"\.([A-Za-z_][A-Za-z0-9_]*)\s*\(", text):
            short = m.group(1)
            entry = method_short.get(short)
            if entry is None:
                continue
            if re.search(r"\bfn\s+[A-Za-z0-9_.]*$", text[max(0, m.start() - 80):m.start()]):
                continue
            if entry["file"] != "fdtable.blood" and not entry["is_method"]:
                # Test/demo local helpers are free functions; dotted calls with
                # the same name are unrelated unless defined as methods.
                continue
            args, _end = arg_texts(text, m.end() - 1)
            if args is None:
                errors.append(f"{name}:{line_of(text, m.start())}: unbalanced call {short}")
                continue
            if len(args) != len(entry["params"]):
                # Dotted receiver types are not resolved here; external methods
                # may share a short name (e.g. store.audit()). Only check calls
                # whose shape matches the lane method's non-receiver params.
                continue
            mut_stats["calls_checked"] += 1
            for idx, (arg, param) in enumerate(zip(args, entry["params"])):
                if param["conv"] == "mut":
                    mut_stats["mut_params"] += 1
                    if not arg.startswith("mut "):
                        errors.append(
                            f"{name}:{line_of(text, m.start())}: .{short}(...) arg {idx + 1} "
                            f"`{param['name']}` is `mut` but call passes `{arg}` without `mut`")
                elif arg.startswith("mut "):
                    errors.append(
                        f"{name}:{line_of(text, m.start())}: .{short}(...) arg {idx + 1} "
                        f"`{param['name']}` is read-only but call passes `mut {arg[4:].strip()}`")
        # Free function calls by full lane name.
        for full, entry in defs.items():
            if "." in full:
                continue
            pattern = re.compile(rf"(?<![.A-Za-z0-9_]){re.escape(full)}\s*\(")
            for m in pattern.finditer(text):
                prefix = text[max(0, m.start() - 20):m.start()]
                if re.search(r"\bfn\s+$", prefix):
                    continue
                args, _end = arg_texts(text, m.end() - 1)
                if args is None:
                    errors.append(f"{name}:{line_of(text, m.start())}: unbalanced call {full}")
                    continue
                if len(args) != len(entry["params"]):
                    errors.append(
                        f"{name}:{line_of(text, m.start())}: call {full}(...) has {len(args)} args, "
                        f"definition expects {len(entry['params'])}")
                    continue
                mut_stats["calls_checked"] += 1
                for idx, (arg, param) in enumerate(zip(args, entry["params"])):
                    if param["conv"] == "mut":
                        mut_stats["mut_params"] += 1
                        if not arg.startswith("mut "):
                            errors.append(
                                f"{name}:{line_of(text, m.start())}: {full}(...) arg {idx + 1} "
                                f"`{param['name']}` is `mut` but call passes `{arg}` without `mut`")
                    elif arg.startswith("mut "):
                        errors.append(
                            f"{name}:{line_of(text, m.start())}: {full}(...) arg {idx + 1} "
                            f"`{param['name']}` is read-only but call passes `mut {arg[4:].strip()}`")
    return errors, mut_stats


def check_try_conventions(lane: Path, defs, method_short):
    errors = []
    try_calls = 0
    for name in FILES:
        path = lane / name
        if not path.is_file():
            continue
        text = strip_comments_strings(path.read_text(encoding="utf-8"))
        # Old binding syntax.
        for m in re.finditer(r"\blet\s+mut\b|\blet\s+assert\s+mut\b", text):
            errors.append(f"{name}:{line_of(text, m.start())}: `let mut` old binding syntax")

        # `(try expr)` single-call form: must name at most one failure type.
        for m in re.finditer(r"\(try\s+", text):
            try_calls += 1
            start = m.end()
            # find the matching close paren for the outer `(try ...`
            open_idx = m.start()
            depth = 0
            i = open_idx
            in_str = False
            while i < len(text):
                ch = text[i]
                if in_str:
                    if ch == "\\":
                        i += 2
                        continue
                    if ch == '"':
                        in_str = False
                elif ch == '"':
                    in_str = True
                elif ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                    if depth == 0:
                        break
                i += 1
            body = text[start:i].strip()
            after = text[i + 1:i + 3]
            if after.startswith("?"):
                errors.append(
                    f"{name}:{line_of(text, m.start())}: redundant/ambiguous `(try ...)?`; "
                    "use `expr?` directly")
            callee = re.match(r"([A-Za-z_][A-Za-z0-9_.]*)\s*\(", body)
            if not callee:
                continue
            cname = callee.group(1)
            short = cname.split(".")[-1]
            entry = method_short.get(short)
            if entry is None:
                continue
            if len(entry["fails"]) > 1:
                errors.append(
                    f"{name}:{line_of(text, m.start())}: `try` over `{cname}` with "
                    f"{len(entry['fails'])} failure types ({', '.join(entry['fails'])}); "
                    "wrap in `try { ...? } catch { ... }` with explicit arms")

        # `try { ... } catch { ... }`: reject catch-all arms that silently
        # return a non-failing default value.
        for m in re.finditer(r"\bcatch\s*\{", text):
            open_idx = m.end() - 1
            depth = 0
            i = open_idx
            in_str = False
            while i < len(text):
                ch = text[i]
                if in_str:
                    if ch == "\\":
                        i += 2
                        continue
                    if ch == '"':
                        in_str = False
                elif ch == '"':
                    in_str = True
                elif ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        break
                i += 1
            block = text[open_idx + 1:i]
            for arm in split_top(block):
                if "=>" not in arm:
                    continue
                pat, body = arm.split("=>", 1)
                pat = pat.strip()
                body = body.strip()
                if pat == "_" or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", pat):
                    if ("fail " not in body and "?" not in body
                            and "fail(" not in body):
                        errors.append(
                            f"{name}:{line_of(text, m.start())}: catch-all arm `{pat} => {body}` "
                            "drops failure silently; re-raise or name error types")

        # Unannotated let-binding whose match returns bare Option.None.
        for m in re.finditer(r"\blet\s+([A-Za-z_][A-Za-z0-9_]*)([^=\n]*)=\s*match\b", text):
            annotation = m.group(2).strip()
            brace = text.find("{", m.end())
            if brace < 0:
                continue
            depth = 0
            i = brace
            while i < len(text):
                if text[i] == "{":
                    depth += 1
                elif text[i] == "}":
                    depth -= 1
                    if depth == 0:
                        break
                i += 1
            body = text[m.end():i + 1]
            if "Option.None" in body and not annotation.startswith(":"):
                errors.append(
                    f"{name}:{line_of(text, m.start())}: local `{m.group(1)}` binds match with "
                    "bare Option.None without expected Option type annotation")
    return errors, try_calls


def _parse_defs_from_text(text: str, origin: str):
    entries = []
    for m in FN_RE.finditer(text):
        full = m.group(1)
        params = parse_params(m.group(2))
        header = (m.group(3) or "") + " " + (
            f"fails {{{m.group(4)}}}" if m.group(4) is not None else "")
        fails = parse_fails(header)
        is_method = False
        if "." in full and params:
            recv_type = full.rsplit(".", 1)[0].split(".")[-1]
            first_ty = params[0]["ty"].split("<", 1)[0].strip()
            if first_ty.split(".")[-1] == recv_type:
                is_method = True
        entries.append({
            "full": full,
            "short": full.rsplit(".", 1)[-1],
            "params": params,
            "fails": fails,
            "origin": origin,
            "is_method": is_method,
        })
    return entries


CALL_CALLEE_RE = re.compile(
    r"(?<![A-Za-z0-9_.])([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)\s*\(")
CALL_KEYWORDS = {
    "if", "match", "while", "for", "loop", "try", "catch", "return", "fail",
    "needs", "where", "ensures", "requires", "in", "is", "else", "let",
}


def collect_call_maps(lane: Path):
    by_type = {}
    free = {}
    by_short = {}
    entries = []
    for name in FILES:
        path = lane / name
        if path.is_file():
            entries.extend(_parse_defs_from_text(
                strip_comments_strings(path.read_text(encoding="utf-8")), name))
    if VFS_SOURCE.is_file():
        entries.extend(_parse_defs_from_text(
            strip_comments_strings(VFS_SOURCE.read_text(encoding="utf-8")), "vfs.blood"))
    for entry in entries:
        full = entry["full"]
        short = entry["short"]
        if "." in full:
            recv_type = full.rsplit(".", 1)[0].split(".")[-1]
            by_type.setdefault((recv_type, short), []).append(entry)
        else:
            free.setdefault(full, []).append(entry)
        by_short.setdefault(short, []).append(entry)
    return entries, by_type, free, by_short


def _choose_call_entry(cands):
    if not cands:
        return None
    # Multiple same-short candidates are treated as failing if any is failing;
    # only ambiguity matters when a failing and non-failing overload collide.
    if len({tuple(c["fails"]) for c in cands}) == 1:
        return cands[0]
    return {"full": "/".join(sorted(c["full"] for c in cands)),
            "short": cands[0]["short"],
            "fails": sorted({f for c in cands for f in c["fails"]}),
            "origin": "/".join(sorted({c["origin"] for c in cands})),
            "ambiguous": True}


def check_failing_call_propagation(lane: Path):
    errors = []
    stats = {"failing_call_sites": 0, "failing_calls_propagated": 0,
             "failing_calls_direct_try": 0, "unresolved_calls": 0}
    _entries, by_type, free, by_short = collect_call_maps(lane)
    for name in FILES:
        path = lane / name
        if not path.is_file():
            continue
        text = strip_comments_strings(path.read_text(encoding="utf-8"))
        for m in CALL_CALLEE_RE.finditer(text):
            callee = m.group(1)
            short = callee.split(".")[-1]
            if short in CALL_KEYWORDS:
                continue
            prefix = text[max(0, m.start() - 80):m.start()]
            if re.search(r"\bfn\s+[A-Za-z0-9_.]*$", prefix):
                continue
            # Skip calls inside test string literals (already blanked).
            segs = callee.split(".")
            entry = None
            if len(segs) == 1:
                entry = _choose_call_entry(free.get(short))
            else:
                if len(segs) >= 2 and segs[-2][:1].isupper():
                    entry = _choose_call_entry(by_type.get((segs[-2], short)))
                if entry is None:
                    entry = _choose_call_entry(by_short.get(short))
            if entry is None:
                stats["unresolved_calls"] += 1
                continue
            if not entry["fails"]:
                continue
            args, close_idx = arg_texts(text, m.end() - 1)
            if close_idx is None:
                errors.append(f"{name}:{line_of(text, m.start())}: unbalanced call {callee}")
                continue
            stats["failing_call_sites"] += 1
            after = text[close_idx + 1:]
            after_stripped = after.lstrip()
            handled = after_stripped.startswith("?")
            direct_try = False
            if not handled:
                before = text[:m.start()].rstrip()
                if re.search(r"(?:^|[^A-Za-z0-9_])try$", before):
                    handled = True
                    direct_try = True
            if handled:
                if direct_try:
                    stats["failing_calls_direct_try"] += 1
                else:
                    stats["failing_calls_propagated"] += 1
                continue
            errors.append(
                f"{name}:{line_of(text, m.start())}: missing failing-call propagation for "
                f"`{callee}` (fails {{{', '.join(entry['fails'])}}}); add `?` (or `try`/`??`)")
    return errors, stats

def check_lane(lane: Path):
    lane = Path(lane)
    defs, method_short = collect_defs(lane)
    call_errors, mut_stats = check_calls(lane, defs, method_short)
    try_errors, try_calls = check_try_conventions(lane, defs, method_short)
    prop_errors, prop_stats = check_failing_call_propagation(lane)
    errors = call_errors + try_errors + prop_errors
    checks = {
        "sources_present": all((lane / f).is_file() for f in FILES),
        "let_mut_absent": not any("old binding syntax" in e for e in try_errors),
        "multi_failure_try_absent": not any("failure types" in e for e in try_errors),
        "redundant_try_propagate_absent": not any("(try ...)?" in e for e in try_errors),
        "silent_catch_default_absent": not any("drops failure silently" in e for e in try_errors),
        "option_none_expected_type_guard": not any("Option.None" in e for e in try_errors),
        "mut_call_conventions": not call_errors,
        "failing_call_propagation": not prop_errors,
    }
    checks.update(mut_stats)
    checks.update(prop_stats)
    checks["try_call_expressions"] = try_calls
    checks["ok"] = not errors
    return checks, errors, defs


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--lane", type=Path, default=None)
    parser.add_argument("--no-evidence", action="store_true")
    args = parser.parse_args(argv)
    lane = (args.lane or LANE).resolve()
    checks, errors, defs = check_lane(lane)
    hashes = {}
    for f in FILES:
        p = lane / f
        if p.is_file():
            hashes[f] = sha(p.read_bytes())
    payload = {
        "schema": 1,
        "scope": "host-static pinned Blood grammar/mut/try convention guard; not compiler/native evidence",
        "ok": not errors,
        "checks": checks,
        "errors": errors,
        "source_sha256": hashes,
        "definitions_with_fails": {
            k: {"fails": v["fails"], "params": [p["conv"] for p in v["params"]],
                "method": v["is_method"]}
            for k, v in sorted(defs.items()) if v["fails"] or any(p["conv"] == "mut" for p in v["params"])
        },
    }
    lines = [f"{'PASS' if v else 'FAIL'} {k} {v}" if not isinstance(v, bool)
             else f"{'PASS' if v else 'FAIL'} {k}" for k, v in checks.items()]
    lines += [f"ERROR {e}" for e in errors]
    lines.append(f"compile-conventions: {'PASS' if not errors else 'FAIL'} errors={len(errors)}")
    if not args.no_evidence:
        ev = lane / "evidence"
        ev.mkdir(parents=True, exist_ok=True)
        (ev / "compile_conventions.json").write_text(
            json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        (ev / "compile_conventions.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines[-6:]))
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
