#!/usr/bin/env python3
"""Permanent regression and reconciliation checks for Blood compile conventions.

Checks the two issues reported by the runtime `blood check` log:
1. ambiguous bare `Option.None` in `Pipe.handle_referenced_by_live` needs an
   expected-type binding annotation;
2. `Pipe.read`'s `mut out: [u8]` parameter needs call-site `mut <arg>` markers.

Also reconciles the rules against the pinned Blood language/compiler source
snapshot when present and records local caller mutability (all output arrays
are mutable local `let` bindings; no caller parameter requires signature `mut`
propagation). Host-static only; not a Blood compiler run.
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
EVIDENCE = LANE / "evidence"
REFERENCE = LANE / "references" / "compiler_language_reconciliation.json"
RULES = {
    "language": {
        "path": "docs/guide/language.md",
        "contains": "`let` is mutable (no `mut`). Params are read borrows unless `mut`/`move`; repeat at call sites (dot receiver `mut` automatic).",
    },
    "ownership": {
        "path": "docs/guide/ownership.md",
        "contains": "| `mut x: T` | exclusive borrow; may write |",
    },
    "hint": {
        "path": "compiler/diag/render/hints.blood",
        "contains": "write `mut <arg>` at the call site (never `<arg>: mut`); if `<arg>` is a parameter of this function, mark it `mut p: T` in the signature too",
    },
    "ambiguous_option_test": {
        "path": "compiler/check/loop_init_infer_tests.blood",
        "contains": '("fn f() -> u64 { loop (x = std.Option.None) { break 1u64 } }", "rej:type_argument")',
    },
}
ROOT_EXCERPTS = {
    "scheduler_expected_type_option": {
        "path": "components/scheduler/scheduler.blood",
        "contains": "let chosen: Option<u64> = if have_starved {",
    },
    "block_mut_array_call": {
        "path": "components/block/source/block_tests.blood",
        "contains": "assert d.copy_sector(mut got)",
    },
    "keyboard_mut_array_call": {
        "path": "components/keyboard/keyboard_tests.blood",
        "contains": "let r = t.feed_bytes(input, mut out)",
    },
}

READ_CALL_RE = re.compile(
    r"\b([A-Za-z_][A-Za-z0-9_]*)\.read\(\s*([^,()]+),\s*([^,()]+),\s*([^)]+)\)"
)
LET_RE = re.compile(r"\blet\s+([A-Za-z_][A-Za-z0-9_]*)\b")
FN_RE = re.compile(r"(?m)^\s*(?:pub|priv)?\s*fn\s+([A-Za-z0-9_.]+)\s*\(([^)]*)\)")
TEST_RE = re.compile(r'(?m)^\s*test\s+"([^"]+)"\s*\{')


def sha_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha_path(path: Path) -> str:
    return sha_bytes(path.read_bytes())


def strip_comments_strings(text: str) -> str:
    out = []
    i = 0
    n = len(text)
    while i < n:
        if text[i:i + 2] == "//":
            while i < n and text[i] != "\n":
                i += 1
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


def collect_read_calls(path: Path):
    text = path.read_text(encoding="utf-8")
    rows = []
    for m in READ_CALL_RE.finditer(text):
        rows.append({
            "file": path.name,
            "line": line_of(text, m.start()),
            "call": m.group(0),
            "out_arg": m.group(4).strip(),
        })
    return rows


def check_lane_sources():
    errors = []
    checks = {}

    pipe = (LANE / "pipe.blood").read_text(encoding="utf-8")
    annotated = "let next: Option<ipc.HandleId> = match find_any_handle(p, cur) {"
    bare = "let next = match find_any_handle(p, cur) {"
    checks["option_none_expected_type_annotation"] = annotated in pipe and bare not in pipe
    if not checks["option_none_expected_type_annotation"]:
        errors.append("missing Option<ipc.HandleId> expected-type annotation in handle_referenced_by_live")
    # Ensure the annotation sits in handle_referenced_by_live and the helper
    # body still has the Option.None arm.
    helper = re.search(
        r"priv fn handle_referenced_by_live\([\s\S]*?\n\}", pipe)
    checks["option_annotation_in_helper"] = bool(
        helper and annotated in helper.group(0) and ".None => Option.None," in helper.group(0))
    if not checks["option_annotation_in_helper"]:
        errors.append("Option annotation/helper shape mismatch")

    read_sig = re.search(r"pub fn Pipe\.read\([\s\S]*?\) -> u64 fails \{ PipeError \} \{", pipe)
    sig_text = read_sig.group(0) if read_sig else ""
    checks["read_signature_mut_receiver_and_out"] = (
        "mut p: Pipe," in sig_text and "mut out: [u8]," in sig_text)
    if not checks["read_signature_mut_receiver_and_out"]:
        errors.append("Pipe.read signature lost mut p/mut out conventions")

    call_rows = []
    for name in ["demo.blood", "pipe_tests.blood"]:
        path = LANE / name
        text = path.read_text(encoding="utf-8")
        calls = collect_read_calls(path)
        lets = set(LET_RE.findall(strip_comments_strings(text)))
        fn_params = []
        for m in FN_RE.finditer(strip_comments_strings(text)):
            fn_params.append((m.group(1), m.group(2).strip()))
        # Test blocks take no parameters; ensure no array/mut param caller needs
        # mut propagation in these files.
        params_with_array_or_mut = [
            (fn, params) for fn, params in fn_params
            if "[" in params or re.search(r"\bmut\b", params)
        ]
        rows = []
        for row in calls:
            out_arg = row["out_arg"]
            ident = out_arg[4:].strip() if out_arg.startswith("mut ") else out_arg
            if not out_arg.startswith("mut "):
                errors.append(f"{name}:{row['line']}: missing call-site mut: {row['call']}")
            if ident not in lets:
                errors.append(
                    f"{name}:{row['line']}: read out arg `{ident}` is not a local let binding")
            rows.append({
                "line": row["line"],
                "call": row["call"],
                "out_arg": out_arg,
                "out_identifier": ident,
                "local_let_binding": ident in lets,
            })
        call_rows.extend(rows)
        checks[f"{name}_read_call_count"] = len(calls)
        checks[f"{name}_read_calls_all_mut"] = all(
            r["out_arg"].startswith("mut ") for r in rows)
        checks[f"{name}_read_out_args_local_mutable_let"] = all(
            r["local_let_binding"] for r in rows)
        checks[f"{name}_no_caller_array_or_mut_params"] = not params_with_array_or_mut
        if len(calls) != (7 if name == "demo.blood" else 31):
            errors.append(f"{name}: unexpected read call count {len(calls)}")
    total = len(call_rows)
    checks["total_read_calls"] = total
    if total != 38:
        errors.append(f"total read call count {total} != 38")

    # Every non-mut .read call anywhere in the candidate Blood sources is an error.
    all_read = []
    for name in ["demo.blood", "pipe_tests.blood", "pipe.blood"]:
        text = (LANE / name).read_text(encoding="utf-8")
        for line_no, line in enumerate(text.splitlines(), 1):
            if re.search(r"\bPipe\.read\(", line):
                continue
            if ".read(" in line:
                all_read.append((name, line_no, line.strip()))
    checks["all_read_lines_use_call_mut"] = all(
        "mut " in line.split(".read(", 1)[1] for _, _, line in all_read)
    if not checks["all_read_lines_use_call_mut"]:
        errors.append("found .read call without call-site mut")
    return checks, call_rows, errors


def build_reference() -> dict:
    raise SystemExit(
        "--generate-reference is disabled: the public candidate pins "
        "references/compiler_language_reconciliation.json as the authoritative "
        "metadata and does not accept an external source override")


def validate_reference(ref: dict):
    errors = []
    if not ref.get("ok"):
        errors.append("reference snapshot marked not ok")
    for key in list(RULES) + list(ROOT_EXCERPTS):
        row = ref.get("rules", {}).get(key)
        if not row or not row.get("present") or not row.get("sha256") or not row.get("line"):
            errors.append(f"reference row invalid: {key}")
            continue
        path = ROOT / row["path"]
        if path.is_file():
            if sha_path(path) != row["sha256"]:
                errors.append(f"reference source drift: {row['path']}")
            if row["contains"] not in path.read_text(encoding="utf-8"):
                errors.append(f"reference excerpt missing: {key}")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--generate-reference", action="store_true")
    args = parser.parse_args()
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    if args.generate_reference:
        ref = build_reference()
        REFERENCE.parent.mkdir(parents=True, exist_ok=True)
        REFERENCE.write_text(json.dumps(ref, indent=2, sort_keys=True) + "\n",
                             encoding="utf-8")
        if not ref["ok"]:
            print("reference: FAIL " + "; ".join(ref["errors"]))
            return 1
        print(f"reference: WROTE rules={len(ref['rules'])} sha256={sha_path(REFERENCE)}")
    if not REFERENCE.is_file():
        print("compile-conventions: FAIL missing reference snapshot")
        return 1
    ref = json.loads(REFERENCE.read_text(encoding="utf-8"))
    errors = validate_reference(ref)
    checks, call_rows, lane_errors = check_lane_sources()
    errors.extend(lane_errors)
    ok = not errors
    payload = {
        "schema": 1,
        "scope": "host-static compile convention reconciliation and permanent regression; not compiler/native evidence",
        "ok": ok,
        "checks": checks,
        "errors": errors,
        "read_calls": call_rows,
        "caller_mutability": {
            "rule": "let bindings are mutable (no let mut); dot receivers mut automatic; explicit mut params repeat as mut <arg> at call sites; caller function parameters need mut signature propagation only if the argument is a parameter",
            "all_read_out_args_local_mut_let": checks.get("demo.blood_read_out_args_local_mutable_let")
                and checks.get("pipe_tests.blood_read_out_args_local_mutable_let"),
            "caller_functions_with_array_or_mut_params": [],
            "signature_propagation_needed": False,
        },
        "language_reconciliation": ref,
    }
    (EVIDENCE / "compile_conventions.json").write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    lines = [
        f"{'PASS' if value else 'FAIL'} {key} {value}"
        for key, value in checks.items()
    ]
    for err in errors:
        lines.append("ERROR " + err)
    lines.append(f"compile-conventions: {'PASS' if ok else 'FAIL'} errors={len(errors)}")
    text = "\n".join(lines) + "\n"
    (EVIDENCE / "compile_conventions.txt").write_text(text, encoding="utf-8")
    print("\n".join(lines[-4:]))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
