#!/usr/bin/env python3
"""Static independent audit for the self-contained trace/reservation overlay.

Verifies pinned published task-guest/decoder bases and lane delta sources, trace constants
against the ABI, bounded trace writes, both handoff-reserved scratch and trace regions
declared/checked before first use, and all 50 oracle-ordered trace call sites are derived
from actual observed operation returns/state/errors rather than embedded literals.

Lightweight/read-only; no compiler, emitter, QEMU, GDB, heavy scope, or Git writes.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
LANE = HERE.parent
sys.path.insert(0, str(HERE))
import trace_lib  # noqa: E402
import trace_paths  # noqa: E402

ROOT = trace_paths.find_root(LANE)


class AuditError(AssertionError):
    pass


def require(ok, msg):
    if not ok:
        raise AuditError(msg)


def parse_blood_consts(text: str) -> dict:
    out = {}
    for m in re.finditer(r"(?m)^\s*(?:pub\s+)?const\s+([A-Z0-9_]+):\s*u64\s*=\s*([^;]+);", text):
        raw = m.group(2).strip()
        raw = re.sub(r"u64$", "", raw).strip()
        try:
            out[m.group(1)] = int(raw, 0)
        except ValueError:
            pass
    return out


def strip_comments(text: str) -> str:
    """Remove // line comments outside string/char literals, preserving offsets/newlines."""
    out = list(text)
    i, n, quote = 0, len(text), None
    while i < n:
        ch = text[i]
        if quote is not None:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            j = i
            while j < n and text[j] not in "\r\n":
                out[j] = " "
                j += 1
            i = j
            continue
        i += 1
    return "".join(out)


def mask_non_code(text: str) -> str:
    """Blank comments and string/char literal contents while preserving offsets/newlines."""
    out = list(text)
    i, n, quote = 0, len(text), None
    while i < n:
        ch = text[i]
        if quote is not None:
            if ch == "\\":
                out[i] = " "
                if i + 1 < n and text[i + 1] not in "\r\n":
                    out[i + 1] = " "
                i += 2
                continue
            if ch == quote:
                out[i] = " "
                quote = None
                i += 1
                continue
            if ch not in "\r\n":
                out[i] = " "
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            j = i
            while j < n and text[j] not in "\r\n":
                out[j] = " "
                j += 1
            i = j
            continue
        if ch in ("'", '"'):
            quote = ch
            out[i] = " "
            i += 1
            continue
        i += 1
    return "".join(out)


def _function_spans(text: str) -> dict[str, tuple[int, int]]:
    code = mask_non_code(text)
    boundary = re.compile(r"(?m)^\s*(?:(?:pub|priv)\s+)?(?:fn|const)\s+")
    fn_re = re.compile(
        r"(?m)^\s*(?:(?:pub|priv)\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")
    bounds = [m.start() for m in boundary.finditer(code)]
    spans = {}
    for m in fn_re.finditer(code):
        end = next((b for b in bounds if b > m.start()), len(text))
        spans[m.group(1)] = (m.start(), end)
    return spans


def extract_function_body(text: str, name: str) -> str:
    spans = _function_spans(text)
    require(name in spans, f"function {name} not found")
    start, end = spans[name]
    return strip_comments(text)[start:end]
def trace_helpers_in(body: str) -> list[str]:
    code = mask_non_code(body)
    return re.findall(
        r"(?<![A-Za-z0-9_.])guest\.trace\.([A-Za-z0-9_]+)\s*\(", code)


def event_helper(event) -> str:
    tag = event[0]
    if tag == "init":
        return "init_" + event[1]
    if tag == "grant":
        return "grant_" + event[1]
    if tag == "tick":
        return {"Charged": "tick_charged", "SliceExpired": "tick_slice_expired",
                "Idle": "tick_idle"}[event[1]]
    if tag == "wait":
        return "wait_" + event[1]
    if tag == "wait_status":
        return "wait_status_" + event[1].lower()
    if tag == "exit":
        return "exit_task"
    if tag == "yield":
        return "yield_task"
    return tag


def check_abi_matches_blood(trace_text: str, abi: dict):
    code = mask_non_code(trace_text)
    consts = parse_blood_consts(code)
    rm = abi["reserved_memory"]
    want = {
        "TRACE_BASE": int(rm["base"], 0),
        "TRACE_BYTES": int(rm["bytes"]),
        "TRACE_WORDS": int(rm["words"]),
        "HEADER_WORDS": int(abi["header"]["words"]),
        "RECORD_WORDS": int(abi["record"]["words"]),
        "MAX_RECORDS": int(abi["record"]["capacity"]),
        "TRACE_VERSION": int(abi["header"]["version"]),
        "HEADER_MAGIC": int(abi["header"]["magic"], 0),
        "RECORD_MAGIC": int(abi["record"]["magic"], 0),
    }
    for name, value in want.items():
        require(consts.get(name) == value,
                f"trace.blood constant {name}={consts.get(name)} != ABI {value}")
    for name, value in abi["event_kinds"].items():
        key = "KIND_" + name
        require(consts.get(key) == int(value),
                f"trace.blood constant {key}={consts.get(key)} != ABI {value}")
    sub_const = {
        ("INIT", "sched"): "SUB_INIT_SCHED",
        ("INIT", "ipc"): "SUB_INIT_IPC",
        ("GRANT", "send"): "SUB_GRANT_SEND",
        ("GRANT", "receive"): "SUB_GRANT_RECEIVE",
        ("TICK", "Charged"): "SUB_TICK_CHARGED",
        ("TICK", "SliceExpired"): "SUB_TICK_SLICE_EXPIRED",
        ("TICK", "Idle"): "SUB_TICK_IDLE",
        ("WAIT", "send"): "SUB_WAIT_SEND",
        ("WAIT", "receive"): "SUB_WAIT_RECEIVE",
        ("WAIT_STATUS", "Waiting"): "SUB_WAIT_STATUS_WAITING",
        ("WAIT_STATUS", "Ready"): "SUB_WAIT_STATUS_READY",
        ("WAIT_STATUS", "Cancelled"): "SUB_WAIT_STATUS_CANCELLED",
        ("WAIT_STATUS", "Stale"): "SUB_WAIT_STATUS_STALE",
        ("SEND", "msg"): "SUB_SEND_MSG",
        ("ERROR", "expected"): "SUB_ERROR_EXPECTED",
        ("ERROR", "unknown"): "SUB_ERROR_UNKNOWN",
        ("AUDIT", "clean"): "SUB_AUDIT_CLEAN",
        ("AUDIT", "unknown"): "SUB_ERROR_UNKNOWN",
    }
    for category, table in abi["subkinds"].items():
        for name, value in table.items():
            key = sub_const.get((category, name))
            require(key is not None, f"unmapped ABI subkind {category}.{name}")
            require(consts.get(key) == int(value),
                    f"trace.blood constant {key}={consts.get(key)} != ABI {value}")
    for forbidden in ("258u64", "259u64", "0x1111u64", "0x2222u64",
                      "std.os", "std.sys", "libc", "ffi", "syscall", "0x0f, 0x05"):
        require(forbidden not in trace_text,
                f"trace.blood contains forbidden/specific data or foreign surface: {forbidden}")
    borrows = re.findall(r"std\.phys_words_mut_at<u64>\(([^)]+)\)", code)
    require(len(borrows) == 4
            and sorted(borrows) == ["BITMAP_VADDR", "BITMAP_VADDR",
                                    "BITMAP_VADDR", "HANDOFF_SLICE_HEADER"],
            f"trace.blood physical borrows not limited to header slot/trace region: {borrows}")
    require("std.phys_bytes_from_parts" not in code,
            "trace.blood must not use unguarded byte region borrows")
    require("set_slice_header(mut header_words, TRACE_BASE, TRACE_WORDS)" in code
            and "words[i] = 0u64" in code
            and "header_valid(words) && words[3] == 0u64" in code
            and "!header_valid(words) || words[3] != MAX_RECORDS" in code,
            "trace init/finish readback hardening markers missing")
    require("priv fn record_offset(index: u64) -> u64 {" in code
            and "HEADER_WORDS + index * RECORD_WORDS" in code,
            "trace record offset formula missing")
    require("if count >= MAX_RECORDS {" in code
            and "let at = record_offset(count)" in code
            and "words[6] = 1u64" in code
            and "words[3] = count + 1u64" in code
            and "if !header_valid(words) || words[3] != MAX_RECORDS || words[6] != 0u64 {"
            in code,
            "trace bounded writer/overflow checks missing")
    require("while i < TRACE_WORDS {" in code,
            "trace region initialization loop missing")
    base = consts.get("TRACE_BASE", 0)
    size = consts.get("TRACE_BYTES", 0)
    require(base % 0x1000 == 0 and size > 0 and size % 0x1000 == 0
            and consts.get("TRACE_WORDS", 0) * 8 == size,
            "trace region geometry/page alignment invalid")
    require(base >= 0x200c000 and base + size <= 0x200f000,
            "trace region overlaps frozen stack/scratch/guard windows")
    for item in abi["reserved_memory"]["disjoint_ranges"]:
        lo, hi = int(item[0], 0), int(item[1], 0)
        require(not (base < hi and lo < base + size),
                f"trace region overlaps ABI reserved range {lo:#x}..{hi:#x} ({item[2]})")
    require(consts.get("MAX_RECORDS") == abi["expected_events"] == 50,
            "trace capacity is not exactly bounded to 50 records")
    require(consts.get("HEADER_WORDS", 0) + consts.get("MAX_RECORDS", 0)
            * consts.get("RECORD_WORDS", 0) <= consts.get("TRACE_WORDS", 0),
            "bounded record capacity exceeds reserved trace region")
    return consts


TRACE_ARG_COUNTS = {
    "init_sched": 4, "init_ipc": 7, "spawn": 2, "pick": 2,
    "create_endpoint": 4, "grant_send": 3, "grant_receive": 3,
    "tick_charged": 2, "tick_slice_expired": 2, "tick_idle": 0,
    "yield_task": 1, "wait_receive": 2, "wait_send": 2,
    "wait_status_waiting": 0, "wait_status_ready": 0,
    "wait_status_cancelled": 0, "wait_status_stale": 0,
    "block": 2, "send": 4, "wake": 3, "receive": 4, "cancel_wait": 2,
    "cancel_wait_error": 1, "exit_task": 2, "revoke": 3, "send_error": 1,
    "cancel": 2, "cancel_error": 1, "pick_error": 1, "close_error": 1,
    "close": 4, "audit": 1,
}
ERROR_HELPERS = {
    "cancel_wait_error", "send_error", "cancel_error", "pick_error", "close_error",
}
WAIT_STATUS_VARIANTS = {
    "wait_status_waiting": "Waiting", "wait_status_ready": "Ready",
    "wait_status_cancelled": "Cancelled", "wait_status_stale": "Stale",
}


def extract_trace_calls(text: str) -> list[dict]:
    """Extract every live guest.trace.<helper>(...) call with balanced argument text."""
    calls = []
    code = mask_non_code(text)
    stripped = strip_comments(text)
    pattern = re.compile(r"(?<![A-Za-z0-9_.])guest\.trace\.([A-Za-z0-9_]+)\s*\(")
    pos = 0
    while True:
        m = pattern.search(code, pos)
        if not m:
            break
        name = m.group(1)
        open_pos = m.end() - 1
        depth = 0
        quote = None
        j = open_pos
        while j < len(stripped):
            ch = stripped[j]
            if quote is not None:
                if ch == "\\":
                    j += 2
                    continue
                if ch == quote:
                    quote = None
            elif ch in ("'", '"'):
                quote = ch
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        require(j < len(stripped), f"unterminated guest.trace.{name} call")
        start = m.start()
        calls.append({"name": name, "args_text": stripped[open_pos + 1:j],
                      "before": code[max(0, start - 420):start],
                      "after": code[j + 1:j + 321],
                      "prefix": code[max(0, start - 200):start],
                      "start": start, "end": j + 1})
        pos = j + 1
    return calls
def split_trace_args(args_text: str) -> list[str]:
    if not args_text.strip():
        return []
    args, cur = [], []
    depth = 0
    for ch in args_text:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == "," and depth == 0:
            args.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        args.append(tail)
    return args


def _norm(expr: str) -> str:
    return re.sub(r"\s+", " ", expr).strip()


def _defined(main_text: str, pattern: str) -> bool:
    return re.search(pattern, mask_non_code(main_text), re.S) is not None


def _last_let_before(code_before: str, var: str):
    matches = list(re.finditer(
        rf"(?m)^\s*let\s+{re.escape(var)}\s*=", code_before))
    return matches[-1] if matches else None


def _require_binding(code_before: str, var: str, rhs_pattern: str, label: str):
    m = _last_let_before(code_before, var)
    require(m is not None,
            f"{label} binding for {var} missing before trace call")
    rest = code_before[m.end():]
    require(re.match(rf"\s*(?:{rhs_pattern})", rest) is not None,
            f"{label} binding for {var} does not derive from {rhs_pattern}")
    return m


def audit_call_provenance(main_text: str, calls: list[dict]) -> dict:
    code = mask_non_code(main_text)
    spans = _function_spans(main_text)
    require(len(calls) == 50,
            f"trace provenance must cover exactly 50 calls, got {len(calls)}")
    live_event_calls = [c for c in extract_trace_calls(main_text)
                        if c["name"] in TRACE_ARG_COUNTS]
    require(len(live_event_calls) == 50,
            f"main must contain exactly 50 live event calls, got {len(live_event_calls)}")
    used_live = set()

    def match_live(call):
        tail = (call.get("before") or "")[-120:]
        args_norm = _norm(call["args_text"])
        for idx, lc in enumerate(live_event_calls):
            if idx in used_live or lc["name"] != call["name"]:
                continue
            if _norm(lc["args_text"]) != args_norm:
                continue
            if tail and lc["before"].endswith(tail):
                return idx, lc
        candidates = [
            i for i, lc in enumerate(live_event_calls)
            if i not in used_live and lc["name"] == call["name"]
            and _norm(lc["args_text"]) == args_norm
        ]
        if len(candidates) == 1:
            return candidates[0], live_event_calls[candidates[0]]
        return None, None

    evidence = []
    for call in calls:
        name = call["name"]
        require(name in TRACE_ARG_COUNTS, f"unknown trace helper {name}")
        args = split_trace_args(call["args_text"])
        nargs = [_norm(a) for a in args]
        require(len(args) == TRACE_ARG_COUNTS[name],
                f"guest.trace.{name} argument count {len(args)} != {TRACE_ARG_COUNTS[name]}")
        for arg in args:
            require(arg, f"guest.trace.{name} has empty argument")
            require('"' not in arg and "'" not in arg,
                    f"guest.trace.{name} embeds string literal: {arg}")
            cleaned = re.sub(r"\[\s*\d+\s*\]", "", arg)
            cleaned = re.sub(r"[!=]=\s*0u64", "", cleaned)
            require(not re.search(
                r"(?<![A-Za-z0-9_])(?:0x[0-9a-fA-F]+|\d+)(?:u(?:8|16|32|64))?(?![A-Za-z0-9_])",
                cleaned),
                f"guest.trace.{name} embeds numeric expected/observed literal: {arg}")
            require(not re.search(r"\b(?:true|false)\b", arg),
                    f"guest.trace.{name} embeds hardcoded boolean literal: {arg}")
            require(re.fullmatch(r"[A-Za-z0-9_\s.\(\)\[\],!=&|]+", arg) is not None
                    and re.search(r"[A-Za-z_]", arg) is not None,
                    f"guest.trace.{name} argument is not a derived expression: {arg}")
        live_idx, live = match_live(call)
        require(live is not None,
                f"cannot bind guest.trace.{name} to a live call in main.blood")
        used_live.add(live_idx)
        start_pos = live["start"]
        end_pos = live["end"]
        span = None
        for fname, (fs, fe) in spans.items():
            if fs <= start_pos < fe:
                span = (fname, fs, fe)
                break
        require(span is not None, f"guest.trace.{name} outside a function")
        fname, fs, fe = span
        body_code = code[fs:fe]
        before_local = body_code[:start_pos - fs]
        before_near = code[max(0, start_pos - 420):start_pos]
        after_near = code[end_pos:end_pos + 321]

        if name == "init_sched":
            require(_defined(code, r"let\s+sc\s*=\s*cells\[0\]\.sched\.config\(\)"),
                    "init_sched config not read from scheduler")
            helper = mask_non_code(extract_function_body(main_text, "scheduler_config"))
            require(len(re.findall(r"(?m)^\s*let\s+sc\s*=", helper)) == 1
                    and re.search(r"let\s+sc\s*=\s*cells\[0\]\.sched\.config\(\)",
                                  helper) is not None
                    and re.search(r"(?m)^\s*sc\s*$", helper) is not None,
                    "scheduler_config helper must read cells[0].sched.config() and return sc")
            _require_binding(before_local, "sc", r"scheduler_config\(cells\)", name)
            require(nargs == [f"sc.{f}" for f in (
                "max_tasks", "base_slice", "wakeup_credit", "starvation_threshold")],
                f"init_sched args not scheduler config fields: {nargs}")
        elif name == "init_ipc":
            require(_defined(code, r"let\s+ic\s*=\s*cells\[0\]\.realm\.config\(\)"),
                    "init_ipc config not read from ipc realm")
            helper = mask_non_code(extract_function_body(main_text, "realm_config"))
            require(len(re.findall(r"(?m)^\s*let\s+ic\s*=", helper)) == 1
                    and re.search(r"let\s+ic\s*=\s*cells\[0\]\.realm\.config\(\)",
                                  helper) is not None
                    and re.search(r"(?m)^\s*ic\s*$", helper) is not None,
                    "realm_config helper must read cells[0].realm.config() and return ic")
            _require_binding(before_local, "ic", r"realm_config\(cells\)", name)
            require(nargs == [f"ic.{f}" for f in (
                "max_endpoints", "max_handles", "max_messages", "max_waiters",
                "word_budget", "max_queue_depth", "max_message_words")],
                f"init_ipc args not ipc config fields: {nargs}")
        elif name in ("spawn", "pick"):
            m0 = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)\.slot", nargs[0])
            require(m0 is not None and nargs[1] == f"{m0.group(1)}.generation",
                    f"guest.trace.{name} args not same-task slot/generation: {nargs}")
            var = m0.group(1)
            if name == "spawn":
                require(_defined(
                    code,
                    rf"let\s+{re.escape(var)}\s*=\s*cells\[0\]\.sched\.spawn\(0i64\)\?"),
                    f"spawn trace variable {var} not from actual scheduler.spawn")
                _require_binding(before_local, var,
                                 r"cells\[0\]\.sched\.spawn\(0i64\)\?", name)
            else:
                require(_defined(
                    code,
                    rf"let\s+{re.escape(var)}\s*=\s*pick_one\(mut\s+cells\[0\]\.sched"),
                    f"pick trace variable {var} not from actual scheduler pick")
                _require_binding(before_local, var,
                                 r"pick_one\(mut\s+cells\[0\]\.sched", name)
        elif name == "create_endpoint":
            require(nargs == [
                "created.endpoint.id()", "created.endpoint.generation()",
                "created.handle.id()", "created.handle.generation()"],
                f"create_endpoint args not observed create result fields: {nargs}")
            require(_defined(
                code, r"let\s+created\s*=\s*cells\[0\]\.realm\.create_endpoint\("),
                "create_endpoint trace variable not from actual realm.create_endpoint")
            _require_binding(before_local, "created",
                             r"cells\[0\]\.realm\.create_endpoint\(", name)
        elif name in ("grant_send", "grant_receive"):
            var = "send_b" if name == "grant_send" else "recv_c"
            holder = "b" if name == "grant_send" else "c"
            require(nargs[0] == f"{var}.id()"
                    and nargs[1] == f"{var}.generation()"
                    and re.fullmatch(rf"actor_of\({holder}\)\.raw\(\)", nargs[2]) is not None,
                    f"guest.trace.{name} args not observed grant result: {nargs}")
            require(_defined(
                code, rf"let\s+{var}\s*=\s*cells\[0\]\.realm\.grant\("),
                f"{name} trace variable {var} not from actual realm.grant")
            _require_binding(before_local, var, r"cells\[0\]\.realm\.grant\(", name)
        elif name in ("tick_charged", "tick_slice_expired"):
            require(nargs == ["id.slot", "id.generation"],
                    f"{name} args not observed tick result id fields: {nargs}")
            variant = "Charged" if name == "tick_charged" else "SliceExpired"
            require(re.search(rf"\.{variant}\s*\{{\s*id\s*\}}\s*=>", before_near) is not None,
                    f"{name} not inside actual .{variant} match arm")
            require(re.search(r"\blet\s+id\s*=", before_near) is None,
                    f"{name} id shadowed before trace call")
        elif name == "yield_task":
            m0 = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)\.slot", nargs[0])
            require(m0 is not None, f"yield_task arg not task slot: {nargs}")
            var = m0.group(1)
            require(_defined(
                code,
                rf"let\s+{re.escape(var)}\s*=\s*cells\[0\]\.sched\.yield_current\(\)\?"),
                f"yield_task variable {var} not from actual scheduler.yield_current")
            _require_binding(before_local, var,
                             r"cells\[0\]\.sched\.yield_current\(\)\?", name)
        elif name == "wait_receive":
            require(nargs == ["token.id()", "token.generation()"],
                    f"wait_receive args not observed token fields: {nargs}")
            require(_defined(
                code, r"let\s+token\s*=\s*token_of\(cells\[0\]\.realm\.wait\("),
                "wait_receive token not from actual realm.wait")
            _require_binding(before_local, "token",
                             r"token_of\(cells\[0\]\.realm\.wait\(", name)
        elif name in WAIT_STATUS_VARIANTS:
            variant = WAIT_STATUS_VARIANTS[name]
            require(re.search(rf"\.{variant}\s*=>\s*$", before_near.rstrip()) is not None,
                    f"guest.trace.{name} is not in an actual .{variant} match arm")
        elif name == "block":
            m0 = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)\.slot", nargs[0])
            require(m0 is not None and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", nargs[1]),
                    f"block args not observed task/key: {nargs}")
            bvar, kvar = m0.group(1), nargs[1]
            require(_defined(
                code,
                rf"let\s+{re.escape(bvar)}\s*=\s*cells\[0\]\.sched\.block_current\("),
                f"block trace variable {bvar} not from actual block_current")
            require(_defined(
                code, rf"let\s+{re.escape(kvar)}\s*=\s*blocked_wait_key\("),
                f"block wait key {kvar} not read back from blocked state")
            _require_binding(before_local, bvar,
                             r"cells\[0\]\.sched\.block_current\(", name)
            _require_binding(before_local, kvar, r"blocked_wait_key\(", name)
        elif name == "send":
            m0 = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)\.id\(\)", nargs[0])
            require(m0 is not None and nargs[1] == f"{m0.group(1)}.generation()"
                    and nargs[2] == f"{m0.group(1)}.id() != 0u64"
                    and re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)\.len", nargs[3]) is not None,
                    f"send args not observed send result/payload: {nargs}")
            svar = m0.group(1)
            pvar = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)\.len", nargs[3]).group(1)
            require(_defined(
                code, rf"let\s+{re.escape(svar)}\s*=\s*cells\[0\]\.realm\.send\("),
                f"send trace variable {svar} not from actual realm.send")
            require(_defined(
                code, rf"let\s+{re.escape(pvar)}\s*=\s*ipc\.Payload\."),
                f"send payload variable {pvar} not an actual ipc.Payload")
            _require_binding(before_local, svar, r"cells\[0\]\.realm\.send\(", name)
            _require_binding(before_local, pvar, r"ipc\.Payload\.", name)
        elif name == "wake":
            m0 = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)\.slot", nargs[0])
            require(m0 is not None and nargs[1] == f"{m0.group(1)}.generation"
                    and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", nargs[2]),
                    f"wake args not observed id/key: {nargs}")
            kvar = nargs[2]
            require(_defined(code, rf"let\s+{re.escape(kvar)}\s*=\s*blocked_wait_key\("),
                    f"wake wait key {kvar} not read back from blocked state")
            _require_binding(before_local, kvar, r"blocked_wait_key\(", name)
            require(f"cells[0].sched.wake_one({kvar})" in code
                    and re.search(r"match\s+cells\[0\]\.sched\.wake_one\([^)]*\)\?",
                                  before_near) is not None
                    and ".Some(id) =>" in before_near,
                    "wake trace not inside actual wake_one Some(id) match arm")
        elif name == "receive":
            require(nargs == [
                "msg.sender.raw()", "msg.payload.len",
                "msg.payload.words[0]", "msg.payload.words[1]"],
                f"receive args not observed message fields: {nargs}")
            require(_defined(
                code, r"let\s+msg\s*=\s*cells\[0\]\.realm\.receive\("),
                "receive trace variable not from actual realm.receive")
            _require_binding(before_local, "msg", r"cells\[0\]\.realm\.receive\(", name)
        elif name == "cancel_wait":
            require(nargs == ["token.id()", "token.generation()"],
                    f"cancel_wait args not observed token fields: {nargs}")
            require(_defined(
                code,
                r"let\s+token\s*=\s*(?:token_of\(cells\[0\]\.realm\.wait\(|st\.token)"),
                "cancel_wait token not from actual realm.wait state")
            _require_binding(before_local, "token",
                             r"(?:token_of\(cells\[0\]\.realm\.wait\(|st\.token)", name)
        elif name in ERROR_HELPERS:
            m0 = re.fullmatch(
                r"err is (ipc\.Failure|scheduler\.SchedulerError)\.([A-Za-z_][A-Za-z0-9_]*)",
                nargs[0])
            require(m0 is not None,
                    f"guest.trace.{name} does not derive from actual caught err: {nargs[0]}")
            require(re.search(r"\.Err\(\s*err\s*\)\s*=>", before_near) is not None,
                    f"guest.trace.{name} not inside actual .Err(err) arm")
            variant = f"{m0.group(1)}.{m0.group(2)}"
            require(re.search(rf"need\(\s*err\s+is\s+{re.escape(variant)}", after_near) is not None,
                    f"guest.trace.{name} not checked against actual {variant} assertion")
        elif name == "exit_task":
            m0 = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)\.slot", nargs[0])
            require(m0 is not None and nargs[1] == f"{m0.group(1)}.generation",
                    f"exit_task args not observed task fields: {nargs}")
            var = m0.group(1)
            require(_defined(
                code,
                rf"let\s+{re.escape(var)}\s*=\s*cells\[0\]\.sched\.exit_current\(\)\?"),
                f"exit_task variable {var} not from actual scheduler.exit_current")
            _require_binding(before_local, var,
                             r"cells\[0\]\.sched\.exit_current\(\)\?", name)
        elif name == "revoke":
            require(nargs[0] == "st.send_b.id()"
                    and nargs[1] == "st.send_b.generation()"
                    and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", nargs[2]) is not None,
                    f"revoke args not observed handle/return: {nargs}")
            rvar = nargs[2]
            require(_defined(
                code,
                rf"let\s+{re.escape(rvar)}\s*=\s*cells\[0\]\.realm\.revoke\("),
                "revoke result not from actual realm.revoke")
            _require_binding(before_local, rvar, r"cells\[0\]\.realm\.revoke\(", name)
            require(_defined(code,
                             r"let\s+send_b\s*=\s*cells\[0\]\.realm\.grant\("),
                    "revoked send_b handle not from actual realm.grant")
        elif name == "cancel":
            m0 = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)\.slot", nargs[0])
            require(m0 is not None and nargs[1] == f"{m0.group(1)}.generation",
                    f"cancel args not observed task fields: {nargs}")
            cvar = m0.group(1)
            require(_defined(code, rf"let\s+{re.escape(cvar)}\s*=\s*st\."),
                    f"cancel task variable {cvar} not scenario state")
            _require_binding(before_local, cvar, r"st\.", name)
        elif name == "close":
            require(nargs == [
                "report.dropped_messages", "report.dropped_words",
                "report.revoked_handles", "report.cancelled_waits"],
                f"close args not observed close report fields: {nargs}")
            require(_defined(
                code, r"let\s+report\s*=\s*cells\[0\]\.realm\.close_endpoint\("),
                "close trace variable not from actual close_endpoint report")
            _require_binding(before_local, "report",
                             r"cells\[0\]\.realm\.close_endpoint\(", name)
        elif name == "audit":
            require(nargs == ["clean"],
                    f"audit arg not actual clean state variable: {nargs}")
            require(_defined(
                code, r"let\s+clean\s*=\s*cells\[0\]\.sched\.audit_ok\(\)\s*&&\s*"
                r"cells\[0\]\.realm\.audit\(\)\.count\s*==\s*0u64"),
                "audit variable clean not derived from actual scheduler/ipc audits")
            _require_binding(before_local, "clean",
                             r"cells\[0\]\.sched\.audit_ok\(\)\s*&&\s*"
                             r"cells\[0\]\.realm\.audit\(\)\.count\s*==\s*0u64", name)
        evidence.append({"helper": name, "args": args})
    require("fn blocked_wait_key" in code
            and re.search(r"TaskState\.Blocked\s*\{\s*wait_key\s*\}\s*\)\s*=>\s*wait_key",
                          code) is not None,
            "blocked wait-key readback helper missing or not reading TaskState.Blocked")
    return {"records_checked": len(calls), "calls": evidence}
def _verify_pinned(root: Path, pins: dict, rel: str, label: str) -> bytes:
    root = Path(root).resolve()
    path = root / rel
    current = root
    for part in Path(rel).parts:
        current = current / part
        require(not current.is_symlink(), f"symlink in pinned {label}: {rel}")
    require(path.is_file(), f"missing pinned {label}: {rel}")
    require(path.resolve().is_relative_to(root), f"pinned {label} escapes checkout: {rel}")
    data = path.read_bytes()
    want = pins.get("files", {}).get(rel)
    require(want is not None, f"{label} not pinned: {rel}")
    require(trace_lib.sha256_bytes(data) == want,
            f"pinned {label} stale/changed: {rel}")
    return data


def audit_emitter_reservation(emitter_text: str, abi: dict) -> dict:
    handoff = abi["handoff_reservations"]
    code = mask_non_code(emitter_text)
    require("priv const GUEST_SCRATCH_VADDR: u64 = 0x2008000u64;" in code,
            "emitter missing fixed guest scratch base")
    require("priv const GUEST_SCRATCH_PAGES: u64 = 4u64;" in code,
            "emitter missing fixed guest scratch page count")
    require("priv const GUEST_SCRATCH_BYTES: u64 = GUEST_SCRATCH_PAGES * PAGE_SIZE;"
            in code, "emitter missing fixed guest scratch byte formula")
    require("priv const GUEST_TRACE_VADDR: u64 = 0x200c000u64;" in code,
            "emitter missing fixed guest trace base")
    require("priv const GUEST_TRACE_PAGES: u64 = 2u64;" in code,
            "emitter missing fixed guest trace page count")
    require("priv const GUEST_TRACE_BYTES: u64 = GUEST_TRACE_PAGES * PAGE_SIZE;"
            in code, "emitter missing fixed guest trace byte formula")
    require(("ranges.push(Segment { file_off: 0u64, vaddr: GUEST_SCRATCH_VADDR, "
             "size: GUEST_SCRATCH_BYTES, flags: 0u32 });") in code,
            "emitter handoff missing fixed scratch range")
    require(("ranges.push(Segment { file_off: 0u64, vaddr: GUEST_TRACE_VADDR, "
             "size: GUEST_TRACE_BYTES, flags: 0u32 });") in code,
            "emitter handoff missing fixed trace range")
    table_start = code.index("let ranges: Vec<Segment> = Vec.new();")
    table_end = code.index("for i in 0..segs.len() {", table_start)
    table = code[table_start:table_end]
    expected_order = [
        "BOOT_VADDR", "PT_VADDR", "STACK_GUARD_VADDR", "HANDOFF_VADDR",
        "BITMAP_VADDR", "GUEST_SCRATCH_VADDR", "GUEST_TRACE_VADDR", "EXC_GUARD_VADDR",
    ]
    order = re.findall(
        r"ranges\.push\(\s*Segment\s*\{\s*file_off:\s*0u64,\s*vaddr:\s*([A-Z0-9_]+),",
        table)
    require(order == expected_order,
            f"emitter fixed handoff range order/count mismatch: {order}")
    require(len(re.findall(r"ranges\.push\(", table)) == len(expected_order),
            "emitter fixed handoff table has extra/unknown ranges")
    all_pushes = re.findall(
        r"ranges\.push\(\s*Segment\s*\{[^}]*vaddr:\s*([A-Za-z0-9_.]+)", code)
    require(len(all_pushes) == len(expected_order) + 1
            and all_pushes[-1] == "seg.vaddr",
            f"emitter dynamic payload ranges malformed: {all_pushes}")
    bitmap = order.index("BITMAP_VADDR")
    scratch_at = order.index("GUEST_SCRATCH_VADDR")
    trace_at = order.index("GUEST_TRACE_VADDR")
    exc = order.index("EXC_GUARD_VADDR")
    require(bitmap < scratch_at < trace_at < exc,
            "emitter handoff must order bitmap, scratch, trace, exception guard")
    require("if i != 0u64 && i != 15u64 {" in code,
            "emitter guard-entry absence condition weakened")
    require("let paddr: u64 = STACK_GUARD_VADDR + i * PAGE_SIZE;" in code
            and "pt.put_u64_le(3u64 * PAGE_SIZE + i * 8u64, paddr | 3u64 | NX_BIT);"
            in code,
            "emitter PT_STACK RW+NX identity mapping changed")
    require("if ranges.len() > HANDOFF_MAX_RANGES {" in code,
            "emitter handoff range bound check missing")
    return {
        "scratch_base": handoff["scratch"]["base"],
        "scratch_bytes": handoff["scratch"]["bytes"],
        "trace_base": handoff["trace"]["base"],
        "trace_bytes": handoff["trace"]["bytes"],
        "handoff_order_bitmap_scratch_trace_guard": True,
        "handoff_actual_fixed_order": order,
        "guards_absent_entries": [0, 15],
        "scratch_mapped_entries": [8, 9, 10, 11],
        "trace_mapped_entries": [12, 13],
        "wx_unchanged": True,
    }


def audit_guest_reservation(main_text: str, abi: dict) -> dict:
    handoff = abi["handoff_reservations"]
    scratch = handoff["scratch"]
    trace = handoff["trace"]
    code = mask_non_code(main_text)
    require("priv const SCRATCH_VADDR: u64 = 0x2008000u64;" in code,
            "guest missing scratch base constant")
    require("priv const SCRATCH_BYTES: u64 = 0x4000u64;" in code,
            "guest missing scratch byte constant")
    require("priv const SCRATCH_END: u64 = SCRATCH_VADDR + SCRATCH_BYTES;" in code,
            "guest missing scratch end constant")
    require("priv const TRACE_VADDR: u64 = 0x200c000u64;" in code,
            "guest missing trace base constant")
    require("priv const TRACE_BYTES: u64 = 0x2000u64;" in code,
            "guest missing trace byte constant")
    require("priv const TRACE_END: u64 = TRACE_VADDR + TRACE_BYTES;" in code,
            "guest missing trace end constant")
    require("fn handoff_declares_reservations(ho: [u8]) -> bool" in code,
            "guest missing handoff_declares_reservations")
    res_fn = mask_non_code(extract_function_body(main_text, "handoff_declares_reservations"))
    require(re.search(r"if\s+start\s*>\s*end\s*\{\s*return\s+false\s*\}",
                      res_fn) is not None,
            "guest handoff reservation check lost start>end refusal")
    require(re.search(
        r"if\s+start\s*==\s*SCRATCH_VADDR\s*&&\s*end\s*==\s*SCRATCH_END\s*\{\s*"
        r"exact_scratch\s*=\s*true\s*\}\s*else\s+if\s*\(?\s*start\s*<\s*SCRATCH_END"
        r"\s*&&\s*SCRATCH_VADDR\s*<\s*end\s*\)?\s*\{\s*return\s+false\s*\}",
        res_fn) is not None,
        "guest handoff scratch exact-entry/partial-overlap refusal weakened")
    require(re.search(
        r"if\s+start\s*==\s*TRACE_VADDR\s*&&\s*end\s*==\s*TRACE_END\s*\{\s*"
        r"exact_trace\s*=\s*true\s*\}\s*else\s+if\s*\(?\s*start\s*<\s*TRACE_END"
        r"\s*&&\s*TRACE_VADDR\s*<\s*end\s*\)?\s*\{\s*return\s+false\s*\}",
        res_fn) is not None,
        "guest handoff trace exact-entry/partial-overlap refusal weakened")
    require(re.search(r"exact_scratch\s*&&\s*exact_trace\s*\}\s*$", res_fn) is not None,
            "guest handoff final check must require both exact reservations")
    gate_fn = mask_non_code(extract_function_body(main_text, "startup_gate"))
    require("if !handoff_declares_reservations(ho)" in gate_fn
            and "return 101u8" in gate_fn,
            "guest startup gate does not require both handoff declarations")
    main_fn = mask_non_code(extract_function_body(main_text, "main"))
    for token in ("startup_gate()", "fill_canary()", "run_scenario()"):
        require(main_fn.count(token) == 1,
                f"guest main must call {token} exactly once")
    require(main_fn.index("startup_gate()") < main_fn.index("fill_canary()")
            and main_fn.index("startup_gate()") < main_fn.index("run_scenario()")
            and main_fn.index("fill_canary()") < main_fn.index("run_scenario()"),
            "guest startup gate must run before first scratch/trace/canary/scenario use")
    run_fn = mask_non_code(extract_function_body(main_text, "run_scenario"))
    require("set_slice_header(mut words, GUEST_BUF_ADDR" in run_fn,
            "guest run_scenario first scratch use marker missing")
    order_tokens = (
        "set_slice_header(mut words, GUEST_BUF_ADDR",
        "guest.trace.init()", "guest.trace.init_sched(", "guest.trace.init_ipc(",
        "phase_setup(", "phase_comm(", "phase_close(", "guest.trace.finish()",
    )
    positions = []
    for token in order_tokens:
        require(run_fn.count(token) == 1,
                f"guest run_scenario must contain exactly one {token!r}")
        positions.append(run_fn.index(token))
    require(positions == sorted(positions),
            "guest run_scenario scratch/init/event/phase/finish order invalid")
    require(handoff.get("guest_check_before_first_scratch_use") is True
            and handoff.get("guest_check_before_first_trace_use") is True,
            "ABI guest pre-use startup checks disabled")
    return {
        "scratch_range": [scratch["base"], hex(int(scratch["base"], 0) + int(scratch["bytes"]))],
        "trace_range": [trace["base"], hex(int(trace["base"], 0) + int(trace["bytes"]))],
        "both_exact_ranges_and_partial_overlap_refusal": True,
        "startup_gate_before_first_scratch_and_trace_use": True,
        "init_sched_ipc_phases_finish_order": list(order_tokens),
        "failure_guest_status": handoff["failure_guest_status"],
    }
def audit_integrated_sources(root: Path, pins: dict, abi: dict, oracle_events) -> dict:
    root = Path(root).resolve()
    lane = LANE.resolve()
    lane_rel = lane.relative_to(root).as_posix()
    main_rel = f"{lane_rel}/overlay/guest/source/guest/main.blood"
    trace_rel = f"{lane_rel}/overlay/guest/source/guest/trace.blood"
    emitter_rel = f"{lane_rel}/overlay/toolchain/boot_emit/main.blood"
    layout_rel = f"{lane_rel}/overlay/stack/v3-guest.json"
    guard_rel = "boot/task-guest-v1/overlay/guest/source/guard/guard.blood"

    # Published component, baseline oracle, guard, and decoder bases stay pinned/unchanged.
    for rel, label in (
        ("components/scheduler/scheduler.blood", "published scheduler"),
        ("components/ipc/ipc.blood", "published ipc"),
        ("boot/task-guest-v1/overlay/guest/source/guest/main.blood",
         "published baseline guest main"),
        ("toolchain/guest-decoder-v1/overlay/toolchain/boot_emit/x86.blood",
         "published decoder x86"),
        ("toolchain/guest-decoder-v1/overlay/toolchain/boot_emit/x86_decode_tests.blood",
         "published decoder tests"),
    ):
        _verify_pinned(root, pins, rel, label)

    main_bytes = _verify_pinned(root, pins, main_rel, "integrated guest main")
    trace_bytes = _verify_pinned(root, pins, trace_rel, "integrated trace.blood")
    emitter_bytes = _verify_pinned(root, pins, emitter_rel, "integrated emitter main")
    layout_bytes = _verify_pinned(root, pins, layout_rel, "stack layout metadata")
    guard_bytes = _verify_pinned(root, pins, guard_rel, "unchanged guard source")
    main_text = main_bytes.decode("utf-8")
    trace_text = trace_bytes.decode("utf-8")
    emitter_text = emitter_bytes.decode("utf-8")
    guard_text = guard_bytes.decode("utf-8")
    main_code = mask_non_code(main_text)

    require("guest.trace" not in guard_text and "STACK_GUARD" in guard_text,
            "guard probe changed or instrumented")
    require("guest.trace.init()" in main_text and "guest.trace.finish()" in main_text,
            "instrumented main missing trace init/finish")
    require("STACK_GUARD" not in main_text and "0x2000000u64" not in main_text,
            "instrumented main touches guard probe/guard page")
    require("0x200f000u64" not in main_text,
            "instrumented main touches exception guard")

    consts = check_abi_matches_blood(trace_text, abi)
    guest_res = audit_guest_reservation(main_text, abi)
    emitter_res = audit_emitter_reservation(emitter_text, abi)
    try:
        layout = json.loads(layout_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise AuditError(f"stack layout JSON invalid: {exc}") from exc
    layout_res = trace_lib.validate_stack_layout(layout, abi)
    all_calls = extract_trace_calls(main_text)
    require(len(all_calls) == 52,
            f"instrumented main must have exactly 52 trace calls (50 events + init/finish), "
            f"got {len(all_calls)}")

    expected_helpers = [event_helper(e) for e in oracle_events]
    require(len(expected_helpers) == 50, "oracle helper count != 50")
    block_c_index = next(i for i, e in enumerate(oracle_events)
                         if list(e) == ["block", 2, 77])
    exit_c_index = next(i for i, e in enumerate(oracle_events)
                        if i > block_c_index and list(e) == ["exit", 2, 1])
    expected_setup = expected_helpers[2:block_c_index + 1]
    expected_comm = expected_helpers[block_c_index + 1:exit_c_index + 1]
    expected_close = expected_helpers[exit_c_index + 1:]

    setup_text = extract_function_body(main_text, "phase_setup")
    comm_text = extract_function_body(main_text, "phase_comm")
    close_text = extract_function_body(main_text, "phase_close")
    run_text = extract_function_body(main_text, "run_scenario")
    setup_helpers = trace_helpers_in(setup_text)
    comm_helpers = trace_helpers_in(comm_text)
    close_helpers = trace_helpers_in(close_text)
    run_helpers = [h for h in trace_helpers_in(run_text) if h not in ("init", "finish")]
    require(setup_helpers == expected_setup,
            f"phase_setup trace helper order/count mismatch: {setup_helpers} != {expected_setup}")
    require(comm_helpers == expected_comm,
            f"phase_comm trace helper order/count mismatch: {comm_helpers} != {expected_comm}")
    require(close_helpers == expected_close,
            f"phase_close trace helper order/count mismatch: {close_helpers} != {expected_close}")
    require(run_helpers == expected_helpers[:2],
            f"run_scenario init helper order mismatch: {run_helpers} != {expected_helpers[:2]}")

    ordered_calls = (
        [c for c in extract_trace_calls(run_text) if c["name"] in ("init_sched", "init_ipc")]
        + extract_trace_calls(setup_text)
        + extract_trace_calls(comm_text)
        + extract_trace_calls(close_text)
    )
    require([c["name"] for c in ordered_calls] == expected_helpers,
            "extracted 50 trace call helper sequence differs from oracle")
    require(sorted(c["name"] for c in all_calls) == sorted(
        expected_helpers + ["init", "finish"]),
        "instrumented main has unexpected/duplicate trace helper calls")
    provenance = audit_call_provenance(main_text, ordered_calls)
    require(provenance["records_checked"] == 50,
            f"provenance audit checked {provenance['records_checked']} != 50 records")

    for needle in ("cells[0].sched.spawn", "cells[0].sched.pick_next",
                   "cells[0].sched.tick", "cells[0].sched.yield_current",
                   "cells[0].sched.block_current", "cells[0].sched.wake_one",
                   "cells[0].sched.cancel", "cells[0].sched.exit_current",
                   "cells[0].realm.create_endpoint", "cells[0].realm.grant",
                   "cells[0].realm.wait", "cells[0].realm.send",
                   "cells[0].realm.receive", "cells[0].realm.cancel_wait",
                   "cells[0].realm.revoke", "cells[0].realm.close_endpoint",
                   "handoff_declares_reservations(ho)"):
        require(needle in main_code, f"instrumented main lost actual operation {needle}")

    return {
        "status": "PASS",
        "scope": "self-contained static source audit; no build/QEMU/GDB",
        "trace_constants": {
            "trace_base": hex(consts["TRACE_BASE"]),
            "trace_bytes": consts["TRACE_BYTES"],
            "header_words": consts["HEADER_WORDS"],
            "record_words": consts["RECORD_WORDS"],
            "max_records": consts["MAX_RECORDS"],
            "header_magic": hex(consts["HEADER_MAGIC"]),
            "record_magic": hex(consts["RECORD_MAGIC"]),
        },
        "event_kinds": abi["event_kinds"],
        "helper_sequence_counts": {
            "init": len(run_helpers),
            "phase_setup": len(setup_helpers),
            "phase_comm": len(comm_helpers),
            "phase_close": len(close_helpers),
            "total": len(run_helpers) + len(setup_helpers) + len(comm_helpers)
            + len(close_helpers),
        },
        "helper_sequence_matches_oracle": True,
        "trace_calls_reference_actual_ops_and_state": True,
        "provenance_records_checked": provenance["records_checked"],
        "trace_call_provenance": provenance["calls"],
        "trace_region_no_overlap_with_bitmap_guards_scratch": True,
        "guest_reservation": guest_res,
        "emitter_reservation": emitter_res,
        "stack_layout": layout_res,
        "guard_source_unchanged": True,
        "published_scheduler_ipc_unchanged": True,
        "bounded_region_checked": True,
    }


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=str(ROOT))
    ap.add_argument("--pins", default=str(LANE / "pins.json"))
    ap.add_argument("--json", default=None)
    args = ap.parse_args(argv)
    try:
        root = Path(args.root).resolve()
        pins = json.loads(Path(args.pins).read_text())
        abi = trace_lib.load_abi()
        oracle = trace_lib.load_release_oracle(root, pins)
        result = audit_integrated_sources(root, pins, abi, oracle["events"])
        if args.json:
            try:
                out = trace_paths.ensure_owned_output(
                    Path(args.json), root, LANE, relative_to=Path.cwd())
            except ValueError as exc:
                raise AuditError(str(exc)) from exc
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
        print(f"source_audit: PASS helpers={result['helper_sequence_counts']['total']} "
              f"trace_base={result['trace_constants']['trace_base']} "
              "reservation=scratch+trace-before-first-use allocator-handoff-checked "
              "guard_unchanged=True scheduler_ipc_unchanged=True")
        return 0
    except (AuditError, trace_lib.TraceError, OSError, ValueError, KeyError) as exc:
        print(f"source_audit: FAIL: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
