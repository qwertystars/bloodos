#!/usr/bin/env python3
"""Host-static contract/API/lint/native-regression review for frozen/corrected.

No Blood compiler/type-checker/VM: findings are static audit classifications over
actual pinned upstream signatures/enums plus direct native Blood source checks.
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
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import timed_common as tc  # noqa: E402
LANE = HERE.parent
ROOT = tc.ROOT
SRC = LANE / "source"
STAGE_DIR = LANE / "stage"
PINS_PATH = LANE / "pins.json"
EVIDENCE = LANE / "evidence"

EXPECTED_TESTS = [
    "timed arm attaches scheduler deadline and notify before expiry wins single wake",
    "expiry before notify owns single wake and resolve returns timeout",
    "explicit cancellation wakes blocked timed owner and cancels attached deadline",
    "cancel of expired wait does not steal single wake from key competitor",
    "stale timeout after slot reuse preserves new timed waiter and deadline",
    "failed timed arm rolls back tokens on realm capacity deadline capacity and overflow",
    "recoverable wrong owner keeps blocked obligation and retry wakes reused waiter safe",
    "terminal timeout exhaustion cleans all tokens and rejects repeat wake",
]
BASE_TOKENS = {
    EXPECTED_TESTS[0]: ["w.arm(mut s, mut r, 10u64)", "s.task_deadline(a)",
                        "Woken { index }", "deadline_count() == 0u64",
                        "tick(10u64)", "Winner { index }"],
    EXPECTED_TESTS[1]: ["tick(10u64)", "TimedOut", "WaitsetState.Blocked", "Timeout",
                        "NotWoken", "r.counts().messages == 1u64"],
    EXPECTED_TESTS[2]: [".cancel(", "cancelled_tokens == 1u64", "rep.woke",
                        "deadline_count() == 0u64"],
    EXPECTED_TESTS[3]: ["tick(10u64)", ".cancel(", "block_current(181u64)",
                        "waiter_count(181u64) == 1u64", "!rep.woke"],
    EXPECTED_TESTS[4]: ["slot reuse", "generation == a.generation + 1u64", "StaleOwner",
                        "deadline_time() == 20u64", ".Timeout"],
    EXPECTED_TESTS[5]: ["WaitLimit", "CapacityExhausted", "DeadlineOverflow",
                        "waiters == 0u64", "deadline_count() == 0u64"],
    EXPECTED_TESTS[6]: ["WrongOwner", "WokenCancelled", "token_of", "wait_status",
                        "Blocked { wait_key: 200u64 }"],
    EXPECTED_TESTS[7]: [".Timeout", "waitset_deadlines.WaitsetError.NotWoken",
                        "NotArmed", "deadline_count() == 0u64", "cancelled_tokens == 0u64"],
}
CORRECTED_EXTRA_TOKENS = {
    EXPECTED_TESTS[0]: [],
    EXPECTED_TESTS[1]: ["timeout_repeat_resolve_rejected"],
    EXPECTED_TESTS[2]: [],
    EXPECTED_TESTS[3]: [],
    EXPECTED_TESTS[4]: ["stale_notify_rejected", "stale_resolve_rejected"],
    EXPECTED_TESTS[5]: ["realm_waitlimit_arm_rejected", "deadline_capacity_arm_rejected",
                        "overflow_arm_rejected"],
    EXPECTED_TESTS[6]: ["wrong_owner_notify_rejected"],
    EXPECTED_TESTS[7]: ["post_timeout_resolve_rejected"],
}
EXPECTED_NAMESPACES = {
    "waitset_deadlines.blood": ["waitset_deadlines"],
    "waitset_deadlines_tests.blood": ["waitset_deadlines.tests"],
    "demo.blood": ["waitset_deadlines.demo"],
    "package.blood": [],
}
FORBIDDEN_BLOOD = [
    (r"\bstd\b", "std service reference"),
    (r"\bVec\b", "Vec/heap type"),
    (r"\bBox\b", "Box/heap type"),
    (r"\bString\b", "String/heap type"),
    (r"\buse\b", "use/import"),
    (r"\bextern\b", "extern"),
    (r"\bsyscall\b", "syscall"),
    (r"\blibc\b", "libc"),
    (r"#\[", "attribute"),
]
FORBIDDEN_NAMESPACES = [
    r"\bservice_deadlines\b", r"\bteam-service-deadlines\b", r"\bjournal\.",
    r"\bvfs\.", r"\bmemory\.", r"\belf\.", r"\bvm\.", r"\bsessions\.",
    r"\brecovery\.", r"\bserial\.", r"\bintrospection\.", r"\balloc\.",
]
GENERIC_DEADLINE_APIS = [
    "schedule_deadline", "schedule_after", "expire_next_deadline", "cancel_deadline",
]
PRIVATE_STATE = [r"\bnext_order\b", r"\bnow_ticks\b", r"\.slots\b",
                 r"\.deadlines\b", r"\.mono\b"]
REQUIRED_ADAPTER_API = [
    "scheduler.Scheduler", "ipc.Realm", "clock.DeadlineId",
    "s.block_current_until(", "s.task_deadline(", "s.now_ns(",
    "s.deadline(", "s.wake_one(", "s.waiter_count(",
    "r.wait(", "r.wait_status(", "r.cancel_wait(",
]
LINT_ALLOW = ["large_copy_struct", "unwired_export"]
LINT_SHA = "03cca215e8ce26c60ee33d4105cbe6fb9f88e47dacc3d64033a74702eafc073f"


def sha_bytes(data: bytes) -> str:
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


def strip_comments_only(text: str) -> str:
    out = []
    i = 0
    n = len(text)
    in_string = False
    while i < n:
        if in_string:
            out.append(text[i])
            if text[i] == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if text[i] == '"':
                in_string = False
            i += 1
            continue
        if text[i] == '"':
            in_string = True
            out.append(text[i])
            i += 1
            continue
        if text[i:i + 2] == "//":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if text[i:i + 2] == "/*":
            end = text.find("*/", i + 2)
            if end < 0:
                return "".join(out)
            i = end + 2
            continue
        out.append(text[i])
        i += 1
    return "".join(out)


def strip_comments_space(text: str) -> str:
    """Replace comments with spaces while preserving length/newlines."""
    chars = list(text)
    i = 0
    n = len(text)
    in_string = False
    while i < n:
        ch = chars[i]
        if in_string:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
            i += 1
            continue
        if ch == "/" and i + 1 < n and chars[i + 1] == "/":
            while i < n and chars[i] != "\n":
                chars[i] = " "
                i += 1
            continue
        if ch == "/" and i + 1 < n and chars[i + 1] == "*":
            chars[i] = chars[i + 1] = " "
            i += 2
            while i < n:
                if chars[i] == "*" and i + 1 < n and chars[i + 1] == "/":
                    chars[i] = chars[i + 1] = " "
                    i += 2
                    break
                if chars[i] != "\n":
                    chars[i] = " "
                i += 1
            continue
        i += 1
    return "".join(chars)


def balanced(text: str):
    cleaned = strip_comments_strings(text)
    pairs = {"{": "}", "[": "]", "(": ")"}
    stack = []
    for ch in cleaned:
        if ch in pairs:
            stack.append(ch)
        elif ch in pairs.values():
            if not stack or pairs[stack[-1]] != ch:
                return [f"unmatched closing {ch!r}"]
            stack.pop()
    if stack:
        return [f"unclosed delimiters {''.join(stack)}"]
    return []


def enum_variants(text: str, name: str):
    m = re.search(rf"pub enum {re.escape(name)}\s*\{{(.*?)\n\}}", text, re.S)
    if not m:
        return None
    body = re.sub(r"//[^\n]*", "", m.group(1))
    body = re.sub(r"/\*.*?\*/", "", body, flags=re.S)
    out = []
    for line in body.splitlines():
        mm = re.match(r"\s*([A-Z][A-Za-z0-9_]*)\s*(?:\{|,|$)", line)
        if mm:
            out.append(mm.group(1))
    return out


def struct_fields(text: str, name: str):
    m = re.search(rf"pub struct {re.escape(name)}\s*\{{(.*?)\n\}}", text, re.S)
    if not m:
        return None
    body = re.sub(r"//[^\n]*", "", m.group(1))
    body = re.sub(r"/\*.*?\*/", "", body, flags=re.S)
    fields = []
    for line in body.splitlines():
        mm = re.search(r"\bpub\s+([A-Za-z_][A-Za-z0-9_]*)\s*:", line)
        if mm:
            fields.append(mm.group(1))
    return fields


def parse_method_fails(text: str, namespace: str) -> dict[str, list[str]]:
    out = {}
    pattern = re.compile(
        rf"pub fn {re.escape(namespace)}\.([A-Za-z_][A-Za-z0-9_]*)\s*\([^)]*\)"
        rf"\s*->[^{{]*?fails\s*\{{([^}}]*)\}}", re.S)
    failing = set()
    for block in re.finditer(rf"pub fn {re.escape(namespace)}\.([A-Za-z_][A-Za-z0-9_]*)\s*\([^)]*\)", text, re.S):
        name = block.group(1)
        tail = text[block.end():block.end() + 400]
        m = re.match(r"\s*->[^{;]*?fails\s*\{([^}]*)\}", tail, re.S)
        if m:
            fails = [x.strip().split(".")[-1] for x in m.group(1).split(",") if x.strip()]
            out[name] = fails
            failing.add(name)
        else:
            out.setdefault(name, [])
    return out


def parse_free_fails(text: str) -> dict[str, list[str]]:
    out = {}
    for m in re.finditer(r"(?:pub|priv)\s+fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\([^)]*\)", text, re.S):
        name = m.group(1)
        if "." in name:
            continue
        tail = text[m.end():m.end() + 500]
        mm = re.match(r"\s*->[^{;]*?fails\s*\{([^}]*)\}", tail, re.S)
        if mm:
            out[name] = [x.strip().split(".")[-1] for x in mm.group(1).split(",") if x.strip()]
        else:
            out.setdefault(name, [])
    return out


def extract_adapter_functions(text: str):
    """Return [(qualified_name, fails_types, body)] from declarations + brace scan."""
    clean = strip_comments_space(text)
    out = []
    decl = re.compile(r"(?m)^(?:pub|priv)\s+fn\s+([A-Za-z0-9_.]+)\s*\(")
    for m in decl.finditer(clean):
        name = m.group(1)
        # Find signature close paren at depth 0.
        i = m.end() - 1
        depth = 0
        while i < len(clean):
            if clean[i] == "(":
                depth += 1
            elif clean[i] == ")":
                depth -= 1
                if depth == 0:
                    i += 1
                    break
            i += 1
        sig_tail = clean[i:clean.find("\n{", i) if False else i + 400]
        fm = re.match(r"\s*->[^{]*?fails\s*\{([^}]*)\}", clean[i:], re.S)
        fails = []
        if fm:
            fails = [x.strip() for x in fm.group(1).split(",") if x.strip()]
            body_start = i + fm.end()
        else:
            body_start = i
        # Find body '{' after signature/fails.
        while body_start < len(clean) and clean[body_start] in " \t\r\n->":
            body_start += 1
        if body_start >= len(clean):
            continue
        if clean[body_start] == "fails":
            b = clean.find("{", body_start)
            if b < 0:
                continue
            e = clean.find("}", b)
            body_start = e + 1
            while body_start < len(clean) and clean[body_start] in " \t\r\n":
                body_start += 1
        if body_start >= len(clean) or clean[body_start] != "{":
            # Try locating next '{' (e.g., return type with generic).
            nxt = clean.find("{", body_start)
            if nxt < 0:
                continue
            body_start = nxt
        depth = 0
        end = None
        for j in range(body_start, len(clean)):
            if clean[j] == "{":
                depth += 1
            elif clean[j] == "}":
                depth -= 1
                if depth == 0:
                    end = j + 1
                    break
        if end is None:
            continue
        out.append((name, fails, clean[body_start:end]))
    return out


def test_blocks(text: str):
    cleaned = strip_comments_only(text)
    matches = list(re.finditer(r'(?m)^\s*test\s+"([^"]+)"\s*\{', cleaned))
    blocks = []
    for m in matches:
        start = m.end() - 1
        depth = 0
        i = start
        in_string = False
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
                i += 1
                continue
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    blocks.append((m.group(1), cleaned[m.start():i + 1]))
                    break
            i += 1
    return blocks


def location(text: str, idx: int) -> str:
    return f"L{text.count(chr(10), 0, idx) + 1}"


def audit(target: str = "corrected"):
    src_dir = SRC
    stage = STAGE_DIR
    pins = json.loads(PINS_PATH.read_text(encoding="utf-8"))
    files = {
        "waitset_deadlines.blood": (src_dir / "waitset_deadlines.blood").read_text(encoding="utf-8"),
        "waitset_deadlines_tests.blood": (src_dir / "waitset_deadlines_tests.blood").read_text(encoding="utf-8"),
        "demo.blood": (src_dir / "demo.blood").read_text(encoding="utf-8"),
        "package.blood": (src_dir / "package.blood").read_text(encoding="utf-8"),
    }
    actual_sched = (ROOT / tc.STAGE_DEPENDENCIES["scheduler.blood"]["source"]).read_text(encoding="utf-8")
    actual_clock = (ROOT / tc.STAGE_DEPENDENCIES["clock.blood"]["source"]).read_text(encoding="utf-8")
    actual_ipc = (ROOT / tc.STAGE_DEPENDENCIES["ipc.blood"]["source"]).read_text(encoding="utf-8")
    errors = []
    findings = []

    def err(category, message):
        findings.append({"category": category, "message": message})
        errors.append(f"{category}: {message}")

    # ---------- API/method/enum drift against actual upstream identities ----------
    sched_methods = parse_method_fails(actual_sched, "Scheduler")
    clock_funs = {}
    for m in re.finditer(r"pub fn ([A-Z][A-Za-z0-9_]*)\.([A-Za-z0-9_]+)\s*\(", actual_clock):
        clock_funs.setdefault(m.group(1), set()).add(m.group(2))
    ipc_methods = parse_method_fails(actual_ipc, "Realm")
    ipc_static = {}
    for m in re.finditer(r"pub fn ([A-Z][A-Za-z0-9_]*)\.([A-Za-z0-9_]+)\s*\(", actual_ipc):
        ipc_static.setdefault(m.group(1), set()).add(m.group(2))
    ws_methods = set(re.findall(r"(?m)^pub fn Waitset\.([A-Za-z0-9_]+)\s*\(", files["waitset_deadlines.blood"]))
    api_counts = {"scheduler_calls": 0, "ipc_calls": 0, "adapter_calls": 0,
                  "enum_references": 0, "config_literals": 0}
    for name, text in files.items():
        code = strip_comments_strings(text)
        for label, method_re, allowed in [
            ("scheduler-API", r"\bs[0-9]*\.([A-Za-z_][A-Za-z0-9_]*)\s*\(", set(sched_methods)),
            ("ipc-API", r"\br[0-9]*\.([A-Za-z_][A-Za-z0-9_]*)\s*\(", set(ipc_methods)),
            ("adapter-API", r"\bw[0-9]*\.([A-Za-z_][A-Za-z0-9_]*)\s*\(", ws_methods),
        ]:
            for match in re.finditer(method_re, code):
                if label == "scheduler-API":
                    api_counts["scheduler_calls"] += 1
                elif label == "ipc-API":
                    api_counts["ipc_calls"] += 1
                else:
                    api_counts["adapter_calls"] += 1
                if match.group(1) not in allowed:
                    err("api_drift", f"{name}:{location(code, match.start())} unknown {label} .{match.group(1)}")
    # Config literal field drift.
    sched_fields = set(struct_fields(actual_sched, "Config") or [])
    ipc_fields = set(struct_fields(actual_ipc, "Config") or [])
    for name, text in files.items():
        code = strip_comments_strings(text)
        for type_name, allowed in [("scheduler.Config", sched_fields), ("ipc.Config", ipc_fields)]:
            for m in re.finditer(re.escape(type_name) + r"\s*\{([^{}]*)\}", code, re.S):
                api_counts["config_literals"] += 1
                got = set(re.findall(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*:", m.group(1)))
                extra = sorted(got - allowed)
                if extra:
                    err("api_drift", f"{name}:{location(code, m.start())} {type_name} unknown fields {extra}")
    # Enum variant references.
    enums = {}
    for ns, source_text in [("scheduler", actual_sched), ("clock", actual_clock), ("ipc", actual_ipc)]:
        for m in re.finditer(r"(?m)^pub enum ([A-Z][A-Za-z0-9_]*)\s*\{", source_text):
            enums[f"{ns}.{m.group(1)}"] = set(enum_variants(source_text, m.group(1)) or [])
    for e in re.finditer(r"(?m)^pub enum ([A-Z][A-Za-z0-9_]*)\s*\{", files["waitset_deadlines.blood"]):
        enums[f"waitset_deadlines.{e.group(1)}"] = set(
            enum_variants(files["waitset_deadlines.blood"], e.group(1)) or [])
    for name, text in files.items():
        code = strip_comments_strings(text)
        for m in re.finditer(r"\b(scheduler|clock|ipc|waitset_deadlines)\.([A-Z][A-Za-z0-9_]*)\.([A-Z][A-Za-z0-9_]*)\b", code):
            api_counts["enum_references"] += 1
            key = f"{m.group(1)}.{m.group(2)}"
            if key in enums and m.group(3) not in enums[key]:
                err("api_drift", f"{name}:{location(code, m.start())} unknown {key}.{m.group(3)}")

    # ---------- direct multi-failure try type mismatch (Blood check) ----------
    # Parse adapter fails sets before direct-try scan.
    adapter_fails = {}
    for m in re.finditer(
            r"pub fn Waitset\.([A-Za-z0-9_]+)\s*\([^)]*\)\s*->[^{]*?fails\s*\{([^}]*)\}",
            files["waitset_deadlines.blood"], re.S):
        adapter_fails[m.group(1)] = [x.strip().split(".")[-1] for x in m.group(2).split(",") if x.strip()]
    demo_fails = parse_free_fails(files["demo.blood"])
    # Scheduler static failing method map (parsed immediate signature only).
    sched_fails = sched_methods
    try_sites = []
    for name, text in files.items():
        code = strip_comments_strings(text)
        for m in re.finditer(r"\(try\s+([A-Za-z_][A-Za-z0-9_.]*)\s*\(", code):
            token = m.group(1)
            fails = None
            if "." in token:
                recv, meth = token.split(".", 1)
                if recv.startswith("w"):
                    fails = adapter_fails.get(meth)
                elif recv.startswith("r"):
                    fails = ipc_methods.get(meth)
                elif recv.startswith("s"):
                    fails = sched_fails.get(meth)
            elif name == "demo.blood":
                fails = demo_fails.get(token)
            if fails is None:
                # bare helper in tests or unknown; report audit gap
                err("api_drift", f"{name}:{location(code, m.start())} unable to resolve try callee {token}")
                continue
            if len(fails) > 1:
                try_sites.append({"file": name, "line": code.count("\n", 0, m.start()) + 1,
                                  "callee": token, "failure_types": fails})
    if try_sites:
        err("blood_check_type_mismatch",
            f"direct multi-failure try sites={len(try_sites)} (try wraps one failure; use explicit try/catch): "
            + "; ".join(f"{x['file']}:{x['line']} {x['callee']}({len(x['failure_types'])} fails)" for x in try_sites))

    # ---------- lint findings predicted from static rules ----------
    lint_path = stage / "blood-lint.json"
    lint_ok = False
    if not lint_path.is_file():
        err("blood_lint_config_missing",
            "stage has no scoped blood-lint.json; lint default will emit unwired_export/large_copy_struct findings")
    else:
        try:
            lint = json.loads(lint_path.read_text(encoding="utf-8"))
            if sorted(lint.get("allow", [])) != LINT_ALLOW or set(lint) != {"allow"}:
                err("blood_lint_config_invalid", f"unexpected allow config: {lint}")
            elif sha_bytes(lint_path.read_bytes()) != LINT_SHA:
                err("blood_lint_config_drift", "scoped lint config bytes differ from reviewed reproduction config")
            else:
                lint_ok = True
        except Exception as exc:  # noqa: BLE001
            err("blood_lint_config_invalid", f"cannot parse blood-lint.json: {exc}")
    # Adapter unused_fails detection.
    adapter_funcs = extract_adapter_functions(files["waitset_deadlines.blood"])
    failing_backend = {}
    for meth, fails in sched_fails.items():
        if fails:
            failing_backend[f"s.{meth}"] = fails
    for meth, fails in ipc_methods.items():
        if fails:
            failing_backend[f"r.{meth}"] = fails
    for fname, fails_types, body in adapter_funcs:
        if not fails_types:
            continue
        short_map = {t.split(".")[-1]: t for t in fails_types}
        used = set()
        for short in short_map:
            if re.search(r"\bfail\s+(?:[A-Za-z0-9_]+\.)?" + re.escape(short) + r"\.", body):
                used.add(short)
        if re.search(r"\bfail\s+err\b", body):
            for method_key, mfails in failing_backend.items():
                recv, meth = method_key.split(".", 1)
                if re.search(r"\b" + re.escape(recv) + r"[0-9]*\." + re.escape(meth) + r"\s*\(", body):
                    for f in mfails:
                        if f in short_map:
                            used.add(f)
        # Direct helper calls (cancel_token catches inside; no fails; release_* no fails).
        for short in short_map:
            if short not in used:
                err("blood_lint_unused_fails",
                    f"Waitset.{fname.split('.', 1)[-1]} declares never-raised {short} in fails row")
    # try/catch catch-all dropping failure without propagation (`_ =>` not `?` / fail)
    for name, text in files.items():
        code = strip_comments_strings(text)
        for m in re.finditer(r"catch\s*\{([\s\S]*?)\n\s*\}", code):
            block = m.group(1)
            for arm in re.finditer(r"(?m)^\s*_\s*=>\s*([^\n,]+)", block):
                if "?" not in arm.group(1) and "fail" not in arm.group(1):
                    err("blood_lint_silent_catch",
                        f"{name}:{location(code, m.start())} catch-all arm drops failure: {arm.group(1).strip()}")
    # Standalone main exhaustive catch/unused local/purity checks.
    for name, text in files.items():
        if "\t" in text or "\r" in text:
            err("source_format", f"{name}: tab or CR character")
        for msg in balanced(text):
            err("source_syntax", f"{name}: {msg}")
    for name, expected_ns in EXPECTED_NAMESPACES.items():
        namespaces = re.findall(r"(?m)^\s*namespace\s+([A-Za-z0-9_.]+)\s*;",
                                strip_comments_only(files[name]))
        if namespaces != expected_ns:
            err("namespace", f"{name}: namespaces {namespaces} != {expected_ns}")
    # Adapter/demo purity and owned attached-deadline boundary.
    for name in ("waitset_deadlines.blood", "demo.blood", "waitset_deadlines_tests.blood"):
        code = strip_comments_strings(files[name])
        for pattern, label in FORBIDDEN_BLOOD:
            if re.search(pattern, code):
                err("purity", f"{name}: forbidden {label}")
        for pattern in FORBIDDEN_NAMESPACES:
            if re.search(pattern, code):
                err("purity", f"{name}: forbidden namespace {pattern}")
        for pattern in PRIVATE_STATE:
            if re.search(pattern, code):
                err("private_state", f"{name}: forbidden private scheduler state access {pattern}")
    adapter_code = strip_comments_strings(files["waitset_deadlines.blood"])
    for api in GENERIC_DEADLINE_APIS:
        if re.search(r"\b" + api + r"\b", adapter_code):
            err("deadline_ownership", f"adapter calls forbidden generic/service deadline API {api}")
    for token in REQUIRED_ADAPTER_API:
        if token not in adapter_code:
            err("deadline_ownership", f"adapter missing required pinned API {token}")
    if not re.search(r"block_current_until\s*\([^)]*\)[\s\S]{0,600}task_deadline\s*\(", adapter_code):
        err("deadline_ownership", "adapter does not read task_deadline after block_current_until")
    pkg = files["package.blood"]
    for token in ["caps: []", "ffi: Ffi { symbols: [] }",
                  'name: "waitset_deadlines"', 'entry: "waitset_deadlines.demo.main"']:
        if token not in pkg:
            err("package_contract", f"package.blood missing {token}")
    # Demo standalone contract: no TaskId == derived provider; exhaustive catch in main.
    demo_code = strip_comments_strings(files["demo.blood"])
    if "priv fn same_task(" not in demo_code:
        err("standalone_contract", "demo missing field-wise same_task helper")
    if re.search(r"(?:pick_one\([^)]*\)|yield_current\(\)|exit_current\(\))\?\s*==\s*[a-z]\b",
                 demo_code):
        err("standalone_contract",
            "demo compares scheduler.TaskId with derived == (standalone Eq_for_u64 provider missing)")
    if re.search(r"task_state\([^)]*\)\s*==", demo_code):
        err("standalone_contract",
            "demo compares derived TaskState/Option with == (standalone Eq provider risk)")
    if target == "corrected":
        main_m = re.search(r"pub fn main\(\) -> u8 \{([\s\S]*)\}\s*$", demo_code)
        if not main_m:
            err("standalone_contract", "demo main signature missing")
        else:
            body = main_m.group(1)
            expected_variants = []
            for ns, txt, ename in [
                ("waitset_deadlines", files["waitset_deadlines.blood"], "WaitsetError"),
                ("scheduler", actual_sched, "SchedulerError"),
                ("ipc", actual_ipc, "Failure"),
            ]:
                expected_variants.extend(
                    f"{ns}.{ename}.{v}" for v in (enum_variants(txt, ename) or []))
            missing = [v for v in expected_variants if v not in body]
            if missing:
                err("standalone_contract", f"demo main catch omits variants: {missing[:5]}")
            found_variants = re.findall(
                r"(?:waitset_deadlines\.WaitsetError|scheduler\.SchedulerError|ipc\.Failure)\.[A-Za-z0-9_]+",
                body,
            )
            duplicates = sorted({v for v in found_variants if found_variants.count(v) > 1})
            if duplicates:
                err("standalone_contract",
                    f"demo main catch has duplicate variants: {duplicates[:5]}")
            extra_variants = sorted(set(found_variants) - set(expected_variants))
            if extra_variants:
                err("standalone_contract",
                    f"demo main catch has unexpected variants: {extra_variants[:5]}")
            if re.search(r"\b_\s*=>", body):
                err("standalone_contract", "demo main catch uses wildcard arm")
            if "run()?" not in body or "0u8" not in body:
                err("standalone_contract", "demo main missing try/run success path")

    # ---------- native direct regressions audit ----------
    tests_text = files["waitset_deadlines_tests.blood"]
    blocks = test_blocks(tests_text)
    names = [n for n, _ in blocks]
    if names != EXPECTED_TESTS:
        err("native_test_discovery", f"test names mismatch: {names}")
    if len(names) != len(set(names)) or len(names) != 8:
        err("native_test_discovery", f"expected 8 unique tests, found {names}")
    for name, body in blocks:
        for token in BASE_TOKENS.get(name, []):
            if token not in body:
                err("native_direct_regression", f"{name}: missing direct assertion token {token!r}")
        if target == "corrected":
            for token in CORRECTED_EXTRA_TOKENS.get(name, []):
                if token not in body:
                    err("native_direct_regression", f"{name}: missing corrected direct assertion {token!r}")
        if re.search(r"\bnext_order\b", strip_comments_strings(body)):
            err("native_direct_regression", f"{name}: resets/reads private next_order")
    # Simultaneous ready+expiry ordering in native expiry test.
    expiry_body = dict(blocks).get(EXPECTED_TESTS[1], "")
    send_key = "r.send(actor_b, send1, ipc.Payload.single(0x22u64))?"
    tick_key = "let _ = s.tick(10u64)?"
    if target == "corrected":
        if send_key not in expiry_body or tick_key not in expiry_body:
            err("native_direct_regression", "expiry-wins test missing ready-send or tick")
        elif expiry_body.index(send_key) > expiry_body.index(tick_key):
            err("native_direct_regression",
                "expiry-wins test sends after tick; simultaneous ready-before-expiry ordering not directly regressed")
    for other_name, other_text in files.items():
        if other_name == "waitset_deadlines_tests.blood":
            continue
        if test_blocks(other_text):
            err("native_test_discovery", f"unexpected test declaration in {other_name}")
    for dep in ("scheduler.blood", "clock.blood", "ipc.blood"):
        p = stage / dep
        if p.is_file() and test_blocks(p.read_text(encoding="utf-8")):
            err("native_test_discovery", f"staged dependency {dep} declares tests")

    # ---------- stage composition/manifest/identity ----------
    if stage.is_symlink() or not stage.is_dir():
        err("stage", "stage missing or symlinked")
    else:
        entries = sorted(p.name for p in stage.iterdir())
        expected_entries = sorted([
            "waitset_deadlines.blood", "waitset_deadlines_tests.blood", "demo.blood",
            "package.blood", "scheduler.blood", "clock.blood", "ipc.blood",
            "MANIFEST.sha256", "stage.json"])
        if target == "corrected":
            expected_entries = sorted(expected_entries + ["blood-lint.json"])
        if entries != expected_entries:
            err("stage", f"stage entries mismatch: {entries} != {expected_entries}")
        for name, text in files.items():
            p = stage / name
            if not p.is_file() or p.read_bytes() != text.encode():
                err("stage", f"staged source differs from target source: {name}")
        if target == "corrected":
            p = stage / "blood-lint.json"
            if not p.is_file() or p.read_text(encoding="utf-8") != (SRC / "blood-lint.json").read_text(encoding="utf-8"):
                err("stage", "staged blood-lint.json differs from corrected source")
        for dep, actual_path in [
            ("scheduler.blood", ROOT / tc.STAGE_DEPENDENCIES["scheduler.blood"]["source"]),
            ("clock.blood", ROOT / tc.STAGE_DEPENDENCIES["clock.blood"]["source"]),
            ("ipc.blood", ROOT / tc.STAGE_DEPENDENCIES["ipc.blood"]["source"]),
        ]:
            p = stage / dep
            if not p.is_file() or p.read_bytes() != actual_path.read_bytes():
                err("stage", f"staged dependency differs from actual independent source: {dep}")
        info = json.loads((stage / "stage.json").read_text(encoding="utf-8"))
        manifest = (stage / "MANIFEST.sha256").read_text(encoding="utf-8")
        expected_files = sorted(list(files) + (["blood-lint.json"] if target == "corrected" else [])
                                + ["scheduler.blood", "clock.blood", "ipc.blood"])
        if sorted(info.get("files", {})) != expected_files:
            err("stage", f"stage.json file set mismatch: {sorted(info.get('files', {}))}")
        for fname, expected in info.get("files", {}).items():
            p = stage / fname
            if not p.is_file() or sha_bytes(p.read_bytes()) != expected:
                err("stage", f"stage.json hash mismatch: {fname}")
        manifest_expected = "".join(
            f"{info['files'][n]}  {n}\n" for n in sorted(info["files"]))
        if manifest != manifest_expected:
            err("stage", "MANIFEST.sha256 mismatch")
        if sha_bytes(manifest.encode()) != info.get("manifest_sha256"):
            err("stage", "stage.json manifest_sha256 mismatch")
        if target == "corrected":
            for finding in tc.privacy_findings_tree(stage):
                err("stage_portability", finding)

    # ---------- pins vs actual source identity ----------
    reviewed = pins.get("reviewed_source_pins", {})
    for rel, expected in reviewed.items():
        p = ROOT / rel
        if not p.is_file() or sha_bytes(p.read_bytes()) != expected:
            err("pin_drift", f"reviewed pin mismatch: {rel}")
    if target == "corrected":
        for name in sorted(files) + ["blood-lint.json"]:
            exp = pins.get("lane_sources", {}).get(name)
            p = src_dir / name
            if not p.is_file() or exp != sha_bytes(p.read_bytes()):
                err("pin_drift", f"corrected lane source pin mismatch: {name}")
        for dep in ("scheduler.blood", "clock.blood", "ipc.blood"):
            info = pins.get("stage_dependencies", {}).get(dep)
            if not info:
                err("pin_drift", f"missing stage dependency pin: {dep}")
                continue
            p = ROOT / info.get("source", "")
            if not p.is_file() or sha_bytes(p.read_bytes()) != info.get("sha256"):
                err("pin_drift", f"stage dependency pin mismatch: {dep}")

    payload = {
        "schema": 1,
        "target": target,
        "scope": "host-static API/type/lint/native-regression audit; not Blood compiler/VM/QEMU",
        "ok": not errors,
        "error_count": len(errors),
        "errors": errors,
        "findings": findings,
        "details": {
            "native_tests": names,
            "try_sites": try_sites,
            "stage_entries": sorted(p.name for p in stage.iterdir()) if stage.is_dir() else [],
            "lint_config_present": lint_path.is_file(),
            "lint_config_ok": lint_ok,
            "api_audit": {
                "scheduler_public_methods": len(sched_methods),
                "ipc_public_methods": len(ipc_methods),
                "adapter_public_methods": len(ws_methods),
                "scheduler_config_fields": sorted(sched_fields),
                "ipc_config_fields": sorted(ipc_fields),
                "enum_types_checked": sorted(enums),
                "counts": api_counts,
            },
        },
    }
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    (EVIDENCE / f"contract_{target}.json").write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return payload


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", choices=["frozen", "corrected"], required=True)
    args = parser.parse_args()
    payload = audit(args.target)
    if payload["errors"]:
        print(f"contract[{args.target}]: FAIL findings={len(payload['errors'])}")
        for line in payload["errors"]:
            print(f"  - {line}")
        return 1
    print(f"contract[{args.target}]: PASS tests={len(payload['details']['native_tests'])} "
          f"stage_entries={len(payload['details']['stage_entries'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
