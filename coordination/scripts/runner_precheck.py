#!/usr/bin/env python3
"""Static-only readiness checks for runner shell scripts.

Read-only lexical analysis of a runner, its lane scratch helper, and the
provisioner script.  Two readiness questions are answered:

1. scratch guard: does the runner's scratch preparation accept a relocated lane
   path, or does it reject it because of a hardcoded lane name?
2. warm-only path: if the runner calls
   ``toolchain/scripts/provision_patched_toolchain.sh`` (which has a cold-build
   branch), is a fail-closed warm-cache preflight required before the call and
   is the provisioner given an isolated cache view?

This public CLI is strictly static: it never imports or executes target lane
code, never spawns subprocesses, and never runs behavioral probes. Unclassified
shell shapes fail closed and are reported explicitly under
``unsupported_syntax``. All path diagnostics are repository-relative.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

HARDCODED_GATED_SCRATCH_RE = re.compile(r"\.bloodos/work/([A-Za-z0-9._-]+)/\.gated-scratch")
WORK_LITERAL_RE = re.compile(r"\.bloodos/work/([A-Za-z0-9._-]+)")
ROOT_WORK_CONTRACT_RE = re.compile(
    r'ROOT="\$\{1:-\}"[\s\S]*WORK="\$\{2:-\}"|Usage:[^\n]*<checkout-root>[^\n]*<work-dir>'
)
WARM_CALL_RE = re.compile(
    r"^(?:export\s+)?(?:"
    r"(?P<var>[A-Za-z_][A-Za-z0-9_]*)=\"?\$\(\s*python3(?:\s+-B)?\s+"
    r"[\"']?[^\"'\s]*check_warm_cache\.py[\"']?"
    r"|python3(?:\s+-B)?\s+[\"']?[^\"'\s]*check_warm_cache\.py[\"']?"
    r")"
)
PROVISION_TOKEN_RE = re.compile(r"\bprovision[A-Za-z0-9_${}./-]*\.sh\b")
PROVISION_INVOKE_RE = re.compile(
    r"(?:"
    r'BLOODOS_PATCHED_TOOLCHAIN=["\']?\$SAFE_OUT["\']?[^;\n]*provision_patched_toolchain\.sh'
    r'|\$\(\s*["\']?[^\s"\']*provision_patched_toolchain\.sh'
    r'|(?:^|[;&|]\s*|\b(?:bash|sh|source)\s+|\.\s+)["\']?[^\s"\']*provision_patched_toolchain\.sh'
    r")"
)
MASKED_GUARD_RE = re.compile(
    r"\|\|\s*(?:true|echo|printf|sleep|test)\b|\|\|\s*:(?:\s|$|\))"
)
ISOLATED_ASSIGN_RE = re.compile(r"^(?:export\s+|readonly\s+)?SAFE_OUT=")
ISOLATED_LINK_RE = re.compile(
    r'^ln\s+-s\s+["\']\$(?P<var>[A-Za-z_][A-Za-z0-9_]*)["\']\s+'
    r'["\']\$SAFE_OUT/'
)
PROVISION_SAFE_OUT_RE = re.compile(
    r'BLOODOS_PATCHED_TOOLCHAIN=["\']?\$SAFE_OUT["\']?'
)


def find_checkout_root(start: Path) -> Path | None:
    for candidate in (start, *start.parents):
        if (candidate / "PROJECT.md").is_file() and (
            candidate / "coordination" / "AGENTS.md"
        ).is_file():
            return candidate
    return None


def _shell_lines(text: str) -> list[tuple[int, str, bool]]:
    """Lex shell lines enough to drop comments/heredoc/quote data.

    Returns (1-based line, cleaned code, executable_eligible). Here-doc bodies,
    comments, and continuation lines that begin inside a multi-line quote are
    not executable candidates. This is deliberately conservative: unsupported
    shell shapes remain unclassified and must fail closed in callers.
    """
    lines = text.splitlines()
    out: list[tuple[int, str, bool]] = []
    heredoc_delims: list[tuple[str, bool]] = []
    stack: list[list[bool]] = [[False, False]]  # per-context [in_single, in_double]
    for lineno, raw in enumerate(lines, 1):
        if heredoc_delims:
            delim, strip_tabs = heredoc_delims[0]
            candidate = raw.lstrip("\t") if strip_tabs else raw
            if candidate == delim:
                heredoc_delims.pop(0)
            out.append((lineno, "", False))
            continue
        start_in_quote = any(single or double for single, double in stack)
        kept: list[str] = []
        line_heredocs: list[tuple[str, bool]] = []
        escaped = False
        i = 0
        n = len(raw)
        while i < n:
            ch = raw[i]
            if escaped:
                kept.append(ch)
                escaped = False
                i += 1
                continue
            ctx = stack[-1]
            in_single, in_double = ctx
            if ch == "\\" and not in_single:
                kept.append(ch)
                escaped = True
                i += 1
                continue
            if ch == "'" and not in_double:
                ctx[0] = not in_single
                kept.append(ch)
                i += 1
                continue
            if ch == '"' and not in_single:
                ctx[1] = not in_double
                kept.append(ch)
                i += 1
                continue
            if ch == "$" and not in_single and i + 1 < n and raw[i + 1] == "(":
                if i + 2 < n and raw[i + 2] == "(":
                    kept.append("$((")
                    i += 3
                    continue
                stack.append([False, False])
                kept.append("$(")
                i += 2
                continue
            if ch == ")" and not in_single and not in_double and len(stack) > 1:
                stack.pop()
                kept.append(ch)
                i += 1
                continue
            if ch == "#" and not in_single and not in_double:
                prev = raw[i - 1] if i > 0 else " "
                if i == 0 or prev in " \t;|&()<>":
                    break
            if ch == "<" and not in_single and not in_double and raw.startswith("<<", i):
                if raw.startswith("<<<", i):
                    kept.append("<<<")
                    i += 3
                    continue
                j = i + 2
                strip_tabs = False
                if j < n and raw[j] == "-":
                    strip_tabs = True
                    j += 1
                while j < n and raw[j] in " \t":
                    j += 1
                quote = None
                if j < n and raw[j] in "'\"":
                    quote = raw[j]
                    j += 1
                start = j
                while j < n:
                    if quote:
                        if raw[j] == quote:
                            break
                    elif raw[j] in " \t;|&()<>":
                        break
                    j += 1
                word = raw[start:j]
                if quote and j < n and raw[j] == quote:
                    j += 1
                if word:
                    line_heredocs.append((word, strip_tabs))
                kept.append(raw[i:j])
                i = j
                continue
            kept.append(ch)
            i += 1
        code = "".join(kept)
        out.append((lineno, code, not start_in_quote))
        if line_heredocs:
            heredoc_delims.extend(line_heredocs)
    return out


def _ends_continuation(code: str) -> bool:
    stripped = code.rstrip()
    count = len(stripped) - len(stripped.rstrip("\\"))
    return count % 2 == 1


def _logical_commands(text: str) -> tuple[list[tuple[int, str, bool]], list[dict[str, Any]]]:
    shell = _shell_lines(text)
    logical: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for lineno, code, eligible in shell:
        if not code.strip():
            continue
        if current is None:
            current = {
                "start": lineno,
                "raw_start": code,
                "eligible": eligible,
                "parts": [],
            }
        part = code.strip()
        cont = _ends_continuation(code)
        if cont and part.endswith("\\"):
            part = part[:-1].rstrip()
        current["parts"].append(part)
        if cont:
            continue
        current["text"] = " ".join(p for p in current["parts"] if p)
        logical.append(current)
        current = None
    if current is not None:
        current["text"] = " ".join(p for p in current["parts"] if p)
        logical.append(current)
    return shell, logical


def strip_comments(text: str) -> list[tuple[int, str]]:
    """Return (1-based line number, code) pairs with shell comments removed."""
    return [(lineno, code) for lineno, code, _eligible in _shell_lines(text)]


def display_path(path: Path, root: Path | None) -> str:
    if root is not None:
        try:
            return path.resolve().relative_to(root.resolve()).as_posix()
        except (OSError, ValueError):
            pass
    return path.name if path.is_absolute() else path.as_posix()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _find_prepare_script(runner: Path, lane: Path, code_text: str) -> Path | None:
    if "prepare_scratch.sh" not in code_text:
        return None
    candidates = [
        lane / "scripts" / "prepare_scratch.sh",
        lane / "tools" / "prepare_scratch.sh",
        runner.parent / "prepare_scratch.sh",
    ]
    if '"$LANE/scripts/prepare_scratch.sh"' in code_text:
        candidates.insert(0, lane / "scripts" / "prepare_scratch.sh")
    if '"$BASE/tools/prepare_scratch.sh"' in code_text:
        candidates.insert(0, lane / "tools" / "prepare_scratch.sh")
    for candidate in candidates:
        if candidate.is_file() and not candidate.is_symlink():
            return candidate
    return None


def _analyze_scratch(
    runner: Path,
    lane: Path,
    root: Path | None,
    code_lines: list[tuple[int, str]],
    code_text: str,
) -> tuple[dict[str, Any], Path | None]:
    info: dict[str, Any] = {
        "lane": display_path(lane, root),
        "lane_name": lane.name,
        "prepare_script": None,
        "contract": None,
        "kind": None,
        "hardcoded_lanes": [],
        "lane_matches_hardcoded": None,
        "relocatable": None,
        "blocking": [],
        "warnings": [],
        "notes": [],
    }
    prepare = _find_prepare_script(runner, lane, code_text)
    if prepare is None and "prepare_scratch.sh" in code_text:
        info["contract"] = "unresolved"
        info["kind"] = "unresolved-prepare-script"
        info["blocking"].append(
            "unsupported_prepare_scratch_missing: runner references "
            "prepare_scratch.sh but no regular non-symlink script resolved"
        )
        return info, None

    if prepare is not None:
        info["prepare_script"] = display_path(prepare, root)
        prep_text = prepare.read_text(encoding="utf-8", errors="replace")
        prep_code_lines = strip_comments(prep_text)
        prep_code = "\n".join(line for _, line in prep_code_lines)
        info["contract"] = (
            "root-work" if ROOT_WORK_CONTRACT_RE.search(prep_code) else "scratch-path"
        )
        hardcoded = sorted(set(HARDCODED_GATED_SCRATCH_RE.findall(prep_code)))
        info["hardcoded_lanes"] = hardcoded
        prep_invoked = bool(
            re.search(
                r'(?:^|\n|\s)(?:bash|sh|source|\.)\s+"?[^"\n]*prepare_scratch\.sh',
                code_text,
            )
        )
        derived_lane = bool(
            "EXPECTED=\"$LANE/.gated-scratch\"" in prep_code
            and re.search(r"LANE=.*SCRIPT_DIR", prep_code)
            and re.search(r'\[\s*"\$SCR"\s*!=\s*"\$EXPECTED"\s*\]', prep_code)
            and re.search(r"\bexit\s+2\b", prep_code)
        )
        if not prep_invoked:
            info["blocking"].append(
                "unsupported_prepare_scratch_not_invoked: runner references "
                "prepare_scratch.sh without a recognized bash/source invocation"
            )
        if hardcoded:
            info["relocatable"] = False
            info["kind"] = "hardcoded-lane-path"
            info["lane_matches_hardcoded"] = lane.name in hardcoded
            if lane.name not in hardcoded:
                info["blocking"].append(
                    "hardcoded_scratch_guard_mismatch: "
                    f"lane={lane.name} guard_lanes={','.join(hardcoded)}"
                )
            info["blocking"].append(
                "hardcoded_scratch_guard_not_relocatable: "
                f"guard_lanes={','.join(hardcoded)}"
            )
        elif (
            info["contract"] == "root-work"
            and '"$ROOT/.bloodos/tmp/"*|"$ROOT/.bloodos/work/"*)' in prep_code
            and 'cache_guard_work_tree "$ROOT" "$WORK"' in prep_code
        ):
            info["relocatable"] = True
            info["kind"] = "root-work-containment"
            info["notes"].append(
                "scratch path accepted from runner argument with checkout containment"
            )
        elif derived_lane:
            info["relocatable"] = True
            info["kind"] = "derived-lane-path"
            # Compare the runner's lane-local scratch assignment with prepare's.
            runner_scr = re.search(r'(?:^|\s)SCR="\$LANE/([^"\s]+)"', code_text)
            prep_expect = re.search(r'EXPECTED="\$LANE/([^"\s]+)"', prep_code)
            if runner_scr and prep_expect and runner_scr.group(1) != prep_expect.group(1):
                info["blocking"].append(
                    "scratch_path_contract_mismatch: "
                    f"runner={runner_scr.group(1)} prepare={prep_expect.group(1)}"
                )
            if not (runner_scr and prep_expect):
                info["blocking"].append(
                    "unsupported_derived_scratch_contract: runner/prepare "
                    "lane-local scratch assignments not recognized"
                )
            info["notes"].append("expected scratch path derived from script location")
        else:
            info["relocatable"] = None
            info["kind"] = "unclassified-prepare-guard"
            info["blocking"].append(
                "unsupported_prepare_scratch_guard_shape: guard not positively classified"
            )
        return info, prepare

    # No separate prepare_scratch.sh: inspect inline scratch handling only.
    literals = sorted(set(WORK_LITERAL_RE.findall(code_text)))
    info["contract"] = "inline"
    inline_contained = bool(
        "bloodos_norm_work_path" in code_text
        and "bloodos_resolve_work_override" in code_text
        and '"$root/.bloodos/tmp/"*|"$root/.bloodos/work/"*)' in code_text
        and '[ ! -L "$rp" ]' in code_text
    )
    if literals:
        info["hardcoded_lanes"] = literals
        info["lane_matches_hardcoded"] = lane.name in literals
        info["kind"] = "inline-root-relative"
        info["relocatable"] = None
        for literal in literals:
            if literal != lane.name:
                info["warnings"].append(
                    f"inline_scratch_literal_differs_from_lane: lane={lane.name} literal={literal}"
                )
        if lane.name not in literals and not inline_contained:
            info["blocking"].append(
                "unsupported_inline_scratch_literal: literal differs from lane and "
                "no recognized inline work-override containment"
            )
        info["notes"].append("no prepare_scratch.sh reference; inline scratch paths only")
    elif inline_contained:
        info["kind"] = "inline-contained-work-override"
        info["relocatable"] = True
        info["notes"].append(
            "inline work override enforces canonical .bloodos/tmp or .bloodos/work containment"
        )
    else:
        info["kind"] = "no-explicit-scratch-guard"
        info["blocking"].append(
            "unsupported_scratch_guard_unclassified: no prepare_scratch.sh guard, "
            "inline lane literal, or recognized inline containment"
        )
        info["notes"].append("no prepare_scratch.sh reference or inline scratch literal")
    return info, None


def _inspect_provisioner(root: Path | None) -> dict[str, Any]:
    info: dict[str, Any] = {
        "path": None,
        "exists": False,
        "cold_build_branch": False,
        "warm_only_supported": False,
        "writes_shared_bloodos_dirs": False,
        "sha256": None,
    }
    if root is None:
        return info
    prov = root / "toolchain" / "scripts" / "provision_patched_toolchain.sh"
    info["path"] = "toolchain/scripts/provision_patched_toolchain.sh"
    if not prov.is_file() or prov.is_symlink():
        return info
    info["exists"] = True
    info["sha256"] = sha256_file(prov)
    text = prov.read_text(encoding="utf-8", errors="replace")
    code = "\n".join(line for _, line in strip_comments(text))
    info["cold_build_branch"] = (
        bool(re.search(r'"\$SEED_BLOOD"\s+build\s+--dev\b', code))
        and bool(re.search(r'"\$tmp/blood"\s+build\s+--std-store\b', code))
        and bool(re.search(r'mv\s+"\$tmp"\s+"\$out"', code))
    )
    info["warm_only_supported"] = bool(
        re.search(r"--warm-only|BLOODOS_WARM_ONLY", code)
    )
    info["writes_shared_bloodos_dirs"] = (
        'TMP_BASE="$ROOT/.bloodos/tmp"' in code
        and 'CACHE_BASE="$ROOT/.bloodos/cache"' in code
        and 'mkdir -p -m 0700 "$TMP_BASE" "$CACHE_BASE"' in code
    )
    return info


def _guard_tool_problem(text: str) -> str | None:
    tool_args = re.findall(r"--tool\s+([^\s)]+)", text)
    if "--print-env" in text:
        if tool_args:
            return "guard_tool_arg_conflict"
        return None
    if not tool_args:
        return "guard_tool_arg_missing"
    if len(tool_args) != 1:
        return "guard_tool_arg_multiple"
    if tool_args[0].strip("\"'") != "$TOOL":
        return "guard_tool_path_mismatch"
    return None


def _inert_warm_mentions(raw_text: str) -> list[int]:
    """Lines mentioning check_warm_cache.py in non-executable shell context."""
    shell = _shell_lines(raw_text)
    by_line = {lineno: (code, eligible) for lineno, code, eligible in shell}
    mentions: list[int] = []
    for lineno, raw in enumerate(raw_text.splitlines(), 1):
        if "check_warm_cache.py" not in raw:
            continue
        code, eligible = by_line.get(lineno, ("", False))
        if not eligible or not code.strip():
            mentions.append(lineno)
    return mentions


def _analyze_cold_fallback(
    root: Path | None,
    logical: list[dict[str, Any]],
    code_text: str,
    raw_text: str,
) -> dict[str, Any]:
    eligible = [cmd for cmd in logical if cmd["eligible"]]
    inert_warm_mentions = _inert_warm_mentions(raw_text)
    warm_attempts: list[dict[str, Any]] = []
    unclassified_warm_mentions: list[int] = []
    for idx, cmd in enumerate(logical):
        text = cmd["text"]
        if not cmd["eligible"] or "check_warm_cache.py" not in text:
            continue
        match = WARM_CALL_RE.match(text)
        if not match or cmd["raw_start"][:1] in (" ", "\t"):
            unclassified_warm_mentions.append(cmd["start"])
            continue
        chunk = text
        if re.search(r"\|\|\s*\{\s*$", chunk):
            brace_depth = 1
            j = idx + 1
            pieces = [chunk]
            while j < len(logical) and brace_depth > 0 and j - idx <= 8:
                piece = logical[j]["text"]
                pieces.append(piece)
                brace_depth += piece.count("{") - piece.count("}")
                j += 1
            chunk = " ".join(pieces)
        reason: str | None = None
        if MASKED_GUARD_RE.search(text):
            reason = "guard_failure_masked"
        elif re.search(r"\)[\"']?\s*\|\|\s*\{", chunk):
            brace = re.search(r"\)[\"']?\s*\|\|\s*\{([^}]*)\}", chunk, re.S)
            if not brace or not re.search(r"\bexit\s+[12]\b", brace.group(1)):
                reason = "guard_status_not_fail_closed"
        elif not re.search(
            r"\)[\"']?\s*\|\|\s*(?:exit\s+[12]\b|return\s+[12]\b|fail\b)", chunk
        ):
            direct_ok = match.group("var") is None and bool(
                re.search(
                    r'check_warm_cache\.py["\']?[^\n]*?\|\|\s*'
                    r"(?:exit\s+[12]\b|return\s+[12]\b|fail\b)",
                    chunk,
                )
            )
            if not direct_ok:
                reason = "guard_status_not_fail_closed"
        tool_reason = _guard_tool_problem(chunk)
        if reason is None and tool_reason is not None:
            reason = tool_reason
        warm_attempts.append(
            {
                "line": cmd["start"],
                "var": match.group("var"),
                "valid": reason is None,
                "reason": reason,
            }
        )

    valid_guards = [a for a in warm_attempts if a["valid"]]
    guarded_warm_lines = [a["line"] for a in valid_guards]
    warm_lines = sorted(
        {cmd["start"] for cmd in eligible if "check_warm_cache.py" in cmd["text"]}
    )

    provision_lines: list[int] = []
    provision_unknown: list[tuple[int, str]] = []
    text_by_line: dict[int, str] = {}
    for cmd in eligible:
        text = cmd["text"]
        text_by_line[cmd["start"]] = text
        tokens = list(PROVISION_TOKEN_RE.finditer(text))
        if not tokens:
            continue
        if PROVISION_INVOKE_RE.search(text):
            provision_lines.append(cmd["start"])
            continue
        exact_only = all(t.group(0) == "provision_patched_toolchain.sh" for t in tokens)
        if exact_only and re.search(r"\bsha256sum\b", text):
            continue
        if exact_only and re.match(r"^(?:echo|printf|:)\b", text) and "$(" not in text:
            continue
        for token in tokens:
            provision_unknown.append((cmd["start"], token.group(0)))

    earliest_provision = min(provision_lines) if provision_lines else None
    guards_before = [
        g
        for g in valid_guards
        if earliest_provision is None or g["line"] < earliest_provision
    ]
    warm_before_provision = bool(guards_before)

    guard_result_changes: list[int] = []
    valid_guard_lines = {g["line"] for g in valid_guards}
    for guard in valid_guards:
        var = guard["var"]
        if not var:
            continue
        reassign_re = re.compile(
            rf"^(?:export\s+|readonly\s+)?{re.escape(var)}\s*="
        )
        for cmd in eligible:
            if cmd["start"] <= guard["line"]:
                continue
            if cmd["start"] in valid_guard_lines:
                continue
            if reassign_re.match(cmd["text"]):
                guard_result_changes.append(cmd["start"])

    isolated_reasons: list[str] = []
    safe_out_assign_lines = [
        cmd["start"] for cmd in eligible if ISOLATED_ASSIGN_RE.match(cmd["text"])
    ]
    link_records: list[tuple[int, str]] = []
    for cmd in eligible:
        link_match = ISOLATED_LINK_RE.match(cmd["text"])
        if link_match:
            link_records.append((cmd["start"], link_match.group("var")))
    if provision_lines:
        if not safe_out_assign_lines:
            isolated_reasons.append("SAFE_OUT assignment not executed")
        elif min(safe_out_assign_lines) > earliest_provision:
            isolated_reasons.append("SAFE_OUT assigned after provisioner invocation")
        bound_links = [
            (ln, var)
            for ln, var in link_records
            if ln < earliest_provision
            and any(g["var"] == var for g in guards_before)
            and ln not in guard_result_changes
        ]
        if not bound_links:
            isolated_reasons.append(
                "no executed SAFE_OUT symlink bound to a verified guard result "
                "before provisioner invocation"
            )
        for ln in provision_lines:
            if not PROVISION_SAFE_OUT_RE.search(text_by_line.get(ln, "")):
                isolated_reasons.append(
                    f"provisioner invocation line {ln} lacks BLOODOS_PATCHED_TOOLCHAIN=\"$SAFE_OUT\""
                )
        for ln in guard_result_changes:
            isolated_reasons.append(f"guard_result_cache_path_changed: line={ln}")
    isolated_view = bool(provision_lines and not isolated_reasons)
    provisioner = _inspect_provisioner(root)

    info: dict[str, Any] = {
        "provision_lines": provision_lines,
        "warm_check_lines": warm_lines,
        "guarded_warm_lines": guarded_warm_lines,
        "rejected_warm_lines": [
            {"line": a["line"], "reason": a["reason"]}
            for a in warm_attempts
            if not a["valid"]
        ],
        "warm_preflight_guarded_before_provision": warm_before_provision,
        "isolated_provisioner_view": isolated_view,
        "log_no_fallback_guard": "cache_guard_log_no_fallback" in code_text,
        "provisioner": provisioner,
        "mode": None,
        "blocking": [],
        "warnings": [],
        "notes": [],
    }

    for ln, token in provision_unknown:
        info["blocking"].append(
            f"unsupported_provisioner_invocation_shape: line={ln} token={token}"
        )

    if provision_lines:
        if not warm_before_provision:
            info["mode"] = "unguarded-provisioner"
            info["blocking"].append(
                "unguarded_provisioner_cold_fallback_reachable: "
                f"provision_lines={provision_lines} guarded_warm_lines={guarded_warm_lines}"
            )
            for attempt in warm_attempts:
                if not attempt["valid"]:
                    info["blocking"].append(
                        "unsupported_warm_preflight_guard: "
                        f"line={attempt['line']} reason={attempt['reason']}"
                    )
            for ln in unclassified_warm_mentions:
                info["blocking"].append(
                    f"unsupported_warm_preflight_shape: line={ln} "
                    "check_warm_cache mention not in a recognized guarded command"
                )
            for ln in inert_warm_mentions:
                info["blocking"].append(
                    f"unsupported_inert_warm_guard_context: line={ln} "
                    "check_warm_cache.py appears only in non-executable shell context"
                )
        elif not isolated_view or guard_result_changes:
            info["mode"] = "warm-guarded-unisolated-provisioner"
            if guard_result_changes:
                info["blocking"].append(
                    "unsupported_changed_warm_cache_path: guard result variable "
                    f"reassigned after preflight at lines={guard_result_changes}"
                )
            if isolated_reasons:
                info["blocking"].append(
                    "provisioner_view_not_isolated: warm preflight exists but "
                    "provisioner is not constrained to a verified SAFE_OUT view: "
                    + "; ".join(isolated_reasons)
                )
                info["blocking"].append(
                    "unsupported_provisioner_isolation_shape: "
                    + "; ".join(isolated_reasons)
                )
        else:
            info["mode"] = "warm-guarded-isolated-provisioner-view"
            info["notes"].append(
                "warm preflight is fail-closed before provisioner and provisioner sees "
                "an isolated SAFE_OUT symlink view of the verified cache"
            )
            if provisioner.get("cold_build_branch"):
                info["warnings"].append(
                    "provisioner_still_contains_cold_build_branch_if_called_directly"
                )
    elif provision_unknown:
        info["mode"] = "unsupported-provisioner-invocation"
    elif warm_before_provision:
        info["mode"] = "direct-warm-no-provisioner"
        info["notes"].append(
            "runner uses verified warm cache directly and does not invoke provisioner"
        )
    else:
        info["mode"] = "no-warm-preflight"
        info["blocking"].append(
            "no_warm_cache_preflight: runner neither checks warm cache nor invokes "
            "a guarded provisioner"
        )
        for attempt in warm_attempts:
            if not attempt["valid"]:
                info["blocking"].append(
                    "unsupported_warm_preflight_guard: "
                    f"line={attempt['line']} reason={attempt['reason']}"
                )
        for ln in unclassified_warm_mentions:
            info["blocking"].append(
                f"unsupported_warm_preflight_shape: line={ln} "
                "check_warm_cache mention not in a recognized guarded command"
            )
        for ln in inert_warm_mentions:
            info["blocking"].append(
                f"unsupported_inert_warm_guard_context: line={ln} "
                "check_warm_cache.py appears only in non-executable shell context"
            )

    if provisioner.get("exists"):
        if provisioner.get("cold_build_branch"):
            info["notes"].append(
                "provisioner has a reachable cold-build branch and no warm-only flag"
            )
        if provisioner.get("writes_shared_bloodos_dirs"):
            info["warnings"].append(
                "provisioner_cold_branch_would_create_checkout_shared_bloodos_tmp_cache"
            )
    return info


def analyze_runner(
    runner: Path,
    *,
    root: Path | None = None,
    lane: Path | None = None,
) -> dict[str, Any]:
    """Read-only static classification. Never imports or executes lane code."""
    runner = runner.resolve()
    text = runner.read_text(encoding="utf-8", errors="replace")
    shell, logical = _logical_commands(text)
    code_lines = [(lineno, code) for lineno, code, _eligible in shell]
    code_text = "\n".join(line for _, line in code_lines)
    if root is not None:
        root = root.resolve()
    else:
        root = find_checkout_root(runner.parent)
    if lane is not None:
        lane = lane.resolve()
    elif runner.parent.name in ("scripts", "tools"):
        lane = runner.parent.parent
    else:
        lane = runner.parent

    scratch, prepare_path = _analyze_scratch(runner, lane, root, code_lines, code_text)
    cold = _analyze_cold_fallback(root, logical, code_text, text)
    blocking = list(scratch["blocking"]) + list(cold["blocking"])
    warnings = list(scratch["warnings"]) + list(cold["warnings"])
    unsupported = [reason for reason in blocking if reason.startswith("unsupported_")]
    return {
        "runner": display_path(runner, root),
        "root": display_path(root, root) if root is not None else None,
        "lane": display_path(lane, root),
        "lane_name": lane.name,
        "prepare_script_path": (
            display_path(prepare_path, root) if prepare_path else None
        ),
        "static_only": True,
        "scratch": scratch,
        "cold_fallback": cold,
        "unsupported_syntax": unsupported,
        "blocking_reasons": blocking,
        "warnings": warnings,
        "ready": not blocking,
    }


def format_human(result: dict[str, Any]) -> str:
    lines: list[str] = []
    status = "READY" if result["ready"] else "BLOCKED"
    lines.append(f"runner={result['runner']} status={status}")
    for item in result.get("unsupported_syntax", []):
        lines.append(f"unsupported_syntax: {item}")
    scratch = result["scratch"]
    lines.append(
        "scratch: "
        f"kind={scratch['kind']} contract={scratch['contract']} "
        f"relocatable={scratch['relocatable']} "
        f"lane={scratch['lane_name']} hardcoded_lanes={scratch['hardcoded_lanes']}"
    )
    for item in scratch["blocking"]:
        lines.append(f"scratch_blocking: {item}")
    for item in scratch["warnings"]:
        lines.append(f"scratch_warning: {item}")
    cold = result["cold_fallback"]
    lines.append(
        "cold_fallback: "
        f"mode={cold['mode']} provision_lines={cold['provision_lines']} "
        f"warm_check_lines={cold['warm_check_lines']} "
        f"guarded_warm_lines={cold['guarded_warm_lines']} "
        f"isolated_view={cold['isolated_provisioner_view']}"
    )
    prov = cold["provisioner"]
    lines.append(
        "provisioner: "
        f"path={prov['path']} exists={prov['exists']} "
        f"cold_build_branch={prov['cold_build_branch']} "
        f"warm_only_supported={prov['warm_only_supported']} "
        f"writes_shared_bloodos_dirs={prov['writes_shared_bloodos_dirs']}"
    )
    for item in cold["blocking"]:
        lines.append(f"cold_blocking: {item}")
    for item in cold["warnings"]:
        lines.append(f"cold_warning: {item}")
    for item in result["warnings"]:
        lines.append(f"warning: {item}")
    return "\n".join(lines)


def _diagnostic_input_path(raw: Path, root: Path | None = None) -> str:
    """Return a relative label for diagnostics; never echo an absolute path."""
    if root is not None:
        try:
            return raw.resolve().relative_to(root.resolve()).as_posix() or "."
        except (OSError, ValueError):
            pass
    if raw.is_absolute() or any(part == ".." for part in raw.parts):
        return raw.name or "<root>"
    return raw.as_posix() or "."


def main(argv: list[str] | None = None) -> int:
    raw_args = list(sys.argv[1:] if argv is None else argv)
    if raw_args and raw_args[0] not in ("check", "-h", "--help"):
        first = raw_args[0]
        label = Path(first).name if first.startswith("/") else first
        print(
            f"runner_precheck: unsupported command {label!r}; "
            "only static 'check' is supported",
            file=sys.stderr,
        )
        return 2

    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    check = sub.add_parser("check", help="static readiness check for a runner script")
    check.add_argument("runner")
    check.add_argument("--root", default=None, help="checkout root for containment/display")
    check.add_argument("--lane", default=None, help="lane directory (default: runner heuristic)")
    check.add_argument("--json", action="store_true")

    args = parser.parse_args(raw_args)
    root_hint = Path(args.root) if args.root else None
    try:
        result = analyze_runner(
            Path(args.runner),
            root=root_hint,
            lane=Path(args.lane) if args.lane else None,
        )
    except OSError as exc:
        label = _diagnostic_input_path(Path(args.runner), root_hint)
        detail = exc.strerror or type(exc).__name__
        print(
            f"runner_precheck: cannot read runner {label}: {detail}",
            file=sys.stderr,
        )
        return 2
    print(json.dumps(result, indent=2) if args.json else format_human(result))
    return 0 if result["ready"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
