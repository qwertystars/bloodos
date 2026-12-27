#!/usr/bin/env python3
"""Gate output contract for verification/ipc/waitset-timed.

Reconciles captured Blood command logs with the strengthened demo/test
identity invariants from independent binding review:

1. validate_binary pins the demo binary identity (sha256 + basename), rejects
   dynamic headers/sections, and rejects writable LOAD segments.
2. validate_test_list requires exact native line format
   `waitset_deadlines.tests.<name> (depth 0, Direct) native`, exactly one
   `query-v2 test scope=reaching` line, and exactly one summary line.
3. validate_pkg_sha256 requires exact `MANIFEST.sha256` check output for all
   eight staged files including `blood-lint.json`.

Host-static validation of captured Blood command logs. Never writes evidence.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True

PUBLISHED_LINT_ADVICE_LINE = (
    "clock.MonotonicClock: advice lint[unmarked_copy] (clock.MonotonicClock): "
    "`struct` holds only values that copy, and is not declared `@derive(Copy)` | "
    "fix: add `@derive(Copy)` if copying is intended; to keep it move-only, use "
    "`linear struct` (must be consumed) or list `clock.MonotonicClock` under "
    "`\"affine\"` in `blood-lint.json`"
)
CACHE_FALLBACK_MARKER = "ignoring cache directory"
EXPECTED_STAGE_FILES = sorted([
    "waitset_deadlines.blood",
    "waitset_deadlines_tests.blood",
    "demo.blood",
    "package.blood",
    "scheduler.blood",
    "clock.blood",
    "ipc.blood",
    "blood-lint.json",
])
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
EXPECTED_DEMO_BINARY_SHA256 = (
    "e558d1e3bdad8cf56e4634b65bac57b99a716b3e1261309cdc12623189264d1d"
)
EXPECTED_DEMO_BINARY_BASENAME = "waitset-deadlines-demo"
TEST_LIST_QUERY = "query-v2 test scope=reaching"
TEST_LIST_SUMMARY = (
    "ok listed=8 picked=8 executed=0 passed=0 failed=0 skipped=0 refused=0"
)
NATIVE_LINE_RE = re.compile(
    r"^waitset_deadlines\.tests\.(.+) \(depth 0, Direct\) native$"
)


def validate_lint(text: str) -> list[str]:
    errors: list[str] = []
    lines = [line.rstrip("\n") for line in text.splitlines() if line.strip()]
    if CACHE_FALLBACK_MARKER in text:
        errors.append("cache_fallback_marker")
    if len(lines) != 1:
        errors.append(f"unexpected_lint_line_count:{len(lines)}")
    if not lines or lines[0] != PUBLISHED_LINT_ADVICE_LINE:
        errors.append("missing_or_mismatched_published_unmarked_copy_advice")
    for line in lines:
        if line != PUBLISHED_LINT_ADVICE_LINE:
            errors.append("unexpected_lint_finding:" + line[:160])
    return errors


def parse_native_test_names(text: str) -> tuple[list[str], list[str]]:
    names: list[str] = []
    errors: list[str] = []
    for line in text.splitlines():
        if not line.endswith(" native"):
            continue
        match = NATIVE_LINE_RE.match(line)
        if not match:
            errors.append("unexpected_native_format:" + line[:160])
            continue
        names.append(match.group(1))
    return names, errors


def validate_test_list(text: str) -> list[str]:
    errors: list[str] = []
    if CACHE_FALLBACK_MARKER in text:
        errors.append("cache_fallback_marker")
    lines = [line.rstrip("\n") for line in text.splitlines() if line.strip()]
    if lines.count(TEST_LIST_SUMMARY) != 1:
        errors.append(f"test_list_summary_count:{lines.count(TEST_LIST_SUMMARY)}")
    if lines.count(TEST_LIST_QUERY) != 1:
        errors.append(f"test_list_query_count:{lines.count(TEST_LIST_QUERY)}")
    if "next_order" in text:
        errors.append("private_state_exposed")
    names, parse_errors = parse_native_test_names(text)
    errors.extend(parse_errors)
    if sorted(names) != sorted(EXPECTED_TESTS):
        errors.append("native_test_identities_mismatch")
    if len(names) != 8 or len(set(names)) != 8:
        errors.append(f"native_test_count_or_uniqueness:{len(names)}/{len(set(names))}")
    for line in lines:
        if line in (TEST_LIST_SUMMARY, TEST_LIST_QUERY):
            continue
        if line.endswith(" native"):
            continue
        errors.append("unexpected_test_list_line:" + line[:160])
    return errors


def validate_test_vm(text: str) -> list[str]:
    errors: list[str] = []
    if CACHE_FALLBACK_MARKER in text:
        errors.append("cache_fallback_marker")
    summary = "ok listed=0 picked=8 executed=8 passed=8 failed=0 skipped=0 refused=0"
    lines = [line.rstrip("\n") for line in text.splitlines() if line.strip()]
    if lines != [summary]:
        errors.append("test_vm_summary_mismatch")
    return errors


def validate_check(text: str) -> list[str]:
    errors: list[str] = []
    if CACHE_FALLBACK_MARKER in text:
        errors.append("cache_fallback_marker")
    lines = [line.rstrip("\n") for line in text.splitlines() if line.strip()]
    if lines != ["ok: check"]:
        errors.append("check_summary_mismatch")
    return errors


def parse_load_blocks(text: str) -> list[str]:
    """Return each LOAD program-header block, joining wrapped readelf lines."""
    lines = text.splitlines()
    blocks: list[str] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        if re.match(r"^\s*LOAD\s+", line):
            block = line
            j = i + 1
            while j < len(lines):
                nxt = lines[j]
                if not nxt.strip():
                    break
                if re.match(r"^\s*[A-Z][A-Z0-9_]*\s+", nxt):
                    break
                if nxt.startswith((" ", "\t")):
                    block += " " + nxt.strip()
                    j += 1
                else:
                    break
            blocks.append(block)
            i = j
        else:
            i += 1
    return blocks


def validate_binary(text: str) -> list[str]:
    errors: list[str] = []
    if CACHE_FALLBACK_MARKER in text:
        errors.append("cache_fallback_marker")
    if "ELF 64-bit LSB executable, x86-64" not in text:
        errors.append("not_elf64_x86_64_executable")
    if "statically linked" not in text:
        errors.append("not_statically_linked")
    if "There is no dynamic section in this file." not in text:
        errors.append("dynamic_section_present")
    if re.search(r"(?m)^\s*(INTERP|DYNAMIC)\s+", text):
        errors.append("dynamic_program_header_present")
    sha_lines = re.findall(r"(?m)^([0-9a-f]{64})  (.+)$", text)
    if len(sha_lines) != 1:
        errors.append(f"sha256_line_count:{len(sha_lines)}")
    else:
        digest, name = sha_lines[0]
        if digest != EXPECTED_DEMO_BINARY_SHA256:
            errors.append("demo_binary_sha256_mismatch")
        if Path(name).name != EXPECTED_DEMO_BINARY_BASENAME:
            errors.append("demo_binary_name_mismatch")
    blocks = parse_load_blocks(text)
    if not blocks:
        errors.append("missing_load_segment")
    for block in blocks:
        match = re.search(r"\b(RWE|RW|R E|R|W|E)\b", block)
        if not match:
            errors.append("unparseable_load_flags")
            continue
        flags = match.group(1)
        if "W" in flags:
            errors.append("writable_load_segment:" + flags)
    return errors


def validate_pkg_sha256(text: str) -> list[str]:
    errors: list[str] = []
    if CACHE_FALLBACK_MARKER in text:
        errors.append("cache_fallback_marker")
    lines = [line.rstrip("\n") for line in text.splitlines() if line.strip()]
    names: list[str] = []
    for line in lines:
        match = re.match(r"^([^:]+): OK$", line)
        if not match:
            errors.append("unexpected_pkg_sha256_line:" + line[:160])
            continue
        names.append(match.group(1))
    if sorted(names) != EXPECTED_STAGE_FILES:
        errors.append("pkg_sha256_file_set_mismatch")
    if len(names) != len(set(names)):
        errors.append("pkg_sha256_duplicate_file")
    return errors


def validate_expected_summary(kind: str, text: str) -> list[str]:
    if kind == "check":
        return validate_check(text)
    if kind == "test-list":
        return validate_test_list(text)
    if kind == "test-vm":
        return validate_test_vm(text)
    if kind == "binary":
        return validate_binary(text)
    if kind == "pkg-sha256":
        return validate_pkg_sha256(text)
    return [f"unknown_kind:{kind}"]


def main() -> int:
    if len(sys.argv) != 3:
        print(
            "usage: gate_contract.py "
            "<lint|check|test-list|test-vm|binary|pkg-sha256> <log>",
            file=sys.stderr,
        )
        return 2
    kind, path = sys.argv[1], Path(sys.argv[2])
    text = path.read_text(encoding="utf-8")
    errors = validate_lint(text) if kind == "lint" else validate_expected_summary(kind, text)
    if errors:
        print(f"CONTRACT_FAIL kind={kind} errors={';'.join(errors)}")
        return 1
    if kind == "lint":
        print("CONTRACT_PASS kind=lint published_unmarked_copy_advice_only=true "
              "exact_line=true extra_findings=0 cache_fallback=false")
    else:
        print(f"CONTRACT_PASS kind={kind} errors=0")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
