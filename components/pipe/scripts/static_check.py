#!/usr/bin/env python3
"""Lightweight read-only static/invariant audit for the components/pipe candidate.

Not a Blood compiler/type checker. Verifies lane source purity, pins, frozen
fixture/provenance pins, exact native test discovery/tokens, actual published
IPC concept use, clean stage metadata/hashes, and public documentation
boundaries.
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

LANE_BLOOD = [
    "pipe.blood",
    "pipe_tests.blood",
    "demo.blood",
    "package.blood",
]
LANE_FILES = LANE_BLOOD + ["blood-lint.json"]
FIXTURE_FILES = [
    "fixture/README.md", "fixture/expected-current.json",
    "fixture/expected-intended.json", "fixture/input.json",
]
STAGE_ENTRIES = sorted(LANE_FILES + ["ipc.blood", "MANIFEST.sha256", "stage.json"])
EXPECTED_TESTS = [
    "pipe creation grants explicit endpoint authority and attenuates handles",
    "pipe preserves FIFO byte stream across partial reads and zero-length operations",
    "atomic small writes fail without mutation under backpressure",
    "closing the last write handle drains buffered bytes then reports EOF",
    "closing the last read handle makes writes fail with broken pipe",
    "multiple read and write handles keep ends open until the last closes",
    "pipe operations preserve deterministic earliest failure ordering",
    "revocation cascades and handle slot reuse advances generation",
    "pipe init reuse invalidates old handles and open returns separate ends",
    "close preserves transitive lineage for live Manage ancestor revocation",
    "closed lineage tombstones exhaust and reclaim slots without stale reuse",
    "deep and branching closed tombstones reclaim deterministically",
    "nested closed ancestors preserve lineage and revocation authority",
    "send-only close lineage survives and ancestor revokes it",
    "zero-length broken-pipe write follows authority and ordering rules",
    "feasible generation boundaries stay monotonic and fail stale",
]
EXPECTED_NAMESPACES = {
    "pipe.blood": ["pipe"],
    "pipe_tests.blood": ["pipe.tests"],
    "demo.blood": ["pipe.demo"],
    "package.blood": [],
    "ipc.blood": ["ipc"],
}
TEST_TOKENS = {
    EXPECTED_TESTS[0]: ["Pipe.new", "grant(", "WrongHolder", "RightMissing",
                        "InvalidRights", "RightsEscalation", "revoke(", "close(",
                        "audit().count == 0u64"],
    EXPECTED_TESTS[1]: ["Pipe.new", 'b"hello world"', "WouldBlock", "empty",
                        "audit().count == 0u64"],
    EXPECTED_TESTS[2]: ["Pipe.new", "Backpressure", 'b"12345"', 'b"6789"',
                        "[90u8; 600]", "audit().count == 0u64"],
    EXPECTED_TESTS[3]: ["Pipe.open", "close(", "write_closed()", "read_closed()",
                        "== 0u64", "RevokedHandle", "audit().count == 0u64"],
    EXPECTED_TESTS[4]: ["Pipe.open", "close(", "read_closed()", "BrokenPipe",
                        "RevokedHandle", "audit().count == 0u64"],
    EXPECTED_TESTS[5]: ["Pipe.new", "grant(", "live_read_handles() == 2u64",
                        "live_write_handles() == 2u64", "write_closed()",
                        "audit().count == 0u64"],
    EXPECTED_TESTS[6]: ["InvalidActor", "StaleHandle", "WrongHolder", "RightMissing",
                        "BrokenPipe", "NotAuthorized", "WouldBlock",
                        "audit().count == 0u64"],
    EXPECTED_TESTS[7]: ["revoke(", "== 3u64",
                        "generation() == parent.generation() + 1u64",
                        "HandleLimit", "MAX_HANDLES", "audit().count == 0u64"],
    EXPECTED_TESTS[8]: ["Pipe.open", "init(", "endpoint().generation()",
                        "StaleHandle", "Busy", "audit().count == 0u64"],
    EXPECTED_TESTS[9]: ["Pipe.new", "grant(", "close(", "revoke(",
                        "== 1u64", "== 2u64", "RevokedHandle",
                        "audit().count == 0u64"],
    EXPECTED_TESTS[10]: ["Pipe.new", "grant(", "close(", "MAX_HANDLES",
                         "HandleLimit", "StaleHandle", "RevokedHandle",
                         "generation() == parent.generation() + 1u64",
                         "audit().count == 0u64"],
    EXPECTED_TESTS[11]: ["Pipe.new", "grant(", "close(", "revoke(",
                         "HandleLimit", "StaleHandle", "generation() ==",
                         "audit().count == 0u64"],
    EXPECTED_TESTS[12]: ["Pipe.new", "grant(", "close(", "revoke(",
                         "NotAuthorized", "RevokedHandle",
                         "audit().count == 0u64"],
    EXPECTED_TESTS[13]: ["Pipe.new", "send: true, manage: true",
                         "send_only()", "RevokedHandle",
                         "audit().count == 0u64"],
    EXPECTED_TESTS[14]: ["Pipe.open", "BrokenPipe", "InvalidActor",
                         "WrongHolder", "RevokedHandle", "Closed",
                         "audit().count == 0u64"],
    EXPECTED_TESTS[15]: ["Pipe.new", "init(", "endpoint().generation()",
                         "StaleHandle", "MAX_HANDLES", "HandleId.from_parts",
                         "audit().count == 0u64"],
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
    (r"\bunsafe\b", "unsafe"),
    (r"\basm\b", "asm"),
    (r"\bstatic\b", "static state"),
    (r"\balloc\b", "allocator"),
]
FORBIDDEN_NAMESPACES = [
    r"\bscheduler\.", r"\bclock\.", r"\bjournal\.", r"\bvfs\.", r"\bmemory\.",
    r"\belf\.", r"\bvm\.", r"\bsessions\.", r"\brecovery\.", r"\bserial\.",
    r"\bintrospection\.", r"\bblock\.", r"\bwaitset\.", r"\bwaitset_deadlines\.",
]
REQUIRED_API = [
    "namespace pipe;",
    "pub const MAX_PIPE_BYTES: u64 = 512u64;",
    "pub const PIPE_BUF: u64 = 512u64;",
    "pub const MAX_HANDLES: u64 = 16u64;",
    "pub fn Pipe.new(",
    "pub fn Pipe.open(",
    "pub fn Pipe.init(",
    "pub fn Pipe.grant(",
    "pub fn Pipe.revoke(",
    "pub fn Pipe.close(",
    "pub fn Pipe.write(",
    "pub fn Pipe.read(",
    "pub fn Pipe.audit(",
    "ipc.TaskId",
    "ipc.HandleId",
    "ipc.EndpointRef",
    "ipc.Rights",
    "ipc.Right",
    "BrokenPipe",
    "Backpressure",
    "WouldBlock",
    "Closed",
    "StaleHandle",
    "RevokedHandle",
    "WrongHolder",
    "RightMissing",
    "RightsEscalation",
    "InvalidRights",
    "GenerationExhausted",
    "HandleLimit",
    "Busy",
    "InvalidActor",
    "InvalidCapacity",
    "find_lineage_handle(",
    "handle_referenced_by_live(",
]

REQUIRED_FILES = [
    "README.md", "INVARIANTS.md", "REFERENCES.md", "PROVENANCE.md",
    "STATUS.md", "HANDOFF.md", "AGENTS.md", "UNREACHABLE.md",
    "pipe.blood", "pipe_tests.blood", "demo.blood", "package.blood",
    "blood-lint.json", "pins.json", "test.sh",
    "scripts/public_paths.py", "scripts/make_pins.py", "scripts/stage.py",
    "scripts/static_check.py", "scripts/pipe_model.py", "scripts/scenarios.py",
    "scripts/traces.py", "scripts/earliest_failures.py",
    "scripts/negative_controls.py", "scripts/verify.py",
    "scripts/semantics_oracle.py", "scripts/independent_check.py",
    "scripts/reproduce.py", "scripts/compile_conventions.py",
    "scripts/unused_bindings_check.py", "scripts/demo_contract.py",
    "scripts/privacy_check.py", "scripts/check_paths.py", "scripts/repro_check.py",
    "tests/test_pipe.py",
    "fixture/input.json", "fixture/expected-current.json",
    "fixture/expected-intended.json", "fixture/README.md",
    "references/compiler_language_reconciliation.json",
    "provenance/frozen/pipe_model.py",
    "provenance/manifests/AUDIT-LANE.sha256",
    "provenance/manifests/COMPILE-FIX.sha256",
    "provenance/manifests/FAILED-CANDIDATE.sha256",
    "provenance/manifests/REVIEWED-INPUTS.sha256",
    "provenance/manifests/REVIEWED-LANE.sha256",
    "provenance/manifests/RUNTIME.sha256",
    "provenance/failed-evidence/README.md",
    "provenance/failed-evidence/compile-fix-STATUS.md",
    "provenance/failed-evidence/compile-fix-heavy-run.log",
    "provenance/failed-evidence/compile-fix-next-fix-demo.patch",
    "provenance/failed-evidence/compile-fix-next-fix-regression.txt",
    "provenance/failed-evidence/failed-candidate-STATUS.md",
    "provenance/failed-evidence/runtime-HANDOFF.md",
    "provenance/failed-evidence/runtime-fix.patch",
    "provenance/failed-evidence/runtime-heavy-run.log",
    "evidence/warm-only/README.md",
    "evidence/warm-only/heavy_run.txt",
    "evidence/independent-repro/README.md",
    "evidence/independent-repro/heavy_run.txt",
    "evidence/independent-repro/log_comparison.json",
    "evidence/independent-repro/log_comparison.txt",
    "evidence/independent-repro/post_run_check.txt",
    "evidence/independent-repro/precheck.json",
    "evidence/independent-repro/precheck.txt",
    "evidence/independent-repro/repro_result.json",
    "evidence/independent-repro/repro_result.txt",
    "evidence/independent-repro/vm_identities.json",
    "evidence/independent-repro/vm_identities.txt",
]

def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha_path(path: Path) -> str:
    return sha(path.read_bytes())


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


def strip_strings_keep_comments(text: str) -> str:
    out = []
    i = 0
    n = len(text)
    while i < n:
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


def balanced(text: str) -> list[str]:
    cleaned = strip_strings_keep_comments(text)
    cleaned2 = strip_comments_strings(cleaned)
    pairs = {"{": "}", "[": "]", "(": ")"}
    stack = []
    for ch in cleaned2:
        if ch in pairs:
            stack.append(ch)
        elif ch in pairs.values():
            if not stack or pairs[stack[-1]] != ch:
                return [f"unmatched closing {ch!r}"]
            stack.pop()
    if stack:
        return [f"unclosed delimiters {''.join(stack)}"]
    return []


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


def check_blood(errors, path: Path, expected_ns=None):
    raw = path.read_text(encoding="utf-8")
    code = strip_comments_strings(raw)
    if "\t" in raw:
        errors.append(f"{path.name}: tab character")
    if "\r" in raw:
        errors.append(f"{path.name}: CR character")
    if "let mut" in code:
        errors.append(f"{path.name}: let mut outside lane style")
    for err in balanced(raw):
        errors.append(f"{path.name}: {err}")
    for pattern, label in FORBIDDEN_BLOOD:
        if re.search(pattern, code):
            errors.append(f"{path.name}: forbidden {label}")
    for pattern in FORBIDDEN_NAMESPACES:
        if re.search(pattern, code):
            errors.append(f"{path.name}: forbidden external namespace reference {pattern}")
    namespaces = re.findall(r"(?m)^\s*namespace\s+([A-Za-z0-9_.]+)\s*;",
                            strip_comments_only(raw))
    if expected_ns is not None and namespaces != expected_ns:
        errors.append(f"{path.name}: namespaces {namespaces} != {expected_ns}")
    return raw, code


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--portable", action="store_true",
                        help="retained flag; public candidate has no sibling-lane dependency")
    args = parser.parse_args()
    errors = []
    for rel in REQUIRED_FILES:
        if (LANE / rel).is_symlink() or not (LANE / rel).is_file():
            errors.append(f"missing required file: {rel}")
    pins_path = LANE / "pins.json"
    pins = json.loads(pins_path.read_text(encoding="utf-8")) if pins_path.is_file() else {}
    if pins.get("schema") != 2:
        errors.append("pins.json schema mismatch")

    lane_sources = pins.get("lane_sources", {})
    if sorted(lane_sources) != sorted(LANE_FILES):
        errors.append(f"pins lane source set mismatch: {sorted(lane_sources)}")
    for name, digest in sorted(lane_sources.items()):
        path = LANE / name
        if not path.is_file() or sha_path(path) != digest:
            errors.append(f"pins lane hash mismatch: {name}")

    expected_sets = {
        "model_sources": sorted(
            p.relative_to(LANE).as_posix() for p in (LANE / "scripts").glob("*.py")),
        "test_sources": sorted(
            p.relative_to(LANE).as_posix() for p in (LANE / "tests").glob("*.py")),
        "fixture_sources": sorted(FIXTURE_FILES),
        "reference_sources": ["references/compiler_language_reconciliation.json"],
        "frozen_model": ["provenance/frozen/pipe_model.py"],
        "provenance_manifests": sorted(p.relative_to(LANE).as_posix()
                                       for p in (LANE / "provenance/manifests").glob("*")),
        "provenance_failed_evidence": sorted(
            p.relative_to(LANE).as_posix()
            for p in (LANE / "provenance/failed-evidence").iterdir() if p.is_file()),
        "warm_evidence": sorted(
            p.relative_to(LANE).as_posix()
            for p in (LANE / "evidence/warm-only").glob("*") if p.is_file()),
        "independent_repro_evidence": sorted(
            p.relative_to(LANE).as_posix()
            for p in (LANE / "evidence/independent-repro").glob("*") if p.is_file()),
    }
    messages = {
        "fixture_sources": "fixture hash mismatch",
        "reference_sources": "reference pin mismatch",
        "frozen_model": "frozen model pin mismatch",
        "provenance_manifests": "provenance manifest hash mismatch",
        "provenance_failed_evidence": "provenance failed-evidence mismatch",
        "warm_evidence": "warm evidence pin mismatch",
        "independent_repro_evidence": "independent repro evidence mismatch",
    }
    for key, expected_list in expected_sets.items():
        declared = pins.get(key, {})
        if not isinstance(declared, dict) or sorted(declared) != expected_list:
            errors.append(f"pins {key} set mismatch: {sorted(declared) if isinstance(declared, dict) else declared}")
            continue
        for rel, digest in sorted(declared.items()):
            path = LANE / rel
            if path.is_symlink() or not path.is_file() or sha_path(path) != digest:
                errors.append(f"{messages.get(key, 'pin mismatch')}: {rel}")

    stage_deps = pins.get("stage_dependencies", {})
    if sorted(stage_deps) != ["ipc.blood"]:
        errors.append(f"pins stage dependency set mismatch: {sorted(stage_deps)}")
    else:
        dep = stage_deps["ipc.blood"]
        if dep.get("source") != "components/ipc/ipc.blood":
            errors.append("pins stage dependency source mismatch")
        root_dep = ROOT / "components/ipc/ipc.blood"
        if not root_dep.is_file() or sha_path(root_dep) != dep.get("sha256"):
            errors.append("published IPC dependency drift or missing")

    for name in LANE_BLOOD:
        path = LANE / name
        if path.is_file():
            raw, code = check_blood(errors, path, EXPECTED_NAMESPACES[name])
            if lane_sources.get(name) != sha_path(path):
                errors.append(f"pins lane hash mismatch: {name}")
    lint_path = LANE / "blood-lint.json"
    if lint_path.is_file():
        if lane_sources.get("blood-lint.json") != sha_path(lint_path):
            errors.append("pins lane hash mismatch: blood-lint.json")
        try:
            lint = json.loads(lint_path.read_text(encoding="utf-8"))
            allow = sorted(lint.get("allow", []))
            if allow != ["large_copy_struct", "unwired_export"]:
                errors.append(f"blood-lint.json allow set mismatch: {allow}")
        except json.JSONDecodeError:
            errors.append("blood-lint.json invalid JSON")

    pipe_path = LANE / "pipe.blood"
    if pipe_path.is_file():
        code = strip_comments_strings(pipe_path.read_text(encoding="utf-8"))
        for token in REQUIRED_API:
            if token not in code:
                errors.append(f"pipe.blood missing required API/token: {token}")
        for fn_name, required_tokens in {
            "Pipe.write": ["require_handle(", "PIPE_BUF", "Backpressure", "BrokenPipe"],
            "Pipe.read": ["require_handle(", "WouldBlock", "write_closed("],
            "Pipe.grant": ["require_handle(", "RightsEscalation", "InvalidRights"],
            "Pipe.revoke": ["handle_index(", "drop_buffer_if_closed("],
            "Pipe.close": ["handle_index(", "drop_buffer_if_closed(",
                           "closed = true"],
            "Pipe.audit": ["AuditReport", "note_audit("],
            "Pipe.init": ["Busy", "next_generation("],
            "Pipe.open": ["grant(", "close("],
            "Pipe.new": ["init("],
        }.items():
            m = re.search(rf"pub fn {re.escape(fn_name)}\([\s\S]*?\n\}}", code)
            if not m:
                errors.append(f"pipe.blood missing function body: {fn_name}")
                continue
            body = m.group(0)
            for token in required_tokens:
                if token not in body:
                    errors.append(f"{fn_name} missing required token {token!r}")
            if fn_name == "Pipe.close" and "parent = Option.None" in body:
                errors.append("Pipe.close clears lineage parent links (close-detach regression)")
        for helper, required_tokens in {
            "handle_referenced_by_live": ["find_any_handle(", "same_handle("],
            "find_lineage_handle": [".Live", ".Revoked", "rec.closed"],
            "find_reusable_handle": ["HandleState.Free", "handle_referenced_by_live("],
        }.items():
            m = re.search(rf"priv fn {re.escape(helper)}\([\s\S]*?\n\}}", code)
            if not m:
                errors.append(f"pipe.blood missing helper body: {helper}")
                continue
            for token in required_tokens:
                if token not in m.group(0):
                    errors.append(f"{helper} missing required token {token!r}")
        if re.search(r'(?m)^\s*test\s+"', strip_comments_only(pipe_path.read_text(encoding="utf-8"))):
            errors.append("pipe.blood contains test declarations")

    pkg = (LANE / "package.blood").read_text(encoding="utf-8") if (LANE / "package.blood").is_file() else ""
    for token in ["caps: []", 'entry: "pipe.demo.main"', "ffi: Ffi { symbols: [] }",
                  'name: "pipe"']:
        if token not in pkg:
            errors.append(f"package.blood missing {token}")

    tests_path = LANE / "pipe_tests.blood"
    if tests_path.is_file():
        raw = tests_path.read_text(encoding="utf-8")
        blocks = test_blocks(raw)
        names = [name for name, _ in blocks]
        if names != EXPECTED_TESTS:
            errors.append(f"test discovery mismatch: {names}")
        if len(names) != len(set(names)):
            errors.append("duplicate native test names")
        for name, body in blocks:
            for token in TEST_TOKENS.get(name, []):
                if token not in body:
                    errors.append(f"test missing required token {token!r}: {name}")
        test_code = strip_comments_strings(raw)
        for fragment in [".handles[", ".endpoint =", ".length =", ".state =",
                         ".closed =", ".generation =", ".buffer[", "read_pos",
                         "write_pos"]:
            if fragment in test_code:
                errors.append(f"test private-state backdoor forbidden: {fragment}")
        try:
            import compile_conventions as cc
            _cc_checks, _cc_rows, cc_errors = cc.check_lane_sources()
            errors.extend(f"compile-conventions: {e}" for e in cc_errors)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"compile-conventions check failed: {exc}")
        try:
            import unused_bindings_check as ub
            ub_rows = ub.analyze()
            ub_locals = [r for row in ub_rows for r in row["unused_locals"]]
            ub_private = [(row["path"], fn) for row in ub_rows
                          for fn in row["unused_private_functions"]]
            if ub_locals or ub_private:
                errors.append(
                    f"unused binding review failed: locals={ub_locals} private={ub_private}")
        except Exception as exc:  # noqa: BLE001
            errors.append(f"unused binding review failed: {exc}")
        try:
            import demo_contract as dc
            _dc_checks, dc_errors, _dc_model = dc.check_lane()
            errors.extend(f"demo-contract: {e}" for e in dc_errors)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"demo-contract check failed: {exc}")
    for dep in ["ipc.blood", "package.blood", "demo.blood"]:
        path = LANE / dep
        if path.is_file():
            blocks = test_blocks(path.read_text(encoding="utf-8"))
            if blocks:
                errors.append(f"unexpected test declarations in {dep}: {[n for n, _ in blocks]}")

    stage = LANE / "stage"
    if not stage.is_dir() or stage.is_symlink():
        errors.append("stage missing or symlinked")
    else:
        entries = sorted(p.name for p in stage.iterdir())
        if entries != STAGE_ENTRIES:
            errors.append(f"stage entries mismatch: {entries}")
        else:
            info = json.loads((stage / "stage.json").read_text(encoding="utf-8"))
            expected_deps = pins.get("stage_dependencies", {})
            if info.get("read_only_sources") != {k: v["source"] for k, v in expected_deps.items()}:
                errors.append("stage.json dependency metadata mismatch")
            expected_files = sorted(LANE_FILES + ["ipc.blood"])
            if sorted(info.get("files", {})) != expected_files:
                errors.append("stage.json file set mismatch")
            for target in ["ipc.blood"]:
                p = stage / target
                exp = expected_deps.get(target, {}).get("sha256")
                if not p.is_file() or sha_path(p) != exp:
                    errors.append(f"stage dependency hash mismatch: {target}")
            for name in LANE_FILES:
                p = stage / name
                if not p.is_file() or not (LANE / name).is_file() or p.read_bytes() != (LANE / name).read_bytes():
                    errors.append(f"stage lane source mismatch: {name}")
            manifest = (stage / "MANIFEST.sha256").read_text(encoding="utf-8")
            if manifest != "".join(f"{info['files'][n]}  {n}\n" for n in sorted(info["files"])):
                errors.append("stage MANIFEST.sha256 mismatch")
            if sha(manifest.encode()) != info.get("manifest_sha256"):
                errors.append("stage manifest_sha256 mismatch")
            if any(p.suffix == ".py" for p in stage.iterdir()):
                errors.append("stage includes script artifact")
    ipc_stage = LANE / "stage" / "ipc.blood"
    if ipc_stage.is_file():
        if re.search(r"\bstd\b|\bVec\b|\bBox\b", strip_comments_strings(ipc_stage.read_text(encoding="utf-8"))):
            errors.append("staged ipc.blood forbidden heap/std token")

    docs = ""
    for doc in ["README.md", "INVARIANTS.md", "REFERENCES.md", "PROVENANCE.md",
                "HANDOFF.md", "STATUS.md", "UNREACHABLE.md"]:
        p = LANE / doc
        if p.is_file():
            docs += p.read_text(encoding="utf-8") + "\n"
    lower = docs.lower()
    for phrase in ["posix", "pipe_buf", "brokenpipe", "eof", "earliest failure",
                   "warm-only", "warm-only host", "independently reproduced",
                   "independent review pending", "runner difference", "tmpdir", "tombstone",
                   "close-detach", "unreachable", "no test backdoor",
                   "call-site mut", "option<ipc.handleid>", "not booted-os"]:
        if phrase not in lower:
            errors.append(f"docs missing required boundary phrase: {phrase}")
    test_sh = LANE / "test.sh"
    if test_sh.is_file():
        shell = test_sh.read_text(encoding="utf-8")
        for token in ["BLOODOS_PIPE_STATIC_ONLY", "pipe.demo.main",
                      "bloodos-pipe-lane"]:
            if token not in shell:
                errors.append(f"test.sh missing {token}")
    for doc in LANE.glob("*.md"):
        if re.search(r"/home/[A-Za-z]|/Users/[A-Za-z]", doc.read_text(encoding="utf-8")):
            errors.append(f"{doc.name}: private host path")
    if errors:
        print("static-audit: FAIL")
        for err in errors:
            print(f"  - {err}")
        return 1
    print(f"static-audit: PASS tests={len(EXPECTED_TESTS)} deps=1 "
          f"lane_sources={len(lane_sources)} stage_entries={len(STAGE_ENTRIES)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
