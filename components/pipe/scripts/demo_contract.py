#!/usr/bin/env python3
"""Permanent regression for demo root Send semantics and intended invariants.

`Pipe.new` returns a live all-rights root handle. Closing only the delegated
write child therefore leaves the root's Send right live, so `write_closed()`
stays false. The demo must close the creator root after granting its two child
endpoints so the read/write children are the only live end holders while the
root tombstone preserves lineage.

Verifies:
1. the host model reproduces the pre-fix demo failure at the exact assertion;
2. with the root close after grants, all demo sections (FIFO, atomic
   backpressure, drain/EOF, broken pipe, close-lineage revocation, clean audits)
   pass; and
3. the source places the single root close after both grants and before I/O,
   never uses the root again, and retains the intended demo checks.

Host-model/static only; not Blood compiler/VM/native evidence.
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
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import pipe_model as pm  # noqa: E402

ROOT_CLOSE = "    p.close(alice, root)?"


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run_demo_model(close_root_after_grants: bool):
    """Mirror the demo.blood checks; return (ok, failure_label, details)."""
    alice, bob, carol = 1, 2, 3
    details = {}
    try:
        p, root = pm.CorrectedPipe.new(alice, 8)
        details["root_initial"] = {
            "live_read_handles": p.live_read_handles(),
            "live_write_handles": p.live_write_handles(),
        }
        if p.live_read_handles() != 1 or p.live_write_handles() != 1:
            return False, "root_all_rights_shape", details
        read_b = p.grant(alice, root, bob, pm.Rights.receive_only())
        write_c = p.grant(alice, root, carol, pm.Rights.send_only())
        if close_root_after_grants:
            p.close(alice, root)
            details["after_root_close"] = {
                "live_read_handles": p.live_read_handles(),
                "live_write_handles": p.live_write_handles(),
                "handle_count": p.handle_count,
                "audit_count": p.audit()["count"],
            }
            if not (p.live_read_handles() == 1 and p.live_write_handles() == 1
                    and p.handle_count == 2 and p.audit()["count"] == 0):
                return False, "root_close_contract", details
            try:
                p.write(alice, root, b"x")
                return False, "closed_root_write_unexpectedly_ok", details
            except pm.PipeError as err:
                if err.kind != "RevokedHandle":
                    return False, f"closed_root_write_wrong:{err.kind}", details

        if p.write(carol, write_c, b"hello") != 5:
            return False, "write_hello", details
        out5 = bytearray(5)
        if p.read(bob, read_b, 5) != b"hello":
            return False, "read_hello", details
        if p.write(carol, write_c, b"12345678") != 8:
            return False, "write_full", details
        try:
            p.write(carol, write_c, b"x")
            return False, "backpressure_missing", details
        except pm.PipeError as err:
            if err.kind != "Backpressure":
                return False, f"backpressure_wrong:{err.kind}", details
        if p.buffered() != 8:
            return False, "backpressure_mutated", details
        if p.read(bob, read_b, 3) != b"123":
            return False, "read_123", details
        if p.write(carol, write_c, b"abc") != 3:
            return False, "write_abc", details
        if p.read(bob, read_b, 8) != b"45678abc":
            return False, "read_rest", details

        p.close(carol, write_c)
        if not (p.write_closed() and not p.read_closed()):
            return False, "write_closed_after_write_c_close", details
        if p.read(bob, read_b, 1) != b"":
            return False, "eof_read", details
        p.close(bob, read_b)
        if not (p.closed() and p.buffered() == 0 and p.audit()["count"] == 0):
            return False, "first_pipe_cleanup", details

        p2, rh, wh = pm.CorrectedPipe.open(alice, 4)
        if p2.write(alice, wh, b"xy") != 2 or p2.read(alice, rh, 2) != b"xy":
            return False, "open_io", details
        p2.close(alice, wh)
        if p2.read(alice, rh, 1) != b"":
            return False, "open_eof", details
        p2.close(alice, rh)
        if p2.audit()["count"] != 0:
            return False, "open_audit", details

        p3, rh3, wh3 = pm.CorrectedPipe.open(alice, 4)
        p3.close(alice, rh3)
        try:
            p3.write(alice, wh3, b"xy")
            return False, "broken_pipe_missing", details
        except pm.PipeError as err:
            if err.kind != "BrokenPipe":
                return False, f"broken_pipe_wrong:{err.kind}", details
        p3.close(alice, wh3)
        if p3.audit()["count"] != 0:
            return False, "broken_audit", details

        p4, root4 = pm.CorrectedPipe.new(alice, 8)
        parent4 = p4.grant(alice, root4, bob, pm.Rights(receive=True, manage=True))
        child4 = p4.grant(bob, parent4, carol, pm.Rights.receive_only())
        p4.close(bob, parent4)
        if p4.revoke(alice, child4) != 1:
            return False, "lineage_revoke", details
        try:
            p4.read(carol, child4, 1)
            return False, "lineage_read_missing", details
        except pm.PipeError as err:
            if err.kind != "RevokedHandle":
                return False, f"lineage_read_wrong:{err.kind}", details
        p4.close(alice, root4)
        if p4.audit()["count"] != 0:
            return False, "lineage_audit", details
        details["final_audit"] = p4.audit()
        return True, "ok", details
    except pm.PipeError as err:
        return False, f"unexpected_error:{err.kind}", details


def check_lane():
    """Return (checks, errors) for the current candidate sources."""
    demo_path = LANE / "demo.blood"
    text = demo_path.read_text(encoding="utf-8")
    code = "\n".join(re.sub(r"//.*", "", line) for line in text.splitlines())
    lines = code.splitlines()
    checks = {}
    errors = []

    close_idx = [i for i, line in enumerate(lines) if line == ROOT_CLOSE]
    checks["demo_root_close_once"] = len(close_idx) == 1
    if not checks["demo_root_close_once"]:
        errors.append(
            f"demo.blood must contain exactly one `{ROOT_CLOSE.strip()}` line "
            f"(found {len(close_idx)})")
        close_line = None
    else:
        close_line = close_idx[0]

    grant_read_idx = next(
        (i for i, line in enumerate(lines)
         if "let read_b = p.grant(alice, root, bob, ipc.Rights.receive_only())?" in line),
        None)
    grant_write_idx = next(
        (i for i, line in enumerate(lines)
         if "let write_c = p.grant(alice, root, carol, ipc.Rights.send_only())?" in line),
        None)
    first_io_idx = next(
        (i for i, line in enumerate(lines)
         if ("p.write(carol, write_c," in line or "p.read(bob, read_b," in line)),
        None)
    checks["demo_root_close_after_grants_before_io"] = (
        close_line is not None and grant_read_idx is not None
        and grant_write_idx is not None and first_io_idx is not None
        and grant_read_idx < grant_write_idx < close_line < first_io_idx
    )
    if not checks["demo_root_close_after_grants_before_io"]:
        errors.append(
            "demo.blood root close must be after both grants and before first I/O")

    after_close = lines[close_line + 1:] if close_line is not None else []
    root_uses_after = [
        i + (close_line + 2) for i, line in enumerate(after_close)
        if re.search(r"\broot\b", line)
    ]
    checks["demo_root_not_used_after_close"] = (
        close_line is not None and not root_uses_after
    )
    if not checks["demo_root_not_used_after_close"]:
        errors.append(
            f"demo.blood uses root after close at lines {root_uses_after}")
    checks["demo_children_operate_after_root_close"] = (
        close_line is not None
        and "p.write(carol, write_c," in "\n".join(after_close)
        and "p.read(bob, read_b," in "\n".join(after_close)
    )
    if not checks["demo_children_operate_after_root_close"]:
        errors.append("demo.blood child handles must remain operable after root close")

    invariant_tokens = [
        "Backpressure",
        "p.write_closed() && !p.read_closed()",
        "p.read(bob, read_b, mut eof)? == 0u64",
        "p.close(bob, read_b)?",
        "p.closed() && p.buffered() == 0u64",
        "pipe.Pipe.open",
        "pipe.PipeError.BrokenPipe",
        "pipe.PipeError.RevokedHandle",
        "p4.revoke(alice, child4)? == 1u64",
        "p4.audit().count == 0u64",
        "p.audit().count == 0u64",
        "p2.audit().count == 0u64",
        "p3.audit().count == 0u64",
    ]
    missing_tokens = [t for t in invariant_tokens if t not in code]
    checks["demo_intended_invariants_present"] = not missing_tokens
    if missing_tokens:
        errors.append(f"demo.blood lost intended invariant tokens: {missing_tokens}")

    read_rows = re.findall(
        r"\b[A-Za-z_][A-Za-z0-9_]*\.read\(\s*[^,()]+,\s*[^,()]+,\s*([^)]+)\)",
        code)
    checks["demo_read_calls_all_mut"] = (
        len(read_rows) == 7 and all(row.strip().startswith("mut ") for row in read_rows)
    )
    if not checks["demo_read_calls_all_mut"]:
        errors.append("demo.blood must keep 7 call-site mut Pipe.read output args")

    pre_ok, pre_failure, pre_details = run_demo_model(False)
    fixed_ok, fixed_failure, fixed_details = run_demo_model(True)
    checks["pre_fix_model_fails_at_write_closed"] = (
        not pre_ok and pre_failure == "write_closed_after_write_c_close"
    )
    if not checks["pre_fix_model_fails_at_write_closed"]:
        errors.append(
            f"pre-fix model did not fail at write_closed: ok={pre_ok} failure={pre_failure}")
    checks["fixed_model_passes_all_demo_sections"] = fixed_ok and fixed_failure == "ok"
    if not checks["fixed_model_passes_all_demo_sections"]:
        errors.append(
            f"fixed demo model failed: ok={fixed_ok} failure={fixed_failure}")
    model_details = {
        "pre_fix": {"ok": pre_ok, "failure": pre_failure, "details": pre_details},
        "fixed": {"ok": fixed_ok, "failure": fixed_failure, "details": fixed_details},
    }
    return checks, errors, model_details


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    checks, errors, model_details = check_lane()
    ok = not errors
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema": 1,
        "scope": "permanent host-model/static regression for demo root Send semantics and invariants; not Blood compiler/native evidence",
        "ok": ok,
        "checks": checks,
        "errors": errors,
        "model": model_details,
        "demo_sha256": sha(LANE / "demo.blood"),
    }
    (EVIDENCE / "demo_contract.json").write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    lines = [f"{'PASS' if value else 'FAIL'} {key} {value}"
             for key, value in checks.items()]
    for err in errors:
        lines.append("ERROR " + err)
    lines.append(f"demo-contract: {'PASS' if ok else 'FAIL'} errors={len(errors)}")
    text = "\n".join(lines) + "\n"
    (EVIDENCE / "demo_contract.txt").write_text(text, encoding="utf-8")
    print("\n".join(lines[-4:]))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
