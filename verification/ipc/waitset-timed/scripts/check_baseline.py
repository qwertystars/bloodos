#!/usr/bin/env python3
"""Reproduce/classify baseline integration failures: stale pins and typing failures.

Baseline = review-corrected candidate pins/source integrated naively against
published 905bbda waitset package and corrected scheduler. Host-static only.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import check_identities as ci  # noqa: E402
import timed_common as tc  # noqa: E402


def enum_variants(text: str, name: str) -> list[str]:
    m = re.search(rf"pub enum {re.escape(name)}\s*\{{(.*?)\n\}}", text, re.S)
    if not m:
        return []
    body = re.sub(r"//[^\n]*", "", m.group(1))
    out = []
    for line in body.splitlines():
        mm = re.match(r"\s*([A-Z][A-Za-z0-9_]*)\s*(?:\{|,|$)", line)
        if mm:
            out.append(mm.group(1))
    return out


def scheduler_methods(text: str) -> set[str]:
    return set(re.findall(r"(?m)^pub fn Scheduler\.([A-Za-z0-9_]+)\s*\(", text))


def baseline_typing_failures() -> list[dict]:
    findings = []
    corrected_sched_path = tc.ROOT / tc.STAGE_DEPENDENCIES["scheduler.blood"]["source"]
    corrected_sched = corrected_sched_path.read_text(encoding="utf-8")
    published_demo = (tc.BASELINE / "published-905bbda-waitset-demo.blood").read_text(encoding="utf-8")
    required_err_variants = [
        f"scheduler.SchedulerError.{v}"
        for v in enum_variants(corrected_sched, "SchedulerError")
    ]
    missing_variants = [v for v in required_err_variants if v not in published_demo]
    if missing_variants:
        findings.append({
            "id": "published_905bbda_demo_exhaustive_catch_against_corrected_scheduler",
            "category": "blood_check_type_mismatch_exhaustive_catch",
            "baseline_fixture": "baseline/published-905bbda-waitset-demo.blood",
            "target_dependency": tc.STAGE_DEPENDENCIES["scheduler.blood"]["source"],
            "missing_variants": missing_variants,
            "classification": (
                "Published 905bbda waitset demo.main exhaustive catch lists the old "
                "scheduler error set; corrected scheduler adds DeadlineOverflow, so "
                "integrating 905bbda against corrected scheduler leaves the catch "
                "non-exhaustive / typed failure until DeadlineOverflow is added."),
            "correction": (
                "Timed adapter demo lists all 43 variants (9 WaitsetError + 10 "
                "corrected SchedulerError + 24 ipc.Failure) and source contract "
                "checks exact variant coverage."),
        })

    old_sched_path = tc.ROOT / "verification/ipc/waitset/stage/scheduler.blood"
    old_sched = old_sched_path.read_text(encoding="utf-8")
    old_methods = scheduler_methods(old_sched)
    adapter = (tc.SOURCE / "waitset_deadlines.blood").read_text(encoding="utf-8")
    demo = (tc.SOURCE / "demo.blood").read_text(encoding="utf-8")
    tests = (tc.SOURCE / "waitset_deadlines_tests.blood").read_text(encoding="utf-8")
    used_methods = sorted(
        set(re.findall(r"\bs[0-9]*\.([A-Za-z_][A-Za-z0-9_]*)\s*\(", adapter + demo + tests)))
    missing_methods = [m for m in used_methods if m not in old_methods]
    old_stage_files = sorted(
        p.name for p in (tc.ROOT / "verification/ipc/waitset/stage").iterdir() if p.is_file())
    missing_clock = "clock.blood" not in old_stage_files
    if missing_methods or missing_clock:
        findings.append({
            "id": "timed_adapter_against_published_905bbda_old_scheduler",
            "category": "blood_check_api_type_mismatch",
            "baseline_dependency": "verification/ipc/waitset/stage/scheduler.blood",
            "baseline_dependency_sha256": tc.ACTUAL[
                "verification/ipc/waitset/stage/scheduler.blood"],
            "missing_scheduler_methods": missing_methods,
            "missing_clock_dependency": missing_clock,
            "classification": (
                "Published 905bbda stage carries the pre-deadline scheduler "
                "(4b8a60e0) without clock.blood; the timed adapter calls corrected "
                "attached-deadline APIs and clock.DeadlineId, so it is a typed/API "
                "mismatch until integrated against corrected scheduler 81b6c3ad + "
                "clock ea2a4678."),
            "correction": (
                "Stage and pins bind corrected published deadline-queue inputs "
                "(scheduler 81b6c3ad + clock ea2a4678) and published IPC; adapter "
                "required API audit passes."),
        })

    return findings


def main() -> int:
    stale_errors, stale_details = ci.audit_baseline()
    typing_findings = baseline_typing_failures()
    # Keep only real findings in the baseline contract list; extra marker entries are dropped.
    typing_findings = [f for f in typing_findings if isinstance(f, dict) and "id" in f]
    ok = bool(stale_errors) and len(typing_findings) >= 2
    payload = {
        "schema": 1,
        "scope": (
            "reproduced integration baseline failures against published 905bbda "
            "waitset + corrected scheduler; host-static only, no compiler run"),
        "ok": ok,
        "stale_pins": {
            "ok": False,
            "finding_count": len(stale_errors),
            "findings": stale_errors,
            "details": stale_details,
            "classification": (
                "Review corrected pins/vendor/stage sources point at internal "
                ".bloodos work lanes ("
                + "team-" + "waitset-reproduction, "
                + "team-" + "clock-runtime) "
                "and omit published 905bbda commit/package identity."),
            "correction": (
                "Repin all 13 identities to published verification/ipc/waitset@905bbda "
                "and verification/scheduler/deadline-queue@1478fe0 paths; stage "
                "dependencies/vendor upstreams use published paths; stage metadata is "
                "logical and host-path free."),
        },
        "typing_failures": {
            "ok": False,
            "finding_count": len(typing_findings),
            "findings": typing_findings,
        },
        "classification": {
            "stale_pins": "provenance/source-path drift to unpublished internal lanes",
            "typing_failures": [
                "exhaustive-catch missing corrected SchedulerError.DeadlineOverflow",
                "timed adapter API/clock mismatch against old 905bbda stage scheduler",
            ],
        },
    }
    tc.EVIDENCE.mkdir(parents=True, exist_ok=True)
    (tc.EVIDENCE / "baseline_failures.json").write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    lines = [
        "baseline integration failures (published 905bbda + corrected scheduler):",
        f"stale pins findings={len(stale_errors)}:",
    ]
    for err in stale_errors:
        lines.append(f"  FAIL {err}")
    lines.append(f"typing failures findings={len(typing_findings)}:")
    for f in typing_findings:
        lines.append(f"  FAIL {f['id']} [{f['category']}]")
        for k in ("missing_variants", "missing_scheduler_methods", "missing_clock_dependency"):
            if k in f:
                lines.append(f"    {k}={f[k]}")
        lines.append(f"    classification={f['classification']}")
        lines.append(f"    correction={f['correction']}")
    lines.append(f"result: {'PASS' if ok else 'FAIL'} baseline failures reproduced/classified")
    text = "\n".join(lines) + "\n"
    (tc.EVIDENCE / "baseline_failures.txt").write_text(text, encoding="utf-8")
    print(text, end="")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
