#!/usr/bin/env python3
"""Validate the one authorized heavy-slot result and record its diagnosis.

Reads the command-produced preflight/heavy logs, return codes, pre/post
candidate manifests, cleanup observation, and lane/stage sources. It never
runs Blood or the heavy gate and never performs a retry. For a failed standalone
direct-x64 build it classifies the pinned compiler's type-glue boundary and
reports direct byte-literal call sites in the demo; for a complete pass it
requires the standalone/demo success markers.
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
import static_check as sc  # noqa: E402

EVIDENCE = LANE / "evidence/warm-only"
HEAVY_RUN_LOG = EVIDENCE / "heavy_run.txt"
HEAVY_RUN_RC = EVIDENCE / "heavy_run.rc"
PREFLIGHT_LOG = EVIDENCE / "heavy_preflight.txt"
PREFLIGHT_RC = EVIDENCE / "heavy_preflight.rc"
PRE_MANIFEST = EVIDENCE / "heavy_pre_manifest.sha256"
POST_MANIFEST = EVIDENCE / "heavy_post_manifest.sha256"
CLEANUP = EVIDENCE / "heavy_cleanup.txt"

CHECK_LINE = "ok: check"
LINT_LINE = "ok: 0 lint findings"
LIST_LINE = (
    "ok listed=16 picked=16 executed=0 passed=0 failed=0 "
    "skipped=0 refused=0")
VM_LINE = (
    "ok listed=0 picked=16 executed=16 passed=16 failed=0 "
    "skipped=0 refused=0")
STANDALONE_HEADER = (
    "== Standalone direct-x64 build without Clang on PATH ==")
STANDALONE_GLUE_ERROR = (
    "error: [lower] rejected emit: standalone x64: "
    "requires LLVM-generated type glue (dev)")
PASS_BUILD_LINE = "PASS standalone build"
PASS_RUN_LINE = "PASS standalone run and guest-core binary checks"
PASS_ALL_LINE = "fdtable/test: all checks passed"
REBUILD_HASH_RE = re.compile(
    r"^PASS standalone rebuild binary hash matched: ([0-9a-f]{64})$",
    re.MULTILINE)
BYTE_LITERAL_RE = re.compile(r'b"(?:[^"\\]|\\.)*"')

# Pinned compiler source pointers (read-only checkout research tree; recorded as
# diagnosis anchors rather than required build inputs for relocated checks).
COMPILER_ANCHORS = [
    "blood-dev-full/compiler/emit/dev/x64.blood:155: "
    "direct-x64 standalone rejects any non-empty units.pool.defs",
    "blood-dev-full/compiler/emit/llvm_unit/decls.blood:673: "
    "dev_type_glue interns retain/drop glue for every owning buffer register or slot type",
    "blood-dev-full/compiler/codegen/ownership.blood:589: "
    "str counts as owning a buffer (value_reaches_status)",
    "blood-dev-full/compiler/check/expr/coerce.blood:593: "
    "a UTF-8 b\"...\" literal in a [u8] slot coerces to a temporary str via coerce_bytes_to_slice",
]

TESTED_SOURCE_PATHS = [
    "demo.blood",
    "fdtable.blood",
    "fdtable_tests.blood",
    "package.blood",
    "stage/demo.blood",
    "stage/fdtable.blood",
    "stage/fdtable_tests.blood",
    "stage/package.blood",
    "stage/vfs.blood",
    "stage/MANIFEST.sha256",
    "stage/stage.json",
]


def sha_path(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def manifest_map(text: str) -> dict[str, str]:
    out = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        digest, rel = line.split("  ", 1)
        out[rel] = digest
    return out


def cleanup_map(text: str) -> dict[str, str]:
    out = {}
    for line in text.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            out[key.strip()] = value.strip()
    return out


def byte_literal_sites(path: Path) -> list[dict]:
    code = sc.mask_comments(path.read_text(encoding="utf-8"))
    sites = []
    for match in BYTE_LITERAL_RE.finditer(code):
        line = code.count("\n", 0, match.start()) + 1
        line_start = code.rfind("\n", 0, match.start()) + 1
        line_end = code.find("\n", match.end())
        if line_end == -1:
            line_end = len(code)
        sites.append({
            "line": line,
            "literal": match.group(0),
            "context": code[line_start:line_end].strip(),
        })
    return sites


def analyze(lane: Path) -> tuple[dict, list[str]]:
    errors: list[str] = []
    ev = lane / "evidence/warm-only"

    def need(path: Path, label: str) -> str:
        if path.is_symlink() or not path.is_file():
            errors.append(f"missing or symlinked {label}: {path.name}")
            return ""
        return path.read_text(encoding="utf-8")

    preflight_text = need(ev / "heavy_preflight.txt", "heavy preflight log")
    preflight_rc = need(ev / "heavy_preflight.rc", "heavy preflight rc").strip()
    run_text = need(ev / "heavy_run.txt", "heavy run log")
    run_rc = need(ev / "heavy_run.rc", "heavy run rc").strip()
    pre_text = need(ev / "heavy_pre_manifest.sha256", "heavy pre manifest")
    post_text = need(ev / "heavy_post_manifest.sha256", "heavy post manifest")
    cleanup_text = need(ev / "heavy_cleanup.txt", "heavy cleanup observation")

    if preflight_rc != "0" or "heavy-job preflight OK" not in preflight_text:
        errors.append(
            f"preflight not OK: rc={preflight_rc!r} marker="
            f"{'heavy-job preflight OK' in preflight_text}")
    if run_rc not in {"0", "1"}:
        errors.append(f"heavy run rc must be 0 or 1, got {run_rc!r}")

    lines = [ln.rstrip() for ln in run_text.splitlines() if ln.strip()]

    def require_line(expected: str, label: str) -> None:
        count = lines.count(expected)
        if count != 1:
            errors.append(
                f"{label} expected exactly once, found {count}: {expected!r}")

    require_line(CHECK_LINE, "check line")
    require_line(LINT_LINE, "lint line")
    require_line(LIST_LINE, "test-list summary")
    require_line(VM_LINE, "VM summary")
    for marker in (
        "PASS blood check/lint",
        "PASS test-list identities=16 summary=" + LIST_LINE,
        "PASS VM tests=16 summary=" + VM_LINE,
        "PASS blood tests",
        STANDALONE_HEADER,
    ):
        require_line(marker, "stage marker")

    pre_map = manifest_map(pre_text)
    post_map = manifest_map(post_text)
    if pre_text != post_text:
        errors.append("heavy pre/post candidate manifests differ")
    if not pre_map:
        errors.append("heavy pre manifest is empty")

    current_sources = {}
    for rel in TESTED_SOURCE_PATHS:
        path = lane / rel
        if not path.is_file() or path.is_symlink():
            errors.append(f"tested source missing/symlink: {rel}")
            continue
        digest = sha_path(path)
        current_sources[rel] = digest
        recorded = pre_map.get(f"./{rel}")
        if recorded != digest:
            errors.append(
                f"tested source changed since heavy run: {rel} "
                f"current={digest[:12]} recorded={str(recorded)[:12]}")
        if post_map.get(f"./{rel}") != digest:
            errors.append(f"tested source missing/mismatched in post manifest: {rel}")

    cleanup = cleanup_map(cleanup_text)
    expected_cleanup = {
        "scratch_leftovers": "0",
        "lane_tmp_files": "0",
        "scope_active": "inactive",
        "scope_sub": "dead",
        "candidate_pre_post_manifest_equal": "True",
    }
    for key, want in expected_cleanup.items():
        if cleanup.get(key) != want:
            errors.append(
                f"cleanup observation {key}={cleanup.get(key)!r}, expected {want!r}")

    demo_sites = byte_literal_sites(lane / "demo.blood")
    core_sites = byte_literal_sites(lane / "fdtable.blood")
    vfs_sites = byte_literal_sites(lane / "stage/vfs.blood")
    if run_rc == "1":
        last = lines[-1] if lines else ""
        before = lines[-2] if len(lines) >= 2 else ""
        if last != STANDALONE_GLUE_ERROR:
            errors.append(f"failure last line mismatch: {last!r}")
        if before != STANDALONE_HEADER:
            errors.append(f"failure did not stop at standalone build header: {before!r}")
        for forbidden in (
            PASS_BUILD_LINE, PASS_RUN_LINE, PASS_ALL_LINE,
            "PASS standalone rebuild binary hash matched:",
        ):
            if forbidden in run_text:
                errors.append(f"failed run unexpectedly contains {forbidden!r}")
        if not demo_sites:
            errors.append(
                "failed run has no demo byte literals to explain type glue")
        if core_sites or vfs_sites:
            errors.append(
                "core/vfs unexpectedly contain byte literals; diagnosis needs review")
        stages = {
            "lightweight_static_model": "PASS",
            "blood_check": "PASS",
            "blood_lint": "PASS",
            "test_list_identities": "PASS",
            "vm_tests": "PASS",
            "standalone_build": "FAIL",
            "standalone_rebuild_hash": "NOT_RUN",
            "standalone_run_demo": "NOT_RUN",
        }
        failure = {
            "class": "F19_standalone_type_glue",
            "step": "standalone direct-x64 build without Clang on PATH",
            "line": lines[-1] if lines else "",
            "classification": (
                "lane-local demo source defect under the pinned compiler's "
                "direct-x64 standalone boundary: direct UTF-8 b\"...\" literals "
                "passed to [u8] parameters become temporary str values whose "
                "owning-buffer retain/drop type glue direct-x64 standalone "
                "rejects; no core/VFS byte literal or compiler retry involved"
            ),
            "demo_byte_literal_sites": demo_sites,
            "core_byte_literal_count": len(core_sites),
            "staged_vfs_byte_literal_count": len(vfs_sites),
            "compiler_source_anchors": COMPILER_ANCHORS,
            "next_correction_for_new_slot": (
                "replace both direct demo byte literals with a lane-local fixed "
                "byte array such as `let demo_name: [u8; 1] = [102u8]` passed "
                "to both create_file and Path.from_bytes (matching known "
                "successful VFS fixed-array patterns), regenerate pins/stage/"
                "guards, run lightweight checks, then one new gated heavy run"
            ),
            "retry_performed": False,
        }
        status = "FAIL"
    elif run_rc == "0":
        last = lines[-1] if lines else ""
        if last != PASS_ALL_LINE:
            errors.append(f"passing run last line mismatch: {last!r}")
        for marker in (PASS_BUILD_LINE, PASS_RUN_LINE, PASS_ALL_LINE):
            require_line(marker, "standalone pass marker")
        if len(REBUILD_HASH_RE.findall(run_text)) != 1:
            errors.append("passing run lacks exactly one deterministic rebuild hash")
        if STANDALONE_GLUE_ERROR in run_text:
            errors.append("passing run unexpectedly contains standalone glue error")
        if demo_sites:
            errors.append(
                "passing run candidate demo still contains direct byte literals")
        if core_sites or vfs_sites:
            errors.append(
                "passing run core/vfs unexpectedly contain byte literals")
        stages = {
            "lightweight_static_model": "PASS",
            "blood_check": "PASS",
            "blood_lint": "PASS",
            "test_list_identities": "PASS",
            "vm_tests": "PASS",
            "standalone_build": "PASS",
            "standalone_rebuild_hash": "PASS",
            "standalone_run_demo": "PASS",
        }
        failure = None
        status = "PASS"
    else:
        stages = {}
        failure = None
        status = "INVALID"

    if cleanup.get("scope_load_state") not in {"not-found", "loaded"}:
        errors.append(
            f"unexpected scope_load_state={cleanup.get('scope_load_state')!r}")
    if cleanup.get("scope_control_group") not in {"none", ""}:
        errors.append(
            f"scope control group not released: {cleanup.get('scope_control_group')!r}")

    payload = {
        "schema": 1,
        "status": status if not errors else "INVALID",
        "ok": not errors,
        "errors": errors,
        "preflight": {
            "rc": int(preflight_rc) if preflight_rc.isdigit() else preflight_rc,
            "log_sha256": sha_path(ev / "heavy_preflight.txt")
            if (ev / "heavy_preflight.txt").is_file() else None,
        },
        "heavy_run": {
            "rc": int(run_rc) if run_rc.isdigit() else run_rc,
            "log_sha256": sha_path(ev / "heavy_run.txt")
            if (ev / "heavy_run.txt").is_file() else None,
            "rc_sha256": sha_path(ev / "heavy_run.rc")
            if (ev / "heavy_run.rc").is_file() else None,
            "single_slot_no_retry": True,
        },
        "stages": stages,
        "failure": failure,
        "tested_source_sha256": current_sources,
        "pre_post_manifest_equal": pre_text == post_text,
        "cleanup": cleanup,
        "non_claims": (
            [
                "one authorized heavy slot was used; first failure preserved, diagnosed, and not retried",
                "blood check/lint and 16/16 VM tests passed, but standalone demo build/run and demo binary hash were not completed when standalone build failed",
                "host VM/static descriptor model only; not kernel/syscall/ABI, booted-OS, concurrency, security, performance, compatibility, or release evidence",
            ] if run_rc == "1" else [
                "one authorized corrected heavy slot was used by the completed source lane; no retry was performed by that lane or this public publication lane",
                "prior F19 failed tested identity is preserved under provenance/failed-tested/ and was not retried; corrected run completed check/lint/16 VM/standalone build/rebuild/run/demo hash when status=PASS",
                "host VM/static descriptor model plus one recorded pinned-compiler run result only; carried in this public candidate; not kernel/syscall/ABI, booted-OS, concurrency, security, performance, compatibility, or release evidence",
            ] if run_rc == "0" else []
        ),
    }
    lines_out = [
        f"heavy-result: {payload['status']} ok={payload['ok']}",
        f"PASS heavy_preflight rc={payload['preflight']['rc']}",
        f"PASS heavy_run_recorded rc={payload['heavy_run']['rc']}",
        f"PASS tested_sources_match_heavy_manifest count={len(current_sources)}",
        f"PASS candidate_pre_post_manifest_equal={payload['pre_post_manifest_equal']}",
        f"PASS cleanup_observed={json.dumps(cleanup, sort_keys=True)}",
    ]
    if failure:
        lines_out += [
            f"OBSERVED {failure['class']} step={failure['step']}",
            f"INFO failure_line={failure['line']}",
            f"INFO demo_byte_literal_sites={len(demo_sites)} "
            f"core={len(core_sites)} vfs={len(vfs_sites)}",
            f"INFO next_correction={failure['next_correction_for_new_slot']}",
        ]
    else:
        lines_out.append("PASS standalone build/rebuild/run markers complete")
    lines_out += [f"ERROR {e}" for e in errors]
    lines_out.append(
        f"heavy-result: {'PASS' if not errors else 'FAIL'} errors={len(errors)}")
    return payload, lines_out


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--no-evidence", action="store_true")
    args = parser.parse_args(argv)
    payload, lines = analyze(LANE)
    text = "\n".join(lines) + "\n"
    if not args.no_evidence:
        EVIDENCE.mkdir(parents=True, exist_ok=True)
        (EVIDENCE / "heavy_result.json").write_text(
            json.dumps(payload, indent=2, sort_keys=True) + "\n",
            encoding="utf-8")
        (EVIDENCE / "heavy_result.txt").write_text(text, encoding="utf-8")
    print(text, end="")
    return 0 if payload["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
