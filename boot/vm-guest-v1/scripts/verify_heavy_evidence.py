#!/usr/bin/env python3
"""Verify vm-guest-v1 heavy evidence after the gated acceptance run.

Rejects stale results (schema/provenance/overlay state/source pins), substituted
VM/ELF/guest sources, missing rollback markers, signal/timeout/duplicate status
collisions, unlisted artifacts, and host paths. No heavy work is performed.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from overlay_paths import (  # noqa: E402
    base_from_script,
    expected_input_pins,
    find_repo_root,
    overlay_state_sha256,
    provenance_sha256,
    resolve_contained_scratch_dir,
    sha256_file,
    validate_provenance,
)
import check_evidence as ce  # noqa: E402

OVERLAY = base_from_script(Path(__file__).resolve())
REPO = find_repo_root(OVERLAY)
EXPECTED_RESULT_KEYS = {
    "schema",
    "namespace",
    "provenance_sha256",
    "overlay_state_sha256",
    "input_pins",
    "component_inputs",
    "stage_manifest_sha256",
    "qemu_version",
    "qemu_status",
    "guest_artifacts",
    "v3_emitted_wx_static_check",
    "decoded_syscall_instructions",
    "host_vm_tests_log_present",
    "artifact_hashes",
    "evidence_label",
}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--run-dir", default="run")
    args = parser.parse_args()
    run_dir = resolve_contained_scratch_dir(REPO, args.run_dir)
    failures: list[str] = []

    def req(ok: bool, msg: str) -> None:
        if not ok:
            failures.append(msg)

    def attempt(label: str, fn):
        try:
            return fn()
        except Exception as exc:  # fail closed, record structured failure
            failures.append(f"{label}: {exc}")
            return None

    try:
        validate_provenance(OVERLAY, REPO)
    except Exception as exc:
        failures.append(f"provenance: {exc}")

    results_path = run_dir / "evidence" / "results.json"
    req(results_path.is_file() and not results_path.is_symlink(),
        f"missing/symlink results.json at {results_path}")
    if not results_path.is_file() or results_path.is_symlink():
        for msg in failures:
            print(f"FAIL {msg}")
        print("verify_heavy_evidence=FAIL")
        return 1
    try:
        results = json.loads(results_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        print(f"FAIL results.json invalid JSON: {exc}")
        print("verify_heavy_evidence=FAIL")
        return 1
    if not isinstance(results, dict):
        print("FAIL results.json is not an object")
        print("verify_heavy_evidence=FAIL")
        return 1

    # Freshness/schema binding: results must match the current pinned sources,
    # overlay file bytes, and PROVENANCE bytes (not merely contain marker strings).
    req(set(results) == EXPECTED_RESULT_KEYS,
        f"results keys mismatch: {sorted(set(results) ^ EXPECTED_RESULT_KEYS)}")
    req(results.get("schema") == 2, f"unsupported/stale results schema: {results.get('schema')!r}")
    req(results.get("namespace") == "vm-guest-v1", "results namespace mismatch")
    req(results.get("provenance_sha256") == provenance_sha256(OVERLAY),
        "stale results: provenance_sha256 does not match current PROVENANCE.json")
    req(results.get("overlay_state_sha256") == overlay_state_sha256(OVERLAY),
        "stale results: overlay_state_sha256 does not match current overlay state")
    pins = expected_input_pins()
    req(results.get("input_pins") == pins, "results input pins mismatch")
    req(results.get("component_inputs") == pins,
        "substituted/stale component inputs in results")

    guest_src = (OVERLAY / "source" / "guest" / "vm_guest.blood").read_text(encoding="utf-8")
    attempt("guest rollback markers", lambda: ce.require_rollback_markers(guest_src))

    log_dir = run_dir / "evidence" / "logs"
    qlog = log_dir / "qemu-status.txt"
    qparsed = None
    if qlog.is_file() and not qlog.is_symlink():
        qparsed = attempt("qemu-status parse",
                          lambda: ce.parse_qemu_status(qlog.read_text(encoding="utf-8")))
    else:
        req(False, "missing/symlink evidence/logs/qemu-status.txt")
    if qparsed is not None:
        qversion, qstatus = qparsed
        req(results.get("qemu_version") == qversion, "stale/mismatched qemu_version")
        req(results.get("qemu_status") == qstatus, "stale/mismatched qemu_status")
        for label in ce.EXPECTED_GUESTS:
            req(qstatus.get(label) == "exit:201",
                f"{label} expected exit:201, got {qstatus.get(label)!r}")

    stage_path = log_dir / "stage-manifest.sha256"
    stage = attempt("stage manifest", lambda: ce.parse_stage_manifest(stage_path))
    if stage is not None:
        req(results.get("stage_manifest_sha256") == sha256_file(stage_path),
            "stale/mismatched stage manifest hash")

    inp_path = log_dir / "input-sha256.txt"
    inputs = None
    if inp_path.is_file() and not inp_path.is_symlink():
        inputs = attempt("input hashes", lambda: ce.parse_input_hashes(inp_path))
    else:
        req(False, "missing/symlink input-sha256.txt")
    if inputs is not None:
        req(results.get("component_inputs") == inputs,
            "stale/mismatched component input hashes")
        req(inputs == pins, "input hashes do not match pinned sources")

    art = run_dir / "artifacts"
    art_log = log_dir / "artifact-sha256.txt"
    art_hashes = None
    if art_log.is_file() and not art_log.is_symlink():
        art_hashes = attempt("artifact hashes",
                             lambda: ce.parse_artifact_hashes(art_log))
    else:
        req(False, "missing/symlink artifact-sha256.txt")
    if art_hashes is not None:
        req(results.get("artifact_hashes") == art_hashes,
            "stale/mismatched artifact hash map")
        for name in ce.EXPECTED_ARTIFACTS:
            p = art / name
            ok = p.is_file() and not p.is_symlink()
            req(ok, f"missing/symlink artifact {name}")
            if ok:
                req(sha256_file(p) == art_hashes[name], f"artifact hash mismatch {name}")

    payload = art / "guest-map-payload.elf"
    image = art / "guest-map-image.elf"
    if payload.is_file() and image.is_file():
        recomputed = attempt("image check", lambda: ce.check_image(image, payload))
        if recomputed is not None:
            req(results.get("guest_artifacts") == recomputed,
                "stale/mismatched guest_artifacts metadata")
            req(recomputed.get("payload_segments", 0) > 0, "payload segments missing")
            req(recomputed.get("image_segments", 0) > 0, "image segments missing")
        syscalls = attempt("syscall check", lambda: ce.check_no_decoded_syscalls(payload))
        if syscalls is not None:
            req(results.get("decoded_syscall_instructions") == syscalls == 0,
                "decoded/raw syscall instructions present or stale count")

    wx_path = log_dir / "wx-check.log"
    if wx_path.is_file() and not wx_path.is_symlink():
        req("emitted_wx_static_ok" in wx_path.read_text(encoding="utf-8"),
            "v3 W^X static check log missing")
    else:
        req(False, "missing/symlink wx-check.log")
    req(results.get("v3_emitted_wx_static_check") is True,
        "emitted W^X static check missing")

    host_log = log_dir / "host-tests.log"
    if host_log.is_file() and not host_log.is_symlink():
        attempt("host tests", lambda: ce.parse_host_tests(
            host_log.read_text(encoding="utf-8")))
    else:
        req(False, "missing/symlink host-tests.log")
    req(results.get("host_vm_tests_log_present") is True, "host VM test PASS missing")

    req(results.get("evidence_label") ==
        "own gated runtime evidence; independent review pending",
        "runtime evidence must retain own-check/independent-review-pending label")

    host_home_prefix = "/" + "home/"
    if log_dir.is_dir():
        for p in sorted(log_dir.rglob("*")):
            if p.is_file():
                text = p.read_text(encoding="utf-8", errors="replace")
                req(host_home_prefix not in text and str(REPO) not in text,
                    f"unsanitized host path in evidence/logs/{p.relative_to(log_dir)}")
    results_text = results_path.read_text(encoding="utf-8")
    req(host_home_prefix not in results_text and str(REPO) not in results_text,
        "unsanitized host path in results.json")

    if failures:
        for msg in failures:
            print(f"FAIL {msg}")
        print("verify_heavy_evidence=FAIL")
        return 1
    print("PASS heavy-evidence exit=201x3 tests/wx/no-syscall/rollback/pin+freshness/sanitization")
    print("verify_heavy_evidence=PASS")
    print("scope=own gated runtime evidence validation only; independent review/publication pending")
    return 0


if __name__ == "__main__":
    sys.exit(main())
