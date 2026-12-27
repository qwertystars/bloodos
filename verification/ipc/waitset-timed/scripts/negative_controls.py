#!/usr/bin/env python3
"""Isolated negative controls for contract, identity, stage-privacy, and test-identity checks."""
from __future__ import annotations

import json
import shutil
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import check_contract as cc  # noqa: E402
import check_identities as ci  # noqa: E402
import gate_contract as gc  # noqa: E402
import timed_common as tc  # noqa: E402

EVIDENCE = tc.EVIDENCE


def _copy_lane_case(base: Path, name: str) -> Path:
    td = base / name
    lane = td / "lane"
    lane.mkdir(parents=True)
    shutil.copytree(tc.SOURCE, lane / "source")
    shutil.copytree(tc.STAGE, lane / "stage")
    shutil.copyfile(tc.PINS, lane / "pins.json")
    return lane


def run_contract_case(base: Path, name: str, mutate, expected_category: str):
    lane = _copy_lane_case(base, name)
    mutate(lane)
    old = (cc.SRC, cc.STAGE_DIR, cc.PINS_PATH, cc.EVIDENCE)
    cc.SRC = lane / "source"
    cc.STAGE_DIR = lane / "stage"
    cc.PINS_PATH = lane / "pins.json"
    cc.EVIDENCE = lane.parent / "evidence"
    try:
        payload = cc.audit("corrected")
    finally:
        cc.SRC, cc.STAGE_DIR, cc.PINS_PATH, cc.EVIDENCE = old
    cats = {f["category"] for f in payload.get("findings", [])}
    ok = payload.get("ok") is False and expected_category in cats
    return ok, f"expected={expected_category} got={sorted(cats)}", payload


def run_identity_case(base: Path, name: str, mutate):
    lane = _copy_lane_case(base, name)
    mutate(lane)
    old = (ci.SRC, ci.STAGE, ci.PINS_PATH, ci.EVIDENCE)
    ci.SRC = lane / "source"
    ci.STAGE = lane / "stage"
    ci.PINS_PATH = lane / "pins.json"
    ci.EVIDENCE = lane.parent / "evidence"
    try:
        errors, _ = ci.audit_corrected()
    finally:
        ci.SRC, ci.STAGE, ci.PINS_PATH, ci.EVIDENCE = old
    ok = bool(errors) and any(
        "pin" in e or "privacy" in e or "commit" in e or "source not published" in e
        for e in errors)
    return ok, f"errors={len(errors)} first={errors[0] if errors else None}"


def main() -> int:
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    lines = []
    failures = []

    def record(ok, name, detail):
        lines.append(f"{'PASS' if ok else 'FAIL'} {name}: {detail}")
        if not ok:
            failures.append(name)

    with tempfile.TemporaryDirectory(prefix=".tmp-neg-", dir=tc.LANE) as td:
        base = Path(td)

        def missing_test(lane):
            p = lane / "source" / "waitset_deadlines_tests.blood"
            text = p.read_text(encoding="utf-8")
            blocks = cc.test_blocks(text)
            p.write_text(text.replace(blocks[0][1], "", 1), encoding="utf-8")

        ok, detail, _ = run_contract_case(base, "missing_native_test", missing_test,
                                          "native_test_discovery")
        record(ok, "missing_native_test_rejected", detail)

        def duplicate_test(lane):
            p = lane / "source" / "waitset_deadlines_tests.blood"
            text = p.read_text(encoding="utf-8")
            first = text[text.index('test "'):text.index("\n}\n", text.index('test "')) + 3]
            p.write_text(text + "\n" + first, encoding="utf-8")

        ok, detail, _ = run_contract_case(base, "duplicate_native_test", duplicate_test,
                                          "native_test_discovery")
        record(ok, "duplicate_native_test_rejected", detail)

        def stale_dep(lane):
            p = lane / "stage" / "scheduler.blood"
            p.write_bytes(p.read_bytes() + b"\n// stale\n")

        ok, detail, _ = run_contract_case(base, "stale_dependency_bytes", stale_dep, "stage")
        record(ok, "stale_dependency_bytes_rejected", detail)

        def staged_drift(lane):
            p = lane / "stage" / "waitset_deadlines.blood"
            p.write_bytes(p.read_bytes() + b"\n// drift\n")

        ok, detail, _ = run_contract_case(base, "staged_source_drift", staged_drift, "stage")
        record(ok, "staged_source_drift_rejected", detail)

        def direct_try(lane):
            p = lane / "source" / "waitset_deadlines_tests.blood"
            t = p.read_text(encoding="utf-8")
            old = "    assert timeout_repeat_resolve_rejected\n"
            new = "    let _ = (try w.resolve(mut s, mut r));\n" + old
            p.write_text(t.replace(old, new, 1), encoding="utf-8")

        ok, detail, _ = run_contract_case(base, "direct_multi_try", direct_try,
                                          "blood_check_type_mismatch")
        record(ok, "direct_multi_failure_try_rejected", detail)

        def unused_fails(lane):
            p = lane / "source" / "waitset_deadlines.blood"
            t = p.read_text(encoding="utf-8")
            old = ") -> Resolution fails { WaitsetError, ipc.Failure } {"
            new = ") -> Resolution fails { WaitsetError, scheduler.SchedulerError, ipc.Failure } {"
            p.write_text(t.replace(old, new, 1), encoding="utf-8")

        ok, detail, _ = run_contract_case(base, "unused_fails", unused_fails,
                                          "blood_lint_unused_fails")
        record(ok, "unused_fails_rejected", detail)

        def remove_lint(lane):
            (lane / "stage" / "blood-lint.json").unlink()

        ok, detail, _ = run_contract_case(base, "missing_lint_config", remove_lint,
                                          "blood_lint_config_missing")
        record(ok, "missing_scoped_lint_config_rejected", detail)

        def omit_variant(lane):
            p = lane / "source" / "demo.blood"
            t = p.read_text(encoding="utf-8")
            p.write_text(t.replace("        | scheduler.SchedulerError.DeadlineOverflow\n", "", 1),
                         encoding="utf-8")

        ok, detail, _ = run_contract_case(base, "demo_omits_variant", omit_variant,
                                          "standalone_contract")
        record(ok, "demo_main_missing_catch_variant_rejected", detail)

        def inject_private(lane):
            p = lane / "source" / "waitset_deadlines_tests.blood"
            t = p.read_text(encoding="utf-8")
            t += "\npriv fn bad_private(s: scheduler.Scheduler) -> u64 {\n    s.next_order\n}\n"
            p.write_text(t, encoding="utf-8")

        ok, detail, _ = run_contract_case(base, "private_state", inject_private,
                                          "private_state")
        record(ok, "private_scheduler_state_injection_rejected", detail)

        def inject_generic(lane):
            p = lane / "source" / "waitset_deadlines.blood"
            t = p.read_text(encoding="utf-8")
            t += "\npriv fn bad_deadline(mut s: scheduler.Scheduler) -> u64 {\n    let _ = s.schedule_deadline(1u64, 2u64)\n    0u64\n}\n"
            p.write_text(t, encoding="utf-8")

        ok, detail, _ = run_contract_case(base, "generic_deadline_api", inject_generic,
                                          "deadline_ownership")
        record(ok, "generic_service_deadline_api_injected_rejected", detail)

        def stage_host_path(lane):
            p = lane / "stage" / "stage.json"
            t = p.read_text(encoding="utf-8")
            old = "verification/scheduler/deadline-queue@1478fe0/inputs/fixed/scheduler.blood"
            new = ("." + "bloodos/" + "work/" + "team-"
                   + "clock-runtime/stage/components/scheduler/scheduler.blood")
            p.write_text(t.replace(old, new, 1), encoding="utf-8")

        ok, detail, _ = run_contract_case(base, "stage_host_path", stage_host_path,
                                          "stage_portability")
        record(ok, "stage_host_lane_path_rejected", detail)

        def stage_source_host_path(lane):
            p = lane / "stage" / "waitset_deadlines.blood"
            payload = "\n// " + "/" + "home/user/." + "bloodos/leak\n"
            p.write_text(p.read_text(encoding="utf-8") + payload, encoding="utf-8")

        ok, detail, _ = run_contract_case(base, "stage_source_host_path", stage_source_host_path,
                                          "stage_portability")
        record(ok, "stage_source_host_path_rejected", detail)

        def stale_pin(lane):
            p = lane / "pins.json"
            data = json.loads(p.read_text(encoding="utf-8"))
            key = ("." + "bloodos/" + "work/" + "team-"
                   + "waitset-reproduction/waitset.blood")
            data["reviewed_source_pins"][key] = (
                "bde68b0e5d7e37c6d44144c86c6d08788f076b82a702eb416c254c74df49b2a7")
            p.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")

        ok, detail = run_identity_case(base, "stale_identity_pin", stale_pin)
        record(ok, "stale_wait_set_identity_pin_rejected", detail)

        def missing_waitset_commit(lane):
            p = lane / "pins.json"
            data = json.loads(p.read_text(encoding="utf-8"))
            data.pop("published_waitset_commit", None)
            p.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")

        ok, detail = run_identity_case(base, "missing_waitset_commit", missing_waitset_commit)
        record(ok, "missing_published_waitset_commit_rejected", detail)

        def stage_pin_leak(lane):
            p = lane / "stage" / "demo.blood"
            p.write_text(p.read_text(encoding="utf-8") + "\n// team-" + "clock-runtime\n",
                         encoding="utf-8")

        ok, detail = run_identity_case(base, "stage_pin_leak", stage_pin_leak)
        record(ok, "stage_internal_lane_leak_rejected", detail)

        def demo_duplicate_variant(lane):
            p = lane / "source" / "demo.blood"
            t = p.read_text(encoding="utf-8")
            p.write_text(t.replace(
                "        | scheduler.SchedulerError.DeadlineOverflow\n",
                "        | scheduler.SchedulerError.DeadlineOverflow\n"
                "        | scheduler.SchedulerError.DeadlineOverflow\n", 1),
                encoding="utf-8")

        ok, detail, _ = run_contract_case(base, "demo_duplicate_variant",
                                          demo_duplicate_variant, "standalone_contract")
        record(ok, "demo_main_duplicate_catch_variant_rejected", detail)

        def demo_wildcard(lane):
            p = lane / "source" / "demo.blood"
            t = p.read_text(encoding="utf-8")
            p.write_text(t.replace(
                "        | ipc.Failure.TeardownIncomplete => 1u8,",
                "        | ipc.Failure.TeardownIncomplete => 1u8,\n        | _ => 1u8,", 1),
                encoding="utf-8")

        ok, detail, _ = run_contract_case(base, "demo_wildcard",
                                          demo_wildcard, "standalone_contract")
        record(ok, "demo_main_wildcard_catch_rejected", detail)

        def demo_extra_variant(lane):
            p = lane / "source" / "demo.blood"
            t = p.read_text(encoding="utf-8")
            p.write_text(t.replace(
                "        | ipc.Failure.TeardownIncomplete => 1u8,",
                "        | ipc.Failure.TeardownIncomplete => 1u8,\n"
                "        | ipc.Failure.NotARealError => 1u8,", 1),
                encoding="utf-8")

        ok, detail, _ = run_contract_case(base, "demo_extra_variant",
                                          demo_extra_variant, "standalone_contract")
        record(ok, "demo_main_extra_catch_variant_rejected", detail)

        def demo_missing_try_run(lane):
            p = lane / "source" / "demo.blood"
            t = p.read_text(encoding="utf-8")
            p.write_text(t.replace("        run()?\n", "", 1), encoding="utf-8")

        ok, detail, _ = run_contract_case(base, "demo_missing_try_run",
                                          demo_missing_try_run, "standalone_contract")
        record(ok, "demo_main_missing_try_run_rejected", detail)

        def native_test_renamed(lane):
            p = lane / "source" / "waitset_deadlines_tests.blood"
            t = p.read_text(encoding="utf-8")
            p.write_text(t.replace('test "timed arm attaches',
                                   'test "renamed arm attaches', 1), encoding="utf-8")

        ok, detail, _ = run_contract_case(base, "native_test_renamed",
                                          native_test_renamed, "native_test_discovery")
        record(ok, "native_test_renamed_rejected", detail)

    # Strengthened gate-contract mutation controls over imported run2 logs.
    run2 = tc.EVIDENCE / "gated" / "run2"
    check = (run2 / "check.log").read_text(encoding="utf-8")
    lint = (run2 / "lint.log").read_text(encoding="utf-8")
    test_list = (run2 / "test-list.log").read_text(encoding="utf-8")
    test_vm = (run2 / "test-vm.log").read_text(encoding="utf-8")
    binary = (run2 / "binary.txt").read_text(encoding="utf-8")
    manifest_names = [line.split("  ", 1)[1]
                      for line in (tc.STAGE / "MANIFEST.sha256").read_text(
                          encoding="utf-8").splitlines()]
    pkg_ok = "".join(f"{name}: OK\n" for name in manifest_names)

    gate_accepts = [
        ("gate_run2_check_baseline_accepted", gc.validate_check(check)),
        ("gate_run2_lint_baseline_accepted", gc.validate_lint(lint)),
        ("gate_run2_test_list_baseline_accepted", gc.validate_test_list(test_list)),
        ("gate_run2_test_vm_baseline_accepted", gc.validate_test_vm(test_vm)),
        ("gate_run2_binary_baseline_accepted", gc.validate_binary(binary)),
        ("gate_manifest_pkg_baseline_accepted", gc.validate_pkg_sha256(pkg_ok)),
    ]
    for name, errs in gate_accepts:
        record(errs == [], name, f"errors={errs}")

    gate_mutations = [
        ("gate_mutated_demo_sha256_rejected", gc.validate_binary(
            binary.replace(tc.RUN2_BINARY_SHA256, "0" * 64))),
        ("gate_mutated_demo_basename_rejected", gc.validate_binary(
            binary.replace("art/waitset-deadlines-demo", "art/other-demo"))),
        ("gate_basename_suffix_rejected", gc.validate_binary(
            binary.replace("art/waitset-deadlines-demo",
                           "art/evil-waitset-deadlines-demo"))),
        ("gate_interp_program_header_rejected", gc.validate_binary(
            binary.replace(
                "Program Headers:\n",
                "Program Headers:\n"
                "  INTERP         0x000000 0x0000000000400000 0x0000000000400000 "
                "0x00001c 0x00001c R   0x1\n", 1))),
        ("gate_dynamic_header_rejected", gc.validate_binary(
            binary.replace(
                "Program Headers:\n",
                "Program Headers:\n"
                "  DYNAMIC        0x000000 0x0000000000400000 0x0000000000400000 "
                "0x00001c 0x00001c RW  0x8\n", 1))),
        ("gate_writable_load_rejected", gc.validate_binary(
            binary.replace("R E    0x1000", "RW     0x1000"))),
        ("gate_wide_writable_load_rejected", gc.validate_binary(
            binary.replace(
                "\n                 0x0000000000032c49 0x0000000000032c49  R E    0x1000",
                " 0x0000000000032c49 0x0000000000032c49  R E 0x1000", 1)
                 .replace("R E 0x1000", "RW  0x1000", 1))),
        ("gate_dynamic_section_missing_rejected", gc.validate_binary(
            binary.replace("There is no dynamic section in this file.\n", ""))),
        ("gate_mutated_test_depth_rejected", gc.validate_test_list(
            test_list.replace("(depth 0, Direct)", "(depth 9, Direct)", 1))),
        ("gate_duplicate_test_summary_rejected", gc.validate_test_list(
            test_list + gc.TEST_LIST_SUMMARY + "\n")),
        ("gate_extra_query_line_rejected", gc.validate_test_list(
            test_list + "query-v2 test scope=other\n")),
        ("gate_extra_native_test_rejected", gc.validate_test_list(
            test_list + "waitset_deadlines.tests.extra fake test (depth 0, Direct) native\n")),
        ("gate_missing_native_test_rejected", gc.validate_test_list(
            "\n".join(ln for ln in test_list.splitlines()
                      if not ln.startswith("waitset_deadlines.tests.cancel of expired")) + "\n")),
        ("gate_duplicate_native_test_rejected", gc.validate_test_list(
            test_list + [ln for ln in test_list.splitlines()
                         if ln.endswith(" native")][0] + "\n")),
        ("gate_next_order_test_list_rejected", gc.validate_test_list(
            test_list + "next_order\n")),
        ("gate_cache_fallback_test_list_rejected", gc.validate_test_list(
            "blood: ignoring cache directory \"/tmp/cache\"; using \"/tmp/x\"\n"
            + test_list)),
        ("gate_lint_zero_findings_rejected", gc.validate_lint("ok: 0 lint findings\n")),
        ("gate_lint_extra_finding_rejected", gc.validate_lint(
            lint + "waitset.x: warning lint[unused_local]\n")),
        ("gate_lint_cache_fallback_rejected", gc.validate_lint(
            "blood: ignoring cache directory \"/tmp/cache\"; using \"/tmp/x\"\n"
            + lint)),
        ("gate_check_extra_line_rejected", gc.validate_check(check + "extra\n")),
        ("gate_test_vm_extra_line_rejected", gc.validate_test_vm(test_vm + "extra\n")),
        ("gate_pkg_missing_file_rejected", gc.validate_pkg_sha256(
            pkg_ok.replace("blood-lint.json: OK\n", ""))),
        ("gate_pkg_failed_file_rejected", gc.validate_pkg_sha256(
            pkg_ok.replace("clock.blood: OK", "clock.blood: FAILED"))),
    ]
    for name, errs in gate_mutations:
        record(bool(errs), name, f"errors={errs[:2]}")

    text = "\n".join(lines) + (
        f"\nresult: {'PASS' if not failures else 'FAIL'} cases={len(lines)} "
        f"failures={failures}\n")
    (EVIDENCE / "negative_controls.txt").write_text(text, encoding="utf-8")
    print(text, end="")
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
