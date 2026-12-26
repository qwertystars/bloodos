#!/usr/bin/env python3
"""Lightweight clean-stage verification for verification/ipc/waitset.

No Blood compiler/build/VM/native, QEMU, scope, external scratch, Git write,
worktree, delegation, or wait. Writes evidence only inside this lane and cleans
all lane-local temporary directories before exit.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
LANE = HERE.parent
ROOT = LANE.parents[2]
EVIDENCE = LANE / "evidence"
TESTS = LANE / "tests"
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import candidate_lib as cl  # noqa: E402
import check_gated as cg  # noqa: E402

BINARY_SHA256 = "b58162740c32efd4d8aba4c86b354129368467ceb0167551177c408a4e3ce030"
HOME_PATH_RE = re.compile(r"/(?:home|Users)/[A-Za-z0-9._-]+")
PRIVATE_KEY_RE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
FAILURES: list[str] = []
CHECKS: list[str] = []


def require(ok: bool, name: str, detail: str = ""):
    if not ok:
        FAILURES.append(f"{name}: {detail}" if detail else name)
    CHECKS.append(f"{'PASS' if ok else 'FAIL'} {name}" + (f" {detail}" if detail else ""))


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(cmd: list[str], cwd: Path, env: dict[str, str]):
    return subprocess.run(cmd, cwd=str(cwd), env=env, text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT)


def write_lane(path: Path, text: str):
    lane = LANE.resolve()
    resolved = path.resolve(strict=False)
    if resolved != lane and lane not in resolved.parents:
        raise SystemExit(f"refusing write outside lane: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def copy_stage_negative(base: Path, name: str) -> Path:
    dest = base / name
    shutil.copytree(LANE / "stage", dest)
    return dest


def negative_controls(env: dict[str, str]) -> list[str]:
    lines: list[str] = []
    clean = cl.audit_stage(ROOT, LANE)
    ok_clean = not clean["errors"]
    lines.append(
        f"{'PASS' if ok_clean else 'FAIL'} clean_stage_audit errors={clean['errors']}"
    )
    require(ok_clean, "negative_control_baseline_clean_stage", str(clean["errors"])[:160])
    with tempfile.TemporaryDirectory(prefix=".tmp-neg-", dir=LANE) as td:
        base = Path(td)
        # 1. Missing tests: remove one test declaration via comment-out.
        stage = copy_stage_negative(base, "missing_tests")
        p = stage / "waitset_tests.blood"
        text = p.read_text(encoding="utf-8")
        dropped = cl.drop_test_block(text, 0)
        p.write_text(dropped, encoding="utf-8")
        res = cl.audit_stage(ROOT, LANE, stage)
        ok_bal = cl.balanced(dropped)[0]
        rejected = any(e.startswith("test_discovery") for e in res["errors"])
        lines.append(
            f"{'PASS' if rejected and ok_bal else 'FAIL'} missing_tests_rejected "
            f"balanced={ok_bal} errors={[e for e in res['errors'] if e.startswith('test_discovery')]}"
        )
        require(rejected and ok_bal, "negative_control_missing_tests_rejected",
                str(res["errors"])[:160])

        # 2. Stale dependency: mutate staged published scheduler source.
        stage = copy_stage_negative(base, "stale_dependency")
        with (stage / "scheduler.blood").open("a", encoding="utf-8") as fh:
            fh.write("\n// stale dependency\n")
        res = cl.audit_stage(ROOT, LANE, stage)
        rejected = any(e.startswith("stale_dependency") for e in res["errors"])
        lines.append(
            f"{'PASS' if rejected else 'FAIL'} stale_dependency_rejected "
            f"errors={[e for e in res['errors'] if e.startswith('stale_dependency')]}"
        )
        require(rejected, "negative_control_stale_dependency_rejected", str(res["errors"])[:160])

        # 3. Accidental staged source drift: mutate staged waitset source.
        stage = copy_stage_negative(base, "source_drift_staged")
        with (stage / "waitset.blood").open("a", encoding="utf-8") as fh:
            fh.write("\n// accidental drift\n")
        res = cl.audit_stage(ROOT, LANE, stage)
        rejected = any(e.startswith(("source_drift", "stage_source")) for e in res["errors"])
        lines.append(
            f"{'PASS' if rejected else 'FAIL'} staged_source_drift_rejected "
            f"errors={[e for e in res['errors'] if e.startswith(('source_drift', 'stage_source'))]}"
        )
        require(rejected, "negative_control_staged_source_drift_rejected", str(res["errors"])[:160])

        # 4. Accidental reviewed lane source drift: mutate lane copy only.
        lane_copy = base / "lane_copy"
        lane_copy.mkdir()
        for name in cl.REVIEWED_LANE_SOURCES:
            shutil.copyfile(LANE / name, lane_copy / name)
        with (lane_copy / "waitset.blood").open("a", encoding="utf-8") as fh:
            fh.write("\n// accidental reviewed source drift\n")
        errs = cl.audit_lane(lane_copy)
        rejected = any(e.startswith("reviewed_identity") for e in errs)
        lines.append(
            f"{'PASS' if rejected else 'FAIL'} reviewed_source_drift_rejected "
            f"errors={[e for e in errs if e.startswith('reviewed_identity')]}"
        )
        require(rejected, "negative_control_reviewed_source_drift_rejected", str(errs)[:160])

        # 5. Stale dependency metadata: extra guest shim declared in stage.json.
        stage = copy_stage_negative(base, "stale_dependency_metadata")
        info_path = stage / "stage.json"
        info = json.loads(info_path.read_text(encoding="utf-8"))
        info["read_only_sources"]["scheduler_guest.blood"] = (
            "boot/task-guest-v1/overlay/guest/source/guest/scheduler_guest.blood"
        )
        info_path.write_text(json.dumps(info, indent=2, sort_keys=True) + "\n",
                             encoding="utf-8")
        res = cl.audit_stage(ROOT, LANE, stage)
        rejected = any(e.startswith("stage_json_dependency_set") for e in res["errors"])
        lines.append(
            f"{'PASS' if rejected else 'FAIL'} stale_dependency_metadata_rejected "
            f"errors={[e for e in res['errors'] if e.startswith('stage_json_dependency_set')]}"
        )
        require(rejected, "negative_control_stale_dependency_metadata_rejected",
                str(res["errors"])[:160])

        # 6. Direct multi-failure `try` (earliest gated check failure) rejected.
        stage = copy_stage_negative(base, "multi_failure_try")
        p = stage / "demo.blood"
        text = p.read_text(encoding="utf-8")
        p.write_text(text.replace("try {\n        run()?\n        0u8\n    } catch {",
                                  "match (try run()) {\n        .Ok(_) => 0u8,\n        .Err(_) => 1u8,\n    }\n    if false {", 1),
                     encoding="utf-8")
        res = cl.audit_stage(ROOT, LANE, stage)
        rejected = any(e.startswith("multi_failure_direct_try") for e in res["errors"])
        lines.append(
            f"{'PASS' if rejected else 'FAIL'} multi_failure_direct_try_rejected "
            f"errors={[e for e in res['errors'] if e.startswith('multi_failure_direct_try')]}"
        )
        require(rejected, "negative_control_multi_failure_direct_try_rejected",
                str(res["errors"])[:160])
    return lines


def gated_evidence_check() -> tuple[dict, list[str]]:
    """Verify sanitized independently reproduced evidence is bound to stage bytes."""
    errors: list[str] = []
    ev = LANE / "evidence" / "gated" / "repro2"
    for step in ("check", "lint", "test-list", "test-vm", "build", "demo-run", "status"):
        step_errors = cg.check_step(ev, step)
        if step_errors:
            errors.extend(f"gated_repro2_{step}: {e}" for e in step_errors)
    run_text = (ev / "run.txt").read_text(encoding="utf-8")
    stage_manifest_sha = sha(LANE / "stage" / "MANIFEST.sha256")
    if f"stage_manifest_sha256={stage_manifest_sha}" not in run_text:
        errors.append("gated_repro2_run_manifest_binding")
    if "vm_tests=separate-from-standalone-demo" not in run_text:
        errors.append("gated_repro2_vm_demo_distinction")

    pkg_hashes: dict[str, str] = {}
    for line in (ev / "pkg-sha256.txt").read_text(encoding="utf-8").splitlines():
        match = re.match(r"^([0-9a-f]{64})  ([A-Za-z0-9_.-]+)$", line)
        if not match:
            errors.append("gated_repro2_pkg_line_unparsed")
            continue
        pkg_hashes[match.group(2)] = match.group(1)
    expected_pkg = {
        name: digest for name, digest in cl.REVIEWED_LANE_SOURCES.items()
        if name.endswith(".blood")
    }
    for name, rel in cl.STAGE_DEPENDENCIES.items():
        expected_pkg[name] = cl.PUBLISHED_INPUTS[rel]
    if pkg_hashes != expected_pkg:
        errors.append("gated_repro2_pkg_hashes_differ_from_stage_sources")

    binary = (ev / "binary.txt").read_text(encoding="utf-8")
    if not re.search(rf"(?m)^{BINARY_SHA256}  \S+$", binary):
        errors.append("gated_repro2_binary_sha256_binding")
    if "There is no dynamic section" not in binary:
        errors.append("gated_repro2_binary_dynamic_section")
    for line in binary.splitlines():
        parts = line.split()
        if parts and parts[0] == "LOAD":
            if len(parts) < 8 or "W" in parts[-2]:
                errors.append("gated_repro2_binary_writable_load")

    repro1 = LANE / "evidence" / "gated" / "repro1"
    status = (repro1 / "status.txt").read_text(encoding="utf-8")
    if "earliest_failure_step=test-list-criteria" not in status:
        errors.append("checker_order_repro1_failure_not_preserved")
    gate = (LANE / "evidence" / "gate-repro1.log").read_text(encoding="utf-8")
    if "test-list names differ: count=13 missing=[] extra=[]" not in gate:
        errors.append("checker_order_repro1_log_not_preserved")
    repro1_names = re.findall(
        r"^waitset\.tests\.(.+) \(depth 0, Direct\) native$",
        (repro1 / "test-list.log").read_text(encoding="utf-8"),
        re.MULTILINE,
    )
    if sorted(repro1_names) != sorted(cl.EXPECTED_TEST_NAMES) or len(set(repro1_names)) != 13:
        errors.append("checker_order_repro1_test_identities")

    earliest = LANE / "evidence" / "earliest_gated_failures"
    for run, step in ((1, "check"), (2, "lint"), (3, "check"),
                      (4, "build"), (5, "build")):
        rstatus = (earliest / f"run{run}" / "status.txt").read_text(encoding="utf-8")
        if f"earliest_failure_step={step}" not in rstatus:
            errors.append(f"earliest_runtime_run{run}_step")
    if "status=PASS" not in (earliest / "run6" / "status.txt").read_text(encoding="utf-8"):
        errors.append("earliest_runtime_run6_pass")
    for rel, token in (
        ("run1/check.log", "type_mismatch"),
        ("run2/lint.log", "silent_catch"),
        ("run3/check.log", "unhandled_failure"),
        ("run4/build.log", "main signature"),
        ("run5/build.log", "Eq_for_u64"),
    ):
        if token not in (earliest / rel).read_text(encoding="utf-8"):
            errors.append(f"earliest_runtime_token_{rel}")

    pre = LANE / "evidence" / "pre_correction"
    for name, expected in cl.FROZEN_READY_LANE_SOURCES.items():
        path = pre / name
        if not path.is_file() or sha(path) != expected:
            errors.append(f"pre_correction_frozen_ready_identity_{name}")

    hashes: dict[str, str] = {}
    for sub in ("gated", "earliest_gated_failures", "pre_correction"):
        for path in sorted((EVIDENCE / sub).rglob("*")):
            if path.is_file() and not path.is_symlink():
                hashes[str(path.relative_to(LANE))] = sha(path)
    binding = {
        "status": "PASS" if not errors else "FAIL",
        "errors": errors,
        "repro2_binary_sha256": BINARY_SHA256,
        "repro2_stage_manifest_sha256": stage_manifest_sha,
        "repro2_pkg_sha256": pkg_hashes,
        "evidence_sha256": hashes,
    }
    return binding, errors


def privacy_check() -> list[str]:
    errors: list[str] = []
    for path in sorted(LANE.rglob("*")):
        rel = str(path.relative_to(LANE))
        if path.is_symlink():
            errors.append(f"symlink:{rel}")
            continue
        if path.is_dir() and path.name == "__pycache__":
            errors.append(f"pycache:{rel}")
            continue
        if path.is_file():
            if path.suffix in {".pyc", ".pyo", ".o", ".so", ".a", ".elf"}:
                errors.append(f"generated_file:{rel}")
            text = path.read_text(encoding="utf-8", errors="replace")
            if HOME_PATH_RE.search(text):
                errors.append(f"host_home_path:{rel}")
            if PRIVATE_KEY_RE.search(text):
                errors.append(f"private_key_marker:{rel}")
    return errors


def portability_check(env: dict[str, str]) -> list[str]:
    lines: list[str] = []
    with tempfile.TemporaryDirectory(prefix=".tmp-port-", dir=LANE) as td:
        cleanroot = Path(td) / "cleanroot"
        clane = cleanroot / LANE.relative_to(ROOT)
        clane.mkdir(parents=True)
        for rel in cl.PUBLISHED_INPUTS:
            src = ROOT / rel
            dst = cleanroot / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dst)
        for name in cl.REVIEWED_LANE_SOURCES:
            shutil.copyfile(LANE / name, clane / name)
        shutil.copyfile(LANE / "pins.json", clane / "pins.json")
        for doc in ("README.md", "INVARIANTS.md", "STATUS.md", "HANDOFF.md"):
            if (LANE / doc).is_file():
                shutil.copyfile(LANE / doc, clane / doc)
        for sub in ("stage", "scripts", "tests"):
            shutil.copytree(LANE / sub, clane / sub,
                            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        (clane / "evidence").mkdir()
        for evdir in ("pre_correction", "earliest_gated_failures", "gated"):
            if (LANE / "evidence" / evdir).is_dir():
                shutil.copytree(LANE / "evidence" / evdir,
                                clane / "evidence" / evdir)
        cmds = [
            [sys.executable, "-B", str(clane / "scripts/make_pins.py"), "--check"],
            [sys.executable, "-B", str(clane / "scripts/stage.py"), "--verify-only"],
            [sys.executable, "-B", str(clane / "scripts/check_stage.py"),
             "--root", str(cleanroot), "--lane", str(clane)],
            [sys.executable, "-B", str(clane / "scripts/source_traces.py")],
            [sys.executable, "-B", str(clane / "scripts/historical_failures.py")],
            [sys.executable, "-B", str(clane / "scripts/oracle.py"),
             "--out", str(clane / "evidence/oracle.json")],
            [sys.executable, "-B", str(clane / "scripts/regressions.py"),
             "--model", "corrected", "--out", str(clane / "evidence/regressions_corrected.txt")],
            [sys.executable, "-B", "-m", "unittest", "discover", "-s", str(clane / "tests"), "-v"],
        ]
        for cmd in cmds:
            p = run(cmd, cleanroot, env)
            ok = p.returncode == 0
            label = Path(cmd[2]).name if len(cmd) > 2 else Path(cmd[1]).name
            lines.append(f"{'PASS' if ok else 'FAIL'} clean_copy {label} rc={p.returncode}")
            require(ok, f"portable_clean_copy_{label}", p.stdout.strip()[-200:])
    return lines


def main() -> int:
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env.update({"PYTHONDONTWRITEBYTECODE": "1", "PYTHONHASHSEED": "0"})
    env.pop("BLOOD_CACHE_DIR", None)
    env.pop("BLOOD_PKG_CACHE", None)

    # 1. Pins, clean stage, reviewed identity and exact invariants.
    p = run([sys.executable, "-B", str(HERE / "make_pins.py"), "--check"], ROOT, env)
    require(p.returncode == 0, "pins_check", p.stdout.strip()[:200])
    p = run([sys.executable, "-B", str(HERE / "stage.py"), "--verify-only"], ROOT, env)
    require(p.returncode == 0, "stage_verify", p.stdout.strip()[:200])
    lane_errors = cl.audit_lane(LANE)
    require(not lane_errors, "reviewed_source_identity", str(lane_errors)[:240])
    audit = cl.audit_stage(ROOT, LANE)
    require(not audit["errors"], "clean_stage_invariants", str(audit["errors"])[:240])
    p = run([sys.executable, "-B", str(HERE / "check_stage.py")], ROOT, env)
    require(p.returncode == 0, "check_stage_cli", p.stdout.strip()[:200])
    for name in cl.REVIEWED_LANE_SOURCES:
        staged = LANE / "stage" / name
        require(staged.is_file() and not staged.is_symlink()
                and staged.read_bytes() == (LANE / name).read_bytes(),
                f"stage_matches_{name}")
    for name in cl.STAGE_DEPENDENCIES:
        staged = LANE / "stage" / name
        require(staged.is_file() and not staged.is_symlink()
                and staged.read_bytes() == (ROOT / cl.STAGE_DEPENDENCIES[name]).read_bytes(),
                f"stage_dependency_matches_{name}")

    # 2. Source-linked traces over published scheduler/IPC model transitions.
    p = run([sys.executable, "-B", str(HERE / "source_traces.py")], ROOT, env)
    require(p.returncode == 0, "source_traces", p.stdout.strip()[:200])
    trace_summary = json.loads((EVIDENCE / "source_traces.json").read_text(encoding="utf-8"))
    require(trace_summary.get("status") == "PASS", "trace_summary_status")
    require(len(trace_summary.get("traces", [])) == 4, "trace_count",
            str(len(trace_summary.get("traces", []))))
    trace_names = [e["name"] for e in trace_summary.get("traces", [])]
    require(set(trace_names) == {
        "failed_notify_wrong_owner_slot_reuse",
        "failed_cancel_wrong_owner_exhaustion_reclaim",
        "closed_endpoint_cancelled_token_slot_reuse",
        "terminal_scheduler_order_exhaustion",
    }, "trace_scenarios", str(trace_names))
    for entry in trace_summary.get("traces", []):
        tp = LANE / entry["file"]
        require(tp.is_file() and sha(tp) == entry["sha256"],
                "trace_hash_" + entry["name"])
        data = json.loads(tp.read_text(encoding="utf-8"))
        require(data["status"] == "PASS" and data["step_count"] == entry["step_count"],
                "trace_pass_" + entry["name"])
        require(all(step["invariants"].get("token_conservation", True)
                    for step in data["steps"]),
                "trace_conservation_" + entry["name"])
        require(any(step.get("source_links") for step in data["steps"]),
                "trace_links_" + entry["name"])
    terminal = json.loads((EVIDENCE / "traces" / "terminal_scheduler_order_exhaustion.json")
                          .read_text(encoding="utf-8"))
    terminal_causes = [
        step.get("invariants", {}).get("terminal_no_leak", {}).get("cause", "")
        for step in terminal["steps"]
    ]
    require(any("terminal" in c and "no public scheduler API" in c for c in terminal_causes),
            "terminal_exhaustion_classified")
    recover_notify = json.loads((EVIDENCE / "traces" / "failed_notify_wrong_owner_slot_reuse.json")
                                .read_text(encoding="utf-8"))
    require(any(s.get("invariants", {}).get("failed_notify")
                for s in recover_notify["steps"]),
            "recoverable_wrong_owner_classified")

    # 3. First-failure preservation on baseline/review-patch vs corrected.
    p = run([sys.executable, "-B", str(HERE / "historical_failures.py")], ROOT, env)
    require(p.returncode == 0, "historical_failures", p.stdout.strip()[-200:])
    hist = (EVIDENCE / "earliest_failures.txt").read_text(encoding="utf-8")
    require(hist.count("FAIL ") == 6, "earliest_six_failures", str(hist.count("FAIL ")))
    require("leaked waitset tokens after failed notify" in hist,
            "earliest_baseline_notify_token_leak")
    require("failed notify dropped blocked obligation: state=Idle" in hist,
            "earliest_review_notify_dropped_obligation")
    require("model: corrected" in hist
            and "PASS failed_notify_wrong_owner_slot_reuse" in hist
            and "PASS terminal_scheduler_order_exhaustion" in hist,
            "corrected_new_scenarios_pass")
    corrected_lines = hist.split("model: corrected", 1)[-1].splitlines()
    require(sum(line.startswith("PASS ") for line in corrected_lines) == 3
            and "result: PASS preserved_failures=6" in hist,
            "corrected_three_pass")

    # 4. Preserved fix-lane minimal regressions (synthetic next_order reset is
    # documented separately from real terminal scheduler exhaustion).
    reg_results = {}
    for model, expect_rc, expect_fail, names in [
        ("baseline", 1, 5, {
            "stale_notify_after_external_wake_key_reuse",
            "failed_notify_wake_no_leak_retains_wake",
            "failed_cancel_wake_no_leak_retains_wake",
            "duplicate_wait_key_rejected_at_arm",
            "armed_reinit_busy_no_token_leak",
        }),
        ("review-patch", 1, 2, {
            "failed_notify_wake_no_leak_retains_wake",
            "failed_cancel_wake_no_leak_retains_wake",
        }),
        ("corrected", 0, 0, set()),
    ]:
        out = EVIDENCE / f"regressions_{model}.txt"
        p = run([sys.executable, "-B", str(HERE / "regressions.py"),
                 "--model", model, "--out", str(out)], ROOT, env)
        require(p.returncode == expect_rc, f"regressions_{model}_exit", str(p.returncode))
        text = out.read_text(encoding="utf-8")
        failed = set(re.findall(r"^FAIL (\S+):", text, re.MULTILINE))
        require(len(failed) == expect_fail and failed == names,
                f"regressions_{model}_failures", str(sorted(failed)))
        reg_results[model] = {"failures": sorted(failed), "exit": p.returncode}

    # 5. Preserved original oracle logic (7 scenarios + bounded 85-sequence sweep).
    oracle_out = EVIDENCE / "oracle.json"
    p = run([sys.executable, "-B", str(HERE / "oracle.py"), "--out", str(oracle_out)], ROOT, env)
    require(p.returncode == 0, "oracle_check", p.stdout.strip()[:200])
    odata = json.loads(oracle_out.read_text(encoding="utf-8"))
    require(odata.get("status") == "PASS", "oracle_status")
    require(odata.get("adapter_source", {}).get("sha256") == cl.REVIEWED_LANE_SOURCES["waitset.blood"],
            "oracle_sees_reviewed_source")
    require(odata.get("scenario_total", {}).get("count") == 7, "oracle_seven_scenarios")
    explore = odata.get("bounded_exploration", {})
    require(explore.get("sequences") == 85 and explore.get("max_length") == 3,
            "oracle_bounded_sweep", f"seq={explore.get('sequences')} len={explore.get('max_length')}")
    require(set(odata.get("published_inputs", {})) == set(cl.PUBLISHED_INPUTS),
            "oracle_exact_published_inputs", str(sorted(odata.get("published_inputs", {}))))

    # 5b. Independently reproduced gated evidence is sanitized and bound to
    # exact stage/source/test identities; earliest failures are preserved.
    gated_binding, gated_errors = gated_evidence_check()
    require(not gated_errors, "gated_evidence_binding", str(gated_errors)[:240])

    # 6. Negative controls on clean stage.
    neg_lines = negative_controls(env)
    write_lane(EVIDENCE / "negative_controls.txt", "\n".join(neg_lines) + "\n")

    # 7. Portability: clean root containing only explicit published inputs +
    # this lane copy.
    port_lines = portability_check(env)
    write_lane(EVIDENCE / "portability.txt", "\n".join(port_lines) + "\n")
    for line in port_lines:
        require(line.startswith("PASS "), "portability_" + line.split()[1], line[:160])

    # 8. Local unit tests (include vendored review interleaving suite).
    p = run([sys.executable, "-B", "-m", "unittest", "discover", "-s", str(TESTS), "-v"],
            ROOT, env)
    require(p.returncode == 0, "unit_tests", p.stdout.strip()[-240:])
    write_lane(EVIDENCE / "unit_tests.txt", p.stdout)
    require("Ran " in p.stdout and p.stdout.rstrip().endswith("OK"), "unit_tests_ok")

    # 9. No generated clutter, leftover temporary directories, or private
    # host/home paths in the public package.
    clutter = []
    for path in LANE.rglob("*"):
        if path.is_symlink():
            clutter.append("symlink:" + str(path.relative_to(LANE)))
        if path.is_dir() and path.name == "__pycache__":
            clutter.append(str(path.relative_to(LANE)))
        if path.is_dir() and path.name.startswith(".tmp-"):
            clutter.append("tmp:" + str(path.relative_to(LANE)))
        if path.is_file() and path.suffix in {".o", ".so", ".a", ".elf", ".pyc"}:
            clutter.append(str(path.relative_to(LANE)))
    require(not clutter, "no_generated_clutter_or_temp", ",".join(clutter))
    privacy_errors = privacy_check()
    require(not privacy_errors, "privacy_scan", ",".join(privacy_errors)[:240])

    classification = {
        "recoverable": {
            "error": "WrongOwner",
            "scenarios": [
                "failed_notify_wrong_owner_slot_reuse",
                "failed_cancel_wrong_owner_exhaustion_reclaim",
            ],
            "invariant": "failed notify/cancel releases realm tokens, keeps waitset Blocked "
                         "and owner wake obligation, retry notify/cancel wakes owner, and "
                         "reused waiter slots/generations are preserved",
            "cause": "Scheduler.wake_one returns a competing older waiter on the shared key "
                     "or public WrongOwner guard; owner remains Blocked on the key, so the "
                     "wake obligation is recoverable once the competitor is gone",
        },
        "terminal": {
            "error": "SchedulerError.CounterOverflow",
            "scenarios": ["terminal_scheduler_order_exhaustion"],
            "invariant": "waitset conserves tokens (0 live, 0 realm waiters), keeps Blocked "
                         "and the wake obligation truthfully, but retry notify/cancel cannot "
                         "wake the owner",
            "cause": "Scheduler order counter is at U64_MAX; order_can_advance can never "
                     "become true again through public scheduler APIs. No waitset-only "
                     "source repair exists; the frozen fix regression's next_order restore "
                     "is a synthetic non-public fixture, not terminal recovery",
        },
        "synthetic_fixture_note": "scripts/regressions.py restores scheduler.next_order in "
                                  "two recoverable-wake regression fixtures only; real "
                                  "terminal CounterOverflow is classified separately above "
                                  "and gates never reset private scheduler state",
    }
    invariants = {
        "schema": 1,
        "type": "verification_ipc_waitset_invariants",
        "reviewed_identity": cl.REVIEWED_LANE_SOURCES,
        "published_inputs": cl.PUBLISHED_INPUTS,
        "exact_dependencies": cl.STAGE_DEPENDENCIES,
        "stage_files": sorted(list(cl.STAGE_DEPENDENCIES) + list(cl.REVIEWED_LANE_SOURCES)
                              + ["MANIFEST.sha256", "stage.json"]),
        "test_discovery": {
            "file": "waitset_tests.blood",
            "count": len(cl.EXPECTED_TEST_NAMES),
            "names": cl.EXPECTED_TEST_NAMES,
            "core_test_declarations": 0,
        },
        "wake_obligation_checks": [
            {"name": name, "pass": ok, "detail": detail}
            for name, ok, detail in audit["checks"]
        ],
        "failure_classification": classification,
        "negative_controls": neg_lines,
        "checker_order_regression": {
            "first_failure": "evidence/gated/repro1/status.txt earliest_failure_step=test-list-criteria",
            "cause": "lane-local check_gated.py compared sorted blood test --list output to declaration order",
            "fix": "exact identity-set comparison with uniqueness; sorted and declaration order accepted, missing/extra/duplicate rejected",
            "tests": "tests/test_ready.py::test_checker_order_regression",
        },
    }
    write_lane(EVIDENCE / "invariants.json", json.dumps(invariants, indent=2, sort_keys=True) + "\n")

    lane_sources = {}
    for rel in [
        "waitset.blood", "waitset_tests.blood", "demo.blood", "package.blood",
        "blood-lint.json",
        "scripts/candidate_lib.py", "scripts/check_stage.py", "scripts/make_pins.py",
        "scripts/stage.py", "scripts/verify_ready.py", "scripts/source_traces.py",
        "scripts/oracle.py", "scripts/waitset_models.py", "scripts/fix_models.py",
        "scripts/regressions.py", "scripts/historical_failures.py",
        "scripts/run_gated.sh", "scripts/check_gated.py",
        "tests/test_ready.py", "tests/test_interleavings.py",
        "README.md", "INVARIANTS.md", "STATUS.md", "HANDOFF.md",
        "evidence/README.md",
    ]:
        path = LANE / rel
        if path.is_file():
            lane_sources[rel] = sha(path)
    result = {
        "schema": 1,
        "type": "verification_ipc_waitset_lightweight_evidence",
        "status": "PASS" if not FAILURES else "FAIL",
        "scope": "verification/ipc/waitset independently reproduced host-static "
                 "publication verification: clean stage, source-linked traces, preserved "
                 "failures/regressions, oracle, negative controls, clean-copy portability, "
                 "gated evidence binding and privacy; no Blood execution in this pass",
        "consolidation": {
            "reviewed_source_lane": "team-waitset-fix",
            "native_regressions_lane": "team-waitset-retry-review",
            "reproduction_lane": "team-waitset-reproduction",
            "reviewed_source_sha256": cl.REVIEWED_LANE_SOURCES["waitset.blood"],
            "native_regressions_sha256": cl.REVIEWED_LANE_SOURCES["waitset_tests.blood"],
            "native_test_count": len(cl.EXPECTED_TEST_NAMES),
        },
        "lane_sources": lane_sources,
        "stage": {
            "waitset_sha256": sha(LANE / "stage" / "waitset.blood"),
            "tests_sha256": sha(LANE / "stage" / "waitset_tests.blood"),
            "manifest_sha256": sha(LANE / "stage" / "MANIFEST.sha256"),
        },
        "checks": CHECKS,
        "traces": trace_summary["traces"],
        "regressions": reg_results,
        "oracle": {
            "scenarios": odata["scenario_total"],
            "bounded_sequences": explore.get("sequences"),
            "bounded_max_length": explore.get("max_length"),
        },
        "failure_classification": classification,
        "negative_controls": neg_lines,
        "portability": port_lines,
        "gated_evidence_binding": gated_binding,
        "non_claims": [
            "no Blood compiler/check/lint/VM test/native build run in this publication pass; "
            "gated logs are preserved from the independently reproduced warm-only repro2 slot",
            "source-linked traces and vendored models are host-static lightweight evidence; "
            "native Blood regressions are independently reproduced in repro2",
            "warm host VM/native/standalone direct-x64 demo evidence only; no QEMU, booted-OS, "
            "kernel enforcement, real concurrency/locking, hardware, security, performance, "
            "or release claim",
            "frozen validated inputs and published scheduler/IPC remain read-only; no sibling "
            "scratch lane is read at runtime",
        ],
    }
    write_lane(EVIDENCE / "ready.json", json.dumps(result, indent=2, sort_keys=True) + "\n")
    tail = "\n".join(line.rstrip() for line in [
        f"verification/ipc/waitset lightweight verification: {result['status']}",
        *CHECKS,
        "",
        f"checks: {sum(c.startswith('PASS') for c in CHECKS)} PASS / "
        f"{sum(c.startswith('FAIL') for c in CHECKS)} FAIL",
        "",
    ])
    write_lane(EVIDENCE / "lightweight.txt", tail)
    print(tail, end="")
    if FAILURES:
        for failure in FAILURES:
            print(f"FAILURE: {failure}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
