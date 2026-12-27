#!/usr/bin/env python3
"""Negative controls for the public components/pipe static/privacy gates.

Each control copies the candidate into a bounded checkout .bloodos scratch
directory, injects one defect, runs `static_check.py --portable` or
`privacy_check.py`, and requires a non-zero exit with the expected diagnostic.
No external scratch, compiler, or Git write is used.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
LANE = HERE.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import public_paths as pp  # noqa: E402

ROOT = pp.find_checkout_root(HERE)
EVIDENCE = LANE / "evidence"

COPY_FILES = [
    "pipe.blood", "pipe_tests.blood", "demo.blood", "package.blood",
    "blood-lint.json", "pins.json", "README.md", "INVARIANTS.md",
    "REFERENCES.md", "PROVENANCE.md", "STATUS.md", "HANDOFF.md", "AGENTS.md",
    "test.sh", "UNREACHABLE.md",
]
COPY_DIRS = ["scripts", "tests", "stage", "fixture", "references", "provenance", "evidence"]


def copy_lane(dst: Path):
    for name in COPY_FILES:
        shutil.copy2(LANE / name, dst / name)
    for name in COPY_DIRS:
        shutil.copytree(LANE / name, dst / name)


def run_static(lane: Path, tmp: Path):
    env = dict(os.environ)
    env.update({
        "PYTHONDONTWRITEBYTECODE": "1",
        "TMPDIR": str(tmp),
        "TMP": str(tmp),
        "TEMP": str(tmp),
        "XDG_CACHE_HOME": str(tmp),
    })
    return subprocess.run(
        [sys.executable, "-B", "scripts/static_check.py", "--portable"],
        cwd=str(lane), env=env, text=True,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )


def control_missing_native_test(lane: Path):
    p = lane / "pipe_tests.blood"
    text = p.read_text(encoding="utf-8")
    marker = 'test "pipe preserves FIFO byte stream across partial reads and zero-length operations" {'
    start = text.index(marker)
    end = text.index('\ntest "', start + len(marker))
    p.write_text(text[:start] + text[end + 1:], encoding="utf-8")


def control_stale_pin(lane: Path):
    p = lane / "pins.json"
    text = p.read_text(encoding="utf-8")
    old = '"pipe.blood": "'
    idx = text.index(old)
    hash_start = idx + len(old)
    text = text[:hash_start] + "0" * 64 + text[hash_start + 64:]
    p.write_text(text, encoding="utf-8")


def control_stage_drift(lane: Path):
    p = lane / "stage" / "pipe.blood"
    p.write_text(p.read_text(encoding="utf-8") + "\n// drift\n", encoding="utf-8")


def control_forbidden_std(lane: Path):
    p = lane / "pipe.blood"
    p.write_text(
        p.read_text(encoding="utf-8") + "\npriv fn forbidden_std_probe() -> u64 { std.probe() }\n",
        encoding="utf-8",
    )


def control_missing_broken_pipe(lane: Path):
    p = lane / "pipe.blood"
    text = p.read_text(encoding="utf-8")
    p.write_text(text.replace("BrokenPipe", "Broken"), encoding="utf-8")


def control_ambient_authority(lane: Path):
    p = lane / "pipe.blood"
    text = p.read_text(encoding="utf-8")
    old = "let _ = require_handle(p, actor, handle, ipc.Right.Send)?"
    if old not in text:
        raise SystemExit("ambient authority control token missing")
    p.write_text(text.replace(old, "let _ = 0u64", 1), encoding="utf-8")


def control_package_caps(lane: Path):
    p = lane / "package.blood"
    text = p.read_text(encoding="utf-8")
    p.write_text(text.replace("caps: []", 'caps: ["std"]'), encoding="utf-8")


def control_lint_allowance(lane: Path):
    p = lane / "blood-lint.json"
    p.write_text('{\n  "allow": []\n}\n', encoding="utf-8")


def control_close_lineage_guard(lane: Path):
    p = lane / "pipe.blood"
    text = p.read_text(encoding="utf-8")
    old = "p.handles[ti].closed = true"
    if old not in text:
        raise SystemExit("close lineage guard control token missing")
    p.write_text(text.replace(old, "p.handles[ti].closed = false", 1), encoding="utf-8")


def control_tombstone_reclaim_guard(lane: Path):
    p = lane / "pipe.blood"
    text = p.read_text(encoding="utf-8")
    old = "if !p.handles[i].closed || !handle_referenced_by_live(p, i) {"
    if old not in text:
        raise SystemExit("tombstone reclaim guard control token missing")
    p.write_text(text.replace(old, "if true {", 1), encoding="utf-8")


def control_test_private_backdoor(lane: Path):
    p = lane / "pipe_tests.blood"
    text = p.read_text(encoding="utf-8")
    marker = 'test "feasible generation boundaries stay monotonic and fail stale" {'
    if marker not in text:
        raise SystemExit("private backdoor control marker missing")
    p.write_text(text.replace(marker, marker + "\n    let _ = p.handles[0]", 1),
                 encoding="utf-8")


def control_package_source_drift(lane: Path):
    p = lane / "package.blood"
    p.write_text(p.read_text(encoding="utf-8") + "\n// package source drift\n",
                 encoding="utf-8")


def control_provenance_manifest_drift(lane: Path):
    p = lane / "provenance" / "manifests" / "RUNTIME.sha256"
    p.write_text(p.read_text(encoding="utf-8") + "\n# drift\n", encoding="utf-8")


def control_fixture_drift(lane: Path):
    p = lane / "fixture" / "expected-intended.json"
    p.write_text(p.read_text(encoding="utf-8") + "\n", encoding="utf-8")


def control_missing_read_mut(lane: Path):
    p = lane / "demo.blood"
    text = p.read_text(encoding="utf-8")
    old = "p.read(bob, read_b, mut out5)"
    if old not in text:
        raise SystemExit("missing read mut control token absent")
    p.write_text(text.replace(old, "p.read(bob, read_b, out5)", 1), encoding="utf-8")


def control_bare_option_none(lane: Path):
    p = lane / "pipe.blood"
    text = p.read_text(encoding="utf-8")
    old = "let next: Option<ipc.HandleId> = match find_any_handle(p, cur) {"
    if old not in text:
        raise SystemExit("bare option None control token absent")
    p.write_text(text.replace(
        old, "let next = match find_any_handle(p, cur) {", 1), encoding="utf-8")


def control_unused_private_helper(lane: Path):
    p = lane / "pipe.blood"
    p.write_text(
        p.read_text(encoding="utf-8")
        + "\npriv fn dead_compile_fix_probe() -> u64 { 1u64 }\n",
        encoding="utf-8",
    )


def control_missing_demo_root_close(lane: Path):
    p = lane / "demo.blood"
    text = p.read_text(encoding="utf-8")
    old = "    p.close(alice, root)?\n"
    if text.count(old) != 1:
        raise SystemExit("demo root close control token absent")
    p.write_text(text.replace(old, "", 1), encoding="utf-8")


def control_root_used_after_close(lane: Path):
    p = lane / "demo.blood"
    text = p.read_text(encoding="utf-8")
    old = "    p.close(alice, root)?\n"
    if text.count(old) != 1:
        raise SystemExit("demo root close control token absent")
    p.write_text(
        text.replace(old, old + "    let _ = p.write(alice, root, b\"x\")?\n", 1),
        encoding="utf-8",
    )


CONTROLS = [
    ("missing_native_test", control_missing_native_test, "test discovery mismatch"),
    ("stale_pin", control_stale_pin, "pins lane hash mismatch"),
    ("stage_drift", control_stage_drift, "stage lane source mismatch"),
    ("forbidden_std", control_forbidden_std, "forbidden std service reference"),
    ("missing_broken_pipe", control_missing_broken_pipe, "BrokenPipe"),
    ("ambient_authority", control_ambient_authority, "require_handle("),
    ("package_caps", control_package_caps, "package.blood missing caps: []"),
    ("lint_allowance", control_lint_allowance, "blood-lint.json allow set mismatch"),
    ("close_lineage_guard", control_close_lineage_guard, "closed = true"),
    ("tombstone_reclaim_guard", control_tombstone_reclaim_guard, "handle_referenced_by_live("),
    ("test_private_backdoor", control_test_private_backdoor, "test private-state backdoor forbidden"),
    ("package_source_drift", control_package_source_drift, "pins lane hash mismatch: package.blood"),
    ("provenance_manifest_drift", control_provenance_manifest_drift, "provenance manifest hash mismatch"),
    ("fixture_drift", control_fixture_drift, "fixture hash mismatch"),
    ("missing_read_mut", control_missing_read_mut, "missing call-site mut"),
    ("bare_option_none", control_bare_option_none, "Option<ipc.HandleId>"),
    ("unused_private_helper", control_unused_private_helper, "unused binding review failed"),
    ("missing_demo_root_close", control_missing_demo_root_close, "demo-contract:"),
    ("root_used_after_close", control_root_used_after_close, "demo-contract:"),
]


PRIVACY_CONTROLS = [
    ("privacy_host_path", "host-path:README.md"),
    ("privacy_internal_scratch_token", "internal-scratch-token:README.md"),
    ("privacy_symlink", "symlink:probe-link"),
    ("uid_scope_leak_generated_evidence",
     "uid-scope-leak:evidence/traces/fifo_byte_stream_and_partial_reads.json"),
    ("uid_scope_leak_provenance_doc",
     "uid-scope-leak:provenance/failed-evidence/README.md"),
]


def mutate_privacy(lane: Path, name: str):
    readme = lane / "README.md"
    if name == "privacy_host_path":
        readme.write_text(readme.read_text(encoding="utf-8") + "\n" + "/" + "home/" + "probeuser\n",
                          encoding="utf-8")
    elif name == "privacy_internal_scratch_token":
        readme.write_text(readme.read_text(encoding="utf-8") + "\n" + "." + "bloodos/work/" + "team-probe\n",
                          encoding="utf-8")
    elif name == "privacy_symlink":
        (lane / "probe-link").symlink_to("README.md")
    elif name == "uid_scope_leak_generated_evidence":
        p = lane / "evidence" / "traces" / "fifo_byte_stream_and_partial_reads.json"
        leak = "bloodos-heavy-" + "1000" + ".scope"
        p.write_text(p.read_text(encoding="utf-8") + "\n" + leak + "\n",
                     encoding="utf-8")
    elif name == "uid_scope_leak_provenance_doc":
        p = lane / "provenance" / "failed-evidence" / "README.md"
        leak = "bloodos-heavy-" + "1000" + ".scope"
        p.write_text(p.read_text(encoding="utf-8") + "\n" + leak + "\n",
                     encoding="utf-8")


REPRO_CONTROLS = [
    ("mixed_run_original_log_in_repro_slot", "repro heavy log hash mismatch"),
    ("mixed_run_repro_log_in_original_slot", "original heavy log hash mismatch"),
    ("mixed_run_vm_identities", "vm identities mismatch"),
    ("mixed_run_log_comparison", "log comparison mismatch"),
    ("mixed_runner_marker_in_log", "runner difference mixed"),
    ("binary_tamper_repro_elf_hash", "binary identity mismatch: repro ELF hash"),
    ("binary_tamper_original_elf_hash", "binary identity mismatch: original ELF hash"),
    ("binary_tamper_repro_ldd", "binary identity mismatch: repro missing 'ldd_exit=1'"),
    ("summary_tamper_vm_passed", "summary mismatch: repro VM summary"),
    ("summary_tamper_list_count", "summary mismatch: repro list summary"),
    ("summary_tamper_lint", "summary mismatch: repro lint findings"),
    ("tested_source_tamper", "tested source mismatch: pipe.blood"),
    ("contradictory_provenance_claim", "contradictory provenance claim"),
    ("uid_scope_leak_repro_result", "uid scope leak"),
]
ELF = "17df51990ce71e5b0309e196dbd1c14112dc35869492508463bae55322002a31"
ORIGINAL_REPRO_LOG_SOURCE = "d5ce2593612170f1e0dd95afdc20edcdf053f59dcf0648494c4a76bccf626498"


def mutate_repro(lane: Path, name: str):
    repro = lane / "evidence" / "independent-repro"
    warm = lane / "evidence" / "warm-only" / "heavy_run.txt"
    if name == "mixed_run_original_log_in_repro_slot":
        shutil.copy2(warm, repro / "heavy_run.txt")
    elif name == "mixed_run_repro_log_in_original_slot":
        shutil.copy2(repro / "heavy_run.txt", warm)
    elif name == "mixed_run_vm_identities":
        p = repro / "vm_identities.json"
        doc = json.loads(p.read_text(encoding="utf-8"))
        doc["runtime_qualified_sorted"] = doc["runtime_qualified_sorted"][:-1]
        p.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    elif name == "mixed_run_log_comparison":
        p = repro / "log_comparison.json"
        doc = json.loads(p.read_text(encoding="utf-8"))
        doc["hashes"]["repro_heavy_log"] = ORIGINAL_REPRO_LOG_SOURCE
        p.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    elif name == "mixed_runner_marker_in_log":
        p = repro / "heavy_run.txt"
        p.write_text(p.read_text(encoding="utf-8") + "\npipe/test: all checks passed\n",
                     encoding="utf-8")
    elif name == "binary_tamper_repro_elf_hash":
        p = repro / "heavy_run.txt"
        p.write_text(p.read_text(encoding="utf-8").replace(ELF, "0" * 64),
                     encoding="utf-8")
    elif name == "binary_tamper_original_elf_hash":
        p = warm
        p.write_text(p.read_text(encoding="utf-8").replace(ELF, "0" * 64),
                     encoding="utf-8")
    elif name == "binary_tamper_repro_ldd":
        p = repro / "heavy_run.txt"
        p.write_text(p.read_text(encoding="utf-8").replace("ldd_exit=1", "ldd_exit=0"),
                     encoding="utf-8")
    elif name == "summary_tamper_vm_passed":
        p = repro / "heavy_run.txt"
        p.write_text(p.read_text(encoding="utf-8").replace(
            "executed=16 passed=16", "executed=16 passed=15", 1), encoding="utf-8")
    elif name == "summary_tamper_list_count":
        p = repro / "heavy_run.txt"
        p.write_text(p.read_text(encoding="utf-8").replace(
            "ok listed=16 picked=16 executed=0", "ok listed=15 picked=15 executed=0", 1),
            encoding="utf-8")
    elif name == "summary_tamper_lint":
        p = repro / "heavy_run.txt"
        p.write_text(p.read_text(encoding="utf-8").replace(
            "ok: 0 lint findings", "ok: 1 lint findings", 1), encoding="utf-8")
    elif name == "tested_source_tamper":
        p = lane / "pipe.blood"
        p.write_text(p.read_text(encoding="utf-8") + "\n// drift\n", encoding="utf-8")
    elif name == "contradictory_provenance_claim":
        p = lane / "provenance" / "failed-evidence" / "README.md"
        phrase = "no independent " + "reproduction claim"
        p.write_text(p.read_text(encoding="utf-8") + "\n" + phrase + "\n",
                     encoding="utf-8")
    elif name == "uid_scope_leak_repro_result":
        p = repro / "repro_result.json"
        leak = "bloodos-heavy-" + "1000" + ".scope"
        p.write_text(p.read_text(encoding="utf-8").replace(
            "bloodos-heavy-<uid>.scope", leak, 1), encoding="utf-8")
    else:
        raise SystemExit(f"unknown repro control: {name}")


def main() -> int:
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    lines = []
    log = []
    failures = 0
    with pp.temp_scratch(LANE, ROOT, ".tmp-neg-") as scratch_root:
        for name, mutate, expected in CONTROLS:
            root = scratch_root / name
            lane = root / "lane"
            lane.mkdir(parents=True)
            tmp = root / "tmp"
            tmp.mkdir()
            copy_lane(lane)
            mutate(lane)
            res = run_static(lane, tmp)
            ok = res.returncode != 0 and expected in res.stdout
            if not ok:
                failures += 1
            lines.append(f"{'PASS' if ok else 'FAIL'} {name} rc={res.returncode} expected={expected!r}")
            log.append(f"== {name} rc={res.returncode} ==\n{res.stdout.rstrip()}\n")
        for name, expected in PRIVACY_CONTROLS:
            root = scratch_root / name
            lane = root / "lane"
            lane.mkdir(parents=True)
            tmp = root / "tmp"
            tmp.mkdir()
            copy_lane(lane)
            mutate_privacy(lane, name)
            env = pp.base_env(tmp)
            res = subprocess.run(
                [sys.executable, "-B", "scripts/privacy_check.py", "--lane", str(lane)],
                cwd=str(lane), env=env, text=True,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            ok = res.returncode != 0 and expected in res.stdout
            if not ok:
                failures += 1
            lines.append(f"{'PASS' if ok else 'FAIL'} {name} rc={res.returncode} expected={expected!r}")
            log.append(f"== {name} rc={res.returncode} ==\n{res.stdout.rstrip()}\n")
        for name, expected in REPRO_CONTROLS:
            root = scratch_root / name
            lane = root / "lane"
            lane.mkdir(parents=True)
            tmp = root / "tmp"
            tmp.mkdir()
            copy_lane(lane)
            mutate_repro(lane, name)
            env = pp.base_env(tmp)
            res = subprocess.run(
                [sys.executable, "-B", "scripts/repro_check.py", "--lane", str(lane)],
                cwd=str(lane), env=env, text=True,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            ok = res.returncode != 0 and expected in res.stdout
            if not ok:
                failures += 1
            lines.append(f"{'PASS' if ok else 'FAIL'} {name} rc={res.returncode} expected={expected!r}")
            log.append(f"== {name} rc={res.returncode} ==\n{res.stdout.rstrip()}\n")
    total = len(CONTROLS) + len(PRIVACY_CONTROLS) + len(REPRO_CONTROLS)
    lines.append(f"negative-controls: {'PASS' if failures == 0 else 'FAIL'} controls={total} failures={failures}")
    text = "\n".join(lines) + "\n"
    (EVIDENCE / "negative_controls.txt").write_text(text, encoding="utf-8")
    (EVIDENCE / "negative_controls_details.log").write_text("\n".join(log), encoding="utf-8")
    print(text, end="")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
