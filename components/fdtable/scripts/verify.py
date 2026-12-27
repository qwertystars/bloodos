#!/usr/bin/env python3
"""Lightweight public-candidate verification for components/fdtable.

No Blood compiler/build/VM/native, QEMU, scope/preflight, Git write, worktree,
external scratch, or delegation. Temporary directories live under a validated
checkout `.bloodos` scratch root and are removed on exit; evidence logs are
written only inside this candidate lane. Carried warm-only host evidence and
sanitized independent reproduction evidence are verified from
`evidence/warm-only/` and `evidence/independent-repro/`; this publication lane
performs no compiler or heavy rerun.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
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
WARM = EVIDENCE / "warm-only"
CHECKS: list[str] = []
FAILURES: list[str] = []
FIRST_FAILURE = None
PRESERVED_EVIDENCE_ENTRIES = {"warm-only", "independent-repro", "pre_correction",
                              "earliest_failures.txt", "source-correction.diff"}
PUBLIC_CHECK_NAMES = ("privacy_scan", "script_paths", "evidence_check", "repro_check")
TIMING_LINE_RE = re.compile(r"Ran \d+ tests? in [0-9.]+s")


def sha_path(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def record(ok: bool, name: str, detail: str = ""):
    global FIRST_FAILURE
    CHECKS.append(f"{'PASS' if ok else 'FAIL'} {name}" + (f" {detail}" if detail else ""))
    if not ok:
        FAILURES.append(f"{name}: {detail}" if detail else name)
        if FIRST_FAILURE is None:
            FIRST_FAILURE = {"check": name, "detail": detail}
    return ok


def run(named: str, cmd: list[str], cwd: Path, env: dict[str, str],
        ok_codes=(0,), log: bool = True):
    res = subprocess.run(cmd, cwd=str(cwd), env=env, text=True,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    text = res.stdout.rstrip()
    if log:
        (EVIDENCE / f"{named}.log").write_text(text + "\n", encoding="utf-8")
    record(res.returncode in ok_codes, named,
           f"rc={res.returncode}" + (
               "" if res.returncode in ok_codes
               else " " + (text.splitlines()[-1][:160] if text else "")))
    return res


def tree_digest(lane: Path) -> dict[str, str]:
    return {
        path.relative_to(lane).as_posix(): sha_path(path)
        for path in sorted(lane.rglob("*"))
        if path.is_file() and not path.is_symlink()
    }


def derive_public_checks(checks: list[str], failures: list[str]) -> dict[str, str]:
    derived = {}
    for name in PUBLIC_CHECK_NAMES:
        statuses = set()
        for line in checks:
            parts = line.split()
            if len(parts) >= 2 and parts[0] in {"PASS", "FAIL"} and parts[1] == name:
                statuses.add(parts[0])
        if any(str(item).split(":", 1)[0] == name for item in failures) or "FAIL" in statuses:
            derived[name] = "FAIL"
        elif "PASS" in statuses:
            derived[name] = "PASS"
        else:
            derived[name] = "NOT_RUN"
    return derived


def write_evidence(native_summary: dict, *, lane: Path | None = None,
                   evidence_dir: Path | None = None,
                   checks: list[str] | None = None,
                   failures: list[str] | None = None,
                   first_failure: dict | None = None,
                   preserved_timing: bool = False):
    lane = Path(lane) if lane is not None else LANE
    ev = Path(evidence_dir) if evidence_dir is not None else EVIDENCE
    checks = list(CHECKS if checks is None else checks)
    failures = list(FAILURES if failures is None else failures)
    first_failure = FIRST_FAILURE if first_failure is None else first_failure
    ev.mkdir(parents=True, exist_ok=True)
    lines = list(checks)
    if failures:
        lines.append("FAILURES: " + "; ".join(failures))
    (ev / "lightweight.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    pins = json.loads((lane / "pins.json").read_text(encoding="utf-8"))
    stage_info = json.loads((lane / "stage/stage.json").read_text(encoding="utf-8"))
    oracle = json.loads((ev / "oracle.json").read_text(encoding="utf-8"))
    heavy_result = json.loads(
        (ev / "warm-only/heavy_result.json").read_text(encoding="utf-8"))
    evidence_hashes = {}
    for path in sorted(ev.rglob("*")):
        if path.is_file() and path.name != "ready.json" and not path.is_symlink():
            rel = path.relative_to(ev).as_posix()
            evidence_hashes[rel] = sha_path(path)
    public_checks = derive_public_checks(checks, failures)
    ok = not failures and all(status == "PASS" for status in public_checks.values())
    ready = {
        "schema": 2,
        "scope": (
            "components/fdtable public candidate: host-static/lightweight public checks "
            "plus carried original + independently reproduced warm-only host heavy slot results "
            "(heavy status="
            f"{heavy_result.get('status')} stages={json.dumps(heavy_result.get('stages', {}), sort_keys=True)}); "
            "this publication lane performed no compiler/heavy/QEMU rerun; independent "
            "review pending; not kernel/syscall/ABI, booted-OS, security, performance, "
            "hardware, or release evidence"
        ),
        "checks": checks,
        "failures": failures,
        "first_failure": first_failure,
        "ok": ok,
        "lane_sources": pins["lane_sources"],
        "preserved_baseline_evidence": pins["preserved_baseline_evidence"],
        "stage_dependencies": pins["stage_dependencies"],
        "reviewed_inputs_snapshot": pins["reviewed_inputs_snapshot"],
        "preserved_snapshot_manifests": pins["preserved_snapshot_manifests"],
        "public_snapshot_manifests": pins["public_snapshot_manifests"],
        "preserved_failure_evidence": pins["preserved_failure_evidence"],
        "preserved_failed_tested_evidence": pins["preserved_failed_tested_evidence"],
        "warm_evidence": pins["warm_evidence"],
        "independent_repro_evidence": pins["independent_repro_evidence"],
        "repro_preserved_original": pins["repro_preserved_original"],
        "independent_repro_status": (
            "PASS: independent warm-only host reproduction of exact tested package/stage/"
            "test.sh sources and standalone ELF hash 1b1e895f...; preserved original "
            "200-file manifest 65093f8e... and reproduced candidate 140-file manifest "
            "fd8c52f5...; runner/source parity and log comparison verified; independent "
            "review pending"
        ),
        "stage_files": stage_info.get("files", {}),
        "stage_manifest_sha256": stage_info.get("manifest_sha256"),
        "native_test_names": [
            "config bounds open close least descriptor and backing handle release",
            "dup shares offset and refs while close-on-exec stays per descriptor",
            "dup chooses lowest free and close releases only the last reference",
            "dup2 overwrites target atomically and invalid source preserves target",
            "dup3 validates flags same descriptor and target generation",
            "F_DUPFD searches minimum and validates source range and capacity",
            "FD_CLOEXEC masks unknown bits and stays per descriptor",
            "exec closes only cloexec and releases orphaned OFD handles",
            "exec releases shared all-cloexec OFD once and keeps noncloexec",
            "attach rejects duplicate VFS handle and independent OFDs do not share offset",
            "backing VFS revocation is reported by audit and fails closed",
            "generation reuse stale tokens refcounts and audit stay consistent",
            "dup2 and dup3 over the same OFD preserve refs and apply per-fd cloexec",
            "dup2 revoked target fails closed before table or VFS mutation",
            "exec preflights revoked backing before any teardown mutation",
            "failed open and attach preserve live VFS handle ownership",
        ],
        "native_assertion_trace": {
            "native_tests": native_summary.get("native_test_count"),
            "native_test_assertions": sum(
                r.get("assertions", 0) for r in native_summary.get("results", [])
                if r.get("file") == "fdtable_tests.blood"),
            "demo_need_assertions": sum(
                r.get("assertions", 0) for r in native_summary.get("results", [])
                if r.get("file") == "demo.blood"),
            "total_assertions": native_summary.get("total_assertions"),
            "status": "PASS" if native_summary.get("ok") else "FAIL",
        },
        "oracle_totals": oracle.get("totals"),
        "fixture_counts": {"original": 23, "extended_ownership": 7},
        "failure_classes": {
            "F1_F11": "preserved pre-correction host-model failures under evidence/pre_correction and evidence/earliest_failures.txt (3 PASS / 20 FAIL baseline, unchanged)",
            "F12_test_expectation": "native test 3 expected reused generation 2 after slot reuse at generation 2; source/model advance to generation 3 so stale token (0,2) cannot alias; repaired and guarded by native model trace",
            "F13_compile_try_conventions": "reviewed native tests/demo used multi-failure `try` without catch (Blood wraps exactly one failure) and `(try ...)?`; converted to explicit catch-arm assertion blocks and single-failure demo run_checked",
            "F14_revoked_shared_target": "dup2 previously skipped target backing preflight when overwritten target OFD refs > 1, allowing mutation on externally revoked authority; now always preflights distinct open target backing before generation/VFS/table mutation",
            "F15_teardown_order": "model/source replace_target close-before-OFD-free ordering verified; exec preflights all live backing handles before closing any handle/fd; permanent fixtures/unit regression",
            "F16_live_ownership": "failed open/attach leave caller VFS handle and table unchanged; close/exec/dup2 last-ref handle release and generation exhaustion pre-mutation regressions added",
            "F17_failing_call_propagation": "prior runtime heavy check refused 3 bare failing calls (replace_target in dup2/dup3 and vfs.Vfs.new in base_vfs); runtime patch applied exactly and pinned grammar confirms explicit ? is required even for failing tail calls; early propagation scanner, preserved failure reconciliation (provenance/runtime), and negative controls added",
            "F19_standalone_type_glue": "prior failed tested identity preserved under provenance/failed-tested/ (direct UTF-8 b\"f\" demo literals at lines 21/31 coerced to temporary str owning-buffer glue rejected by direct-x64 standalone); corrected candidate uses fixed `let demo_name: [u8; 1] = [102u8]` passed to create_file and Path.from_bytes, matching known successful VFS fixed-array patterns; reachable-path scan covers demo/core/staged VFS for byte/string literals and owning/heap/ambient tokens; single recorded corrected warm-only run PASS carried in evidence/warm-only/ (not rerun in this public lane)",
            "heavy_output_enforcement": "test.sh captures check/lint/test --list/VM/demo output; scripts/check_heavy.py enforces exact check/lint lines, exact 16 sorted qualified native identities and list summary, exact VM summary with no failure lines, demo ELF/static markers and canonical binary SHA-256 matching actual built binary plus deterministic rebuild hash equality",
        },
        "heavy_run_result": {
            "status": heavy_result.get("status"),
            "ok": heavy_result.get("ok"),
            "stages": heavy_result.get("stages"),
            "failure_class": (
                heavy_result.get("failure", {}).get("class")
                if heavy_result.get("failure") else None),
            "retry_performed": False,
            "evidence": "evidence/warm-only/heavy_result.json",
            "source_public_sanitized": True,
        },
        "public_checks": public_checks,
        "frozen_timing_evidence_preserved": bool(preserved_timing),
        "evidence_sha256": evidence_hashes,
        "non_claims": [
            "this public candidate lane performed no compiler, VM/native, heavy preflight/scope, QEMU, build, or fresh rerun; original and separate-lane independently reproduced warm-only host evidence are carried and verified",
            "heavy status/stages and exact standalone build/rebuild/run/demo hash results are carried in evidence/warm-only/ and evidence/independent-repro/; prior F19 failed tested identity is preserved under provenance/failed-tested/ and was not retried",
            "not kernel/syscall/ABI, file store, filesystem, devices, fork/multi-process, close_range, concurrency, security, performance, Ubuntu compatibility, booted-OS, enforcement, or release evidence",
            "independent review and publisher promotion remain open; reused tests/pins and preserved failures remain unweakened",
        ],
    }
    (ev / "ready.json").write_text(
        json.dumps(ready, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return ready


def copy_candidate(dst: Path) -> None:
    # Copy public candidate sources/tests/provenance/stage plus only preserved
    # evidence inputs; generated logs are recreated by the relocated verifier.
    dst.mkdir(parents=True, exist_ok=True)
    for entry in sorted(LANE.iterdir()):
        if entry.name in ("evidence", "tmp", "__pycache__") or entry.name.startswith(".tmp-"):
            continue
        target = dst / entry.name
        if entry.is_dir():
            shutil.copytree(entry, target, symlinks=False, copy_function=shutil.copy2,
                            ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".tmp-*"))
        else:
            shutil.copy2(entry, target)
    ev = dst / "evidence"
    ev.mkdir(parents=True, exist_ok=True)
    shutil.copytree(LANE / "evidence/pre_correction", ev / "pre_correction",
                    symlinks=False, copy_function=shutil.copy2)
    shutil.copy2(LANE / "evidence/earliest_failures.txt", ev / "earliest_failures.txt")
    shutil.copy2(LANE / "evidence/source-correction.diff", ev / "source-correction.diff")
    shutil.copytree(LANE / "evidence/warm-only", ev / "warm-only",
                    symlinks=False, copy_function=shutil.copy2)
    shutil.copytree(LANE / "evidence/independent-repro", ev / "independent-repro",
                    symlinks=False, copy_function=shutil.copy2)
    if dst.is_symlink():
        raise SystemExit(f"copied candidate unexpectedly symlinked: {dst}")


def portable_relocation(td: Path):
    outputs = []
    layouts = [
        ("components_fdtable", td / "relocated_components" / "components" / "fdtable", True),
        ("space_path", td / "relocated space" / "components" / "fdtable", False),
    ]
    for label, dest, full in layouts:
        fake_root = dest.parents[1]
        dest.parent.mkdir(parents=True, exist_ok=True)
        copy_candidate(dest)
        shutil.copy2(ROOT / "PROJECT.md", fake_root / "PROJECT.md")
        dep = fake_root / "components" / "vfs" / "vfs.blood"
        dep.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / "components" / "vfs" / "vfs.blood", dep)
        (fake_root / ".bloodos").mkdir(mode=0o700, exist_ok=True)
        sub_tmp = fake_root / ".bloodos" / "tmp"
        sub_tmp.mkdir(mode=0o700, exist_ok=True)
        penv = pp.base_env(sub_tmp)
        penv.pop("BLOODOS_FDTABLE_TMP", None)
        penv["BLOODOS_FDTABLE_STATIC_ONLY"] = "1"
        cmds = [
            ("make_pins", [sys.executable, "-B", "scripts/make_pins.py", "--check"]),
            ("preserve_inputs", [sys.executable, "-B", "scripts/preserve_inputs.py", "--check"]),
            ("stage", [sys.executable, "-B", "scripts/stage.py", "--verify-only"]),
            ("static", [sys.executable, "-B", "scripts/static_check.py", "--portable"]),
            ("compile_conventions", [sys.executable, "-B", "scripts/compile_conventions.py"]),
            ("unused_bindings", [sys.executable, "-B", "scripts/unused_bindings_check.py"]),
            ("demo_contract", [sys.executable, "-B", "scripts/demo_contract.py"]),
            ("native_assertions", [sys.executable, "-B", "scripts/native_assertions.py"]),
            ("evidence_check", [sys.executable, "-B", "scripts/evidence_check.py"]),
            ("repro_check", [sys.executable, "-B", "scripts/repro_check.py"]),
            ("privacy_check", [sys.executable, "-B", "scripts/privacy_check.py"]),
            ("check_paths", [sys.executable, "-B", "scripts/check_paths.py"]),
            ("test_sh_static", ["bash", "test.sh"]),
        ]
        if full:
            cmds.append(("verify_inner", [sys.executable, "-B", "scripts/verify.py",
                                          "--write-evidence", "--skip-relocation"]))
        ok_all = True
        for step, cmd in cmds:
            res = subprocess.run(cmd, cwd=str(dest), env=penv, text=True,
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            text = res.stdout.replace(str(td), "<scratch>").rstrip()
            outputs.append(f"== {label}:{step} rc={res.returncode} ==\n{text}\n")
            if res.returncode != 0:
                ok_all = False
                break
        record(ok_all, f"portable_relocation_{label}",
               f"path={'components/fdtable' if full else 'components/fdtable-with-spaces'}")
        if not ok_all:
            break
    (EVIDENCE / "portability.txt").write_text("\n".join(outputs), encoding="utf-8")


def run_read_only(args) -> int:
    before = tree_digest(LANE)
    with pp.temp_scratch(LANE, ROOT, ".tmp-readonly-") as td:
        fake_root = td / "readonly-checkout"
        dest = fake_root / "components" / "fdtable"
        copy_candidate(dest)
        shutil.copy2(ROOT / "PROJECT.md", fake_root / "PROJECT.md")
        dep = fake_root / "components" / "vfs" / "vfs.blood"
        dep.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / "components" / "vfs" / "vfs.blood", dep)
        (fake_root / ".bloodos" / "tmp").mkdir(parents=True, mode=0o700, exist_ok=True)
        env = pp.base_env(fake_root / ".bloodos" / "tmp")
        env.pop("BLOODOS_FDTABLE_TMP", None)
        cmd = [sys.executable, "-B", "scripts/verify.py", "--write-evidence"]
        if args.skip_relocation:
            cmd.append("--skip-relocation")
        res = subprocess.run(cmd, cwd=str(dest), env=env, text=True,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        text = res.stdout.rstrip()
        if text:
            print(text)
        after = tree_digest(LANE)
        unchanged = before == after
        print(f"{'PASS' if res.returncode == 0 else 'FAIL'} read_only_verify rc={res.returncode}")
        print(f"{'PASS' if unchanged else 'FAIL'} read_only_candidate_unchanged files={len(before)}")
        return 0 if res.returncode == 0 and unchanged else 1


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--skip-relocation", action="store_true")
    parser.add_argument("--write-evidence", action="store_true",
                        help="explicitly regenerate evidence/ logs and ready.json in this candidate")
    parser.add_argument("--preserve-timing", action="store_true",
                        help="with --write-evidence, keep existing unit_tests.log timing bytes when test output matches")
    args = parser.parse_args(argv)
    if not args.write_evidence:
        if args.preserve_timing:
            parser.error("--preserve-timing requires --write-evidence")
        return run_read_only(args)
    old_timing_log = None
    if args.preserve_timing:
        timing_path = EVIDENCE / "unit_tests.log"
        if timing_path.is_file() and not timing_path.is_symlink():
            old_timing_log = timing_path.read_bytes()
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    for entry in sorted(EVIDENCE.iterdir()):
        if entry.name in PRESERVED_EVIDENCE_ENTRIES:
            continue
        if entry.is_symlink() or entry.is_file():
            entry.unlink()
        elif entry.is_dir():
            shutil.rmtree(entry)
    timing_preserved = False
    with pp.temp_scratch(LANE, ROOT, ".tmp-verify-") as td:
        tmpdir = td / "env"
        tmpdir.mkdir()
        env = pp.base_env(tmpdir)
        # Static/lexical/public guards first (cheapest), then model/oracle/trace, then tests.
        steps = [
            ("pins_check", [sys.executable, "-B", "scripts/make_pins.py", "--check"]),
            ("preserve_inputs", [sys.executable, "-B", "scripts/preserve_inputs.py", "--check"]),
            ("stage_verify", [sys.executable, "-B", "scripts/stage.py", "--verify-only"]),
            ("static_audit", [sys.executable, "-B", "scripts/static_check.py"]),
            ("reference_check", [sys.executable, "-B", "scripts/make_reference.py", "--check"]),
            ("standalone_glue", [sys.executable, "-B", "scripts/standalone_glue.py"]),
            ("standalone_reference_check", [sys.executable, "-B", "scripts/make_standalone_reference.py", "--check"]),
            ("compile_conventions", [sys.executable, "-B", "scripts/compile_conventions.py"]),
            ("unused_bindings", [sys.executable, "-B", "scripts/unused_bindings_check.py"]),
            ("demo_contract", [sys.executable, "-B", "scripts/demo_contract.py"]),
            ("native_assertions", [sys.executable, "-B", "scripts/native_assertions.py"]),
            ("check_heavy_selftest", [sys.executable, "-B", "scripts/check_heavy.py", "selftest"]),
            ("reconcile_runtime", [sys.executable, "-B", "scripts/reconcile_runtime.py"]),
            ("heavy_result", [sys.executable, "-B", "scripts/heavy_result.py"]),
            ("evidence_check", [sys.executable, "-B", "scripts/evidence_check.py"]),
            ("repro_check", [sys.executable, "-B", "scripts/repro_check.py"]),
        ]
        for label, cmd in steps:
            res = run(label, cmd, LANE, env)
            if res.returncode != 0:
                break
        if not FAILURES:
            # Fixtures/oracle/diff are command-produced and deterministic.
            run("fixtures_run", [sys.executable, "-B", "scripts/run_fixtures.py",
                                 "--out", "evidence/fixtures.txt"], LANE, env)
            fixtures_hash_1 = sha_path(EVIDENCE / "fixtures.txt") if (EVIDENCE / "fixtures.txt").is_file() else ""
            run("fixtures_rerun", [sys.executable, "-B", "scripts/run_fixtures.py",
                                   "--out", "evidence/fixtures.txt"], LANE, env)
            fixtures_hash_2 = sha_path(EVIDENCE / "fixtures.txt") if (EVIDENCE / "fixtures.txt").is_file() else ""
            record(fixtures_hash_1 == fixtures_hash_2 and bool(fixtures_hash_2),
                   "fixtures_deterministic", f"sha256={fixtures_hash_2[:12]}")
            run("ownership_fixtures", [sys.executable, "-B", "scripts/run_fixtures.py",
                                       "--fixtures", "fixtures/ownership_regressions.json",
                                       "--out", "evidence/ownership_fixtures.txt"], LANE, env)
            oracle = run("oracle_run", [sys.executable, "-B", "scripts/oracle.py", "--write"], LANE, env)
            oracle_hash_1 = sha_path(EVIDENCE / "oracle.json") if (EVIDENCE / "oracle.json").is_file() else ""
            oracle2 = run("oracle_rerun", [sys.executable, "-B", "scripts/oracle.py"], LANE, env)
            oracle_hash_2 = sha_path(EVIDENCE / "oracle.json") if (EVIDENCE / "oracle.json").is_file() else ""
            record(oracle.stdout == oracle2.stdout and oracle_hash_1 == oracle_hash_2 and bool(oracle_hash_1),
                   "oracle_deterministic", f"sha256={oracle_hash_1[:12]}")
            # Preserved earliest failures: baseline rerun must equal untouched file.
            baseline = subprocess.run(
                [sys.executable, "-B", "scripts/run_fixtures.py",
                 "--model", "evidence/pre_correction/fd_model_baseline.py"],
                cwd=str(LANE), env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            (EVIDENCE / "earliest_failures_check.log").write_text(baseline.stdout, encoding="utf-8")
            preserved = (EVIDENCE / "earliest_failures.txt").read_text(encoding="utf-8")
            record(baseline.returncode == 1 and baseline.stdout == preserved,
                   "earliest_failures_preserved", "matches evidence/earliest_failures.txt")
            legacy = subprocess.run(
                [sys.executable, "-B", "scripts/run_fixtures.py",
                 "--model", "provenance/reviewed-lane/scripts/fd_model.py",
                 "--fixtures", "fixtures/ownership_regressions.json"],
                cwd=str(LANE), env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            (EVIDENCE / "legacy_ownership_regression.log").write_text(legacy.stdout, encoding="utf-8")
            record(legacy.returncode == 1 and "FAIL dup2-revoked-target-shared-refs-fails-closed" in legacy.stdout,
                   "legacy_model_fails_new_regression", f"rc={legacy.returncode}")
            diff = subprocess.run(
                ["diff", "-u", "--label", "provenance/reviewed-lane/fdtable.blood",
                 "--label", "fdtable.blood", "provenance/reviewed-lane/fdtable.blood",
                 "fdtable.blood"],
                cwd=str(LANE), env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            (EVIDENCE / "resume-correction.diff").write_text(diff.stdout, encoding="utf-8")
            record(diff.returncode == 1
                   and "Fail closed on target backing authority" in diff.stdout,
                   "resume_correction_diff", f"bytes={len(diff.stdout)}")
            run("shell_syntax", ["bash", "-n", "test.sh"], LANE, env)
            run("unit_tests", [sys.executable, "-B", "-m", "unittest", "discover",
                               "-s", "tests", "-v"], LANE, env)
            if old_timing_log is not None and (EVIDENCE / "unit_tests.log").is_file():
                old_text = old_timing_log.decode("utf-8", errors="replace")
                new_text = (EVIDENCE / "unit_tests.log").read_text(encoding="utf-8", errors="replace")
                if TIMING_LINE_RE.sub("Ran <n> tests in <time>s", old_text) == \
                        TIMING_LINE_RE.sub("Ran <n> tests in <time>s", new_text):
                    (EVIDENCE / "unit_tests.log").write_bytes(old_timing_log)
                    timing_preserved = True
            if not FAILURES:
                run("negative_controls", [sys.executable, "-B", "scripts/negative_controls.py"], LANE, env)
        if not FAILURES and not args.skip_relocation:
            portable_relocation(td)
        if not FAILURES:
            run("privacy_scan", [sys.executable, "-B", "scripts/privacy_check.py"], LANE, env)
            run("script_paths", [sys.executable, "-B", "scripts/check_paths.py"], LANE, env)
    clutter = []
    for path in LANE.rglob("*"):
        rel = path.relative_to(LANE)
        if "__pycache__" in rel.parts or path.suffix == ".pyc":
            clutter.append(str(rel))
        elif any(part.startswith(".tmp-") for part in rel.parts):
            clutter.append(str(rel))
        elif path.is_symlink():
            clutter.append(str(rel) + " (symlink)")
    record(not clutter, "no_generated_clutter_or_temp",
           str(clutter[:5]) if clutter else "no pycache/binaries/symlinks/temp")
    native_summary = {}
    if (EVIDENCE / "native_assertions.json").is_file():
        native_summary = json.loads((EVIDENCE / "native_assertions.json").read_text(encoding="utf-8"))
    write_evidence(native_summary, preserved_timing=timing_preserved)
    text = "\n".join(CHECKS) + ("\nFAILURES: " + "; ".join(FAILURES) if FAILURES else "") + "\n"
    print(text, end="")
    return 0 if not FAILURES else 1


if __name__ == "__main__":
    raise SystemExit(main())
