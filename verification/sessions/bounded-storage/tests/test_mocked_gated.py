#!/usr/bin/env python3
"""Mocked command tests for verification/sessions/bounded-storage.

Runs only in a disposable checkout-local scratch tree and never touches the
tracked lane. No real Blood compiler, build, scope, QEMU, Git write, external
scratch, or delegation. The mock compiler is a Python script that records
argv/cwd/env and emits synthetic command output for 30/37/44 and deliberate
failure modes. These are synthetic control tests only, not runtime evidence.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True

SOURCE_WORK = Path(__file__).resolve().parents[1]
ROOT = SOURCE_WORK.parents[2]
if ROOT / "verification/sessions/bounded-storage" != SOURCE_WORK:
    raise SystemExit("cannot locate checkout root")
SOURCE_COMPONENTS = ROOT / "components/sessions"
TEST_ROOT = Path(
    os.environ.get(
        "BOUNDED_STORAGE_MOCKED_TEST_ROOT",
        str(ROOT / ".bloodos" / "work" / "bounded-storage-mocked-test"),
    )
).resolve()
_allowed_test_root = (ROOT / ".bloodos").resolve()
try:
    _rel_test_root = TEST_ROOT.relative_to(_allowed_test_root)
except ValueError as exc:  # pragma: no cover - defensive guard
    raise SystemExit(f"test scratch must stay inside checkout .bloodos: {exc}") from exc
if _rel_test_root.parts[:1] == ("private",):
    raise SystemExit("test scratch may not use the private tree")
ISO_ROOT = TEST_ROOT / "repo"
ISO_WORK = ISO_ROOT / "verification/sessions/bounded-storage"
ISO_SCRIPTS = ISO_WORK / "scripts"
ISO_TOOL = ISO_ROOT / ".bloodos/toolchains/bloodos-toolchain"
FAKE_BLOOD = ISO_TOOL / "v0.0.23/blood"
GOOD_CASE = ISO_WORK / "evidence/audit-cases/good/evidence/gated"
EXPECTED = {"published_host": 30, "ready": 37, "quota_release": 44}
CHECKS: list[str] = []
FAILURES: list[str] = []


def check(ok: bool, label: str, detail: str = "") -> None:
    if ok:
        CHECKS.append(f"PASS {label}")
    else:
        FAILURES.append(f"FAIL {label}: {detail}")


def sha_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha_file(path: Path) -> str:
    return sha_bytes(path.read_bytes())


def tree_hashes(root: Path) -> dict[str, str]:
    out = {}
    for path in sorted(root.rglob("*")):
        if path.is_file() and not path.is_symlink():
            out[path.relative_to(root).as_posix()] = sha_file(path)
    return out


FAKE_BLOOD_SOURCE = r'''#!/usr/bin/env python3
import json, os, sys, time
from pathlib import Path
sys.dont_write_bytecode = True
cwd = Path(os.getcwd())
if cwd.name.startswith("run-"):
    variant = cwd.name[4:]
elif cwd.name == "sessions":
    variant = cwd.parent.name
else:
    variant = cwd.name
argv = sys.argv[1:]
db = ""
rest = argv
if len(argv) >= 2 and argv[0] == "--db":
    db = argv[1]
    rest = argv[2:]
if rest[:1] == ["check"]:
    command = "check"
elif rest[:1] == ["lint"]:
    command = "lint"
elif rest[:4] == ["test", "--engine", "vm", "."]:
    command = "vm"
elif rest[:4] == ["test", "--engine", "native", "."]:
    command = "native"
else:
    command = "unknown"
trace = os.environ.get("MOCK_BLOOD_TRACE")
if trace:
    keys = [
        "HOME", "TMPDIR", "TMP", "TEMP", "XDG_CACHE_HOME",
        "BLOODOS_WORKSPACE_ROOT", "BLOODOS_TOOLCHAIN", "BLOOD",
        "BLOOD_JOBS", "BLOOD_THREADS", "BLOOD_CACHE_DIR",
        "BLOOD_PKG_CACHE", "BLOOD_OBJ_CACHE", "BLOOD_STD_STORE",
    ]
    record = {
        "variant": variant,
        "command": command,
        "argv": sys.argv,
        "cwd": str(cwd),
        "db": db,
        "env": {key: os.environ.get(key) for key in keys},
    }
    with open(trace, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, sort_keys=True) + "\n")
mode = os.environ.get("MOCK_BLOOD_MODE", "pass")
expected = {"published_host": 30, "ready": 37, "quota_release": 44}
if mode == "check_fail" and variant == "ready" and command == "check":
    sys.stderr.write("error: mock check failure\n")
    raise SystemExit(1)
if mode == "hang_native" and variant == "published_host" and command == "native":
    time.sleep(30)
if mode == "stderr_fake_count" and variant == "ready" and command == "vm":
    sys.stdout.write("ready vm produced no stdout summary\n")
    sys.stderr.write("ok listed=0 picked=37 executed=37 passed=37 failed=0 skipped=0 refused=0\n")
    raise SystemExit(0)
if mode == "source_mutate" and variant == "ready" and command == "lint":
    source = cwd / "sessions.blood"
    source.write_text(source.read_text(encoding="utf-8") + "\n// mock scratch mutation\n", encoding="utf-8")
    (cwd / "unexpected-artifact.txt").write_text("x", encoding="utf-8")
if mode == "parent_input_mutate" and variant == "published_host" and command == "check":
    root = Path(os.environ["BLOODOS_WORKSPACE_ROOT"])
    target = root / "components/sessions/sessions.blood"
    target.write_text(target.read_text(encoding="utf-8") + "\n// mock parent input mutation\n", encoding="utf-8")
if command == "check":
    sys.stdout.write("ok: check\n")
elif command == "lint":
    sys.stdout.write("ok: 0 lint findings\n")
else:
    total = expected[variant]
    if mode == "wrong_count" and variant == "ready" and command == "vm":
        total = 36
    if mode == "fixture_only" and variant == "published_host" and command == "vm":
        total = 6
    sys.stdout.write(
        "ok listed=0 picked={t} executed={t} passed={t} "
        "failed=0 skipped=0 refused=0\n".format(t=total)
    )
'''


def setup_isolated_repo() -> None:
    if TEST_ROOT.exists():
        shutil.rmtree(TEST_ROOT)
    (TEST_ROOT / "tmp").mkdir(parents=True, mode=0o700)
    (ISO_ROOT / "components").mkdir(parents=True)
    (ISO_ROOT / "verification/sessions").mkdir(parents=True)
    shutil.copytree(SOURCE_COMPONENTS, ISO_ROOT / "components/sessions", symlinks=False)
    shutil.copytree(SOURCE_WORK, ISO_WORK, symlinks=False)
    (ISO_TOOL / "v0.0.23").mkdir(parents=True, exist_ok=True)
    (ISO_ROOT / ".bloodos/tmp").mkdir(parents=True, mode=0o700, exist_ok=True)
    (ISO_ROOT / ".bloodos/tmp").chmod(0o700)
    FAKE_BLOOD.write_text(FAKE_BLOOD_SOURCE, encoding="utf-8")
    FAKE_BLOOD.chmod(0o755)
    fake_sha = sha_file(FAKE_BLOOD)
    pins_path = ISO_WORK / "pins.json"
    pins = json.loads(pins_path.read_text(encoding="utf-8"))
    pins["compiler"] = {"version": "0.0.23", "sha256": fake_sha}
    pins_path.write_text(json.dumps(pins, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    tmp_env = dict(os.environ)
    tmp_env["TMPDIR"] = str(TEST_ROOT / "tmp")
    tmp_env["PYTHONDONTWRITEBYTECODE"] = "1"
    regen = subprocess.run(
        [sys.executable, "-B", str(ISO_SCRIPTS / "make_snapshot.py")],
        cwd=str(ISO_ROOT),
        env=tmp_env,
        capture_output=True,
        text=True,
        check=False,
    )
    check(regen.returncode == 0, "isolated_snapshot_manifest_regenerated", regen.stdout + regen.stderr)


def base_env(extra: dict | None = None) -> dict[str, str]:
    env = os.environ.copy()
    env.pop("BLOODOS_HEAVY_SERIAL", None)
    env["TMPDIR"] = str(TEST_ROOT / "tmp")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if extra:
        env.update(extra)
    return env


def run_isolated_lightweight() -> None:
    proc = subprocess.run(
        [sys.executable, "-B", str(ISO_SCRIPTS / "verify_lightweight.py")],
        cwd=str(ISO_ROOT),
        env=base_env(),
        capture_output=True,
        text=True,
        check=False,
    )
    check(
        proc.returncode == 0 and "ALL CHECKS PASSED" in proc.stdout,
        "isolated_lightweight_verification",
        (proc.stdout + proc.stderr)[-2000:],
    )


def no_scratch_left() -> bool:
    tmp = ISO_ROOT / ".bloodos/tmp"
    if not tmp.is_dir():
        return True
    return not any(p.name.startswith("bounded-storage-gated-") for p in tmp.iterdir())


def run_gated(mode: str, timeout: float | None = None) -> tuple[subprocess.CompletedProcess, list[dict], dict | None, Path]:
    trace = TEST_ROOT / f"trace-{mode}-{timeout}.jsonl"
    if trace.exists():
        trace.unlink()
    env = base_env(
        {
            "BLOODOS_HEAVY_SERIAL": "1",
            "MOCK_BLOOD_MODE": mode,
            "MOCK_BLOOD_TRACE": str(trace),
            "BLOOD_CACHE_DIR": "/outside/audit/cache",
            "BLOOD_PKG_CACHE": "/outside/audit/pkgcache",
            "BLOOD_OBJ_CACHE": "/outside/audit/objcache",
            "BLOOD_STD_STORE": "/outside/audit/stdstore",
        }
    )
    code = (
        "import sys\n"
        f"sys.path.insert(0, {str(ISO_SCRIPTS)!r})\n"
        "import run_gated as rg\n"
        "real_run = rg.subprocess.run\n"
        "def fake_run(argv, *a, **k):\n"
        "    if any(str(x).endswith('verify_lightweight.py') for x in argv if isinstance(x, str)):\n"
        "        return rg.subprocess.CompletedProcess(argv, 0, stdout='', stderr='')\n"
        "    return real_run(argv, *a, **k)\n"
        "rg.subprocess.run = fake_run\n"
        f"rg.COMMAND_TIMEOUT_S = {timeout if timeout is not None else 600}\n"
        "raise SystemExit(rg.main())\n"
    )
    proc = subprocess.run(
        [sys.executable, "-B", "-c", code],
        cwd=str(ISO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    entries = []
    if trace.exists():
        entries = [
            json.loads(line)
            for line in trace.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
    result_path = ISO_WORK / "evidence/gated/results.json"
    doc = None
    if result_path.is_file():
        doc = json.loads(result_path.read_text(encoding="utf-8"))
    return proc, entries, doc, result_path


def validate_cli(path: Path | None = None) -> subprocess.CompletedProcess:
    argv = [sys.executable, "-B", str(ISO_SCRIPTS / "validate_results.py")]
    if path is not None:
        argv += ["--results", str(path)]
    return subprocess.run(
        argv,
        cwd=str(ISO_ROOT),
        env=base_env(),
        capture_output=True,
        text=True,
        check=False,
    )


def copy_case(name: str, source: Path = GOOD_CASE) -> Path:
    dest = ISO_WORK / "evidence/audit-cases" / name / "evidence/gated"
    if dest.parent.parent.exists():
        shutil.rmtree(dest.parent.parent)
    shutil.copytree(source, dest, symlinks=False)
    return dest / "results.json"


def load_doc(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def write_doc(path: Path, doc: dict) -> None:
    path.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def refresh_log(path: Path, doc: dict, variant: str, command: str, data: bytes) -> None:
    (path.parent / f"{variant}-{command}.log").write_bytes(data)
    rec = doc["variants"][variant]["commands"][command]
    rec["log_sha256"] = sha_bytes(data)
    rec["log_bytes"] = len(data)
    write_doc(path, doc)


def main() -> int:
    parent_work_before = tree_hashes(SOURCE_WORK)
    parent_components_before = tree_hashes(SOURCE_COMPONENTS)
    setup_isolated_repo()
    run_isolated_lightweight()

    # ---- 30/37/44 success through real run_gated.main with mocked commands ----
    stage_before = tree_hashes(ISO_WORK / "stage")
    comp_before = tree_hashes(ISO_ROOT / "components/sessions")
    proc, entries, doc, result_path = run_gated("pass")
    check(proc.returncode == 0, "pass_30_37_44_returncode_0", (proc.stdout + proc.stderr)[-1500:])
    check(doc is not None and doc.get("status") == "PASS", "pass_result_status_PASS", str(doc and doc.get("status")))
    check(len(entries) == 12, "pass_twelve_commands_invoked", str(len(entries)))
    argv_expected = {
        "check": ["check", "."],
        "lint": ["lint", "."],
        "vm": ["test", "--engine", "vm", "."],
        "native": ["test", "--engine", "native", "."],
    }
    by_variant: dict[str, list[dict]] = {}
    for entry in entries:
        by_variant.setdefault(entry["variant"], []).append(entry)
    check(list(by_variant) == ["published_host", "ready", "quota_release"], "pass_variant_order", str(list(by_variant)))
    for variant, expected_total in EXPECTED.items():
        seen = by_variant.get(variant, [])
        check([e["command"] for e in seen] == ["check", "lint", "vm", "native"], f"pass_command_order:{variant}", str([e["command"] for e in seen]))
        scratch = None
        for entry in seen:
            db_path = Path(entry["db"])
            if scratch is None:
                scratch = db_path.parent
                check(
                    scratch.parent == ISO_ROOT / ".bloodos/tmp"
                    and scratch.name.startswith("bounded-storage-gated-"),
                    f"pass_scratch_db:{variant}",
                    str(db_path),
                )
            check(db_path.name == f"db-{variant}", f"pass_db_name:{variant}:{entry['command']}", db_path.name)
            check(entry["argv"][1:3] == ["--db", str(db_path)], f"pass_argv_db:{variant}:{entry['command']}", str(entry["argv"]))
            check(entry["argv"][3:] == argv_expected[entry["command"]], f"pass_argv_command:{variant}:{entry['command']}", str(entry["argv"][3:]))
            check(Path(entry["cwd"]) == scratch / f"run-{variant}" and scratch is not None, f"pass_cwd_scratch_copy:{variant}:{entry['command']}", entry["cwd"])
        if seen:
            env = seen[0]["env"]
            scratch = Path(seen[0]["db"]).parent
            check(env["HOME"] == str(scratch / "home"), f"pass_env_home:{variant}", str(env["HOME"]))
            check(env["TMPDIR"] == env["TMP"] == env["TEMP"] == str(scratch / "tmp"), f"pass_env_tmp:{variant}")
            check(env["XDG_CACHE_HOME"] == str(scratch / "xdg"), f"pass_env_xdg:{variant}", str(env["XDG_CACHE_HOME"]))
            check(env["BLOODOS_WORKSPACE_ROOT"] == str(ISO_ROOT), f"pass_env_workspace:{variant}", str(env["BLOODOS_WORKSPACE_ROOT"]))
            check(env["BLOODOS_TOOLCHAIN"] == str(ISO_TOOL), f"pass_env_toolchain:{variant}")
            check(env["BLOOD"] == str(FAKE_BLOOD), f"pass_env_blood:{variant}")
            check(env["BLOOD_JOBS"] == "1" and env["BLOOD_THREADS"] == "1", f"pass_env_serial:{variant}")
            for key in ("BLOOD_CACHE_DIR", "BLOOD_PKG_CACHE", "BLOOD_OBJ_CACHE", "BLOOD_STD_STORE"):
                check(env[key] is None, f"pass_env_cache_stripped:{variant}:{key}", str(env[key]))
        rec = doc["variants"][variant]
        check(rec["expected_tests"] == expected_total, f"pass_expected_tests:{variant}", str(rec["expected_tests"]))
        for command in ("vm", "native"):
            counts = rec["commands"][command]["counts"]
            want = {k: (expected_total if k in ("picked", "executed", "passed") else 0) for k in ("listed", "picked", "executed", "passed", "failed", "skipped", "refused")}
            check(counts == want, f"pass_counts:{variant}:{command}", str(counts))
        for command, rec_cmd in rec["commands"].items():
            log_path = ISO_WORK / rec_cmd["log"]
            check(log_path.is_file() and log_path.stat().st_size <= 65536, f"pass_log_bounded:{variant}:{command}")
            check(sha_file(log_path) == rec_cmd["log_sha256"] and log_path.stat().st_size == rec_cmd["log_bytes"], f"pass_log_binding:{variant}:{command}")
    check(no_scratch_left(), "pass_scratch_removed")
    check(tree_hashes(ISO_WORK / "stage") == stage_before, "pass_parent_stage_read_only")
    check(tree_hashes(ISO_ROOT / "components/sessions") == comp_before, "pass_published_inputs_read_only")
    check(validate_cli().returncode == 0, "pass_validator_cli_accepts_fresh")
    if GOOD_CASE.exists():
        shutil.rmtree(GOOD_CASE.parent.parent)
    shutil.copytree(ISO_WORK / "evidence/gated", GOOD_CASE)

    # ---- refusal of external-base evidence (read-only parent isolation) ----
    ext_dir = TEST_ROOT / "external-base/evidence/gated"
    ext_dir.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(GOOD_CASE, ext_dir)
    ext_proc = validate_cli(ext_dir / "results.json")
    check(ext_proc.returncode == 2 and "REFUSE unsafe_result_layout" in ext_proc.stdout + ext_proc.stderr, "validator_refuses_external_evidence_base", ext_proc.stdout + ext_proc.stderr)

    # ---- refusal of fixture-only result/log ----
    bad = copy_case("fixture-only")
    doc_bad = load_doc(bad)
    fixture_summary = (
        "variant=ready command=vm tests=6\n"
        "ok listed=0 picked=6 executed=6 passed=6 failed=0 skipped=0 refused=0\n"
    )
    log_path = bad.parent / "ready-vm.log"
    data = log_path.read_bytes()
    head, sep, tail = data.partition(b"\n=== stderr ===\n")
    # replace the single ok summary line in stdout, keep header before === stdout ===
    marker = b"\n=== stdout ===\n"
    header, _, _ = head.partition(marker)
    new_data = header + marker + fixture_summary.encode() + sep + tail
    refresh_log(bad, doc_bad, "ready", "vm", new_data)
    doc_bad["variants"]["ready"]["commands"]["vm"]["counts"].update({"picked": 6, "executed": 6, "passed": 6})
    write_doc(bad, doc_bad)
    bad_proc = validate_cli(bad)
    out = bad_proc.stdout + bad_proc.stderr
    check(bad_proc.returncode == 2 and "REFUSE unexpected_count" in out, "validator_refuses_fixture_only_counts", out[-800:])

    # ---- refusal of cross-policy document and cross-policy swapped log ----
    bad = copy_case("cross-policy-doc")
    doc_bad = load_doc(bad)
    doc_bad["variants"]["ready"]["expected_tests"] = 44
    doc_bad["variants"]["ready"]["commands"]["vm"]["counts"].update({"picked": 44, "executed": 44, "passed": 44})
    doc_bad["variants"]["ready"]["commands"]["native"]["counts"].update({"picked": 44, "executed": 44, "passed": 44})
    write_doc(bad, doc_bad)
    bad_proc = validate_cli(bad)
    out = bad_proc.stdout + bad_proc.stderr
    check(bad_proc.returncode == 2 and "REFUSE unexpected_outcome" in out, "validator_refuses_cross_policy_doc", out[-800:])
    bad = copy_case("cross-policy-log")
    doc_bad = load_doc(bad)
    quota_log = (bad.parent / "quota_release-check.log").read_bytes()
    refresh_log(bad, doc_bad, "ready", "check", quota_log)
    bad_proc = validate_cli(bad)
    out = bad_proc.stdout + bad_proc.stderr
    check(bad_proc.returncode == 2 and "REFUSE log_header_mismatch" in out, "validator_refuses_cross_policy_log", out[-800:])

    # ---- refusal of partial/missing and compiler-mismatched result documents ----
    bad = copy_case("missing-command")
    doc_bad = load_doc(bad)
    del doc_bad["variants"]["ready"]["commands"]["native"]
    write_doc(bad, doc_bad)
    bad_proc = validate_cli(bad)
    check(bad_proc.returncode == 2 and "REFUSE missing_command" in bad_proc.stdout + bad_proc.stderr, "validator_refuses_partial_commands", bad_proc.stdout + bad_proc.stderr)
    bad = copy_case("compiler-doc")
    doc_bad = load_doc(bad)
    doc_bad["compiler"]["sha256"] = "0" * 64
    write_doc(bad, doc_bad)
    bad_proc = validate_cli(bad)
    check(bad_proc.returncode == 2 and "REFUSE compiler_mismatch" in bad_proc.stdout + bad_proc.stderr, "validator_refuses_compiler_doc_mismatch", bad_proc.stdout + bad_proc.stderr)

    # ---- deliberate check failure stops at first failure and leaves partial run ----
    proc, entries, doc, result_path = run_gated("check_fail")
    logs = sorted(p.name for p in (ISO_WORK / "evidence/gated").glob("*.log"))
    check(proc.returncode == 1, "check_fail_returncode_1", (proc.stdout + proc.stderr)[-1000:])
    check(doc is not None and doc.get("status") == "FAIL", "check_fail_status_FAIL")
    check([e["command"] for e in entries] == ["check", "lint", "vm", "native", "check"], "check_fail_stops_at_first_failure", str([(e["variant"], e["command"]) for e in entries]))
    check(logs == ["published_host-check.log", "published_host-lint.log", "published_host-native.log", "published_host-vm.log", "ready-check.log"], "check_fail_partial_logs_only", str(logs))
    check("quota_release" not in doc.get("variants", {}), "check_fail_no_later_variant")
    check(no_scratch_left(), "check_fail_scratch_removed")
    vproc = validate_cli(result_path)
    check(vproc.returncode == 2 and "REFUSE missing_variant" in vproc.stdout + vproc.stderr, "check_fail_partial_refused", vproc.stdout + vproc.stderr)

    # ---- fixture-only (6 tests) and wrong count (36) stop runner ----
    proc, entries, doc, result_path = run_gated("fixture_only")
    check(proc.returncode == 1 and doc and doc.get("status") == "FAIL", "runner_refuses_fixture_only_6", (proc.stdout + proc.stderr)[-800:])
    check([e["command"] for e in entries] == ["check", "lint", "vm"], "fixture_only_stops_at_vm", str([(e["variant"], e["command"]) for e in entries]))
    proc, entries, doc, result_path = run_gated("wrong_count")
    check(proc.returncode == 1 and doc and doc.get("status") == "FAIL", "runner_refuses_wrong_count_36", (proc.stdout + proc.stderr)[-800:])
    check(entries[-1]["variant"] == "ready" and entries[-1]["command"] == "vm" and len(entries) == 7, "wrong_count_stops_before_ready_native", str([(e["variant"], e["command"]) for e in entries]))
    check(no_scratch_left(), "failure_scenarios_scratch_removed")

    # ---- stderr fake ok summary must not be trusted (stdout-only count parse) ----
    proc, entries, doc, result_path = run_gated("stderr_fake_count")
    check(proc.returncode == 1 and doc and doc.get("status") == "FAIL", "runner_refuses_stderr_fake_count", (proc.stdout + proc.stderr)[-800:])
    check(entries[-1]["variant"] == "ready" and entries[-1]["command"] == "vm" and len(entries) == 7, "stderr_fake_count_stops_at_vm", str([(e["variant"], e["command"]) for e in entries]))
    check("counts" not in doc["variants"]["ready"]["commands"]["vm"], "stderr_fake_count_no_counts_recorded", str(doc["variants"]["ready"]["commands"]["vm"]))

    # ---- timeout kills process group, marks truncation, stops partial run ----
    proc, entries, doc, result_path = run_gated("hang_native", timeout=0.25)
    check(proc.returncode == 1 and doc and doc.get("status") == "FAIL", "timeout_runner_fails", (proc.stdout + proc.stderr)[-800:])
    check([e["command"] for e in entries] == ["check", "lint", "vm", "native"], "timeout_stops_at_published_native", str([e["command"] for e in entries]))
    native_rec = doc["variants"]["published_host"]["commands"]["native"]
    native_log = (ISO_WORK / native_rec["log"]).read_text(encoding="utf-8")
    check(native_rec["exit"] == 124 and native_rec["truncated"] is True, "timeout_record_exit124_truncated", str(native_rec))
    check("... [truncated " in native_log and "[timeout after" in native_log, "timeout_log_has_marker", native_log[-400:])
    check(native_log.count("ok listed=") == 0, "timeout_no_fake_summary")
    check(no_scratch_left(), "timeout_scratch_removed")

    # ---- read-only parent/stage isolation: mock mutates scratch cwd only ----
    stage_bytes_before = (ISO_WORK / "stage/ready/sessions/sessions.blood").read_bytes()
    proc, entries, doc, result_path = run_gated("source_mutate")
    check(proc.returncode == 1 and doc and doc.get("status") == "FAIL", "source_mutate_runner_fails", (proc.stdout + proc.stderr)[-800:])
    check([(e["variant"], e["command"]) for e in entries] == [
        ("published_host", "check"), ("published_host", "lint"), ("published_host", "vm"), ("published_host", "native"),
        ("ready", "check"), ("ready", "lint"),
    ], "source_mutate_stops_after_lint", str([(e["variant"], e["command"]) for e in entries]))
    check((ISO_WORK / "stage/ready/sessions/sessions.blood").read_bytes() == stage_bytes_before, "source_mutate_stage_untouched")
    check(not (ISO_WORK / "stage/ready/sessions/unexpected-artifact.txt").exists(), "source_mutate_stage_no_extra_artifact")
    check(no_scratch_left(), "source_mutate_scratch_removed")
    for e in entries:
        check(not Path(e["cwd"]).is_relative_to(ISO_WORK / "stage"), f"cwd_not_package_stage:{e['variant']}:{e['command']}", e["cwd"])

    # ---- validator refuses mutated staged bytes (stale stage) ----
    staged_path = ISO_WORK / "stage/ready/sessions/sessions.blood"
    original_bytes = staged_path.read_bytes()
    staged_path.write_bytes(original_bytes + b"\n// audit stage tamper\n")
    try:
        vproc = validate_cli(GOOD_CASE / "results.json")
        check(vproc.returncode == 2 and "REFUSE stale_stage" in vproc.stdout + vproc.stderr, "validator_refuses_mutated_stage_bytes", vproc.stdout + vproc.stderr)
    finally:
        staged_path.write_bytes(original_bytes)
    # direct cross-policy staged fixture/token check
    policy_probe = "\n".join(
        [
            "import sys",
            f"sys.path.insert(0, {str(ISO_SCRIPTS)!r})",
            "import compare_lib as lib",
            "comp=lib.load_manifest(); exp=lib.load_outcomes()",
            f"path={str(staged_path)!r}",
            "orig=open(path,'rb').read()",
            "try:",
            "    open(path,'wb').write(orig+b'\\npub const GenerationExhausted: u8 = 0u8;\\n')",
            f"    cross={str(ISO_WORK / 'stage/ready/sessions/interleaving_quota_fixtures.blood')!r}",
            "    open(cross,'wb').write(b'// injected cross-policy fixture\\n')",
            "    fails=lib.verify_stage_policy(comp, exp)",
            "    print('\\n'.join(fails))",
            "    ok = any('GenerationExhausted' in f for f in fails) and any('interleaving_quota_fixtures.blood' in f for f in fails)",
            "    raise SystemExit(0 if ok else 1)",
            "finally:",
            "    open(path,'wb').write(orig)",
            "    import os",
            f"    os.unlink({str(ISO_WORK / 'stage/ready/sessions/interleaving_quota_fixtures.blood')!r})",
        ]
    ) + "\n"
    probe = subprocess.run([sys.executable, "-B", "-c", policy_probe], cwd=str(ISO_ROOT), env=base_env(), capture_output=True, text=True, check=False)
    check(probe.returncode == 0, "validator_policy_check_refuses_cross_policy_stage", probe.stdout + probe.stderr)

    # ---- rerun valid pass, then compiler identity refusals ----
    proc, entries, doc, result_path = run_gated("pass")
    check(proc.returncode == 0 and doc and doc.get("status") == "PASS", "second_pass_valid_for_compiler_tests", (proc.stdout + proc.stderr)[-800:])
    fake_orig = FAKE_BLOOD.read_bytes()
    try:
        FAKE_BLOOD.write_bytes(fake_orig + b"\n# mismatch\n")
        vproc = validate_cli()
        check(vproc.returncode == 2 and "REFUSE compiler_mismatch" in vproc.stdout + vproc.stderr, "validator_refuses_actual_compiler_mismatch", vproc.stdout + vproc.stderr)
        proc2, entries2, doc2, _ = run_gated("pass")
        check(proc2.returncode == 2 and "compiler sha256 differs from pinned" in proc2.stderr and entries2 == [], "runner_refuses_compiler_sha_mismatch", proc2.stderr)
    finally:
        FAKE_BLOOD.write_bytes(fake_orig)
    pins_path = ISO_WORK / "pins.json"
    pins_orig = pins_path.read_bytes()
    try:
        pins_bad = json.loads(pins_orig.decode())
        pins_bad["compiler"]["version"] = "0.0.22"
        pins_path.write_text(json.dumps(pins_bad, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        vproc = validate_cli()
        check(vproc.returncode == 2 and "REFUSE compiler_mismatch" in vproc.stdout + vproc.stderr, "validator_refuses_pinned_version_mismatch", vproc.stdout + vproc.stderr)
        proc2, entries2, doc2, _ = run_gated("pass")
        check(proc2.returncode == 2 and "canonical pinned compiler pin mismatch" in proc2.stderr and entries2 == [], "runner_refuses_compiler_version_mismatch", proc2.stderr)
    finally:
        pins_path.write_bytes(pins_orig)

    # ---- direct invocation refused outside heavy gate ----
    direct = subprocess.run(
        [sys.executable, "-B", str(ISO_SCRIPTS / "run_gated.py")],
        cwd=str(ISO_ROOT),
        env=base_env(),
        capture_output=True,
        text=True,
        check=False,
    )
    check(direct.returncode == 2 and "must run through coordination/scripts/heavy_job.py" in direct.stderr, "runner_refuses_direct_invocation", direct.stderr)

    # ---- warm-only execution safeguards --------------------------------
    runner_source = (ISO_SCRIPTS / "run_gated.py").read_text(encoding="utf-8")
    for token in (
        "compiler sha256 differs from pinned Blood 0.0.23",
        "canonical pinned compiler pin mismatch",
        "inside_lane_tree",
        "BLOODOS_HEAVY_SERIAL",
        "coordination/scripts/heavy_job.py",
        "CACHE_ENV_KEYS",
        "shutil.copytree",
    ):
        check(token in runner_source, f"warm_runner_token:{token.replace(' ', '_')}")
    for token in ("qemu-system", "qemu_status", "gated_acceptance", "provision", "apt-get", "cargo", "clang", "shell=True"):
        check(token not in runner_source, f"warm_runner_absent:{token}")
    escaped_env = base_env(
        {
            "BLOODOS_HEAVY_SERIAL": "1",
            "BLOODOS_TOOLCHAIN": str(ISO_WORK / "stage"),
        }
    )
    escaped_tool = subprocess.run(
        [sys.executable, "-B", str(ISO_SCRIPTS / "run_gated.py")],
        cwd=str(ISO_ROOT),
        env=escaped_env,
        capture_output=True,
        text=True,
        check=False,
    )
    check(
        escaped_tool.returncode == 2 and "escapes checkout .bloodos tree" in escaped_tool.stderr,
        "runner_refuses_out_of_tree_toolchain",
        escaped_tool.stderr,
    )
    escaped_blood_env = base_env(
        {
            "BLOODOS_HEAVY_SERIAL": "1",
            "BLOOD": str(ISO_WORK / "stage/fake-blood"),
        }
    )
    escaped_blood = subprocess.run(
        [sys.executable, "-B", str(ISO_SCRIPTS / "run_gated.py")],
        cwd=str(ISO_ROOT),
        env=escaped_blood_env,
        capture_output=True,
        text=True,
        check=False,
    )
    check(
        escaped_blood.returncode == 2 and "escapes checkout .bloodos tree" in escaped_blood.stderr,
        "runner_refuses_out_of_tree_blood_binary",
        escaped_blood.stderr,
    )

    # ---- post-run parent input mutation is detected --------------------
    input_path = ISO_ROOT / "components/sessions/sessions.blood"
    input_orig = input_path.read_bytes()
    try:
        proc, entries, doc, result_path = run_gated("parent_input_mutate")
        check(
            proc.returncode == 1
            and doc is not None
            and doc.get("status") == "FAIL"
            and "published/package inputs changed during gated run" in proc.stderr,
            "runner_detects_parent_input_mutation",
            (proc.stdout + proc.stderr)[-1200:],
        )
        check(no_scratch_left(), "parent_input_mutation_scratch_removed")
    finally:
        input_path.write_bytes(input_orig)

    # ---- actual parent lane read-only and UNRUN preserved ----
    check(tree_hashes(SOURCE_WORK) == parent_work_before, "actual_parent_package_untouched")
    check(tree_hashes(SOURCE_COMPONENTS) == parent_components_before, "actual_components_sessions_untouched")
    check(not (SOURCE_WORK / "evidence/gated").exists(), "actual_parent_evidence_gated_still_absent")
    status_text = (SOURCE_WORK / "STATUS.md").read_text(encoding="utf-8")
    check("UNRUN" in status_text, "actual_parent_unrun_preserved")

    print("verification/sessions/bounded-storage mocked gated audit")
    print(f"scope: isolated copy {ISO_WORK.relative_to(ROOT)} + mocked Blood commands only; no compiler/build/QEMU/scope/Git")
    print("\n".join(CHECKS))
    if FAILURES:
        print(f"FAILURES: {len(FAILURES)}")
        print("\n".join(FAILURES))
        return 1
    print(f"ALL {len(CHECKS)} CHECKS PASSED")
    return 0


if __name__ == "__main__":
    try:
        rc = main()
    finally:
        if TEST_ROOT.exists():
            shutil.rmtree(TEST_ROOT)
    raise SystemExit(rc)
