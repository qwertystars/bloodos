#!/usr/bin/env python3
"""Permanent portability and seven-gap mutation regressions for bounded-storage.

Runs only in a disposable checkout-local scratch tree and never touches tracked
files, executes the pinned Blood binary, builds, uses QEMU/scopes, writes Git,
or delegates. The pinned compiler is only read/hardlinked for hash checks; the
G5 child uses a Python fake command. These are synthetic controls only, not
runtime evidence.
"""
from __future__ import annotations

import hashlib
import json
import os
import pwd
import shutil
import stat
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True

SOURCE_WORK = Path(__file__).resolve().parents[1]
ROOT = SOURCE_WORK.parents[2]
if ROOT / "verification" / "sessions" / "bounded-storage" != SOURCE_WORK:
    raise SystemExit("cannot locate checkout root")
SOURCE_COMPONENTS = ROOT / "components" / "sessions"
SOURCE_COMPILER = (
    ROOT
    / ".bloodos"
    / "toolchains"
    / "bloodos-toolchain"
    / "v0.0.23"
    / "blood"
)
TEST_ROOT = Path(
    os.environ.get(
        "BOUNDED_STORAGE_PORTABILITY_TEST_ROOT",
        str(ROOT / ".bloodos" / "work" / "bounded-storage-portability-regression"),
    )
).resolve()
_allowed_test_root = (ROOT / ".bloodos").resolve()
try:
    _rel_test_root = TEST_ROOT.relative_to(_allowed_test_root)
except ValueError as exc:  # pragma: no cover - defensive guard
    raise SystemExit(f"test scratch must stay inside checkout .bloodos: {exc}") from exc
if _rel_test_root.parts[:1] == ("private",):
    raise SystemExit("test scratch may not use the private tree")
PACKAGE_REL = Path("verification/sessions/bounded-storage")
COMPONENTS_REL = Path("components/sessions")
INJECTED_ENV = {
    "BLOOD_CC": "/outside/cc",
    "BLOOD_LLVM_DLL": "/outside/llvm.so",
    "BLOOD_MUSL_SYSROOT": "/outside/sysroot",
    "BLOOD_DB": "/outside/db",
    "BLOOD_DAEMON": "/outside/daemon",
    "BLOOD_DEV_CC": "/outside/devcc",
    "BLOOD_STDLIB": "/outside/stdlib",
    "BLOOD_RT_NOCACHE": "1",
    "BLOODOS_STALE": "/outside/stale",
    "PYTHONPATH": "/outside/py",
    "LD_LIBRARY_PATH": "/outside/lib",
    "BASH_ENV": "/outside/bash_env",
    "ENV": "/outside/env",
}
TRACE_KEYS = sorted(
    set(INJECTED_ENV)
    | {
        "PWD", "HOME", "TMPDIR", "TMP", "TEMP", "XDG_CACHE_HOME",
        "BLOODOS_WORKSPACE_ROOT", "BLOODOS_TOOLCHAIN", "BLOOD",
        "BLOOD_JOBS", "BLOOD_THREADS", "BLOOD_CACHE_DIR", "BLOOD_PKG_CACHE",
        "BLOOD_OBJ_CACHE", "BLOOD_STD_STORE",
    }
)
FAKE_BLOOD = r'''#!/usr/bin/env python3
import json, os, sys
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
rest = argv[2:] if len(argv) >= 2 and argv[0] == "--db" else argv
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
    record = {
        "variant": variant,
        "command": command,
        "cwd": str(cwd),
        "env": {key: os.environ.get(key) for key in TRACE_KEYS_JSON},
    }
    with open(trace, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, sort_keys=True) + "\n")
expected = {"published_host": 30, "ready": 37, "quota_release": 44}
if command == "check":
    sys.stdout.write("ok: check\n")
elif command == "lint":
    sys.stdout.write("ok: 0 lint findings\n")
else:
    total = expected[variant]
    sys.stdout.write(
        "ok listed=0 picked={t} executed={t} passed={t} "
        "failed=0 skipped=0 refused=0\n".format(t=total)
    )
'''
CHECKS: list[str] = []
FAILURES: list[str] = []


def check(ok: bool, label: str, detail: str = "") -> None:
    if ok:
        CHECKS.append(f"PASS {label}")
    else:
        FAILURES.append(f"FAIL {label}: {detail}")


def sha_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def prepare_case(name: str, real_compiler: bool = True) -> Path:
    case = TEST_ROOT / "cases" / name
    if case.exists():
        shutil.rmtree(case)
    (case / "verification" / "sessions").mkdir(parents=True)
    (case / "components").mkdir(parents=True)
    shutil.copytree(SOURCE_WORK, case / PACKAGE_REL, symlinks=False)
    shutil.copytree(SOURCE_COMPONENTS, case / COMPONENTS_REL, symlinks=False)
    tool = case / ".bloodos/toolchains/bloodos-toolchain/v0.0.23"
    tool.mkdir(parents=True, exist_ok=True)
    (case / ".bloodos/tmp").mkdir(parents=True, mode=0o700, exist_ok=True)
    (case / ".bloodos/tmp").chmod(0o700)
    if real_compiler:
        if not SOURCE_COMPILER.is_file() or SOURCE_COMPILER.is_symlink():
            raise RuntimeError("pinned compiler missing for read-only hash checks")
        os.link(SOURCE_COMPILER, tool / "blood")
    return case


def cleanup_case(case: Path) -> None:
    if case.exists():
        shutil.rmtree(case)


def base_env(case: Path) -> dict[str, str]:
    env = os.environ.copy()
    env.pop("BLOODOS_HEAVY_SERIAL", None)
    for key in INJECTED_ENV:
        env.pop(key, None)
    env["TMPDIR"] = str(case / ".bloodos/tmp")
    env["TMP"] = env["TMPDIR"]
    env["TEMP"] = env["TMPDIR"]
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def run(argv: list[str], cwd: Path, env: dict[str, str], timeout: int = 300) -> subprocess.CompletedProcess:
    return subprocess.run(
        argv,
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def first_failure(text: str, prefix: str = "FAIL ") -> str:
    for line in text.splitlines():
        if line.startswith(prefix):
            return line
    tail = [line for line in text.splitlines() if line.strip()]
    return tail[-1] if tail else ""


def test_g1_identity_pinning() -> None:
    case = prepare_case("g1-identity")
    env = base_env(case)
    try:
        path = case / COMPONENTS_REL / "sessions_tests.blood"
        text = path.read_text(encoding="utf-8")
        old = 'test "headless sessions start without a display while the human owns the main display"'
        new = 'test "headless sessions start without a display while the human owns the main display [renamed]"'
        if text.count(old) != 1:
            raise RuntimeError("G1 mutation anchor mismatch")
        path.write_text(text.replace(old, new, 1), encoding="utf-8")
        snap = run([sys.executable, "-B", str(case / PACKAGE_REL / "scripts/make_snapshot.py")], case, env)
        pins = run([sys.executable, "-B", str(case / PACKAGE_REL / "scripts/make_pins.py")], case, env)
        verify = run([sys.executable, "-B", str(case / PACKAGE_REL / "scripts/verify_lightweight.py")], case, env)
        out = verify.stdout + verify.stderr
        check(snap.returncode == 0 and pins.returncode == 0, "g1_owner_regeneration", snap.stderr + pins.stderr)
        check(
            verify.returncode == 1
            and "FAIL fixture_discovery" in out
            and "missing discovered test" in out
            and "unexpected discovered test" in out,
            "g1_renamed_unpinned_identity_refused",
            first_failure(out),
        )
    finally:
        cleanup_case(case)


def make_live_result(case: Path, env: dict[str, str]) -> Path:
    code = r'''
import sys
from pathlib import Path
sys.path.insert(0, str(Path.cwd() / "verification/sessions/bounded-storage/scripts"))
import compare_lib as lib
comp = lib.load_manifest(); pins = lib.load_pins()
inputs = lib.collect_inputs(comp); stage_sha = lib.stage_manifest_sha()
doc = lib.synthetic_pass_result(comp, pins, inputs, stage_sha)
gated = lib.EVIDENCE / "gated"
if gated.exists() or gated.is_symlink():
    import shutil
    shutil.rmtree(gated) if not gated.is_symlink() else gated.unlink()
gated.mkdir(parents=True, exist_ok=True)
for variant in comp["variants"]:
    name = variant["name"]; total = variant["expected_tests"]
    for command in lib.REQUIRED_COMMANDS:
        body = lib.synthetic_log_body(name, command, total, pins["compiler"]["sha256"], stage_sha)
        (gated / f"{name}-{command}.log").write_text(body, encoding="utf-8")
        rec = doc["variants"][name]["commands"][command]
        rec["log_sha256"] = lib.sha256_bytes(body.encode("utf-8"))
        rec["log_bytes"] = len(body.encode("utf-8"))
        rec["elapsed_s"] = 0.0
lib.write_json(gated / "results.json", doc)
print(gated / "results.json")
'''
    proc = run([sys.executable, "-B", "-c", code], case, env)
    if proc.returncode != 0:
        raise RuntimeError(f"make_live_result failed: {proc.stdout}\n{proc.stderr}")
    return case / PACKAGE_REL / "evidence/gated/results.json"


def validate(case: Path, env: dict[str, str], results: Path) -> subprocess.CompletedProcess:
    return run(
        [
            sys.executable, "-B",
            str(case / PACKAGE_REL / "scripts/validate_results.py"),
            "--results", str(results),
        ],
        case,
        env,
    )


def test_g2_g3_g4_log_validation() -> None:
    # G2: extra/stale gated log entry.
    case = prepare_case("g2-extra-log")
    env = base_env(case)
    try:
        results = make_live_result(case, env)
        positive = validate(case, env, results)
        check(positive.returncode == 0 and "ACCEPT" in positive.stdout, "g2_positive_control", positive.stdout + positive.stderr)
        (results.parent / "legacy-stale.log").write_text("stale\n", encoding="utf-8")
        mutated = validate(case, env, results)
        out = mutated.stdout + mutated.stderr
        check(
            mutated.returncode == 2 and "REFUSE unexpected_log_entry: legacy-stale.log" in out,
            "g2_unexpected_log_refused",
            first_failure(out, "REFUSE "),
        )
    finally:
        cleanup_case(case)

    # G3: stale elapsed header with refreshed hash.
    case = prepare_case("g3-elapsed")
    env = base_env(case)
    try:
        results = make_live_result(case, env)
        positive = validate(case, env, results)
        check(positive.returncode == 0 and "ACCEPT" in positive.stdout, "g3_positive_control", positive.stdout + positive.stderr)
        log = results.parent / "ready-lint.log"
        text = log.read_text(encoding="utf-8")
        if "elapsed_s=0.00" not in text:
            raise RuntimeError("G3 mutation anchor mismatch")
        log.write_text(text.replace("elapsed_s=0.00", "elapsed_s=12.34", 1), encoding="utf-8")
        doc = json.loads(results.read_text(encoding="utf-8"))
        rec = doc["variants"]["ready"]["commands"]["lint"]
        rec["log_sha256"] = sha_file(log)
        rec["log_bytes"] = log.stat().st_size
        rec["elapsed_s"] = 0.0
        results.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        mutated = validate(case, env, results)
        out = mutated.stdout + mutated.stderr
        check(
            mutated.returncode == 2 and "REFUSE log_elapsed_mismatch: ready/lint" in out,
            "g3_elapsed_header_refused",
            first_failure(out, "REFUSE "),
        )
    finally:
        cleanup_case(case)

    # G4: symlinked evidence/gated directory.
    case = prepare_case("g4-symlink")
    env = base_env(case)
    try:
        results = make_live_result(case, env)
        positive = validate(case, env, results)
        check(positive.returncode == 0 and "ACCEPT" in positive.stdout, "g4_positive_control", positive.stdout + positive.stderr)
        gated = results.parent
        real = gated.parent / "gated-real"
        gated.rename(real)
        gated.symlink_to(real.name, target_is_directory=True)
        mutated = validate(case, env, gated / "results.json")
        out = mutated.stdout + mutated.stderr
        check(
            mutated.returncode == 2
            and "REFUSE unsafe_result_layout: result evidence/gated directory is a symlink" in out,
            "g4_symlinked_gated_dir_refused",
            first_failure(out, "REFUSE "),
        )
    finally:
        cleanup_case(case)


def test_g5_child_env_containment() -> None:
    case = prepare_case("g5-env", real_compiler=False)
    env = base_env(case)
    try:
        blood = case / ".bloodos/toolchains/bloodos-toolchain/v0.0.23/blood"
        blood.write_text(FAKE_BLOOD.replace("TRACE_KEYS_JSON", json.dumps(TRACE_KEYS)), encoding="utf-8")
        blood.chmod(0o755)
        pins_path = case / PACKAGE_REL / "pins.json"
        pins = json.loads(pins_path.read_text(encoding="utf-8"))
        pins["compiler"] = {"version": "0.0.23", "sha256": sha_file(blood)}
        pins_path.write_text(json.dumps(pins, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        trace = case / "mock-env-trace.jsonl"
        env.update(INJECTED_ENV)
        env.update({"BLOODOS_HEAVY_SERIAL": "1", "MOCK_BLOOD_TRACE": str(trace)})
        proc = run(
            [sys.executable, "-B", str(case / PACKAGE_REL / "scripts/run_gated.py")],
            case,
            env,
            timeout=300,
        )
        check(proc.returncode == 0, "g5_mocked_gated_pass", (proc.stdout + proc.stderr)[-1000:])
        entries = []
        if trace.is_file():
            entries = [json.loads(line) for line in trace.read_text(encoding="utf-8").splitlines() if line.strip()]
        leaked = sorted({k for entry in entries for k in INJECTED_ENV if entry["env"].get(k) is not None})
        pwd_bad = [entry for entry in entries if entry["env"].get("PWD") != entry["cwd"]]
        check(
            len(entries) == 12 and not leaked and not pwd_bad,
            "g5_no_env_leak_and_pwd_pinned",
            f"entries={len(entries)} leaked={leaked} pwd_bad={len(pwd_bad)}",
        )
        check(
            all(
                entry["env"].get("BLOODOS_WORKSPACE_ROOT") == str(case)
                and entry["env"].get("BLOODOS_TOOLCHAIN") == str(case / ".bloodos/toolchains/bloodos-toolchain")
                and entry["env"].get("BLOOD") == str(blood)
                and entry["env"].get("BLOOD_JOBS") == "1"
                and entry["env"].get("BLOOD_THREADS") == "1"
                and entry["env"].get("BLOOD_CACHE_DIR") is None
                for entry in entries
            )
            and len(entries) == 12,
            "g5_explicit_child_env_preserved",
            str(entries[:1]),
        )
    finally:
        cleanup_case(case)


def test_g6_home_portability_and_negative_privacy() -> None:
    # Fast shared-predicate checks under synthetic/gate-like HOME and symlink alias.
    probe = r'''
import json, os, sys
from pathlib import Path
sys.path.insert(0, str(Path.cwd() / "verification/sessions/bounded-storage/scripts"))
import compare_lib as lib
pw = __import__("pwd").getpwuid(os.getuid())
real_home = pw.pw_dir
user = pw.pw_name
generic = user.lower() in lib.GENERIC_HOST_USER_NAMES
expected_true = [real_home + "/private", "/home/" + user + "/private", "USER=" + user, user + "@host"]
if len(user) >= 4 and not generic:
    expected_true.append(user)
expected_false = ["home", "tmp", "contract-provider-candidate"]
bad = []
for text in expected_true:
    if not lib.contains_host_identity(text):
        bad.append({"text": text, "want": True})
for text in expected_false:
    if lib.contains_host_identity(text):
        bad.append({"text": text, "want": False})
safe_label = lib._safe_log_label("evidence/gated/published_host-check.log")
unsafe_label = lib._safe_log_label(real_home + "/private/results.json")
print(json.dumps({"bad": bad, "safe_label": safe_label, "unsafe_label": unsafe_label}, sort_keys=True))
raise SystemExit(0 if not bad and safe_label and not unsafe_label else 1)
'''
    case = prepare_case("g6-predicate")
    env = base_env(case)
    try:
        homes = case / ".bloodos/synthetic-homes"
        gate_like = case / ".bloodos" / "work" / "heavy-job" / "home"
        gate_like.mkdir(parents=True)
        target = homes / "target"
        target.mkdir(parents=True)
        alias_parent = homes / "alias-parent"
        alias_parent.mkdir(parents=True)
        alias = alias_parent / "home"
        alias.symlink_to(target.name, target_is_directory=True)
        for label, home in (("gate-like", gate_like), ("home-alias", alias), ("tmp", homes / "tmp")):
            if label == "tmp":
                home.mkdir(parents=True)
            case_env = dict(env)
            case_env["HOME"] = str(home)
            proc = run([sys.executable, "-B", "-c", probe], case, case_env)
            check(proc.returncode == 0, f"g6_privacy_predicate:{label}", proc.stdout + proc.stderr)
        # Symlink alias resolved target is still a forbidden host path while basename prose is not.
        alias_probe = r'''
import json, os, sys
from pathlib import Path
sys.path.insert(0, str(Path.cwd() / "verification/sessions/bounded-storage/scripts"))
import compare_lib as lib
alias = Path(os.environ["HOME"])
resolved = alias.resolve()
ok = (
    not lib.contains_host_identity(alias.name)
    and lib.contains_host_identity(str(alias) + "/private")
    and lib.contains_host_identity(str(resolved) + "/private")
)
print(json.dumps({"ok": ok, "paths": sorted(lib.host_identity_paths())}, sort_keys=True))
raise SystemExit(0 if ok else 1)
'''
        case_env = dict(env)
        case_env["HOME"] = str(alias)
        alias_proc = run([sys.executable, "-B", "-c", alias_probe], case, case_env)
        check(alias_proc.returncode == 0, "g6_symlink_alias_resolved_path_refused", alias_proc.stdout + alias_proc.stderr)
        # End-to-end host path/username leak in a gated log must be refused.
        results = make_live_result(case, env)
        log = results.parent / "published_host-check.log"
        pw = pwd.getpwuid(os.getuid())
        log.write_text(
            log.read_text(encoding="utf-8") + f"\n{pw.pw_dir}/private {pw.pw_name}\n",
            encoding="utf-8",
        )
        doc = json.loads(results.read_text(encoding="utf-8"))
        rec = doc["variants"]["published_host"]["commands"]["check"]
        rec["log_sha256"] = sha_file(log)
        rec["log_bytes"] = log.stat().st_size
        results.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        mutated = validate(case, env, results)
        out = mutated.stdout + mutated.stderr
        check(
            mutated.returncode == 2
            and "REFUSE unsafe_log_content: published_host/check host path/user leak" in out,
            "g6_negative_host_log_refused",
            first_failure(out, "REFUSE "),
        )
    finally:
        cleanup_case(case)

    # Full lightweight verification under the heavy-gate-like HOME basename.
    case = prepare_case("g6-full-lightweight")
    env = base_env(case)
    try:
        home = case / ".bloodos" / "work" / "heavy-job" / "home"
        home.mkdir(parents=True)
        env["HOME"] = str(home)
        proc = run([sys.executable, "-B", str(case / PACKAGE_REL / "scripts/verify_lightweight.py")], case, env)
        check(
            proc.returncode == 0 and "ALL CHECKS PASSED" in proc.stdout,
            "g6_full_lightweight_gate_like_home_passes",
            (proc.stdout + proc.stderr)[-1200:],
        )
    finally:
        cleanup_case(case)


def test_g7_executable_mode_drift() -> None:
    case = prepare_case("g7-mode")
    env = base_env(case)
    try:
        scripts = case / PACKAGE_REL / "scripts"
        for name in ("make_snapshot.py", "verify_snapshot.py"):
            (scripts / name).chmod(0o644)
        proc = run([sys.executable, "-B", str(scripts / "verify_lightweight.py")], case, env)
        out = proc.stdout + proc.stderr
        check(
            proc.returncode == 1
            and "FAIL executable_mode:make_snapshot.py" in out
            and "FAIL executable_mode:verify_snapshot.py" in out,
            "g7_mode_drift_refused",
            first_failure(out),
        )
    finally:
        cleanup_case(case)


def test_symlink_base_ancestor_refused() -> None:
    case = prepare_case("symlink-base")
    env = base_env(case)
    try:
        code = r'''
import json, sys
from pathlib import Path
sys.path.insert(0, str(Path.cwd() / "verification/sessions/bounded-storage/scripts"))
import compare_lib as lib
comp = lib.load_manifest(); pins = lib.load_pins()
inputs = lib.collect_inputs(comp); stage_sha = lib.stage_manifest_sha()
gated_real = lib.EVIDENCE / "symlink-base-real" / "base" / "evidence" / "gated"
gated_real.mkdir(parents=True, exist_ok=True)
doc = lib.synthetic_pass_result(comp, pins, inputs, stage_sha)
for variant in comp["variants"]:
    name = variant["name"]; total = variant["expected_tests"]
    for command in lib.REQUIRED_COMMANDS:
        body = lib.synthetic_log_body(name, command, total, pins["compiler"]["sha256"], stage_sha)
        (gated_real / f"{name}-{command}.log").write_text(body, encoding="utf-8")
lib.write_json(gated_real / "results.json", doc)
link_parent = lib.EVIDENCE / "symlink-base"
link_parent.symlink_to(gated_real.parents[2], target_is_directory=True)
results = link_parent / "base" / "evidence" / "gated" / "results.json"
refusals = lib.validate_results_file(results, comp, lib.load_outcomes(), pins, inputs, stage_sha)
print(json.dumps(refusals, sort_keys=True))
ok = any("contains a symlink" in item for item in refusals)
raise SystemExit(0 if ok else 1)
'''
        proc = run([sys.executable, "-B", "-c", code], case, env)
        check(proc.returncode == 0, "symlink_base_ancestor_refused", proc.stdout + proc.stderr)
    finally:
        cleanup_case(case)


def main() -> int:
    if TEST_ROOT.exists():
        shutil.rmtree(TEST_ROOT)
    (TEST_ROOT / "tmp").mkdir(parents=True, mode=0o700)
    try:
        test_g1_identity_pinning()
        test_g2_g3_g4_log_validation()
        test_g5_child_env_containment()
        test_g6_home_portability_and_negative_privacy()
        test_g7_executable_mode_drift()
        test_symlink_base_ancestor_refused()
    finally:
        if TEST_ROOT.exists():
            shutil.rmtree(TEST_ROOT)
    print("verification/sessions/bounded-storage portability regression audit")
    print(f"scope: isolated copy {TEST_ROOT.relative_to(ROOT)} + mocked Blood commands only; no compiler execution")
    print("\n".join(CHECKS))
    if FAILURES:
        print(f"FAILURES: {len(FAILURES)}")
        print("\n".join(FAILURES))
        return 1
    print(f"ALL {len(CHECKS)} CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
