#!/usr/bin/env python3
"""Permanent private XDG/cache binding regressions for bounded-storage.

Runs only in disposable checkout-local scratch trees and never touches tracked
files, executes the pinned Blood binary, builds, uses QEMU/scopes, writes Git,
or delegates. The pinned compiler is only read/hardlinked for hash checks; all
gated controls use a Python fake compiler. Synthetic controls only, not runtime
evidence.
"""
from __future__ import annotations

import hashlib
import json
import os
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
TEST_ROOT = Path(
    os.environ.get(
        "BOUNDED_STORAGE_PRIVATE_CACHE_TEST_ROOT",
        str(ROOT / ".bloodos" / "work" / "bounded-storage-private-cache-regression"),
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
EXPECTED = {"published_host": 30, "ready": 37, "quota_release": 44}
REQUIRED_COMMANDS = ["check", "lint", "vm", "native"]
CACHE_ENV_KEYS = ("BLOOD_CACHE_DIR", "BLOOD_PKG_CACHE", "BLOOD_OBJ_CACHE", "BLOOD_STD_STORE")
TRACE_KEYS = (
    "HOME", "TMPDIR", "TMP", "TEMP", "XDG_CACHE_HOME", "PWD",
    "BLOODOS_WORKSPACE_ROOT", "BLOODOS_TOOLCHAIN", "BLOOD",
    "BLOOD_JOBS", "BLOOD_THREADS", "BLOOD_CACHE_DIR", "BLOOD_PKG_CACHE",
    "BLOOD_OBJ_CACHE", "BLOOD_STD_STORE",
)
CHECKS: list[str] = []
FAILURES: list[str] = []

FAKE_BLOOD = r'''#!/usr/bin/env python3
import json, os, stat, sys
from pathlib import Path
sys.dont_write_bytecode = True
cwd = Path(os.getcwd())
scratch = cwd.parent
root = Path(os.environ.get("BLOODOS_WORKSPACE_ROOT", str(cwd)))
variant = cwd.name[4:] if cwd.name.startswith("run-") else cwd.name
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
mode = os.environ.get("MOCK_MODE", "pass")
trace = os.environ.get("MOCK_TRACE")
xdg = os.environ.get("XDG_CACHE_HOME")
xdg_path = Path(xdg) if xdg else None
xdg_info = {
    "value": xdg,
    "exists": bool(xdg_path and xdg_path.exists()),
    "is_dir": bool(xdg_path and xdg_path.is_dir()),
    "symlink": bool(xdg_path and xdg_path.is_symlink()),
    "mode": None,
    "uid": None,
    "resolved": None,
    "abspath_matches": False,
    "contained": False,
}
if xdg_path is not None and xdg_path.is_dir() and not xdg_path.is_symlink():
    st = xdg_path.stat()
    xdg_info["mode"] = oct(stat.S_IMODE(st.st_mode))
    xdg_info["uid"] = st.st_uid
    xdg_info["resolved"] = str(xdg_path.resolve())
    xdg_info["abspath_matches"] = xdg_path.resolve() == Path(os.path.abspath(xdg))
    try:
        xdg_info["contained"] = xdg_path.resolve().parent == scratch.resolve()
    except Exception:
        xdg_info["contained"] = False
env = {key: os.environ.get(key) for key in __TRACE_KEYS__}
record = {
    "variant": variant,
    "command": command,
    "cwd": str(cwd),
    "argv": argv,
    "env": env,
    "xdg": xdg_info,
    "scratch_cache_exists": (scratch / "cache").is_dir(),
    "scratch_pkgcache_exists": (scratch / "cache/pkgcache").is_dir(),
}
if trace:
    with open(trace, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, sort_keys=True) + "\n")
if mode == "fallback" and variant == "published_host" and command == "check":
    sys.stderr.write(
        'blood: ignoring cache directory "/outside/cache" '
        "(writable by group or others; remove write permission with chmod go-w); "
        'using "/tmp/blood-external-cache"\n'
    )
if mode == "mutate_xdg_mode" and variant == "published_host" and command == "check":
    (scratch / "xdg").chmod(0o755)
if mode == "mutate_xdg_symlink" and variant == "published_host" and command == "check":
    target = Path(os.environ["MOCK_OUTSIDE_TARGET"])
    target.mkdir(mode=0o700, exist_ok=True)
    xdg_dir = scratch / "xdg"
    xdg_dir.rmdir()
    xdg_dir.symlink_to(target, target_is_directory=True)
if mode == "mutate_xdg_last" and variant == "quota_release" and command == "native":
    (scratch / "xdg").chmod(0o755)
if mode == "mutate_base_last" and variant == "quota_release" and command == "native":
    root = Path(os.environ.get("BLOODOS_WORKSPACE_ROOT", str(cwd)))
    (root / ".bloodos/tmp").chmod(0o755)
if command == "check":
    sys.stdout.write("ok: check\n")
elif command == "lint":
    sys.stdout.write("ok: 0 lint findings\n")
else:
    total = __EXPECTED__[variant]
    sys.stdout.write(
        f"ok listed=0 picked={total} executed={total} passed={total} "
        "failed=0 skipped=0 refused=0\n"
    )
'''


def check(ok: bool, label: str, detail: str = "") -> None:
    if ok:
        CHECKS.append(f"PASS {label}")
    else:
        FAILURES.append(f"FAIL {label}: {detail}")


def sha_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def tree_hashes(root: Path) -> dict[str, str]:
    out = {}
    for path in sorted(root.rglob("*")):
        if path.is_file() and not path.is_symlink():
            out[path.relative_to(root).as_posix()] = sha_file(path)
    return out


def base_env(case: Path, extra: dict[str, str] | None = None) -> dict[str, str]:
    env = os.environ.copy()
    for key in list(env):
        if key.startswith(("BLOOD_", "BLOODOS_", "PYTHON", "LD_")) or key in (
            "BASH_ENV", "ENV",
        ):
            env.pop(key, None)
    gate_home = case / ".bloodos" / "work" / "heavy-job" / "home"
    gate_cache = case / ".bloodos/cache/heavy-job"
    gate_tmp = case / ".bloodos/tmp"
    for path in (gate_home, gate_cache):
        path.mkdir(parents=True, mode=0o700, exist_ok=True)
        if not path.is_symlink():
            path.chmod(0o700)
    if not gate_tmp.exists():
        gate_tmp.mkdir(parents=True, mode=0o700)
    env.update(
        {
            "HOME": str(gate_home),
            "TMPDIR": str(gate_tmp),
            "TMP": str(gate_tmp),
            "TEMP": str(gate_tmp),
            "XDG_CACHE_HOME": str(gate_cache),
            "PYTHONDONTWRITEBYTECODE": "1",
        }
    )
    if extra:
        env.update(extra)
    return env


def prepare_case(name: str) -> Path:
    case = TEST_ROOT / "cases" / name
    if case.exists():
        shutil.rmtree(case)
    (case / "verification/sessions").mkdir(parents=True, mode=0o700)
    (case / "components").mkdir(parents=True, mode=0o700)
    shutil.copytree(SOURCE_WORK, case / PACKAGE_REL, symlinks=False)
    shutil.copytree(SOURCE_COMPONENTS, case / COMPONENTS_REL, symlinks=False)
    tool = case / ".bloodos/toolchains/bloodos-toolchain/v0.0.23"
    tool.mkdir(parents=True, mode=0o700)
    (case / ".bloodos/tmp").mkdir(parents=True, mode=0o700)
    (case / ".bloodos/tmp").chmod(0o700)
    fake = tool / "blood"
    fake.write_text(
        FAKE_BLOOD.replace("__TRACE_KEYS__", repr(list(TRACE_KEYS))).replace(
            "__EXPECTED__", repr(EXPECTED)
        ),
        encoding="utf-8",
    )
    fake.chmod(0o755)
    pins_path = case / PACKAGE_REL / "pins.json"
    pins = json.loads(pins_path.read_text(encoding="utf-8"))
    pins["compiler"] = {"version": "0.0.23", "sha256": sha_file(fake)}
    pins_path.write_text(json.dumps(pins, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    snap = run(
        [sys.executable, "-B", str(case / PACKAGE_REL / "scripts/make_snapshot.py")],
        case,
        base_env(case),
        timeout=120,
    )
    if snap.returncode != 0:
        raise RuntimeError("make_snapshot failed: " + snap.stdout + snap.stderr)
    return case


def cleanup_case(case: Path) -> None:
    if case.exists():
        shutil.rmtree(case)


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


def no_scratch_left(case: Path) -> bool:
    base = case / ".bloodos/tmp"
    if not base.is_dir():
        return True
    return not any(p.name.startswith("bounded-storage-gated-") for p in base.iterdir())


def run_gated_case(
    case: Path, mode: str = "pass", injected: dict[str, str] | None = None
) -> tuple[subprocess.CompletedProcess, list[dict], dict | None]:
    pkg = case / PACKAGE_REL
    gated = pkg / "evidence/gated"
    if gated.exists() and not gated.is_symlink():
        shutil.rmtree(gated)
    trace = case / f"trace-{mode}.jsonl"
    if trace.exists():
        trace.unlink()
    extra = {
        "BLOODOS_HEAVY_SERIAL": "1",
        "MOCK_MODE": mode,
        "MOCK_TRACE": str(trace),
    }
    if mode == "mutate_xdg_symlink":
        extra["MOCK_OUTSIDE_TARGET"] = str(case / "outside-target")
    if injected:
        extra.update(injected)
    proc = run(
        [sys.executable, "-B", str(pkg / "scripts/run_gated.py")],
        case,
        base_env(case, extra),
        timeout=300,
    )
    entries = []
    if trace.is_file():
        entries = [
            json.loads(line)
            for line in trace.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
    doc = None
    result_path = pkg / "evidence/gated/results.json"
    if result_path.is_file():
        doc = json.loads(result_path.read_text(encoding="utf-8"))
    return proc, entries, doc


def test_positive_private_xdg_binding() -> None:
    case = prepare_case("positive")
    try:
        injected = {key: f"/outside/audit/{key}" for key in CACHE_ENV_KEYS}
        proc, entries, doc = run_gated_case(case, "pass", injected)
        check(
            proc.returncode == 0
            and doc is not None
            and doc.get("status") == "PASS"
            and len(entries) == 12,
            "private_xdg_all_12_commands_pass",
            (proc.stdout + proc.stderr)[-1200:],
        )
        order = [(e["variant"], e["command"]) for e in entries]
        expected_order = [
            (variant, command)
            for variant in ("published_host", "ready", "quota_release")
            for command in REQUIRED_COMMANDS
        ]
        check(order == expected_order, "private_xdg_command_order", str(order))
        env_ok = True
        details: list[str] = []
        for entry in entries:
            scratch = Path(entry["cwd"]).parent
            env = entry["env"]
            want = {
                "HOME": str(scratch / "home"),
                "TMPDIR": str(scratch / "tmp"),
                "TMP": str(scratch / "tmp"),
                "TEMP": str(scratch / "tmp"),
                "XDG_CACHE_HOME": str(scratch / "xdg"),
                "PWD": entry["cwd"],
                "BLOODOS_WORKSPACE_ROOT": str(case),
            }
            for key, value in want.items():
                if env.get(key) != value:
                    env_ok = False
                    details.append(f"{entry['variant']}:{entry['command']}:{key}={env.get(key)!r}")
            for key in CACHE_ENV_KEYS:
                if env.get(key) is not None:
                    env_ok = False
                    details.append(f"{entry['variant']}:{entry['command']}:{key} present")
            xdg = entry["xdg"]
            if not (
                xdg["is_dir"]
                and not xdg["symlink"]
                and xdg["mode"] == "0o700"
                and xdg["uid"] == os.getuid()
                and xdg["abspath_matches"]
                and xdg["contained"]
                and xdg["resolved"] == str(scratch / "xdg")
                and not entry["scratch_cache_exists"]
                and not entry["scratch_pkgcache_exists"]
            ):
                env_ok = False
                details.append(f"{entry['variant']}:{entry['command']}:xdg={xdg}")
        check(
            env_ok,
            "private_xdg_env_ownership_containment_no_unused_cache",
            "; ".join(details[:10]),
        )
        check(no_scratch_left(case), "private_xdg_positive_scratch_removed")
    finally:
        cleanup_case(case)


def test_fallback_refused() -> None:
    case = prepare_case("fallback")
    try:
        proc, entries, doc = run_gated_case(case, "fallback")
        log = case / PACKAGE_REL / "evidence/gated/published_host-check.log"
        log_text = log.read_text(encoding="utf-8") if log.is_file() else ""
        check(
            proc.returncode == 1
            and doc is not None
            and doc.get("status") == "FAIL"
            and len(entries) == 1
            and "ignoring cache directory" in log_text
            and "refused compiler external cache fallback" in log_text
            and doc["variants"]["published_host"]["commands"]["check"]["exit"] == 2
            and no_scratch_left(case),
            "compiler_external_cache_fallback_refused",
            (proc.stdout + proc.stderr)[-1200:] + log_text[-500:],
        )
    finally:
        cleanup_case(case)


def test_mid_run_xdg_mutations_refused() -> None:
    for mode, token in (
        ("mutate_xdg_mode", "mode 0700"),
        ("mutate_xdg_symlink", "symlink"),
    ):
        case = prepare_case(mode)
        try:
            proc, entries, doc = run_gated_case(case, mode)
            out = proc.stdout + proc.stderr
            if mode == "mutate_xdg_symlink":
                target = case / "outside-target"
                target_ok = target.is_dir() and not target.is_symlink()
            else:
                target_ok = True
            check(
                proc.returncode == 2
                and len(entries) == 1
                and "cache binding refused" in proc.stderr
                and token in proc.stderr
                and no_scratch_left(case)
                and target_ok,
                f"mid_run_{mode}_refused_before_next_command",
                out[-1200:],
            )
        finally:
            cleanup_case(case)


def test_last_command_private_mutations_refused() -> None:
    for mode, token in (
        ("mutate_xdg_last", "per-job xdg must have mode 0700"),
        ("mutate_base_last", ".bloodos/tmp must have mode 0700"),
    ):
        case = prepare_case(mode)
        try:
            proc, entries, doc = run_gated_case(case, mode)
            out = proc.stdout + proc.stderr
            result_path = case / PACKAGE_REL / "evidence/gated/results.json"
            validator = (
                run(
                    [
                        sys.executable,
                        "-B",
                        str(case / PACKAGE_REL / "scripts" / "validate_results.py"),
                        "--results",
                        str(result_path),
                    ],
                    case,
                    base_env(case),
                    timeout=120,
                )
                if result_path.is_file()
                else None
            )
            check(
                proc.returncode == 1
                and len(entries) == 12
                and doc is not None
                and doc.get("status") == "FAIL"
                and "cache binding refused after gated commands" in proc.stderr
                and token in proc.stderr
                and validator is not None
                and validator.returncode == 2
                and "REFUSE status_not_pass: 'FAIL'" in validator.stdout + validator.stderr
                and no_scratch_left(case),
                f"last_command_{mode}_refused_after_commands",
                out[-1600:] + (validator.stdout + validator.stderr if validator else "no result"),
            )
        finally:
            cleanup_case(case)


def test_private_base_refusals() -> None:
    case = prepare_case("base-mode")
    try:
        base = case / ".bloodos/tmp"
        base.chmod(0o755)
        proc, entries, doc = run_gated_case(case, "pass")
        base.chmod(0o700)
        check(
            proc.returncode == 2
            and len(entries) == 0
            and "private cache guard failed" in proc.stderr
            and "mode 0700" in proc.stderr
            and no_scratch_left(case),
            "base_tmp_nonprivate_mode_refused_without_invocation",
            proc.stderr[-1200:],
        )
    finally:
        cleanup_case(case)
    case = prepare_case("base-symlink")
    try:
        base = case / ".bloodos/tmp"
        real = case / ".bloodos/tmp-real"
        base.rename(real)
        base.symlink_to(real, target_is_directory=True)
        proc, entries, doc = run_gated_case(case, "pass")
        base.unlink()
        real.rename(base)
        check(
            proc.returncode == 2
            and len(entries) == 0
            and "invalid checkout .bloodos/tmp" in proc.stderr
            and no_scratch_left(case),
            "base_tmp_symlink_refused_without_invocation",
            proc.stderr[-1200:],
        )
    finally:
        cleanup_case(case)


def test_helper_invariants() -> None:
    case = prepare_case("helpers")
    try:
        root2 = case / "helper-root2"
        (root2 / ".bloodos").mkdir(parents=True, mode=0o700)
        (root2 / ".bloodos").chmod(0o700)
        elsewhere = root2 / "elsewhere"
        elsewhere.mkdir(mode=0o700)
        code = r'''
import json, os, stat, sys
from pathlib import Path
sys.dont_write_bytecode = True
sys.path.insert(0, __SCRIPTS__)
import run_gated as rg
root = Path(__ROOT__)
scratch = Path(__SCRATCH__)
results = {}
def expect_error(name, fn, token):
    try:
        fn()
    except ValueError as exc:
        results[name] = {"error": str(exc), "ok": token in str(exc)}
    else:
        results[name] = {"error": None, "ok": False}
binding = rg.private_scratch_binding(scratch, root)
env = {
    "TMPDIR": binding["TMPDIR"], "TMP": binding["TMP"], "TEMP": binding["TEMP"],
    "HOME": binding["HOME"], "XDG_CACHE_HOME": binding["XDG_CACHE_HOME"],
}
results["valid_positive"] = {"ok": rg.validate_cache_binding(scratch, root, env) == binding}
xdg = scratch / "xdg"
xdg.chmod(0o755)
expect_error("xdg_mode_0755", lambda: rg.private_scratch_binding(scratch, root), "mode 0700")
xdg.chmod(0o700)
real = scratch / "xdg-real"
xdg.rename(real)
xdg.symlink_to(real, target_is_directory=True)
expect_error("xdg_symlink", lambda: rg.private_scratch_binding(scratch, root), "symlink")
xdg.unlink()
real.rename(xdg)
expect_error("wrong_uid", lambda: rg.private_scratch_binding(scratch, root, uid=os.getuid() + 1), "owned by the caller")
xdg.rmdir()
expect_error("missing_xdg", lambda: rg.private_scratch_binding(scratch, root), "missing or not a directory")
xdg.mkdir(mode=0o700)
xdg.chmod(0o700)
outside = root / ".bloodos" / "work" / "evil"
for name in ("tmp", "home", "xdg", "out", *[f"db-{n}" for n in rg.EXPECTED_NAMES]):
    p = outside / name
    p.mkdir(parents=True, mode=0o700, exist_ok=True)
    p.chmod(0o700)
outside.chmod(0o700)
expect_error("scratch_outside_tmp", lambda: rg.private_scratch_binding(outside, root), "escapes checkout .bloodos/tmp")
for key in rg.CACHE_ENV_KEYS:
    bad_env = dict(env)
    bad_env[key] = str(scratch / "cache")
    expect_error(f"env_explicit:{key}", lambda b=bad_env: rg.validate_cache_binding(scratch, root, b), "explicit cache override must be unset")
bad_env = dict(env)
bad_env["XDG_CACHE_HOME"] = str(outside / "xdg")
expect_error("env_xdg_mismatch", lambda: rg.validate_cache_binding(scratch, root, bad_env), "binding mismatch: XDG_CACHE_HOME")
bad_env = dict(env)
bad_env["HOME"] = str(outside / "home")
expect_error("env_home_mismatch", lambda: rg.validate_cache_binding(scratch, root, bad_env), "binding mismatch: HOME")
root2 = Path(__ROOT2__)
elsewhere = root2 / "elsewhere"
(root2 / ".bloodos/tmp").symlink_to(elsewhere, target_is_directory=True)
expect_error("base_tmp_symlink", lambda: rg.private_scratch_binding(elsewhere / "s", root2), "symlink")
(root2 / ".bloodos/tmp").unlink()
(root2 / ".bloodos/tmp").mkdir(mode=0o755)
expect_error("base_tmp_mode", lambda: rg.private_scratch_binding(elsewhere / "s", root2), "mode 0700")
print(json.dumps(results, sort_keys=True))
raise SystemExit(0 if all(v.get("ok") for v in results.values()) else 1)
'''
        root = case / "helper-root"
        (root / ".bloodos/tmp").mkdir(parents=True, mode=0o700)
        (root / ".bloodos/tmp").chmod(0o700)
        scratch = root / ".bloodos/tmp/bounded-storage-gated-helper"
        scratch.mkdir(mode=0o700)
        for name in ("tmp", "home", "xdg", "out", *[f"db-{n}" for n in EXPECTED]):
            sub = scratch / name
            sub.mkdir(mode=0o700)
            sub.chmod(0o700)
        scratch.chmod(0o700)
        script = (
            code.replace("__SCRIPTS__", repr(str(case / PACKAGE_REL / "scripts")))
            .replace("__ROOT__", repr(str(root)))
            .replace("__ROOT2__", repr(str(root2)))
            .replace("__SCRATCH__", repr(str(scratch)))
        )
        proc = run([sys.executable, "-B", "-c", script], case, base_env(case), timeout=120)
        results = {}
        if proc.returncode == 0 and proc.stdout.strip():
            try:
                results = json.loads(proc.stdout)
            except json.JSONDecodeError:
                results = {}
        expected_keys = {
            "valid_positive", "xdg_mode_0755", "xdg_symlink", "wrong_uid",
            "missing_xdg", "scratch_outside_tmp",
            "env_explicit:BLOOD_CACHE_DIR", "env_explicit:BLOOD_PKG_CACHE",
            "env_explicit:BLOOD_OBJ_CACHE", "env_explicit:BLOOD_STD_STORE",
            "env_xdg_mismatch", "env_home_mismatch",
            "base_tmp_symlink", "base_tmp_mode",
        }
        check(
            proc.returncode == 0
            and expected_keys <= set(results)
            and all(results[key].get("ok") for key in expected_keys),
            "private_helper_ownership_symlink_mode_path_env_invariants",
            proc.stdout + proc.stderr,
        )
    finally:
        cleanup_case(case)


def main() -> int:
    parent_work_before = tree_hashes(SOURCE_WORK)
    parent_components_before = tree_hashes(SOURCE_COMPONENTS)
    if TEST_ROOT.exists():
        shutil.rmtree(TEST_ROOT)
    (TEST_ROOT / "tmp").mkdir(parents=True, mode=0o700)
    try:
        test_positive_private_xdg_binding()
        test_fallback_refused()
        test_mid_run_xdg_mutations_refused()
        test_last_command_private_mutations_refused()
        test_private_base_refusals()
        test_helper_invariants()
    finally:
        if TEST_ROOT.exists():
            shutil.rmtree(TEST_ROOT)
    check(tree_hashes(SOURCE_WORK) == parent_work_before, "source_package_untouched")
    check(tree_hashes(SOURCE_COMPONENTS) == parent_components_before, "source_components_untouched")
    check(not (SOURCE_WORK / "evidence/gated").exists(), "source_evidence_gated_absent")
    print("verification/sessions/bounded-storage private XDG/cache regression audit")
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
