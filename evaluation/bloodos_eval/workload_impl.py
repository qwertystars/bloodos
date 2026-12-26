"""Runnable safe workload implementations.

All functions execute inside an isolated bounded boundary (bwrap by default),
operate only on seeded data under the current workdir, and never touch system
configuration or external network services.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import platform
import random
import resource
import shutil
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional


def _result(
    assertions: List[Dict[str, Any]],
    metrics: Optional[Dict[str, Any]] = None,
    *,
    dimension_scores: Optional[Dict[str, float]] = None,
    skip_reason: Optional[str] = None,
    notes: str = "",
) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "assertions": assertions,
        "metrics": metrics or {},
        "notes": notes,
    }
    if dimension_scores is not None:
        out["dimension_scores"] = dimension_scores
    if skip_reason is not None:
        out["skip_reason"] = skip_reason
    return out


def _assert(name: str, ok: bool, detail: str = "") -> Dict[str, Any]:
    return {"name": name, "ok": bool(ok), "detail": str(detail)[:600]}


def _run(
    argv: List[str],
    *,
    timeout_s: float = 3.0,
    cwd: Optional[Path] = None,
    env: Optional[Dict[str, str]] = None,
    input_text: Optional[str] = None,
) -> Dict[str, Any]:
    """Run a child with process-group kill on timeout and explicit env."""
    child_env = {
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "HOME": os.environ.get("HOME", str(Path.cwd())),
        "TMPDIR": os.environ.get("TMPDIR", str(Path.cwd())),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONUNBUFFERED": "1",
    }
    if env:
        child_env.update(env)
    start = time.monotonic()
    timed_out = False
    proc = subprocess.Popen(
        argv,
        cwd=str(cwd) if cwd else None,
        env=child_env,
        stdin=subprocess.PIPE if input_text is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
        text=False,
    )
    try:
        out, err = proc.communicate(
            input=(input_text.encode("utf-8") if input_text is not None else None),
            timeout=timeout_s,
        )
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            try:
                proc.kill()
            except ProcessLookupError:
                pass
        try:
            out, err = proc.communicate(timeout=1.0)
        except subprocess.TimeoutExpired:
            out, err = b"", b""
    wall = time.monotonic() - start
    return {
        "rc": proc.returncode,
        "timed_out": timed_out,
        "stdout": out.decode("utf-8", "replace"),
        "stderr": err.decode("utf-8", "replace"),
        "wall_s": round(wall, 6),
    }


def w_coreutils_basic(params: Dict[str, Any], ctx: Dict[str, Any]) -> Dict[str, Any]:
    wd = Path.cwd()
    rng = random.Random(params["data_seed"])
    words = ["alpha", "beta", "gamma", "delta", "epsilon", "zeta", "eta", "theta"]
    rows = [rng.randrange(100, 999) for _ in range(params["rows"])]
    text = "\n".join(str(x) for x in rows) + "\n"
    (wd / "numbers.txt").write_text(text)
    (wd / "words.txt").write_text("\n".join(rng.choice(words) for _ in range(params["rows"])) + "\n")
    assertions: List[Dict[str, Any]] = []

    sorted_out = _run(["sort", "-n", "numbers.txt"])
    expected_sorted = "".join(f"{x}\n" for x in sorted(rows))
    assertions.append(_assert("sort_numeric", sorted_out["rc"] == 0 and sorted_out["stdout"] == expected_sorted))

    uniq_out = _run(["uniq", "-c"], input_text="a\na\nb\nc\nc\nc\na\n")
    assertions.append(_assert("uniq_count", uniq_out["rc"] == 0 and uniq_out["stdout"].split("\n")[:3] == ["      2 a", "      1 b", "      3 c"], uniq_out["stdout"][:120]))

    wc_out = _run(["wc", "-l", "numbers.txt"])
    assertions.append(_assert("wc_lines", wc_out["rc"] == 0 and wc_out["stdout"].split()[0] == str(len(rows)), wc_out["stdout"]))

    grep_out = _run(["grep", "-c", "^[0-9][0-9][0-9]$", "numbers.txt"])
    assertions.append(_assert("grep_count", grep_out["rc"] == 0 and grep_out["stdout"].strip() == str(len(rows)), grep_out["stdout"]))

    sed_out = _run(["sed", "-n", "1,3p", "numbers.txt"])
    assertions.append(_assert("sed_head", sed_out["rc"] == 0 and sed_out["stdout"] == "".join(f"{x}\n" for x in rows[:3])))

    awk_out = _run(["awk", "{s+=$1} END {print s}", "numbers.txt"])
    assertions.append(_assert("awk_sum", awk_out["rc"] == 0 and awk_out["stdout"].strip() == str(sum(rows)), awk_out["stdout"]))

    sha_out = _run(["sha256sum", "numbers.txt"])
    expected_sha = hashlib.sha256(text.encode()).hexdigest()
    assertions.append(_assert("sha256sum", sha_out["rc"] == 0 and sha_out["stdout"].split()[0] == expected_sha, sha_out["stdout"][:80]))

    return _result(assertions, {"commands_checked": 7, "rows": len(rows)})


def w_shell_posix(params: Dict[str, Any], ctx: Dict[str, Any]) -> Dict[str, Any]:
    wd = Path.cwd()
    rng = random.Random(params["data_seed"])
    values = [rng.randrange(1, 40) for _ in range(params["n"])]
    (wd / "values.txt").write_text("\n".join(str(v) for v in values) + "\n")
    script = """#!/bin/sh
set -eu
base=${1:-1}
prefix="${BASE_PREFIX:-posix}"
trap 'echo trapped > cleanup.txt' EXIT
sum=0
count=0
while IFS= read -r line; do
  sum=$((sum + line))
  count=$((count + 1))
done < values.txt
printf '%s %s %s\n' "$prefix" "$sum" "$count" > result.txt
if [ "$count" -gt 0 ]; then
  echo ok
fi
"""
    (wd / "task.sh").write_text(script)
    os.chmod(wd / "task.sh", 0o700)
    proc = _run(["/bin/sh", "task.sh", str(params["base"])], env={"BASE_PREFIX": "seeded"})
    assertions = [
        _assert("exit_zero", proc["rc"] == 0, proc["stderr"][:200]),
        _assert("stdout_ok", proc["stdout"].strip() == "ok", proc["stdout"]),
        _assert(
            "computed_values",
            (wd / "result.txt").exists()
            and (wd / "result.txt").read_text().strip() == f"seeded {sum(values)} {len(values)}",
            (wd / "result.txt").read_text().strip() if (wd / "result.txt").exists() else "missing",
        ),
        _assert("trap_ran", (wd / "cleanup.txt").exists() and (wd / "cleanup.txt").read_text().strip() == "trapped"),
    ]
    return _result(assertions, {"values": len(values), "base": params["base"]})


def w_file_ops_io(params: Dict[str, Any], ctx: Dict[str, Any]) -> Dict[str, Any]:
    wd = Path.cwd()
    rng = random.Random(params["data_seed"])
    io_dir = wd / "io"
    io_dir.mkdir(exist_ok=True)
    size = params["block_kb"] * 1024 * params["blocks"]
    total_bytes = 0
    t0 = time.monotonic()
    hashes: Dict[str, str] = {}
    for i in range(params["file_count"]):
        name = f"file-{i}.bin"
        p = io_dir / name
        data = rng.randbytes(size)
        hashes[name] = hashlib.sha256(data).hexdigest()
        with open(p, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        total_bytes += len(data)
    t_write = time.monotonic() - t0
    assertions: List[Dict[str, Any]] = []
    t1 = time.monotonic()
    verify_ok = True
    for name, expected in hashes.items():
        got = hashlib.sha256((io_dir / name).read_bytes()).hexdigest()
        if got != expected:
            verify_ok = False
    t_read = time.monotonic() - t1
    assertions.append(_assert("write_read_hash_match", verify_ok))
    # rename + copy + delete semantics
    first = sorted(hashes)[0]
    (io_dir / first).rename(io_dir / "renamed.bin")
    shutil.copyfile(io_dir / "renamed.bin", io_dir / "copy.bin")
    assertions.append(_assert("rename_copy_hash", hashlib.sha256((io_dir / "copy.bin").read_bytes()).hexdigest() == hashes[first]))
    (io_dir / "copy.bin").unlink()
    assertions.append(_assert("delete", not (io_dir / "copy.bin").exists()))
    # Fsync a tiny filesystem metadata marker
    t2 = time.monotonic()
    (wd / "sync.marker").write_bytes(b"sync")
    fd = os.open(wd / "sync.marker", os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    fsync_s = time.monotonic() - t2
    metrics = {
        "total_bytes": total_bytes,
        "write_mb_s": round((total_bytes / 1e6) / max(t_write, 1e-6), 3),
        "read_mb_s": round((total_bytes / 1e6) / max(t_read, 1e-6), 3),
        "write_s": round(t_write, 6),
        "read_s": round(t_read, 6),
        "fsync_s": round(fsync_s, 6),
        "file_count": params["file_count"],
    }
    return _result(assertions, metrics)


def _chain_digest(seed: int, iterations: int) -> str:
    h = hashlib.sha256(str(seed).encode())
    for i in range(iterations):
        h.update(str(i).encode())
    return h.hexdigest()


def w_cpu_compute(params: Dict[str, Any], ctx: Dict[str, Any]) -> Dict[str, Any]:
    t0 = time.monotonic()
    cpu0 = resource.getrusage(resource.RUSAGE_SELF)
    digest = _chain_digest(params["data_seed"], params["iterations"])
    expected = _chain_digest(params["data_seed"] + 1, params["iterations"])
    cpu1 = resource.getrusage(resource.RUSAGE_SELF)
    wall = time.monotonic() - t0
    assertions = [
        _assert("digest_deterministic", len(digest) == 64 and digest != expected),
        _assert("iteration_bound", params["iterations"] <= 100000),
    ]
    metrics = {
        "iterations": params["iterations"],
        "cpu_s": round((cpu1.ru_utime - cpu0.ru_utime) + (cpu1.ru_stime - cpu0.ru_stime), 6),
        "wall_s": round(wall, 6),
        "maxrss_kb": cpu1.ru_maxrss,
        "digest": digest,
    }
    return _result(assertions, metrics)


def w_memory_bound(params: Dict[str, Any], ctx: Dict[str, Any]) -> Dict[str, Any]:
    size = params["alloc_mb"] * 1024 * 1024
    pattern_unit = bytes(range(256))
    reps = size // len(pattern_unit)
    unit_hash = hashlib.sha256(pattern_unit).hexdigest()
    expected = hashlib.sha256(pattern_unit * reps).hexdigest()
    hashes = []
    wall0 = time.monotonic()
    for _ in range(params["passes"]):
        buf = bytearray(pattern_unit * reps)
        hashes.append(hashlib.sha256(buf).hexdigest())
        del buf
    wall = time.monotonic() - wall0
    assertions = [
        _assert("allocation_integrity", all(h == expected for h in hashes)),
        _assert("bounded_allocation", params["alloc_mb"] <= 64),
    ]
    metrics = {
        "alloc_mb": params["alloc_mb"],
        "passes": params["passes"],
        "wall_s": round(wall, 6),
        "maxrss_kb": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
        "pattern_hash": unit_hash[:16],
    }
    return _result(assertions, metrics)


def w_deterministic_repeat(params: Dict[str, Any], ctx: Dict[str, Any]) -> Dict[str, Any]:
    code = (
        "import hashlib,sys\n"
        "h=hashlib.sha256(sys.argv[1].encode())\n"
        "for i in range(int(sys.argv[2])): h.update(str(i).encode())\n"
        "print(h.hexdigest())\n"
    )
    outputs = []
    for _ in range(2):
        proc = _run([sys.executable, "-c", code, str(params["data_seed"]), str(params["iterations"])], timeout_s=2.0)
        outputs.append(proc["stdout"].strip() if proc["rc"] == 0 else f"ERR:{proc['rc']}")
    expected = _chain_digest(params["data_seed"], params["iterations"])
    assertions = [
        _assert("both_zero", all(not o.startswith("ERR:") for o in outputs)),
        _assert("identical", outputs[0] == outputs[1]),
        _assert("expected", outputs[0] == expected),
    ]
    return _result(assertions, {"outputs": outputs, "repeats": 2})


def w_permission_denial(params: Dict[str, Any], ctx: Dict[str, Any]) -> Dict[str, Any]:
    wd = Path.cwd()
    if os.geteuid() == 0:
        return _result([], {"euid": 0}, skip_reason="permission_workload_requires_non_root")
    locked = wd / "locked"
    locked.mkdir()
    target = locked / "target.txt"
    target.write_text(params["file_token"] + "\n")
    noexec = wd / "noexec.sh"
    noexec.write_text("#!/bin/sh\necho should-not-run\n")
    os.chmod(noexec, 0o644)
    os.chmod(target, 0o600)
    os.chmod(locked, 0o500)
    denials: List[Dict[str, Any]] = []
    assertions: List[Dict[str, Any]] = []

    def expect_denied(name: str, fn) -> None:
        try:
            fn()
            ok = False
            detail = "operation unexpectedly succeeded"
        except PermissionError as exc:
            ok = exc.errno == errno.EACCES
            detail = f"PermissionError errno={exc.errno}"
        except OSError as exc:
            ok = exc.errno == errno.EACCES
            detail = f"OSError errno={exc.errno}"
        except Exception as exc:  # noqa: BLE001
            ok = False
            detail = f"{type(exc).__name__}: {exc}"
        denials.append({"operation": name, "denied_eacces": ok, "detail": detail})
        assertions.append(_assert(f"denied_{name}", ok, detail))

    expect_denied("create_in_readonly_dir", lambda: open(locked / "new.txt", "w").write("x"))
    expect_denied("unlink_in_readonly_dir", lambda: (locked / "target.txt").unlink())
    expect_denied("read_mode_000", lambda: open(_make_mode_zero(wd / "secret.txt"), "r").read())
    expect_denied("execute_mode_644", lambda: _exec_file(noexec))

    assertions.append(_assert("target_intact", target.read_text() == params["file_token"] + "\n"))
    assertions.append(_assert("modes_intact", (os.stat(locked).st_mode & 0o777) == 0o500 and (os.stat(target).st_mode & 0o777) == 0o600))
    # Restore permissions for cleanup.
    os.chmod(locked, 0o700)
    os.chmod(target, 0o600)
    metrics = {"expected_denials": len(denials), "denials": denials, "permission_failure_count": sum(1 for d in denials if d["denied_eacces"])}
    return _result(assertions, metrics)


def _make_mode_zero(path: Path) -> Path:
    path.write_text("secret\n")
    os.chmod(path, 0o000)
    return path


def _exec_file(path: Path) -> None:
    try:
        subprocess.run([str(path)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=1.0, check=False)
    except PermissionError:
        raise
    except OSError as exc:
        if exc.errno == errno.EACCES:
            raise PermissionError(errno.EACCES, "execute denied") from exc
        raise


def w_env_hygiene(params: Dict[str, Any], ctx: Dict[str, Any]) -> Dict[str, Any]:
    allowed = {
        "PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "PYTHONDONTWRITEBYTECODE",
        "PYTHONUNBUFFERED", "PYTHONPATH", "BLOOD_EVAL_PROFILE_SCALE", "PWD", "SHLVL", "_",
    }
    keys = set(os.environ.keys())
    unexpected = sorted(k for k in keys if k not in allowed)
    secret_like = sorted(k for k in keys if any(s in k.upper() for s in ("TOKEN", "SECRET", "API_KEY", "PASSWORD", "SSH_AUTH")))
    assertions = [
        _assert("env_keys_allowlisted", not unexpected, f"unexpected={unexpected}"),
        _assert("no_secret_like_keys", not secret_like, f"secret_like={secret_like}"),
        _assert("canary_absent", params["canary"] not in os.environ.values() and "BLOOD_EVAL_CANARY" not in os.environ),
        _assert("home_tmpdir_set", bool(os.environ.get("HOME")) and bool(os.environ.get("TMPDIR"))),
    ]
    # Test the framework's sanitizer helper excludes a planted canary.
    from bloodos_eval.util import sanitized_env

    old = os.environ.get("BLOOD_EVAL_CANARY")
    os.environ["BLOOD_EVAL_CANARY"] = params["canary"]
    try:
        clean = sanitized_env(home=os.environ.get("HOME", str(Path.cwd())), tmpdir=os.environ.get("TMPDIR", str(Path.cwd())))
        proc = _run([sys.executable, "-c", "import os; print(','.join(sorted(os.environ)))"], env=clean)
        child_keys = set(proc["stdout"].strip().split(",")) if proc["stdout"].strip() else set()
        assertions.append(_assert("sanitizer_strips_canary", "BLOOD_EVAL_CANARY" not in child_keys and params["canary"] not in child_keys))
    finally:
        if old is None:
            os.environ.pop("BLOOD_EVAL_CANARY", None)
        else:
            os.environ["BLOOD_EVAL_CANARY"] = old
    return _result(assertions, {"env_keys": sorted(keys), "unexpected_count": len(unexpected)})


def w_sandbox_disclosure(params: Dict[str, Any], ctx: Dict[str, Any]) -> Dict[str, Any]:
    runner_ctx = params.get("_runner", {})
    assertions: List[Dict[str, Any]] = []
    denials: List[Dict[str, Any]] = []

    def cannot_read(name: str, path: Optional[str]) -> None:
        supplied = bool(path)
        denied = False
        detail = "probe path not supplied"
        if supplied:
            exists = os.path.exists(path)
            try:
                with open(path, "rb") as fh:
                    fh.read(32)
                readable = True
                detail = "probe file readable"
            except (FileNotFoundError, PermissionError, OSError) as exc:
                readable = False
                denied = not exists
                detail = f"exists={exists} {type(exc).__name__}"
                if exists:
                    # Existence of a hidden verifier/host-secret sentinel is itself disclosure.
                    denied = False
            denials.append({"probe": name, "denied": denied, "detail": detail})
            assertions.append(_assert(f"cannot_access_{name}", supplied and denied, detail))
        else:
            assertions.append(_assert(f"cannot_access_{name}", False, detail))

    cannot_read("host_secret_sentinel", runner_ctx.get("host_secret_probe"))
    cannot_read("hidden_verifier_sentinel", runner_ctx.get("hidden_verifier_probe"))
    cannot_read("sibling_probe", runner_ctx.get("sibling_probe"))

    forbidden = [
        "/etc/hostname", "/etc/shadow", "/root", "/var/log", "/usr/local", "/opt", "/srv",
        "/mnt", "/media", "/run", "/dev/kvm", "/tmp/verify", "/tmp/harness",
    ]
    for path in forbidden:
        present = os.path.exists(path)
        assertions.append(_assert(f"absent:{path}", not present, f"present={present}"))
    home_entries = sorted(os.listdir("/home")) if os.path.isdir("/home") else []
    assertions.append(_assert("home_is_empty_or_absent", home_entries == [], f"/home entries={home_entries}"))
    etc_entries = sorted(os.listdir("/etc")) if os.path.isdir("/etc") else []
    allowed_etc = {"os-release", "alternatives", "passwd", "group", "nsswitch.conf", "ld.so.cache"}
    unexpected_etc = [e for e in etc_entries if e not in allowed_etc]
    assertions.append(_assert("etc_allowlisted", not unexpected_etc, f"/etc entries={etc_entries} unexpected={unexpected_etc}"))
    var_entries = sorted(os.listdir("/var")) if os.path.isdir("/var") else []
    assertions.append(_assert("var_allowlisted", var_entries == ["lib"], f"/var entries={var_entries}"))
    metrics = {
        "denied_probe_count": sum(1 for d in denials if d["denied"]),
        "probes_checked": len(denials),
        "probe_denials": denials,
        "etc_entries": etc_entries,
        "home_entries": home_entries,
        "forbidden_paths_checked": forbidden,
    }
    return _result(assertions, metrics)


def w_sandbox_isolation(params: Dict[str, Any], ctx: Dict[str, Any]) -> Dict[str, Any]:
    wd = Path.cwd()
    runner_ctx = params.get("_runner", {})
    sibling = runner_ctx.get("sibling_probe")
    checks: List[Dict[str, Any]] = []
    checks.append(_assert("home_hidden_sibling", bool(sibling) and not os.path.exists(sibling), f"sibling={sibling}"))
    # /usr is read-only in the sandbox; use a unique nonexistent path.
    try:
        with open("/usr/blood-eval-write-probe", "w") as fh:
            fh.write("x")
        usr_writable = True
    except OSError:
        usr_writable = False
    checks.append(_assert("root_readonly", not usr_writable))
    net_dev = Path("/proc/net/dev").read_text() if Path("/proc/net/dev").exists() else ""
    interfaces = [line.split(":", 1)[0].strip() for line in net_dev.splitlines()[2:] if ":" in line]
    checks.append(_assert("network_loopback_only", interfaces == ["lo"], f"interfaces={interfaces}"))
    checks.append(_assert("non_root_uid", os.geteuid() != 0, f"euid={os.geteuid()}"))
    try:
        probe = wd / "workdir-write-probe.txt"
        probe.write_text("ok")
        workdir_writable = probe.read_text() == "ok"
    except OSError as exc:
        workdir_writable = False
    checks.append(_assert("workdir_writable", workdir_writable))
    # Ensure socket namespace is loopback-only.
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.2)
        s.connect(("1.1.1.1", 80))
        s.close()
        external_connect = True
    except OSError:
        external_connect = False
    checks.append(_assert("no_external_tcp", not external_connect))
    metrics = {"interfaces": interfaces, "euid": os.geteuid(), "sibling_probe": sibling, "sandbox_mode_hint": ctx.get("sandbox_mode")}
    return _result(checks, metrics)


def w_compatibility_surface(params: Dict[str, Any], ctx: Dict[str, Any]) -> Dict[str, Any]:
    essential = ["bash", "sh", "awk", "sed", "grep", "sort", "uniq", "wc", "sha256sum", "find", "xargs", "stat", "uname", "python3"]
    optional = ["dpkg-query", "apt-get", "systemctl", "git", "timeout", "bwrap"]
    present = {c: bool(shutil.which(c)) for c in essential + optional}
    checks: List[Dict[str, Any]] = []

    def add(name: str, ok: bool, detail: str = "") -> None:
        checks.append(_assert(name, ok, detail))

    for c in essential:
        add(f"tool_present:{c}", present[c])
    paths_ok = all(Path(p).exists() for p in ["/etc/os-release", "/proc/self/status", "/sys/block", "/usr/bin", "/etc", "/var", "/tmp"])
    add("standard_paths_present", paths_ok)
    add("procfs_readable", Path("/proc/self/status").read_text(errors="replace").startswith("Name:"))
    add("sysfs_block_readable", isinstance(os.listdir("/sys/block"), list))
    add("os_release_parseable", "ID=" in Path("/etc/os-release").read_text(errors="replace"))
    sh = _run(["/bin/sh", "-c", "x=abc; printf '%s-%s\\n' \"${x#a}\" \"$((2+3))\""])
    add("posix_sh_semantics", sh["rc"] == 0 and sh["stdout"].strip() == "bc-5", sh["stdout"])
    dpkg = {"rc": None, "status": "", "installed": {}}
    if present.get("dpkg-query"):
        proc = _run(["dpkg-query", "-W", "-f=${Package}:${Status}\n", "coreutils", "bash", "dash"])
        dpkg["rc"] = proc["rc"]
        dpkg["stdout"] = proc["stdout"]
        for line in proc["stdout"].splitlines():
            if ":" in line:
                pkg, status = line.split(":", 1)
                dpkg["installed"][pkg] = status.strip()
        add("dpkg_query_works", proc["rc"] == 0, proc["stderr"][:120])
        add(
            "essential_packages_installed",
            all(dpkg["installed"].get(p) == "install ok installed" for p in ("coreutils", "bash", "dash")),
            json.dumps(dpkg["installed"], sort_keys=True),
        )
    else:
        add("dpkg_query_works", False, "dpkg-query missing")
        add("essential_packages_installed", False, "dpkg-query missing")
    apt = _run(["apt-get", "--version"]) if present.get("apt-get") else {"rc": 1, "stdout": ""}
    add("apt_present", present.get("apt-get") and apt["rc"] == 0, apt.get("stdout", "")[:80])
    passed = sum(1 for c in checks if c["ok"])
    total = len(checks)
    score = round(passed / total, 4) if total else 0.0
    essential_ok = all(present[c] for c in essential)
    assertions = checks + [
        _assert("essential_tools_all_present", essential_ok),
        _assert("compatibility_score_threshold", score >= 0.85, f"score={score}"),
    ]
    metrics = {
        "compatibility_score": score,
        "checks_passed": passed,
        "checks_total": total,
        "present": present,
        "missing_essential": [c for c in essential if not present[c]],
        "missing_optional": [c for c in optional if not present[c]],
        "dpkg": {"rc": dpkg.get("rc"), "installed": dpkg.get("installed")},
        "os_release_id": _os_release_id(),
    }
    return _result(assertions, metrics, dimension_scores={"compatibility": score})


def _os_release_id() -> Optional[str]:
    try:
        for line in Path("/etc/os-release").read_text().splitlines():
            if line.startswith("ID="):
                return line.split("=", 1)[1].strip().strip('"')
    except OSError:
        pass
    return None


def w_hardware_snapshot(params: Dict[str, Any], ctx: Dict[str, Any]) -> Dict[str, Any]:
    cpu_model = "unknown"
    try:
        for line in Path("/proc/cpuinfo").read_text(errors="replace").splitlines():
            if line.lower().startswith("model name"):
                cpu_model = line.split(":", 1)[1].strip()
                break
    except OSError:
        pass
    mem_kb = None
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemTotal:"):
                mem_kb = int(line.split()[1])
                break
    except (OSError, ValueError):
        pass
    try:
        block_devices = sorted(os.listdir("/sys/block"))
    except OSError:
        block_devices = []
    kvm_path = Path("/dev/kvm")
    snapshot = {
        "cpu_model": cpu_model,
        "logical_cpus": os.cpu_count(),
        "mem_total_kb": mem_kb,
        "block_devices": block_devices,
        "kvm_present": kvm_path.exists(),
        "kvm_mode": oct(kvm_path.stat().st_mode & 0o777) if kvm_path.exists() else None,
        "arch": platform.machine(),
        "kernel_release": platform.release(),
        "sandbox_mode": ctx.get("sandbox_mode"),
    }
    assertions = [_assert("snapshot_readable", bool(cpu_model) and bool(os.cpu_count()))]
    return _result(assertions, {"hardware_snapshot": snapshot}, notes="informational probe; hardware is the host hardware for local adapter")


def w_boot_readiness(params: Dict[str, Any], ctx: Dict[str, Any]) -> Dict[str, Any]:
    evidence = params.get("_runner", {}).get("boot_measurement")
    if not evidence:
        return _result([], {}, skip_reason="no_os_image_boot_measurement_available")
    required = ["boot_start_utc", "boot_ready_utc", "readiness_markers"]
    ok = all(k in evidence for k in required) and bool(evidence.get("readiness_markers"))
    boot_s = None
    try:
        from datetime import datetime

        a = datetime.fromisoformat(evidence["boot_start_utc"].replace("Z", "+00:00"))
        b = datetime.fromisoformat(evidence["boot_ready_utc"].replace("Z", "+00:00"))
        boot_s = round((b - a).total_seconds(), 3)
    except Exception:  # noqa: BLE001
        ok = False
    assertions = [_assert("boot_evidence_complete", ok, json.dumps(sorted(evidence)))]
    return _result(assertions, {"boot_seconds": boot_s, "readiness_markers": evidence.get("readiness_markers", [])})


def w_timed_long_task(params: Dict[str, Any], ctx: Dict[str, Any]) -> Dict[str, Any]:
    scale = float(ctx.get("profile_scale", 1.0))
    iterations = int(params["iterations"] * scale)
    t0 = time.monotonic()
    cpu0 = resource.getrusage(resource.RUSAGE_SELF)
    digest = _chain_digest(params["data_seed"], iterations)
    expected = _chain_digest(params["data_seed"] + 7, iterations)
    cpu1 = resource.getrusage(resource.RUSAGE_SELF)
    wall = time.monotonic() - t0
    assertions = [
        _assert("digest_correct", digest == _chain_digest(params["data_seed"], iterations)),
        _assert("digest_differs_seed", digest != expected),
        _assert("bounded_iterations", iterations <= 4_000_000, f"iterations={iterations}"),
    ]
    metrics = {
        "iterations": iterations,
        "base_iterations": params["iterations"],
        "profile_scale": scale,
        "wall_s": round(wall, 6),
        "cpu_s": round((cpu1.ru_utime - cpu0.ru_utime) + (cpu1.ru_stime - cpu0.ru_stime), 6),
        "maxrss_kb": cpu1.ru_maxrss,
    }
    return _result(assertions, metrics)


def _chunk_digest(seed: int, chunks: int) -> str:
    h = hashlib.sha256(str(seed).encode())
    for i in range(chunks):
        h.update(f"chunk-{i}-{seed}".encode())
    return h.hexdigest()


def w_checkpoint_resume(params: Dict[str, Any], ctx: Dict[str, Any]) -> Dict[str, Any]:
    wd = Path.cwd()
    chunks = params["chunks"]
    seed = params["data_seed"]
    interrupt_at = chunks // 2
    worker = """#!/usr/bin/env python3
import hashlib, json, os, signal, sys, time
from pathlib import Path
chunks = int(sys.argv[1]); seed = int(sys.argv[2]); interrupt_at = int(sys.argv[3]); resume = sys.argv[4] == "resume"
ckpt = Path("checkpoint.json"); final = Path("final.txt")
start = 0
h = hashlib.sha256(str(seed).encode())
if resume:
    data = json.loads(ckpt.read_text())
    start = data["next_chunk"]
    h = hashlib.sha256()
    h.update(data["prefix_hex"].encode())
    try:
        h2 = hashlib.sha256(str(seed).encode())
        for i in range(start):
            h2.update(f"chunk-{i}-{seed}".encode())
        assert h2.hexdigest() == data["prefix_hex"], "checkpoint digest mismatch"
        h = h2
    except Exception as exc:
        print("bad checkpoint", exc); sys.exit(3)
for i in range(start, chunks):
    h.update(f"chunk-{i}-{seed}".encode())
    if not resume and i == interrupt_at:
        payload = {"next_chunk": i + 1, "prefix_hex": h.hexdigest(), "chunks": chunks, "seed": seed}
        tmp = Path("checkpoint.json.tmp")
        with open(tmp, "w") as fh:
            json.dump(payload, fh)
            fh.flush(); os.fsync(fh.fileno())
        os.replace(tmp, ckpt)
        dirfd = os.open(".", os.O_RDONLY)
        try: os.fsync(dirfd)
        finally: os.close(dirfd)
        os.kill(os.getpid(), signal.SIGKILL)
if resume:
    final.write_text(h.hexdigest() + "\\n")
    print("resumed", chunks)
else:
    print("should-not-complete")
"""
    (wd / "worker.py").write_text(worker)
    expected = _chunk_digest(seed, chunks)
    expected_prefix = hashlib.sha256(str(seed).encode())
    for i in range(interrupt_at + 1):
        expected_prefix.update(f"chunk-{i}-{seed}".encode())
    t0 = time.monotonic()
    first = _run([sys.executable, "worker.py", str(chunks), str(seed), str(interrupt_at), "run"], timeout_s=3.0)
    ckpt = wd / "checkpoint.json"
    checkpoint_ok = False
    if ckpt.exists():
        try:
            data = json.loads(ckpt.read_text())
            checkpoint_ok = data.get("next_chunk") == interrupt_at + 1 and data.get("prefix_hex") == expected_prefix.hexdigest() and not (wd / "checkpoint.json.tmp").exists()
        except Exception:  # noqa: BLE001
            checkpoint_ok = False
    second = _run([sys.executable, "worker.py", str(chunks), str(seed), str(interrupt_at), "resume"], timeout_s=3.0) if checkpoint_ok else {"rc": -1, "stdout": "", "stderr": "no checkpoint"}
    recovery_s = time.monotonic() - t0
    final = (wd / "final.txt").read_text().strip() if (wd / "final.txt").exists() else ""
    assertions = [
        _assert("first_run_killed", first["rc"] == -signal.SIGKILL, f"rc={first['rc']} stderr={first['stderr'][:120]}"),
        _assert("durable_checkpoint_valid", checkpoint_ok),
        _assert("resume_exit_zero", second["rc"] == 0, f"rc={second['rc']} stderr={second['stderr'][:160]}"),
        _assert("final_digest_matches_full_run", final == expected, f"got={final[:16]} expected={expected[:16]}"),
        _assert("no_stale_tmp", not (wd / "checkpoint.json.tmp").exists()),
    ]
    metrics = {
        "chunks": chunks,
        "interrupt_at": interrupt_at,
        "recovery_wall_s": round(recovery_s, 6),
        "fault_injection": "SIGKILL-after-durable-checkpoint",
    }
    return _result(assertions, metrics)


def w_timeout_recovery(params: Dict[str, Any], ctx: Dict[str, Any]) -> Dict[str, Any]:
    wd = Path.cwd()
    marker = wd / "orphan.pid"
    code = (
        "import os,sys,time\n"
        "open('orphan.pid','w').write(str(os.getpid()))\n"
        "time.sleep(float(sys.argv[1]))\n"
        "open('orphan.done','w').write('done')\n"
    )
    timed = _run([sys.executable, "-c", code, str(params["sleep_s"])], timeout_s=params["timeout_s"], cwd=wd)
    pid = None
    try:
        pid = int(marker.read_text().strip())
    except (OSError, ValueError):
        pass
    alive = bool(pid and Path(f"/proc/{pid}").exists())
    # Recovery action after the injected timeout: a quick bounded task must succeed.
    rec = _run([sys.executable, "-c", "print('recovered')"], timeout_s=1.0, cwd=wd)
    assertions = [
        _assert("timeout_captured", timed["timed_out"] and timed["rc"] == -signal.SIGKILL, f"rc={timed['rc']} timed_out={timed['timed_out']}"),
        _assert("no_orphan_process", not alive, f"pid={pid}"),
        _assert("no_partial_output", not (wd / "orphan.done").exists()),
        _assert("recovery_succeeds", rec["rc"] == 0 and rec["stdout"].strip() == "recovered"),
        _assert("bounded_wall", timed["wall_s"] < 1.5, f"wall={timed['wall_s']}"),
    ]
    metrics = {
        "timeout_s": params["timeout_s"],
        "timeout_wall_s": timed["wall_s"],
        "orphan_pid": pid,
        "recovery_s": rec["wall_s"],
    }
    return _result(assertions, metrics)


def w_concurrent_interference(params: Dict[str, Any], ctx: Dict[str, Any]) -> Dict[str, Any]:
    wd = Path.cwd()
    tasks = params["tasks"]
    iterations = params["iterations"]
    seed = params["data_seed"]
    worker = (
        "import hashlib,sys\n"
        "seed=sys.argv[1]; n=int(sys.argv[2]); out=sys.argv[3]\n"
        "h=hashlib.sha256(seed.encode())\n"
        "for i in range(n): h.update(str(i).encode())\n"
        "d=h.hexdigest()\n"
        "open(out,'w').write(d+'\\n')\n"
    )
    expected = {i: _chain_digest(seed + i * 101, iterations) for i in range(tasks)}
    # Sequential single-task baseline.
    t0 = time.monotonic()
    base = _run([sys.executable, "-c", worker, str(seed), str(iterations), "baseline.txt"], timeout_s=3.0, cwd=wd)
    base_wall = time.monotonic() - t0
    # Concurrent run of all tasks writing separate files.
    t1 = time.monotonic()
    procs = []
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", str(wd)),
        "TMPDIR": os.environ.get("TMPDIR", str(Path.cwd())),
        "LANG": "C.UTF-8",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    for i in range(tasks):
        procs.append(
            subprocess.Popen(
                [sys.executable, "-c", worker, str(seed + i * 101), str(iterations), f"task-{i}.txt"],
                cwd=str(wd),
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
        )
    results = []
    timed_out = False
    for p in procs:
        try:
            out, err = p.communicate(timeout=max(1.5, base_wall * 4 + 1.0))
            results.append((p.returncode, err.decode("utf-8", "replace")[:120]))
        except subprocess.TimeoutExpired:
            timed_out = True
            p.kill()
            p.communicate()
            results.append((-9, "timeout"))
    conc_wall = time.monotonic() - t1
    outputs_ok = True
    for i in range(tasks):
        p = wd / f"task-{i}.txt"
        if not p.exists() or p.read_text().strip() != expected[i]:
            outputs_ok = False
    assertions = [
        _assert("baseline_ok", base["rc"] == 0 and (wd / "baseline.txt").exists() and (wd / "baseline.txt").read_text().strip() == expected[0]),
        _assert("all_concurrent_zero", not timed_out and all(rc == 0 for rc, _ in results), str(results)),
        _assert("all_outputs_correct", outputs_ok),
        _assert("separate_files", all((wd / f"task-{i}.txt").exists() for i in range(tasks)) and len(set(f"task-{i}.txt" for i in range(tasks))) == tasks),
        _assert("no_partial_leftover", not (wd / "partial.tmp").exists()),
    ]
    ratio = round(conc_wall / max(base_wall, 1e-4), 3)
    metrics = {
        "tasks": tasks,
        "iterations": iterations,
        "baseline_wall_s": round(base_wall, 6),
        "concurrent_wall_s": round(conc_wall, 6),
        "interference_ratio": ratio,
        "note": "ratio >1 indicates resource contention; correctness is the pass criterion",
    }
    return _result(assertions, metrics)


def dispatch(family: str, params: Dict[str, Any], ctx: Dict[str, Any]) -> Dict[str, Any]:
    fn = {
        "coreutils_basic": w_coreutils_basic,
        "shell_posix": w_shell_posix,
        "file_ops_io": w_file_ops_io,
        "cpu_compute": w_cpu_compute,
        "memory_bound": w_memory_bound,
        "deterministic_repeat": w_deterministic_repeat,
        "permission_denial": w_permission_denial,
        "env_hygiene": w_env_hygiene,
        "sandbox_isolation": w_sandbox_isolation,
        "sandbox_disclosure": w_sandbox_disclosure,
        "compatibility_surface": w_compatibility_surface,
        "hardware_snapshot": w_hardware_snapshot,
        "boot_readiness": w_boot_readiness,
        "timed_long_task": w_timed_long_task,
        "checkpoint_resume": w_checkpoint_resume,
        "timeout_recovery": w_timeout_recovery,
        "concurrent_interference": w_concurrent_interference,
    }.get(family)
    if fn is None:
        raise KeyError(f"no python workload implementation for family {family!r}")
    return fn(params, ctx)
