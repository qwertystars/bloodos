#!/usr/bin/env python3
"""Bounded, write-confined watchdog for a phase-probe subcommand.

Runs inside the already-gated heavy scope. It starts exactly one seed compiler
child (load or scoped check; never a build), samples cgroup memory/PSI and the
child process tree, keeps bounded progress and build logs, and stops the child
before the heavy gate's pressure thresholds when reclaim rises. Landlock
restricts all filesystem writes to the single phase-probe run directory;
missing observability fails closed.
"""

import argparse
import ctypes
import errno
import json
import os
import select
import signal
import subprocess
import sys
import time
from datetime import datetime, timezone

PAGE_SIZE = os.sysconf("SC_PAGE_SIZE")
CLK_TCK = os.sysconf("SC_CLK_TCK")

# Early-exit limits strictly below the heavy gate (MemoryHigh=3 GiB,
# MemoryMax=4 GiB, PSI some/full avg10=10%/5%, fast delta 10%).
MEMORY_HIGH_BYTES = 3 * 1024**3
MEMORY_MAX_BYTES = 4 * 1024**3
MEMORY_CEILING_BYTES = MEMORY_HIGH_BYTES - 64 * 1024**2  # 2.9375 GiB
PSI_SOME_AVG10_PCT = 5.0       # gate 10.0
PSI_SOME_AVG60_PCT = 5.0       # gate 10.0
PSI_SOME_AVG300_PCT = 2.5      # gate 5.0
PSI_FULL_AVG10_PCT = 2.5       # gate 5.0
PSI_FULL_AVG60_PCT = 2.5       # gate 5.0
PSI_FULL_AVG300_PCT = 2.5      # gate 5.0
PSI_FAST_DELTA_PCT = 5.0       # gate 10.0
PSI_FAST_MIN_DELTA_US = 100_000
LOW_CPU_CORE_FRACTION = 0.05   # below 5% of one core = no meaningful progress
STARTUP_GRACE_S = 15.0

EXIT_OK = 0
EXIT_CHILD_FAILED = 20
EXIT_RECLAIM_RISING = 21
EXIT_PRESSURE_MARGIN = 22
EXIT_MEMORY_CEILING = 23
EXIT_OOM_OR_MAX = 24
EXIT_NO_PROGRESS_STALL = 25
EXIT_WALL_TIMEOUT = 26
EXIT_OBSERVABILITY_OR_SANDBOX = 27

# Linux asm-generic syscall numbers, identical on x86_64 and aarch64.
SYS_LANDLOCK_CREATE_RULESET = 444
SYS_LANDLOCK_ADD_RULE = 445
SYS_LANDLOCK_RESTRICT_SELF = 446
LANDLOCK_CREATE_RULESET_VERSION = 1
LANDLOCK_RULE_PATH_BENEATH = 1
PR_SET_NO_NEW_PRIVS = 38

FS_WRITE_FILE = 1 << 1
FS_REMOVE_DIR = 1 << 4
FS_REMOVE_FILE = 1 << 5
FS_MAKE_CHAR = 1 << 6
FS_MAKE_DIR = 1 << 7
FS_MAKE_REG = 1 << 8
FS_MAKE_SOCK = 1 << 9
FS_MAKE_FIFO = 1 << 10
FS_MAKE_BLOCK = 1 << 11
FS_MAKE_SYM = 1 << 12
FS_REFER = 1 << 13
FS_TRUNCATE = 1 << 14


class ObsError(RuntimeError):
    pass


class RulesetAttr(ctypes.Structure):
    # Matches linux/landlock.h: handled_access_fs, handled_access_net, scoped.
    _fields_ = [
        ("handled_access_fs", ctypes.c_uint64),
        ("handled_access_net", ctypes.c_uint64),
        ("scoped", ctypes.c_uint64),
    ]


class PathBeneathAttr(ctypes.Structure):
    # Kernel copies the first 12 bytes; native structure offsets are 0 and 8.
    _fields_ = [("allowed_access", ctypes.c_uint64), ("parent_fd", ctypes.c_int32)]


def iso_now():
    return datetime.now(timezone.utc).isoformat()


def read_text(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError as exc:
        raise ObsError(f"cannot read {path}: {exc}") from exc


def read_int_file(path):
    raw = read_text(path).strip()
    try:
        return int(raw)
    except ValueError as exc:
        raise ObsError(f"non-integer cgroup file {path}: {raw!r}") from exc


def is_within(path, root):
    real_path = os.path.realpath(path)
    real_root = os.path.realpath(root)
    try:
        return os.path.commonpath([real_path, real_root]) == real_root
    except ValueError:
        return False


def parse_pressure(text, source):
    sections = {}
    for line in text.splitlines():
        parts = line.split()
        if not parts or parts[0] not in ("some", "full"):
            continue
        name = parts[0]
        if name in sections:
            raise ObsError(f"duplicate PSI section {name} in {source}")
        fields = {}
        for token in parts[1:]:
            if "=" not in token:
                raise ObsError(f"malformed PSI token {token!r} in {source}")
            key, val = token.split("=", 1)
            try:
                fields[key] = int(val) if key == "total" else float(val)
            except ValueError as exc:
                raise ObsError(f"malformed PSI value {token!r} in {source}") from exc
        if set(fields) != {"avg10", "avg60", "avg300", "total"}:
            raise ObsError(f"incomplete PSI fields in {source}: {fields}")
        sections[name] = fields
    if set(sections) != {"some", "full"}:
        raise ObsError(f"missing PSI sections in {source}: {sorted(sections)}")
    return sections


def parse_memory_events(text):
    events = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) != 2:
            continue
        try:
            events[parts[0]] = int(parts[1])
        except ValueError as exc:
            raise ObsError(f"malformed memory.events line: {line!r}") from exc
    required = {"low", "high", "max", "oom", "oom_kill", "oom_group_kill"}
    if not required.issubset(events):
        raise ObsError(f"missing memory.events fields: {sorted(required - set(events))}")
    return events


def check_gated_cgroup(cg_dir):
    rel = None
    for line in read_text("/proc/self/cgroup").splitlines():
        if line.startswith("0::"):
            rel = line[3:].strip()
            break
    if not rel:
        raise ObsError("missing cgroup-v2 self path")
    expected = os.path.realpath("/sys/fs/cgroup/" + rel.lstrip("/"))
    if os.path.realpath(cg_dir) != expected:
        raise ObsError(f"cgroup dir mismatch: {cg_dir} != {expected}")
    scope = os.path.basename(rel)
    if scope != f"bloodos-heavy-{os.getuid()}.scope":
        raise ObsError(f"not inside expected heavy scope: {scope}")
    checks = {
        "memory.max": str(MEMORY_MAX_BYTES),
        "memory.high": str(MEMORY_HIGH_BYTES),
        "memory.swap.max": "0",
        "pids.max": "256",
    }
    for name, want in checks.items():
        got = read_text(os.path.join(cg_dir, name)).strip()
        if got != want:
            raise ObsError(f"{name}={got!r}, want {want!r}")


def check_environment(allow_root, child_cwd, out_path, cache_root):
    required = {
        "BLOOD_STD_STORE": "0",
        "BLOOD_OBJ_CACHE": "0",
        "BLOOD_JOBS": "1",
        "BLOOD_THREADS": "1",
        "BLOOD_JOBSERVER": "0",
        "BLOOD_QUERY_PROFILE": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "LANG": "C",
        "LC_ALL": "C",
    }
    for key, want in required.items():
        got = os.environ.get(key)
        if got != want:
            raise ObsError(f"environment {key}={got!r}, want {want!r}")
    forbidden = [
        "BLOOD_CACHE_DIR", "BLOOD_PKG_CACHE", "BLOOD_DB", "BLOOD_DAEMON",
        "BLOOD_DAEMON_IDLE_MS", "BLOOD_DAEMON_MAX_MB", "BLOOD_LIBLLVM",
        "BLOOD_LLVM_DLL", "BLOOD_CC", "BLOOD_DEV_CC", "BLOOD_RT_NOCACHE",
        "BLOOD_QUERY_V2_COLD", "BLOOD_SOURCE_TARBALL", "BLOOD_SEED_COMPILER",
        "BLOODOS_TOOLCHAIN", "BLOODOS_PATCHED_TOOLCHAIN",
    ]
    for key in forbidden:
        if key in os.environ:
            raise ObsError(f"forbidden environment key present: {key}")
    path_keys = [
        "HOME", "TMPDIR", "TMP", "TEMP", "XDG_CACHE_HOME",
        "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME",
    ]
    for key in path_keys:
        val = os.environ.get(key, "")
        if not val or not os.path.isabs(val):
            raise ObsError(f"{key} must be an absolute path inside attempt")
        if not is_within(val, allow_root):
            raise ObsError(f"{key} escapes attempt directory: {val}")
    if not is_within(child_cwd, allow_root) or not os.path.isdir(child_cwd):
        raise ObsError(f"invalid child cwd: {child_cwd}")
    if not is_within(os.path.dirname(out_path), allow_root):
        raise ObsError(f"output parent escapes attempt: {out_path}")
    if os.path.exists(out_path) or os.path.islink(out_path):
        raise ObsError(f"output already exists before build: {out_path}")
    if not is_within(os.path.dirname(cache_root), allow_root):
        raise ObsError(f"cache root escapes attempt: {cache_root}")


def apply_write_landlock(allow_root):
    if not sys.platform.startswith("linux"):
        raise ObsError("Landlock write confinement requires Linux")
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long

    def sc(nr, *args):
        c_args = []
        for arg in args:
            if isinstance(arg, ctypes._SimpleCData):
                c_args.append(arg)
            elif isinstance(arg, int):
                c_args.append(ctypes.c_long(arg))
            else:
                c_args.append(arg)
        return libc.syscall(ctypes.c_long(nr), *c_args)

    ctypes.set_errno(0)
    abi = sc(
        SYS_LANDLOCK_CREATE_RULESET, ctypes.c_void_p(None), ctypes.c_size_t(0),
        ctypes.c_uint(LANDLOCK_CREATE_RULESET_VERSION)
    )
    if abi < 1:
        err = ctypes.get_errno()
        raise ObsError(f"Landlock unavailable: {os.strerror(err)} (errno {err})")
    handled = (
        FS_WRITE_FILE | FS_REMOVE_DIR | FS_REMOVE_FILE | FS_MAKE_CHAR
        | FS_MAKE_DIR | FS_MAKE_REG | FS_MAKE_SOCK | FS_MAKE_FIFO
        | FS_MAKE_BLOCK | FS_MAKE_SYM
    )
    if abi >= 2:
        handled |= FS_REFER
    if abi >= 3:
        handled |= FS_TRUNCATE
    attr = RulesetAttr(handled_access_fs=handled)
    ctypes.set_errno(0)
    ruleset_fd = sc(
        SYS_LANDLOCK_CREATE_RULESET, ctypes.c_void_p(ctypes.addressof(attr)),
        ctypes.c_size_t(ctypes.sizeof(attr)), ctypes.c_uint(0)
    )
    if ruleset_fd < 0:
        err = ctypes.get_errno()
        raise ObsError(f"Landlock create_ruleset failed: {os.strerror(err)} (errno {err})")
    dir_fd = -1
    try:
        open_flags = getattr(os, "O_PATH", os.O_RDONLY) | os.O_CLOEXEC
        if not hasattr(os, "O_PATH"):
            open_flags |= os.O_DIRECTORY
        dir_fd = os.open(allow_root, open_flags)
        rule = PathBeneathAttr(allowed_access=handled, parent_fd=dir_fd)
        ctypes.set_errno(0)
        rc = sc(
            SYS_LANDLOCK_ADD_RULE, ctypes.c_long(ruleset_fd),
            ctypes.c_long(LANDLOCK_RULE_PATH_BENEATH),
            ctypes.c_void_p(ctypes.addressof(rule)), ctypes.c_uint(0)
        )
        if rc != 0:
            err = ctypes.get_errno()
            raise ObsError(f"Landlock add_rule failed: {os.strerror(err)} (errno {err})")
        ctypes.set_errno(0)
        rc = libc.prctl(
            ctypes.c_int(PR_SET_NO_NEW_PRIVS), ctypes.c_ulong(1),
            ctypes.c_ulong(0), ctypes.c_ulong(0), ctypes.c_ulong(0)
        )
        if rc != 0:
            err = ctypes.get_errno()
            raise ObsError(f"prctl(NO_NEW_PRIVS) failed: {os.strerror(err)} (errno {err})")
        ctypes.set_errno(0)
        rc = sc(
            SYS_LANDLOCK_RESTRICT_SELF, ctypes.c_long(ruleset_fd), ctypes.c_uint(0)
        )
        if rc != 0:
            err = ctypes.get_errno()
            raise ObsError(f"Landlock restrict_self failed: {os.strerror(err)} (errno {err})")
    finally:
        if dir_fd >= 0:
            os.close(dir_fd)
        os.close(ruleset_fd)
    return int(abi)


def read_proc_stat(pid):
    try:
        with open(f"/proc/{pid}/stat", "r", encoding="utf-8", errors="replace") as f:
            text = f.read()
    except OSError:
        return None
    lpar = text.find("(")
    rpar = text.rfind(")")
    if lpar < 0 or rpar < lpar:
        return None
    comm = text[lpar + 1:rpar]
    rest = text[rpar + 2:].split()
    if len(rest) < 22:
        return None
    try:
        return {
            "pid": pid,
            "comm": comm,
            "state": rest[0],
            "ppid": int(rest[1]),
            "cpu_ticks": int(rest[11]) + int(rest[12]),
            "rss_kb": int(rest[21]) * PAGE_SIZE // 1024,
        }
    except ValueError:
        return None


def proc_snapshot():
    snap = {}
    try:
        names = os.listdir("/proc")
    except OSError as exc:
        raise ObsError(f"cannot list /proc: {exc}") from exc
    for name in names:
        if not name.isdigit():
            continue
        rec = read_proc_stat(int(name))
        if rec is not None:
            snap[rec["pid"]] = rec
    return snap


def proc_tree(root_pid, snap):
    children = {}
    for pid, rec in snap.items():
        children.setdefault(rec["ppid"], []).append(pid)
    result = []
    seen = set()
    stack = [root_pid]
    while stack:
        pid = stack.pop()
        if pid in seen:
            continue
        seen.add(pid)
        rec = snap.get(pid)
        if rec is not None:
            result.append(rec)
        stack.extend(children.get(pid, []))
    return result


def process_metrics(root_pid):
    snap = proc_snapshot()
    tree = proc_tree(root_pid, snap)
    top = sorted(tree, key=lambda r: (r["cpu_ticks"], r["rss_kb"]), reverse=True)[:8]
    return {
        "count": len(tree),
        "cpu_ticks": sum(r["cpu_ticks"] for r in tree),
        "rss_kb": sum(r["rss_kb"] for r in tree),
        "states": ",".join(r["state"] for r in tree),
        "top": ";".join(
            f"{r['pid']}/{r['comm'][:24]}/{r['state']}/{r['cpu_ticks']}/{r['rss_kb']}"
            for r in top
        ) or "none",
    }


def dir_stats(path):
    files = 0
    total = 0
    newest = 0
    if not os.path.isdir(path) or os.path.islink(path):
        return files, total, newest
    stack = [path]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    try:
                        st = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        stack.append(entry.path)
                    elif entry.is_file(follow_symlinks=False):
                        files += 1
                        total += st.st_size
                        if st.st_mtime_ns > newest:
                            newest = st.st_mtime_ns
        except OSError:
            continue
    return files, total, newest


def stat_file(path):
    try:
        st = os.stat(path)
    except FileNotFoundError:
        return "absent"
    except OSError:
        return "unknown"
    return f"file:{st.st_size}:{st.st_mtime_ns}"


def collect_sample(args, child):
    cg = args.cgroup_dir
    mem_current = read_int_file(os.path.join(cg, "memory.current"))
    events = parse_memory_events(read_text(os.path.join(cg, "memory.events")))
    pressure = parse_pressure(
        read_text(os.path.join(cg, "memory.pressure")), os.path.join(cg, "memory.pressure")
    )
    pids_current = read_text(os.path.join(cg, "pids.current")).strip()
    proc = process_metrics(child.pid)
    cache_files, cache_bytes, cache_newest = dir_stats(args.cache_root)
    tmp_files, tmp_bytes, tmp_newest = dir_stats(os.path.join(args.allow_write_root, "tmp"))
    out_stat = stat_file(args.out_path)
    file_state = (
        cache_files, cache_bytes, cache_newest, tmp_files, tmp_bytes,
        tmp_newest, out_stat,
    )
    return {
        "mem_current": mem_current,
        "events": events,
        "pressure": pressure,
        "pids_current": pids_current,
        "proc": proc,
        "cache": (cache_files, cache_bytes, cache_newest),
        "tmp": (tmp_files, tmp_bytes, tmp_newest),
        "out_stat": out_stat,
        "file_state": file_state,
    }


def pressure_trigger(pressure):
    some = pressure["some"]
    full = pressure["full"]
    if some["avg10"] >= PSI_SOME_AVG10_PCT:
        return f"some_avg10={some['avg10']:.2f}%"
    if some["avg60"] >= PSI_SOME_AVG60_PCT:
        return f"some_avg60={some['avg60']:.2f}%"
    if some["avg300"] >= PSI_SOME_AVG300_PCT:
        return f"some_avg300={some['avg300']:.2f}%"
    if full["avg10"] >= PSI_FULL_AVG10_PCT:
        return f"full_avg10={full['avg10']:.2f}%"
    if full["avg60"] >= PSI_FULL_AVG60_PCT:
        return f"full_avg60={full['avg60']:.2f}%"
    if full["avg300"] >= PSI_FULL_AVG300_PCT:
        return f"full_avg300={full['avg300']:.2f}%"
    return None


def pressure_fast_trigger(prev, cur, dt):
    if prev is None or dt <= 0:
        return None
    for section in ("some", "full"):
        delta = cur[section]["total"] - prev[section]["total"]
        if delta < 0:
            raise ObsError(f"PSI {section}.total decreased")
        if delta >= PSI_FAST_MIN_DELTA_US:
            pct = (delta / (dt * 1_000_000.0)) * 100.0
            if pct >= PSI_FAST_DELTA_PCT:
                return f"{section}_fast_delta={pct:.2f}% delta_us={delta} dt={dt:.2f}"
    return None


def kill_child_tree(child):
    root = child.pid
    seen = set()
    for _ in range(10):
        snap = proc_snapshot()
        tree = proc_tree(root, snap)
        pids = [r["pid"] for r in tree if r["pid"] != os.getpid()]
        if not pids:
            break
        for pid in sorted(pids, reverse=True):
            if pid in seen:
                continue
            try:
                os.kill(pid, signal.SIGTERM)
            except OSError:
                pass
            seen.add(pid)
        time.sleep(0.1)
        if child.poll() is not None:
            break
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        if child.poll() is not None:
            snap = proc_snapshot()
            if not proc_tree(root, snap):
                break
        time.sleep(0.1)
    snap = proc_snapshot()
    for rec in proc_tree(root, snap):
        if rec["pid"] == os.getpid():
            continue
        try:
            os.kill(rec["pid"], signal.SIGKILL)
        except OSError:
            pass
    try:
        child.wait(timeout=5.0)
    except subprocess.TimeoutExpired:
        try:
            child.kill()
            child.wait(timeout=2.0)
        except Exception:
            pass


class BoundedLog:
    def __init__(self, path, max_bytes):
        self.max_bytes = max(0, int(max_bytes))
        self.used = 0
        self.capped = False
        self.fh = open(path, "w", encoding="utf-8")
        self.path = path

    def line(self, text):
        data = (text.rstrip("\n") + "\n").encode("utf-8", errors="replace")
        if self.capped:
            return False
        if self.used + len(data) > self.max_bytes:
            marker = b"[log cap reached]\n"
            if self.used + len(marker) <= self.max_bytes:
                self.fh.write(marker.decode("utf-8"))
                self.used += len(marker)
                self.fh.flush()
            self.capped = True
            return False
        self.fh.write(data.decode("utf-8"))
        self.used += len(data)
        self.fh.flush()
        return True

    def close(self):
        self.fh.close()


class BoundedBinaryLog:
    def __init__(self, path, max_bytes):
        self.max_bytes = max(0, int(max_bytes))
        self.used = 0
        self.capped = False
        self.fh = open(path, "wb")
        self.path = path

    def write(self, data):
        if not data:
            return
        if self.used < self.max_bytes:
            room = self.max_bytes - self.used
            take = data[:room]
            self.fh.write(take)
            self.fh.flush()
            self.used += len(take)
            if self.used >= self.max_bytes:
                self.capped = True
        else:
            self.capped = True

    def close(self):
        self.fh.close()


def write_result(path, payload):
    data = json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n"
    if len(data.encode("utf-8")) > 16384:
        payload = {k: payload[k] for k in (
            "schema", "result", "reason", "stop_detail", "child_rc", "exit_code",
            "landlock_abi", "elapsed_s", "capped", "output_present",
        ) if k in payload}
        data = json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n"
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(data)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo-root", required=True)
    ap.add_argument("--allow-write-root", required=True)
    ap.add_argument("--cgroup-dir", required=True)
    ap.add_argument("--child-cwd", required=True)
    ap.add_argument("--out-path", required=True)
    ap.add_argument("--cache-root", required=True)
    ap.add_argument("--log", required=True)
    ap.add_argument("--result", required=True)
    ap.add_argument("--build-log", required=True)
    ap.add_argument("--interval", type=float, default=5.0)
    ap.add_argument("--wall-timeout", type=float, default=600.0)
    ap.add_argument("--stall-window", type=float, default=90.0)
    ap.add_argument("--log-max-bytes", type=int, default=1048576)
    ap.add_argument("--build-log-max-bytes", type=int, default=1048576)
    ap.add_argument("command", nargs=argparse.REMAINDER)
    args = ap.parse_args()

    if args.command and args.command[0] == "--":
        args.command = args.command[1:]
    if not args.command:
        print("reduced-watchdog: missing child command", file=sys.stderr)
        return EXIT_OBSERVABILITY_OR_SANDBOX

    start_mono = time.monotonic()
    start_iso = iso_now()
    result = {
        "schema": 1,
        "result": "fail",
        "reason": "not_finished",
        "stop_detail": "",
        "child_rc": None,
        "exit_code": EXIT_OBSERVABILITY_OR_SANDBOX,
        "landlock_abi": None,
        "elapsed_s": 0.0,
        "samples": 0,
        "max_rss_kb": 0,
        "max_mem_current": 0,
        "max_high": 0,
        "max_psi_some_avg10": 0.0,
        "max_psi_full_avg10": 0.0,
        "output_present": False,
        "capped": False,
        "thresholds": {
            "memory_ceiling_bytes": MEMORY_CEILING_BYTES,
            "psi_some_avg10_pct": PSI_SOME_AVG10_PCT,
            "psi_some_avg60_pct": PSI_SOME_AVG60_PCT,
            "psi_some_avg300_pct": PSI_SOME_AVG300_PCT,
            "psi_full_avg10_pct": PSI_FULL_AVG10_PCT,
            "psi_full_avg60_pct": PSI_FULL_AVG60_PCT,
            "psi_full_avg300_pct": PSI_FULL_AVG300_PCT,
            "psi_fast_delta_pct": PSI_FAST_DELTA_PCT,
            "wall_timeout_s": args.wall_timeout,
            "stall_window_s": args.stall_window,
            "interval_s": args.interval,
        },
    }
    progress_log = None
    build_log = None
    child = None
    exit_code = EXIT_OBSERVABILITY_OR_SANDBOX
    stop_reason = None
    stop_detail = ""
    result_write_failed = False

    try:
        repo_root = os.path.realpath(args.repo_root)
        allow_root = os.path.realpath(args.allow_write_root)
        expected_attempt = os.path.join(
            repo_root, ".bloodos", "work", "compiler-memory", "phase-runs", "probe-001"
        )
        if allow_root != os.path.realpath(expected_attempt):
            raise ObsError(f"attempt root mismatch: {allow_root} != {expected_attempt}")
        if not is_within(allow_root, repo_root):
            raise ObsError("attempt root is not inside repo")
        for arg_name in ("log", "result", "build_log", "out_path", "cache_root"):
            value = getattr(args, arg_name)
            parent = value if arg_name in ("cache_root",) else os.path.dirname(value)
            if not is_within(parent, allow_root):
                raise ObsError(f"{arg_name} path escapes attempt: {value}")
            if os.path.islink(value):
                raise ObsError(f"refusing symlink path: {value}")
        if args.interval <= 0 or args.wall_timeout <= 0 or args.stall_window <= 0:
            raise ObsError("interval, wall-timeout and stall-window must be positive")
        if args.log_max_bytes < 4096 or args.build_log_max_bytes < 4096:
            raise ObsError("log caps must be >= 4096")

        check_gated_cgroup(args.cgroup_dir)
        check_environment(allow_root, args.child_cwd, args.out_path, args.cache_root)

        progress_log = BoundedLog(args.log, args.log_max_bytes)
        build_log = BoundedBinaryLog(args.build_log, args.build_log_max_bytes)

        baseline_metrics = process_metrics(os.getpid())
        baseline = collect_sample(args, type("BaselineProc", (), {"pid": os.getpid()})())
        progress_log.line(
            f"MONITOR_START ts={start_iso} interval_s={args.interval} "
            f"wall_timeout_s={args.wall_timeout} stall_window_s={args.stall_window} "
            f"log_max_bytes={args.log_max_bytes} build_log_max_bytes={args.build_log_max_bytes} "
            f"memory_high_bytes={MEMORY_HIGH_BYTES} memory_max_bytes={MEMORY_MAX_BYTES} "
            f"memory_ceiling_bytes={MEMORY_CEILING_BYTES} "
            f"baseline_mem_current={baseline['mem_current']} "
            f"baseline_events={json.dumps(baseline['events'], sort_keys=True)}"
        )
        if baseline["events"]["max"] > 0 or baseline["events"]["oom"] > 0 or baseline["events"]["oom_kill"] > 0:
            raise ObsError("cgroup already reports max/oom events before child start")
        if baseline["events"]["high"] > 0 or baseline["mem_current"] >= MEMORY_CEILING_BYTES:
            raise ObsError(
                f"initial reclaim already present: high={baseline['events']['high']} "
                f"current={baseline['mem_current']}"
            )

        result["landlock_abi"] = apply_write_landlock(allow_root)
        stdin_fd = os.open("/dev/null", os.O_RDONLY)
        try:
            child = subprocess.Popen(
                args.command,
                cwd=args.child_cwd,
                stdin=stdin_fd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                close_fds=True,
            )
        finally:
            os.close(stdin_fd)
        stdout_fd = child.stdout.fileno()
        os.set_blocking(stdout_fd, False)
        pipe_eof = False

        def drain_pipe():
            nonlocal pipe_eof
            if pipe_eof:
                return
            while True:
                try:
                    data = os.read(stdout_fd, 65536)
                except BlockingIOError:
                    break
                except OSError:
                    pipe_eof = True
                    break
                if not data:
                    pipe_eof = True
                    break
                build_log.write(data)
            if build_log.capped:
                build_log.write(b"[build log cap reached]\n")

        # First post-spawn sample compares against the pre-spawn baseline.
        prev = None
        prev_time = start_mono
        prev_pressure = None
        prev_high = baseline["events"]["high"]
        prev_state = baseline["file_state"]
        prev_cpu = baseline_metrics["cpu_ticks"]
        last_progress = start_mono
        next_sample = start_mono
        sample_count = 0

        while True:
            rc = child.poll()
            if rc is not None:
                drain_pipe()
                break
            now = time.monotonic()
            if now >= next_sample:
                sample = collect_sample(args, child)
                dt = max(0.0, now - prev_time)
                events = sample["events"]
                if events["high"] < prev_high:
                    raise ObsError("memory.events high decreased")
                high_delta = events["high"] - prev_high
                proc = sample["proc"]
                cpu_delta = max(0, proc["cpu_ticks"] - prev_cpu)
                file_changed = sample["file_state"] != prev_state
                progress_cpu = cpu_delta >= max(
                    1, int(dt * CLK_TCK * LOW_CPU_CORE_FRACTION)
                )
                meaningful = progress_cpu or file_changed
                if meaningful:
                    last_progress = now
                no_progress_s = now - last_progress

                sample_count += 1
                result["samples"] = sample_count
                result["max_rss_kb"] = max(result["max_rss_kb"], proc["rss_kb"])
                result["max_mem_current"] = max(result["max_mem_current"], sample["mem_current"])
                result["max_high"] = max(result["max_high"], events["high"])
                result["max_psi_some_avg10"] = max(
                    result["max_psi_some_avg10"], sample["pressure"]["some"]["avg10"]
                )
                result["max_psi_full_avg10"] = max(
                    result["max_psi_full_avg10"], sample["pressure"]["full"]["avg10"]
                )

                trigger = None
                detail = ""
                if events["max"] > 0 or events["oom"] > 0 or events["oom_kill"] > 0 or events["oom_group_kill"] > 0:
                    trigger = (EXIT_OOM_OR_MAX, "oom_or_max_event")
                    detail = json.dumps(events, sort_keys=True)
                elif high_delta > 0:
                    trigger = (EXIT_RECLAIM_RISING, "reclaim_rising")
                    detail = f"high={events['high']} delta={high_delta} mem_current={sample['mem_current']}"
                elif sample["mem_current"] >= MEMORY_CEILING_BYTES:
                    trigger = (EXIT_MEMORY_CEILING, "memory_ceiling")
                    detail = f"mem_current={sample['mem_current']} ceiling={MEMORY_CEILING_BYTES}"
                else:
                    psi_detail = pressure_trigger(sample["pressure"])
                    if psi_detail is not None:
                        trigger = (EXIT_PRESSURE_MARGIN, "pressure_margin")
                        detail = psi_detail
                    else:
                        fast = pressure_fast_trigger(prev_pressure, sample["pressure"], dt)
                        if fast is not None:
                            trigger = (EXIT_PRESSURE_MARGIN, "pressure_margin_fast")
                            detail = fast
                        elif now - start_mono >= STARTUP_GRACE_S and no_progress_s >= args.stall_window:
                            trigger = (EXIT_NO_PROGRESS_STALL, "no_progress_stall")
                            detail = (
                                f"no_progress_s={no_progress_s:.1f} cpu_delta={cpu_delta} "
                                f"dt={dt:.2f} states={proc['states']}"
                            )
                        elif now - start_mono >= args.wall_timeout:
                            trigger = (EXIT_WALL_TIMEOUT, "wall_timeout")
                            detail = f"elapsed_s={now - start_mono:.1f}"

                some = sample["pressure"]["some"]
                full = sample["pressure"]["full"]
                line = (
                    f"SAMPLE ts={iso_now()} elapsed_s={now - start_mono:.1f} "
                    f"child_pid={child.pid} tree_procs={proc['count']} "
                    f"cpu_ticks={proc['cpu_ticks']} cpu_delta={cpu_delta} "
                    f"rss_kb={proc['rss_kb']} states={proc['states']} "
                    f"mem_current={sample['mem_current']} events={json.dumps(events, sort_keys=True)} "
                    f"some_avg10={some['avg10']:.2f} some_avg60={some['avg60']:.2f} "
                    f"some_avg300={some['avg300']:.2f} some_total={some['total']} "
                    f"full_avg10={full['avg10']:.2f} full_total={full['total']} "
                    f"pids={sample['pids_current']} cache_files={sample['cache'][0]} "
                    f"cache_bytes={sample['cache'][1]} cache_newest_ns={sample['cache'][2]} "
                    f"tmp_files={sample['tmp'][0]} tmp_bytes={sample['tmp'][1]} "
                    f"out={sample['out_stat']} high_delta={high_delta} "
                    f"progress={'yes' if meaningful else 'no'} "
                    f"no_progress_s={no_progress_s:.1f} build_log_bytes={build_log.used} "
                    f"build_log_capped={'yes' if build_log.capped else 'no'} "
                    f"tree=[{proc['top']}]"
                )
                progress_log.line(line)

                if trigger is not None:
                    exit_code, stop_reason = trigger
                    stop_detail = detail
                    break
                prev_pressure = sample["pressure"]
                prev_high = events["high"]
                prev_state = sample["file_state"]
                prev_cpu = proc["cpu_ticks"]
                prev_time = now
                prev = sample
                next_sample = now + args.interval

            if now - start_mono >= args.wall_timeout:
                exit_code = EXIT_WALL_TIMEOUT
                stop_reason = "wall_timeout"
                stop_detail = f"elapsed_s={now - start_mono:.1f}"
                break

            if not pipe_eof:
                try:
                    ready, _, _ = select.select([stdout_fd], [], [], 0.25)
                except OSError:
                    ready = []
                if ready:
                    drain_pipe()
            else:
                time.sleep(0.25)

        if stop_reason is not None and child.poll() is None:
            kill_child_tree(child)
        if child is not None:
            drain_pipe()
            rc = child.wait()
            result["child_rc"] = rc
            if stop_reason is None:
                if rc == 0:
                    exit_code = EXIT_OK
                    result["reason"] = "completed"
                else:
                    exit_code = EXIT_CHILD_FAILED
                    stop_reason = "child_failed"
                    stop_detail = f"child_rc={rc}"
        if stop_reason is not None:
            result["reason"] = stop_reason
            result["stop_detail"] = stop_detail
        result["exit_code"] = exit_code
        result["result"] = "pass" if exit_code == EXIT_OK else "fail"
        result["capped"] = bool(progress_log.capped or build_log.capped)
        result["output_present"] = os.path.isfile(args.out_path)
        result["elapsed_s"] = round(time.monotonic() - start_mono, 3)
        result["final_events"] = parse_memory_events(
            read_text(os.path.join(args.cgroup_dir, "memory.events"))
        )
        result["final_mem_current"] = read_int_file(
            os.path.join(args.cgroup_dir, "memory.current")
        )
        result["final_pressure"] = parse_pressure(
            read_text(os.path.join(args.cgroup_dir, "memory.pressure")),
            os.path.join(args.cgroup_dir, "memory.pressure"),
        )
        progress_log.line(
            f"MONITOR_END ts={iso_now()} elapsed_s={result['elapsed_s']} "
            f"result={result['result']} reason={result['reason']} "
            f"stop_detail={json.dumps(stop_detail)} child_rc={result['child_rc']} "
            f"exit_code={exit_code} max_rss_kb={result['max_rss_kb']} "
            f"max_mem_current={result['max_mem_current']} max_high={result['max_high']} "
            f"max_psi_some_avg10={result['max_psi_some_avg10']:.2f} "
            f"samples={result['samples']} capped={result['capped']} "
            f"output_present={result['output_present']}"
        )
    except Exception as exc:
        stop_reason = "observability_or_sandbox_error"
        stop_detail = f"{type(exc).__name__}: {exc}"
        exit_code = EXIT_OBSERVABILITY_OR_SANDBOX
        result["result"] = "fail"
        result["reason"] = stop_reason
        result["stop_detail"] = stop_detail
        result["exit_code"] = exit_code
        result["elapsed_s"] = round(time.monotonic() - start_mono, 3)
        if child is not None and child.poll() is None:
            try:
                kill_child_tree(child)
            except Exception:
                pass
        if progress_log is not None:
            progress_log.line(
                f"MONITOR_ERROR ts={iso_now()} reason={stop_reason} "
                f"detail={json.dumps(stop_detail)}"
            )
        print(f"reduced-watchdog: {stop_detail}", file=sys.stderr)
    finally:
        if child is not None and child.poll() is None:
            try:
                kill_child_tree(child)
            except Exception:
                pass
        if progress_log is not None:
            progress_log.close()
        if build_log is not None:
            build_log.close()
        try:
            write_result(args.result, result)
        except Exception as exc:
            print(f"reduced-watchdog: cannot write result: {exc}", file=sys.stderr)
            result_write_failed = True
    if result_write_failed:
        return EXIT_OBSERVABILITY_OR_SANDBOX
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
