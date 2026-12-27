#!/usr/bin/env python3
"""Deferred heavy-gated host-first comparison runner.

Exact handoff (do not run in the lightweight slot):

  python3 -B coordination/scripts/heavy_job.py preflight
  python3 -B coordination/scripts/heavy_job.py run -- \\
    python3 -B verification/sessions/bounded-storage/scripts/run_gated.py

Refuses direct invocation (requires BLOODOS_HEAVY_SERIAL=1 from heavy_job.py).
Reruns lightweight/static verification, builds clean isolated per-variant
packages, and runs pinned Blood check/lint/VM/native host-first with isolated
HOME/TMP/cache/db under this lane, stopping at first failure. No QEMU/guest
phase. Logs and in-memory capture are bounded with a deterministic truncation
marker; results record log sha256/bytes/truncation/elapsed and are validated
against genuine log headers, exits, and ok test count summaries before success.
"""
from __future__ import annotations

import os
import re
import selectors
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import compare_lib as lib  # noqa: E402

WORK = lib.WORK
ROOT = lib.ROOT
TOOL_DEFAULT = ROOT / ".bloodos" / "toolchains" / "bloodos-toolchain"
EXPECTED_NAMES = ["published_host", "ready", "quota_release"]
COMMAND_TIMEOUT_S = 600
HEADER_RESERVE_BYTES = 512
CACHE_ENV_KEYS = (
    "BLOOD_CACHE_DIR",
    "BLOOD_PKG_CACHE",
    "BLOOD_OBJ_CACHE",
    "BLOOD_STD_STORE",
)
ENV_STRIP_PREFIXES = ("BLOOD_", "BLOODOS_", "PYTHON", "LD_")
ENV_STRIP_EXACT = frozenset({"BASH_ENV", "ENV"})
CACHE_FALLBACK_MARKER = "ignoring cache directory"
PRIVATE_SCRATCH_SUBDIRS = ("tmp", "home", "xdg", "out")


def private_owned_dir(path: Path, label: str, uid: int | None = None) -> Path:
    """Reject symlink/alias, non-directory, wrong-owner, or non-0700 private paths."""
    if path.is_symlink():
        raise ValueError(f"{label} must not be a symlink")
    if not path.is_dir():
        raise ValueError(f"{label} is missing or not a directory")
    resolved = path.resolve()
    if resolved != Path(os.path.abspath(str(path))):
        raise ValueError(f"{label} path contains a symlink or alias")
    info = path.stat()
    expected_uid = os.getuid() if uid is None else uid
    if info.st_uid != expected_uid:
        raise ValueError(f"{label} must be owned by the caller")
    if (info.st_mode & 0o777) != 0o700:
        raise ValueError(f"{label} must have mode 0700")
    return resolved


def private_scratch_binding(
    scratch: Path, root: Path, uid: int | None = None
) -> dict[str, str]:
    """Validate private 0700 per-job tree and return approved local cache env."""
    root = root.resolve()
    bloodos = root / ".bloodos"
    if bloodos.is_symlink() or not bloodos.is_dir():
        raise ValueError("checkout .bloodos is invalid or symlinked")
    base_resolved = private_owned_dir(bloodos / "tmp", ".bloodos/tmp", uid)
    scratch_resolved = private_owned_dir(scratch, "gated scratch", uid)
    if scratch_resolved.parent != base_resolved:
        raise ValueError("gated scratch escapes checkout .bloodos/tmp")
    resolved_subdirs: dict[str, str] = {}
    required = [*PRIVATE_SCRATCH_SUBDIRS, *[f"db-{name}" for name in EXPECTED_NAMES]]
    for name in required:
        resolved = private_owned_dir(scratch / name, f"per-job {name}", uid)
        if resolved.parent != scratch_resolved:
            raise ValueError(f"per-job {name} escapes gated scratch")
        resolved_subdirs[name] = str(resolved)
    return {
        "TMPDIR": resolved_subdirs["tmp"],
        "TMP": resolved_subdirs["tmp"],
        "TEMP": resolved_subdirs["tmp"],
        "HOME": resolved_subdirs["home"],
        "XDG_CACHE_HOME": resolved_subdirs["xdg"],
    }


def validate_cache_binding(
    scratch: Path, root: Path, env: dict[str, str], uid: int | None = None
) -> dict[str, str]:
    """Require approved local cache binding and no explicit inside-checkout cache env."""
    binding = private_scratch_binding(scratch, root, uid)
    for key in CACHE_ENV_KEYS:
        if key in env:
            raise ValueError(f"explicit cache override must be unset: {key}")
    for key, expected in binding.items():
        if env.get(key) != expected:
            raise ValueError(f"approved local cache binding mismatch: {key}")
    return binding


def filtered_env(base_env: dict[str, str] | None = None) -> dict[str, str]:
    """Drop inherited cache/compiler/loader overrides outside the pinned toolchain."""
    source = os.environ if base_env is None else base_env
    return {
        key: value
        for key, value in source.items()
        if key not in ENV_STRIP_EXACT
        and key not in CACHE_ENV_KEYS
        and not key.startswith(ENV_STRIP_PREFIXES)
    }


def copied_stage_failures(
    name: str, run_root: Path, manifest: dict[str, str] | None
) -> list[str]:
    """Verify a scratch run copy matches the pinned stage manifest exactly."""
    if manifest is None:
        return [f"{name}: stage manifest missing"]
    prefix = f"{name}/sessions/"
    expected = {
        key[len(prefix):]: digest
        for key, digest in manifest.items()
        if key.startswith(prefix)
    }
    if not expected:
        return [f"{name}: no stage manifest entries"]
    if run_root.is_symlink() or not run_root.is_dir():
        return [f"{name}: scratch run copy missing/symlink"]
    actual = sorted(path.name for path in run_root.iterdir())
    failures: list[str] = []
    if actual != sorted(expected):
        failures.append(f"{name}: scratch run file set mismatch")
    for filename, digest in sorted(expected.items()):
        path = run_root / filename
        if path.is_symlink() or not path.is_file():
            failures.append(f"{name}: scratch run file missing/symlink {filename}")
        elif lib.sha256_file(path) != digest:
            failures.append(f"{name}: scratch run bytes differ {filename}")
    return failures


def sanitize(text: str, scratch: Path) -> str:
    replacements = [
        (str(scratch), "<scratch>"),
        (str(WORK), "<lane>"),
        (str(ROOT), "<checkout>"),
    ]
    for home in sorted(lib.host_identity_paths(), key=len, reverse=True):
        replacements.append((home, "<home>"))
    user = lib.host_username()
    if user:
        replacements.extend(
            [
                (f"/home/{user}", "/home/<user>"),
                (f"/Users/{user}", "/Users/<user>"),
                (f"~{user}", "~<user>"),
            ]
        )
    for old, new in replacements:
        if old:
            text = text.replace(old, new)
    if (
        user
        and len(user) >= 4
        and user.lower() not in lib.GENERIC_HOST_USER_NAMES
    ):
        text = re.sub(rf"\b{re.escape(user)}\b", "<user>", text)
    return text


def inside_lane_tree(path: Path, label: str) -> Path | None:
    resolved = path.resolve()
    allowed = (ROOT / ".bloodos").resolve()
    try:
        rel = resolved.relative_to(allowed)
    except ValueError:
        print(f"run_gated: {label} override escapes checkout .bloodos tree", file=sys.stderr)
        return None
    if rel.parts and rel.parts[0] == "private":
        print(f"run_gated: {label} override may not use .bloodos/private", file=sys.stderr)
        return None
    return resolved


class StreamBuffer:
    """Bounded head/tail accumulator for one child stream."""

    def __init__(self, limit: int) -> None:
        self.limit = limit
        self.head_budget = max(1, limit // 2)
        self.tail_budget = max(1, limit - self.head_budget)
        self.head = bytearray()
        self.tail = bytearray()
        self.total = 0
        self.dropped = 0

    def feed(self, chunk: bytes) -> None:
        self.total += len(chunk)
        if len(self.head) < self.head_budget:
            take = min(len(chunk), self.head_budget - len(self.head))
            self.head.extend(chunk[:take])
            chunk = chunk[take:]
        if chunk:
            self.tail.extend(chunk)
            if len(self.tail) > self.tail_budget:
                extra = len(self.tail) - self.tail_budget
                del self.tail[:extra]
                self.dropped += extra

    def text(self) -> tuple[str, bool]:
        raw = bytes(self.head + self.tail)
        decoded = raw.decode("utf-8", "replace")
        if self.dropped:
            head_text = bytes(self.head).decode("utf-8", "replace")
            tail_text = bytes(self.tail).decode("utf-8", "replace")
            marker = f"\n... [stream truncated {self.dropped} bytes] ...\n"
            return head_text + marker + tail_text, True
        return decoded, False


def run_cmd(
    variant: str,
    command: str,
    argv: list[str],
    cwd: Path,
    env: dict[str, str],
    scratch: Path,
    log_dir: Path,
    compiler_sha: str,
    stage_sha: str,
) -> tuple[int, float, str, bool]:
    start = time.monotonic()
    child_env = dict(env)
    child_env["PWD"] = str(cwd)
    proc = subprocess.Popen(
        argv,
        cwd=str(cwd),
        env=child_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    assert proc.stdout is not None and proc.stderr is not None
    out_fd = proc.stdout.fileno()
    err_fd = proc.stderr.fileno()
    os.set_blocking(out_fd, False)
    os.set_blocking(err_fd, False)
    buffers = {out_fd: StreamBuffer(lib.MAX_LOG_BYTES), err_fd: StreamBuffer(lib.MAX_LOG_BYTES)}
    sel = selectors.DefaultSelector()
    sel.register(out_fd, selectors.EVENT_READ)
    sel.register(err_fd, selectors.EVENT_READ)
    deadline = start + COMMAND_TIMEOUT_S
    timed_out = False
    try:
        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            events = sel.select(timeout=min(0.25, remaining))
            if not events:
                if proc.poll() is not None:
                    if sel.select(timeout=0):
                        continue
                    break
                continue
            for key, _mask in events:
                fd = int(key.fileobj)
                try:
                    chunk = os.read(fd, 65536)
                except BlockingIOError:
                    continue
                except OSError:
                    chunk = b""
                if chunk:
                    buffers[fd].feed(chunk)
                else:
                    sel.unregister(fd)
        if timed_out:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
        else:
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                timed_out = True
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.wait(timeout=5)
    finally:
        sel.close()
        for stream in (proc.stdout, proc.stderr):
            try:
                stream.close()
            except OSError:
                pass
    elapsed = time.monotonic() - start
    code = 124 if timed_out else (proc.returncode if proc.returncode is not None else 1)

    stdout_text, out_trunc = buffers[out_fd].text()
    stderr_text, err_trunc = buffers[err_fd].text()
    if timed_out:
        stderr_text += f"\n[timeout after {COMMAND_TIMEOUT_S}s; child process group killed]\n"
        if "... [truncated " not in stdout_text and "... [truncated " not in stderr_text:
            stderr_text += f"\n... [truncated timeout after {COMMAND_TIMEOUT_S}s] ...\n"
    stdout_text = sanitize(stdout_text, scratch)
    stderr_text = sanitize(stderr_text, scratch)
    if CACHE_FALLBACK_MARKER in stdout_text or CACHE_FALLBACK_MARKER in stderr_text:
        stderr_text += (
            "\n[refused compiler external cache fallback before command acceptance]\n"
        )
        if code == 0:
            code = 2

    sep = "\n=== stderr ===\n"
    body_budget = lib.MAX_LOG_BYTES - HEADER_RESERVE_BYTES - len(sep)
    stdout_budget = max(256, body_budget // 2)
    stderr_budget = max(256, body_budget - stdout_budget)
    stdout_bounded, stdout_cut = lib.bound_log_text(stdout_text, stdout_budget)
    stderr_bounded, stderr_cut = lib.bound_log_text(stderr_text, stderr_budget)
    truncated = bool(out_trunc or err_trunc or stdout_cut or stderr_cut or timed_out)
    header = lib.render_log_header(
        variant,
        command,
        compiler_sha,
        stage_sha,
        code,
        elapsed,
        truncated,
    )
    full_text = header + stdout_bounded + sep + stderr_bounded
    if len(full_text.encode("utf-8")) > lib.MAX_LOG_BYTES:
        # Defensive final bound; keep header and stderr marker.
        full_text, _ = lib.bound_log_text(full_text, lib.MAX_LOG_BYTES)
        truncated = True
        header = lib.render_log_header(
            variant, command, compiler_sha, stage_sha, code, elapsed, True
        )
        body_budget = lib.MAX_LOG_BYTES - len(header.encode("utf-8")) - len(sep) - 8
        stdout_bounded, _ = lib.bound_log_text(stdout_text, max(128, body_budget // 2))
        stderr_bounded, _ = lib.bound_log_text(stderr_text, max(128, body_budget - max(128, body_budget // 2)))
        full_text = header + stdout_bounded + sep + stderr_bounded
    (log_dir / f"{variant}-{command}.log").write_text(full_text, encoding="utf-8")
    print(f"[{variant}-{command}] exit={code} elapsed={elapsed:.2f}s truncated={truncated}")
    if code != 0:
        print(sanitize("\n".join(stderr_text.strip().splitlines()[-20:]), scratch))
    return code, elapsed, full_text, truncated


def main() -> int:
    if os.environ.get("BLOODOS_HEAVY_SERIAL") != "1":
        print(
            "verification/sessions/bounded-storage: must run through coordination/scripts/heavy_job.py",
            file=sys.stderr,
        )
        return 2
    expected_work = ROOT / "verification" / "sessions" / "bounded-storage"
    if WORK != expected_work or WORK.is_symlink():
        print("verification/sessions/bounded-storage: unexpected or symlinked work directory", file=sys.stderr)
        return 2
    if any(p.is_symlink() for p in WORK.iterdir()):
        print("verification/sessions/bounded-storage: refusing symlinked lane entries", file=sys.stderr)
        return 2

    tool = inside_lane_tree(
        Path(os.environ.get("BLOODOS_TOOLCHAIN", str(TOOL_DEFAULT))),
        "BLOODOS_TOOLCHAIN",
    )
    if tool is None or not tool.is_dir() or tool.is_symlink():
        print("verification/sessions/bounded-storage: invalid toolchain directory", file=sys.stderr)
        return 2
    blood_raw = Path(os.environ.get("BLOOD", str(tool / "v0.0.23" / "blood")))
    blood = inside_lane_tree(blood_raw, "BLOOD")
    if blood is None or not blood.is_file() or not os.access(blood, os.X_OK):
        print("verification/sessions/bounded-storage: missing pinned Blood 0.0.23 compiler", file=sys.stderr)
        return 2
    pins = lib.load_pins()
    if lib.sha256_file(blood) != pins["compiler"]["sha256"]:
        print("verification/sessions/bounded-storage: compiler sha256 differs from pinned Blood 0.0.23", file=sys.stderr)
        return 2
    if lib.current_compiler() != pins.get("compiler"):
        print("verification/sessions/bounded-storage: canonical pinned compiler pin mismatch", file=sys.stderr)
        return 2
    try:
        binding_before = lib.result_binding_hashes()
    except Exception as exc:  # noqa: BLE001
        print(
            "verification/sessions/bounded-storage: cannot bind pre-run contract: "
            f"{type(exc).__name__}: {exc}",
            file=sys.stderr,
        )
        return 2

    verified = subprocess.run(
        [sys.executable, "-B", str(WORK / "scripts" / "verify_lightweight.py")],
        cwd=str(ROOT),
        env=filtered_env(),
        capture_output=True,
        text=True,
        check=False,
    )
    if verified.returncode != 0:
        print(verified.stdout)
        print(verified.stderr)
        return verified.returncode

    comp = lib.load_manifest()
    expected = lib.load_outcomes()
    lib.build_stage(comp)
    stage_failures = lib.verify_stage(comp)
    inventory, discovery_failures = lib.expected_test_inventory(comp)
    if stage_failures or discovery_failures:
        print("verification/sessions/bounded-storage: clean staging/discovery failed", file=sys.stderr)
        for failure in stage_failures + discovery_failures:
            print(f"FAIL {failure}", file=sys.stderr)
        return 2
    inputs = lib.collect_inputs(comp)
    if inputs != pins.get("inputs_sha256"):
        print("verification/sessions/bounded-storage: inputs differ from pins", file=sys.stderr)
        return 2
    stage_sha = lib.stage_manifest_sha()

    scratch_base = ROOT / ".bloodos" / "tmp"
    if (
        (ROOT / ".bloodos").is_symlink()
        or scratch_base.is_symlink()
        or (scratch_base.exists() and not scratch_base.is_dir())
    ):
        print("verification/sessions/bounded-storage: invalid checkout .bloodos/tmp", file=sys.stderr)
        return 2
    scratch_base.mkdir(parents=True, mode=0o700, exist_ok=True)
    scratch = scratch_base / f"bounded-storage-gated-{os.getpid()}"
    if scratch.exists() or scratch.is_symlink():
        print("verification/sessions/bounded-storage: refusing stale gated scratch", file=sys.stderr)
        return 2
    scratch.mkdir(mode=0o700)
    for sub in [*PRIVATE_SCRATCH_SUBDIRS, *[f"db-{n}" for n in EXPECTED_NAMES]]:
        path = scratch / sub
        path.mkdir(parents=True, mode=0o700, exist_ok=True)
        path.chmod(0o700)
    scratch.chmod(0o700)
    try:
        cache_env = private_scratch_binding(scratch, ROOT)
    except ValueError as exc:
        if scratch.exists() and not scratch.is_symlink():
            shutil.rmtree(scratch)
        print(
            f"verification/sessions/bounded-storage: private cache guard failed: {exc}",
            file=sys.stderr,
        )
        return 2

    env = filtered_env()
    env.update(
        {
            **cache_env,
            "BLOODOS_WORKSPACE_ROOT": str(ROOT),
            "BLOODOS_TOOLCHAIN": str(tool),
            "BLOOD": str(blood),
            "BLOOD_JOBS": "1",
            "BLOOD_THREADS": "1",
        }
    )
    llvm_bin = tool / "temp-deps" / "root" / "usr" / "lib" / "llvm-21" / "bin"
    if llvm_bin.is_dir():
        env["PATH"] = f"{llvm_bin}:{env.get('PATH', '')}"

    log_dir = lib.EVIDENCE / "gated"
    if lib.EVIDENCE.is_symlink() or log_dir.is_symlink():
        print("verification/sessions/bounded-storage: refusing symlinked evidence directory", file=sys.stderr)
        return 2
    if log_dir.exists():
        shutil.rmtree(log_dir)
    log_dir.mkdir(parents=True, exist_ok=True)
    result_path = log_dir / "results.json"
    if result_path.exists():
        result_path.unlink()

    stage_manifest = lib.read_stage_manifest()
    if stage_manifest is None:
        print("verification/sessions/bounded-storage: missing staged manifest", file=sys.stderr)
        return 2

    variants_out: dict[str, dict] = {}
    failed = False
    try:
        for variant in comp["variants"]:
            name = variant["name"]
            if name not in EXPECTED_NAMES:
                print(f"run_gated: unexpected variant {name}", file=sys.stderr)
                return 2
            run_root = scratch / f"run-{name}"
            if run_root.exists() or run_root.is_symlink():
                print(f"run_gated: refusing stale scratch run copy {name}", file=sys.stderr)
                return 2
            shutil.copytree(lib.staged_root(lib.STAGE, name), run_root, symlinks=False)
            copy_failures = copied_stage_failures(name, run_root, stage_manifest)
            if copy_failures:
                print(
                    "verification/sessions/bounded-storage: scratch run copy mismatch: "
                    + "; ".join(copy_failures[:5]),
                    file=sys.stderr,
                )
                return 2
            cwd = run_root
            db = scratch / f"db-{name}"
            commands = {
                "check": ["check", "."],
                "lint": ["lint", "."],
                "vm": ["test", "--engine", "vm", "."],
                "native": ["test", "--engine", "native", "."],
            }
            records: dict[str, dict] = {}
            for command in lib.REQUIRED_COMMANDS:
                try:
                    validate_cache_binding(scratch, ROOT, env)
                except ValueError as exc:
                    print(
                        "verification/sessions/bounded-storage: cache binding refused "
                        f"before {name}-{command}: {exc}",
                        file=sys.stderr,
                    )
                    return 2
                log_rel = lib.expected_log_label(name, command)
                code, elapsed, log_text, truncated = run_cmd(
                    name,
                    command,
                    [str(blood), "--db", str(db), *commands[command]],
                    cwd,
                    env,
                    scratch,
                    log_dir,
                    pins["compiler"]["sha256"],
                    stage_sha or "",
                )
                log_path = lib.WORK / log_rel
                record: dict = {
                    "exit": code,
                    "log": log_rel,
                    "log_sha256": lib.sha256_file(log_path),
                    "log_bytes": log_path.stat().st_size,
                    "truncated": truncated,
                    "elapsed_s": round(elapsed, 3),
                }
                if command in lib.COUNT_COMMANDS:
                    counts = lib.parse_ok_counts(log_text)
                    if counts is not None:
                        record["counts"] = counts
                records[command] = record
                if code != 0:
                    failed = True
                    break
                if command in lib.COUNT_COMMANDS:
                    counts = records[command].get("counts")
                    expected_total = variant["expected_tests"]
                    if counts is None:
                        print(f"[{name}-{command}] missing parseable ok test count summary")
                        failed = True
                        break
                    if (
                        counts["failed"] != 0
                        or counts["skipped"] != 0
                        or counts["refused"] != 0
                        or counts["picked"] != expected_total
                        or counts["executed"] != expected_total
                        or counts["passed"] != expected_total
                    ):
                        print(
                            f"[{name}-{command}] unexpected counts {counts} expected={expected_total}"
                        )
                        failed = True
                        break
                copy_failures = copied_stage_failures(name, cwd, stage_manifest)
                if copy_failures:
                    print(
                        f"[{name}-{command}] scratch run copy mutated: "
                        + "; ".join(copy_failures[:5])
                    )
                    failed = True
                    break
            variants_out[name] = {
                "classification": variant["expected_classification"],
                "expected_tests": variant["expected_tests"],
                "commands": records,
            }
            if failed:
                break
        post_cache_failure = None
        try:
            validate_cache_binding(scratch, ROOT, env)
        except ValueError as exc:
            post_cache_failure = str(exc)
        try:
            stage_failures = lib.verify_stage(comp)
            post_inputs = lib.collect_inputs(comp)
            post_compiler = lib.current_compiler()
            post_bindings = lib.result_binding_hashes()
        except Exception as exc:  # noqa: BLE001
            stage_failures = [f"parent recheck error: {type(exc).__name__}: {exc}"]
            post_inputs = {}
            post_compiler = None
            post_bindings = None
        binding_changes = sorted(
            key
            for key in binding_before
            if not isinstance(post_bindings, dict)
            or post_bindings.get(key) != binding_before.get(key)
        )
        if (
            post_cache_failure is not None
            or stage_failures
            or post_inputs != inputs
            or post_compiler != pins.get("compiler")
            or binding_changes
        ):
            if post_cache_failure is not None:
                print(
                    "verification/sessions/bounded-storage: cache binding refused "
                    f"after gated commands: {post_cache_failure}",
                    file=sys.stderr,
                )
            if stage_failures:
                print(
                    "verification/sessions/bounded-storage: post-run stage check failed: "
                    + "; ".join(stage_failures[:5]),
                    file=sys.stderr,
                )
            if post_inputs != inputs:
                print(
                    "verification/sessions/bounded-storage: published/package inputs changed during gated run",
                    file=sys.stderr,
                )
            if post_compiler != pins.get("compiler"):
                print(
                    "verification/sessions/bounded-storage: compiler identity changed during gated run",
                    file=sys.stderr,
                )
            if binding_changes:
                print(
                    "verification/sessions/bounded-storage: contract files changed during gated run: "
                    + ", ".join(binding_changes),
                    file=sys.stderr,
                )
            failed = True
    finally:
        if scratch.exists() and not scratch.is_symlink():
            shutil.rmtree(scratch)

    document = {
        "schema": lib.RESULT_SCHEMA,
        "scope": "host-first isolated Blood check/lint/VM/native comparison; bounded logs; no QEMU/guest boot",
        "status": "FAIL" if failed else "PASS",
        "compiler": pins["compiler"],
        "inputs_sha256": inputs,
        "stage_manifest_sha256": stage_sha,
        **binding_before,
        "variants": variants_out,
    }
    lib.write_json(result_path, document)
    refusals = lib.validate_results_file(
        result_path, comp, expected, pins, inputs, stage_sha
    )
    summary_lines = [
        "verification/sessions/bounded-storage host-first isolated comparison",
        f"compiler: pinned {lib.COMPILER_REL} version={pins['compiler']['version']}",
        f"status: {'FAIL' if failed or refusals else 'PASS'}",
        "scope: host-process Blood check/lint/VM/native only; bounded logs; no QEMU/guest boot",
        f"result: evidence/gated/results.json",
    ]
    for variant in comp["variants"]:
        name = variant["name"]
        rec = variants_out.get(name, {})
        for command in lib.REQUIRED_COMMANDS:
            cmd = rec.get("commands", {}).get(command)
            if not cmd:
                summary_lines.append(f"MISSING {name}-{command}")
                continue
            code = cmd.get("exit")
            counts = cmd.get("counts")
            suffix = ""
            if counts:
                suffix = (
                    f" picked={counts['picked']} executed={counts['executed']} "
                    f"passed={counts['passed']} failed={counts['failed']} "
                    f"skipped={counts['skipped']} refused={counts['refused']}"
                )
            summary_lines.append(
                f"{'PASS' if code == 0 else 'FAIL'} {name}-{command} exit={code} "
                f"bytes={cmd.get('log_bytes')} truncated={cmd.get('truncated')}{suffix} "
                f"log={cmd.get('log')}"
            )
    if failed:
        summary_lines.append("stopped_at_first_failure: true")
    for refusal in refusals:
        summary_lines.append(f"REFUSE {refusal}")
    (lib.EVIDENCE / "gated-results.txt").write_text(
        "\n".join(summary_lines) + "\n", encoding="utf-8"
    )
    print("\n".join(summary_lines))
    return 1 if failed or refusals else 0


if __name__ == "__main__":
    raise SystemExit(main())
