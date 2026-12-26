"""Bounded QEMU boot-evidence adapter.

Boots a guest inside a fresh QEMU virtual machine (minimal constructed bwrap root,
no host shares, no network device, fixed CPU/memory, bounded wall/CPU/FSIZE/AS
limits) and verifies **guest-specific readiness** from guest serial output.

Two modes, never conflated:

* fixture boot: an evaluation-built deterministic x86 boot-sector floppy fixture.
  The guest prints a per-boot nonce and a guest-computed byte-sum to COM1, then
  exits through an isa-debug-exit port. This is a QEMU-boot framework fixture
  (evidence_scope=qemu-boot-fixture-not-os, os_boot_measured=false); it is not a
  BloodOS/T3OS/Ubuntu OS image and must never be labelled as one.
* configured image boot: an explicitly configured disk image with an operator-
  supplied guest serial readiness marker (and optional failure marker). Evidence
  scope is qemu-os-boot only when declared as an OS image; os_boot_measured is
  true only on verified readiness pass. No OS image is bundled here.

Failure and timeout are distinct statuses: boot_timeout means no readiness
before the bounded timeout; boot_failure means QEMU/guest exited, reported a
failure marker, or emitted a readiness line that failed verification.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import FRAMEWORK_NAME, FRAMEWORK_VERSION, RESULT_SCHEMA_VERSION
from .publicize import publicize_evidence_dir
from .sandbox import build_command, effective_sandbox_mode, sandbox_availability, sandbox_workdir
from .util import (
    EvalError,
    SafetyViolation,
    TempToolingRegistry,
    approved_scratch_base,
    canonical_json,
    is_inside,
    is_under_approved_temp,
    remove_tree,
    sanitized_env,
    sha256_bytes,
    sha256_file,
    sha256_json,
    summarize_text,
    utc_now,
    write_json,
)

FIXTURE_VERSION = "bloodos-qemu-boot-fixture-v1"
FIXTURE_MODE_CHOICES = ("success", "failure", "timeout", "bad_checksum", "wrong_nonce")
FIXTURE_BOUNDS = {
    "image_bytes": 64 * 1024,
    "max_timeout_s": 30.0,
    "min_timeout_s": 0.2,
    "max_memory_mb": 256,
    "min_memory_mb": 16,
    "max_image_mb": 64,
}
QEMU_BINARY = "qemu-system-x86_64"
MARKER_READY = "BLOODOS_GUEST_READY "
MARKER_FAIL = "BLOODOS_GUEST_FAIL "


# ---------------------------------------------------------------------------
# Deterministic 16-bit boot fixture assembler
# ---------------------------------------------------------------------------

class _Asm16:
    def __init__(self) -> None:
        self.b = bytearray()
        self.labels: Dict[str, int] = {}
        self.fixups: List[Tuple[str, int, str, int]] = []

    def label(self, name: str) -> None:
        if name in self.labels:
            raise EvalError(f"duplicate fixture label: {name}")
        self.labels[name] = len(self.b)

    def emit(self, *items: Any) -> None:
        for item in items:
            if isinstance(item, int):
                if not 0 <= item <= 0xFF:
                    raise EvalError(f"byte out of range: {item}")
                self.b.append(item)
            else:
                self.b.extend(item)

    def rel8_to(self, opcode: int, label: str) -> None:
        self.emit(opcode)
        pos = len(self.b)
        self.emit(0)
        self.fixups.append(("rel8", pos, label, len(self.b)))

    def abs16(self, opcode: int, label: str) -> None:
        self.emit(opcode)
        pos = len(self.b)
        self.emit(0, 0)
        self.fixups.append(("abs16", pos, label, 0))

    def resolve(self) -> None:
        for kind, pos, label, next_pos in self.fixups:
            if label not in self.labels:
                raise EvalError(f"unknown fixture label: {label}")
            target = self.labels[label]
            if kind == "rel8":
                disp = target - next_pos
                if not -128 <= disp <= 127:
                    raise EvalError(f"relative jump out of range to {label}: {disp}")
                self.b[pos] = disp & 0xFF
            else:
                addr = 0x7C00 + target
                self.b[pos] = addr & 0xFF
                self.b[pos + 1] = (addr >> 8) & 0xFF


def fixture_nonce(seed: str, *, nonce: Optional[str] = None) -> str:
    if nonce is not None:
        nonce = nonce.lower()
        if not re.fullmatch(r"[0-9a-f]{16}", nonce):
            raise EvalError("fixture nonce must be exactly 16 lowercase hex characters")
        return nonce
    return hashlib.sha256(f"{FIXTURE_VERSION}:{seed}".encode("utf-8")).hexdigest()[:16]


def fixture_expected_sum(nonce: str) -> str:
    return f"{sum(nonce.encode('ascii')) & 0xFF:02X}"


def build_boot_fixture(*, mode: str = "success", seed: str = "20261226", nonce: Optional[str] = None) -> Dict[str, Any]:
    """Build a deterministic boot-sector fixture image and its expected guest response."""
    if mode not in FIXTURE_MODE_CHOICES:
        raise EvalError(f"unknown fixture mode {mode!r}; choices: {FIXTURE_MODE_CHOICES}")
    actual_nonce = fixture_nonce(seed, nonce=nonce)
    printed_nonce = actual_nonce
    if mode == "wrong_nonce":
        # Guest executes and prints a well-formed but wrong nonce; host must reject.
        last = "0" if actual_nonce[-1] != "0" else "1"
        printed_nonce = actual_nonce[:-1] + last
    expected_sum = fixture_expected_sum(actual_nonce)

    a = _Asm16()

    def mov_r16(reg: str, imm: int) -> None:
        op = {"ax": 0xB8, "cx": 0xB9, "dx": 0xBA, "bx": 0xBB, "sp": 0xBC, "bp": 0xBD, "si": 0xBE, "di": 0xBF}[reg]
        a.emit(op, imm & 0xFF, (imm >> 8) & 0xFF)

    def mov_r8(reg: str, imm: int) -> None:
        op = {"al": 0xB0, "cl": 0xB1, "dl": 0xB2, "bl": 0xB3, "ah": 0xB4, "ch": 0xB5, "dh": 0xB6, "bh": 0xB7}[reg]
        a.emit(op, imm & 0xFF)

    def print_str(label: str) -> None:
        a.abs16(0xBE, label)  # mov si, label (DS=0 absolute physical)
        loop = f"_pl_{label}_{len(a.b)}"
        end = f"_pe_{label}_{len(a.b)}"
        a.label(loop)
        a.emit(0xAC)  # lodsb
        a.emit(0x84, 0xC0)  # test al, al
        a.rel8_to(0x74, end)  # jz end
        mov_r16("dx", 0x3F8)
        a.emit(0xEE)  # out dx, al
        a.rel8_to(0xEB, loop)
        a.label(end)

    def putc_al() -> None:
        mov_r16("dx", 0x3F8)
        a.emit(0xEE)

    def print_al_two_hex() -> None:
        # AH <- copy of AL; print high nibble then low nibble using hex_table.
        a.emit(0x88, 0xC4)  # mov ah, al
        for _ in range(4):
            a.emit(0xD0, 0xE8)  # shr al, 1
        a.emit(0x88, 0xC3)  # mov bl, al
        a.abs16(0xBE, "hex_table")
        a.emit(0x01, 0xDE)  # add si, bx
        a.emit(0xAC)  # lodsb
        putc_al()
        a.emit(0x88, 0xE0)  # mov al, ah
        a.emit(0x24, 0x0F)  # and al, 0x0f
        a.emit(0x88, 0xC3)  # mov bl, al
        a.abs16(0xBE, "hex_table")
        a.emit(0x01, 0xDE)
        a.emit(0xAC)
        putc_al()

    def checksum_nonce_into_bl() -> None:
        a.abs16(0xBE, "nonce")
        a.emit(0x31, 0xDB)  # xor bx, bx
        mov_r16("cx", 16)
        loop = f"_sumloop_{len(a.b)}"
        a.label(loop)
        a.emit(0xAC)  # lodsb
        a.emit(0x00, 0xC3)  # add bl, al
        a.emit(0xE2, 0)  # loop rel8 placeholder replaced below
        # Patch loop manually: E2 disp8 to loop
        pos = len(a.b) - 1
        disp = a.labels[loop] - len(a.b)
        if not -128 <= disp <= 127:
            raise EvalError("checksum loop out of range")
        a.b[pos] = disp & 0xFF

    def exit_debug(value: int) -> None:
        mov_r16("dx", 0xF4)
        mov_r8("al", value)
        a.emit(0xEE)
        a.emit(0xEB, 0xFE)  # jmp $ if debug-exit port is absent

    a.emit(0xFA)  # cli
    a.emit(0x31, 0xC0)  # xor ax, ax
    a.emit(0x8E, 0xD8)  # mov ds, ax
    a.emit(0x8E, 0xC0)  # mov es, ax
    a.emit(0x31, 0xC0)
    a.emit(0x8E, 0xD0)  # mov ss, ax
    mov_r16("sp", 0x7C00)
    # COM1 init: DLAB divisor 1, 8N1, FIFO, DTR/RTS.
    for port, value in [
        (0x3FB, 0x80), (0x3F8, 1), (0x3F9, 0), (0x3FB, 3),
        (0x3F9, 0), (0x3FA, 0xC7), (0x3FC, 0x0B),
    ]:
        mov_r16("dx", port)
        mov_r8("al", value)
        a.emit(0xEE)

    if mode == "timeout":
        print_str("booting_msg")
        a.emit(0xF4)  # hlt
        a.rel8_to(0xEB, "hang_timeout_self")
        a.label("hang_timeout_self")
        a.rel8_to(0xEB, "hang_timeout_self")
    elif mode == "failure":
        print_str("fail_prefix")
        print_str("printed_nonce")
        print_str("newline")
        exit_debug(2)  # QEMU => (2 << 1) | 1 = 5
    else:
        print_str("ready_prefix")
        print_str("printed_nonce")
        print_str("sum_prefix")
        checksum_nonce_into_bl()
        a.emit(0x88, 0xD8)  # mov al, bl
        if mode == "bad_checksum":
            a.emit(0x80, 0xC3, 0x01)  # add bl, 1 (not used) -- intentionally corrupt AL below
            a.emit(0x88, 0xD8)  # reload uncorrupted? deliberately corrupt computed sum
            a.emit(0x04, 0x01)  # add al, 1 -> wrong checksum
        print_al_two_hex()
        print_str("newline")
        exit_debug(0)  # QEMU => (0 << 1) | 1 = 1

    a.label("nonce")
    a.emit(actual_nonce.encode("ascii"), 0)
    a.label("printed_nonce")
    a.emit(printed_nonce.encode("ascii"), 0)
    a.label("ready_prefix")
    a.emit(b"BLOODOS_GUEST_READY nonce=", 0)
    a.label("sum_prefix")
    a.emit(b" sum=", 0)
    a.label("fail_prefix")
    a.emit(b"BLOODOS_GUEST_FAIL reason=readiness_failed nonce=", 0)
    a.label("booting_msg")
    a.emit(b"BLOODOS_GUEST_BOOTING\r\n", 0)
    a.label("newline")
    a.emit(b"\r\n", 0)
    a.label("hex_table")
    a.emit(b"0123456789ABCDEF", 0)

    a.resolve()
    if len(a.b) > 510:
        raise EvalError(f"boot fixture code/data too large: {len(a.b)} bytes")
    a.b.extend(b"\x00" * (510 - len(a.b)))
    a.b.extend(b"\x55\xAA")
    image = bytearray(a.b)
    image.extend(b"\x00" * (FIXTURE_BOUNDS["image_bytes"] - len(image)))
    image_bytes = bytes(image)
    expected_line = f"{MARKER_READY}nonce={actual_nonce} sum={expected_sum}"
    return {
        "image": image_bytes,
        "image_sha256": sha256_bytes(image_bytes),
        "fixture_version": FIXTURE_VERSION,
        "mode": mode,
        "seed": seed,
        "nonce": actual_nonce,
        "printed_nonce": printed_nonce,
        "expected_checksum": expected_sum,
        "expected_ready_line": expected_line,
        "image_bytes": len(image_bytes),
        "deterministic_inputs_sha256": sha256_json({"fixture_version": FIXTURE_VERSION, "mode": mode, "seed": seed, "nonce": actual_nonce}),
    }


# ---------------------------------------------------------------------------
# Bounded QEMU execution
# ---------------------------------------------------------------------------

def _qemu_version() -> Optional[str]:
    try:
        out = subprocess.run([QEMU_BINARY, "--version"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=2, check=False, text=True)
        lines = (out.stdout or "").strip().splitlines()
        return lines[0][:200] if lines else None
    except (OSError, subprocess.SubprocessError):
        return None


def _make_qemu_preexec(timeout_s: float, *, fsize_mb: int = 32, as_mb: int = 2048, nofile: int = 256):
    cpu_int = max(1, int(timeout_s) + 2)

    def _limits() -> None:
        import resource

        try:
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        except (OSError, ValueError):
            pass
        for lim, vals in [
            (resource.RLIMIT_CPU, (cpu_int, cpu_int + 1)),
            (resource.RLIMIT_FSIZE, (fsize_mb * 1024 * 1024, fsize_mb * 1024 * 1024)),
            (resource.RLIMIT_NOFILE, (nofile, nofile)),
            (resource.RLIMIT_AS, (as_mb * 1024 * 1024, as_mb * 1024 * 1024)),
        ]:
            try:
                resource.setrlimit(lim, vals)
            except (OSError, ValueError):
                pass

    return _limits


def _read_text(path: Path, limit: int = 12000) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")[-limit:]
    except OSError:
        return ""


def _artifact_hash(path: Path) -> Dict[str, Any]:
    st = path.stat()
    return {"path": path.name, "sha256": sha256_file(path), "bytes": st.st_size}


def _execute_qemu(
    *,
    eval_dir: Path,
    out_dir: Path,
    fixture: bool,
    image_path: Optional[Path],
    image_role: Optional[str],
    guest_ready_marker: Optional[str],
    guest_failure_marker: Optional[str],
    fixture_mode: str,
    seed: str,
    nonce: Optional[str],
    timeout_s: float,
    memory_mb: int,
    accel: str,
    drive_if: str,
    max_image_mb: int,
    image_label: Optional[str] = None,
) -> Dict[str, Any]:
    if not (is_inside(out_dir, eval_dir) or is_under_approved_temp(out_dir)):
        raise SafetyViolation(f"boot evidence output must stay inside evaluation/ or approved scratch: {out_dir}")
    if out_dir.exists():
        raise SafetyViolation(f"boot evidence output directory already exists: {out_dir}")
    if timeout_s < FIXTURE_BOUNDS["min_timeout_s"] or timeout_s > FIXTURE_BOUNDS["max_timeout_s"]:
        raise EvalError(f"timeout_s must be within [{FIXTURE_BOUNDS['min_timeout_s']}, {FIXTURE_BOUNDS['max_timeout_s']}]")
    if memory_mb < FIXTURE_BOUNDS["min_memory_mb"] or memory_mb > FIXTURE_BOUNDS["max_memory_mb"]:
        raise EvalError(f"memory_mb must be within [{FIXTURE_BOUNDS['min_memory_mb']}, {FIXTURE_BOUNDS['max_memory_mb']}]")
    if accel != "tcg":
        raise EvalError("bounded QEMU boot adapter currently supports accel=tcg only (no host KVM device is exposed to the guest boundary)")
    if drive_if not in {"floppy", "ide"}:
        raise EvalError("drive_if must be floppy or ide")
    if max_image_mb < 1 or max_image_mb > 1024:
        raise EvalError("max_image_mb must be within [1, 1024]")
    if fixture:
        if fixture_mode not in FIXTURE_MODE_CHOICES:
            raise EvalError(f"unknown fixture mode: {fixture_mode}")
    else:
        if image_path is None or image_role not in {"os-image", "fixture-artifact"}:
            raise EvalError("configured image boot requires --image and --image-role os-image|fixture-artifact")
        if not image_path.is_file():
            raise EvalError(f"configured image not found or not a regular file: {image_path}")
        if image_path.stat().st_size > max_image_mb * 1024 * 1024:
            raise EvalError(f"configured image exceeds max_image_mb={max_image_mb}")
        if not guest_ready_marker or not guest_ready_marker.strip():
            raise EvalError("configured image boot requires a non-empty guest readiness marker from guest serial output")
        if len(guest_ready_marker) > 200 or any(ord(c) < 0x20 for c in guest_ready_marker):
            raise EvalError("guest_ready_marker must be printable <= 200 chars")
        if guest_failure_marker is not None and (not guest_failure_marker or any(ord(c) < 0x20 for c in guest_failure_marker)):
            raise EvalError("guest_failure_marker must be a non-empty printable string")
        if image_role == "os-image":
            # Never allow an evaluation boot fixture to be labelled as a guest OS image.
            head = image_path.read_bytes()[: min(64 * 1024, image_path.stat().st_size)]
            if MARKER_READY.encode("ascii") in head or MARKER_FAIL.encode("ascii") in head:
                raise EvalError("refusing to label the evaluation boot fixture as an OS image (fixture markers found in image)")
            if guest_ready_marker.startswith(MARKER_READY.strip()) or MARKER_FAIL.strip() in guest_ready_marker:
                raise EvalError("refusing fixture readiness marker as an OS-image guest readiness marker")
    qemu_version = _qemu_version()
    if not qemu_version:
        raise EvalError(f"{QEMU_BINARY} is not available on PATH")

    out_dir.mkdir(parents=True, exist_ok=False)
    artifacts_dir = out_dir / "artifacts"
    artifacts_dir.mkdir()
    run_id = f"qemu-boot-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}-{secrets.token_hex(3)}"
    work_root = (approved_scratch_base() / run_id).resolve()
    if not is_under_approved_temp(work_root):
        raise SafetyViolation(f"QEMU work root outside approved scratch: {work_root}")
    work_root.mkdir(parents=True, exist_ok=False)
    registry = TempToolingRegistry(evaluation_dir=eval_dir, work_root=work_root)
    registry.register(work_root, kind="qemu_boot_work_root", note=run_id)
    workdir = work_root / "work"
    workdir.mkdir()
    (workdir / "home").mkdir()
    captures = work_root / "captures"
    captures.mkdir()

    fixture_meta: Optional[Dict[str, Any]] = None
    input_image_ref: Optional[Dict[str, Any]] = None
    staged_binds: List[Tuple[Path, str]] = []
    try:
        if fixture:
            fixture_meta = build_boot_fixture(mode=fixture_mode, seed=seed, nonce=nonce)
            image_bytes = fixture_meta["image"]
            source_image = workdir / "fixture.img"
            source_image.write_bytes(image_bytes)
            input_ref = {"role": "evaluation_boot_fixture", "fixture_version": FIXTURE_VERSION, "mode": fixture_mode, "seed": seed, "image_sha256": fixture_meta["image_sha256"], "image_bytes": len(image_bytes)}
            input_image_ref = input_ref
            role = "fixture"
            effective_drive_if = "floppy"
            sandbox_image_path = "/tmp/work/fixture.img"
            boot_order = "a,menu=off"
        else:
            assert image_path is not None
            source_hash = sha256_file(image_path)
            source_image = image_path
            staged_image = workdir / "input.img"
            shutil.copyfile(image_path, staged_image)
            if sha256_file(staged_image) != source_hash:
                raise EvalError("staged configured image hash mismatch")
            input_ref = {"role": image_role, "label": image_label or image_path.name, "source_path_recorded": str(image_path), "image_sha256": source_hash, "image_bytes": image_path.stat().st_size}
            input_image_ref = input_ref
            role = image_role
            effective_drive_if = drive_if
            sandbox_image_path = "/tmp/work/input.img"
            boot_order = "c,menu=off" if drive_if == "ide" else "a,menu=off"

        sandbox_mode = effective_sandbox_mode("auto")
        swd = sandbox_workdir(sandbox_mode)
        # QEMU drive options: fixture floppy is read-only; configured IDE uses snapshot=on to keep source immutable.
        if effective_drive_if == "floppy":
            drive_arg = f"file={sandbox_image_path},format=raw,if=floppy,readonly=on"
        else:
            drive_arg = f"file={sandbox_image_path},format=raw,if=ide,index=0,media=disk,snapshot=on"
        inside_argv = [
            QEMU_BINARY,
            "-accel", accel,
            "-machine", "pc",
            "-cpu", "qemu64",
            "-m", f"{memory_mb}M",
            "-smp", "1",
            "-nodefaults",
            "-display", "none",
            "-vga", "none",
            "-monitor", "none",
            "-nic", "none",
            "-no-reboot",
            "-serial", f"file:{swd}/serial.log",
            "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
            "-drive", drive_arg,
            "-boot", f"order={boot_order}",
        ]
        qemu_args_sandbox = list(inside_argv)
        binds = staged_binds if sandbox_mode == "bwrap" else []
        if sandbox_mode == "none":
            # Direct fallback rewrites sandbox paths to host paths.
            inside_argv = [a.replace("/tmp/work", str(workdir)) for a in inside_argv]
        launch_argv, mount_manifest = build_command(mode=sandbox_mode, workdir=workdir, argv=inside_argv, read_only_binds=binds if sandbox_mode == "bwrap" else None)
        env = sanitized_env(home=f"{swd}/home" if sandbox_mode == "bwrap" else str(workdir / "home"), tmpdir="/tmp" if sandbox_mode == "bwrap" else str(workdir))
        qemu_stdout = captures / "qemu.stdout.log"
        qemu_stderr = captures / "qemu.stderr.log"
        serial_host = workdir / "serial.log"
        start_mono = time.monotonic()
        start_utc = utc_now()
        timed_out = False
        ready_mono: Optional[float] = None
        ready_utc: Optional[str] = None
        ready_after_exit = False
        stop_after_ready = False
        process_rc: Optional[int] = None
        rusage = None
        timed_out_after_ready = False
        stopped_after_ready = False
        stopped_after_failure_marker = False
        qemu_stopped_after_ready = False

        def serial_text() -> str:
            try:
                return serial_host.read_text(encoding="utf-8", errors="replace")
            except OSError:
                return ""

        def marker_seen(text: str) -> bool:
            if fixture:
                return (MARKER_READY in text) or (MARKER_FAIL in text)
            return bool(guest_ready_marker and guest_ready_marker in text)

        with open(qemu_stdout, "wb") as fo, open(qemu_stderr, "wb") as fe:
            proc = subprocess.Popen(
                launch_argv,
                cwd=str(Path("/") if sandbox_mode == "bwrap" else workdir),
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=fo,
                stderr=fe,
                start_new_session=True,
                preexec_fn=_make_qemu_preexec(timeout_s),
            )
            deadline = start_mono + timeout_s
            ready_deadline: Optional[float] = None
            results_obj = None
            while True:
                # Poll child exit without blocking.
                try:
                    pid, status, ru = os.wait4(proc.pid, os.WNOHANG)
                except ChildProcessError:
                    pid, status, ru = proc.pid, None, None
                if pid:
                    results_obj = (pid, status, ru)
                    break
                now = time.monotonic()
                text_now = serial_text()
                if ready_mono is None and marker_seen(text_now) and not (fixture and MARKER_FAIL in text_now):
                    ready_mono = now
                    ready_utc = utc_now()
                    if not fixture:
                        # Configured image guests stay alive at readiness; stop bounded.
                        stop_after_ready = True
                        ready_deadline = now + 0.25
                if (not fixture) and guest_failure_marker and guest_failure_marker in text_now and not stopped_after_failure_marker:
                    stopped_after_failure_marker = True
                    try:
                        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                    except (ProcessLookupError, PermissionError):
                        pass
                    stop_after_ready = False
                    ready_deadline = None
                if stop_after_ready and ready_deadline is not None and now >= ready_deadline:
                    stopped_after_ready = True
                    qemu_stopped_after_ready = True
                    try:
                        os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
                    except (ProcessLookupError, PermissionError):
                        pass
                    time.sleep(0.05)
                    try:
                        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                    except (ProcessLookupError, PermissionError):
                        pass
                if now >= deadline:
                    timed_out = True
                    try:
                        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                    except (ProcessLookupError, PermissionError):
                        try:
                            proc.kill()
                        except ProcessLookupError:
                            pass
                    # Reap killed process with bounded grace.
                    grace = time.monotonic() + 1.0
                    while time.monotonic() < grace:
                        try:
                            pid2, st2, ru2 = os.wait4(proc.pid, os.WNOHANG)
                        except ChildProcessError:
                            pid2, st2, ru2 = proc.pid, None, None
                        if pid2:
                            results_obj = (pid2, st2, ru2)
                            break
                        time.sleep(0.01)
                    break
                time.sleep(0.01)
            if results_obj is not None:
                _, status, rusage = results_obj
                if status is not None:
                    process_rc = os.waitstatus_to_exitcode(status)
                else:
                    process_rc = -9
            else:
                process_rc = -9
            proc.returncode = process_rc
            proc._child_created = False
        end_mono = time.monotonic()
        wall_s = end_mono - start_mono
        serial_final = serial_text()
        qemu_stdout_text = _read_text(qemu_stdout)
        qemu_stderr_text = _read_text(qemu_stderr)

        # If marker only appeared in final flush after process exit, record that honestly.
        if ready_mono is None and marker_seen(serial_final):
            ready_mono = end_mono
            ready_utc = utc_now()
            ready_after_exit = True

        lines = [ln.strip() for ln in serial_final.replace("\r", "\n").split("\n") if ln.strip()]
        ready_lines = [ln for ln in lines if MARKER_READY in ln]
        fail_lines = [ln for ln in lines if MARKER_FAIL in ln]
        observed_ready_line = ready_lines[0] if ready_lines else None
        observed_fail_line = fail_lines[0] if fail_lines else None
        observed_failure_marker = False
        if guest_failure_marker and guest_failure_marker in serial_final:
            observed_failure_marker = True

        readiness_verified = False
        readiness_checks: Dict[str, Any] = {}
        failure_reason: Optional[str] = None
        guest_failure_detail: Optional[str] = None
        status = "boot_failure"

        if fixture:
            assert fixture_meta is not None
            exp_line = fixture_meta["expected_ready_line"]
            exp_nonce = fixture_meta["nonce"]
            exp_sum = fixture_meta["expected_checksum"]
            observed_nonce = None
            observed_sum = None
            if observed_ready_line:
                m = re.search(r"nonce=([0-9a-fA-F]+)\s+sum=([0-9A-Fa-f]{2})", observed_ready_line)
                if m:
                    observed_nonce = m.group(1).lower()
                    observed_sum = m.group(2).upper()
            if observed_fail_line:
                m = re.search(r"reason=([A-Za-z0-9_.-]+)", observed_fail_line)
                guest_failure_detail = m.group(1) if m else "guest_failure_marker"
            readiness_checks = {
                "kind": "fixture_nonce_and_guest_computed_checksum",
                "expected_nonce": exp_nonce,
                "observed_nonce": observed_nonce,
                "expected_checksum": exp_sum,
                "observed_checksum": observed_sum,
                "expected_ready_line": exp_line,
                "observed_ready_line": observed_ready_line,
                "guest_exit_code_expected_qemu_rc": 1,
                "guest_exit_code_observed_qemu_rc": process_rc,
                "serial_ready_timestamp_live": ready_mono is not None and not ready_after_exit,
                "ready_observed": ready_mono is not None,
                "guest_reported_failure_marker": bool(observed_fail_line),
                "failed_checks": [],
            }
            if timed_out:
                status = "boot_timeout"
                failure_reason = "timeout_before_readiness" if not marker_seen(serial_final) else "timeout_after_readiness_before_exit"
            elif observed_fail_line:
                status = "boot_failure"
                failure_reason = "guest_reported_failure"
            elif observed_ready_line is not None:
                checks: List[str] = []
                if observed_nonce != exp_nonce:
                    checks.append("nonce_mismatch")
                if observed_sum != exp_sum:
                    checks.append("checksum_mismatch")
                if process_rc != 1:
                    checks.append("guest_exit_or_qemu_returncode_mismatch")
                readiness_checks["failed_checks"] = checks
                if checks:
                    status = "boot_failure"
                    failure_reason = "readiness_verification_failed:" + ",".join(checks)
                else:
                    readiness_verified = True
                    status = "boot_pass"
            else:
                status = "boot_failure"
                if qemu_stderr_text.strip():
                    failure_reason = "qemu_error_before_readiness"
                elif process_rc == 0:
                    failure_reason = "qemu_exited_without_readiness_marker"
                else:
                    failure_reason = "qemu_exit_before_readiness"
                readiness_checks["failed_checks"] = ["no_readiness_marker"]
        else:
            assert guest_ready_marker is not None
            # Configured image: operator-supplied marker must appear in guest serial output.
            ready_nonce = None
            readiness_checks = {
                "kind": "configured_image_guest_serial_marker",
                "guest_ready_marker": guest_ready_marker,
                "guest_failure_marker": guest_failure_marker,
                "marker_observed": ready_mono is not None,
                "observed_marker_live": ready_mono is not None and not ready_after_exit,
                "failure_marker_observed": observed_failure_marker,
                "serial_ready_timestamp_live": ready_mono is not None and not ready_after_exit,
                "ready_observed": ready_mono is not None,
                "guest_reported_failure_marker": observed_failure_marker,
                "failed_checks": [],
            }
            fixture_markers_seen = (MARKER_READY in serial_final) or (MARKER_FAIL in serial_final)
            if image_role == "os-image" and fixture_markers_seen:
                # Defence in depth: a mislabelled fixture image is never an OS boot pass.
                readiness_verified = False
                status = "boot_failure"
                failure_reason = "fixture_readiness_marker_in_os_image_attempt"
                readiness_checks["failed_checks"] = ["fixture_marker_in_os_image"]
            elif observed_failure_marker:
                status = "boot_failure"
                failure_reason = "guest_reported_failure_marker"
            elif timed_out and ready_mono is None:
                status = "boot_timeout"
                failure_reason = "timeout_before_readiness"
            elif ready_mono is not None:
                readiness_verified = True
                status = "boot_pass"
            else:
                status = "boot_failure"
                failure_reason = "qemu_error_before_readiness" if qemu_stderr_text.strip() else "qemu_exit_before_readiness"
                readiness_checks["failed_checks"] = ["guest_ready_marker_not_observed"]

        # Build output artifacts (persistent evidence under out_dir/artifacts).
        def copy_artifact(src: Path, dest_name: str) -> Dict[str, Any]:
            dest = artifacts_dir / dest_name
            shutil.copyfile(src, dest)
            info = _artifact_hash(dest)
            info["path"] = f"artifacts/{dest_name}"
            return info

        if fixture:
            assert fixture_meta is not None
            img_artifact = artifacts_dir / "boot-fixture.img"
            img_artifact.write_bytes(fixture_meta["image"])
            img_meta = _artifact_hash(img_artifact)
            img_meta["path"] = "artifacts/boot-fixture.img"
            img_meta["role"] = "boot_fixture_image"
            input_image_ref["sha256_matches_artifact"] = (img_meta["sha256"] == fixture_meta["image_sha256"])
        else:
            assert image_path is not None
            input_image_ref["role"] = image_role
            img_meta = None
        serial_host = workdir / "serial.log"
        if not serial_host.exists():
            serial_host.write_text("", encoding="utf-8")
        serial_artifact = copy_artifact(serial_host, "serial.log")
        serial_artifact["role"] = "guest_serial_output"
        stdout_artifact = copy_artifact(qemu_stdout, "qemu.stdout.log")
        stdout_artifact["role"] = "qemu_stdout"
        stderr_artifact = copy_artifact(qemu_stderr, "qemu.stderr.log")
        stderr_artifact["role"] = "qemu_stderr"
        qemu_args_payload = {
            "sandbox_argv": qemu_args_sandbox,
            "launch_argv": launch_argv,
            "sandbox_mode": sandbox_mode,
            "drive_if": effective_drive_if,
            "boot_order": boot_order,
            "network": "-nic none",
            "fault_devices": "isa-debug-exit iobase=0xf4 iosize=0x04",
            "nodefaults": True,
            "monitor": "none",
        }
        args_path = artifacts_dir / "qemu-args.json"
        args_path.write_text(json.dumps(qemu_args_payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        args_meta = _artifact_hash(args_path)
        args_meta["path"] = "artifacts/qemu-args.json"
        args_meta["role"] = "qemu_arguments"

        # Readiness status scopes/labels: fixture never OS-boot evidence.
        evidence_scope = "qemu-boot-fixture-not-os" if (fixture or image_role == "fixture-artifact") else "qemu-os-boot"
        os_boot_measured = bool(status == "boot_pass" and evidence_scope == "qemu-os-boot")
        fixture_booted = bool(fixture and status == "boot_pass" and readiness_verified)
        boot_seconds_live = round(ready_mono - start_mono, 6) if (ready_mono is not None and not ready_after_exit) else None
        boot_seconds_upper = round(ready_mono - start_mono, 6) if ready_mono is not None else None
        result: Dict[str, Any] = {
            "schema_version": RESULT_SCHEMA_VERSION,
            "framework": {"name": FRAMEWORK_NAME, "version": FRAMEWORK_VERSION},
            "run_id": run_id,
            "generated_utc": utc_now(),
            "kind": "qemu_boot_evidence",
            "status": status,
            "failure_reason": failure_reason,
            "guest_failure_detail": guest_failure_detail,
            "timed_out": timed_out,
            "timed_out_after_readiness": timed_out_after_ready,
            "qemu_stopped_after_ready": qemu_stopped_after_ready,
            "stopped_after_failure_marker": stopped_after_failure_marker,
            "readiness_verified": readiness_verified,
            "readiness": readiness_checks,
            "labels": {
                "evidence_scope": evidence_scope,
                "is_fixture": evidence_scope == "qemu-boot-fixture-not-os",
                "fixture_booted": fixture_booted,
                "os_boot_measured": os_boot_measured,
                "os_image_booted": bool(os_boot_measured),
                "host_process_baseline": False,
                "guest_is_fixture": bool(fixture or image_role == "fixture-artifact"),
                "never_claim_fixture_or_host_as_guest_os": True,
                "comparative_claim_allowed": False,
                "interpretation": (
                    "QEMU-booted deterministic evaluation fixture only (not BloodOS/T3OS/Ubuntu OS image; not a guest OS result)."
                    if evidence_scope == "qemu-boot-fixture-not-os"
                    else ("QEMU-booted configured OS image with explicit operator-supplied guest readiness marker; describe only within this configured image/plan."
                          if os_boot_measured else "QEMU boot of configured image did not verify guest readiness; not an OS boot pass.")
                ),
            },
            "boot_timing": {
                "start_utc": start_utc,
                "ready_utc": ready_utc,
                "boot_seconds_live_ready": boot_seconds_live,
                "boot_seconds_upper_bound": boot_seconds_upper,
                "process_wall_s": round(wall_s, 6),
                "ready_after_process_exit": ready_after_exit,
                "measurement_note": (
                    "fixture guest exits immediately after serial output; if live marker polling missed before exit, upper bound equals process wall time"
                    if fixture else "configured image marker timestamp observed while QEMU process was alive"
                ),
            },
            "resource_limits_and_isolation": {
                "sandbox_mode": sandbox_mode,
                "sandbox_mount_policy": mount_manifest.get("mount_policy"),
                "sandbox_mount_manifest": mount_manifest.get("mounts"),
                "guest_memory_mb": memory_mb,
                "guest_vcpus": 1,
                "guest_cpu_model": "qemu64",
                "guest_accel": accel,
                "qemu_network": "-nic none",
                "qemu_nodefaults": True,
                "qemu_monitor": "none",
                "qemu_display": "none",
                "host_shares": [],
                "draws_from_host_devices": False,
                "drive_mode": "readonly" if effective_drive_if == "floppy" else "snapshot=on",
                "host_limits": {
                    "timeout_s": timeout_s,
                    "rlimit_cpu_s": int(timeout_s) + 2,
                    "rlimit_fsize_mb": 32,
                    "rlimit_as_mb": 2048,
                    "rlimit_nofile": 256,
                    "rlimit_core": 0,
                    "artifact_max_image_mb": max_image_mb,
                },
                "process": {
                    "qemu_returncode": process_rc,
                    "timed_out": timed_out,
                    "wall_s": round(wall_s, 6),
                    "user_s": round(rusage.ru_utime, 6) if rusage else None,
                    "sys_s": round(rusage.ru_stime, 6) if rusage else None,
                    "maxrss_kb": rusage.ru_maxrss if rusage else None,
                    "inblock": rusage.ru_inblock if rusage else None,
                    "oublock": rusage.ru_oublock if rusage else None,
                },
            },
            "guest_input": input_image_ref,
            "qemu": {
                "binary": QEMU_BINARY,
                "version": qemu_version,
                "args_sandbox": qemu_args_sandbox,
                "args_artifact": "artifacts/qemu-args.json",
            },
            "artifacts": {
                "files": [a for a in ([img_meta] if img_meta else []) + [serial_artifact, stdout_artifact, stderr_artifact, args_meta] if a],
                "input_image_hash": input_image_ref.get("image_sha256") if input_image_ref else None,
                "serial_preview": summarize_text(serial_final, 1000),
                "qemu_stderr_preview": summarize_text(qemu_stderr_text, 800),
                "qemu_stdout_preview": summarize_text(qemu_stdout_text, 400),
            },
            "reproducibility": {
                "fixture_builder_version": FIXTURE_VERSION,
                "fixture_mode": fixture_mode if fixture else None,
                "seed": seed if fixture else None,
                "nonce": fixture_meta["nonce"] if fixture_meta else None,
                "deterministic_inputs_sha256": fixture_meta["deterministic_inputs_sha256"] if fixture_meta else None,
                "qemu_version": qemu_version,
                "qemu_args_template": [
                    a.replace(str(workdir), "{WORKDIR}").replace(str(source_image), "{IMAGE}") for a in qemu_args_sandbox
                ],
                "input_image_sha256": input_image_ref.get("image_sha256") if input_image_ref else None,
                "qemu_boot_evidence_version": 1,
                "guest_readiness_source": (
                    "guest-executed boot sector serial nonce+checksum + isa-debug-exit success code"
                    if fixture else "configured guest serial readiness marker"
                ),
                "host_echo_serial": False,
            },
            "gaps": [
                "Fixture boot validates QEMU boot evidence plumbing only; it is not a BloodOS/T3OS/Ubuntu OS image and cannot be used as guest-OS evidence.",
                "Fixture uses TCG, 1 vCPU, 32-bit real-mode boot sector; it does not test kernel/init/userspace/systemd/network/package boot.",
                "Configured OS image boot requires an external image and operator-supplied guest serial marker; no OS image is bundled or has been measured here.",
                "Boot timing for the fixture may be an upper bound (process wall time) because the guest exits immediately after serial output.",
            ] if fixture else [
                "Configured image boot evidence applies only to the declared image/role/marker and matching guest hardware profile; OS equivalence needs the full workload/human/agent campaign.",
                "Only TCG acceleration and configured drive args are supported by this adapter version.",
            ],
        }
        write_json(out_dir / "evidence.json", result)
        # Cleanup scratch and verify ledger.
        cleanup_work = registry.cleanup(work_root)
        try:
            work_root.parent.rmdir()
        except OSError:
            pass
        ledger = registry.snapshot()
        ledger["work_root_cleanup"] = cleanup_work
        if not cleanup_work.get("removed", False):
            ledger["all_removed"] = False
            ledger["removal_verified"] = False
            ledger.setdefault("leftovers", []).append(str(work_root))
        write_json(out_dir / "removal_ledger.json", ledger)
        result["temporary_tooling"] = {
            "ledger_path": "removal_ledger.json",
            "tracked_paths_created": ledger["temporary_paths_created_count"],
            "outside_repo_scratch_count": ledger["outside_repo_scratch_count"],
            "outside_repo_scratch_removed": ledger["outside_repo_scratch_removed"],
            "all_removed": ledger["all_removed"],
            "leftovers": ledger["leftovers"],
            "external_tooling_created": ledger["external_tooling_created"],
            "approved_scratch_parent": ledger.get("approved_scratch_parent"),
            "note": "QEMU scratch/artifacts staged in approved outside-repo temp and verified removed; evidence artifacts persist under output dir.",
        }
        write_json(out_dir / "evidence.json", result)
        report_md = _render_boot_report(result)
        (out_dir / "report.md").write_text(report_md, encoding="utf-8")
        publicize_evidence_dir(eval_dir, out_dir)
        return json.loads((out_dir / "evidence.json").read_text(encoding="utf-8"))
    except Exception:
        cleanup_work = registry.cleanup(work_root)
        try:
            work_root.parent.rmdir()
        except OSError:
            pass
        raise


def run_qemu_boot(
    *,
    eval_dir: Path,
    out_dir: Path,
    fixture: bool,
    image_path: Optional[Path] = None,
    image_role: Optional[str] = None,
    guest_ready_marker: Optional[str] = None,
    guest_failure_marker: Optional[str] = None,
    fixture_mode: str = "success",
    seed: str = "20261226",
    nonce: Optional[str] = None,
    timeout_s: float = 4.0,
    memory_mb: int = 32,
    accel: str = "tcg",
    drive_if: str = "floppy",
    max_image_mb: int = FIXTURE_BOUNDS["max_image_mb"],
    image_label: Optional[str] = None,
) -> Dict[str, Any]:
    return _execute_qemu(
        eval_dir=eval_dir,
        out_dir=out_dir,
        fixture=fixture,
        image_path=image_path,
        image_role=image_role,
        guest_ready_marker=guest_ready_marker,
        guest_failure_marker=guest_failure_marker,
        fixture_mode=fixture_mode,
        seed=seed,
        nonce=nonce,
        timeout_s=timeout_s,
        memory_mb=memory_mb,
        accel=accel,
        drive_if=drive_if,
        max_image_mb=max_image_mb,
        image_label=image_label,
    )


def _render_boot_report(result: Dict[str, Any]) -> str:
    labels = result["labels"]
    lines = [
        "# QEMU Boot Evidence Report",
        "",
        f"- Run ID: `{result['run_id']}`",
        f"- Status: **{result['status']}**",
        f"- Evidence scope: **{labels['evidence_scope']}**",
        f"- Guest is fixture: **{labels['guest_is_fixture']}**; fixture booted: **{labels['fixture_booted']}**; OS boot measured: **{labels['os_boot_measured']}**; OS image booted: **{labels['os_image_booted']}**",
        f"- Interpretation: {labels['interpretation']}",
        f"- Failure reason: `{result.get('failure_reason')}`; timed out: **{result['timed_out']}**; readiness verified: **{result['readiness_verified']}**",
        "",
        "## Boot timing",
        "",
    ]
    bt = result["boot_timing"]
    lines.append(f"- start UTC: `{bt['start_utc']}`; ready UTC: `{bt['ready_utc']}`")
    lines.append(f"- boot seconds (live ready): {bt['boot_seconds_live_ready']}; upper bound: {bt['boot_seconds_upper_bound']}; process wall: {bt['process_wall_s']}")
    lines.append(f"- ready after process exit: {bt['ready_after_process_exit']} — {bt['measurement_note']}")
    lines += [
        "",
        "## Guest-specific readiness",
        "",
    ]
    for k, v in result["readiness"].items():
        lines.append(f"- {k}: `{v}`")
    lines += [
        "",
        "## Resource limits and isolation",
        "",
    ]
    rl = result["resource_limits_and_isolation"]
    for key in ["sandbox_mode", "sandbox_mount_policy", "guest_memory_mb", "guest_vcpus", "guest_cpu_model", "guest_accel", "qemu_network", "qemu_nodefaults", "drive_mode", "host_limits", "process"]:
        lines.append(f"- {key}: `{rl.get(key)}`")
    lines += ["", "## Artifacts and hashes", ""]
    for a in result["artifacts"]["files"]:
        lines.append(f"- `{a.get('path')}` sha256 `{a.get('sha256')}` bytes {a.get('bytes')} role `{a.get('role')}`")
    lines.append(f"- guest input: `{json.dumps(result.get('guest_input'), sort_keys=True)}`")
    lines += ["", "## Reproducibility", ""]
    for k, v in result["reproducibility"].items():
        lines.append(f"- {k}: `{v}`")
    lines += ["", "## Temporary tooling removal", ""]
    tt = result["temporary_tooling"]
    lines.append(f"- tracked paths: {tt['tracked_paths_created']}; outside-repo scratch: {tt['outside_repo_scratch_count']}; removed verified: {tt['outside_repo_scratch_removed']}; leftovers: {tt['leftovers']}; external tooling: {tt['external_tooling_created']}")
    lines += ["", "## Gaps / non-claims", ""]
    for g in result["gaps"]:
        lines.append(f"- {g}")
    lines.append("")
    return "\n".join(lines)


def qemu_capability_probe() -> Dict[str, Any]:
    version = _qemu_version()
    return {
        "binary": QEMU_BINARY,
        "available": bool(version),
        "version": version,
        "accel_supported": ["tcg"],
        "fixture_builder_version": FIXTURE_VERSION,
        "fixture_modes": list(FIXTURE_MODE_CHOICES),
        "bounds": dict(FIXTURE_BOUNDS),
        "labels": {
            "fixture_scope": "qemu-boot-fixture-not-os",
            "configured_os_image_scope": "qemu-os-boot (only with explicit image-role os-image and guest serial marker)",
            "never_claim_fixture_as_os": True,
        },
    }
