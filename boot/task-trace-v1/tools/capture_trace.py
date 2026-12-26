#!/usr/bin/env python3
"""Deterministic QEMU/GDB capture harness for the self-contained trace overlay.

Subcommands:
  verify-capture  lightweight parser/comparator over supplied memory dump + GDB log
                  + raw QEMU exit token (no QEMU/GDB execution; fixture/CI safe).
  capture         future heavy-slot path: launch pinned QEMU 10.2.1 with -S gdbstub,
                  stop at fixed boot-bridge out breakpoint 0x100320, read RIP/RAX/RDX/RSP,
                  dump the handoff-reserved trace region 0x200c000..0x200e000, detach/quit,
                  then compare against the frozen 50-event oracle. NOT executed here.

The raw QEMU process exit (isa-debug-exit, expected 179) is kept separate from the decoded
guest status (expected 89) and from GDB RAX at the fixed out instruction. Pre-existing stale
capture artifacts and frozen-published-artifact substitution are refused before launch.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
LANE = HERE.parent
sys.path.insert(0, str(HERE))
import compare_oracle  # noqa: E402
import preserve  # noqa: E402
import trace_lib  # noqa: E402
import trace_paths  # noqa: E402

ROOT = trace_paths.find_root(LANE)

CAPTURE_ARTIFACT_NAMES = (
    "trace.bin", "gdb.cmd", "gdb.log", "raw-exit.txt", "capture.json",
)
FROZEN_ARTIFACT_SHA256 = preserve.FROZEN_IMAGE_SHA256


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _port_is_listening(port: int) -> bool:
    """Check for a listening loopback 127.0.0.1/::1 socket without a probe connection."""
    accepted = {
        "/proc/net/tcp": {f"0100007F:{port:04X}"},
        "/proc/net/tcp6": {
            f"00000000000000000000000001000000:{port:04X}",
            f"0000000000000000FFFF00000100007F:{port:04X}",
        },
    }
    for name, targets in accepted.items():
        try:
            lines = Path(name).read_text().splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            parts = line.split()
            if len(parts) < 4 or parts[3].upper() != "0A":
                continue
            if parts[1].upper() in targets:
                return True
    return False

def wait_for_port(port: int, timeout: float, proc=None) -> bool:
    """Wait for QEMU gdbstub to listen; never opens/closes a probe connection."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            return False
        if _port_is_listening(port):
            return True
        time.sleep(0.02)
    return False


def file_sha256(path: Path) -> str:
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise trace_lib.TraceError("artifact", f"artifact missing/symlink: {path.name}")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def validate_capture_image(image: Path, expect_image_sha256: str | None = None) -> str:
    """Bind the captured image to an expected digest and reject published artifacts."""
    image = Path(image)
    digest = file_sha256(image)
    if expect_image_sha256 is not None:
        if not (isinstance(expect_image_sha256, str) and len(expect_image_sha256) == 64
                and all(c in "0123456789abcdef" for c in expect_image_sha256)):
            raise trace_lib.TraceError("artifact", "expected image sha256 malformed")
        if digest != expect_image_sha256:
            raise trace_lib.TraceError(
                "artifact",
                f"artifact substitution refused: image sha256 {digest} != expected "
                f"{expect_image_sha256}")
    if digest in FROZEN_ARTIFACT_SHA256:
        raise trace_lib.TraceError(
            "artifact", "artifact substitution refused: frozen published task-guest artifact")
    return digest


def reject_stale_capture_artifacts(out_dir: Path) -> None:
    """Fail closed on pre-existing capture artifacts/symlinks before launching QEMU/GDB."""
    out_dir = Path(out_dir)
    if out_dir.is_symlink() or (out_dir.exists() and not out_dir.is_dir()):
        raise trace_lib.TraceError("stale_capture", "capture output dir symlink/non-directory refused")
    for name in CAPTURE_ARTIFACT_NAMES:
        p = out_dir / name
        if p.is_symlink():
            raise trace_lib.TraceError("stale_capture", f"refusing symlink capture artifact: {name}")
        if p.exists():
            if not p.is_file():
                raise trace_lib.TraceError("stale_capture", f"capture artifact not a file: {name}")
            raise trace_lib.TraceError(
                "stale_capture", f"stale trace/capture artifact refused before launch: {name}")


def run_capture(root: Path, pins_path: Path, image: Path, out_dir: Path,
                qemu: str = "qemu-system-x86_64", gdb: str = "gdb",
                timeout: float = 8.0, expect_image_sha256: str | None = None) -> dict:
    """Execute one pinned QEMU -S / GDB batch capture. Future heavy-slot path only."""
    root = Path(root).resolve()
    raw_out = Path(out_dir)
    if raw_out.is_symlink():
        raise trace_lib.TraceError("stale_capture", "capture output dir symlink refused")
    try:
        out_dir = trace_paths.ensure_owned_output(raw_out, root, LANE)
    except ValueError as exc:
        raise trace_lib.TraceError("capture", str(exc)) from exc
    image = Path(image)
    image_sha = validate_capture_image(image, expect_image_sha256)
    abi = trace_lib.load_abi()
    qver = subprocess.run([qemu, "--version"], capture_output=True, text=True, timeout=5)
    vline = qver.stdout.splitlines()[0] if qver.stdout.splitlines() else ""
    if not trace_lib.qemu_version_matches(vline):
        raise trace_lib.TraceError("capture", f"QEMU not pinned 10.2.1: {vline!r}")
    if shutil.which(gdb) is None:
        raise trace_lib.TraceError("capture", f"GDB not found: {gdb}")
    if out_dir.exists():
        reject_stale_capture_artifacts(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    reject_stale_capture_artifacts(out_dir)

    port = free_port()
    dump_path = out_dir / "trace.bin"
    gdb_cmd = out_dir / "gdb.cmd"
    breakpoint = int(abi["capture"]["breakpoint_vaddr"], 0)
    dump_base = int(abi["capture"]["dump_vaddr"], 0)
    dump_end = int(abi["capture"]["dump_end"], 0)
    gdb_cmd.write_text(trace_lib.build_gdb_script(
        port, dump_path, breakpoint=breakpoint, dump_base=dump_base, dump_end=dump_end))
    qcmd = [
        qemu, "-m", "64M", "-kernel", str(image),
        "-display", "none", "-serial", "none",
        "-device", "isa-debug-exit,iobase=0x501,iosize=0x04",
        "-no-reboot", "-S", "-gdb", f"tcp:127.0.0.1:{port}",
    ]
    qproc = subprocess.Popen(qcmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    raw_token = "timeout"
    raw_int = None
    gdb_out = ""
    try:
        if not wait_for_port(port, min(timeout, 5.0), qproc):
            raise trace_lib.TraceError("capture", "QEMU gdbstub did not listen")
        gp = subprocess.run([gdb, "-nx", "-batch", "-x", str(gdb_cmd)],
                            capture_output=True, text=True, timeout=timeout)
        gdb_out = gp.stdout
        (out_dir / "gdb.log").write_text(gdb_out)
        if gp.returncode != 0:
            raise trace_lib.TraceError("capture", f"GDB batch exited {gp.returncode}")
        try:
            rc = qproc.wait(timeout=min(timeout, 2.0))
        except subprocess.TimeoutExpired as exc:
            raise trace_lib.TraceError("capture", "QEMU did not exit after detach") from exc
        if rc < 0:
            raw_token = f"signal:{-rc}"
        else:
            raw_int = rc
            raw_token = f"exit:{rc}"
        (out_dir / "raw-exit.txt").write_text(raw_token + "\n")
        if not dump_path.is_file() or dump_path.is_symlink():
            raise trace_lib.TraceError("capture", "GDB did not create a fresh trace dump")
        blob = dump_path.read_bytes()
        if len(blob) != int(abi["reserved_memory"]["bytes"]):
            raise trace_lib.TraceError("capture",
                f"trace dump size {len(blob)} != {abi['reserved_memory']['bytes']}")
        if validate_capture_image(image, expect_image_sha256) != image_sha:
            raise trace_lib.TraceError("artifact", "captured image changed during run")
        pins = compare_oracle.load_pins(Path(pins_path))
        report = compare_oracle.run_comparison(
            root, pins, blob, gdb_out, raw_token,
            scope="QEMU 10.2.1 -S/GDB capture of built instrumented guest",
            qemu_executed=True, gdb_executed=True, instrumentation_built=True,
            artifact={"image_sha256": image_sha, "basename": image.name},
            expected_image_sha256=image_sha,
        )
        (out_dir / "capture.json").write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n")
        return report
    except Exception:
        if qproc.poll() is None:
            qproc.terminate()
            try:
                qproc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                qproc.kill()
                qproc.wait()
        raise
    finally:
        if qproc.poll() is None:
            qproc.kill()
            qproc.wait()


def verify_capture_cli(args) -> int:
    root = Path(args.root).resolve()
    pins = compare_oracle.load_pins(Path(args.pins))
    blob = Path(args.blob).read_bytes()
    gdb_log = Path(args.gdb_log).read_text()
    raw_text = args.raw_exit
    if Path(raw_text).is_file():
        raw_text = Path(raw_text).read_text().strip()
    raw_token = int(raw_text) if raw_text.isdigit() else raw_text
    expect = args.expect_image_sha256
    report = compare_oracle.run_comparison(
        root, pins, blob, gdb_log, raw_token,
        scope=args.scope, qemu_executed=args.qemu_executed,
        gdb_executed=args.gdb_executed,
        instrumentation_built=args.instrumentation_built,
        expected_image_sha256=expect,
    )
    if args.out:
        out = Path(args.out)
        if not out.is_absolute():
            out = LANE / out
        compare_oracle.write_inside_lane(
            out, (json.dumps(report, indent=2, sort_keys=True) + "\n").encode())
    print(f"verify-capture: PASS raw_qemu_exit={report['raw_qemu_exit']} "
          f"guest_status={report['guest_status']} "
          f"events={report['trace']['observed_events']}/{report['trace']['expected_events']} "
          f"static_stack={report['preservation']['static_stack']['status']}")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    vc = sub.add_parser("verify-capture")
    vc.add_argument("--root", default=str(ROOT))
    vc.add_argument("--pins", default=str(LANE / "pins.json"))
    vc.add_argument("--blob", required=True)
    vc.add_argument("--gdb-log", required=True)
    vc.add_argument("--raw-exit", required=True)
    vc.add_argument("--out", default=None)
    vc.add_argument("--scope", default="supplied capture-file comparison")
    vc.add_argument("--qemu-executed", action="store_true")
    vc.add_argument("--gdb-executed", action="store_true")
    vc.add_argument("--instrumentation-built", action="store_true")
    vc.add_argument("--expect-image-sha256", default=None)
    cap = sub.add_parser("capture")
    cap.add_argument("--root", default=str(ROOT))
    cap.add_argument("--pins", default=str(LANE / "pins.json"))
    cap.add_argument("--image", required=True)
    cap.add_argument("--out-dir", required=True)
    cap.add_argument("--qemu", default="qemu-system-x86_64")
    cap.add_argument("--gdb", default="gdb")
    cap.add_argument("--timeout", type=float, default=8.0)
    cap.add_argument("--expect-image-sha256", default=None)
    args = ap.parse_args(argv)
    try:
        if args.cmd == "verify-capture":
            return verify_capture_cli(args)
        if args.cmd == "capture":
            if not args.expect_image_sha256:
                raise trace_lib.TraceError(
                    "artifact",
                    "--expect-image-sha256 is required to bind a fresh capture image")
            out = Path(args.out_dir)
            if not out.is_absolute():
                out = LANE / out
            report = run_capture(Path(args.root), Path(args.pins), Path(args.image),
                                 out, qemu=args.qemu, gdb=args.gdb, timeout=args.timeout,
                                 expect_image_sha256=args.expect_image_sha256)
            print(f"capture: PASS raw_qemu_exit={report['raw_qemu_exit']} "
                  f"guest_status={report['guest_status']} "
                  f"events={report['trace']['observed_events']}/"
                  f"{report['trace']['expected_events']}")
            return 0
        return 2
    except (trace_lib.TraceError, preserve.CheckError, OSError, ValueError, KeyError,
            subprocess.SubprocessError) as exc:
        kind = getattr(exc, "kind", "capture")
        print(f"capture_trace: FAIL[{kind}]: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
