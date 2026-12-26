#!/usr/bin/env python3
"""QEMU serial-readiness and capture-control tests for the integrated BloodOS guest.

Runs the guest image under pinned QEMU 10.2.1 with a COM1 `file:` chardev at 64/96/128 MiB and
checks the exact structured readiness line emitted through the Blood serial driver, plus a
`-serial none` control that must still complete the memory milestone without hanging. Optional
negative image controls (out-of-window port, guest fatal, RPC cap) can be supplied with
`--fatal-image LABEL:EXIT:PATH`; they must exit with the distinct fatal status and capture exactly
zero serial bytes. Optional acceptance boundary controls use `--accept-image LABEL:EXIT:HEX:PATH`
(HEX `-` means zero bytes). This is a host/QEMU test harness only: it performs no builds, does not
mutate the checkout, and uses only scratch under `.bloodos`. No hardware/UART claim.
"""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

EXPECTED_LINE = (
    "BLOODOS_SERIAL v=1 state=ready presence=present failure=none ready=1 "
    "port=0x03f8 divisor=1 polls=1 budget=100000 init_writes=9 lsr=0x60 err=0x00\r\n"
)
EXPECTED_KEYS = [
    "v",
    "state",
    "presence",
    "failure",
    "ready",
    "port",
    "divisor",
    "polls",
    "budget",
    "init_writes",
    "lsr",
    "err",
]
# Distinct fatal statuses from mailbox/emitter controls (QEMU exit = (value << 1) | 1).
FATAL_EXITS = {
    "guest-fatal": 249,
    "rpc-limit": 251,
    "port-window": 253,
    "unknown-request": 255,
}
CASES = [
    ("ready-com1-64M", "64M", "file"),
    ("ready-com1-96M", "96M", "file"),
    ("ready-com1-128M", "128M", "file"),
    ("no-serial-backend-still-boots", "64M", "none"),
]


def run_qemu(qemu: str, image: Path, scratch: Path, label: str, ram: str, serial_mode: str):
    log = scratch / f"{label}.serial.log"
    serial_arg = f"file:{log}" if serial_mode == "file" else "none"
    if log.exists():
        log.unlink()
    cmd = [
        qemu,
        "-m",
        ram,
        "-kernel",
        str(image),
        "-display",
        "none",
        "-serial",
        serial_arg,
        "-device",
        "isa-debug-exit,iobase=0x501,iosize=0x04",
        "-no-reboot",
    ]
    try:
        proc = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            timeout=8,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return None, log, f"{label}: QEMU timeout after 8s"
    return proc, log, None


def run_case(qemu: str, image: Path, scratch: Path, label: str, ram: str, serial_mode: str):
    proc, log, timeout = run_qemu(qemu, image, scratch, label, ram, serial_mode)
    if timeout:
        return False, timeout
    if proc.returncode != 85:
        detail = proc.stderr.decode("utf-8", "replace").strip()
        return False, f"{label}: QEMU exit {proc.returncode} (want 85 from guest 42){' ' + detail if detail else ''}"
    if serial_mode != "file":
        return True, f"PASS {label}: QEMU exit 85 with serial backend disabled"
    try:
        raw = log.read_bytes()
    except OSError as exc:
        return False, f"{label}: cannot read serial capture {log}: {exc}"
    text = raw.decode("ascii", "replace")
    if text != EXPECTED_LINE:
        return False, f"{label}: serial capture {text!r} != expected {EXPECTED_LINE!r}"
    fields = text.rstrip("\r\n").split(" ")
    if fields[0] != "BLOODOS_SERIAL" or len(fields) != 1 + len(EXPECTED_KEYS):
        return False, f"{label}: readiness line shape invalid: {text!r}"
    if [item.split("=", 1)[0] for item in fields[1:]] != EXPECTED_KEYS:
        return False, f"{label}: readiness key order invalid: {text!r}"
    return True, f"PASS {label}: exact readiness line captured on COM1"


def run_fatal_control(qemu: str, scratch: Path, spec: str):
    parts = spec.split(":", 2)
    if len(parts) != 3:
        return False, f"bad --fatal-image {spec!r} (want LABEL:EXIT:PATH)"
    label, want_text, image_text = parts
    try:
        want = int(want_text)
    except ValueError:
        return False, f"{label}: invalid expected exit {want_text!r}"
    image = Path(image_text)
    if not image.is_file():
        return False, f"{label}: missing image {image}"
    proc, log, timeout = run_qemu(qemu, image, scratch, label, "64M", "file")
    if timeout:
        return False, timeout
    if proc.returncode != want:
        return False, f"{label}: QEMU exit {proc.returncode} (want fatal {want})"
    if not log.is_file():
        return False, f"{label}: missing serial capture control file"
    raw = log.read_bytes()
    if raw:
        return False, f"{label}: fatal control captured {len(raw)} bytes (want 0): {raw!r}"
    return True, f"PASS {label}: fatal exit {want} with zero captured bytes"


def run_accept_control(qemu: str, scratch: Path, spec: str):
    parts = spec.split(":", 3)
    if len(parts) != 4:
        return False, f"bad --accept-image {spec!r} (want LABEL:EXIT:HEX:PATH)"
    label, want_text, hex_text, image_text = parts
    try:
        want = int(want_text)
        expected = b"" if hex_text == "-" else bytes.fromhex(hex_text)
    except ValueError:
        return False, f"{label}: invalid expected exit/hex {want_text!r}/{hex_text!r}"
    image = Path(image_text)
    if not image.is_file():
        return False, f"{label}: missing image {image}"
    proc, log, timeout = run_qemu(qemu, image, scratch, label, "64M", "file")
    if timeout:
        return False, timeout
    if proc.returncode != want:
        return False, f"{label}: QEMU exit {proc.returncode} (want accepted {want})"
    if not log.is_file():
        return False, f"{label}: missing serial capture control file"
    raw = log.read_bytes()
    if raw != expected:
        return False, f"{label}: accepted capture {raw!r} != expected {expected!r}"
    return True, f"PASS {label}: accepted exit {want} with exact capture {len(raw)} bytes"


def default_scratch() -> Path:
    root = Path(os.environ.get("BLOODOS_WORKSPACE_ROOT", ".")).resolve()
    candidate = root / ".bloodos" / "tmp"
    if candidate.is_dir() and not candidate.is_symlink():
        return candidate
    return Path.cwd() / ".bloodos" / "tmp"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", default="qemu-system-x86_64", help="QEMU binary")
    parser.add_argument("--image", required=True, help="Boot ELF32 multiboot image")
    parser.add_argument("--scratch", default=None, help="Scratch root under .bloodos/tmp")
    parser.add_argument(
        "--qemu-version",
        default="10.2.1",
        help="Required QEMU version substring (default 10.2.1; pass empty to skip)",
    )
    parser.add_argument(
        "--fatal-image",
        action="append",
        default=[],
        metavar="LABEL:EXIT:PATH",
        help="Optional fatal negative control expecting QEMU exit and zero captured bytes (repeatable)",
    )
    parser.add_argument(
        "--accept-image",
        action="append",
        default=[],
        metavar="LABEL:EXIT:HEX:PATH",
        help="Optional accepted boundary control expecting QEMU exit and exact capture bytes (repeatable)",
    )
    args = parser.parse_args()

    qemu = shutil.which(args.qemu) if not Path(args.qemu).is_file() else args.qemu
    if not qemu or not Path(qemu).is_file():
        print(f"FAIL missing QEMU binary: {args.qemu}", file=sys.stderr)
        return 2
    image = Path(args.image)
    if not image.is_file():
        print(f"FAIL missing boot image: {image}", file=sys.stderr)
        return 2

    if args.qemu_version:
        try:
            ver = subprocess.run(
                [qemu, "--version"],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=5,
                check=False,
            ).stdout.decode("utf-8", "replace")
        except (OSError, subprocess.TimeoutExpired) as exc:
            print(f"FAIL cannot query QEMU version: {exc}", file=sys.stderr)
            return 2
        if args.qemu_version not in ver:
            print(
                f"FAIL QEMU version must contain {args.qemu_version!r}: {ver.strip()}",
                file=sys.stderr,
            )
            return 2

    base = Path(args.scratch) if args.scratch else default_scratch()
    try:
        base.mkdir(parents=True, exist_ok=True)
        if base.is_symlink():
            raise RuntimeError("scratch root is a symlink")
        scratch = Path(tempfile.mkdtemp(prefix="serial-qemu-", dir=str(base)))
    except OSError as exc:
        print(f"FAIL cannot create scratch under {base}: {exc}", file=sys.stderr)
        return 2

    failures = 0
    total = 0
    try:
        for label, ram, mode in CASES:
            ok, line = run_case(qemu, image, scratch, label, ram, mode)
            print(line)
            total += 1
            if not ok:
                failures += 1
        for spec in args.fatal_image:
            ok, line = run_fatal_control(qemu, scratch, spec)
            print(line)
            total += 1
            if not ok:
                failures += 1
        for spec in args.accept_image:
            ok, line = run_accept_control(qemu, scratch, spec)
            print(line)
            total += 1
            if not ok:
                failures += 1
    finally:
        shutil.rmtree(scratch, ignore_errors=True)

    if failures:
        print(f"FAIL {failures} serial-readiness/control case(s) failed", file=sys.stderr)
        return 1
    print(f"PASS {total} serial-readiness/control cases")
    return 0


if __name__ == "__main__":
    sys.exit(main())
