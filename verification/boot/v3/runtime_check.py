#!/usr/bin/env python3
"""Independent, signal-aware runtime QEMU/GDB check for isolated v3 snapshot.

Invoked by run_gated_runtime.sh after boot/test.sh in the same heavy-job slot.
All outputs/scratch are under the isolated snapshot; this script writes nothing
into the source checkout.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

QEMU = os.environ.get("QEMU", "qemu-system-x86_64")
COMMON = ["-display", "none", "-serial", "none",
          "-device", "isa-debug-exit,iobase=0x501,iosize=0x04", "-no-reboot"]


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run_qemu(image: Path, mem: str | None, timeout: float = 8.0):
    cmd = [QEMU]
    if mem:
        cmd += ["-m", mem]
    cmd += ["-kernel", str(image)] + COMMON
    try:
        cp = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                            timeout=timeout)
        return cp.returncode, False, cp.stderr.decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        return None, True, ""


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def gdb_probe(work: Path, image: Path, breakpoint: int, expected_exit: int,
              label: str, *, positive_stack: bool = False,
              want_cr2: int | None = None, want_ecode: int | None = None,
              ecode_mask: int | None = None):
    """Run one QEMU -S gdbstub check; return list of (ok, label, detail)."""
    out = []
    if shutil.which("gdb") is None:
        return [(False, f"GDB {label}", "gdb not found")]
    port = free_port()
    cmd_path = work / f"gdb-{label}.cmd"
    cmd_path.write_text(
        "set pagination off\n"
        "set confirm off\n"
        "set architecture i386:x86-64\n"
        f"target remote 127.0.0.1:{port}\n"
        f"hbreak *{breakpoint:#x}\n"
        "continue\n"
        'printf "RIP=%#lx\\n", $rip\n'
        'printf "RSP=%#lx\\n", $rsp\n'
        'printf "RAX=%#lx\\n", $rax\n'
        'printf "RDX=%#lx\\n", $rdx\n'
        'printf "CR2=%#lx\\n", $cr2\n'
        'printf "EFLAGS=%#lx\\n", $eflags\n'
        'printf "ECODE=%#llx\\n", *(unsigned long long*)$rsp\n'
        'printf "TSS_IST1=%#llx\\n", *(unsigned long long*)0x101124\n'
        'printf "CR0=%#lx\\n", $cr0\n'
        "detach\nquit\n"
    )
    qcmd = [QEMU, "-m", "64M", "-kernel", str(image), "-display", "none",
            "-serial", "none", "-device", "isa-debug-exit,iobase=0x501,iosize=0x04",
            "-no-reboot", "-S", "-gdb", f"tcp:127.0.0.1:{port}"]
    qemu = subprocess.Popen(qcmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(0.4)
        gp = subprocess.run(["gdb", "-nx", "-batch", "-x", str(cmd_path)],
                            capture_output=True, text=True, timeout=8.0)
        vals = {m.group(1): int(m.group(2), 0)
                for m in re.finditer(r"^([A-Z0-9_]+)=(0x[0-9a-fA-F]+|\d+)$",
                                     gp.stdout, re.M)}
        have = lambda key: key in vals
        base_ok = gp.returncode == 0 and have("RIP") and have("RSP")
        out.append((base_ok, f"GDB {label} stopped at handler/probe",
                    f"gdb_rc={gp.returncode} rip={vals.get('RIP')} rsp={vals.get('RSP')}"))
        if base_ok:
            if positive_stack:
                out.append((vals.get("RIP") == breakpoint and vals.get("RSP") == 0x2004ff0
                            and vals.get("RAX") == 42 and vals.get("RDX") == 0x501,
                            f"GDB positive normal stack/out state {label}",
                            f"rip={vals.get('RIP')} rsp={vals.get('RSP')} "
                            f"rax={vals.get('RAX')} rdx={vals.get('RDX')}"))
            else:
                rsp = vals.get("RSP", 0)
                eflags = vals.get("EFLAGS", 0)
                out.append((0x2010000 <= rsp <= 0x2013ff0 and (eflags & 0x200) == 0,
                            f"GDB {label} IST1 exception stack with IF=0",
                            f"rsp={rsp:#x} eflags={eflags:#x}"))
                if want_cr2 is not None:
                    out.append((vals.get("CR2") == want_cr2,
                                f"GDB {label} CR2={want_cr2:#x}",
                                f"cr2={vals.get('CR2')}"))
                if want_ecode is not None:
                    out.append((vals.get("ECODE") == want_ecode,
                                f"GDB {label} error code {want_ecode:#x}",
                                f"ecode={vals.get('ECODE')}"))
                if ecode_mask is not None:
                    out.append(((vals.get("ECODE", 0) & ecode_mask) == ecode_mask,
                                f"GDB {label} error code mask {ecode_mask:#x}",
                                f"ecode={vals.get('ECODE')}"))
            out.append((vals.get("TSS_IST1") == 0x2013ff0 and
                        (vals.get("CR0", 0) & 0x10001) == 0x10001,
                        f"GDB {label} TSS.IST1 and CR0.WP/PE",
                        f"ist1={vals.get('TSS_IST1')} cr0={vals.get('CR0')}"))
        # Let detached QEMU finish and verify normal debug-exit code.
        try:
            qrc = qemu.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            qrc = None
        out.append((qrc == expected_exit,
                    f"GDB {label} detached QEMU normal exit {expected_exit}",
                    f"qemu_rc={qrc}"))
    except subprocess.TimeoutExpired:
        out.append((False, f"GDB {label} timed out", ""))
    finally:
        if qemu.poll() is None:
            qemu.terminate()
            try:
                qemu.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                qemu.kill()
                qemu.wait()
    return out


def main() -> int:
    if len(sys.argv) != 4:
        print("usage: runtime_check.py ISOLATED_ROOT KEEP_WORK_DIR EXPECTED_PINS", file=sys.stderr)
        return 2
    iso = Path(sys.argv[1]).resolve()
    work = Path(sys.argv[2]).resolve()
    pins_path = Path(sys.argv[3]).resolve()
    failures: list[str] = []
    checks = 0

    def ok(label: str, cond: bool, detail: str = "") -> None:
        nonlocal checks
        checks += 1
        print(f"{'PASS' if cond else 'FAIL'} {label}" + (f": {detail}" if detail else ""))
        if not cond:
            failures.append(label)

    # Verify expected pins against isolated published artifacts and source checkout unchanged.
    pins = {}
    for line in pins_path.read_text().splitlines():
        if line.strip():
            d, n = line.split(None, 1)
            pins[n.strip()] = d
    boot_img = iso / "boot/out/v3/boot-image.elf"
    payload = iso / "boot/out/v3/kernel-payload.elf"
    ok("isolated published v3 hashes match pins",
       pins == {"boot-image.elf": sha(boot_img), "kernel-payload.elf": sha(payload)})
    ok("isolated published artifacts match kept build artifacts",
       all((work / n).exists() and sha(work / n) == sha(iso / "boot/out/v3" / n)
           for n in ("boot-image.elf", "kernel-payload.elf")))
    ok("QEMU version pinned 10.2.1",
       subprocess.run([QEMU, "--version"], capture_output=True, text=True).stdout.startswith(
           "QEMU emulator version 10.2.1"))

    # Positive real-guest runs across RAM sizes (normal exit only; signals are negative).
    for mem in ("64M", "96M", "128M"):
        rc, timed, _ = run_qemu(boot_img, mem)
        ok(f"positive real guest -m {mem} normal exit 85",
           (not timed) and rc == 85, f"rc={rc} timed={timed}")
    for name, want in (("negative-image.elf", 83), ("overflow-image.elf", 3),
                       ("skip-image.elf", 1)):
        rc, timed, _ = run_qemu(work / name, None)
        ok(f"{name} normal exit {want}", (not timed) and rc == want,
           f"rc={rc} timed={timed}")
    # hang image must be bounded timeout, never an exit code.
    rc, timed, _ = run_qemu(work / "hang-image.elf", None, timeout=2.0)
    ok("hang image bounded timeout", timed and rc is None, f"rc={rc} timed={timed}")
    # raw ELF64 rejection exact normal exit 1 + diagnostic.
    rc, timed, err = run_qemu(payload, None)
    ok("raw ELF64 QEMU rejection normal exit 1 with PVH diagnostic",
       (not timed) and rc == 1 and "Error loading uncompressed kernel without PVH ELF Note" in err,
       f"rc={rc} timed={timed}")

    # Fixed synthetic probe controls generated under the kept scratch; independent exit oracle.
    manifest = work / "probes/manifest.tsv"
    if manifest.exists():
        count = 0
        for line in manifest.read_text().splitlines():
            if not line.strip():
                continue
            cid, expected, _opt = line.split("\t")
            rc, timed, _ = run_qemu(work / "probes" / f"{cid}-image.elf", "64M")
            count += 1
            ok(f"fixed probe {cid} normal exit {expected}",
               (not timed) and rc == int(expected), f"rc={rc} timed={timed}")
        ok("all 30 fixed synthetic probe controls ran", count == 30, f"count={count}")
    else:
        ok("fixed probe manifest present", False, str(manifest))

    # Independent GDB trap/stack/control-code checks on exception paths.
    gdb_cases = [
        (boot_img, 85, 0x100320, "positive-out", True, None, None, None),
        (work / "probes/FAULT-STACK-OVERFLOW-image.elf", 135, 0x100380,
         "stack-overflow", False, 0x2000fe8, 0x2, 0x2),
        (work / "probes/FAULT-EXC-GUARD-image.elf", 135, 0x100380,
         "exc-guard", False, 0x200f000, 0, 0),
        (work / "probes/FAULT-RESERVED-PTE-image.elf", 137, 0x100380,
         "reserved-pte", False, 0x500000, None, 0x8),
        (work / "probes/FAULT-GP-image.elf", 145, 0x100420,
         "gp", False, None, 0x28, None),
        (work / "probes/FAULT-NP-image.elf", 141, 0x100450,
         "np", False, None, 0x40a, None),
        (work / "probes/FAULT-DF-image.elf", 147, 0x100480,
         "df", False, None, 0, None),
    ]
    for image, exp_exit, bp, label, pos, cr2, ecode, emask in gdb_cases:
        for cond, glabel, detail in gdb_probe(
                work, image, bp, exp_exit, label, positive_stack=pos,
                want_cr2=cr2, want_ecode=ecode, ecode_mask=emask):
            ok(glabel, cond, detail)

    print(f"independent_v3_runtime: {checks - len(failures)}/{checks} checks passed; "
          f"failures={len(failures)}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
