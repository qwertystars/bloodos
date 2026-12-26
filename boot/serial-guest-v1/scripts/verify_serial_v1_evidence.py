#!/usr/bin/env python3
"""Independent artifact/evidence checks for serial-guest-v1 publication.

Validates exact 261-byte boot RPC template (full bytes + rel32 targets + single in/out),
payload serial mirror hash, exact 146-byte capture, both Read/Write mailbox disassembly
arms (via objdump text), source/input pin manifest, and preserves v3 pins/artifact hashes.
Read-only static checks; no builds/QEMU writes.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
from pathlib import Path

EXPECTED_LINE = (
    b"BLOODOS_SERIAL v=1 state=ready presence=present failure=none ready=1 "
    b"port=0x03f8 divisor=1 polls=1 budget=100000 init_writes=9 lsr=0x60 err=0x00\r\n"
)
V3_PIN_SHA = "321f39c9804e4aa9f41e1f9ce32a5cfac2c793468242b38b2f8d936f58355790"
V3_FILES = {
    "boot-image.elf": "bd5be4d7888dc06d13a9ee994e9e6b7d8874f5bdc48e47e38d82fcaf73190988",
    "kernel-payload.elf": "67550f54014bd9b912189f5d5e02e71f7fc4b770f88b7f0af40bbd8917ba99a6",
}


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def read_elf32_segs(img: bytes):
    phoff, = struct.unpack_from("<I", img, 28)
    phent, phnum = struct.unpack_from("<HH", img, 42)
    segs = []
    for i in range(phnum):
        p = struct.unpack_from("<IIIIIIII", img, phoff + i * phent)
        if p[0] == 1:
            segs.append((p[2], p[1], p[4], p[6]))
    segs.sort()
    return segs


def reader(segs, img):
    def rd(addr, n):
        for va, off, size, _ in segs:
            if va <= addr and addr + n <= va + size:
                return img[off + addr - va: off + addr - va + n]
        raise KeyError(hex(addr))
    return rd


def parse_pin(path: Path) -> dict[str, str]:
    out = {}
    for line in path.read_text().splitlines():
        if line.strip():
            digest, name = line.split(None, 1)
            out[name.strip()] = digest
    return out


def expected_loop(main_va: int) -> bytes:
    exp = bytearray()
    labels = {}
    jumps = []

    def put(x):
        exp.extend(x)

    def label(name):
        labels[name] = len(exp)

    def jcc(cc, target):
        off = len(exp); put(bytes([0x0f, cc, 0, 0, 0, 0])); jumps.append((off, 2, target))

    def jmp(target):
        off = len(exp); put(bytes([0xe9, 0, 0, 0, 0])); jumps.append((off, 1, target))

    def exit_imm(v):
        put(bytes([0xb8]) + struct.pack("<I", v) + bytes.fromhex("66ba0105eff4ebfe"))

    label("loop")
    put(bytes.fromhex("48b8") + struct.pack("<Q", main_va))
    put(bytes.fromhex("ffd00fb6c0"))
    put(bytes.fromhex("48bf") + struct.pack("<Q", 0x2008040))
    put(bytes.fromhex("488b0f4885c9")); jcc(0x84, "final")
    put(bytes.fromhex("488b474048ffc048894740483d") + struct.pack("<I", 25800267))
    jcc(0x87, "fatal_limit")
    put(bytes.fromhex("4883f901")); jcc(0x84, "handle_in")
    put(bytes.fromhex("4883f902")); jcc(0x84, "handle_out")
    put(bytes.fromhex("4883f903")); jcc(0x84, "fatal_guest")
    jmp("fatal_unknown")
    label("handle_in")
    put(bytes.fromhex("488b4708483df8030000")); jcc(0x82, "fatal_port")
    put(bytes.fromhex("483dff030000")); jcc(0x87, "fatal_port")
    put(bytes.fromhex("6689c2ec0fb6c04889471848c70700000000")); jmp("loop")
    label("handle_out")
    put(bytes.fromhex("488b4708483df8030000")); jcc(0x82, "fatal_port")
    put(bytes.fromhex("483dff030000")); jcc(0x87, "fatal_port")
    put(bytes.fromhex("6689c28a4710ee48c70700000000")); jmp("loop")
    label("fatal_limit"); exit_imm(0x7d)
    label("fatal_unknown"); exit_imm(0x7f)
    label("fatal_port"); exit_imm(0x7e)
    label("fatal_guest"); exit_imm(0x7c)
    label("final")
    put(bytes.fromhex("85c0")); jcc(0x84, "fatal_guest")
    put(bytes.fromhex("66ba0105eff4ebfe"))
    for off, disp_off, target in jumps:
        struct.pack_into("<i", exp, off + disp_off, labels[target] - (off + disp_off + 4))
    assert len(exp) == 261
    return bytes(exp)


def parse_arms(disasm: str):
    """Return mailbox field stores + immediate constants for each complete arm (read/write)."""
    lines = disasm.splitlines()
    stores = []
    last_rax = None
    last_stack_val = None
    pending_off = None
    for line in lines:
        m = re.search(r"movabs \$0x([0-9a-fA-F]+),%rax", line)
        if m:
            last_rax = int(m.group(1), 16)
        if re.search(r"mov\s+%rax,-0x[0-9a-f]+\(%rbp\)", line):
            last_stack_val = last_rax
        m = re.search(r"lea\s+0x([0-9a-fA-F]+)\(%r11\),%r11", line)
        if m:
            pending_off = int(m.group(1), 16)
        if re.search(r"mov\s+%r10,\(%r11\)", line):
            stores.append((pending_off if pending_off is not None else 0, last_stack_val))
            pending_off = None
    return stores
import re


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--artifact-dir", required=True)
    ap.add_argument("--pin", required=True)
    ap.add_argument("--capture", required=True)
    ap.add_argument("--read-disasm", required=True)
    ap.add_argument("--write-disasm", required=True)
    ap.add_argument("--serial-source", required=True)
    ap.add_argument("--serial-rel", default="components/serial/serial.blood")
    ap.add_argument("--input-manifest", required=True)
    ap.add_argument("--root", required=True)
    args = ap.parse_args()
    art = Path(args.artifact_dir)
    root = Path(args.root).resolve()
    errs = []

    def chk(ok, msg):
        print(("PASS " if ok else "FAIL ") + msg)
        if not ok:
            errs.append(msg)

    pin = parse_pin(Path(args.pin))
    files = {name: sha(art / name) for name in ("boot-image.elf", "kernel-payload.elf")}
    chk(files == pin, "artifact hashes match serial-guest-v1 pin")
    chk(sha(art / "SHA256SUMS") == sha(Path(args.pin)), "namespace SHA256SUMS matches pin bytes")
    chk(set(files.values()).isdisjoint(set(V3_FILES.values())), "serial-guest-v1 artifacts do not substitute v3 artifacts")
    chk(sha(root / "boot/expected-sha256sums.v3") == V3_PIN_SHA, "v3 pin bytes preserved")
    chk(all(sha(root / "boot/out/v3" / n) == h for n, h in V3_FILES.items()), "v3 artifacts preserved")

    # Input provenance manifest: every listed relative file matches its hash.
    inp = Path(args.input_manifest)
    if inp.is_file():
        rows = [l.split(None, 1) for l in inp.read_text().splitlines() if l.strip()]
        bad = []
        for digest, rel in rows:
            p = root / rel
            if not p.is_file() or sha(p) != digest:
                bad.append(rel)
        chk(len(rows) > 0 and not bad, f"input provenance manifest exact ({len(rows)} files; bad={bad[:3]})")
        serial_rows = [d for d, rel in rows if rel == args.serial_rel]
        chk(len(serial_rows) == 1 and sha(Path(args.serial_source)) == serial_rows[0],
            f"{args.serial_rel} input hash exact and provenance-bound")
    else:
        chk(False, "input provenance manifest missing")

    cap = Path(args.capture)
    chk(cap.is_file() and cap.read_bytes() == EXPECTED_LINE and len(EXPECTED_LINE) == 146,
        "exact 146-byte CRLF COM1 capture retained")

    img = (art / "boot-image.elf").read_bytes()
    segs = read_elf32_segs(img)
    rd = reader(segs, img)
    pay = (art / "kernel-payload.elf").read_bytes()
    # Parse payload main target from pinned start stub.
    phoff, = struct.unpack_from("<Q", pay, 32)
    phent, phnum = struct.unpack_from("<HH", pay, 54)
    entry_seg = None
    entry = struct.unpack_from("<Q", pay, 24)[0]
    for i in range(phnum):
        vals = struct.unpack_from("<IIQQQQQQ", pay, phoff + i * phent)
        if vals[0] == 1 and vals[3] <= entry < vals[3] + vals[5]:
            entry_seg = (vals[3], vals[2], vals[5], vals[1])
    assert entry_seg is not None
    va, off, size, _ = entry_seg
    eoff = off + entry - va
    stub = pay[eoff:eoff + 23]
    rel = struct.unpack_from("<i", stub, 7)[0]
    main_va = entry + 11 + rel
    actual = rd(0x100500, 0x105)
    exp = expected_loop(main_va)
    chk(actual == exp and len(exp) == 261, "full 261-byte actual boot RPC loop matches independent encoding/branch model")
    chk(actual.count(0xec) == 1 and actual.count(0xee) == 1,
        "exact single in/out opcode bytes in 261-byte loop")
    # Check all branch displacements decode to expected labels not outside loop.
    for i in range(len(exp) - 5):
        if exp[i] == 0x0f and exp[i + 1] in (0x84, 0x82, 0x87):
            delta = struct.unpack_from("<i", exp, i + 2)[0]
            tgt = i + 6 + delta
            chk(0 <= tgt < len(exp), f"branch at +{i} target in-template {tgt}")
            if errs:
                break
    # Read vs Write arm disassembly classification.
    read_stores = parse_arms(Path(args.read_disasm).read_text())
    write_stores = parse_arms(Path(args.write_disasm).read_text())
    # arm stores include response/etc; use last stores keyed field offsets.
    def has_pattern(stores, inflight, kind):
        return any(off == 0x28 and val == inflight for off, val in stores) and any(off == 0 and val == kind for off, val in stores)
    chk(has_pattern(read_stores, 2, 1), f"Read arm independently identified (inflight=2 request_kind=1; stores={read_stores[-10:]})")
    chk(has_pattern(write_stores, 1, 2), f"Write arm independently identified (inflight=1 request_kind=2; stores={write_stores[-10:]})")
    chk(read_stores[-5:] != write_stores[-5:], "Read and Write arm disassemblies are distinct")
    print("VERIFY", "OK" if not errs else f"FAIL {len(errs)}")
    return 0 if not errs else 1


if __name__ == "__main__":
    raise SystemExit(main())
