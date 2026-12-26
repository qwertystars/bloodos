#!/usr/bin/env python3
"""Generate fixed synthetic ELF64 probe payload fixtures for QEMU hardening controls.

No compiler/build/live input is used: fixed start stub + fixed probe machine code at
main 0x402020, rodata 0x400000, text 0x402000. Output ELFs pass the emitter's pinned
freestanding input contract. Reads fixed fault_abi.json expectations and emits
manifest.tsv with `id expected_exit emitter_option` lines.
"""
import json
import struct
import sys
from pathlib import Path

ENTRY = 0x402000
MAIN = 0x402020
SUCCESS = bytes([0xB0, 0x30, 0xC3])  # mov al,0x30; ret

def write_byte(addr, value=0):
    assert 0 <= addr < 0x100000000
    return bytes([0xC6, 0x04, 0x25]) + struct.pack("<I", addr) + bytes([value & 0xFF])

def read_byte(addr):
    assert 0 <= addr < 0x100000000
    return bytes([0x8A, 0x04, 0x25]) + struct.pack("<I", addr)

def exec_addr(addr):
    return bytes([0x48, 0xB8]) + struct.pack("<Q", addr) + bytes([0xFF, 0xE0])

STACK_OVERFLOW = bytes.fromhex("4881ec00100000c6042400ebf3")
OUT_OF_LIMIT_DS = bytes.fromhex("66b828008ed8")  # mov ax,0x28; mov ds,ax (selector > GDTR limit 0x27)
INT81 = bytes.fromhex("cd81")
UD_7F = bytes.fromhex("bf7f0000000f0b")

def build_elf(main_bytes):
    assert len(main_bytes) <= 0x80
    ehdr = bytearray(64)
    ehdr[0:16] = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8)
    struct.pack_into("<HHIQQQIHHHHHH", ehdr, 16,
        2, 62, 1, ENTRY, 64, 0, 0, 64, 56, 2, 0, 0, 0)
    ph = bytearray()
    ph += struct.pack("<IIQQQQQQ", 1, 4, 0x200, 0x400000, 0x400000, 0x100, 0x100, 4096)
    ph += struct.pack("<IIQQQQQQ", 1, 5, 0x1000, ENTRY, ENTRY, 0x100, 0x100, 4096)
    ro = bytes(i & 0xFF for i in range(0x100))
    text = bytearray([0xCC] * 0x100)
    text[0:7] = bytes([0x31, 0xED, 0x48, 0x83, 0xE4, 0xF0, 0xE8])
    rel = MAIN - (ENTRY + 11)
    text[7:11] = struct.pack("<i", rel)
    text[11:23] = bytes([0x0F, 0x0B, 0xF4, 0xEB, 0xFE] + [0xCC] * 7)
    text[32:32 + len(main_bytes)] = main_bytes
    blob = bytearray(0x1100)
    blob[0:len(ehdr)] = ehdr
    blob[64:64 + len(ph)] = ph
    blob[0x200:0x300] = ro
    blob[0x1000:0x1100] = text
    return bytes(blob)

PROBES = {
    "WX-BOOT-WRITE": (write_byte(0x100000, 0), "-"),
    "WX-GDT-EXEC": (exec_addr(0x101000), "-"),
    "WX-IDT-WRITE": (write_byte(0x102000, 0), "-"),
    "WX-IDT-EXEC": (exec_addr(0x102000), "-"),
    "WX-PT-EXEC": (exec_addr(0x1000000), "-"),
    "WX-LOW-WRITE": (write_byte(0x9000, 0), "-"),
    "WX-LOW-EXEC": (exec_addr(0x9000), "-"),
    "WX-RODATA-WRITE": (write_byte(0x400000, 0), "-"),
    "WX-RODATA-EXEC": (exec_addr(0x400000), "-"),
    "WX-TEXT-WRITE": (write_byte(0x402000, 0), "-"),
    "WX-STACK-WRITE": (write_byte(0x2001000, 0) + SUCCESS, "-"),
    "WX-STACK-EXEC": (exec_addr(0x2001000), "-"),
    "WX-HANDOFF-EXEC": (exec_addr(0x2005000), "-"),
    "WX-BITMAP-EXEC": (exec_addr(0x2006000), "-"),
    "WX-EXCSTACK-EXEC": (exec_addr(0x2010000), "-"),
    "WX-HIGH-DATA-EXEC": (exec_addr(0x300000), "-"),
    "WX-PAYLOAD-HOLE-READ": (read_byte(0x500000), "-"),
    "WX-GUARD-NORMAL-READ": (read_byte(0x2000000), "-"),
    "WX-GUARD-EXC-READ": (read_byte(0x200f000), "-"),
    "WX-ALLOWED-SMOKE": (read_byte(0x9000) + write_byte(0x2001000, 0) +
                         read_byte(0x101000) + read_byte(0x400000) + SUCCESS, "-"),
    "FAULT-UD-UNEXPECTED": (UD_7F, "-"),
    "FAULT-PF-NOTPRESENT": (read_byte(0x500000), "-"),
    "FAULT-PF-WRITE": (write_byte(0x402000, 0), "-"),
    "FAULT-PF-EXEC": (exec_addr(0x400000), "-"),
    "FAULT-STACK-OVERFLOW": (STACK_OVERFLOW, "-"),
    "FAULT-EXC-GUARD": (read_byte(0x200f000), "-"),
    "FAULT-NP": (INT81 + SUCCESS, "-"),
    "FAULT-GP": (OUT_OF_LIMIT_DS + SUCCESS, "-"),
    "FAULT-DF": (INT81 + SUCCESS, "--fixture-df"),
    "FAULT-RESERVED-PTE": (read_byte(0x500000) + SUCCESS, "--fixture-rsvd"),
}
# FAULT-UD-OVERFLOW uses the real compiled overflow payload (existing control).

def main():
    if len(sys.argv) != 3:
        print("usage: make_probe_fixtures.py FIXTURES_DIR OUT_DIR", file=sys.stderr)
        return 2
    fixtures = Path(sys.argv[1])
    out = Path(sys.argv[2])
    out.mkdir(parents=True, exist_ok=True)
    fault = json.loads((fixtures / "fault_abi.json").read_text())
    controls = {c["id"]: c for c in fault["qemu_controls"]}
    required = set(controls) - {"FAULT-UD-OVERFLOW"}
    missing = sorted(required - set(PROBES))
    extra = sorted(set(PROBES) - required)
    assert not missing, f"missing probe definitions: {missing}"
    assert not extra, f"unexpected probe definitions: {extra}"
    manifest = []
    for cid in sorted(required):
        code, opt = PROBES[cid]
        expected = controls[cid]["exit"]
        if cid == "FAULT-UD-OVERFLOW":
            continue
        blob = build_elf(code)
        assert b"\x0f\x05" not in blob[0x1000:0x1100]
        (out / f"{cid}.elf").write_bytes(blob)
        manifest.append(f"{cid}\t{expected}\t{opt}\n")
    (out / "manifest.tsv").write_text("".join(manifest))
    print(f"probe_fixtures_ok: {len(manifest)} fixed ELF64 controls")
    return 0

if __name__ == "__main__":
    sys.exit(main())
