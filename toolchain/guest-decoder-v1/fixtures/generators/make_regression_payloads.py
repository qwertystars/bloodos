#!/usr/bin/env python3
"""Generate fixed ELF64 regression inputs for the instruction-aware emitter check.

The frozen real accepted regression `real_guest_tasks_payload.elf` lives beside the
manifest and is not rewritten. This script deterministically rebuilds the remaining
positive and negative inputs from fixed byte arrays; no compiler/QEMU invocation occurs.
"""
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parents[1] / "candidate"
CASES = HERE / "cases"
ENTRY = 0x402000
MAIN = 0x402020
MAIN_OFF = MAIN - ENTRY
TEXT_VADDR = ENTRY
TEXT_OFF = 0x1000
RO_VADDR = 0x400000
RO_OFF = 0x200


def start_stub():
    stub = bytearray([0xCC] * MAIN_OFF)
    stub[0:7] = bytes([0x31, 0xED, 0x48, 0x83, 0xE4, 0xF0, 0xE8])
    rel = MAIN - (ENTRY + 11)
    stub[7:11] = struct.pack("<I", rel & 0xFFFFFFFF)
    stub[11:23] = bytes([0x0F, 0x0B, 0xF4, 0xEB, 0xFE] + [0xCC] * 7)
    return bytes(stub)


def build_elf(main_bytes, exact_end=False):
    text_size = MAIN_OFF + len(main_bytes)
    if not exact_end:
        text_size = max(0x100, text_size)
    text = bytearray([0xCC] * text_size)
    stub = start_stub()
    text[0:len(stub)] = stub
    text[MAIN_OFF:MAIN_OFF + len(main_bytes)] = main_bytes

    ehdr = bytearray(64)
    ehdr[0:16] = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8)
    struct.pack_into(
        "<HHIQQQIHHHHHH", ehdr, 16,
        2, 62, 1, ENTRY, 64, 0, 0, 64, 56, 2, 0, 0, 0,
    )
    phdr = bytearray()
    ro = bytes([0xCC] * 0x100)
    phdr += struct.pack("<IIQQQQQQ", 1, 4, RO_OFF, RO_VADDR, RO_VADDR, len(ro), len(ro), 4096)
    phdr += struct.pack("<IIQQQQQQ", 1, 5, TEXT_OFF, TEXT_VADDR, TEXT_VADDR, len(text), len(text), 4096)
    blob = bytearray(TEXT_OFF + len(text))
    blob[0:len(ehdr)] = ehdr
    blob[64:64 + len(phdr)] = phdr
    blob[RO_OFF:RO_OFF + len(ro)] = ro
    blob[TEXT_OFF:TEXT_OFF + len(text)] = text
    return bytes(blob)


TRAP_OK = bytes([0xBF, 0x01, 0x00, 0x00, 0x00, 0x0F, 0x0B, 0xF4, 0xEB, 0xFE]) + bytes([0xCC] * 31)

CASES_SPEC = [
    ("positive_false_positive_immediate.elf", bytes([0x48, 0xB8, 0x00, 0x0F, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC3]), False, "accept", ""),
    ("positive_trap_stub.elf", TRAP_OK, False, "accept", ""),
    ("negative_actual_syscall.elf", bytes([0x0F, 0x05, 0xC3]), False, "reject", "Linux syscall opcode"),
    ("negative_prefixed_syscall.elf", bytes([0xF3, 0x0F, 0x05, 0xC3]), False, "reject", "Linux syscall opcode"),
    ("negative_unsupported_vex.elf", bytes([0xC4, 0xE2, 0xF1, 0xBA, 0xC3]), False, "reject", "unsupported instruction"),
    ("negative_unsupported_0f04.elf", bytes([0x0F, 0x04, 0xC3]), False, "reject", "unsupported instruction"),
    ("negative_branch_into_immediate.elf", bytes([0xE9, 0x02, 0x00, 0x00, 0x00, 0xBF, 0x00, 0x0F, 0x05, 0x00, 0x0F, 0x0B, 0xC3]), False, "reject", "not an instruction boundary"),
    ("negative_branch_outside.elf", bytes([0xE9, 0x10, 0x00, 0x00, 0x00, 0xC3]), True, "reject", "not an instruction boundary"),
    ("negative_truncated_trap.elf", bytes([0xBF, 0x01, 0x00]), True, "reject", "truncated instruction"),
    ("negative_truncated_ud2.elf", bytes([0xBF, 0x01, 0x00, 0x00, 0x00, 0x0F]), True, "reject", "truncated instruction"),
    ("negative_truncated_escape.elf", bytes([0x0F]), True, "reject", "truncated instruction"),
    ("negative_trap_stub_syscall.elf", bytes([0xBF, 0x01, 0x00, 0x00, 0x00, 0x0F, 0x05, 0xF4, 0xEB, 0xFE]), False, "reject", "Linux syscall opcode"),
]


def main():
    CASES.mkdir(parents=True, exist_ok=True)
    manifest = [{
        "file": "real_guest_tasks_payload.elf",
        "source": "real_guest_tasks_payload.elf",
        "expect": "accept",
        "diagnostic": "",
    }]
    for name, main_bytes, exact_end, expect, diagnostic in CASES_SPEC:
        (CASES / name).write_bytes(build_elf(main_bytes, exact_end=exact_end))
        manifest.append({
            "file": f"cases/{name}",
            "source": "generated",
            "expect": expect,
            "diagnostic": diagnostic,
        })
    (HERE / "manifest.json").write_text(json.dumps({"cases": manifest}, indent=2, sort_keys=True) + "\n")
    print(f"generated_early_map_code_regressions: {len(manifest)} cases")
    return 0


if __name__ == "__main__":
    sys.exit(main())
