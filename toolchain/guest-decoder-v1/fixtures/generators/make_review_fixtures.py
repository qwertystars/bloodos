#!/usr/bin/env python3
"""Deterministic ELF64 review fixtures for the instruction-aware boot emitter check.

All outputs stay under the package `fixtures/review/` directory. No compiler,
emitter, QEMU, or network work is performed. The fixtures pin the correctness
expectations found by the independent static review; `candidate_model` records
what the pre-fix source tables/logic were predicted to do.
"""
import hashlib
import json
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parents[1] / "review"
CASES = HERE / "cases"
ENTRY = 0x402000
MAIN = 0x402020
MAIN_OFF = MAIN - ENTRY
TEXT_OFF = 0x1000
RO_OFF = 0x200


def start_stub():
    stub = bytearray([0xCC] * MAIN_OFF)
    stub[0:7] = bytes([0x31, 0xED, 0x48, 0x83, 0xE4, 0xF0, 0xE8])
    rel = MAIN - (ENTRY + 11)
    stub[7:11] = struct.pack("<I", rel & 0xFFFFFFFF)
    stub[11:23] = bytes([0x0F, 0x0B, 0xF4, 0xEB, 0xFE] + [0xCC] * 7)
    return bytes(stub)


def elf_header(entry=ENTRY, phnum=2):
    ehdr = bytearray(64)
    ehdr[0:16] = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8)
    struct.pack_into(
        "<HHIQQQIHHHHHH", ehdr, 16,
        2, 62, 1, entry, 64, 0, 0, 64, 56, phnum, 0, 0, 0,
    )
    return ehdr


def phdr(flags, off, vaddr, size):
    return struct.pack("<IIQQQQQQ", 1, flags, off, vaddr, vaddr, size, size, 4096)


def build_elf(main_bytes, exact_end=False):
    text_size = MAIN_OFF + len(main_bytes)
    if not exact_end:
        text_size = max(0x100, text_size)
    text = bytearray([0xCC] * text_size)
    stub = start_stub()
    text[0:len(stub)] = stub
    text[MAIN_OFF:MAIN_OFF + len(main_bytes)] = main_bytes

    ro = bytes([0xCC] * 0x100)
    off_ro = RO_OFF
    blob = bytearray(TEXT_OFF + len(text))
    blob[0:64] = elf_header()
    phdrs = phdr(4, off_ro, 0x400000, len(ro)) + phdr(5, TEXT_OFF, ENTRY, len(text))
    blob[64:64 + len(phdrs)] = phdrs
    blob[off_ro:off_ro + len(ro)] = ro
    blob[TEXT_OFF:TEXT_OFF + len(text)] = text
    return bytes(blob)


def build_two_rx_elf():
    """Two RX PT_LOAD segments with a direct call from segment A into segment B."""
    text_a = bytearray([0xCC] * 0x100)
    text_a[0:len(start_stub())] = start_stub()
    target = 0x403000
    call_next = MAIN + 5
    rel = target - call_next
    main = bytes([0xE8]) + struct.pack("<i", rel) + bytes([0xC3])
    text_a[MAIN_OFF:MAIN_OFF + len(main)] = main
    text_b = bytes([0xC3]) + bytes([0xCC] * 0xFF)
    off_a = 0x1000
    off_b = 0x2000
    blob = bytearray(off_b + len(text_b))
    blob[0:64] = elf_header(phnum=2)
    phdrs = phdr(5, off_a, 0x402000, len(text_a)) + phdr(5, off_b, 0x403000, len(text_b))
    blob[64:64 + len(phdrs)] = phdrs
    blob[off_a:off_a + len(text_a)] = text_a
    blob[off_b:off_b + len(text_b)] = text_b
    return bytes(blob)


# name, builder, main bytes, expect, diagnostics_any, candidate_model, reason
CASES_SPEC = [
    (
        "negative_indirect_embedded_syscall.elf",
        "single",
        bytes.fromhex("48 b8 34 20 40 00 00 00 00 00 ff e0 48 b8 00 00 00 00 00 00 0f 05 c3"),
        "reject",
        ["indirect branch", "target", "syscall"],
        "accept",
        "jmp rax jumps to offset 20, inside the immediate of the second movabs; linear decode sees no syscall and no direct branch target.",
    ),
    (
        "negative_ambiguous_66_call.elf",
        "single",
        bytes.fromhex("66 e8 00 00 00 00 c3"),
        "reject",
        ["unsupported instruction", "ambiguous", "66"],
        "accept",
        "Intel ignores 66 and reads rel32 (length 6); AMD/binutils read rel16 (length 4). Candidate assumes Intel and accepts the ambiguous form.",
    ),
    (
        "negative_ambiguous_66_jcc.elf",
        "single",
        bytes.fromhex("66 0f 84 00 00 00 00 c3"),
        "reject",
        ["unsupported instruction", "ambiguous", "66"],
        "accept",
        "Same vendor split for 66 0F 8x: candidate reads rel32 (length 7); AMD/binutils read rel16 (length 5).",
    ),
    (
        "negative_66_jcc_syscall_at_amd_boundary.elf",
        "single",
        bytes.fromhex("66 0f 84 00 00 0f 05 c3"),
        "reject",
        ["unsupported instruction", "ambiguous", "Linux syscall opcode"],
        "reject: not an instruction boundary",
        "Candidate reads rel32 0x050F0000 and rejects only because that target is outside the segment; AMD's rel16 form continues at 0F 05 (syscall).",
    ),
    (
        "negative_invalid_lea_register.elf",
        "single",
        bytes.fromhex("8d c0 c3"),
        "reject",
        ["unsupported instruction", "invalid"],
        "accept",
        "8D C0 is an invalid LEA with a register source (GNU objdump: (bad)); OP1 tag 9 accepts any ModRM without validating the group/operand form.",
    ),
    (
        "positive_pop_rm64.elf",
        "single",
        bytes.fromhex("8f c0 c3"),
        "accept",
        [],
        "reject: unsupported instruction",
        "8F /0 is valid POP r/m64 (POP RAX); OP1_LUT forces opcode 8F to unsupported rather than distinguishing /0 from XOP.",
    ),
    (
        "negative_truncated_prefix.elf",
        "single",
        bytes.fromhex("66"),
        "reject",
        ["truncated instruction"],
        "reject: overlong instruction",
        "A lone legacy prefix at EOF is an incomplete instruction, but prefix_limit returns TooLong when rem < 15.",
    ),
    (
        "positive_max_length_15.elf",
        "single",
        bytes.fromhex("66 " * 14 + "c3"),
        "accept",
        [],
        "accept",
        "14 prefixes + 1-byte opcode = 15-byte maximum accepted instruction; checks the length boundary.",
    ),
    (
        "negative_overlong_16.elf",
        "single",
        bytes.fromhex("66 " * 15 + "c3"),
        "reject",
        ["overlong instruction"],
        "reject: overlong instruction",
        "15 prefixes + opcode is 16 bytes and must fail before executing the opcode.",
    ),
    (
        "negative_rex_prefixed_syscall.elf",
        "single",
        bytes.fromhex("48 0f 05 c3"),
        "reject",
        ["Linux syscall opcode"],
        "reject: Linux syscall opcode",
        "REX.W-prefixed syscall must still be rejected; covers a prefix class absent from candidate tests.",
    ),
    (
        "negative_66_prefixed_syscall.elf",
        "single",
        bytes.fromhex("66 0f 05 c3"),
        "reject",
        ["Linux syscall opcode"],
        "reject: Linux syscall opcode",
        "66-prefixed syscall must still be rejected.",
    ),
    (
        "negative_branch_into_prefix_sequence.elf",
        "single",
        bytes.fromhex("e9 02 00 00 00 66 66 c3"),
        "reject",
        ["not an instruction boundary"],
        "reject: not an instruction boundary",
        "Branch target 7 lands inside 66 66 C3 (starts 5 and 8), covering prefix-boundary rejection.",
    ),
    (
        "positive_negative_rel32_branch.elf",
        "single",
        bytes.fromhex("e9 eb ff ff ff c3"),
        "accept",
        [],
        "accept",
        "Negative rel32 target main-16 lands on an int3 boundary in the stub padding; checks sign-extension arithmetic.",
    ),
    (
        "positive_cross_rx_call.elf",
        "two_rx",
        None,
        "accept",
        [],
        "reject: not an instruction boundary",
        "Emitter contract allows multiple RX PT_LOADs; a direct call from RX segment A into boundary 0 at RX segment B is valid but scan_executable requires same-segment targets.",
    ),
]


def main():
    CASES.mkdir(parents=True, exist_ok=True)
    manifest = []
    for name, kind, main_bytes, expect, diags, candidate_model, reason in CASES_SPEC:
        if kind == "single":
            data = build_elf(main_bytes, exact_end=(name == "negative_truncated_prefix.elf"))
        else:
            data = build_two_rx_elf()
        (CASES / name).write_bytes(data)
        manifest.append({
            "file": f"cases/{name}",
            "sha256": hashlib.sha256(data).hexdigest(),
            "expect": expect,
            "diagnostic_any": diags,
            "candidate_model": candidate_model,
            "reason": reason,
        })
    (HERE / "manifest.json").write_text(
        json.dumps({"cases": manifest}, indent=2, sort_keys=True) + "\n"
    )
    print(f"review_fixtures: {len(manifest)} cases")


if __name__ == "__main__":
    main()
