"""Independent instruction-aware executable-code scanner for evaluation structural checks.

This is deliberately independent of the Blood emitter implementation: evaluation keeps its
own instruction-length decoder over the supported direct-x64 baseline surface. It rejects
actual 0f05 syscall instructions, unsupported/invalid/ambiguous forms, indirect jumps,
unresolved indirect call slots, and direct/indirect call targets that are not instruction
boundaries across the union of executable segments. Bytes inside immediates/displacements
are decoded as data, not rejected by raw substring matching.
"""
from __future__ import annotations

import struct

PREFIX_LUT = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0,
    0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0,
    32, 32, 32, 32, 32, 32, 32, 32, 96, 96, 96, 96, 96, 96, 96, 96,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 1, 1, 2, 16, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    1, 0, 4, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
]

OP1_LUT = [
    9, 9, 9, 9, 2, 6, 0, 0, 9, 9, 9, 9, 2, 6, 0, 14,
    9, 9, 9, 9, 2, 6, 0, 0, 9, 9, 9, 9, 2, 6, 0, 0,
    9, 9, 9, 9, 2, 6, 9, 0, 9, 9, 9, 9, 2, 6, 9, 0,
    9, 9, 9, 9, 2, 6, 9, 0, 9, 9, 9, 9, 2, 6, 9, 0,
    9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    0, 0, 0, 9, 9, 9, 9, 9, 6, 11, 2, 10, 1, 1, 1, 1,
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    10, 11, 0, 10, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 20,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 1, 1, 1, 1, 1,
    7, 7, 7, 7, 1, 1, 1, 1, 2, 6, 1, 1, 1, 1, 1, 1,
    2, 2, 2, 2, 2, 2, 2, 2, 8, 8, 8, 8, 8, 8, 8, 8,
    10, 10, 3, 1, 0, 0, 10, 11, 4, 1, 3, 1, 1, 2, 0, 1,
    9, 9, 9, 9, 0, 0, 0, 1, 9, 9, 9, 19, 9, 19, 9, 19,
    2, 2, 2, 2, 2, 2, 2, 2, 5, 5, 0, 2, 1, 1, 1, 1,
    9, 1, 9, 9, 1, 1, 12, 13, 1, 1, 1, 1, 1, 1, 9, 9,
]

MODRM_LUT = [
    1, 1, 1, 1, 0, 5, 1, 1, 2, 2, 2, 2, 3, 2, 2, 2,
    5, 5, 5, 5, 6, 5, 5, 5, 1, 1, 1, 1, 1, 1, 1, 1,
]


def _modrm_bytes(code: bytes, at: int) -> int:
    if at >= len(code):
        return 0
    m = code[at]
    v = MODRM_LUT[((m >> 3) & 0x18) | (m & 7)]
    if v:
        if (m & 7) == 4 and m < 0xC0 and at + 1 >= len(code):
            return 0
        return v
    if at + 1 >= len(code):
        return 0
    return 6 if (code[at + 1] & 7) == 5 else 2


def _op2_tag(op: int) -> int:
    if op in (0x05, 0x0B) or 0xC8 <= op <= 0xCF:
        return 3
    if 0x80 <= op <= 0x8F:
        return 4
    if (
        (0x10 <= op <= 0x17) or op == 0x1F or (0x28 <= op <= 0x2F)
        or (0x40 <= op <= 0x4F) or (0x50 <= op <= 0x5F)
        or op in (0x6E, 0x6F, 0x7E, 0x7F) or (0x90 <= op <= 0x9F)
        or op in (0xA3, 0xA5, 0xAB, 0xAD, 0xAE, 0xAF, 0xB0, 0xB1,
                  0xB3, 0xB6, 0xB7, 0xBB, 0xBC, 0xBD, 0xBE, 0xBF, 0xC0, 0xC1)
    ):
        return 1
    if (0x70 <= op <= 0x73) or op in (0xA4, 0xAC, 0xBA, 0xC2, 0xC4, 0xC5, 0xC6):
        return 2
    return 0


def _sign(value: int, bits: int) -> int:
    return value - (1 << bits) if value >= (1 << (bits - 1)) else value


def decode_instruction(code: bytes, at: int = 0):
    if at >= len(code):
        return 0, "truncated", 0, None
    rem = len(code) - at
    p = at
    pf = 0
    while True:
        if p >= len(code):
            return 0, "truncated", 0, None
        if p - at >= 15:
            return 0, "overlong", 0, None
        op = code[p]
        x = PREFIX_LUT[op]
        if x == 0:
            break
        pf = ((pf & 0xBF) | ((x & 64) if (x & 32) else x)) & 0xFF
        p += 1
    prefix = p - at
    tag = OP1_LUT[op]
    if tag == 0:
        return 0, "unsupported", op, None
    op16 = (pf & 66) == 2
    addr32 = bool(pf & 16)
    rexw = bool(pf & 64)
    has_modrm = False
    modrm_at = 0
    modrm_val = 0
    modrm_reg = 0
    op2 = 0
    branch_kind = 0
    branch_disp = 0
    if tag == 14:
        if p + 1 >= len(code):
            return 0, "truncated", 0x0F00, None
        op2 = code[p + 1]
        opcode = 0x0F00 | op2
        k = _op2_tag(op2)
        if k == 0:
            return 0, "unsupported", opcode, None
        if k == 3:
            body = 2
        elif k == 4:
            body = 6
        else:
            m = _modrm_bytes(code, p + 2)
            if m == 0:
                return 0, "truncated", opcode, None
            modrm_at = p + 2
            modrm_val = code[modrm_at]
            modrm_reg = (modrm_val >> 3) & 7
            has_modrm = True
            body = 2 + m + (1 if k == 2 else 0)
    else:
        opcode = op
        if (9 <= tag <= 13) or tag in (19, 20):
            m = _modrm_bytes(code, p + 1)
            if m == 0:
                return 0, "truncated", opcode, None
            modrm_at = p + 1
            modrm_val = code[modrm_at]
            modrm_reg = (modrm_val >> 3) & 7
            has_modrm = True
            if tag in (9, 19, 20):
                imm = 0
            elif tag == 10:
                imm = 1
            elif tag == 11:
                imm = 2 if op16 else 4
            elif modrm_reg <= 1:
                imm = 1 if tag == 12 else (2 if op16 else 4)
            else:
                imm = 0
            body = 1 + m + imm
        elif tag <= 5:
            body = tag
        elif tag == 6:
            body = 3 if op16 else 5
        elif tag == 7:
            body = 5 if addr32 else 9
        elif tag == 8:
            body = 9 if rexw else (3 if op16 else 5)
        else:
            return 0, "unsupported", opcode, None
    total = prefix + body
    if total > 15:
        return 0, "overlong", opcode, None
    if total > rem:
        return 0, "truncated", opcode, None
    if has_modrm:
        if tag == 14:
            if op2 == 0x1F and modrm_reg != 0:
                return 0, "invalid_form", opcode, None
            if op2 == 0xBA and modrm_reg < 4:
                return 0, "invalid_form", opcode, None
        else:
            if op == 0x8D and modrm_val >= 0xC0:
                return 0, "invalid_form", opcode, None
            if op == 0x8F and modrm_reg != 0:
                return 0, "invalid_form", opcode, None
            if op in (0xC6, 0xC7) and modrm_reg != 0:
                return 0, "invalid_form", opcode, None
            if op == 0xFE and modrm_reg > 1:
                return 0, "invalid_form", opcode, None
            if op == 0xFF:
                if modrm_reg in (4, 5):
                    return 0, "indirect_branch", opcode, None
                if modrm_reg == 2:
                    # Canonical compiler GOT form is plain RIP-relative ff 15 disp32.
                    # Legacy prefixes alter addressing/operand/branch semantics; REX-only
                    # prefixes preserve RIP-relative semantics and remain accepted.
                    if modrm_val != 0x15 or (pf & 0x1F):
                        return 0, "indirect_branch", opcode, None
                elif modrm_reg not in (0, 1, 6):
                    return 0, "unsupported", opcode, None
    if tag == 14:
        if 0x80 <= op2 <= 0x8F and (pf & 2):
            return 0, "ambiguous66", opcode, None
    elif op in (0xE8, 0xE9) and (pf & 2):
        return 0, "ambiguous66", opcode, None
    if op in (0xC2, 0xCA, 0xCB, 0xCF):
        return 0, "unsupported", opcode, None
    if tag == 14 and 0x80 <= op2 <= 0x8F:
        branch_kind = 2
        branch_disp = _sign(struct.unpack_from("<I", code, p + 2)[0], 32)
    elif op in (0xE8, 0xE9):
        branch_kind = 2
        branch_disp = _sign(struct.unpack_from("<I", code, p + 1)[0], 32)
    elif op == 0xEB or 0x70 <= op <= 0x7F or 0xE0 <= op <= 0xE3:
        branch_kind = 1
        branch_disp = _sign(code[p + 1], 8)
    elif op == 0xFF and modrm_val == 0x15:
        branch_kind = 3
        branch_disp = _sign(struct.unpack_from("<I", code, modrm_at + 1)[0], 32)
    return total, "ok", opcode, (branch_kind, branch_disp)


def _scan_segment(code: bytes, start_va: int):
    starts, direct, slots = [], [], []
    at = 0
    while at < len(code):
        ln, err, op, branch = decode_instruction(code, at)
        if err != "ok":
            return err, starts, direct, slots
        if op == 0x0F05:
            return "syscall", starts, direct, slots
        va = start_va + at
        starts.append(va)
        if branch and branch[0] in (1, 2):
            direct.append(va + ln + branch[1])
        elif branch and branch[0] == 3:
            slots.append(va + ln + branch[1])
        at += ln
    return "ok", starts, direct, slots


def _payload_u64_at(data: bytes, segments, addr: int):
    for seg in segments:
        if not (seg["flags"] & 1) and seg["vaddr"] <= addr < seg["vaddr"] + seg["filesz"]:
            off = seg["offset"] + (addr - seg["vaddr"])
            if seg["vaddr"] + seg["filesz"] - addr >= 8 and len(data) - off >= 8:
                return struct.unpack_from("<Q", data, off)[0], True
    return 0, False


def scan_segments(data: bytes, segments):
    """Return [(issue_kind, segment_index), ...] for executable code in `segments`."""
    exec_segs = sorted((s for s in segments if s["flags"] & 1), key=lambda s: s["vaddr"])
    starts, targets, slots = [], [], []
    for seg in exec_segs:
        code = data[seg["offset"]:seg["offset"] + seg["filesz"]]
        err, st, dt, sl = _scan_segment(code, seg["vaddr"])
        if err != "ok":
            return [(err, seg["index"])]
        starts.extend(st)
        for t in dt:
            targets.append((t, seg["index"]))
        for slot in sl:
            slots.append((slot, seg["index"]))
    for slot, origin in slots:
        target, ok = _payload_u64_at(data, segments, slot)
        if not ok:
            return [("unresolved_indirect", origin)]
        targets.append((target, origin))
    boundaries = set(starts)
    for target, origin in targets:
        if target not in boundaries:
            return [("branch_target", origin)]
    return []
