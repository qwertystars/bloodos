#!/usr/bin/env python3
"""Independent x86-64 decoder/oracle for the guest-decoder-v1 review.

This module is intentionally independent of the package's scripts and of the
package's Python scanner.  It implements the narrow baseline decoder contract
documented by the overlay (legacy/REX prefixes, ModRM/SIB/displacement and
immediate widths, canonical GOT-call slots, branch-target boundary checks) and
also provides small static helpers used to audit the Blood source tables.

Static limits are deliberate: only direct branch/call targets and canonical
FF/15 GOT slot pointers are checked; dynamic C3/CFG returns are not resolved;
VEX/EVEX/XOP and opcode maps outside the baseline subset fail closed.
"""
from __future__ import annotations

import struct

LEGACY_FLAGS = {
    0x26: 1, 0x2E: 1, 0x36: 1, 0x3E: 1,
    0x64: 1, 0x65: 1, 0x66: 2, 0x67: 16,
    0xF0: 1, 0xF2: 4, 0xF3: 8,
}
LEGACY_PREFIXES = tuple(sorted(LEGACY_FLAGS))
REX_PREFIXES = tuple(range(0x40, 0x50))
PREFIX_BYTES = frozenset(LEGACY_PREFIXES + REX_PREFIXES)

ERRORS = (
    "ok", "unsupported", "invalid_form", "ambiguous66", "indirect_branch",
    "truncated", "overlong", "syscall", "branch_target", "unresolved_indirect",
)


def prefix_flags(byte: int) -> int:
    if byte in LEGACY_FLAGS:
        return LEGACY_FLAGS[byte]
    if 0x48 <= byte <= 0x4F:
        return 96  # REX + REX.W
    if 0x40 <= byte <= 0x47:
        return 32  # REX without W
    return 0


def op1_tag(op: int) -> int:
    """Baseline one-byte opcode length/format tag (0 means unsupported)."""
    if op == 0x0F:
        return 14
    if 0x00 <= op <= 0x3F:
        low = op & 7
        if low <= 3:
            return 9
        if low == 4:
            return 2
        if low == 5:
            return 6
        if low == 6:
            return 9 if op in (0x26, 0x2E, 0x36, 0x3E) else 0
        return 0
    if 0x40 <= op <= 0x4F:
        return 9  # REX bytes are consumed as prefixes; table parity only
    if 0x50 <= op <= 0x5F:
        return 1
    if op in (0x60, 0x61, 0x62):
        return 0
    if op == 0x63:
        return 9
    if 0x64 <= op <= 0x67:
        return 9  # prefix bytes; unreachable in op1 position
    if op == 0x68:
        return 6
    if op == 0x69:
        return 11
    if op == 0x6A:
        return 2
    if op == 0x6B:
        return 10
    if 0x6C <= op <= 0x6F:
        return 1
    if 0x70 <= op <= 0x7F:
        return 2
    if op == 0x80:
        return 10
    if op == 0x81:
        return 11
    if op == 0x82:
        return 0
    if op == 0x83:
        return 10
    if 0x84 <= op <= 0x8E:
        return 9
    if op == 0x8F:
        return 9  # group shape compatible with source tag 20
    if 0x90 <= op <= 0x9F:
        return 0 if op == 0x9A else 1
    if 0xA0 <= op <= 0xA3:
        return 7
    if 0xA4 <= op <= 0xA7:
        return 1
    if op == 0xA8:
        return 2
    if op == 0xA9:
        return 6
    if 0xAA <= op <= 0xAF:
        return 1
    if 0xB0 <= op <= 0xB7:
        return 2
    if 0xB8 <= op <= 0xBF:
        return 8
    if op in (0xC0, 0xC1):
        return 10
    if op == 0xC2:
        return 3
    if op == 0xC3:
        return 1
    if op in (0xC4, 0xC5):
        return 0
    if op == 0xC6:
        return 10
    if op == 0xC7:
        return 11
    if op == 0xC8:
        return 4
    if op == 0xC9:
        return 1
    if op == 0xCA:
        return 3
    if op == 0xCB:
        return 1
    if op == 0xCC:
        return 1
    if op == 0xCD:
        return 2
    if op == 0xCE:
        return 0
    if op == 0xCF:
        return 1
    if 0xD0 <= op <= 0xD3:
        return 9
    if 0xD4 <= op <= 0xD6:
        return 0
    if op == 0xD7:
        return 1
    if 0xD8 <= op <= 0xDF:
        return 9  # source tags 9/19 are behaviorally identical here
    if 0xE0 <= op <= 0xE7:
        return 2
    if op in (0xE8, 0xE9):
        return 5
    if op == 0xEA:
        return 0
    if op == 0xEB:
        return 2
    if 0xEC <= op <= 0xEF:
        return 1
    if op == 0xF0:
        return 9  # prefix byte; unreachable
    if op == 0xF1:
        return 1
    if op in (0xF2, 0xF3):
        return 9  # prefix bytes; unreachable
    if op in (0xF4, 0xF5):
        return 1
    if op == 0xF6:
        return 12
    if op == 0xF7:
        return 13
    if 0xF8 <= op <= 0xFD:
        return 1
    if op in (0xFE, 0xFF):
        return 9
    return 0


def op2_tag(op: int) -> int:
    """Supported 0F-second-byte families: 0 reject, 1 modrm, 2 modrm+imm8,
    3 fixed two bytes, 4 fixed rel32 near branch."""
    if op in (0x05, 0x0B) or 0xC8 <= op <= 0xCF:
        return 3
    if 0x80 <= op <= 0x8F:
        return 4
    if (
        (0x10 <= op <= 0x17)
        or op == 0x1F
        or (0x28 <= op <= 0x2F)
        or (0x40 <= op <= 0x4F)
        or (0x50 <= op <= 0x5F)
        or op in (0x6E, 0x6F, 0x7E, 0x7F)
        or (0x90 <= op <= 0x9F)
        or op in (
            0xA3, 0xA5, 0xAB, 0xAD, 0xAE, 0xAF,
            0xB0, 0xB1, 0xB3, 0xB6, 0xB7, 0xBB, 0xBC, 0xBD, 0xBE, 0xBF,
            0xC0, 0xC1,
        )
    ):
        return 1
    if (
        0x70 <= op <= 0x73
        or op in (0xA4, 0xAC, 0xBA, 0xC2, 0xC4, 0xC5, 0xC6)
    ):
        return 2
    return 0


def modrm_bytes(code: bytes, at: int) -> int:
    """Bytes occupied by ModRM + optional SIB + displacement (0 if truncated)."""
    if at >= len(code):
        return 0
    m = code[at]
    mod = m >> 6
    rm = m & 7
    if mod == 3:
        return 1
    if rm == 4:  # SIB follows for memory forms
        if at + 1 >= len(code):
            return 0
        if mod == 0:
            return 6 if (code[at + 1] & 7) == 5 else 2
        if mod == 1:
            return 3
        return 6
    if mod == 0:
        return 5 if rm == 5 else 1
    if mod == 1:
        return 2
    return 5


def _sign8(v: int) -> int:
    return v - 0x100 if v & 0x80 else v


def _sign32(v: int) -> int:
    return v - (1 << 32) if v & 0x80000000 else v


def decode(code: bytes, at: int = 0):
    """Decode one instruction; returns (len, error, opcode, (kind, disp)|None)."""
    if at >= len(code):
        return 0, "truncated", 0, None
    p = at
    legacy = 0
    rexw = False
    while True:
        if p >= len(code):
            return 0, "truncated", 0, None
        if p - at >= 15:
            return 0, "overlong", 0, None
        pf = prefix_flags(code[p])
        if pf == 0:
            op = code[p]
            break
        if pf & 32:
            rexw = bool(pf & 64)
        else:
            legacy |= pf & 0x1F
            rexw = False
        p += 1
    prefix_len = p - at
    tag = op1_tag(op)
    if tag == 0:
        return 0, "unsupported", op, None
    op16 = bool(legacy & 2)
    addr32 = bool(legacy & 16)
    has_modrm = False
    modrm_at = 0
    modrm_val = 0
    modrm_reg = 0
    op2 = 0
    if tag == 14:
        if p + 1 >= len(code):
            return 0, "truncated", 0x0F00, None
        op2 = code[p + 1]
        opcode = 0x0F00 | op2
        k = op2_tag(op2)
        if k == 0:
            return 0, "unsupported", opcode, None
        if k == 3:
            body = 2
        elif k == 4:
            body = 6
        else:
            m = modrm_bytes(code, p + 2)
            if m == 0:
                return 0, "truncated", opcode, None
            modrm_at = p + 2
            modrm_val = code[modrm_at]
            modrm_reg = (modrm_val >> 3) & 7
            has_modrm = True
            body = 2 + m + (1 if k == 2 else 0)
    else:
        opcode = op
        if tag in (9, 10, 11, 12, 13, 19, 20):
            m = modrm_bytes(code, p + 1)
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
    total = prefix_len + body
    if total > 15:
        return 0, "overlong", opcode, None
    if total > len(code) - at:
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
                    if modrm_val != 0x15 or legacy != 0:
                        return 0, "indirect_branch", opcode, None
                elif modrm_reg not in (0, 1, 6):
                    return 0, "unsupported", opcode, None

    if tag == 14:
        if 0x80 <= op2 <= 0x8F and op16:
            return 0, "ambiguous66", opcode, None
    elif op in (0xE8, 0xE9) and op16:
        return 0, "ambiguous66", opcode, None
    if op in (0xC2, 0xCA, 0xCB, 0xCF):
        return 0, "unsupported", opcode, None

    branch = None
    if tag == 14 and 0x80 <= op2 <= 0x8F:
        branch = (2, _sign32(struct.unpack_from("<I", code, p + 2)[0]))
    elif op in (0xE8, 0xE9):
        branch = (2, _sign32(struct.unpack_from("<I", code, p + 1)[0]))
    elif op == 0xEB or 0x70 <= op <= 0x7F or 0xE0 <= op <= 0xE3:
        branch = (1, _sign8(code[p + 1]))
    elif op == 0xFF and modrm_val == 0x15:
        branch = (3, _sign32(struct.unpack_from("<I", code, modrm_at + 1)[0]))
    return total, "ok", opcode, branch


def parse_segments(blob: bytes, require_x64: bool = False):
    if len(blob) < 52 or blob[:4] != b"\x7fELF":
        raise ValueError("not ELF")
    cls = blob[4]
    if cls == 2:
        if blob[5] != 1 or len(blob) < 64:
            raise ValueError("not ELF64 little-endian")
        e_type, e_machine, e_version, _entry, e_phoff = struct.unpack_from("<HHIQQ", blob, 16)
        if require_x64 and (e_type, e_machine, e_version) != (2, 62, 1):
            raise ValueError("not x86-64 ET_EXEC")
        e_phentsize, e_phnum = struct.unpack_from("<HH", blob, 54)
        if e_phentsize != 56 or e_phnum == 0:
            raise ValueError("bad ELF64 phdr table")
        out = []
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            p_type, p_flags, p_offset, p_vaddr, _paddr, p_filesz, _memsz, _align = struct.unpack_from(
                "<IIQQQQQQ", blob, off
            )
            if p_type != 1:
                continue
            if p_offset + p_filesz > len(blob):
                raise ValueError("segment past EOF")
            out.append({
                "index": i, "flags": p_flags, "offset": p_offset,
                "vaddr": p_vaddr, "filesz": p_filesz,
            })
        return out
    if cls == 1:
        if blob[5] != 1 or len(blob) < 52:
            raise ValueError("not ELF32 little-endian")
        e_type, e_machine, e_version, _entry, e_phoff = struct.unpack_from("<HHIII", blob, 16)
        if require_x64 and (e_type, e_machine, e_version) != (2, 3, 1):
            raise ValueError("not i386 ET_EXEC")
        e_phentsize, e_phnum = struct.unpack_from("<HH", blob, 42)
        if e_phentsize != 32 or e_phnum == 0:
            raise ValueError("bad ELF32 phdr table")
        out = []
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            p_type, p_offset, p_vaddr, _paddr, p_filesz, _memsz, p_flags, _align = struct.unpack_from(
                "<IIIIIIII", blob, off
            )
            if p_type != 1:
                continue
            if p_offset + p_filesz > len(blob):
                raise ValueError("ELF32 segment past EOF")
            out.append({
                "index": i, "flags": p_flags & 7, "offset": p_offset,
                "vaddr": p_vaddr, "filesz": p_filesz,
            })
        return out
    raise ValueError("unsupported ELF class")


def _payload_u64_at(blob: bytes, segments, addr: int):
    for seg in segments:
        if not (seg["flags"] & 1) and seg["vaddr"] <= addr < seg["vaddr"] + seg["filesz"]:
            if seg["vaddr"] + seg["filesz"] - addr >= 8:
                off = seg["offset"] + (addr - seg["vaddr"])
                if len(blob) - off >= 8:
                    return struct.unpack_from("<Q", blob, off)[0], True
    return 0, False


def decode_boundaries(blob: bytes, segments=None):
    if segments is None:
        segments = parse_segments(blob)
    out = []
    for seg in sorted((s for s in segments if s["flags"] & 1), key=lambda s: s["vaddr"]):
        code = blob[seg["offset"]:seg["offset"] + seg["filesz"]]
        at = 0
        while at < len(code):
            ln, err, _op, _br = decode(code, at)
            if err != "ok":
                return out
            out.append((seg["vaddr"] + at, ln))
            at += ln
    return out


def scan_segments(blob: bytes, segments=None, *, allow_elf32: bool = False):
    if segments is None:
        segments = parse_segments(blob, require_x64=not allow_elf32)
    starts, targets, slots, decoded = [], [], [], []
    for seg in sorted((s for s in segments if s["flags"] & 1), key=lambda s: s["vaddr"]):
        code = blob[seg["offset"]:seg["offset"] + seg["filesz"]]
        at = 0
        while at < len(code):
            ln, err, op, branch = decode(code, at)
            if err != "ok":
                return {
                    "accepted": False, "error": err, "starts": starts,
                    "targets": targets, "slots": slots, "decoded": decoded,
                }
            if op == 0x0F05:
                return {
                    "accepted": False, "error": "syscall", "starts": starts,
                    "targets": targets, "slots": slots, "decoded": decoded,
                }
            va = seg["vaddr"] + at
            starts.append(va)
            decoded.append((va, ln))
            if branch and branch[0] in (1, 2):
                targets.append(va + ln + branch[1])
            elif branch and branch[0] == 3:
                slots.append(va + ln + branch[1])
            at += ln
    for slot in slots:
        val, ok = _payload_u64_at(blob, segments, slot)
        if not ok:
            return {
                "accepted": False, "error": "unresolved_indirect", "starts": starts,
                "targets": targets, "slots": slots, "decoded": decoded,
            }
        targets.append(val)
    boundaries = set(starts)
    for target in targets:
        if target not in boundaries:
            return {
                "accepted": False, "error": "branch_target", "starts": starts,
                "targets": targets, "slots": slots, "decoded": decoded,
            }
    return {
        "accepted": True, "error": "ok", "starts": starts,
        "targets": targets, "slots": slots, "decoded": decoded,
    }
