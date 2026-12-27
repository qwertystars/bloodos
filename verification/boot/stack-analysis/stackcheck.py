#!/usr/bin/env python3
"""Bounded stack-safety verifier for compiled Blood guest ELF payloads.

Host-only, offline, stdlib-only.  It disassembles an ELF64 x86-64 payload with
the host GNU objdump, reconstructs functions and the call graph (including
RIP-relative GOT function-pointer calls resolved from ELF section bytes), does
independent per-function stack accounting with control-flow joins, stack-probe
loop recognition, memory-touch accounting, cycle/unknown detection, and checks
the maximum stack footprint against an explicit stack layout with guard pages.

Exit codes: 0 PASS, 1 UNSAFE, 2 UNKNOWN (fail-closed inconclusive), 3 ERROR.
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

sys.dont_write_bytecode = True

TOOL_NAME = "stackcheck"
TOOL_VERSION = "1.3.4"
SCHEMA_VERSION = 1

EXIT_PASS = 0
EXIT_UNSAFE = 1
EXIT_UNKNOWN = 2
EXIT_ERROR = 3

MASK64 = (1 << 64) - 1
SIGN_MIN = -(1 << 63)
SIGN_MAX = (1 << 63) - 1
FULL_IV = (SIGN_MIN, SIGN_MAX)
SCALAR_WIDEN_LIMIT = 16
DEPTH_MIN = -(1 << 60)
PREFIXES = {
    "lock", "rep", "repe", "repz", "repne", "repnz", "data16", "addr32",
    "cs", "ds", "es", "fs", "gs", "ss", "bnd", "notrack",
}
TERMINAL_MNEMONICS = {"ret", "retf", "iret", "iretd", "iretq", "ud2", "hlt", "int3"}
READ_ONLY_FIRST = {"cmp", "test", "bt", "push", "call", "jmp"}
STACK_POINTER_REGISTERS = {"rsp", "esp", "spl"}
FRAME_POINTER_REGISTERS = {"rbp", "ebp", "bpl"}
GPR64 = {
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
}
_ALIAS_TO_GPR64 = {
    "eax": "rax", "ebx": "rbx", "ecx": "rcx", "edx": "rdx",
    "esi": "rsi", "edi": "rdi", "ebp": "rbp", "esp": "rsp",
    "ax": "rax", "bx": "rbx", "cx": "rcx", "dx": "rdx",
    "si": "rsi", "di": "rdi", "bp": "rbp", "sp": "rsp",
    "al": "rax", "bl": "rbx", "cl": "rcx", "dl": "rdx",
    "sil": "rsi", "dil": "rdi", "bpl": "rbp", "spl": "rsp",
    "ah": "rax", "bh": "rbx", "ch": "rcx", "dh": "rdx",
}
CALLER_CLOBBER = {"rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"}
STACK_UNKNOWN = "unknown"  # stack-derived pointer with unknown offset
WRITE_DEST_MNEMONICS = {
    "mov", "movabs", "movzx", "movsx", "movsxd", "lea", "add", "sub",
    "adc", "sbb", "and", "or", "xor", "inc", "dec", "neg", "not",
    "shl", "shr", "sar", "sal", "rol", "ror", "imul", "pop", "bswap",
    "sete", "setne", "setbe", "setae", "seta", "setb", "setg", "setge",
    "setl", "setle", "cmove", "cmovne", "cmovb", "cmovae", "cmova",
    "cmovbe", "cmovg", "cmovge", "cmovl", "cmovle", "xchg", "cmpxchg",
    "xadd",
}
READ_ONLY_MNEMONICS = {
    "cmp", "test", "bt", "push", "call", "jmp", "nop", "prefetch",
    "prefetchw", "ud2", "hlt", "int3", "ret", "retf", "iret", "iretd",
    "iretq", "leave", "enter", "cpuid", "rdtsc", "rdtscp", "mfence",
    "lfence", "sfence", "pause",
}
IMPLICIT_WRITE_CLOBBERS = {
    "div": {"rax", "rdx"}, "idiv": {"rax", "rdx"}, "mul": {"rax", "rdx"},
    "cdq": {"rdx"}, "cqo": {"rdx"}, "cwd": {"rdx"},
    "cdqe": {"rax"}, "cwde": {"rax"},
}


def gpr64_name(operand: str):
    """Return canonical 64-bit GP register name for any GP register alias."""
    s = register_name(operand)
    if not s:
        return None
    if s in GPR64:
        return s
    if s in _ALIAS_TO_GPR64:
        return _ALIAS_TO_GPR64[s]
    m = re.fullmatch(r"(r\d+)[dwb]", s)
    if m:
        return m.group(1)
    return None


def is_full64_reg(operand: str) -> bool:
    return operand.strip().lower() in GPR64


def gpr_width(operand: str):
    """Return operand width in bits (8/16/32/64) for a GP register alias."""
    s = register_name(operand)
    if not s:
        return None
    if s in GPR64:
        return 64
    if s in ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp"):
        return 32
    if re.fullmatch(r"r\d+d", s):
        return 32
    if s in ("ax", "bx", "cx", "dx", "si", "di", "bp", "sp"):
        return 16
    if re.fullmatch(r"r\d+w", s):
        return 16
    if re.fullmatch(r"r\d+b", s) or s in (
            "al", "bl", "cl", "dl", "ah", "bh", "ch", "dh",
            "sil", "dil", "bpl", "spl"):
        return 8
    return None


def mem_access_size(operand: str):
    s = operand.lower()
    if "qword ptr" in s:
        return 8
    if "dword ptr" in s:
        return 4
    if "word ptr" in s:
        return 2
    if "byte ptr" in s:
        return 1
    return None


def norm_s64(v: int) -> int:
    v &= MASK64
    return v - (1 << 64) if v >= (1 << 63) else v


def iv_const(v: int):
    s = norm_s64(v)
    return (s, s)


def iv_intersect(a, b):
    if a is None or b is None:
        return None
    lo = max(a[0], b[0])
    hi = min(a[1], b[1])
    return (lo, hi) if lo <= hi else None


def iv_join(a, b):
    if a is None or b is None:
        return None
    return (min(a[0], b[0]), max(a[1], b[1]))


def iv_adjust(iv, delta: int):
    if iv is None:
        return None
    lo = iv[0] + delta
    hi = iv[1] + delta
    if lo < SIGN_MIN or hi > SIGN_MAX:
        if iv[0] == iv[1]:
            return iv_const(iv[0] + delta)
        return None
    return (lo, hi)


def iv_mul_const(iv, c: int):
    if iv is None:
        return None
    if iv[0] == iv[1]:
        return iv_const(iv[0] * c)
    if c == 0:
        return (0, 0)
    a = iv[0] * c
    b = iv[1] * c
    lo, hi = min(a, b), max(a, b)
    if lo < SIGN_MIN or hi > SIGN_MAX:
        return None
    return (lo, hi)


def iv_shl(iv, k: int):
    if iv is None or k < 0 or k >= 64:
        return None
    if iv[0] == iv[1]:
        return iv_const(iv[0] << k)
    if iv[0] < 0:
        return None
    lo = iv[0] << k
    hi = iv[1] << k
    if hi > MASK64:
        return None
    if hi <= SIGN_MAX:
        return (lo, hi)
    if lo > SIGN_MAX:
        return (lo - (1 << 64), hi - (1 << 64))
    return None


def iv_shr(iv, k: int):
    if iv is None or k < 0 or k >= 64:
        return None
    if iv[0] == iv[1]:
        return iv_const((iv[0] & MASK64) >> k)
    if iv[0] >= 0:
        return (iv[0] >> k, iv[1] >> k)
    return None


def iv_sar(iv, k: int):
    if iv is None or k < 0 or k >= 64:
        return None
    if iv[0] == iv[1]:
        return (iv[0] >> k, iv[0] >> k)
    return (iv[0] >> k, iv[1] >> k)


def iv_and_mask(iv, mask_raw: int):
    mask = mask_raw & MASK64
    if mask == MASK64 and iv is not None:
        return iv
    if mask == 0:
        return (0, 0)
    if iv is not None and iv[0] == iv[1]:
        return iv_const((iv[0] & MASK64) & mask)
    if mask <= SIGN_MAX:
        if iv is not None and iv[0] >= 0:
            return (0, min(iv[1], mask))
        return (0, mask)
    if iv is not None and iv[0] >= 0:
        # AND cannot set bits and never introduces the sign bit when old>=0.
        return (0, iv[1])
    return None


def iv_or_mask(iv, mask_raw: int):
    mask = mask_raw & MASK64
    if iv is None or iv[0] < 0:
        return None
    if mask == 0:
        return iv
    if iv[0] == iv[1]:
        return iv_const((iv[0] & MASK64) | mask)
    bits = max(iv[1].bit_length(), mask.bit_length())
    if bits >= 64:
        return None
    return (0, (1 << bits) - 1)


def finalize_dest_iv(iv, width: int):
    if width == 64:
        return iv
    if width == 32:
        if iv is None:
            return (0, 0xFFFFFFFF)
        if iv[0] >= 0 and iv[1] <= 0xFFFFFFFF:
            return iv
        if iv[0] == iv[1]:
            v = iv[0] & 0xFFFFFFFF
            return (v, v)
        return (0, 0xFFFFFFFF)
    # Partial 8/16-bit writes preserve unknown high bits in the 64-bit reg.
    return None


def width_unsigned_iv(bits: int):
    return (0, (1 << bits) - 1)


def width_signed_iv(bits: int):
    return (-(1 << (bits - 1)), (1 << (bits - 1)) - 1)


class AnalysisError(Exception):
    """Invalid input, layout, disassembly, or tool failure."""


# ---------------------------------------------------------------------------
# ELF parsing
# ---------------------------------------------------------------------------

@dataclass
class Section:
    index: int
    name: str
    sh_type: int
    flags: int
    addr: int
    offset: int
    size: int


@dataclass
class Segment:
    p_type: int
    flags: int
    offset: int
    vaddr: int
    filesz: int
    memsz: int


class ElfFile:
    def __init__(self, path: Path):
        self.path = path
        self.data = path.read_bytes()
        self.sha256 = hashlib.sha256(self.data).hexdigest()
        self.size = len(self.data)
        self._parse()

    def _parse(self):
        d = self.data
        if len(d) < 4 or d[:4] != b"\x7fELF":
            raise AnalysisError("not an ELF file")
        if len(d) < 64:
            raise AnalysisError("truncated ELF header")
        if d[4] != 2:
            raise AnalysisError(f"unsupported ELF class {d[4]} (need ELF64)")
        if d[5] != 1:
            raise AnalysisError(f"unsupported ELF data encoding {d[5]} (need little-endian)")
        (e_type, e_machine, e_version, e_entry, e_phoff, e_shoff, e_flags,
         e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum,
         e_shstrndx) = struct.unpack_from("<HHIQQQIHHHHHH", d, 16)
        if e_machine != 62:
            raise AnalysisError(f"unsupported ELF machine {e_machine} (need x86-64)")
        if e_version != 1:
            raise AnalysisError(f"unsupported ELF version {e_version}")
        if e_phentsize != 56:
            raise AnalysisError(f"unsupported program header entry size {e_phentsize}")
        if e_shentsize != 64:
            raise AnalysisError(f"unsupported section header entry size {e_shentsize}")
        self.e_type = e_type
        self.e_entry = e_entry
        self.segments: list[Segment] = []
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            if off + 56 > len(d):
                raise AnalysisError("truncated program header table")
            p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = \
                struct.unpack_from("<IIQQQQQQ", d, off)
            self.segments.append(Segment(p_type, p_flags, p_offset, p_vaddr, p_filesz, p_memsz))
        raw_sections = []
        for i in range(e_shnum):
            off = e_shoff + i * e_shentsize
            if off + 64 > len(d):
                raise AnalysisError("truncated section header table")
            raw_sections.append(struct.unpack_from("<IIQQQQIIQQ", d, off))
        shstr = b""
        if e_shstrndx < len(raw_sections):
            sh = raw_sections[e_shstrndx]
            if sh[4] + sh[5] <= len(d):
                shstr = d[sh[4]:sh[4] + sh[5]]
        self.sections: list[Section] = []
        for i, sh in enumerate(raw_sections):
            sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_addralign, sh_entsize = sh
            name = ""
            if sh_name < len(shstr):
                end = shstr.find(b"\0", sh_name)
                if end < 0:
                    end = len(shstr)
                name = shstr[sh_name:end].decode("ascii", "replace")
            self.sections.append(Section(i, name, sh_type, sh_flags, sh_addr, sh_offset, sh_size))
        # Executable ranges from sections, falling back to PF_X segments.
        exec_ranges = []
        for s in self.sections:
            if (s.flags & 0x2) and (s.flags & 0x4) and s.size > 0:
                exec_ranges.append((s.addr, s.addr + s.size))
        if not exec_ranges:
            for seg in self.segments:
                if seg.p_type == 1 and (seg.flags & 1) and seg.memsz > 0:
                    exec_ranges.append((seg.vaddr, seg.vaddr + seg.memsz))
        if not exec_ranges:
            raise AnalysisError("ELF has no executable range")
        self.exec_ranges = sorted(exec_ranges)

    def read_vaddr(self, addr: int, size: int) -> bytes:
        if size < 0 or addr < 0:
            raise AnalysisError("invalid virtual read")
        for s in self.sections:
            if s.sh_type == 1 and s.flags & 0x2 and s.addr <= addr and addr + size <= s.addr + s.size:
                off = s.offset + (addr - s.addr)
                if off + size <= len(self.data):
                    return self.data[off:off + size]
        for seg in self.segments:
            if seg.p_type == 1 and seg.vaddr <= addr and addr + size <= seg.vaddr + seg.filesz:
                off = seg.offset + (addr - seg.vaddr)
                if off + size <= len(self.data):
                    return self.data[off:off + size]
        raise AnalysisError(f"virtual range {addr:#x}+{size} not mapped in ELF file")

    def read_u64(self, addr: int) -> int:
        return struct.unpack("<Q", self.read_vaddr(addr, 8))[0]

    def exec_section_for(self, addr: int):
        for start, end in self.exec_ranges:
            if start <= addr < end:
                return (start, end)
        return None

    def is_exec_addr(self, addr: int) -> bool:
        return self.exec_section_for(addr) is not None


# ---------------------------------------------------------------------------
# Disassembly
# ---------------------------------------------------------------------------

@dataclass
class Insn:
    addr: int
    text: str  # normalized single-space instruction text, no comment
    comment: str = ""
    raw: str = ""

    @property
    def mnemonic(self) -> str:
        parts = self.text.split(None, 1)
        return parts[0].lower() if parts else ""

    @property
    def operands(self) -> str:
        parts = self.text.split(None, 1)
        return parts[1] if len(parts) > 1 else ""

    def base_mnemonic(self):
        """Return (mnemonic, had_prefix) with harmless display prefixes removed."""
        parts = self.text.split()
        had_prefix = False
        while parts and parts[0].lower() in PREFIXES:
            had_prefix = True
            parts = parts[1:]
        if not parts:
            return "", had_prefix
        return parts[0].lower(), had_prefix

    def operands_after_prefix(self):
        parts = self.text.split()
        while parts and parts[0].lower() in PREFIXES:
            parts = parts[1:]
        if len(parts) <= 1:
            return ""
        # Preserve original spacing only as single spaces; split after mnemonic.
        joined = " ".join(parts)
        return joined.split(" ", 1)[1] if " " in joined else ""


def objdump_version(objdump: str) -> str:
    try:
        out = subprocess.run([objdump, "--version"], capture_output=True, text=True, timeout=15)
    except Exception as exc:
        raise AnalysisError(f"cannot run objdump {objdump!r}: {exc}")
    if out.returncode != 0:
        raise AnalysisError(f"objdump --version failed: {out.stderr.strip()}")
    return out.stdout.splitlines()[0].strip() if out.stdout else "unknown"


def run_objdump(path: Path, objdump: str) -> tuple[list[Insn], str]:
    version = objdump_version(objdump)
    cmd = [objdump, "-d", "-M", "intel", "--no-show-raw-insn", "--wide", str(path)]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    except Exception as exc:
        raise AnalysisError(f"cannot disassemble: {exc}")
    if out.returncode != 0:
        raise AnalysisError(f"objdump failed: {out.stderr.strip()}")
    insns = []
    for line in out.stdout.splitlines():
        m = re.match(r"^\s*([0-9a-fA-F]+):\s*(.*)$", line)
        if not m:
            continue
        addr = int(m.group(1), 16)
        raw = m.group(2).strip()
        if not raw:
            continue
        # Split objdump comment (GOT/RIP target annotation) from instruction.
        comment = ""
        if "#" in raw:
            body, comment = raw.split("#", 1)
            body = body.strip()
            comment = comment.strip()
        else:
            body = raw
        text = re.sub(r"\s+", " ", body).strip()
        if not text:
            continue
        insns.append(Insn(addr, text, comment, raw))
    if not insns:
        raise AnalysisError("objdump produced no instructions")
    # Ensure addresses strictly increasing (objdump should already do this).
    for a, b in zip(insns, insns[1:]):
        if b.addr <= a.addr:
            raise AnalysisError(f"non-monotonic disassembly at {a.addr:#x} -> {b.addr:#x}")
    return insns, version


# ---------------------------------------------------------------------------
# Instruction helpers
# ---------------------------------------------------------------------------

def parse_literal(s: str):
    s = s.strip()
    if not re.fullmatch(r"-?(?:0x[0-9a-fA-F]+|\d+)", s):
        return None
    try:
        return int(s, 0)
    except ValueError:
        return None


def split_operands(ops: str) -> list[str]:
    out, cur, depth = [], [], 0
    for ch in ops:
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
        if ch == "," and depth == 0:
            out.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        out.append(tail)
    return out


def register_name(operand: str):
    s = operand.strip().lower()
    if re.fullmatch(r"(?:r(?:ax|bx|cx|dx|si|di|bp|sp)|r\d+[dwb]?|e(?:ax|bx|cx|dx|si|di|bp|sp)|[abcd][hl]|[sd]il|[sb]pl)", s):
        return s
    return None


@dataclass
class MemRef:
    base: str
    disp: int
    complex: bool = False
    inner: str = ""


def parse_mem_operand(operand: str):
    """Parse a bracketed memory operand into base/displacement or complex form.

    Stack relevance is decided later with the abstract register state, so any
    simple base register (including tracked stack-pointer aliases) is returned.
    """
    if "[" not in operand:
        return None
    m = re.search(r"\[([^\]]*)\]", operand)
    if not m:
        return None
    inner = m.group(1).strip().lower().replace(" ", "")
    mm = re.fullmatch(r"([a-z][a-z0-9]*)(?:([+-])(0x[0-9a-f]+|\d+))?", inner)
    if mm:
        base = mm.group(1)
        disp = 0
        if mm.group(2):
            val = int(mm.group(3), 16) if mm.group(3).startswith("0x") else int(mm.group(3), 10)
            disp = -val if mm.group(2) == "-" else val
        return MemRef(base, disp, False, inner)
    return MemRef("?", 0, True, inner)


def parse_control_target(operand: str):
    """Parse a direct branch/call immediate target from an operand."""
    s = operand.strip()
    # objdump may append a symbol annotation like "0x401000 <foo>".
    m = re.match(r"^(0x[0-9a-fA-F]+|\d+)(?:\s+<.*>)?$", s)
    if not m:
        return None
    try:
        return int(m.group(1), 0)
    except ValueError:
        return None


CONDITIONAL_JUMPS = {
    "jo", "jno", "jb", "jnae", "jc", "jnb", "jae", "jnc", "je", "jz",
    "jne", "jnz", "jbe", "jna", "ja", "jnbe", "js", "jns", "jp", "jpe",
    "jnp", "jpo", "jl", "jnge", "jge", "jnl", "jle", "jng", "jg", "jnle",
    "jcxz", "jecxz", "jrcxz", "loop", "loope", "loopne", "loopz", "loopnz",
}
READ_ONLY_MNEMONICS |= CONDITIONAL_JUMPS


def parse_call_spec(ins: Insn, elf: ElfFile, next_addr):
    """Return dict describing a call instruction target resolution."""
    mn, had_prefix = ins.base_mnemonic()
    if mn != "call":
        return None
    if had_prefix:
        return {"kind": "unknown", "reason": "prefixed_call_unsupported"}
    ops = ins.operands_after_prefix().strip()
    direct = parse_control_target(ops)
    if direct is not None:
        return {"kind": "direct", "target": direct}
    # RIP-relative indirect call: call QWORD PTR [rip+0x...] # 0x404608
    if "rip" in ops and "[" in ops:
        cm = re.search(r"(0x[0-9a-fA-F]+)", ins.comment)
        if cm:
            got_addr = int(cm.group(1), 16)
        else:
            dm = re.search(r"\[rip([+-]0x[0-9a-fA-F]+)\]", ops.lower())
            if not dm or next_addr is None:
                return {"kind": "unknown", "reason": "call_rip_target_unresolved"}
            disp = int(dm.group(1), 16)
            got_addr = next_addr + disp
        try:
            value = elf.read_u64(got_addr)
        except AnalysisError as exc:
            return {"kind": "unknown", "reason": "call_got_unreadable",
                    "detail": f"{got_addr:#x}: {exc}"}
        return {"kind": "got", "got_addr": got_addr, "value": value}
    return {"kind": "unknown", "reason": "indirect_call_unresolved", "detail": ops}


# ---------------------------------------------------------------------------
# Layout / stack bounds
# ---------------------------------------------------------------------------

def parse_int(v, field_name: str) -> int:
    if isinstance(v, int):
        return v
    if isinstance(v, str):
        try:
            return int(v, 0)
        except ValueError:
            raise AnalysisError(f"layout field {field_name}: invalid integer {v!r}")
    raise AnalysisError(f"layout field {field_name}: invalid value {v!r}")


def load_layout(path: Path) -> dict:
    try:
        data = json.loads(path.read_text())
    except Exception as exc:
        raise AnalysisError(f"cannot load layout {path}: {exc}")
    if not isinstance(data, dict):
        raise AnalysisError("layout must be a JSON object")
    try:
        sm_start, sm_end = (parse_int(x, "stack_mapped") for x in data["stack_mapped"])
        entry_rsp = parse_int(data["entry_rsp"], "entry_rsp")
        rsp0 = parse_int(data["rsp0"], "rsp0") if "rsp0" in data else None
        guards = [(parse_int(a, "guard_ranges"), parse_int(b, "guard_ranges"))
                  for a, b in data.get("guard_ranges", [])]
        reserved = [(parse_int(a, "reserved_ranges"), parse_int(b, "reserved_ranges"))
                    for a, b in data.get("reserved_ranges", [])]
    except (KeyError, TypeError, ValueError) as exc:
        raise AnalysisError(f"layout missing/invalid field: {exc}")
    if not (0 <= sm_start < sm_end):
        raise AnalysisError("layout stack_mapped start must be < end")
    if not (sm_start <= entry_rsp < sm_end):
        raise AnalysisError("layout entry_rsp must lie inside stack_mapped")
    if rsp0 is not None:
        if not (sm_start <= rsp0 <= sm_end):
            raise AnalysisError("layout rsp0 must lie inside stack_mapped")
        if entry_rsp > rsp0:
            raise AnalysisError("layout entry_rsp must be <= rsp0 (call return address push)")
    for a, b in guards:
        if not (0 <= a < b):
            raise AnalysisError("layout guard range invalid")
    for a, b in reserved:
        if not (0 <= a < b):
            raise AnalysisError("layout reserved range invalid")
    # Guard/reserved reservations must not overlap the usable mapped stack.
    for kind, ranges in (("guard", guards), ("reserved", reserved)):
        for a, b in ranges:
            if max(a, sm_start) < min(b, sm_end):
                raise AnalysisError(f"layout {kind} range [{a:#x},{b:#x}) overlaps stack_mapped")
    # Require an explicit absent guard page immediately below the mapped stack.
    guard_below = [g for g in guards if g[1] == sm_start]
    if not guard_below:
        raise AnalysisError("layout has no guard range ending at stack_mapped start")
    avail = entry_rsp - sm_start
    if avail <= 0:
        raise AnalysisError("layout has no usable stack below entry_rsp")
    layout = {
        "name": data.get("name", path.stem),
        "stack_mapped": [sm_start, sm_end],
        "entry_rsp": entry_rsp,
        "rsp0": rsp0,
        "guard_ranges": guards,
        "reserved_ranges": reserved,
        "guard_below": guard_below[0],
        "available_bytes": avail,
        "unused_top_bytes": sm_end - entry_rsp,
        "provenance": data.get("provenance", {}),
    }
    return layout


def check_layout_against_bounds(layout: dict, max_depth: int, min_headroom: int):
    avail = layout["available_bytes"]
    headroom = avail - max_depth
    sm_start, sm_end = layout["stack_mapped"]
    entry_rsp = layout["entry_rsp"]
    lowest = entry_rsp - max_depth
    result = {
        "available_bytes": avail,
        "max_depth_bytes": max_depth,
        "headroom_bytes": headroom,
        "minimum_headroom_bytes": min_headroom,
        "lowest_stack_address": lowest,
        "stack_mapped_start": sm_start,
        "stack_mapped_end": sm_end,
        "entry_rsp": entry_rsp,
        "guard_below": list(layout["guard_below"]),
        "guard_page_bytes": layout["guard_below"][1] - layout["guard_below"][0],
        "guard_reserved_bytes_total": sum(b - a for a, b in layout["guard_ranges"]),
        "unused_top_bytes": layout["unused_top_bytes"],
        "reserved_ranges": [list(x) for x in layout["reserved_ranges"]],
        "guard_ranges": [list(x) for x in layout["guard_ranges"]],
        "fits_mapped_stack": max_depth <= avail and lowest >= sm_start,
    }
    if max_depth > avail:
        overflow_bytes = max_depth - avail
        lowest_fault = lowest
        touched = []
        for a, b in layout["guard_ranges"]:
            lo, hi = max(a, lowest), min(b, sm_start)
            if lo < hi:
                touched.append([lo, hi])
        result.update({
            "overflow_bytes": overflow_bytes,
            "first_overflow_address": lowest_fault,
            "guard_ranges_touched": touched,
            "overflow_reason": "stack_footprint_crosses_absent_guard_page_below_stack",
        })
    if max_depth > avail - min_headroom:
        result["min_headroom_violated"] = True
    return result


# ---------------------------------------------------------------------------
# Function discovery / call graph
# ---------------------------------------------------------------------------

def build_base_starts(elf: ElfFile, insns: list[Insn]):
    starts = set()
    if not elf.is_exec_addr(elf.e_entry):
        raise AnalysisError(f"ELF entry {elf.e_entry:#x} is not in an executable range")
    starts.add(elf.e_entry)
    addr_set = {i.addr for i in insns}
    # Prologues: push rbp; mov rbp,rsp
    for idx in range(len(insns) - 1):
        a, b = insns[idx], insns[idx + 1]
        if a.text.lower() == "push rbp" and b.text.lower() == "mov rbp,rsp":
            if elf.is_exec_addr(a.addr):
                starts.add(a.addr)
    # Post-padding code starts (trap stubs / leaf functions without prologue).
    prev_pad = False
    for ins in insns:
        if not elf.is_exec_addr(ins.addr):
            prev_pad = False
            continue
        low = ins.text.lower()
        is_pad = low == "int3"
        if is_pad:
            prev_pad = True
            continue
        if prev_pad:
            starts.add(ins.addr)
        prev_pad = False
    # Keep only instruction boundaries that are executable.
    cleaned = sorted(s for s in starts if s in addr_set and elf.is_exec_addr(s))
    return cleaned


def ranges_for_starts(elf: ElfFile, starts: list[int]):
    ranges = []
    for s in sorted(starts):
        sec = elf.exec_section_for(s)
        if sec is None:
            continue
        end = sec[1]
        # Next start in the same section bounds this function.
        ranges.append([s, end])
    # Assign each range end to next start within same section.
    for i, r in enumerate(ranges):
        for j in range(i + 1, len(ranges)):
            if ranges[j][0] < r[1]:
                r[1] = ranges[j][0]
                break
    return [(a, b) for a, b in ranges if a < b]


def range_containing(ranges, addr):
    for a, b in ranges:
        if a <= addr < b:
            return (a, b)
    return None


def discover_functions_and_calls(elf: ElfFile, insns: list[Insn]):
    addr_set = {i.addr for i in insns}
    addr_to_idx = {i.addr: k for k, i in enumerate(insns)}
    starts = build_base_starts(elf, insns)
    ranges = ranges_for_starts(elf, starts)
    start_set = set(starts)
    # Expand starts when a call resolves to an executable instruction boundary
    # outside existing ranges (e.g. leaf code without padding).  Calls into the
    # middle of an existing function stay unresolved (fail closed).
    for _ in range(32):
        added = False
        new_starts = set(start_set)
        for k, ins in enumerate(insns):
            mn, _ = ins.base_mnemonic()
            if mn != "call":
                continue
            a = ins.addr
            if not any(s <= a < e for s, e in ranges):
                continue
            next_addr = insns[k + 1].addr if k + 1 < len(insns) else None
            spec = parse_call_spec(ins, elf, next_addr)
            targets = []
            if spec and spec["kind"] == "direct":
                targets = [spec["target"]]
            elif spec and spec["kind"] == "got":
                targets = [spec["value"]]
            for t in targets:
                if not elf.is_exec_addr(t) or t not in addr_set:
                    continue
                if t in start_set:
                    continue
                cont = range_containing(ranges, t)
                if cont is not None and cont[0] != t:
                    continue  # call into middle of existing function
                new_starts.add(t)
                added = True
        if not added:
            break
        start_set = new_starts
        ranges = ranges_for_starts(elf, sorted(start_set))
    starts = sorted(start_set)
    ranges = ranges_for_starts(elf, starts)
    # Final call resolution per call instruction inside functions.
    call_resolutions = {}
    for k, ins in enumerate(insns):
        mn, _ = ins.base_mnemonic()
        if mn != "call":
            continue
        a = ins.addr
        if not any(s <= a < e for s, e in ranges):
            continue
        next_addr = insns[k + 1].addr if k + 1 < len(insns) else None
        spec = parse_call_spec(ins, elf, next_addr)
        if spec is None:
            continue
        if spec["kind"] == "direct":
            t = spec["target"]
            if t in start_set and elf.is_exec_addr(t):
                call_resolutions[a] = {"targets": [t], "resolution": "direct"}
            else:
                reason = "call_target_not_instruction_boundary" if t not in addr_set else "call_target_not_function_or_exec"
                call_resolutions[a] = {"targets": [], "resolution": "unknown",
                                       "reason": reason, "target": t}
        elif spec["kind"] == "got":
            t = spec["value"]
            if t in start_set and elf.is_exec_addr(t):
                call_resolutions[a] = {
                    "targets": [t], "resolution": "got_resolved",
                    "got_addr": spec["got_addr"], "pointer_value": t,
                }
            else:
                reason = "call_got_target_not_instruction_boundary" if t not in addr_set else "call_got_target_not_function_or_exec"
                call_resolutions[a] = {
                    "targets": [], "resolution": "unknown", "reason": reason,
                    "got_addr": spec["got_addr"], "pointer_value": t,
                }
        else:
            call_resolutions[a] = {"targets": [], "resolution": "unknown",
                                   "reason": spec.get("reason", "indirect_call_unresolved"),
                                   "detail": spec.get("detail")}
    functions = {a: b for a, b in ranges}
    return starts, functions, call_resolutions


# ---------------------------------------------------------------------------
# Per-function stack analysis
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class DepthRange:
    lo: int
    hi: int


@dataclass(frozen=True)
class CompareInfo:
    lhs_reg: object
    lhs_iv: tuple
    rhs_reg: object
    rhs_iv: tuple
    kind: str  # "cmp" or "test"


def canon_conds(conds):
    """Hashable canonical form of conditional boolean-bound implications."""
    items = []
    for (fid, val), cmap in conds.items():
        bits = tuple(sorted((tuple(src), tuple(iv)) for src, iv in cmap.items()))
        items.append((fid, val, bits))
    return tuple(sorted(items, key=repr))


def canon_facts(facts):
    return tuple(sorted(((tuple(src), tuple(iv)) for src, iv in facts.items()),
                        key=repr))


@dataclass
class State:
    rsp: int
    rbp: object  # int or None (unknown)
    regs: dict = field(default_factory=dict)  # GPR64 -> int/DepthRange/STACK_UNKNOWN
    vals: dict = field(default_factory=dict)  # GPR64 -> bounded interval tuple
    slots: dict = field(default_factory=dict)  # entry-relative depth slot -> interval
    ptr_slots: dict = field(default_factory=dict)  # exact stack slot -> stack pointer provenance
    cmp: object = None  # CompareInfo pending for the next conditional branch
    val_ids: dict = field(default_factory=dict)  # ("r",reg)/("s",slot) -> value id
    conds: dict = field(default_factory=dict)  # (flag_id, 0/1) -> {src_id: interval}
    facts: dict = field(default_factory=dict)  # src_id -> interval on current path
    dead: bool = False  # proven-infeasible path (call-graph inventory only)

    def key(self):
        return (self.rsp, self.rbp,
                tuple(sorted(self.regs.items())),
                tuple(sorted(self.vals.items())),
                tuple(sorted(self.slots.items())),
                tuple(sorted((k, v) for k, v in self.ptr_slots.items())),
                self.cmp,
                tuple(sorted(self.val_ids.items())),
                canon_conds(self.conds),
                canon_facts(self.facts),
                self.dead)


def ptr_bounds(val):
    if isinstance(val, int) and not isinstance(val, bool):
        return (val, val)
    if isinstance(val, DepthRange):
        return (val.lo, val.hi)
    return None


def make_ptr(lo: int, hi: int):
    return lo if lo == hi else DepthRange(lo, hi)


def join_ptr(va, vb):
    if va is None:
        return vb
    if vb is None:
        return va
    if va == STACK_UNKNOWN or vb == STACK_UNKNOWN:
        return STACK_UNKNOWN
    ba = ptr_bounds(va)
    bb = ptr_bounds(vb)
    if ba is None or bb is None:
        return STACK_UNKNOWN
    return make_ptr(min(ba[0], bb[0]), max(ba[1], bb[1]))


def clone_state(state: State, rsp=None, rbp="keep", regs=None, vals=None,
                slots=None, ptr_slots=None, cmp="keep", val_ids=None,
                conds=None, facts=None, dead=None):
    if rbp == "keep":
        rbp = state.rbp
    if regs is None:
        regs = dict(state.regs)
    if vals is None:
        vals = dict(state.vals)
    if slots is None:
        slots = dict(state.slots)
    if ptr_slots is None:
        ptr_slots = dict(state.ptr_slots)
    if cmp == "keep":
        cmp = state.cmp
    if val_ids is None:
        val_ids = dict(state.val_ids)
    if conds is None:
        conds = {k: dict(v) for k, v in state.conds.items()}
    if facts is None:
        facts = dict(state.facts)
    if dead is None:
        dead = state.dead
    return State(state.rsp if rsp is None else rsp, rbp, regs, vals, slots,
                 ptr_slots, cmp, val_ids, conds, facts, dead)


def holder_interval(state: State, holder):
    if holder[0] == "r":
        reg = holder[1]
        if reg in state.regs:
            return None
        return state.vals.get(reg, FULL_IV)
    key = holder[1]
    if key not in state.slots:
        return None
    return state.slots.get(key, FULL_IV)


def join_states(old: State, new: State) -> State:
    rsp = max(old.rsp, new.rsp)
    if old.rbp is None or new.rbp is None:
        rbp = None
    else:
        rbp = max(old.rbp, new.rbp)
    regs = {}
    for k in set(old.regs) | set(new.regs):
        regs[k] = join_ptr(old.regs.get(k), new.regs.get(k))
    vals = {}
    for k in set(old.vals) | set(new.vals):
        va = old.vals.get(k)
        vb = new.vals.get(k)
        if va is None or vb is None:
            continue
        vals[k] = iv_join(va, vb)
        if vals[k] == FULL_IV:
            vals.pop(k, None)
    slots = {}
    for k in set(old.slots) | set(new.slots):
        va = old.slots.get(k)
        vb = new.slots.get(k)
        if va is None or vb is None:
            continue
        slots[k] = iv_join(va, vb)
        if slots[k] == FULL_IV:
            slots.pop(k, None)
    ptr_slots = {}
    for k in set(old.ptr_slots) | set(new.ptr_slots):
        ptr_slots[k] = join_ptr(old.ptr_slots.get(k), new.ptr_slots.get(k))

    if not old.conds and not new.conds:
        if not old.facts and not new.facts:
            return State(rsp, rbp, regs, vals, slots, ptr_slots,
                         None, {}, {}, {}, False)
        fact_ids = set(old.facts) | set(new.facts)
        val_ids = {}
        for h in set(old.val_ids) & set(new.val_ids):
            oid = old.val_ids[h]
            if oid == new.val_ids[h] and oid in fact_ids:
                val_ids[h] = oid
        facts = {}
        if val_ids:
            present_ids = set(val_ids.values())
            for sid in set(old.facts) & set(new.facts):
                if sid in present_ids:
                    iv = iv_join(old.facts[sid], new.facts[sid])
                    if iv != FULL_IV:
                        facts[sid] = iv
        return State(rsp, rbp, regs, vals, slots, ptr_slots,
                     None, val_ids, {}, facts, False)

    # Preserve value identities across joins selectively: an identical id on
    # both paths is stable; and a boolean flag storage that carries
    # conditional bounds gets a canonical merged identity so its implications
    # remain addressable after the join. Other newly assigned loop ids are
    # dropped conservatively to avoid needless state churn.
    old_flag_ids = {fid for (fid, _v) in old.conds}
    new_flag_ids = {fid for (fid, _v) in new.conds}
    interesting_ids = set(old.facts) | set(new.facts) | old_flag_ids | new_flag_ids
    for _key, cmap in old.conds.items():
        interesting_ids.update(cmap)
    for _key, cmap in new.conds.items():
        interesting_ids.update(cmap)
    val_ids = {}
    old_remap = {}
    new_remap = {}
    for h in set(old.val_ids) & set(new.val_ids):
        oid = old.val_ids[h]
        nid = new.val_ids[h]
        if oid == nid and oid in interesting_ids:
            val_ids[h] = oid
            old_remap.setdefault(oid, oid)
            new_remap.setdefault(nid, nid)
    # Flag holders: map old/new flag ids that belong to the same storage.
    for h in set(old.val_ids) & set(new.val_ids):
        if h in val_ids:
            continue
        oid = old.val_ids[h]
        nid = new.val_ids[h]
        if oid in old_flag_ids or nid in new_flag_ids:
            cid = ("join", h)
            val_ids[h] = cid
            old_remap.setdefault(oid, cid)
            new_remap.setdefault(nid, cid)
            # Include copies of the flag sharing the pre-join identities.
            for h2, id2 in old.val_ids.items():
                if id2 == oid and h2 in new.val_ids and h2 not in val_ids:
                    val_ids[h2] = cid
                    old_remap[id2] = cid
                    new_remap.setdefault(new.val_ids[h2], cid)
            for h2, id2 in new.val_ids.items():
                if id2 == nid and h2 in old.val_ids and h2 not in val_ids:
                    val_ids[h2] = cid
                    old_remap.setdefault(old.val_ids[h2], cid)
                    new_remap[id2] = cid

    def remap_holder(holder):
        return holder

    def path_possible(state, remap, fid, val):
        possible = False
        for h, hid in state.val_ids.items():
            if remap.get(hid) != fid:
                continue
            h = remap_holder(h)
            if h[0] == "r" and h[1] in state.regs:
                continue
            iv = holder_interval(state, h)
            if iv is not None and iv[0] <= val <= iv[1]:
                possible = True
                break
        return possible

    def remap_conds(state, remap):
        out = {}
        for (fid, val), cmap in state.conds.items():
            mfid = remap.get(fid)
            if mfid is None:
                continue
            mc = {}
            for sid, iv in cmap.items():
                msid = remap.get(sid)
                if msid is not None:
                    mc[msid] = iv
            out[(mfid, val)] = mc
        return out

    oc = remap_conds(old, old_remap)
    nc = remap_conds(new, new_remap)
    conds = {}
    candidate_fids = {fid for fid, _ in oc} | {fid for fid, _ in nc}
    for fid in candidate_fids:
        for val in (0, 1):
            op = path_possible(old, old_remap, fid, val)
            np = path_possible(new, new_remap, fid, val)
            if not op and not np:
                continue
            om = oc.get((fid, val), {}) if op else {}
            nm = nc.get((fid, val), {}) if np else {}
            if op and np:
                common = {}
                for sid in set(om) & set(nm):
                    iv = iv_join(om[sid], nm[sid])
                    if iv is not None and iv != FULL_IV:
                        common[sid] = iv
                merged_c = common
            elif op:
                merged_c = {k: v for k, v in om.items() if v != FULL_IV}
            else:
                merged_c = {k: v for k, v in nm.items() if v != FULL_IV}
            if merged_c:
                conds[(fid, val)] = merged_c

    facts = {}
    cmp_info = None
    a, b = old.cmp, new.cmp
    if (old.conds or new.conds) and a is not None and b is not None and a.kind == b.kind and a.lhs_reg == b.lhs_reg and a.rhs_reg == b.rhs_reg:
        if a.lhs_iv is not None and b.lhs_iv is not None:
            li = iv_join(a.lhs_iv, b.lhs_iv)
        else:
            li = a.lhs_iv if a.lhs_iv == b.lhs_iv else None
        if a.kind == "test":
            cmp_info = CompareInfo(a.lhs_reg, li, a.rhs_reg, li, "test")
        elif a.rhs_iv == b.rhs_iv and (a.rhs_reg is None or a.rhs_iv is not None):
            cmp_info = CompareInfo(a.lhs_reg, li, a.rhs_reg, a.rhs_iv, a.kind)
    return State(rsp, rbp, regs, vals, slots, ptr_slots, cmp_info, val_ids,
                 conds, facts, old.dead if old.dead == new.dead else old.dead)


CONDITION_RELATIONS = {
    "je": "eq", "jz": "eq", "jne": "ne", "jnz": "ne",
    "jb": "ult", "jnae": "ult", "jc": "ult",
    "jbe": "ule", "jna": "ule",
    "ja": "ugt", "jnbe": "ugt",
    "jae": "uge", "jnb": "uge", "jnc": "uge",
    "jl": "slt", "jnge": "slt",
    "jle": "sle", "jng": "sle",
    "jg": "sgt", "jnle": "sgt",
    "jge": "sge", "jnl": "sge",
}
NEGATE_RELATION = {
    "eq": "ne", "ne": "eq",
    "ult": "uge", "uge": "ult",
    "ule": "ugt", "ugt": "ule",
    "slt": "sge", "sge": "slt",
    "sle": "sgt", "sgt": "sle",
}
SWAP_RELATION = {
    "eq": "eq", "ne": "ne",
    "ult": "ugt", "ugt": "ult",
    "ule": "uge", "uge": "ule",
    "slt": "sgt", "sgt": "slt",
    "sle": "sge", "sge": "sle",
}


def constrain_interval(iv, rel: str, c: int):
    """Return refined interval, or None if the branch is infeasible."""
    if iv is None:
        iv = FULL_IV
    if rel == "eq":
        res = iv_intersect(iv, (c, c))
        return res
    if rel == "ne":
        if iv[0] == c and iv[1] == c:
            return None
        if c == iv[0]:
            return (iv[0] + 1, iv[1])
        if c == iv[1]:
            return (iv[0], iv[1] - 1)
        return iv
    if rel.startswith("u"):
        if c < 0:
            return iv
        if rel == "ult":
            return iv_intersect(iv, (0, c - 1)) if c > 0 else None
        if rel == "ule":
            return iv_intersect(iv, (0, c))
        if rel == "uge":
            if iv[0] < 0:
                return iv if iv[1] >= c else iv  # negatives also satisfy u>=c
            return iv_intersect(iv, (c, SIGN_MAX))
        if rel == "ugt":
            if iv[0] < 0:
                return iv if iv[1] > c else iv
            return iv_intersect(iv, (c + 1, SIGN_MAX)) if c < SIGN_MAX else None
        return iv
    if rel == "slt":
        return iv_intersect(iv, (SIGN_MIN, c - 1)) if c > SIGN_MIN else None
    if rel == "sle":
        return iv_intersect(iv, (SIGN_MIN, c))
    if rel == "sgt":
        return iv_intersect(iv, (c + 1, SIGN_MAX)) if c < SIGN_MAX else None
    if rel == "sge":
        return iv_intersect(iv, (c, SIGN_MAX))
    return iv


def refine_branch_state(state: State, ins: Insn, taken: bool):
    """Refine scalar register/slot bounds using a pending cmp/test branch.

    Also tracks comparison facts on value identities and propagates bounded
    boolean-flag implications (a materialized boolean whose value implies
    refined bounds on compared variables) through later test/branch use.
    """
    info = state.cmp
    if info is None:
        return clone_state(state, cmp=None)
    mn = ins.mnemonic
    rel = CONDITION_RELATIONS.get(mn)
    if rel is None:
        return clone_state(state, cmp=None)
    if not taken:
        rel = NEGATE_RELATION[rel]
    if info.kind == "test":
        # test reg,reg only gives reliable ZF equality/inequality to zero.
        if rel not in ("eq", "ne") or info.lhs_reg is None:
            return clone_state(state, cmp=None)
        lhs_role = (info.lhs_reg, info.lhs_iv)
        rhs_role = (None, (0, 0))
    else:
        lhs_role = (info.lhs_reg, info.lhs_iv)
        rhs_role = (info.rhs_reg, info.rhs_iv)
    vals = dict(state.vals)
    slots = dict(state.slots)
    val_ids = dict(state.val_ids)
    facts = dict(state.facts)

    def apply_role(role, other_role, relation):
        reg, iv = role
        if reg is None:
            return True
        if reg in state.regs:
            return True
        other_reg, other_iv = other_role
        if other_iv is None or other_iv[0] != other_iv[1]:
            return True
        c = other_iv[0]
        holder = ("r", reg)
        vid = val_ids.get(holder)
        if vid is not None:
            holders = [h for h, hid in val_ids.items() if hid == vid]
        else:
            holders = [holder]
        constrained = constrain_interval(iv, relation, c)
        if constrained is None:
            return False
        for h in holders:
            if h[0] == "r":
                if h[1] in state.regs:
                    continue
                cur = vals.get(h[1], FULL_IV)
                new_iv = constrain_interval(cur, relation, c)
                if new_iv is None:
                    return False
                if new_iv == FULL_IV:
                    vals.pop(h[1], None)
                    val_ids.pop(h, None)
                else:
                    vals[h[1]] = new_iv
            else:
                cur = slots.get(h[1], FULL_IV)
                new_iv = constrain_interval(cur, relation, c)
                if new_iv is None:
                    return False
                if new_iv == FULL_IV:
                    slots.pop(h[1], None)
                    val_ids.pop(h, None)
                else:
                    slots[h[1]] = new_iv
        if vid is not None and constrained != FULL_IV:
            old_f = facts.get(vid)
            facts[vid] = constrained if old_f is None else iv_intersect(old_f, constrained)
        return True

    ok_l = apply_role(lhs_role, rhs_role, rel)
    ok_r = apply_role(rhs_role, lhs_role, SWAP_RELATION[rel])
    if not ok_l or not ok_r:
        # Value-infeasible branch: keep the CFG edge and call graph intact by
        # propagating the unrefined state rather than silently dropping it.
        return None

    # Apply conditional bounds carried by materialized boolean flags when the
    # branch makes a flag's value singleton 0/1. Iterate to a small fixpoint.
    for _ in range(8 if state.conds else 0):
        changed = False
        for h, hid in list(val_ids.items()):
            if h[0] == "r":
                if h[1] in state.regs:
                    continue
                iv = vals.get(h[1])
            else:
                iv = slots.get(h[1])
            if iv is None or iv[0] != iv[1] or iv[0] not in (0, 1):
                continue
            cmap = state.conds.get((hid, iv[0]))
            if not cmap:
                continue
            for sid, bound in cmap.items():
                for sh, shid in list(val_ids.items()):
                    if shid != sid:
                        continue
                    if sh[0] == "r":
                        if sh[1] in state.regs:
                            continue
                        cur = vals.get(sh[1], FULL_IV)
                        nv = iv_intersect(cur, bound)
                        if nv is None:
                            return None
                        if nv != cur:
                            vals[sh[1]] = nv
                            changed = True
                    else:
                        cur = slots.get(sh[1], FULL_IV)
                        nv = iv_intersect(cur, bound)
                        if nv is None:
                            return None
                        if nv != cur:
                            slots[sh[1]] = nv
                            changed = True
                if bound != FULL_IV:
                    old_f = facts.get(sid)
                    nf = bound if old_f is None else iv_intersect(old_f, bound)
                    if nf is not None and nf != old_f:
                        facts[sid] = nf
                    elif nf is None:
                        return None
        if not changed:
            break
    if len(facts) > 8:
        facts = dict(list(facts.items())[-8:])
    return State(state.rsp, state.rbp, dict(state.regs), vals,
                 slots, dict(state.ptr_slots), None, val_ids,
                 {k: dict(v) for k, v in state.conds.items()},
                 facts, state.dead)

def detect_probe_patterns(local: list[Insn]):
    """Detect compiler stack-probe loops.

    Pattern:
      mov r11, IMM
    L: sub rsp, PAGE
      mov QWORD PTR [rsp], r11
      sub r11, PAGE
      jne L
    Net rsp change from the loop is IMM (IMM/PAGE iterations * PAGE).
    Returns (probe_effect_by_addr, skip_indices, details).
    """
    probe = {}
    skip = set()
    details = []
    i = 0
    while i + 4 < len(local):
        t0 = local[i].text.lower()
        m0 = re.fullmatch(r"mov r11,(0x[0-9a-f]+|\d+)", t0)
        if m0:
            imm = int(m0.group(1), 0)
            m1 = re.fullmatch(r"sub rsp,(0x[0-9a-f]+|\d+)", local[i + 1].text.lower())
            t2 = local[i + 2].text.lower()
            m3 = re.fullmatch(r"sub r11,(0x[0-9a-f]+|\d+)", local[i + 3].text.lower())
            t4 = local[i + 4].text.lower()
            if m1 and t2 == "mov qword ptr [rsp],r11" and m3 and t4.startswith("jne "):
                page = int(m1.group(1), 0)
                page3 = int(m3.group(1), 0)
                tgt_ops = local[i + 4].operands_after_prefix().strip()
                tgt = parse_control_target(tgt_ops)
                if (imm > 0 and page > 0 and page == page3 and imm % page == 0
                        and tgt == local[i + 1].addr):
                    probe[local[i + 1].addr] = imm
                    skip.update(range(i + 2, i + 5))
                    details.append({
                        "start_address": local[i].addr,
                        "loop_address": local[i + 1].addr,
                        "total_bytes": imm,
                        "page_bytes": page,
                        "iterations": imm // page,
                    })
                    i += 5
                    continue
        i += 1
    return probe, skip, details


def scc_cycle_nodes(node_count: int, successors: list[list[int]]):
    index_counter = 0
    index = {}
    low = {}
    on_stack = set()
    stack = []
    cycle_nodes = set()

    def strongconnect(v):
        nonlocal index_counter
        index[v] = index_counter
        low[v] = index_counter
        index_counter += 1
        stack.append(v)
        on_stack.add(v)
        for w in successors[v]:
            if w not in index:
                strongconnect(w)
                low[v] = min(low[v], low[w])
            elif w in on_stack:
                low[v] = min(low[v], index[w])
        if low[v] == index[v]:
            comp = []
            while True:
                w = stack.pop()
                on_stack.remove(w)
                comp.append(w)
                if w == v:
                    break
            if len(comp) > 1 or (len(comp) == 1 and v in successors[v]):
                cycle_nodes.update(comp)

    sys.setrecursionlimit(max(sys.getrecursionlimit(), node_count + 1000))
    for v in range(node_count):
        if v not in index:
            strongconnect(v)
    return cycle_nodes


def instruction_written_gprs(ins: Insn):
    """Conservative set of canonical GPR64 registers an instruction writes."""
    mn, _ = ins.base_mnemonic()
    ops = split_operands(ins.operands_after_prefix().strip())
    written = set()

    def add_reg(op):
        r = gpr64_name(op)
        if r is not None:
            written.add(r)

    if mn == "call":
        return set(CALLER_CLOBBER)
    if mn in ("ret", "retf", "iret", "iretd", "iretq", "ud2", "hlt", "int3",
              "nop", "prefetch", "prefetchw", "pause", "mfence", "lfence",
              "sfence", "cmp", "test", "bt", "jmp", "push", "leave", "enter"):
        return written
    if mn in CONDITIONAL_JUMPS:
        return written
    if mn in IMPLICIT_WRITE_CLOBBERS:
        return set(IMPLICIT_WRITE_CLOBBERS[mn])
    if mn in ("mul", "imul"):
        if len(ops) == 1:
            return {"rax", "rdx"}
        if ops:
            add_reg(ops[0])
        return written
    if mn in ("div", "idiv"):
        return {"rax", "rdx"}
    if mn in ("cdq", "cqo", "cwd"):
        return {"rdx"}
    if mn in ("cdqe", "cwde"):
        return {"rax"}
    if mn == "rdtsc":
        return {"rax", "rdx"}
    if mn == "rdtscp":
        return {"rax", "rdx", "rcx"}
    if mn == "cpuid":
        return {"rax", "rbx", "rcx", "rdx"}
    if mn in ("xchg", "xadd"):
        for op in ops:
            add_reg(op)
        return written
    if mn == "cmpxchg":
        for op in ops:
            add_reg(op)
        written.add("rax")
        return written
    if mn == "pop":
        if ops:
            add_reg(ops[0])
        return written
    if mn in ("mov", "movabs", "movzx", "movsx", "movsxd", "lea", "add",
              "sub", "adc", "sbb", "and", "or", "xor", "inc", "dec", "neg",
              "not", "shl", "shr", "sar", "sal", "rol", "ror", "bswap"):
        if ops:
            add_reg(ops[0])
        return written
    if mn.startswith("set") or mn.startswith("cmov"):
        if ops:
            add_reg(ops[0])
        return written
    return set(CALLER_CLOBBER)


def instruction_definite_written_gprs(ins: Insn):
    """Canonical GPR64 registers an instruction definitely writes on all paths.

    Conditional writes (cmov, cmpxchg destination) and calls (whose callee may
    preserve caller-saved registers) are excluded; unknown instructions are
    treated as writing nothing definitely.
    """
    mn, _ = ins.base_mnemonic()
    ops = split_operands(ins.operands_after_prefix().strip())
    written = set()

    def add_reg(op):
        r = gpr64_name(op)
        if r is not None:
            written.add(r)

    if mn in ("ret", "retf", "iret", "iretd", "iretq", "ud2", "hlt", "int3",
              "nop", "prefetch", "prefetchw", "pause", "mfence", "lfence",
              "sfence", "cmp", "test", "bt", "jmp", "push", "leave", "enter",
              "call"):
        return written
    if mn in CONDITIONAL_JUMPS:
        return written
    if mn in IMPLICIT_WRITE_CLOBBERS:
        return set(IMPLICIT_WRITE_CLOBBERS[mn])
    if mn in ("mul", "imul"):
        if len(ops) == 1:
            return {"rax", "rdx"}
        if ops:
            add_reg(ops[0])
        return written
    if mn in ("div", "idiv"):
        return {"rax", "rdx"}
    if mn in ("cdq", "cqo", "cwd"):
        return {"rdx"}
    if mn in ("cdqe", "cwde"):
        return {"rax"}
    if mn == "rdtsc":
        return {"rax", "rdx"}
    if mn == "rdtscp":
        return {"rax", "rdx", "rcx"}
    if mn == "cpuid":
        return {"rax", "rbx", "rcx", "rdx"}
    if mn in ("xchg", "xadd"):
        for op in ops:
            add_reg(op)
        return written
    if mn == "cmpxchg":
        # rax is always written; the destination is conditional.
        return {"rax"}
    if mn == "pop":
        if ops:
            add_reg(ops[0])
        return written
    if mn in ("mov", "movabs", "movzx", "movsx", "movsxd", "lea", "add",
              "sub", "adc", "sbb", "and", "or", "xor", "inc", "dec", "neg",
              "not", "shl", "shr", "sar", "sal", "rol", "ror", "bswap"):
        if ops:
            add_reg(ops[0])
        return written
    if mn.startswith("set"):
        if ops:
            add_reg(ops[0])
        return written
    return written


def instruction_use_def(ins: Insn):
    """Conservative (use, definite-def) GPR64 sets for liveness analysis."""
    mn, _ = ins.base_mnemonic()
    ops = split_operands(ins.operands_after_prefix().strip())
    use = set()
    defs = set()

    def add_use_reg(op):
        r = gpr64_name(op)
        if r is not None:
            use.add(r)

    def add_use_mem(op):
        mr = parse_mem_operand(op)
        if mr is None:
            return
        if mr.base:
            r = gpr64_name(mr.base)
            if r is not None:
                use.add(r)
        if mr.complex:
            for tok in re.findall(r"[a-z][a-z0-9]*", mr.inner):
                r = gpr64_name(tok)
                if r is not None:
                    use.add(r)

    if mn in ("ret", "retf"):
        # Return values in rax/rdx are live across the final call so callee
        # return provenance is propagated through wrapper functions.
        use.update(("rax", "rdx"))
        return use, defs
    if mn in ("iret", "iretd", "iretq", "ud2", "hlt", "int3",
              "nop", "prefetch", "prefetchw", "pause", "mfence", "lfence",
              "sfence"):
        return use, defs
    if mn in CONDITIONAL_JUMPS or mn == "jmp":
        if mn in ("loop", "loope", "loopne", "loopz", "loopnz",
                  "jrcxz", "jecxz", "jcxz"):
            use.add("rcx")
        if ops:
            add_use_reg(ops[0])
            add_use_mem(ops[0])
        return use, defs
    if mn == "call":
        if ops:
            add_use_reg(ops[0])
            add_use_mem(ops[0])
        for r in ("rdi", "rsi", "rdx", "rcx", "r8", "r9", "rax"):
            use.add(r)
        return use, defs
    if mn == "push":
        if ops:
            add_use_reg(ops[0])
            add_use_mem(ops[0])
        return use, defs
    if mn == "pop":
        if ops:
            r = gpr64_name(ops[0])
            if r is not None:
                defs.add(r)
            add_use_mem(ops[0])
        return use, defs
    if mn == "leave":
        use.add("rbp")
        defs.update(("rsp", "rbp"))
        return use, defs
    if mn == "enter":
        use.add("rsp")
        defs.update(("rsp", "rbp"))
        return use, defs
    if mn in ("cmp", "test", "bt"):
        for op in ops:
            add_use_reg(op)
            add_use_mem(op)
        return use, defs
    if mn in ("xchg", "xadd"):
        for op in ops:
            add_use_reg(op)
            add_use_mem(op)
            r = gpr64_name(op)
            if r is not None:
                defs.add(r)
        return use, defs
    if mn == "cmpxchg":
        use.add("rax")
        for op in ops:
            add_use_reg(op)
            add_use_mem(op)
        defs.add("rax")
        return use, defs
    if mn in IMPLICIT_WRITE_CLOBBERS:
        for r in IMPLICIT_WRITE_CLOBBERS[mn]:
            use.add(r)
            defs.add(r)
        for op in ops:
            add_use_reg(op)
            add_use_mem(op)
        return use, defs
    if mn in ("mul", "imul"):
        if len(ops) == 1:
            use.add("rax")
            defs.update(("rax", "rdx"))
            add_use_reg(ops[0])
            add_use_mem(ops[0])
        else:
            if ops:
                add_use_reg(ops[0])
                add_use_mem(ops[0])
                r = gpr64_name(ops[0])
                if r is not None:
                    defs.add(r)
            if len(ops) >= 2:
                add_use_reg(ops[1])
                add_use_mem(ops[1])
        return use, defs
    if mn in ("div", "idiv"):
        use.update(("rax", "rdx"))
        defs.update(("rax", "rdx"))
        for op in ops:
            add_use_reg(op)
            add_use_mem(op)
        return use, defs
    if mn in ("cdq", "cqo", "cwd"):
        use.add("rax")
        defs.add("rdx")
        return use, defs
    if mn in ("cdqe", "cwde"):
        use.add("rax")
        defs.add("rax")
        return use, defs
    if mn == "rdtsc":
        defs.update(("rax", "rdx"))
        return use, defs
    if mn == "rdtscp":
        defs.update(("rax", "rdx", "rcx"))
        return use, defs
    if mn == "cpuid":
        use.update(("rax", "rcx"))
        defs.update(("rax", "rbx", "rcx", "rdx"))
        return use, defs
    if mn in ("mov", "movabs", "movzx", "movsx", "movsxd", "lea"):
        if len(ops) >= 2:
            add_use_reg(ops[1])
            add_use_mem(ops[1])
        if ops:
            r = gpr64_name(ops[0])
            if r is not None:
                defs.add(r)
            add_use_mem(ops[0])
        return use, defs
    if mn in ("add", "sub", "adc", "sbb", "and", "or", "xor", "inc", "dec",
              "neg", "not", "shl", "shr", "sar", "sal", "rol", "ror", "bswap"):
        if ops:
            add_use_reg(ops[0])
            add_use_mem(ops[0])
            r = gpr64_name(ops[0])
            if r is not None:
                defs.add(r)
        if len(ops) >= 2:
            add_use_reg(ops[1])
            add_use_mem(ops[1])
        return use, defs
    if mn.startswith("set"):
        if ops:
            r = gpr64_name(ops[0])
            if r is not None:
                defs.add(r)
            add_use_mem(ops[0])
        return use, defs
    if mn.startswith("cmov"):
        if ops:
            add_use_reg(ops[0])
            add_use_mem(ops[0])
        if len(ops) >= 2:
            add_use_reg(ops[1])
            add_use_mem(ops[1])
        return use, defs
    use.update(GPR64)
    return use, defs


def analyze_function(start: int, end: int, insns: list[Insn], addr_to_idx: dict,
                     call_resolutions: dict, elf: ElfFile, initial_regs=None,
                     call_effects=None, func_written_regs=None,
                     initial_ptr_slots=None, stack_address_range=None):
    """Analyze one function reachable from its entry.

    Returns dict with local peak, call sites, unknowns, cycle flag, probe details.
    """
    local = []
    k = addr_to_idx.get(start)
    if k is None:
        return {"unknowns": [{"address": start, "reason": "function_start_not_disassembled"}]}
    while k < len(insns) and insns[k].addr < end:
        local.append(insns[k])
        k += 1
    if not local or local[0].addr != start:
        return {"unknowns": [{"address": start, "reason": "function_start_missing"}]}
    local_idx = {ins.addr: i for i, ins in enumerate(local)}
    n = len(local)
    written_regs = set()
    for ins in local:
        written_regs |= instruction_written_gprs(ins)
    probe, skip, probe_details = detect_probe_patterns(local)

    def compute_frame_bottom():
        """Conservative depth of the frame bottom after the prologue."""
        i = 0
        saved = 0
        frame = 0
        if local and local[0].text.lower() == "push rbp":
            saved = 8
            i = 1
            if i < len(local) and local[i].text.lower() == "mov rbp,rsp":
                i += 1
        while i < len(local):
            if local[i].addr in probe:
                frame += probe[local[i].addr]
                i += 5
                continue
            if (i + 1 < len(local)
                    and local[i].text.lower().startswith("mov r11,")
                    and local[i + 1].addr in probe):
                frame += probe[local[i + 1].addr]
                i += 5
                continue
            break
        if i < len(local):
            m = re.fullmatch(r"sub rsp,(0x[0-9a-f]+|\d+)",
                             local[i].text.lower())
            if m:
                frame += int(m.group(1), 0)
        return saved + frame

    frame_bottom = compute_frame_bottom()
    unknowns = {}  # (addr, reason) -> detail
    call_sites = {}  # addr -> {"rsp": max rsp at call, "resolution": ...}
    peak = {
        "depth": 0,
        "detail": {"kind": "function_entry", "address": start,
                   "effect": "allocation"},
    }
    effect_peaks = {
        "allocation": {"depth": 0, "detail": peak["detail"]},
        "memory_reference": {
            "depth": 0,
            "detail": {"kind": "none", "address": start,
                       "effect": "memory_reference"},
        },
    }
    growth = collections.Counter()
    current_dead = [False]

    def mark_unknown(addr, reason, detail=""):
        if current_dead[0]:
            return
        unknowns[(addr, reason)] = detail

    def record_peak(depth, kind, address, extra=None, effect=None):
        if current_dead[0]:
            return
        if effect is None:
            effect = "memory_reference" if kind in (
                "memory_operand", "pop_read") else "allocation"
        if depth > peak["depth"]:
            detail = {"kind": kind, "address": address, "effect": effect}
            if extra:
                detail.update(extra)
            peak["depth"] = depth
            peak["detail"] = detail
        if depth > effect_peaks[effect]["depth"]:
            detail = {"kind": kind, "address": address, "effect": effect}
            if extra:
                detail.update(extra)
            effect_peaks[effect] = {"depth": depth, "detail": detail}

    # Build local CFG successors.
    successors = [[] for _ in range(n)]
    for i, ins in enumerate(local):
        a = ins.addr
        if i in skip:
            if i + 1 < n:
                successors[i] = [i + 1]
            else:
                mark_unknown(a, "stack_probe_pattern_truncated")
            continue
        mn, had_prefix = ins.base_mnemonic()
        ops = ins.operands_after_prefix().strip()
        if mn == "call":
            if i + 1 < n:
                successors[i] = [i + 1]
            else:
                mark_unknown(a, "call_falls_through_function_end")
        elif mn in TERMINAL_MNEMONICS:
            successors[i] = []
        elif mn == "jmp":
            tgt = parse_control_target(ops)
            if tgt is not None and tgt in local_idx:
                successors[i] = [local_idx[tgt]]
            else:
                mark_unknown(a, "control_flow_target_outside_function_or_indirect",
                             f"jmp {ops}")
                successors[i] = []
        elif mn in CONDITIONAL_JUMPS:
            tgt = parse_control_target(ops)
            succ = []
            if i + 1 < n:
                succ.append(i + 1)
            else:
                mark_unknown(a, "branch_falls_through_function_end")
            if tgt is not None and tgt in local_idx:
                succ.append(local_idx[tgt])
            else:
                mark_unknown(a, "conditional_branch_target_unresolved", f"{mn} {ops}")
            successors[i] = sorted(set(succ))
        else:
            if i + 1 < n:
                successors[i] = [i + 1]
            else:
                mark_unknown(a, "falls_through_function_end")

    cycle_nodes = scc_cycle_nodes(n, successors)

    # Must-write register summary: registers definitely written on every path
    # from function entry to a terminal instruction.  Used to distinguish a
    # callee that always overwrites a caller-saved register from one that may
    # preserve the caller's value on some path.
    all_gprs = set(GPR64)
    can_reach_terminal = [False] * n
    rev_work = collections.deque()
    for i in range(n):
        if not successors[i]:
            can_reach_terminal[i] = True
            rev_work.append(i)
    rev_preds = [[] for _ in range(n)]
    for i, succs in enumerate(successors):
        for j in succs:
            rev_preds[j].append(i)
    while rev_work:
        j = rev_work.popleft()
        for p in rev_preds[j]:
            if not can_reach_terminal[p]:
                can_reach_terminal[p] = True
                rev_work.append(p)
    must_in = [set(all_gprs) if can_reach_terminal[i] else set()
               for i in range(n)]
    must_out = [set(all_gprs) if can_reach_terminal[i] else set()
                for i in range(n)]
    for i in range(n):
        if not successors[i]:
            must_out[i] = set()
    must_work = collections.deque(range(n))
    must_in_work = set(range(n))
    while must_work:
        i = must_work.popleft()
        must_in_work.discard(i)
        if not successors[i]:
            out = set()
        else:
            out = None
            for j in successors[i]:
                sj = must_in[j]
                out = set(sj) if out is None else (out & sj)
            out = out or set()
        w = set() if i in skip else instruction_definite_written_gprs(local[i])
        new_in = w | out
        if out != must_out[i] or new_in != must_in[i]:
            must_out[i] = out
            must_in[i] = new_in
            for p in rev_preds[i]:
                if p not in must_in_work:
                    must_work.append(p)
                    must_in_work.add(p)
    must_written_regs = set(must_in[0]) if n else set()

    # Backward liveness for caller-clobbered registers at call sites.  Only
    # registers live after a call need callee effect propagation.
    use_def = [instruction_use_def(ins) for ins in local]
    predecessors = [[] for _ in range(n)]
    for i, succs in enumerate(successors):
        for j in succs:
            predecessors[j].append(i)
    live_in = [set() for _ in range(n)]
    live_out = [set() for _ in range(n)]
    live_work = collections.deque(range(n))
    live_in_work = set(range(n))
    while live_work:
        i = live_work.popleft()
        live_in_work.discard(i)
        out = set()
        for j in successors[i]:
            out |= live_in[j]
        use, defs = use_def[i]
        new_in = use | (out - defs)
        if out != live_out[i] or new_in != live_in[i]:
            live_out[i] = out
            live_in[i] = new_in
            for p in predecessors[i]:
                if p not in live_in_work:
                    live_work.append(p)
                    live_in_work.add(p)
    call_live_regs = {}
    for i, ins in enumerate(local):
        mn_i, _ = ins.base_mnemonic()
        if mn_i == "call":
            call_live_regs[ins.addr] = live_out[i] & CALLER_CLOBBER

    # Detect straight-line counted loops (compiler copy/fill idiom):
    #   H: ...; lea C,[C-1]; test C,C  (or cmp C,0)
    #   ...; jne H
    # When the counter is an exact constant on entry, summarize the loop by
    # simulating its body that many times (bounded by COUNT_LOOP_LIMIT). This
    # preserves the compiler's fixed trip count instead of letting pointer
    # ranges widen to unbounded depth across a finite copy/fill loop.
    COUNT_LOOP_LIMIT = 64
    counted_loops = {}
    for b in range(1, n):
        ins = local[b]
        mn_b, _ = ins.base_mnemonic()
        if mn_b not in ("jne", "jnz"):
            continue
        tgt = parse_control_target(ins.operands_after_prefix().strip())
        h = local_idx.get(tgt) if tgt is not None else None
        if h is None or h >= b:
            continue
        # The loop body must be straight-line instructions ending at the branch.
        if any(succ != ([idx + 1] if idx + 1 < n else []) for idx, succ in
               ((idx, successors[idx]) for idx in range(h, b))):
            continue
        # Find counter test and decrement immediately before the branch.
        if b - 2 < h:
            continue
        test_ins = local[b - 1]
        mt, _ = test_ins.base_mnemonic()
        to = split_operands(test_ins.operands_after_prefix().strip())
        ctr = None
        if mt == "test" and len(to) >= 2:
            r0, r1 = gpr64_name(to[0]), gpr64_name(to[1])
            if r0 is not None and r0 == r1:
                ctr = r0
        elif mt == "cmp" and len(to) >= 2:
            v = parse_literal(to[1])
            if v == 0:
                ctr = gpr64_name(to[0])
        if ctr is None or ctr in ("rsp", "rbp"):
            continue
        dec_ins = local[b - 2] if b - 2 >= h else None
        if dec_ins is None:
            continue
        md, _ = dec_ins.base_mnemonic()
        do = split_operands(dec_ins.operands_after_prefix().strip())
        ok_dec = False
        if md == "lea" and len(do) >= 2 and gpr64_name(do[0]) == ctr:
            bm = re.search(r"\[([^\]]*)\]", do[1])
            inner = bm.group(1).lower().replace(" ", "") if bm else ""
            mm = re.fullmatch(r"([a-z][a-z0-9]*)([+-])(0x[0-9a-f]+|\d+)",
                              inner)
            if mm and gpr64_name(mm.group(1)) == ctr and mm.group(2) == "-":
                if int(mm.group(3), 0) == 1:
                    ok_dec = True
        elif md in ("sub", "dec") and do and gpr64_name(do[0]) == ctr:
            if md == "dec" or (len(do) >= 2 and parse_literal(do[1]) == 1):
                ok_dec = True
        if not ok_dec:
            continue
        # Reject bodies that otherwise write the counter, touch rsp/rbp, call,
        # or contain any other control transfer/unsupported instruction.
        ok_body = True
        for idx in range(h, b - 2):
            bi = local[idx]
            mbi, pref = bi.base_mnemonic()
            if pref or mbi in ("call", "ret", "jmp", "leave", "enter", "push", "pop") or mbi in CONDITIONAL_JUMPS:
                ok_body = False
                break
            bops = split_operands(bi.operands_after_prefix().strip())
            if bops and gpr64_name(bops[0]) == ctr and mbi not in ("cmp", "test"):
                ok_body = False
                break
            if any(register_name(op) in ("rsp", "esp", "rbp", "ebp") for op in bops):
                ok_body = False
                break
        if ok_body:
            updated_regs = set()
            for idx in range(h, b - 2):
                bi = local[idx]
                mbi, _ = bi.base_mnemonic()
                bops = split_operands(bi.operands_after_prefix().strip())
                if mbi in ("lea", "add", "sub", "inc", "dec", "mov", "movabs") and bops:
                    rg = gpr64_name(bops[0])
                    if rg and rg not in ("rsp", "rbp"):
                        updated_regs.add(rg)
            updated_regs.discard(ctr)
            counted_loops[h] = (b, ctr, updated_regs)

    def check_mem_operands(ins, state, addr_for_peak):
        """Record memory references with stack provenance, never as allocation.

        Direct rsp/rbp operands and tracked stack-pointer aliases contribute to
        memory-reference depth only.  Ambiguous provenance fails closed.
        """
        mn, _ = ins.base_mnemonic()
        if state.dead or mn == "lea":
            return
        for op in split_operands(ins.operands_after_prefix()):
            mr = parse_mem_operand(op)
            if mr is None:
                continue
            if mr.complex:
                ids = set(re.findall(r"[a-z][a-z0-9]*", mr.inner))
                if ids & (STACK_POINTER_REGISTERS | FRAME_POINTER_REGISTERS
                          | {"sp", "bp"}):
                    mark_unknown(ins.addr, "complex_stack_memory_operand", op)
                elif any(r in state.regs for r in ids):
                    mark_unknown(ins.addr, "complex_stack_pointer_memory_operand", op)
                continue
            base = mr.base
            provenance = "direct"
            if base == "rsp":
                base_delta = state.rsp
            elif base == "rbp":
                if state.rbp is None:
                    mark_unknown(ins.addr, "unknown_rbp_memory_reference", op)
                    continue
                base_delta = state.rbp
            elif base in ("esp", "ebp", "sp", "bp", "spl", "bpl"):
                mark_unknown(ins.addr, "low_stack_register_memory_operand", op)
                continue
            elif base in state.regs:
                val = state.regs[base]
                if val == STACK_UNKNOWN:
                    mark_unknown(ins.addr, "unknown_stack_pointer_memory_reference", op)
                    continue
                pb = ptr_bounds(val)
                if pb is None:
                    mark_unknown(ins.addr, "unknown_stack_pointer_memory_reference", op)
                    continue
                base_delta = pb[1]
                provenance = "tracked_alias"
            else:
                continue
            depth = base_delta - mr.disp
            if depth > 0:
                extra = {
                    "instruction": ins.text, "base": mr.base,
                    "displacement": mr.disp, "operand": op,
                    "provenance": provenance,
                }
                if base in state.regs:
                    pb = ptr_bounds(state.regs[base])
                    if pb is not None and pb[0] != pb[1]:
                        extra["pointer_depth_range"] = [pb[0] - mr.disp, pb[1] - mr.disp]
                record_peak(depth, "memory_operand", ins.addr, extra,
                            effect="memory_reference")

    def ptr_depth_bounds(state, base):
        """Return ('stack', lo, hi), ('unknown',) or ('nonstack',) for base."""
        if base == "rsp":
            return ("stack", state.rsp, state.rsp)
        if base == "rbp":
            if state.rbp is None:
                return ("unknown",)
            return ("stack", state.rbp, state.rbp)
        if base in ("esp", "ebp", "sp", "bp", "spl", "bpl"):
            return ("unknown",)
        if base in state.regs:
            val = state.regs[base]
            if val == STACK_UNKNOWN:
                return ("unknown",)
            pb = ptr_bounds(val)
            if pb is None:
                return ("unknown",)
            return ("stack", pb[0], pb[1])
        return ("nonstack",)

    def resolve_mem_access(state, operand):
        mr = parse_mem_operand(operand)
        if mr is None:
            return None
        if mr.complex:
            ids = set(re.findall(r"[a-z][a-z0-9]*", mr.inner))
            if (ids & (STACK_POINTER_REGISTERS | FRAME_POINTER_REGISTERS
                       | {"sp", "bp"})
                    or any(r in state.regs for r in ids)):
                return {"kind": "unknown_stack"}
            return None
        kind_info = ptr_depth_bounds(state, mr.base)
        if kind_info[0] == "nonstack":
            return None
        if kind_info[0] == "unknown":
            return {"kind": "unknown_stack"}
        lo = kind_info[1] - mr.disp
        hi = kind_info[2] - mr.disp
        return {
            "kind": "stack", "lo": lo, "hi": hi,
            "width": mem_access_size(operand), "mr": mr,
        }

    def invalidate_slots(slots, state, access, width=None):
        if access is None:
            return slots
        if access.get("kind") != "stack":
            slots.clear()
            return slots
        w = width or access.get("width") or 1
        touch_lo = access["lo"] - (w - 1)
        touch_hi = access["hi"]
        min_dist = touch_lo
        max_dist = touch_hi
        for k in list(slots):
            if isinstance(k, tuple):
                dist, sw = k
            else:
                dist, sw = k, 8
            if dist >= min_dist and dist <= max_dist + sw - 1:
                del slots[k]
        return slots

    def invalidate_ptr_slots(ptr_slots, state, access, width=None):
        """Invalidate pointer slots without silently dropping provenance.

        Non-stack and unresolved accesses cannot be proven to overwrite a
        tracked stack slot; unresolved accesses already fail closed at the
        access site, so leave pointer provenance intact rather than dropping it.
        """
        if access is None or access.get("kind") != "stack":
            return ptr_slots
        w = width or access.get("width") or 1
        touch_lo = access["lo"] - (w - 1)
        touch_hi = access["hi"]
        for k in list(ptr_slots):
            if isinstance(k, tuple):
                dist, sw = k
            else:
                dist, sw = k, 8
            if dist >= touch_lo and dist <= touch_hi + sw - 1:
                del ptr_slots[k]
        return ptr_slots

    def exact_stack_slot(state, access, width=None):
        if access is None or access.get("kind") != "stack":
            return None
        if access["lo"] != access["hi"]:
            return None
        w = width if width is not None else access.get("width")
        if w not in (1, 2, 4, 8):
            return None
        return (access["lo"], w)

    def scalar_from_operand(state, operand, mn=None, dest_width=None):
        """Scalar interval for a mov-like register/immediate/memory source."""
        imm = parse_literal(operand)
        if imm is not None:
            return iv_const(imm)
        src_reg = gpr64_name(operand)
        if src_reg is not None:
            if src_reg in state.regs:
                return None
            sw = gpr_width(operand)
            sv = state.vals.get(src_reg)
            if sw == 64:
                return sv
            if sw == 32:
                if sv is not None and sv[0] >= 0 and sv[1] <= 0xFFFFFFFF:
                    return sv
                return (0, 0xFFFFFFFF)
            if sw in (8, 16):
                maxv = (1 << sw) - 1
                if sv is not None and sv[0] >= 0 and sv[1] <= maxv:
                    return sv
                return (0, maxv)
            return None
        if "[" in operand:
            access = resolve_mem_access(state, operand)
            width = mem_access_size(operand)
            if width in (1, 2, 4, 8):
                key = exact_stack_slot(state, access, width)
                if key is not None and key in state.slots:
                    return state.slots.get(key)
            if mn in ("mov", "movabs"):
                if width == 4 and dest_width == 32:
                    return (0, 0xFFFFFFFF)
                if width == 8 and dest_width == 64:
                    return None
                if width in (1, 2) and dest_width == 32:
                    return width_unsigned_iv(width * 8)
                return None
        return None

    def extend_source_iv(state, operand, mn, dest_width):
        src_bits = None
        slot_iv = None
        if "[" in operand:
            width = mem_access_size(operand)
            if width is not None:
                src_bits = width * 8
                access = resolve_mem_access(state, operand)
                key = exact_stack_slot(state, access, width)
                if key is not None:
                    slot_iv = state.slots.get(key)
        else:
            src_bits = gpr_width(operand)
        if src_bits is None:
            return None
        if mn == "movzx":
            if dest_width in (32, 64) and src_bits in (8, 16, 32):
                bound = width_unsigned_iv(src_bits)
                if slot_iv is not None:
                    return iv_intersect(slot_iv, bound) or bound
                return bound
            return None
        if mn == "movsx":
            if dest_width == 64 and src_bits in (8, 16, 32):
                bound = width_signed_iv(src_bits)
                if slot_iv is not None:
                    return iv_intersect(slot_iv, bound) or bound
                return bound
            if dest_width == 32:
                if slot_iv is not None and slot_iv[0] >= 0 and slot_iv[1] <= 0xFFFFFFFF:
                    return slot_iv
                return (0, 0xFFFFFFFF)
            return None
        if mn == "movsxd":
            if dest_width == 64 and src_bits == 32:
                bound = width_signed_iv(32)
                if slot_iv is not None:
                    return iv_intersect(slot_iv, bound) or bound
                return bound
            return None
        return None

    def slot_overlap(state, access, width, key):
        """Return (overlaps, fully_covers) for a stack access and slot key."""
        if access is None or access.get("kind") != "stack":
            return False, False
        if isinstance(key, tuple):
            dist, sw = key
        else:
            dist, sw = key, 8
        w = width or access.get("width") or 1
        min_dist = access["lo"] - (w - 1)
        max_dist = access["hi"]
        slot_lo = dist - sw + 1
        if max_dist < slot_lo or min_dist > dist:
            return False, False
        exact = (access["lo"] == access["hi"])
        return True, (exact and min_dist <= slot_lo and max_dist >= dist)

    def taint_overlapping_ptr_slots(ptr_slots, old_ptr_slots, state,
                                    access, width, force=False):
        """Fail closed for writes that do not cleanly replace a pointer slot."""
        for pkey in old_ptr_slots:
            overlaps, full = slot_overlap(state, access, width or 1, pkey)
            if overlaps and (force or not full):
                ptr_slots[pkey] = STACK_UNKNOWN

    def operand_pointer(state, operand):
        """Return (found, provenance) for a register or exact stack-slot source."""
        reg = gpr64_name(operand)
        if reg is not None:
            if not is_full64_reg(operand):
                if reg in ("rsp", "rbp") or reg in state.regs:
                    return True, STACK_UNKNOWN
                return False, None
            if reg == "rsp":
                return True, state.rsp
            if reg == "rbp":
                return True, state.rbp if state.rbp is not None else STACK_UNKNOWN
            if reg in state.regs:
                return True, state.regs[reg]
            return False, None
        if "[" in operand:
            access = resolve_mem_access(state, operand)
            width = mem_access_size(operand)
            key = exact_stack_slot(state, access, width)
            if key is not None and key in state.ptr_slots:
                return True, state.ptr_slots.get(key)
            if access is not None and access.get("kind") == "stack":
                for pkey in state.ptr_slots:
                    overlaps, full = slot_overlap(state, access,
                                                  width or 1, pkey)
                    if overlaps and not (full and key == pkey):
                        return True, STACK_UNKNOWN
        return False, None

    def is_above_frame(state, access):
        """True when a stack access targets caller/argument frame memory."""
        if access is None or access.get("kind") != "stack":
            return False
        if state.rbp is not None:
            return access["hi"] < state.rbp
        return access["hi"] <= 0

    def scalar_iv_may_alias_stack(iv, width):
        """True when a scalar result could equal a mapped stack address.

        Only the 32-bit zero-extending write case is refined: an interval that
        is provably outside the mapped stack address range cannot alias a
        stack pointer.  Anything unknown or wider remains conservative.
        """
        if width != 32 or iv is None or stack_address_range is None:
            return True
        lo, hi = iv
        if lo < 0 or hi > 0xFFFFFFFF:
            return True
        smin, smax = stack_address_range
        return not (hi < smin or lo > smax)

    def scalar32_result_iv(mn, dest_op, src_op, old_iv, state):
        """Best-effort bounded scalar interval for a 32-bit overwrite."""
        if mn in ("mov", "movabs") and src_op is not None:
            iv = scalar_from_operand(state, src_op, mn, 32)
            return finalize_dest_iv(iv, 32)
        if mn in ("movzx", "movsx", "movsxd") and src_op is not None:
            iv = extend_source_iv(state, src_op, mn, 32)
            return finalize_dest_iv(iv, 32)
        if mn in ("and", "or") and src_op is not None:
            imm = parse_literal(src_op)
            if imm is not None:
                base_iv = old_iv if old_iv is not None else FULL_IV
                iv = iv_and_mask(base_iv, imm) if mn == "and" else iv_or_mask(base_iv, imm)
                return finalize_dest_iv(iv, 32)
        if mn in ("add", "sub") and src_op is not None:
            imm = parse_literal(src_op)
            if imm is not None:
                base_iv = old_iv if old_iv is not None else FULL_IV
                d = norm_s64(imm)
                delta = -d if mn == "sub" else d
                return finalize_dest_iv(iv_adjust(base_iv, delta), 32)
        if mn in ("inc", "dec"):
            base_iv = old_iv if old_iv is not None else FULL_IV
            return finalize_dest_iv(iv_adjust(base_iv, 1 if mn == "inc" else -1), 32)
        return None

    def apply_memory_write(ins, mn, operands, state):
        """Update stack-slot models for a memory write.

        Returns (scalar_slots, pointer_slots, ptr_escape).  An exactly located
        full-width stack-slot store of a stack-derived pointer is tracked; an
        escaped or partially stored pointer returns ptr_escape=True so the
        caller fails closed.
        """
        slots = dict(state.slots)
        ptr_slots = dict(state.ptr_slots)
        old_ptr_slots = dict(ptr_slots)
        if not operands or "[" not in operands[0] or mn == "lea":
            return slots, ptr_slots, False
        if mn in READ_ONLY_MNEMONICS or mn in (
                "cmp", "test", "lea", "push", "call", "jmp", "nop"):
            return slots, ptr_slots, False
        dest = operands[0]
        source_operand = operands[1] if len(operands) >= 2 else None
        access = resolve_mem_access(state, dest)
        width = mem_access_size(dest)
        # Partial-width register stores cannot carry a full 64-bit stack
        # pointer.  When the destination is an exact slot in the current
        # frame, record a byte-granular pointer taint and scalar bits instead
        # of failing the whole function closed.  Escapes to other frames,
        # unresolved destinations, and overlapping tracked pointer slots keep
        # the conservative spill failure below.
        if mn in ("mov", "movabs") and source_operand is not None:
            src_reg = gpr64_name(source_operand)
            swbits = gpr_width(source_operand) if src_reg is not None else None
            if (src_reg is not None and swbits in (8, 16, 32)
                    and (src_reg in ("rsp", "rbp") or src_reg in state.regs)):
                src_width = swbits // 8
                if width is None:
                    width = src_width
                    if access is not None and access.get("width") is None:
                        access = dict(access, width=width)
                local_exact = (access is not None
                               and access.get("kind") == "stack"
                               and not is_above_frame(state, access)
                               and width in (1, 2, 4, 8))
                key = exact_stack_slot(state, access, width) if local_exact else None
                if key is not None and width == src_width:
                    overlaps_old_ptr = any(
                        slot_overlap(state, access, width, pkey)[0]
                        for pkey in old_ptr_slots)
                    slots = invalidate_slots(slots, state, access, width)
                    ptr_slots = invalidate_ptr_slots(ptr_slots, state, access, width)
                    taint_overlapping_ptr_slots(
                        ptr_slots, old_ptr_slots, state, access, width)
                    if overlaps_old_ptr:
                        # Partial overwrite of tracked pointer provenance:
                        # propagate pointer taint over the old slot as well.
                        taint_overlapping_ptr_slots(
                            ptr_slots, old_ptr_slots, state, access, width)
                    ptr_slots[key] = STACK_UNKNOWN
                    slots[key] = width_unsigned_iv(width * 8)
                    return slots, ptr_slots, False
        if source_operand is not None:
            src_found, pval = operand_pointer(state, source_operand)
            if src_found:
                if mn not in ("mov", "movabs", "xchg", "cmpxchg", "xadd"):
                    # Only a plain move stores the source pointer unchanged.
                    # Any other memory-destination operation with a
                    # stack-pointer source (add/sub/adc/sbb/and/or/xor and
                    # related RMW forms) can combine the old memory value with
                    # a stack-derived pointer; fail closed instead of treating
                    # it as a clean pointer store.  Exchange forms keep their
                    # dedicated fail-closed handling below.
                    if access is not None:
                        slots = invalidate_slots(slots, state, access,
                                                 width or 1)
                        ptr_slots = invalidate_ptr_slots(
                            ptr_slots, state, access, width or 1)
                        taint_overlapping_ptr_slots(
                            ptr_slots, old_ptr_slots, state, access,
                            width or 1, force=True)
                    return slots, ptr_slots, True
                src_reg = gpr64_name(source_operand)
                if src_reg is not None:
                    sw = gpr_width(source_operand)
                    src_width = sw // 8 if sw else None
                else:
                    src_width = mem_access_size(source_operand)
                dwidth = width
                if dwidth is None and src_reg is not None and src_width is not None:
                    dwidth = src_width
                if dwidth is not None and access is not None and access.get("width") is None:
                    access = dict(access, width=dwidth)
                dkey = (exact_stack_slot(state, access, 8)
                        if src_width == 8 and dwidth == 8 else None)
                if pval == STACK_UNKNOWN or ptr_bounds(pval) is None:
                    # Unknown pointed-to extent: drop scalar bounds, track the
                    # unknown pointer in an exact slot, or fail closed.
                    slots.clear()
                    if is_above_frame(state, access):
                        return slots, ptr_slots, True
                    if dkey is not None and src_width == 8 and dwidth == 8:
                        ptr_slots[dkey] = pval
                        taint_overlapping_ptr_slots(
                            ptr_slots, old_ptr_slots, state, access,
                            dwidth, force=True)
                        return slots, ptr_slots, False
                    if access is not None:
                        ptr_slots = invalidate_ptr_slots(
                            ptr_slots, state, access, dwidth or 1)
                        taint_overlapping_ptr_slots(
                            ptr_slots, old_ptr_slots, state, access,
                            dwidth or 1, force=True)
                    return slots, ptr_slots, True
                pb = ptr_bounds(pval)
                point_access = {"kind": "stack", "lo": pb[0], "hi": pb[1],
                                "width": 8}
                if is_above_frame(state, access):
                    # Storing a stack-derived pointer above the current frame
                    # writes a caller/argument frame through an alias; fail closed.
                    slots = invalidate_slots(slots, state, point_access, 8)
                    return slots, ptr_slots, True
                slots = invalidate_slots(slots, state, point_access, 8)
                if access is not None:
                    slots = invalidate_slots(slots, state, access,
                                             dwidth or 1)
                    ptr_slots = invalidate_ptr_slots(ptr_slots, state, access,
                                                     dwidth or 1)
                if dkey is not None and src_width == 8 and dwidth == 8:
                    ptr_slots[dkey] = pval
                    taint_overlapping_ptr_slots(
                        ptr_slots, old_ptr_slots, state, access, dwidth)
                    return slots, ptr_slots, False
                taint_overlapping_ptr_slots(
                    ptr_slots, old_ptr_slots, state, access, dwidth or 1)
                return slots, ptr_slots, True
        if mn in ("mov", "movabs") and source_operand is not None and access is not None:
            src_reg = gpr64_name(source_operand)
            if width is None and src_reg is not None:
                sw = gpr_width(source_operand)
                width = sw // 8 if sw else None
            if access.get("width") is None and width is not None:
                access = dict(access, width=width)
            imm = parse_literal(source_operand)
            iv = None
            if imm is not None:
                iv = iv_const(imm)
            elif src_reg is not None and src_reg not in state.regs:
                sw = gpr_width(source_operand)
                sv = state.vals.get(src_reg)
                if sw == 64:
                    iv = sv
                elif sw == 32:
                    if sv is not None and sv[0] >= 0 and sv[1] <= 0xFFFFFFFF:
                        iv = sv
                    elif sv is not None or width == 4:
                        iv = (0, 0xFFFFFFFF)
                elif sw in (8, 16):
                    maxv = (1 << sw) - 1
                    if sv is not None and sv[0] >= 0 and sv[1] <= maxv:
                        iv = sv
                    else:
                        iv = (0, maxv)
            key = exact_stack_slot(state, access, width)
            slots = invalidate_slots(slots, state, access, width or 1)
            ptr_slots = invalidate_ptr_slots(ptr_slots, state, access,
                                             width or 1)
            # A partial overwrite leaves residual stack-pointer bytes in a
            # tracked pointer slot; fail closed on any later exact reload.
            taint_overlapping_ptr_slots(
                ptr_slots, old_ptr_slots, state, access, width or 1)
            if (key is not None and width in (1, 2, 4, 8)
                    and iv is not None and iv != FULL_IV):
                slots[key] = iv
            return slots, ptr_slots, False
        if access is not None:
            slots = invalidate_slots(slots, state, access, width or 1)
            ptr_slots = invalidate_ptr_slots(ptr_slots, state, access,
                                             width or 1)
            taint_overlapping_ptr_slots(
                ptr_slots, old_ptr_slots, state, access, width or 1,
                force=True)
        return slots, ptr_slots, False

    def lea_provenance(state, inner):
        """Return depth/DepthRange/STACK_UNKNOWN/None for a lea address expr."""
        if inner is None:
            return None
        mm = re.fullmatch(r"([a-z][a-z0-9]*)(?:([+-])(0x[0-9a-f]+|\d+))?",
                          inner)
        if mm:
            base = mm.group(1)
            disp = 0
            if mm.group(2):
                val = int(mm.group(3), 0)
                disp = -val if mm.group(2) == "-" else val
            if base == "rip":
                return None
            if base == "rsp":
                return state.rsp - disp
            if base == "rbp":
                if state.rbp is None:
                    return STACK_UNKNOWN
                return state.rbp - disp
            if base in ("esp", "ebp", "sp", "bp", "spl", "bpl"):
                return STACK_UNKNOWN
            if base in state.regs:
                val = state.regs[base]
                if val == STACK_UNKNOWN:
                    return STACK_UNKNOWN
                pb = ptr_bounds(val)
                if pb is None:
                    return STACK_UNKNOWN
                return make_ptr(pb[0] - disp, pb[1] - disp)
            return None
        ids = set(re.findall(r"[a-z][a-z0-9]*", inner))
        if ids & (STACK_POINTER_REGISTERS | FRAME_POINTER_REGISTERS
                  | {"sp", "bp"}):
            return STACK_UNKNOWN
        if any(r in state.regs for r in ids):
            return STACK_UNKNOWN
        return None

    def source_provenance(state, operand):
        """Provenance of a mov source register; immediate/memory is non-stack."""
        reg = gpr64_name(operand)
        if reg is None:
            return None
        full = is_full64_reg(operand)
        if not full:
            if reg in ("rsp", "rbp") or reg in state.regs:
                return STACK_UNKNOWN
            return None
        if reg == "rsp":
            return state.rsp
        if reg == "rbp":
            return state.rbp if state.rbp is not None else STACK_UNKNOWN
        return state.regs.get(reg)

    def scalar_reg_iv(state, operand):
        """Current scalar interval for a register operand (width-aware)."""
        reg = gpr64_name(operand)
        if reg is None:
            return None
        if reg in state.regs:
            return None
        width = gpr_width(operand)
        iv = state.vals.get(reg)
        if width == 64:
            return iv if iv is not None else FULL_IV
        if width == 32:
            if iv is not None and iv[0] >= 0 and iv[1] <= 0xFFFFFFFF:
                return iv
            return (0, 0xFFFFFFFF)
        if width in (8, 16):
            lo = max(0, iv[0]) if iv is not None else 0
            hi = min((1 << width) - 1, iv[1]) if iv is not None else (1 << width) - 1
            if lo <= hi:
                return (lo, hi)
            return width_unsigned_iv(width)
        return None

    def set_scalar_reg(vals, reg, iv):
        if iv is None or iv == FULL_IV:
            vals.pop(reg, None)
        else:
            vals[reg] = iv

    def update_val_ids(ins, old_state, new_state):
        """Track scalar value identities through copies for branch refinement.

        Unknown scalar registers also receive ids so copies of an unconstrained
        argument/load can be refined together by a dominating comparison. Only
        within straight-line regions; joins drop ids conservatively.
        """
        ids = dict(old_state.val_ids)
        for h in list(ids):
            if h[0] == "r":
                reg = h[1]
                if reg in new_state.regs:
                    del ids[h]
                elif old_state.vals.get(reg) != new_state.vals.get(reg):
                    del ids[h]
            else:
                if (h[1] not in new_state.slots
                        or old_state.slots.get(h[1]) != new_state.slots.get(h[1])):
                    del ids[h]
        mn, _ = ins.base_mnemonic()
        operands = split_operands(ins.operands_after_prefix().strip())
        # Call clobbers remove scalar identity for caller-clobbered registers.
        if mn == "call":
            for r in CALLER_CLOBBER:
                ids.pop(("r", r), None)
        handled_mov = False
        if mn in ("mov", "movabs") and len(operands) >= 2:
            handled_mov = True
            dest_op, src_op = operands[0], operands[1]
            dreg = gpr64_name(dest_op)
            if dreg and dreg not in ("rsp", "rbp"):
                if dreg in new_state.regs:
                    ids.pop(("r", dreg), None)
                else:
                    src_id = None
                    sreg = gpr64_name(src_op)
                    if sreg is not None and sreg not in old_state.regs:
                        sw = gpr_width(src_op)
                        dw = gpr_width(dest_op)
                        # Propagate identity for same-width register copies.
                        if sw == dw:
                            src_id = old_state.val_ids.get(("r", sreg))
                            if src_id is None:
                                src_id = ("reg", sreg, ins.addr, "src")
                                ids[("r", sreg)] = src_id
                        elif old_state.vals.get(sreg) == new_state.vals.get(dreg):
                            src_id = old_state.val_ids.get(("r", sreg))
                    elif "[" in src_op:
                        access = resolve_mem_access(old_state, src_op)
                        width = mem_access_size(src_op)
                        key = exact_stack_slot(old_state, access, width)
                        if key is not None and width in (1, 2, 4, 8) and old_state.slots.get(key) == new_state.vals.get(dreg):
                            src_id = old_state.val_ids.get(("s", key))
                    if src_id is None:
                        src_id = ("new", ins.addr, "r", dreg)
                    ids[("r", dreg)] = src_id
            if "[" in dest_op:
                access = resolve_mem_access(old_state, dest_op)
                width = mem_access_size(dest_op)
                key = exact_stack_slot(old_state, access, width)
                if key is not None and width in (1, 2, 4, 8) and key in new_state.slots:
                    src_id = None
                    sreg = gpr64_name(src_op)
                    if sreg is not None and sreg not in old_state.regs:
                        if scalar_from_operand(old_state, src_op) == new_state.slots.get(key):
                            src_id = old_state.val_ids.get(("r", sreg))
                    if src_id is None and "[" in src_op:
                        saccess = resolve_mem_access(old_state, src_op)
                        sw = mem_access_size(src_op)
                        skey = exact_stack_slot(old_state, saccess, sw)
                        if (skey is not None and sw == width
                                and old_state.slots.get(skey) == new_state.slots.get(key)):
                            src_id = old_state.val_ids.get(("s", skey))
                    if src_id is None:
                        src_id = ("new", ins.addr, "s", key)
                    ids[("s", key)] = src_id
            if dreg and dreg in new_state.regs:
                ids.pop(("r", dreg), None)
            if "[" in dest_op:
                access = resolve_mem_access(old_state, dest_op)
                width = mem_access_size(dest_op)
                key = exact_stack_slot(old_state, access, width)
                if key is not None and key in new_state.slots and ("s", key) not in ids:
                    ids[("s", key)] = ("new", ins.addr, "s", key)
        elif mn in ("movzx", "movsx", "movsxd"):
            dreg = gpr64_name(operands[0]) if operands else None
            if dreg and dreg not in new_state.regs:
                src_op = operands[1] if len(operands) >= 2 else None
                src_id = None
                if src_op is not None:
                    sreg = gpr64_name(src_op)
                    if sreg is not None and sreg not in old_state.regs:
                        if old_state.vals.get(sreg) == new_state.vals.get(dreg):
                            src_id = old_state.val_ids.get(("r", sreg))
                    elif "[" in src_op:
                        access = resolve_mem_access(old_state, src_op)
                        width = mem_access_size(src_op)
                        key = exact_stack_slot(old_state, access, width)
                        if (key is not None and width in (1, 2, 4, 8)
                                and old_state.slots.get(key) == new_state.vals.get(dreg)):
                            src_id = old_state.val_ids.get(("s", key))
                ids[("r", dreg)] = src_id if src_id is not None else ("new", ins.addr, "r", dreg)
        elif mn not in READ_ONLY_MNEMONICS and mn not in ("cmp", "test", "lea",
                                                         "push", "call", "jmp",
                                                         "ret", "nop"):
            dreg = gpr64_name(operands[0]) if operands else None
            if dreg and dreg not in ("rsp", "rbp") and dreg not in new_state.regs:
                keep_id = None
                src_op = operands[1] if len(operands) >= 2 else None
                if mn == "and" and src_op is not None:
                    old_iv = old_state.vals.get(dreg)
                    new_iv = new_state.vals.get(dreg)
                    mask = parse_literal(src_op)
                    if (old_iv is not None and old_iv == new_iv
                            and old_iv[0] >= 0
                            and mask is not None):
                        bits = old_iv[1].bit_length()
                        full = (1 << bits) - 1 if bits else 0
                        if (mask & full) == full:
                            keep_id = old_state.val_ids.get(("r", dreg))
                elif mn == "xor" and src_op is not None and parse_literal(src_op) == 0:
                    keep_id = old_state.val_ids.get(("r", dreg))
                elif mn in ("add", "sub") and src_op is not None and parse_literal(src_op) == 0:
                    keep_id = old_state.val_ids.get(("r", dreg))
                ids[("r", dreg)] = keep_id if keep_id is not None else ("new", ins.addr, "r", dreg)
        # lea into a non-pointer scalar destination gets a fresh identity.
        if mn == "lea" and operands:
            dreg = gpr64_name(operands[0])
            if dreg and dreg not in ("rsp", "rbp") and dreg not in new_state.regs:
                if dreg in new_state.vals or old_state.vals.get(dreg) != new_state.vals.get(dreg):
                    ids[("r", dreg)] = ("new", ins.addr, "r", dreg)
        # Ensure every stack slot with a scalar value has a value id.
        for k in new_state.slots:
            if ("s", k) not in ids:
                ids[("s", k)] = ("new", ins.addr, "s", k)
        # Keep register ids even while their scalar interval is unknown; drop
        # ids for registers now known to carry stack-pointer provenance.
        ids = {h: i for h, i in ids.items()
               if ((h[0] == "r" and h[1] not in new_state.regs)
                   or (h[0] == "s" and h[1] in new_state.slots))}
        # Record materialized boolean constant assignments (0/1) together with
        # the current path's comparison facts. A later test/branch that makes
        # the boolean singleton can then refine the compared variables.
        if new_state.facts and operands and mn not in READ_ONLY_MNEMONICS:
            written = []
            dest_op = operands[0]
            if "[" in dest_op and mn not in ("cmp", "test", "jmp", "call",
                                             "push", "pop", "ret"):
                access = resolve_mem_access(old_state, dest_op)
                width = mem_access_size(dest_op)
                key = exact_stack_slot(old_state, access, width)
                if key is not None:
                    written.append(("s", key))
            recorded = False
            current_ids = set(ids.values()) if written else set()
            for h in written:
                if h not in ids:
                    continue
                if h[0] == "r":
                    iv = new_state.vals.get(h[1])
                else:
                    iv = new_state.slots.get(h[1])
                if iv is not None and iv[0] == iv[1] and iv[0] in (0, 1):
                    fid = ids[h]
                    new_state.conds[(fid, iv[0])] = {
                        sid: v for sid, v in new_state.facts.items()
                        if sid in current_ids and v != FULL_IV}
                    recorded = True
            if recorded:
                new_state.facts = {}
        elif len(new_state.facts) > 8:
            new_state.facts = dict(list(new_state.facts.items())[-8:])
        return ids

    def ptr_shift(val, delta_depth):
        if val == STACK_UNKNOWN:
            return STACK_UNKNOWN
        pb = ptr_bounds(val)
        if pb is None:
            return STACK_UNKNOWN
        lo = DEPTH_MIN if pb[0] <= DEPTH_MIN else max(DEPTH_MIN, pb[0] + delta_depth)
        hi = pb[1] + delta_depth
        return make_ptr(lo, hi)

    def ptr_add_scalar(val, iv, subtract=False):
        if val == STACK_UNKNOWN or iv is None or iv == FULL_IV:
            return STACK_UNKNOWN
        pb = ptr_bounds(val)
        if pb is None:
            return STACK_UNKNOWN
        if not subtract:
            # address += offset -> depth -= offset
            lo = DEPTH_MIN if pb[0] <= DEPTH_MIN else max(DEPTH_MIN, pb[0] - iv[1])
            return make_ptr(lo, pb[1] - iv[0])
        lo = DEPTH_MIN if pb[0] <= DEPTH_MIN else max(DEPTH_MIN, pb[0] + iv[0])
        return make_ptr(lo, pb[1] + iv[1])

    def simulate(i, state: State) -> State:
        ins = local[i]
        a = ins.addr
        if i in skip:
            return clone_state(state, cmp=None)
        mn, had_prefix = ins.base_mnemonic()
        ops = ins.operands_after_prefix().strip()
        operands = split_operands(ops)
        if "(bad)" in ins.text or "<unknown>" in ins.text:
            mark_unknown(a, "bad_disassembly_instruction", ins.text)
            return clone_state(state, cmp=None)
        if had_prefix and (mn in ("sub", "add", "mov", "and", "pop", "push", "leave", "enter")
                           or (operands and any(register_name(op) in STACK_POINTER_REGISTERS | FRAME_POINTER_REGISTERS
                                                or gpr64_name(op) in state.regs for op in operands))):
            # Prefixes on stack-affecting instructions can change widths/semantics.
            if not (had_prefix and ins.text.lower().startswith(("lock ", "rep ")) and mn not in ("sub", "add", "mov", "and", "pop", "push", "leave", "enter")):
                mark_unknown(a, "prefixed_stack_instruction_unsupported", ins.text)
                return clone_state(state, cmp=None)
        if a in probe:
            new_rsp = state.rsp + probe[a]
            record_peak(new_rsp, "stack_probe_loop_total", a,
                        {"instruction": ins.text, "total_bytes": probe[a]})
            return clone_state(state, rsp=new_rsp, slots=dict(state.slots), cmp=None)
        check_mem_operands(ins, state, a)
        if any(re.search(r"\b(?:xmm|ymm|zmm|mm)\d+\b", op.lower())
               for op in operands):
            simd_stack = False
            for op in operands:
                reg = gpr64_name(op)
                if reg in ("rsp", "rbp") or (reg is not None and reg in state.regs):
                    simd_stack = True
                if "[" in op:
                    acc = resolve_mem_access(state, op)
                    if acc is not None:
                        simd_stack = True
            if simd_stack:
                mark_unknown(a, "simd_stack_operation_unsupported", ins.text)
                return clone_state(state, cmp=None)
        new_slots, new_ptr_slots, ptr_escape = apply_memory_write(
            ins, mn, operands, state)
        if ptr_escape:
            mark_unknown(a, "unknown_stack_pointer_spilled_to_memory", ins.text)
        if mn == "push":
            new_rsp = state.rsp + 8
            push_access = {"kind": "stack", "lo": new_rsp, "hi": new_rsp,
                           "width": 8}
            new_slots = invalidate_slots(new_slots, state, push_access, 8)
            old_ptr_slots = dict(state.ptr_slots)
            new_ptr_slots = invalidate_ptr_slots(new_ptr_slots, state,
                                                 push_access, 8)
            taint_overlapping_ptr_slots(
                new_ptr_slots, old_ptr_slots, state, push_access, 8)
            if operands:
                src_op = operands[0]
                src_reg = gpr64_name(src_op)
                found, pval = operand_pointer(state, src_op)
                if found:
                    if src_reg is not None:
                        sw = gpr_width(src_op)
                        src_width = sw // 8 if sw else None
                    else:
                        src_width = mem_access_size(src_op)
                    key = exact_stack_slot(state, push_access, 8)
                    if src_width == 8 and key is not None:
                        new_ptr_slots[key] = pval
                    else:
                        mark_unknown(a, "unknown_stack_pointer_pushed_to_memory",
                                     ins.text)
            record_peak(new_rsp, "push", a, {"instruction": ins.text})
            return clone_state(state, rsp=new_rsp, slots=new_slots,
                               ptr_slots=new_ptr_slots, cmp=None)
        if mn == "pop":
            record_peak(state.rsp, "pop_read", a, {"instruction": ins.text})
            dest = operands[0].strip().lower() if operands else ""
            dreg = gpr64_name(operands[0]) if operands else None
            if dest in STACK_POINTER_REGISTERS or dreg == "rsp":
                mark_unknown(a, "pop_stack_pointer", ins.text)
                return clone_state(state, slots=new_slots,
                                   ptr_slots=new_ptr_slots, cmp=None)
            regs = dict(state.regs)
            vals = dict(state.vals)
            pop_access = {"kind": "stack", "lo": state.rsp,
                          "hi": state.rsp, "width": 8}
            pop_key = exact_stack_slot(state, pop_access, 8)
            pop_val = None
            if pop_key is not None and pop_key in state.ptr_slots:
                pop_val = state.ptr_slots.get(pop_key)
            else:
                for pkey in state.ptr_slots:
                    overlaps, _ = slot_overlap(state, pop_access, 8, pkey)
                    if overlaps:
                        pop_val = STACK_UNKNOWN
                        break
            if "[" in dest and pop_val is not None:
                # A pop into a memory destination writes the popped pointer
                # provenance directly into memory (local, caller-frame, or
                # unresolved).  It is not tracked as a clean pointer slot;
                # fail closed as a spilled pointer instead of dropping it.
                mark_unknown(a, "unknown_stack_pointer_spilled_to_memory", ins.text)
                return clone_state(state, rsp=state.rsp - 8,
                                   slots=new_slots, ptr_slots=new_ptr_slots,
                                   cmp=None)
            if dreg:
                if pop_val is not None and dreg != "rbp":
                    if is_full64_reg(operands[0]):
                        regs[dreg] = pop_val
                    else:
                        regs[dreg] = STACK_UNKNOWN
                    vals.pop(dreg, None)
                else:
                    regs.pop(dreg, None)
                    vals.pop(dreg, None)
            new_rbp = None if dreg == "rbp" or dest in FRAME_POINTER_REGISTERS else state.rbp
            return clone_state(state, rsp=state.rsp - 8, rbp=new_rbp,
                               regs=regs, vals=vals, slots=new_slots,
                               ptr_slots=new_ptr_slots, cmp=None)
        if mn == "call":
            record_peak(state.rsp + 8, "call_return_address_push", a, {"instruction": ins.text})
            arg_regs = {ar: state.regs[ar] for ar in
                        ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
                        if ar in state.regs}
            # Every GPR except rsp/rbp may hold a stack-derived pointer that
            # the callee can legitimately read or transform at entry (x86
            # caller-clobbered registers are unspecified to callers, not
            # undefined to callees; callee-saved registers carry caller
            # values until the callee writes them).
            call_site_regs = {r: state.regs[r] for r in GPR64
                              if r not in ("rsp", "rbp") and r in state.regs}
            call_site_ptr_slots = dict(state.ptr_slots)
            res = call_resolutions.get(a, {"targets": [], "resolution": "unknown",
                                           "reason": "call_not_resolved"})
            prev = call_sites.get(a)
            if prev is None or state.rsp >= prev["rsp_delta"]:
                call_sites[a] = {"address": a, "rsp_delta": state.rsp,
                                 "resolution": res, "arg_regs": arg_regs,
                                 "call_site_regs": call_site_regs,
                                 "ptr_slots": call_site_ptr_slots,
                                 "live_regs": call_live_regs.get(
                                     a, set(CALLER_CLOBBER))}
            if not res.get("targets"):
                mark_unknown(a, res.get("reason", "unresolved_call_target"),
                             res.get("detail", ""))
            regs = dict(state.regs)
            vals = dict(state.vals)
            effects = call_effects.get(a) if call_effects else None
            targets = res.get("targets", [])
            preserve_regs = set()
            if (func_written_regs is not None and targets
                    and all(t in func_written_regs for t in targets)):
                for r in CALLER_CLOBBER:
                    if all(r not in func_written_regs[t] for t in targets):
                        preserve_regs.add(r)
            for r in CALLER_CLOBBER:
                eff = effects.get(r) if effects is not None else None
                if eff is not None:
                    val = eff.get("value", None)
                    if val is None:
                        regs.pop(r, None)
                    else:
                        regs[r] = val
                elif r in preserve_regs:
                    pass
                else:
                    regs.pop(r, None)
                vals.pop(r, None)
            # A callee can only address caller locals through stack-derived
            # pointer arguments. Invalidate slots at those pointed-to targets;
            # unrelated scalar slots stay tracked across the call.
            call_access = {"kind": "stack", "lo": state.rsp + 8,
                           "hi": state.rsp + 8, "width": 8}
            slots = invalidate_slots(dict(new_slots), state, call_access, 8)
            old_ptr_slots = dict(state.ptr_slots)
            ptr_slots = invalidate_ptr_slots(dict(new_ptr_slots), state,
                                             call_access, 8)
            taint_overlapping_ptr_slots(
                ptr_slots, old_ptr_slots, state, call_access, 8)
            # Any caller stack-pointer value (register or stored slot) reaches
            # the callee as context/argument, so the callee may overwrite a
            # caller scalar slot through it. Clear stale scalar bounds at all
            # such targets; unknown provenance cannot locate a safe subset.
            unknown_arg = False
            for ar in ("rdi", "rsi", "rdx", "rcx", "r8", "r9"):
                pval = state.regs.get(ar)
                if pval is not None and (pval == STACK_UNKNOWN
                                         or ptr_bounds(pval) is None):
                    unknown_arg = True
                    break
            if unknown_arg:
                slots.clear()
            else:
                for pval in (list(state.regs.values())
                             + list(state.ptr_slots.values())):
                    if pval is None or pval == STACK_UNKNOWN:
                        continue
                    pb = ptr_bounds(pval)
                    if pb is None:
                        continue
                    point_access = {"kind": "stack", "lo": pb[0], "hi": pb[1],
                                    "width": 8}
                    slots = invalidate_slots(slots, state, point_access, 8)
            return clone_state(state, regs=regs, vals=vals, slots=slots,
                               ptr_slots=ptr_slots, cmp=None)
        if mn in ("ret", "retf", "iret", "iretd", "iretq", "ud2", "hlt", "int3"):
            return clone_state(state, slots=new_slots,
                               ptr_slots=new_ptr_slots, cmp=None)
        if mn == "leave":
            if state.rbp is None:
                mark_unknown(a, "leave_with_unknown_rbp", ins.text)
                return clone_state(state, slots=new_slots, ptr_slots=new_ptr_slots, cmp=None)
            d1 = state.rbp
            record_peak(d1, "leave_frame_restore", a, {"instruction": ins.text})
            new_rsp = d1 - 8
            return clone_state(state, rsp=new_rsp, rbp=None,
                               slots=new_slots, ptr_slots=new_ptr_slots,
                               cmp=None)
        if mn == "enter":
            mark_unknown(a, "enter_instruction_unsupported", ins.text)
            return clone_state(state, slots=new_slots, ptr_slots=new_ptr_slots, cmp=None)
        if mn in ("xchg", "cmpxchg", "xadd"):
            touched = False
            if mn == "cmpxchg" and "rax" in state.regs:
                touched = True
            old_ptr_slots = dict(state.ptr_slots)
            for op in operands:
                reg = register_name(op)
                if (reg in STACK_POINTER_REGISTERS | FRAME_POINTER_REGISTERS
                        or gpr64_name(op) in state.regs):
                    touched = True
                if "[" in op:
                    access = resolve_mem_access(state, op)
                    if access is not None:
                        if access.get("kind") != "stack":
                            touched = True
                        else:
                            for pkey in old_ptr_slots:
                                overlaps, _ = slot_overlap(
                                    state, access, mem_access_size(op) or 1,
                                    pkey)
                                if overlaps:
                                    touched = True
                                    break
                        new_slots = invalidate_slots(new_slots, state, access)
                        new_ptr_slots = invalidate_ptr_slots(
                            new_ptr_slots, state, access)
                        taint_overlapping_ptr_slots(
                            new_ptr_slots, old_ptr_slots, state, access,
                            mem_access_size(op), force=True)
            if touched:
                mark_unknown(a, "stack_pointer_exchange_unsupported", ins.text)
                return clone_state(state, slots=new_slots, ptr_slots=new_ptr_slots, cmp=None)
        if mn == "lea":
            if not operands:
                mark_unknown(a, "lea_operand_unrecognized", ins.text)
                return clone_state(state, slots=new_slots, ptr_slots=new_ptr_slots, cmp=None)
            dest_op = operands[0]
            dreg = gpr64_name(dest_op)
            if dreg == "rsp":
                if not is_full64_reg(dest_op):
                    mark_unknown(a, "low_stack_pointer_write", ins.text)
                    return clone_state(state, slots=new_slots, ptr_slots=new_ptr_slots, cmp=None)
                mark_unknown(a, "unhandled_rsp_modification", ins.text)
                return clone_state(state, slots=new_slots, ptr_slots=new_ptr_slots, cmp=None)
            if dreg == "rbp":
                if not is_full64_reg(dest_op):
                    return clone_state(state, rbp=None, slots=new_slots,
                                       ptr_slots=new_ptr_slots, cmp=None)
                mark_unknown(a, "lea_into_rbp_unsupported", ins.text)
                return clone_state(state, rbp=None, slots=new_slots,
                                   ptr_slots=new_ptr_slots, cmp=None)
            if dreg:
                regs = dict(state.regs)
                vals = dict(state.vals)
                m = re.search(r"\[([^\]]*)\]", operands[1]) if len(operands) >= 2 else None
                if not m:
                    mark_unknown(a, "lea_operand_unrecognized", ins.text)
                    if dreg in regs:
                        regs[dreg] = STACK_UNKNOWN
                    vals.pop(dreg, None)
                    return clone_state(state, regs=regs, vals=vals, slots=new_slots, ptr_slots=new_ptr_slots, cmp=None)
                inner = m.group(1).strip().lower().replace(" ", "")
                val = lea_provenance(state, inner)
                scalar_iv = None
                if val is None:
                    mm = re.fullmatch(
                        r"([a-z][a-z0-9]*)(?:([+-])(0x[0-9a-f]+|\d+))?",
                        inner)
                    if mm:
                        base = mm.group(1)
                        disp = 0
                        if mm.group(2):
                            dv = int(mm.group(3), 0)
                            disp = -dv if mm.group(2) == "-" else dv
                        bgpr = gpr64_name(base)
                        if (bgpr is not None and bgpr not in state.regs
                                and base not in ("rsp", "rbp", "esp", "ebp",
                                                 "sp", "bp", "spl", "bpl")):
                            biv = state.vals.get(bgpr)
                            if biv is not None:
                                scalar_iv = iv_adjust(biv, disp)
                vals.pop(dreg, None)
                if not is_full64_reg(dest_op):
                    if dreg in regs or val is not None:
                        regs[dreg] = STACK_UNKNOWN
                    else:
                        regs.pop(dreg, None)
                elif val is None:
                    regs.pop(dreg, None)
                    if scalar_iv is not None:
                        set_scalar_reg(vals, dreg,
                                       finalize_dest_iv(scalar_iv, gpr_width(dest_op)))
                else:
                    regs[dreg] = val
                return clone_state(state, regs=regs, vals=vals, slots=new_slots, ptr_slots=new_ptr_slots, cmp=None)
            return clone_state(state, slots=new_slots, ptr_slots=new_ptr_slots, cmp=None)
        if mn in ("cmp", "test"):
            info = None
            if len(operands) >= 2:
                def cmp_role(op):
                    reg = gpr64_name(op)
                    if reg is not None:
                        if reg in state.regs:
                            return None
                        return (reg, scalar_reg_iv(state, op))
                    imm = parse_literal(op)
                    if imm is not None:
                        return (None, iv_const(imm))
                    return None
                if mn == "test":
                    r0 = gpr64_name(operands[0])
                    r1 = gpr64_name(operands[1])
                    if r0 is not None and r0 == r1 and r0 not in state.regs:
                        iv = scalar_reg_iv(state, operands[0])
                        info = CompareInfo(r0, iv, r0, iv, "test")
                else:
                    lr = cmp_role(operands[0])
                    rr = cmp_role(operands[1])
                    if lr is not None and rr is not None:
                        info = CompareInfo(lr[0], lr[1], rr[0], rr[1], "cmp")
            return clone_state(state, slots=new_slots, ptr_slots=new_ptr_slots, cmp=info)
        # Explicit RSP / RBP modifications.
        if operands:
            dest = operands[0].strip().lower()
            dest_reg = register_name(operands[0])
            if dest_reg in STACK_POINTER_REGISTERS:
                if dest_reg != "rsp":
                    mark_unknown(a, "low_stack_pointer_write", ins.text)
                    return clone_state(state, slots=new_slots, ptr_slots=new_ptr_slots, cmp=None)
                if not is_full64_reg(operands[0]):
                    mark_unknown(a, "low_stack_pointer_write", ins.text)
                    return clone_state(state, slots=new_slots, ptr_slots=new_ptr_slots, cmp=None)
                if mn in ("sub", "add") and len(operands) >= 2:
                    imm = parse_literal(operands[1])
                    if imm is None or imm < 0:
                        mark_unknown(a, "dynamic_or_negative_rsp_adjustment", ins.text)
                        return clone_state(state, slots=new_slots, ptr_slots=new_ptr_slots, cmp=None)
                    new_rsp = state.rsp + imm if mn == "sub" else state.rsp - imm
                    record_peak(new_rsp, "rsp_adjustment", a,
                                {"instruction": ins.text, "delta": new_rsp - state.rsp})
                    return clone_state(state, rsp=new_rsp, slots=new_slots, ptr_slots=new_ptr_slots, cmp=None)
                if mn == "and" and len(operands) >= 2:
                    mask = parse_literal(operands[1])
                    if mask is None:
                        mark_unknown(a, "dynamic_rsp_alignment", ins.text)
                        return clone_state(state, slots=new_slots, ptr_slots=new_ptr_slots, cmp=None)
                    mask &= MASK64
                    cleared = (~mask) & MASK64
                    if mask < (1 << 63) or cleared > 0xFFFF:
                        mark_unknown(a, "complex_rsp_alignment_mask", ins.text)
                        return clone_state(state, slots=new_slots, ptr_slots=new_ptr_slots, cmp=None)
                    new_rsp = state.rsp + cleared
                    record_peak(new_rsp, "rsp_alignment_conservative", a,
                                {"instruction": ins.text, "max_loss": cleared})
                    return clone_state(state, rsp=new_rsp, slots=new_slots, ptr_slots=new_ptr_slots, cmp=None)
                if mn == "mov" and len(operands) >= 2:
                    src_reg = register_name(operands[1])
                    if src_reg == "rsp":
                        return clone_state(state, slots=new_slots, ptr_slots=new_ptr_slots, cmp=None)
                    if src_reg == "rbp":
                        if state.rbp is None:
                            mark_unknown(a, "mov_rsp_from_unknown_rbp", ins.text)
                            return clone_state(state, slots=new_slots, ptr_slots=new_ptr_slots, cmp=None)
                        record_peak(state.rbp, "rsp_restore_from_rbp", a, {"instruction": ins.text})
                        return clone_state(state, rsp=state.rbp, slots=new_slots, ptr_slots=new_ptr_slots, cmp=None)
                    src_gpr = gpr64_name(operands[1])
                    if src_gpr and is_full64_reg(operands[1]):
                        src_val = state.regs.get(src_gpr)
                        pb = ptr_bounds(src_val) if src_val is not None else None
                        if pb is not None and pb[0] == pb[1]:
                            record_peak(pb[0], "rsp_restore_from_stack_alias", a,
                                        {"instruction": ins.text, "alias": src_gpr})
                            return clone_state(state, rsp=pb[0], slots=new_slots, ptr_slots=new_ptr_slots, cmp=None)
                        if src_val == STACK_UNKNOWN or src_val is not None:
                            mark_unknown(a, "mov_rsp_from_unknown_stack_pointer", ins.text)
                            return clone_state(state, slots=new_slots, ptr_slots=new_ptr_slots, cmp=None)
                    mark_unknown(a, "mov_rsp_from_non_rbp", ins.text)
                    return clone_state(state, slots=new_slots, ptr_slots=new_ptr_slots, cmp=None)
                mark_unknown(a, "unhandled_rsp_modification", ins.text)
                return clone_state(state, slots=new_slots, ptr_slots=new_ptr_slots, cmp=None)
            if dest_reg in FRAME_POINTER_REGISTERS:
                if dest_reg != "rbp":
                    return clone_state(state, rbp=None, slots=new_slots,
                                       ptr_slots=new_ptr_slots, cmp=None)
                if not is_full64_reg(operands[0]):
                    return clone_state(state, rbp=None, slots=new_slots,
                                       ptr_slots=new_ptr_slots, cmp=None)
                if mn == "mov" and len(operands) >= 2:
                    src_reg = register_name(operands[1])
                    if src_reg == "rsp":
                        new_rbp = state.rsp
                        return clone_state(state, rbp=new_rbp, slots=new_slots,
                                           ptr_slots=new_ptr_slots, cmp=None)
                    if src_reg == "rbp":
                        return clone_state(state, slots=new_slots, ptr_slots=new_ptr_slots, cmp=None)
                    src_gpr = gpr64_name(operands[1])
                    if src_gpr and is_full64_reg(operands[1]):
                        src_val = state.regs.get(src_gpr)
                        pb = ptr_bounds(src_val) if src_val is not None else None
                        if pb is not None and pb[0] == pb[1]:
                            return clone_state(state, rbp=pb[0], slots=new_slots,
                                               ptr_slots=new_ptr_slots, cmp=None)
                        if src_val == STACK_UNKNOWN or src_val is not None:
                            mark_unknown(a, "mov_rbp_from_unknown_stack_pointer", ins.text)
                            return clone_state(state, rbp=None, slots=new_slots,
                                               ptr_slots=new_ptr_slots, cmp=None)
                if mn == "lea":
                    mark_unknown(a, "lea_into_rbp_unsupported", ins.text)
                return clone_state(state, rbp=None, slots=new_slots,
                                   ptr_slots=new_ptr_slots, cmp=None)
        # Implicit result registers of mul/div and sign-extension instructions.
        if mn in IMPLICIT_WRITE_CLOBBERS:
            regs = dict(state.regs)
            vals = dict(state.vals)
            for r in IMPLICIT_WRITE_CLOBBERS[mn]:
                if r in regs:
                    regs[r] = STACK_UNKNOWN
                vals.pop(r, None)
            return clone_state(state, regs=regs, vals=vals, slots=new_slots, ptr_slots=new_ptr_slots, cmp=None)
        # Register-provenance transfer / invalidation and scalar bounds for
        # non-stack registers.
        if operands:
            dest_op = operands[0]
            dreg = gpr64_name(dest_op)
            if (dreg and dreg not in ("rsp", "rbp")
                    and mn not in READ_ONLY_MNEMONICS
                    and mn not in ("push", "pop", "call", "leave", "enter", "lea")):
                width = gpr_width(dest_op)
                regs = dict(state.regs)
                vals = dict(state.vals)
                old_ptr = state.regs.get(dreg)
                old_iv = state.vals.get(dreg)
                src_op = operands[1] if len(operands) >= 2 else None
                if old_ptr is not None and width != 64:
                    if width == 32:
                        riv = scalar32_result_iv(mn, dest_op, src_op, old_iv, state)
                        if riv is not None and not scalar_iv_may_alias_stack(riv, 32):
                            regs.pop(dreg, None)
                            set_scalar_reg(vals, dreg, riv)
                            return clone_state(state, regs=regs, vals=vals,
                                               slots=new_slots,
                                               ptr_slots=new_ptr_slots, cmp=None)
                    regs[dreg] = STACK_UNKNOWN
                    vals.pop(dreg, None)
                    return clone_state(state, regs=regs, vals=vals, slots=new_slots, ptr_slots=new_ptr_slots, cmp=None)
                if mn in ("mov", "movabs"):
                    if src_op is not None:
                        src_found, src_val = operand_pointer(state, src_op)
                    else:
                        src_found, src_val = False, None
                    if src_found:
                        regs[dreg] = src_val if width == 64 else STACK_UNKNOWN
                        vals.pop(dreg, None)
                    else:
                        regs.pop(dreg, None)
                        iv = scalar_from_operand(state, src_op, mn, width) if src_op is not None else None
                        set_scalar_reg(vals, dreg, finalize_dest_iv(iv, width))
                elif mn in ("movzx", "movsx", "movsxd"):
                    src_val = source_provenance(state, src_op) if src_op is not None else None
                    if src_val is None and src_op is not None and "[" in src_op:
                        src_found, _ = operand_pointer(state, src_op)
                        if src_found:
                            src_val = STACK_UNKNOWN
                    if src_val is not None:
                        regs[dreg] = STACK_UNKNOWN
                        vals.pop(dreg, None)
                    else:
                        regs.pop(dreg, None)
                        iv = extend_source_iv(state, src_op, mn, width) if src_op is not None else None
                        set_scalar_reg(vals, dreg, finalize_dest_iv(iv, width))
                elif mn in ("add", "sub"):
                    src_reg = gpr64_name(src_op) if src_op is not None else None
                    same_reg = (src_reg == dreg and is_full64_reg(dest_op)
                                and src_op is not None and is_full64_reg(src_op))
                    if mn == "sub" and same_reg:
                        regs.pop(dreg, None)
                        set_scalar_reg(vals, dreg, (0, 0))
                    elif old_ptr is not None:
                        imm = parse_literal(src_op) if src_op is not None else None
                        if imm is not None:
                            d = norm_s64(imm)
                            delta = d if mn == "sub" else -d
                            regs[dreg] = ptr_shift(old_ptr, delta)
                        elif src_reg is not None and src_reg in state.regs:
                            regs[dreg] = STACK_UNKNOWN
                        else:
                            if src_reg is not None and scalar_reg_iv(state, src_op) is not None:
                                src_iv = scalar_reg_iv(state, src_op)
                            else:
                                src_iv = None
                            regs[dreg] = ptr_add_scalar(old_ptr, src_iv, subtract=(mn == "sub"))
                        vals.pop(dreg, None)
                    else:
                        src_found, src_prov = (
                            operand_pointer(state, src_op)
                            if src_op is not None else (False, None))
                        if src_found:
                            # Scalar destination plus stack-pointer source stays
                            # stack-derived (add can yield the pointer directly;
                            # other combinations are conservatively ambiguous).
                            if (mn == "add" and width == 64
                                    and src_prov is not None
                                    and src_prov != STACK_UNKNOWN):
                                old_scalar = scalar_reg_iv(state, dest_op)
                                res = ptr_add_scalar(src_prov, old_scalar,
                                                     subtract=False)
                                regs[dreg] = (res if res is not None
                                              else STACK_UNKNOWN)
                            else:
                                regs[dreg] = STACK_UNKNOWN
                            vals.pop(dreg, None)
                        else:
                            regs.pop(dreg, None)
                            iv = None
                            imm = parse_literal(src_op) if src_op is not None else None
                            if imm is not None:
                                d = norm_s64(imm)
                                delta = -d if mn == "sub" else d
                                base_iv = old_iv if old_iv is not None else FULL_IV
                                iv = iv_adjust(base_iv, delta)
                            elif src_reg is not None and src_reg not in state.regs:
                                src_iv = scalar_reg_iv(state, src_op)
                                base_iv = old_iv if old_iv is not None else FULL_IV
                                if src_iv is not None and src_iv != FULL_IV:
                                    if mn == "add":
                                        lo = base_iv[0] + src_iv[0]
                                        hi = base_iv[1] + src_iv[1]
                                    else:
                                        lo = base_iv[0] - src_iv[1]
                                        hi = base_iv[1] - src_iv[0]
                                    if lo >= SIGN_MIN and hi <= SIGN_MAX:
                                        iv = (lo, hi)
                            set_scalar_reg(vals, dreg, finalize_dest_iv(iv, width))
                elif mn == "xor" and src_op is not None:
                    src_reg = gpr64_name(src_op)
                    same_reg = (src_reg == dreg and is_full64_reg(dest_op)
                                and is_full64_reg(src_op))
                    if same_reg:
                        regs.pop(dreg, None)
                        set_scalar_reg(vals, dreg, (0, 0))
                    elif old_ptr is not None:
                        regs[dreg] = STACK_UNKNOWN
                        vals.pop(dreg, None)
                    else:
                        src_found, _sp = operand_pointer(state, src_op)
                        if src_found:
                            regs[dreg] = STACK_UNKNOWN
                            vals.pop(dreg, None)
                        else:
                            regs.pop(dreg, None)
                            iv = None
                            imm = parse_literal(src_op)
                            if imm is not None and imm == 0:
                                iv = old_iv
                            elif old_iv == (0, 0):
                                iv = iv_const(imm) if imm is not None else None
                            set_scalar_reg(vals, dreg, finalize_dest_iv(iv, width))
                elif mn in ("and", "or") and src_op is not None:
                    src_reg = gpr64_name(src_op)
                    same_reg = (src_reg == dreg and is_full64_reg(dest_op)
                                and is_full64_reg(src_op))
                    if same_reg:
                        pass
                    elif old_ptr is not None:
                        regs[dreg] = STACK_UNKNOWN
                        vals.pop(dreg, None)
                    else:
                        src_found, _sp = operand_pointer(state, src_op)
                        if src_found:
                            regs[dreg] = STACK_UNKNOWN
                            vals.pop(dreg, None)
                        else:
                            regs.pop(dreg, None)
                            imm = parse_literal(src_op)
                            iv = None
                            if imm is not None:
                                base_iv = old_iv if old_iv is not None else FULL_IV
                                if mn == "and":
                                    iv = iv_and_mask(base_iv, imm)
                                else:
                                    iv = iv_or_mask(base_iv, imm)
                            set_scalar_reg(vals, dreg, finalize_dest_iv(iv, width))
                elif mn in ("inc", "dec"):
                    if old_ptr is not None:
                        regs[dreg] = ptr_shift(old_ptr, -1 if mn == "inc" else 1)
                        vals.pop(dreg, None)
                    else:
                        regs.pop(dreg, None)
                        base_iv = old_iv if old_iv is not None else FULL_IV
                        iv = iv_adjust(base_iv, 1 if mn == "inc" else -1)
                        set_scalar_reg(vals, dreg, finalize_dest_iv(iv, width))
                elif mn in ("shl", "sal", "shr", "sar"):
                    count = parse_literal(src_op) if src_op is not None else None
                    if old_ptr is not None:
                        regs[dreg] = STACK_UNKNOWN
                        vals.pop(dreg, None)
                    else:
                        regs.pop(dreg, None)
                        base_iv = old_iv if old_iv is not None else FULL_IV
                        iv = None
                        if count is not None:
                            if mn in ("shl", "sal"):
                                iv = iv_shl(base_iv, count)
                            elif mn == "shr":
                                iv = iv_shr(base_iv, count)
                            else:
                                iv = iv_sar(base_iv, count)
                        set_scalar_reg(vals, dreg, finalize_dest_iv(iv, width))
                elif mn in ("rol", "ror"):
                    if old_ptr is not None:
                        regs[dreg] = STACK_UNKNOWN
                        vals.pop(dreg, None)
                    else:
                        regs.pop(dreg, None)
                        iv = (0, 0xFFFFFFFF) if width == 32 else None
                        set_scalar_reg(vals, dreg, finalize_dest_iv(iv, width))
                elif mn == "imul":
                    src_found, _sp = (
                        operand_pointer(state, src_op)
                        if src_op is not None else (False, None))
                    if old_ptr is not None or src_found:
                        regs[dreg] = STACK_UNKNOWN
                        vals.pop(dreg, None)
                    else:
                        regs.pop(dreg, None)
                        src_iv = None
                        if src_op is not None:
                            imm = parse_literal(src_op)
                            if imm is not None:
                                src_iv = iv_const(imm)
                            elif gpr64_name(src_op):
                                src_iv = scalar_reg_iv(state, src_op)
                                if src_iv == FULL_IV:
                                    src_iv = None
                        base_iv = old_iv if old_iv is not None else FULL_IV
                        iv = None
                        if src_iv is not None:
                            if src_iv[0] == src_iv[1]:
                                iv = iv_mul_const(base_iv, src_iv[0])
                            elif base_iv[0] == base_iv[1]:
                                iv = iv_mul_const(src_iv, base_iv[0])
                        set_scalar_reg(vals, dreg, finalize_dest_iv(iv, width))
                elif mn in WRITE_DEST_MNEMONICS:
                    src_found, src_val = (
                        operand_pointer(state, src_op)
                        if src_op is not None else (False, None))
                    if not src_found:
                        src_val = None
                    if old_ptr is not None or src_val is not None:
                        regs[dreg] = STACK_UNKNOWN
                        vals.pop(dreg, None)
                    else:
                        regs.pop(dreg, None)
                        vals.pop(dreg, None)
                        if width == 32:
                            set_scalar_reg(vals, dreg, (0, 0xFFFFFFFF))
                else:
                    src_found, _sp = (
                        operand_pointer(state, src_op)
                        if src_op is not None else (False, None))
                    if old_ptr is not None or src_found:
                        regs[dreg] = STACK_UNKNOWN
                        vals.pop(dreg, None)
                    else:
                        regs.pop(dreg, None)
                        vals.pop(dreg, None)
                        if width == 32:
                            set_scalar_reg(vals, dreg, (0, 0xFFFFFFFF))
                return clone_state(state, regs=regs, vals=vals, slots=new_slots, ptr_slots=new_ptr_slots, cmp=None)
        return clone_state(state, slots=new_slots, ptr_slots=new_ptr_slots, cmp=None)

    dead_seen = set()
    def scan_dead_calls(start_idx):
        """Preserve call-site inventory along a proven-infeasible branch."""
        stack = [start_idx]
        while stack:
            idx = stack.pop()
            if idx is None or idx < 0 or idx >= n or idx in dead_seen:
                continue
            dead_seen.add(idx)
            ins = local[idx]
            mn, _ = ins.base_mnemonic()
            if mn == "call":
                res = call_resolutions.get(ins.addr, {"targets": [], "resolution": "unknown",
                                                      "reason": "call_not_resolved"})
                prev = call_sites.get(ins.addr)
                if prev is None or 0 > prev["rsp_delta"]:
                    call_sites[ins.addr] = {"address": ins.addr, "rsp_delta": 0,
                                            "resolution": res, "arg_regs": {}}
            for succ in successors[idx]:
                stack.append(succ)

    start_idx = 0
    exit_regs = {}
    states = {(0, False): State(0, None, regs=dict(initial_regs or {}),
                                ptr_slots=dict(initial_ptr_slots or {}))}
    work = collections.deque([(0, False)])
    in_queue = {(0, False)}
    steps = 0
    max_steps = 500000
    aborted = False
    scalar_growth = collections.Counter()
    while work:
        i, dead_flag = work.popleft()
        key = (i, dead_flag)
        in_queue.discard(key)
        state = states[key]
        current_dead[0] = state.dead
        steps += 1
        if steps > max_steps:
            mark_unknown(local[i].addr, "analysis_step_limit")
            aborted = True
            break
        # Current state itself is a stack depth (rsp); rbp delta isn't an
        # allocation by itself but include rsp.
        if state.rsp > 0:
            record_peak(state.rsp, "rsp_state", local[i].addr)
        if i in counted_loops and not state.dead:
            b_idx, ctr, updated_regs = counted_loops[i]
            stack_alias_used = any(rg in state.regs for rg in updated_regs)
            civ = state.vals.get(ctr) if ctr not in state.regs else None
            if (stack_alias_used and civ is not None and civ[0] == civ[1]
                    and 0 < civ[0] <= COUNT_LOOP_LIMIT):
                trips = civ[0]
                cur = state
                for _ in range(trips):
                    for idx in range(i, b_idx):
                        nxt = simulate(idx, cur)
                        nxt.val_ids = update_val_ids(local[idx], cur, nxt)
                        record_peak(nxt.rsp, "rsp_after_instruction",
                                    local[idx].addr,
                                    {"instruction": local[idx].text})
                        cur = nxt
                        if cur.dead:
                            break
                    if cur.dead:
                        break
                cur = refine_branch_state(cur, local[b_idx], False)
                if cur is None:
                    continue
                cur = clone_state(cur, cmp=None)
                # After the final iteration the jne falls through; also keep
                # any other successor conservatively if present.
                fall_idx = b_idx + 1 if b_idx + 1 < n else None
                if fall_idx is not None:
                    edge_states = [(fall_idx, cur)]
                else:
                    edge_states = []
                # Skip normal instruction processing for this iteration.
                for j, ns in edge_states:
                    jkey = (j, ns.dead)
                    old = states.get(jkey)
                    if old is None:
                        states[jkey] = ns
                        if jkey not in in_queue:
                            work.append(jkey)
                            in_queue.add(jkey)
                    else:
                        merged = join_states(old, ns)
                        if merged.key() != old.key():
                            states[jkey] = merged
                            if jkey not in in_queue:
                                work.append(jkey)
                                in_queue.add(jkey)
                continue
        mn_i, _ = local[i].base_mnemonic()
        if mn_i in TERMINAL_MNEMONICS and not state.dead:
            for r, v in state.regs.items():
                if r in exit_regs:
                    exit_regs[r] = join_ptr(exit_regs[r], v)
                else:
                    exit_regs[r] = v
        edge_states = []
        if mn_i in CONDITIONAL_JUMPS:
            tgt_ops = local[i].operands_after_prefix().strip()
            tgt = parse_control_target(tgt_ops)
            tgt_idx = local_idx.get(tgt) if tgt is not None else None
            fall_idx = i + 1 if i + 1 < n else None
            for j in successors[i]:
                if tgt_idx is None or (j == tgt_idx and j == fall_idx):
                    edge_state = clone_state(state, cmp=None)
                else:
                    taken = (j == tgt_idx)
                    edge_state = refine_branch_state(state, local[i], taken)
                if edge_state is not None:
                    edge_states.append((j, edge_state))
                else:
                    scan_dead_calls(j)
            record_peak(state.rsp, "rsp_after_instruction", local[i].addr,
                        {"instruction": local[i].text})
        else:
            ns = simulate(i, state)
            ns.val_ids = update_val_ids(local[i], state, ns)
            record_peak(ns.rsp, "rsp_after_instruction", local[i].addr,
                        {"instruction": local[i].text})
            edge_states = [(j, ns) for j in successors[i]]
        for j, ns in edge_states:
            jkey = (j, ns.dead)
            old = states.get(jkey)
            if old is None:
                states[jkey] = ns
                if jkey not in in_queue:
                    work.append(jkey)
                    in_queue.add(jkey)
            else:
                merged = join_states(old, ns)
                if merged.key() != old.key():
                    if j in cycle_nodes:
                        rsp_stack_grew = (old.rsp != merged.rsp
                                          or old.rbp != merged.rbp)
                        hi_grew = False
                        lo_changed = []
                        ptr_hi_changed = []
                        ptr_lo_changed = []
                        for k in set(old.regs) | set(merged.regs):
                            ov = old.regs.get(k)
                            mv = merged.regs.get(k)
                            if ov == mv:
                                continue
                            if ov is None:
                                # First finite introduction of a key at a loop
                                # join: not unbounded depth growth by itself.
                                continue
                            if (ov == STACK_UNKNOWN or mv == STACK_UNKNOWN
                                    or mv is None):
                                hi_grew = True
                                continue
                            ob = ptr_bounds(ov)
                            mb = ptr_bounds(mv)
                            if ob is None or mb is None or mb[1] > ob[1]:
                                hi_grew = True
                            else:
                                lo_changed.append(k)
                        for k in set(old.ptr_slots) | set(merged.ptr_slots):
                            ov = old.ptr_slots.get(k)
                            mv = merged.ptr_slots.get(k)
                            if ov == mv:
                                continue
                            if ov is None:
                                # New slot provenance discovered in the loop
                                # body; bound by the finite slot set.
                                ptr_hi_changed.append(k)
                                continue
                            if (ov == STACK_UNKNOWN or mv == STACK_UNKNOWN
                                    or mv is None):
                                ptr_hi_changed.append(k)
                                continue
                            ob = ptr_bounds(ov)
                            mb = ptr_bounds(mv)
                            if ob is None or mb is None or mb[1] > ob[1]:
                                ptr_hi_changed.append(k)
                            else:
                                ptr_lo_changed.append(k)
                        if rsp_stack_grew or hi_grew:
                            growth[j] += 1
                            if growth[j] > 3:
                                mark_unknown(local[j].addr, "stack_state_grows_in_loop",
                                             "unbounded stack change around CFG cycle")
                                aborted = True
                                break
                        else:
                            scalar_growth[j] += 1
                            if scalar_growth[j] > SCALAR_WIDEN_LIMIT:
                                # Widen changing lower pointer bounds to the
                                # stable unbounded-depth sentinel, and drop
                                # changing scalar/slot entries; constant entries
                                # equal on both paths survive.
                                new_regs = dict(merged.regs)
                                for k in lo_changed:
                                    mb = ptr_bounds(merged.regs.get(k))
                                    if mb is not None:
                                        new_regs[k] = make_ptr(DEPTH_MIN, mb[1])
                                new_vals = {k: v for k, v in merged.vals.items()
                                            if old.vals.get(k) == v}
                                new_slots = {k: v for k, v in merged.slots.items()
                                             if old.slots.get(k) == v}
                                vids = {h: i for h, i in merged.val_ids.items()
                                        if ((h[0] == "r" and h[1] not in new_regs)
                                            or (h[0] == "s" and h[1] in new_slots))}
                                conds_w = {k: dict(v) for k, v in merged.conds.items()
                                           if k[0] in set(vids.values())}
                                facts_w = {sid: iv for sid, iv in merged.facts.items()
                                           if sid in set(vids.values())}
                                new_ptr_slots = dict(merged.ptr_slots)
                                for k in ptr_hi_changed:
                                    new_ptr_slots[k] = STACK_UNKNOWN
                                for k in ptr_lo_changed:
                                    mb = ptr_bounds(merged.ptr_slots.get(k))
                                    if mb is None:
                                        new_ptr_slots[k] = STACK_UNKNOWN
                                    else:
                                        new_ptr_slots[k] = make_ptr(
                                            DEPTH_MIN, mb[1])
                                merged = State(merged.rsp, merged.rbp,
                                               new_regs, new_vals,
                                               new_slots, new_ptr_slots,
                                               None, vids,
                                               conds_w, facts_w, merged.dead)
                    states[jkey] = merged
                    if jkey not in in_queue:
                        work.append(jkey)
                        in_queue.add(jkey)
        if aborted:
            break

    unknown_list = [
        {"address": a, "reason": r, **({"detail": d} if d else {})}
        for (a, r), d in sorted(unknowns.items())
    ]
    # Calls sorted by address for deterministic output.
    return {
        "start": start,
        "end": end,
        "instruction_count": n,
        "local_peak_bytes": peak["depth"],
        "local_peak_detail": peak["detail"],
        "local_peak_allocation_bytes": effect_peaks["allocation"]["depth"],
        "local_peak_memory_reference_bytes": effect_peaks["memory_reference"]["depth"],
        "call_sites": call_sites,
        "unknowns": unknown_list,
        "cfg_cycle_nodes": len(cycle_nodes),
        "probe_patterns": probe_details,
        "aborted": aborted,
        "written_regs": written_regs,
        "must_written_regs": must_written_regs,
        "exit_regs": exit_regs,
    }


# ---------------------------------------------------------------------------
# Whole-program analysis
# ---------------------------------------------------------------------------

def format_addr(a):
    return f"{a:#x}" if isinstance(a, int) else a


def analyze_elf(elf_path: Path, layout: dict, objdump: str = "objdump",
                expect_sha256: str | None = None):
    elf = ElfFile(elf_path)
    if expect_sha256 and elf.sha256.lower() != expect_sha256.lower():
        raise AnalysisError(
            f"ELF sha256 mismatch: expected {expect_sha256}, got {elf.sha256}")
    insns, od_version = run_objdump(elf_path, objdump)
    addr_to_idx = {i.addr: k for k, i in enumerate(insns)}
    starts, func_ranges, call_resolutions = discover_functions_and_calls(elf, insns)
    func_written_regs = {}
    for start, end in sorted(func_ranges.items()):
        wr = set()
        k = addr_to_idx.get(start)
        if k is not None:
            while k < len(insns) and insns[k].addr < end:
                wr |= instruction_written_gprs(insns[k])
                k += 1
        func_written_regs[start] = wr
    summaries = {}
    for start, end in sorted(func_ranges.items()):
        summaries[start] = analyze_function(
            start, end, insns, addr_to_idx, call_resolutions, elf,
            func_written_regs=func_written_regs,
            stack_address_range=tuple(layout["stack_mapped"]))
    # Identify prologue vs stub vs entry roles.
    prologue_starts = set()
    for k in range(len(insns) - 1):
        a, b = insns[k], insns[k + 1]
        if a.text.lower() == "push rbp" and b.text.lower() == "mov rbp,rsp":
            prologue_starts.add(a.addr)

    root = elf.e_entry
    if root not in summaries:
        raise AnalysisError(f"entry point {root:#x} not found in discovered functions")

    # Reachability and call graph from root.
    reachable = set()
    call_graph = {}
    unknown_calls_reachable = []

    def walk(f):
        if f in reachable:
            return
        reachable.add(f)
        s = summaries[f]
        edges = []
        for addr in sorted(s["call_sites"]):
            cs = s["call_sites"][addr]
            targets = cs["resolution"].get("targets", [])
            if targets:
                edges.extend(targets)
            else:
                unknown_calls_reachable.append({
                    "function": f, "address": addr,
                    "reason": cs["resolution"].get("reason", "unresolved_call_target"),
                    "detail": cs["resolution"].get("detail", ""),
                })
        call_graph[f] = sorted(set(edges))
        for t in call_graph[f]:
            if t in summaries:
                walk(t)

    walk(root)

    # Detect call-graph cycles among reachable functions.
    WHITE, GRAY, BLACK = 0, 1, 2
    color = {f: WHITE for f in reachable}
    cycle_path = []
    cycle_found = False

    def dfs_cycle(u):
        nonlocal cycle_found, cycle_path
        color[u] = GRAY
        for v in call_graph.get(u, []):
            if v not in reachable:
                continue
            if color[v] == GRAY:
                cycle_found = True
                cycle_path = [u, v]
                return True
            if color[v] == WHITE and dfs_cycle(v):
                return True
        color[u] = BLACK
        return False

    for f in sorted(reachable):
        if color[f] == WHITE:
            if dfs_cycle(f):
                break

    reachable_list = sorted(reachable)
    fn_index = {f: i for i, f in enumerate(reachable_list)}
    call_succ = [
        [fn_index[t] for t in call_graph.get(f, []) if t in fn_index]
        for f in reachable_list
    ]
    cycle_fns = {
        reachable_list[i] for i in scc_cycle_nodes(len(reachable_list), call_succ)
    } if reachable_list else set()

    # Interprocedural context propagation for stack-derived pointer arguments
    # and callee register effects (preserved/returned stack pointers).
    def shift_depth(val, delta):
        if val == STACK_UNKNOWN:
            return STACK_UNKNOWN
        pb = ptr_bounds(val)
        if pb is None:
            return STACK_UNKNOWN
        lo = DEPTH_MIN if pb[0] <= DEPTH_MIN else max(DEPTH_MIN, pb[0] + delta)
        hi = pb[1] + delta
        if lo < SIGN_MIN or hi > SIGN_MAX or lo > hi:
            return STACK_UNKNOWN
        return make_ptr(lo, hi)

    callers_of = {f: [] for f in reachable}
    for f in reachable:
        for addr, cs in summaries[f]["call_sites"].items():
            for t in cs["resolution"].get("targets", []):
                if t in callers_of:
                    callers_of[t].append((f, addr))

    def compute_incoming_for(t):
        args = {}
        ps = {}
        for c, addr in callers_of[t]:
            cs = summaries[c]["call_sites"].get(addr)
            if cs is None:
                continue
            shift = -(cs.get("rsp_delta", 0) + 8)
            for reg, val in cs.get("call_site_regs", {}).items():
                sv = shift_depth(val, shift)
                old = args.get(reg)
                args[reg] = sv if old is None else join_ptr(old, sv)
            for key, val in cs.get("ptr_slots", {}).items():
                if isinstance(key, tuple):
                    dist, sw = key
                    if dist > cs.get("rsp_delta", 0):
                        continue
                    nkey = (dist + shift, sw)
                else:
                    if key > cs.get("rsp_delta", 0):
                        continue
                    nkey = key + shift
                sv = shift_depth(val, shift)
                old = ps.get(nkey)
                ps[nkey] = sv if old is None else join_ptr(old, sv)
        return args, ps

    def compute_call_effects(f, summary):
        effects = {}
        for addr in sorted(summary["call_sites"]):
            cs = summary["call_sites"][addr]
            targets = cs["resolution"].get("targets", [])
            site_regs = cs.get("call_site_regs", {})
            live_regs = cs.get("live_regs", CALLER_CLOBBER)
            eff = {}
            if not targets:
                continue
            for r in CALLER_CLOBBER:
                if r not in live_regs:
                    continue
                unknown = False
                preserve = False
                joined = None
                for t in targets:
                    if t not in summaries or t in cycle_fns:
                        unknown = True
                        continue
                    ts = summaries[t]
                    may_write = r in ts.get("written_regs", set())
                    must_write = r in ts.get("must_written_regs", set())
                    ev = ts.get("exit_regs", {}).get(r)
                    if ev is not None:
                        ev = shift_depth(ev, cs.get("rsp_delta", 0) + 8)
                    if not may_write:
                        preserve = True
                    elif must_write:
                        if ev is not None:
                            joined = join_ptr(joined, ev)
                    else:
                        # Callee may write r on some paths and preserve the
                        # caller's value on others: join both outcomes.
                        preserve = True
                        if ev is not None:
                            joined = join_ptr(joined, ev)
                if unknown:
                    result = STACK_UNKNOWN
                else:
                    result = joined
                    if preserve and r in site_regs:
                        result = join_ptr(result, site_regs[r])
                if result is not None:
                    eff[r] = {"value": result}
            if eff:
                effects[addr] = eff
        return effects

    incoming_args = {f: {} for f in reachable}
    incoming_ptr_slots = {f: {} for f in reachable}
    call_effects = {f: {} for f in reachable}
    for f in sorted(reachable):
        if f in cycle_fns:
            continue
        incoming_args[f], incoming_ptr_slots[f] = compute_incoming_for(f)
        call_effects[f] = compute_call_effects(f, summaries[f])
    work = collections.deque()
    in_work = set()

    def enqueue(f):
        if f in cycle_fns or f not in reachable:
            return
        if f not in in_work:
            work.append(f)
            in_work.add(f)

    for f in sorted(reachable):
        if f in cycle_fns:
            continue
        if incoming_args[f] or incoming_ptr_slots[f] or call_effects[f]:
            enqueue(f)
    reanalysis_count = collections.Counter()
    max_reanalyses = 2
    while work:
        f = work.popleft()
        in_work.discard(f)
        if f in cycle_fns:
            continue
        reanalysis_count[f] += 1
        if reanalysis_count[f] > max_reanalyses:
            if not any(u.get("reason") == "context_propagation_limit"
                       for u in summaries[f]["unknowns"]):
                summaries[f]["unknowns"].append({
                    "address": f, "reason": "context_propagation_limit",
                    "detail": "interprocedural stack-pointer context did not converge",
                })
            continue
        summaries[f] = analyze_function(
            f, func_ranges[f], insns, addr_to_idx, call_resolutions, elf,
            initial_regs=dict(incoming_args[f]),
            call_effects=call_effects[f],
            func_written_regs=func_written_regs,
            initial_ptr_slots=dict(incoming_ptr_slots[f]),
            stack_address_range=tuple(layout["stack_mapped"]))
        for c in sorted({c for c, _addr in callers_of[f]}):
            new_eff = compute_call_effects(c, summaries[c])
            if new_eff != call_effects[c]:
                call_effects[c] = new_eff
                enqueue(c)
        affected_callees = set()
        for addr, cs in summaries[f]["call_sites"].items():
            for t in cs["resolution"].get("targets", []):
                if t in reachable and t not in cycle_fns:
                    affected_callees.add(t)
        for t in sorted(affected_callees):
            new_a, new_ps = compute_incoming_for(t)
            if (new_a != incoming_args[t]
                    or new_ps != incoming_ptr_slots[t]):
                incoming_args[t] = new_a
                incoming_ptr_slots[t] = new_ps
                enqueue(t)

    # Reachable unknowns from per-function CFG and calls.
    reachable_unknowns_raw = list(unknown_calls_reachable)
    unreachable_unknowns = []
    for f, s in sorted(summaries.items()):
        for u in s["unknowns"]:
            entry = {"function": f, **u}
            if f in reachable:
                reachable_unknowns_raw.append(entry)
            else:
                unreachable_unknowns.append(entry)

    def dedupe_unknowns(items):
        """Deduplicate by (function, address, reason).

        One address may intentionally carry more than one independent reason
        (for example an unknown stack-pointer memory reference and a pointer
        spill at the same instruction).  Each distinct reason is preserved as
        its own deterministic entry; unknown counts count these entries, while
        consumers that need an address-level set must deduplicate addresses
        (also reported as unique-address counts below).
        """
        by_key = {}
        order = []
        for item in items:
            key = (item.get("function"), item.get("address"), item.get("reason"))
            if key not in by_key:
                by_key[key] = item
                order.append(key)
            elif not by_key[key].get("detail") and item.get("detail"):
                by_key[key] = item
        return [by_key[k] for k in order]

    reachable_unknowns = dedupe_unknowns(reachable_unknowns_raw)
    unreachable_unknowns = dedupe_unknowns(unreachable_unknowns)
    if cycle_found:
        reachable_unknowns.append({
            "function": cycle_path[0] if cycle_path else root,
            "address": cycle_path[1] if len(cycle_path) > 1 else root,
            "reason": "recursive_call_cycle",
            "detail": "cyclic call graph can make stack depth unbounded",
        })

    # Compute own_peak for reachable functions (DAG if no cycle; skip cycle edges
    # conservatively and mark unknown already).
    memo = {}
    visiting = set()

    def own_peak(f):
        if f in memo:
            return memo[f]
        if f in visiting:
            return 0  # cycle marked unknown; partial lower bound only
        visiting.add(f)
        s = summaries[f]
        best = s["local_peak_bytes"]
        for addr in sorted(s["call_sites"]):
            cs = s["call_sites"][addr]
            for t in cs["resolution"].get("targets", []):
                if t not in summaries or t in visiting:
                    continue
                val = cs["rsp_delta"] + 8 + own_peak(t)
                if val > best:
                    best = val
        visiting.remove(f)
        memo[f] = best
        return best

    max_depth = own_peak(root)

    def category_peak(f, field):
        """Whole-program maximum for allocation vs memory-reference depth."""
        memo_cat = {}
        visiting_cat = set()

        def walk_cat(g):
            if g in memo_cat:
                return memo_cat[g]
            if g in visiting_cat:
                return 0
            visiting_cat.add(g)
            s = summaries[g]
            best = s[field]
            for addr in sorted(s["call_sites"]):
                cs = s["call_sites"][addr]
                for t in cs["resolution"].get("targets", []):
                    if t not in summaries or t in visiting_cat:
                        continue
                    val = cs["rsp_delta"] + 8 + walk_cat(t)
                    if val > best:
                        best = val
            visiting_cat.remove(g)
            memo_cat[g] = best
            return best

        return walk_cat(f)

    max_allocation_depth = category_peak(root, "local_peak_allocation_bytes")
    max_memory_reference_depth = category_peak(root, "local_peak_memory_reference_bytes")

    # Deterministic max path reconstruction.
    def choose_local(f):
        """Return ('local', detail) or ('call', cs, target) with maximum relative peak."""
        s = summaries[f]
        best = s["local_peak_bytes"]
        choice = ("local", None)
        for addr in sorted(s["call_sites"]):
            cs = s["call_sites"][addr]
            for t in cs["resolution"].get("targets", []):
                if t not in summaries:
                    continue
                val = cs["rsp_delta"] + 8 + own_peak(t)
                if val > best:
                    best = val
                    choice = ("call", cs, t)
        return choice

    stack_path = []
    cumulative = 0
    f = root
    seen = set()
    while f is not None:
        if f in seen:
            stack_path.append({
                "function": f,
                "entry_depth_bytes": cumulative,
                "termination": "recursive_call_cycle_target",
                "total_depth_bytes": cumulative,
                "call_depth": len([p for p in stack_path if "call_site" in p]),
                "cycle_note": "partial lower bound only; recursive cycle marked unknown",
            })
            break
        seen.add(f)
        s = summaries[f]
        choice = choose_local(f)
        node = {
            "function": f,
            "entry_depth_bytes": cumulative,
            "local_peak_bytes": s["local_peak_bytes"],
            "local_peak_detail": s["local_peak_detail"],
            "call_depth": len([p for p in stack_path if "call_site" in p]),
        }
        if choice[0] == "local":
            node["termination"] = "local_peak"
            node["total_depth_bytes"] = cumulative + s["local_peak_bytes"]
            stack_path.append(node)
            f = None
        else:
            _, cs, target = choice
            node["call_site"] = cs["address"]
            node["call_rsp_delta_bytes"] = cs["rsp_delta"]
            node["callee_return_address_bytes"] = 8
            node["callee"] = target
            node["resolution"] = cs["resolution"].get("resolution")
            if cs["resolution"].get("got_addr") is not None:
                node["got_addr"] = cs["resolution"]["got_addr"]
            stack_path.append(node)
            cumulative += cs["rsp_delta"] + 8
            f = target

    call_depth_on_path = sum(1 for n in stack_path if "call_site" in n)
    # Longest call depth and frame-sub accounting along the max path.
    # Identify prologue frame (push rbp + initial probe/sub allocations) per
    # function, excluding call-argument dynamic sub/add adjustments.
    def prologue_frame(start):
        s = summaries[start]
        local = []
        k = addr_to_idx.get(start)
        while k is not None and k < len(insns) and insns[k].addr < s["end"]:
            local.append(insns[k])
            k += 1
        probe, skip, _ = detect_probe_patterns(local)
        frame = 0
        saved_rbp = 0
        i = 0
        if local and local[0].text.lower() == "push rbp":
            saved_rbp = 8
            i = 1
            if i < len(local) and local[i].text.lower() == "mov rbp,rsp":
                i += 1
        # initial probe loop (mov r11, IMM; sub rsp, PAGE; ... jne)
        while i < len(local):
            if local[i].addr in probe:
                frame += probe[local[i].addr]
                i += 5
                continue
            if (i + 1 < len(local) and local[i].text.lower().startswith("mov r11,")
                    and local[i + 1].addr in probe):
                frame += probe[local[i + 1].addr]
                i += 5
                continue
            break
        # Initial compiler frame allocation is a single sub rsp, immediate
        # (after an optional stack-probe loop).  Later sub rsp/add rsp pairs
        # are call-argument dynamic stack areas.
        if i < len(local):
            m = re.fullmatch(r"sub rsp,(0x[0-9a-f]+|\d+)", local[i].text.lower())
            if m:
                frame += int(m.group(1), 0)
                i += 1
        return saved_rbp, frame

    frame_info = {}
    for f in sorted(summaries):
        saved, frame = prologue_frame(f)
        frame_info[f] = {"saved_rbp_bytes": saved, "frame_sub_rsp_bytes": frame}

    # Enrich path with frame accounting and totals.
    frame_sum = 0
    saved_rbp_sum = 0
    dynamic_extra_sum = 0
    call_returns = 0
    for idx, node in enumerate(stack_path):
        f = node["function"]
        fi = frame_info[f]
        if node.get("termination") == "recursive_call_cycle_target":
            node["saved_rbp_bytes"] = 0
            node["frame_sub_rsp_bytes"] = 0
            continue
        node["saved_rbp_bytes"] = fi["saved_rbp_bytes"]
        node["frame_sub_rsp_bytes"] = fi["frame_sub_rsp_bytes"]
        frame_sum += fi["frame_sub_rsp_bytes"]
        saved_rbp_sum += fi["saved_rbp_bytes"]
        if "call_site" in node:
            prologue_base = fi["saved_rbp_bytes"] + fi["frame_sub_rsp_bytes"]
            dyn = node["call_rsp_delta_bytes"] - prologue_base
            node["dynamic_stack_bytes"] = dyn
            dynamic_extra_sum += dyn
            call_returns += 8
    final_depth = stack_path[-1]["total_depth_bytes"] if stack_path else max_depth
    accounting = {
        "path_frame_sub_rsp_sum_bytes": frame_sum,
        "path_saved_rbp_sum_bytes": saved_rbp_sum,
        "path_dynamic_call_area_sum_bytes": dynamic_extra_sum,
        "path_call_return_addresses_bytes": call_returns,
        "path_local_final_extra_bytes": final_depth - (frame_sum + saved_rbp_sum + dynamic_extra_sum + call_returns),
        "path_total_depth_bytes": final_depth,
        "max_stack_path_call_depth_edges": call_depth_on_path,
    }

    # Guard address literal references (informational; explicit guard probes
    # are expected in guard-safety fixtures and do not change stack analysis).
    guard_literals = []
    for ins in insns:
        if not any(s <= ins.addr < e for s, e in func_ranges.items()):
            continue
        for hm in re.finditer(r"0x[0-9a-fA-F]+", ins.text):
            try:
                v = int(hm.group(0), 16)
            except ValueError:
                continue
            for ga, gb in layout["guard_ranges"]:
                if ga <= v < gb:
                    guard_literals.append({
                        "address": ins.addr, "instruction": ins.text,
                        "value": v, "guard_range": [ga, gb],
                    })
                    break

    # Status determination.
    known_overflow = max_depth > layout["available_bytes"]
    min_headroom = layout.get("min_headroom_bytes", 0)
    headroom_violated = max_depth + min_headroom > layout["available_bytes"]
    if known_overflow:
        status = "UNSAFE"
        reason = "stack_depth_exceeds_mapped_stack_before_guard"
    elif reachable_unknowns:
        status = "UNKNOWN"
        reason = "unresolved_reachable_stack_or_call_unknown"
    elif headroom_violated:
        status = "UNSAFE"
        reason = "minimum_headroom_not_satisfied"
    else:
        status = "PASS"
        reason = "bounded_known_call_graph_within_stack_layout"

    bounds = check_layout_against_bounds(layout, max_depth, min_headroom)

    # Call graph stats.
    direct_edges = 0
    got_edges = 0
    for f, s in summaries.items():
        for addr, cs in s["call_sites"].items():
            res = cs["resolution"]
            if res.get("targets"):
                if res.get("resolution") == "got_resolved":
                    got_edges += len(res["targets"])
                else:
                    direct_edges += len(res["targets"])

    terminal_peak_effect = "allocation"
    for node in reversed(stack_path):
        if node.get("termination") == "local_peak":
            terminal_peak_effect = node.get("local_peak_detail", {}).get(
                "effect", "allocation")
            break
    if max_memory_reference_depth > max_allocation_depth:
        max_depth_effect = "memory_reference"
    elif max_allocation_depth > max_memory_reference_depth:
        max_depth_effect = "allocation"
    else:
        max_depth_effect = terminal_peak_effect

    result = {
        "schema": SCHEMA_VERSION,
        "tool": TOOL_NAME,
        "tool_version": TOOL_VERSION,
        "status": status,
        "reason": reason,
        "input": {
            "path": str(elf_path),
            "sha256": elf.sha256,
            "size": elf.size,
            "entry": elf.e_entry,
            "elf_type": elf.e_type,
            "objdump_version": od_version,
        },
        "layout": {
            "name": layout["name"],
            "stack_mapped": layout["stack_mapped"],
            "entry_rsp": layout["entry_rsp"],
            "rsp0": layout["rsp0"],
            "guard_ranges": layout["guard_ranges"],
            "reserved_ranges": layout["reserved_ranges"],
            "available_bytes": layout["available_bytes"],
            "provenance": layout.get("provenance", {}),
        },
        "bounds": bounds,
        "analysis": {
            "status": status,
            "reason": reason,
            "max_stack_depth_bytes": max_depth,
            "max_stack_depth_effect": max_depth_effect,
            "max_stack_allocation_bytes": max_allocation_depth,
            "max_stack_memory_reference_bytes": max_memory_reference_depth,
            "available_stack_bytes": layout["available_bytes"],
            "headroom_bytes": layout["available_bytes"] - max_depth,
            "call_graph_cyclic": cycle_found,
            "call_graph_cycle_path": cycle_path,
            "reachable_function_count": len(reachable),
            "discovered_function_count": len(summaries),
            "prologue_function_count": len(prologue_starts),
            "entry_function": root,
            "call_edges_direct": direct_edges,
            "call_edges_got_resolved": got_edges,
            "unknown_reachable_count": len(reachable_unknowns),
            "unknown_unreachable_count": len(unreachable_unknowns),
            "unknown_reachable_unique_address_count": len({
                (u.get("function"), u.get("address"))
                for u in reachable_unknowns
            }),
            "unknown_unreachable_unique_address_count": len({
                (u.get("function"), u.get("address"))
                for u in unreachable_unknowns
            }),
            "reachable_unknowns": reachable_unknowns,
            "unreachable_unknowns": unreachable_unknowns,
            "max_stack_path": stack_path,
            "accounting": accounting,
            "frame_table": {
                format_addr(f): frame_info[f] for f in sorted(frame_info)
            },
            "probe_patterns": {
                format_addr(f): summaries[f]["probe_patterns"]
                for f in sorted(summaries) if summaries[f]["probe_patterns"]
            },
            "guard_address_literals": guard_literals,
            "conservative_assumptions": [
                "rsp rounding via and rsp,negative-mask charged up to the maximum byte loss",
                "stack-derived pointers from lea/mov/constant arithmetic aliases are tracked conservatively; bounded index offsets are propagated through dominating cmp/test branches, masks, shifts/width operations, and short scalar copy chains",
                "dynamic or ambiguous stack provenance, bound-arithmetic overflow, unbounded branch joins, and unknown overwrites fail closed on memory reference",
                "scalar stack slots (byte/word/dword/qword) are tracked for index bounds and cleared on unknown writes, unresolved stack aliases, or pointer-escape targets; stack memory contents are not treated as stack-pointer provenance",
                "memory references are reported separately from stack allocation; both contribute to the stack-footprint bound",
                "stack memory contents and call-return values are not tracked as stack-pointer provenance",
                "complex stack-relative addressing, unhandled rsp writes, and unresolved indirect transfers fail closed as UNKNOWN",
                "cyclic call graphs fail closed as UNKNOWN (no recursion-depth assumption)",
                "stack probe loops recognized only in the exact compiler mov/sub/mov/sub/jne form",
                "unknown diagnostics are one entry per (function, address, reason); one address may have multiple independent reason entries, and unknown counts count entries while unique-address counts deduplicate (function, address)",
            ],
        },
    }
    return result


# ---------------------------------------------------------------------------
# Pins and CLI
# ---------------------------------------------------------------------------

def verify_pins(pin_path: Path, root: Path):
    try:
        data = json.loads(pin_path.read_text())
    except Exception as exc:
        raise AnalysisError(f"cannot read pin file {pin_path}: {exc}")
    results = []
    ok = True
    for entry in data.get("artifacts", []):
        rel = entry["path"]
        expected = entry["sha256"].lower()
        p = root / rel
        if not p.is_file():
            results.append({"path": rel, "status": "MISSING", "expected": expected})
            ok = False
            continue
        h = hashlib.sha256(p.read_bytes()).hexdigest()
        good = h == expected
        ok = ok and good
        results.append({"path": rel, "status": "OK" if good else "MISMATCH",
                        "expected": expected, "actual": h})
    return ok, results


def print_summary(result):
    a = result["analysis"]
    b = result["bounds"]
    print(f"{result['tool']} {result['tool_version']}: {result['status']} ({result['reason']})")
    print(f"  elf: {result['input']['path']} sha256={result['input']['sha256']}")
    print(f"  functions: discovered={a['discovered_function_count']} reachable={a['reachable_function_count']} prologues={a['prologue_function_count']}")
    print(f"  call edges: direct={a['call_edges_direct']} got_resolved={a['call_edges_got_resolved']} cyclic={a['call_graph_cyclic']}")
    print(f"  max_stack_depth={a['max_stack_depth_bytes']} available={b['available_bytes']} headroom={b['headroom_bytes']} call_depth_edges={a['accounting']['max_stack_path_call_depth_edges']}")
    print(f"  lowest_stack_address={b['lowest_stack_address']:#x} guard_below={b['guard_below'][0]:#x}..{b['guard_below'][1]:#x}")
    print(f"  unknowns: reachable={a['unknown_reachable_count']} unreachable={a['unknown_unreachable_count']}")


def main(argv=None):
    script_dir = Path(__file__).resolve().parent
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("elf", help="ELF64 x86-64 guest payload/image")
    ap.add_argument("--layout", default=str(script_dir / "layouts" / "v3-guest.json"),
                    help="stack layout JSON (default: layouts/v3-guest.json)")
    ap.add_argument("--objdump", default=os.environ.get("OBJDUMP", "objdump"))
    ap.add_argument("--expect-sha256", default=None)
    ap.add_argument("--pins", default=None, help="verify a pins JSON file before analysis")
    ap.add_argument("--root", default=".", help="checkout root for relative pin paths")
    ap.add_argument("--min-headroom", type=int, default=None,
                    help="require at least this many bytes of headroom below guard")
    ap.add_argument("--json", dest="json_path", default=None,
                    help="write full JSON result to this path (use - for stdout)")
    ap.add_argument("--summary-only", action="store_true")
    args = ap.parse_args(argv)
    try:
        layout = load_layout(Path(args.layout))
        if args.min_headroom is not None:
            if args.min_headroom < 0:
                raise AnalysisError("--min-headroom must be non-negative")
            layout["min_headroom_bytes"] = args.min_headroom
        pin_ok = True
        pin_results = None
        if args.pins:
            pin_ok, pin_results = verify_pins(Path(args.pins), Path(args.root))
        result = analyze_elf(Path(args.elf), layout, args.objdump, args.expect_sha256)
        if args.pins:
            result["pin_checks"] = {"ok": pin_ok, "artifacts": pin_results}
            if not pin_ok:
                result["status"] = "ERROR"
                result["reason"] = "pinned_input_artifact_missing_or_mismatch"
        if args.json_path:
            text = json.dumps(result, indent=2, sort_keys=True) + "\n"
            if args.json_path == "-":
                sys.stdout.write(text)
            else:
                Path(args.json_path).write_text(text)
        if not args.summary_only and args.json_path != "-":
            print_summary(result)
        if result["status"] == "PASS":
            return EXIT_PASS
        if result["status"] == "UNSAFE":
            return EXIT_UNSAFE
        if result["status"] == "UNKNOWN":
            return EXIT_UNKNOWN
        return EXIT_ERROR
    except AnalysisError as exc:
        print(f"{TOOL_NAME}: ERROR: {exc}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
