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

TOOL_NAME = "stackcheck"
TOOL_VERSION = "1.0.0"
SCHEMA_VERSION = 1

EXIT_PASS = 0
EXIT_UNSAFE = 1
EXIT_UNKNOWN = 2
EXIT_ERROR = 3

MASK64 = (1 << 64) - 1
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

@dataclass
class State:
    rsp: int
    rbp: object  # int or None (unknown)
    regs: dict = field(default_factory=dict)  # GPR64 -> int depth or STACK_UNKNOWN

    def key(self):
        return (self.rsp, self.rbp,
                tuple(sorted(self.regs.items())))


def join_states(old: State, new: State) -> State:
    rsp = max(old.rsp, new.rsp)
    if old.rbp is None or new.rbp is None:
        rbp = None
    else:
        rbp = max(old.rbp, new.rbp)
    regs = {}
    for k in set(old.regs) | set(new.regs):
        va = old.regs.get(k)
        vb = new.regs.get(k)
        if va is None:
            regs[k] = vb
        elif vb is None:
            regs[k] = va
        elif va == STACK_UNKNOWN or vb == STACK_UNKNOWN:
            regs[k] = STACK_UNKNOWN
        else:
            regs[k] = max(va, vb)
    return State(rsp, rbp, regs)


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


def analyze_function(start: int, end: int, insns: list[Insn], addr_to_idx: dict,
                     call_resolutions: dict, elf: ElfFile):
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
    probe, skip, probe_details = detect_probe_patterns(local)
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

    def mark_unknown(addr, reason, detail=""):
        unknowns[(addr, reason)] = detail

    def record_peak(depth, kind, address, extra=None, effect=None):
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

    def check_mem_operands(ins, state, addr_for_peak):
        """Record memory references with stack provenance, never as allocation.

        Direct rsp/rbp operands and tracked stack-pointer aliases contribute to
        memory-reference depth only.  Ambiguous provenance fails closed.
        """
        mn, _ = ins.base_mnemonic()
        if mn == "lea":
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
                base_delta = val
                provenance = "tracked_alias"
            else:
                continue
            depth = base_delta - mr.disp
            if depth > 0:
                record_peak(depth, "memory_operand", ins.addr, {
                    "instruction": ins.text, "base": mr.base,
                    "displacement": mr.disp, "operand": op,
                    "provenance": provenance,
                }, effect="memory_reference")

    def lea_provenance(state, inner):
        """Return exact depth, STACK_UNKNOWN, or None for a lea address expr."""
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
                return val - disp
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

    def simulate(i, state: State) -> State:
        ins = local[i]
        a = ins.addr
        if i in skip:
            return state
        mn, had_prefix = ins.base_mnemonic()
        ops = ins.operands_after_prefix().strip()
        operands = split_operands(ops)
        if "(bad)" in ins.text or "<unknown>" in ins.text:
            mark_unknown(a, "bad_disassembly_instruction", ins.text)
            return state
        if had_prefix and (mn in ("sub", "add", "mov", "and", "pop", "push", "leave", "enter")
                           or (operands and any(register_name(op) in STACK_POINTER_REGISTERS | FRAME_POINTER_REGISTERS
                                                or gpr64_name(op) in state.regs for op in operands))):
            # Prefixes on stack-affecting instructions can change widths/semantics.
            if not (had_prefix and ins.text.lower().startswith(("lock ", "rep ")) and mn not in ("sub", "add", "mov", "and", "pop", "push", "leave", "enter")):
                mark_unknown(a, "prefixed_stack_instruction_unsupported", ins.text)
                return state
        if a in probe:
            new_rsp = state.rsp + probe[a]
            record_peak(new_rsp, "stack_probe_loop_total", a,
                        {"instruction": ins.text, "total_bytes": probe[a]})
            return State(new_rsp, state.rbp, dict(state.regs))
        check_mem_operands(ins, state, a)
        if mn == "push":
            new_rsp = state.rsp + 8
            record_peak(new_rsp, "push", a, {"instruction": ins.text})
            return State(new_rsp, state.rbp, dict(state.regs))
        if mn == "pop":
            record_peak(state.rsp, "pop_read", a, {"instruction": ins.text})
            dest = operands[0].strip().lower() if operands else ""
            dreg = gpr64_name(operands[0]) if operands else None
            if dest in STACK_POINTER_REGISTERS or dreg == "rsp":
                mark_unknown(a, "pop_stack_pointer", ins.text)
                return state
            regs = dict(state.regs)
            if dreg:
                regs.pop(dreg, None)
            new_rbp = None if dreg == "rbp" or dest in FRAME_POINTER_REGISTERS else state.rbp
            return State(state.rsp - 8, new_rbp, regs)
        if mn == "call":
            record_peak(state.rsp + 8, "call_return_address_push", a, {"instruction": ins.text})
            res = call_resolutions.get(a, {"targets": [], "resolution": "unknown",
                                           "reason": "call_not_resolved"})
            prev = call_sites.get(a)
            if prev is None or state.rsp > prev["rsp_delta"]:
                call_sites[a] = {"address": a, "rsp_delta": state.rsp, "resolution": res}
            if not res.get("targets"):
                mark_unknown(a, res.get("reason", "unresolved_call_target"),
                             res.get("detail", ""))
            regs = dict(state.regs)
            for r in CALLER_CLOBBER:
                regs.pop(r, None)
            return State(state.rsp, state.rbp, regs)
        if mn in ("ret", "retf", "iret", "iretd", "iretq", "ud2", "hlt", "int3"):
            return state
        if mn == "leave":
            if state.rbp is None:
                mark_unknown(a, "leave_with_unknown_rbp", ins.text)
                return state
            d1 = state.rbp
            record_peak(d1, "leave_frame_restore", a, {"instruction": ins.text})
            new_rsp = d1 - 8
            return State(new_rsp, None, {})
        if mn == "enter":
            mark_unknown(a, "enter_instruction_unsupported", ins.text)
            return state
        if mn in ("xchg", "cmpxchg", "xadd"):
            touched = False
            for op in operands:
                reg = register_name(op)
                if (reg in STACK_POINTER_REGISTERS | FRAME_POINTER_REGISTERS
                        or gpr64_name(op) in state.regs):
                    touched = True
            if touched:
                mark_unknown(a, "stack_pointer_exchange_unsupported", ins.text)
                return state
        if mn == "lea":
            if not operands:
                mark_unknown(a, "lea_operand_unrecognized", ins.text)
                return state
            dest_op = operands[0]
            dreg = gpr64_name(dest_op)
            if dreg == "rsp":
                if not is_full64_reg(dest_op):
                    mark_unknown(a, "low_stack_pointer_write", ins.text)
                    return state
                mark_unknown(a, "unhandled_rsp_modification", ins.text)
                return state
            if dreg == "rbp":
                if not is_full64_reg(dest_op):
                    return State(state.rsp, None, dict(state.regs))
                mark_unknown(a, "lea_into_rbp_unsupported", ins.text)
                return State(state.rsp, None, dict(state.regs))
            if dreg:
                regs = dict(state.regs)
                m = re.search(r"\[([^\]]*)\]", operands[1]) if len(operands) >= 2 else None
                if not m:
                    mark_unknown(a, "lea_operand_unrecognized", ins.text)
                    if dreg in regs:
                        regs[dreg] = STACK_UNKNOWN
                    return State(state.rsp, state.rbp, regs)
                inner = m.group(1).strip().lower().replace(" ", "")
                val = lea_provenance(state, inner)
                if not is_full64_reg(dest_op):
                    if dreg in regs or val is not None:
                        regs[dreg] = STACK_UNKNOWN
                    else:
                        regs.pop(dreg, None)
                elif val is None:
                    regs.pop(dreg, None)
                else:
                    regs[dreg] = val
                return State(state.rsp, state.rbp, regs)
            return state
        # Explicit RSP / RBP modifications.
        if operands:
            dest = operands[0].strip().lower()
            dest_reg = register_name(operands[0])
            if dest_reg in STACK_POINTER_REGISTERS:
                if dest_reg != "rsp":
                    mark_unknown(a, "low_stack_pointer_write", ins.text)
                    return state
                if not is_full64_reg(operands[0]):
                    mark_unknown(a, "low_stack_pointer_write", ins.text)
                    return state
                if mn in ("sub", "add") and len(operands) >= 2:
                    imm = parse_literal(operands[1])
                    if imm is None or imm < 0:
                        mark_unknown(a, "dynamic_or_negative_rsp_adjustment", ins.text)
                        return state
                    new_rsp = state.rsp + imm if mn == "sub" else state.rsp - imm
                    record_peak(new_rsp, "rsp_adjustment", a,
                                {"instruction": ins.text, "delta": new_rsp - state.rsp})
                    return State(new_rsp, state.rbp, dict(state.regs))
                if mn == "and" and len(operands) >= 2:
                    mask = parse_literal(operands[1])
                    if mask is None:
                        mark_unknown(a, "dynamic_rsp_alignment", ins.text)
                        return state
                    mask &= MASK64
                    cleared = (~mask) & MASK64
                    if mask < (1 << 63) or cleared > 0xFFFF:
                        mark_unknown(a, "complex_rsp_alignment_mask", ins.text)
                        return state
                    # Rounding down can consume at most `cleared` bytes.
                    new_rsp = state.rsp + cleared
                    record_peak(new_rsp, "rsp_alignment_conservative", a,
                                {"instruction": ins.text, "max_loss": cleared})
                    return State(new_rsp, state.rbp, dict(state.regs))
                if mn == "mov" and len(operands) >= 2:
                    src_reg = register_name(operands[1])
                    if src_reg == "rsp":
                        return state
                    if src_reg == "rbp":
                        if state.rbp is None:
                            mark_unknown(a, "mov_rsp_from_unknown_rbp", ins.text)
                            return state
                        record_peak(state.rbp, "rsp_restore_from_rbp", a, {"instruction": ins.text})
                        return State(state.rbp, state.rbp, dict(state.regs))
                    src_gpr = gpr64_name(operands[1])
                    if src_gpr and is_full64_reg(operands[1]):
                        src_val = state.regs.get(src_gpr)
                        if isinstance(src_val, int) and not isinstance(src_val, bool):
                            record_peak(src_val, "rsp_restore_from_stack_alias", a,
                                        {"instruction": ins.text, "alias": src_gpr})
                            return State(src_val, state.rbp, dict(state.regs))
                        if src_val == STACK_UNKNOWN:
                            mark_unknown(a, "mov_rsp_from_unknown_stack_pointer", ins.text)
                            return state
                    mark_unknown(a, "mov_rsp_from_non_rbp", ins.text)
                    return state
                mark_unknown(a, "unhandled_rsp_modification", ins.text)
                return state
            if dest_reg in FRAME_POINTER_REGISTERS:
                if dest_reg != "rbp":
                    # Writing ebp/bpl invalidates frame-pointer tracking; it
                    # only fails closed if later used as a stack base/restore.
                    return State(state.rsp, None, dict(state.regs))
                if not is_full64_reg(operands[0]):
                    return State(state.rsp, None, dict(state.regs))
                if mn == "mov" and len(operands) >= 2:
                    src_reg = register_name(operands[1])
                    if src_reg == "rsp":
                        return State(state.rsp, state.rsp, dict(state.regs))
                    if src_reg == "rbp":
                        return state
                    src_gpr = gpr64_name(operands[1])
                    if src_gpr and is_full64_reg(operands[1]):
                        src_val = state.regs.get(src_gpr)
                        if isinstance(src_val, int) and not isinstance(src_val, bool):
                            return State(state.rsp, src_val, dict(state.regs))
                        if src_val == STACK_UNKNOWN:
                            mark_unknown(a, "mov_rbp_from_unknown_stack_pointer", ins.text)
                            return State(state.rsp, None, dict(state.regs))
                if mn == "lea":
                    mark_unknown(a, "lea_into_rbp_unsupported", ins.text)
                # Other writes make rbp unknown; if used as a stack base or
                # restored to rsp, that use fails closed.
                return State(state.rsp, None, dict(state.regs))
        # Implicit result registers of mul/div and sign-extension instructions.
        if mn in IMPLICIT_WRITE_CLOBBERS:
            regs = dict(state.regs)
            for r in IMPLICIT_WRITE_CLOBBERS[mn]:
                if r in regs:
                    regs[r] = STACK_UNKNOWN
            return State(state.rsp, state.rbp, regs)
        # Register-provenance transfer / invalidation for non-stack registers.
        if operands:
            dest_op = operands[0]
            dreg = gpr64_name(dest_op)
            if (dreg and dreg not in ("rsp", "rbp")
                    and mn not in READ_ONLY_MNEMONICS
                    and mn not in ("push", "pop", "call", "leave", "enter", "lea")):
                regs = dict(state.regs)
                full = is_full64_reg(dest_op)
                if mn in ("mov", "movabs", "movzx", "movsx", "movsxd"):
                    src_val = source_provenance(state, operands[1]) if len(operands) >= 2 else None
                    if mn in ("movzx", "movsx", "movsxd"):
                        if dreg in regs or src_val is not None:
                            regs[dreg] = STACK_UNKNOWN
                        else:
                            regs.pop(dreg, None)
                    elif not full:
                        if dreg in regs or src_val is not None:
                            regs[dreg] = STACK_UNKNOWN
                        else:
                            regs.pop(dreg, None)
                    elif src_val is None:
                        regs.pop(dreg, None)
                    else:
                        regs[dreg] = src_val
                elif mn in ("add", "sub") and len(operands) >= 2:
                    old = state.regs.get(dreg)
                    src_reg = gpr64_name(operands[1])
                    same_reg = (src_reg == dreg and
                                is_full64_reg(operands[0]) and
                                is_full64_reg(operands[1]))
                    if mn == "sub" and same_reg:
                        regs.pop(dreg, None)
                    else:
                        imm = parse_literal(operands[1])
                        src_val = None if imm is not None else source_provenance(state, operands[1])
                        if full and isinstance(old, int) and not isinstance(old, bool):
                            if imm is not None:
                                regs[dreg] = old - imm if mn == "add" else old + imm
                            elif src_val is None:
                                # Unknown dynamic operand: pointer arithmetic
                                # loses the fixed offset and becomes unknown.
                                regs[dreg] = STACK_UNKNOWN
                            else:
                                regs[dreg] = STACK_UNKNOWN
                        elif full:
                            if old == STACK_UNKNOWN or src_val is not None:
                                regs[dreg] = STACK_UNKNOWN
                            else:
                                regs.pop(dreg, None)
                        else:
                            if old is not None or src_val is not None:
                                regs[dreg] = STACK_UNKNOWN
                            else:
                                regs.pop(dreg, None)
                elif mn in ("xor", "sub") and len(operands) >= 2:
                    # xor/sub reg,reg produces zero (or same-reg sub).
                    src_reg = gpr64_name(operands[1])
                    if src_reg == dreg:
                        regs.pop(dreg, None)
                    elif dreg in regs:
                        regs[dreg] = STACK_UNKNOWN
                elif mn in ("and", "or") and len(operands) >= 2:
                    src_reg = gpr64_name(operands[1])
                    if src_reg == dreg and is_full64_reg(operands[0]) and is_full64_reg(operands[1]):
                        pass  # reg op reg preserves identity value
                    elif dreg in regs:
                        if is_full64_reg(operands[0]) and src_reg == dreg:
                            pass
                        else:
                            regs[dreg] = STACK_UNKNOWN
                elif mn in ("inc", "dec"):
                    old = state.regs.get(dreg)
                    if full and isinstance(old, int) and not isinstance(old, bool):
                        regs[dreg] = old - 1 if mn == "inc" else old + 1
                    elif old is not None:
                        regs[dreg] = STACK_UNKNOWN
                    else:
                        regs.pop(dreg, None)
                elif mn in ("movzx", "movsx", "movsxd"):
                    regs.pop(dreg, None)
                elif mn in WRITE_DEST_MNEMONICS:
                    old = state.regs.get(dreg)
                    src_val = (source_provenance(state, operands[1])
                               if len(operands) >= 2 else None)
                    if old is not None or src_val is not None:
                        regs[dreg] = STACK_UNKNOWN
                    else:
                        regs.pop(dreg, None)
                else:
                    # Unknown instruction writing a tracked pointer register:
                    # preserve conservative stack provenance as unknown offset.
                    if dreg in regs:
                        regs[dreg] = STACK_UNKNOWN
                    else:
                        regs.pop(dreg, None)
                return State(state.rsp, state.rbp, regs)
        return state

    start_idx = 0
    states = {0: State(0, None)}
    work = collections.deque([0])
    in_queue = {0}
    steps = 0
    max_steps = 500000
    aborted = False
    while work:
        i = work.popleft()
        in_queue.discard(i)
        state = states[i]
        steps += 1
        if steps > max_steps:
            mark_unknown(local[i].addr, "analysis_step_limit")
            aborted = True
            break
        # Current state itself is a stack depth (rsp); rbp delta isn't an
        # allocation by itself but include rsp.
        if state.rsp > 0:
            record_peak(state.rsp, "rsp_state", local[i].addr)
        ns = simulate(i, state)
        record_peak(ns.rsp, "rsp_after_instruction", local[i].addr,
                    {"instruction": local[i].text})
        for j in successors[i]:
            old = states.get(j)
            if old is None:
                states[j] = ns
                if j not in in_queue:
                    work.append(j)
                    in_queue.add(j)
            else:
                merged = join_states(old, ns)
                if merged.key() != old.key():
                    if j in cycle_nodes:
                        growth[j] += 1
                        if growth[j] > 3:
                            mark_unknown(local[j].addr, "stack_state_grows_in_loop",
                                         "unbounded stack change around CFG cycle")
                            aborted = True
                            break
                    states[j] = merged
                    if j not in in_queue:
                        work.append(j)
                        in_queue.add(j)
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
    summaries = {}
    for start, end in sorted(func_ranges.items()):
        summaries[start] = analyze_function(start, end, insns, addr_to_idx,
                                            call_resolutions, elf)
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
                "stack-derived pointers from lea/mov/arithmetic aliases are tracked conservatively; dynamic or ambiguous stack provenance fails closed on memory reference",
                "memory references are reported separately from stack allocation; both contribute to the stack-footprint bound",
                "stack memory contents and call-return values are not tracked as stack-pointer provenance",
                "complex stack-relative addressing, unhandled rsp writes, and unresolved indirect transfers fail closed as UNKNOWN",
                "cyclic call graphs fail closed as UNKNOWN (no recursion-depth assumption)",
                "stack probe loops recognized only in the exact compiler mov/sub/mov/sub/jne form",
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
