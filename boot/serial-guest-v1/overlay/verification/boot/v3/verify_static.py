#!/usr/bin/env python3
"""Independent static verifier for integrated BloodOS boot v3 artifacts.

Reads only boot/out/v3/*, boot/expected-sha256sums.v3, pinned source/control files,
and fixed fixtures. Never runs QEMU/GDB, builds, or writes into the checkout.
Implements its own ELF/page-table/PF-handler decoder rather than importing the
owning hardening checkers.
"""
from __future__ import annotations

import hashlib
import json
import re
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
BOOT = ROOT / "boot"
IMG = BOOT / "out/v3/boot-image.elf"
PAY = BOOT / "out/v3/kernel-payload.elf"
PINS = BOOT / "expected-sha256sums.v3"
FIX = BOOT / "hardening-fixtures"

PAGE = 0x1000
NX = 1 << 63
PT_BASE = 0x1000000
FAILURES: list[str] = []


def check(cond: bool, msg: str) -> None:
    if cond:
        print(f"PASS {msg}")
    else:
        print(f"FAIL {msg}")
        FAILURES.append(msg)


def u(addr: int, n: int, data: bytes) -> int:
    return int.from_bytes(data[addr:addr + n], "little")


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_pins(path: Path) -> dict[str, str]:
    out = {}
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line:
            continue
        digest, name = line.split(None, 1)
        out[name.strip()] = digest
    return out


def parse_elf32(path: Path):
    b = path.read_bytes()
    assert b[:4] == b"\x7fELF" and b[4] == 1 and b[5] == 1
    e_type, e_machine, e_version, entry, phoff, shoff, flags, ehsize, phent, phnum, shent, shnum, shstr = \
        struct.unpack_from("<HHIIIIIHHHHHH", b, 16)
    check((e_type, e_machine, e_version, entry, flags, ehsize, phent, shent, shnum, shstr) ==
          (2, 3, 1, 0x100010, 0, 52, 32, 0, 0, 0), "ELF32 header/entry shape")
    segs = []
    for i in range(phnum):
        vals = struct.unpack_from("<IIIIIIII", b, phoff + i * phent)
        p_type, p_off, p_va, p_pa, p_fsz, p_msz, p_flags, p_align = vals
        if p_type != 1:
            continue
        check(p_va == p_pa and p_fsz == p_msz and p_off % PAGE == 0 and p_align == PAGE,
              f"PT_LOAD[{i}] aligned identity file-backed")
        segs.append((p_va, p_off, p_fsz, p_flags))
    segs.sort()
    for (a, _, an, _), (bva, _, _, _) in zip(segs, segs[1:]):
        check(a + an <= bva, f"PT_LOAD non-overlap {a:#x}..{a+an:#x}")
    check(len(segs) == 7 and segs[0][0] == 0x100000 and segs[0][2] == 0x3000 and segs[0][3] == 5,
          "v3 seven PT_LOADs (including serial mailbox) with 3-page RX boot segment")
    return b, segs


def reader(segs, b):
    def read(addr: int, n: int) -> bytes:
        for va, off, size, _ in segs:
            if va <= addr and addr + n <= va + size:
                return b[off + addr - va: off + addr - va + n]
        raise KeyError(hex(addr))
    return read


def q(addr: int, read) -> int:
    return int.from_bytes(read(addr, 8), "little")


def decode_pf_handler(code: bytes) -> list[tuple[int, list]]:
    """Decode only the small instruction subset used by the PF handler."""
    ins = []
    i = 0
    while i < len(code):
        at = i
        op = code[i]
        if op == 0x8b and code[i:i + 3] == b"\x8b\x04\x24":
            ins.append((at, ["mov_eax_rsp", 0])); i += 3
        elif op == 0xa8:
            ins.append((at, ["test_al", code[i + 1]])); i += 2
        elif op in (0x74, 0x75):
            rel = code[i + 1] - 256 if code[i + 1] >= 128 else code[i + 1]
            ins.append((at, ["jcc", op, i + 2 + rel])); i += 2
        elif op == 0xeb:
            rel = code[i + 1] - 256 if code[i + 1] >= 128 else code[i + 1]
            ins.append((at, ["jmp", i + 2 + rel])); i += 2
        elif op == 0xb8:
            ins.append((at, ["mov_eax_imm", int.from_bytes(code[i + 1:i + 5], "little")])); i += 5
        elif code[i:i + 4] == b"\x48\x0f\x20\xd2":
            ins.append((at, ["mov_rdx_cr2"])); i += 4
        elif code[i:i + 3] == b"\x48\x89\xd1":
            ins.append((at, ["mov_rcx_rdx"])); i += 3
        elif code[i:i + 4] == b"\x48\xc1\xe9\x0c":
            ins.append((at, ["shr_rcx_12"])); i += 4
        elif code[i:i + 3] == b"\x48\x81\xf9":
            ins.append((at, ["cmp_rcx_imm", int.from_bytes(code[i + 3:i + 7], "little")])); i += 7
        elif code[i:i + 4] == b"\x66\xba\x01\x05":
            ins.append((at, ["mov_dx_501"])); i += 4
        elif op == 0xef:
            ins.append((at, ["out_dx_eax"])); i += 1
        elif op == 0xf4:
            ins.append((at, ["hlt"])); i += 1
        else:
            raise AssertionError(f"unexpected PF opcode at {at:#x}: {code[i:i+8].hex()}")
    return ins


def emulate_pf(ins: list, ecode: int, cr2: int) -> tuple[int, list[str]]:
    regs = {"eax": 0, "al": 0, "rcx": 0, "rdx": 0}
    rcx = 0
    eax = ecode
    # Instruction offsets are relative to handler start.
    by_off = {at: idx for idx, (at, _) in enumerate(ins)}
    idx = 0
    steps = []
    while idx < len(ins):
        at, node = ins[idx]
        name = node[0]
        steps.append(name)
        if name == "mov_eax_rsp":
            eax = ecode
        elif name == "test_al":
            zf = (eax & 0xff & node[1]) == 0
        elif name == "jcc":
            op, target = node[1], node[2]
            take = zf if op == 0x74 else not zf
            if take:
                idx = by_off[target]
                continue
        elif name == "jmp":
            target = node[1]
            if target not in by_off:
                raise AssertionError(f"jmp target {target:#x} outside decoded handler")
            idx = by_off[target]
            continue
        elif name == "mov_eax_imm":
            eax = node[1]
        elif name == "mov_rdx_cr2":
            rdx = cr2
            rcx = rdx
        elif name == "mov_rcx_rdx":
            pass
        elif name == "shr_rcx_12":
            rcx >>= 12
        elif name == "cmp_rcx_imm":
            zf = rcx == node[1]
        elif name == "mov_dx_501":
            pass
        elif name == "out_dx_eax":
            return eax & 0xff, steps
        elif name == "hlt":
            raise AssertionError("hlt before out")
        idx += 1
    raise AssertionError("PF handler did not reach out")


def main() -> int:
    pins = load_pins(PINS)
    check(pins == {"boot-image.elf": sha(IMG), "kernel-payload.elf": sha(PAY)},
          "v3 artifact hashes match expected-sha256sums.v3")
    check(sha(PINS) == "321f39c9804e4aa9f41e1f9ce32a5cfac2c793468242b38b2f8d936f58355790",
          "expected-sha256sums.v3 file pin")

    image, segs = parse_elf32(IMG)
    read = reader(segs, image)
    check(read(0x100000, 12) == struct.pack("<III", 0x1badb002, 2, 0xe4524ffc),
          "multiboot1 header flags/checksum")
    check(read(0x100010, 1) == b"\xfa", "32-bit setup starts with cli")

    # Page-table walk over the complete 1 GiB identity map.
    pml4 = q(PT_BASE, read)
    pdpt = q(PT_BASE + PAGE, read)
    check(pml4 == ((PT_BASE + PAGE) | 3) and (pml4 & (NX | 0x80 | 4)) == 0,
          "PML4[0] non-leaf supervisor RW NX=0 PS=0")
    check(pdpt == ((PT_BASE + 2 * PAGE) | 3) and (pdpt & (NX | 0x80 | 4)) == 0,
          "PDPT[0] non-leaf supervisor RW NX=0 PS=0")
    pd_addr = PT_BASE + 2 * PAGE
    points = {0: PT_BASE + 5 * PAGE, 2: PT_BASE + 4 * PAGE,
              8: PT_BASE + 6 * PAGE, 16: PT_BASE + 3 * PAGE}
    effective = {}
    exec_pages = set()
    bad_super = []
    bad_wx = []
    bad_leaf = []
    for pdi in range(512):
        pde = q(pd_addr + pdi * 8, read)
        if not (pde & 1) or (pde & 4):
            bad_super.append(("PD", pdi))
            continue
        if pdi in points:
            if pde != (points[pdi] | 3) or (pde & (NX | 0x80)):
                bad_leaf.append(("PDptr", pdi, pde))
                continue
            table = points[pdi]
            for pti in range(512):
                pte = q(table + pti * 8, read)
                if not (pte & 1):
                    if pte != 0:
                        bad_leaf.append(("absent-PTE", pdi, pti, pte))
                    continue
                if pte & 4:
                    bad_super.append(("PT", pdi, pti))
                if pte & 0x80:
                    bad_leaf.append(("PTE-PS", pdi, pti, pte))
                eff_rw = bool((pml4 & 2) and (pdpt & 2) and (pde & 2) and (pte & 2))
                eff_nx = bool((pml4 & NX) or (pdpt & NX) or (pde & NX) or (pte & NX))
                page = pdi * 0x200000 + pti * PAGE
                effective[page] = (eff_rw, eff_nx, pte)
                if eff_rw and not eff_nx:
                    bad_wx.append(("4K", page, pte))
                if not eff_nx:
                    exec_pages.add(page)
        else:
            if (pde & 0x80) == 0 or (pde & NX) == 0 or pde != ((pdi * 0x200000) | 0x83 | NX):
                bad_leaf.append(("PDE-huge", pdi, pde))
                continue
            for pti in range(512):
                page = pdi * 0x200000 + pti * PAGE
                effective[page] = (True, True, pde)
            # 2 MiB huge writable NX leaves.
    check(not bad_super, "all paging-structure entries supervisor U/S=0")
    check(not bad_leaf, "all present leaves/tables exactly expected non-leaf/leaf shapes")
    check(not bad_wx, "no effective writable+executable mapping in 1 GiB identity map")

    # Exact layout checks over the full effective map.
    for p in range(0x0, 0x100000, PAGE):
        if not (effective[p][1] and not effective[p][0]):
            check(False, f"low memory {p:#x} must be R+NX")
            break
    else:
        check(True, "low 1 MiB all present supervisor R+NX")
    check(effective[0x100000][0] is False and effective[0x100000][1] is False,
          "boot code page RX non-writable")
    for name, p, rw, nx in [
        ("GDT/TSS", 0x101000, True, True), ("IDT", 0x102000, False, True),
        ("boot low RAM", 0x103000, True, True), ("bitmap", 0x2006000, True, True),
        ("normal stack", 0x2001000, True, True), ("handoff", 0x2005000, True, True),
        ("exc stack", 0x2010000, True, True), ("page tables", 0x1000000, True, True),
        ("page table window end", 0x11fffff & ~0xfff, True, True),
        ("2MiB data", 0x300000, True, True)]:
        got = effective.get(p)
        check(got is not None and got[0] is rw and got[1] is nx, f"mapping policy {name} @{p:#x}")
    for p in (0x2000000, 0x200f000):
        check(p not in effective, f"guard page {p:#x} absent")
    for p in range(0x400000, 0x600000, PAGE):
        # Payload window only executable/authorized pages from kernel PT_LOAD segments.
        pass

    # Parse kernel ELF64 and verify static purity/copy + payload window mapping.
    pay = PAY.read_bytes()
    check(pay[:4] == b"\x7fELF" and pay[4] == 2 and pay[5] == 1, "kernel payload ELF64 little endian")
    e_type, e_machine, e_version, entry, phoff, shoff, eflags, ehsize, phent, phnum, shent, shnum, shstr = \
        struct.unpack_from("<HHIQQQIHHHHHH", pay, 16)
    check((e_type, e_machine, e_version, entry, eflags, ehsize, phent) ==
          (2, 62, 1, 0x402000, 0, 64, 56), "kernel payload ET_EXEC x86-64 entry 0x402000")
    payload_segs = []
    for i in range(phnum):
        p_type, p_flags, p_off, p_va, p_pa, p_fsz, p_msz, p_align = \
            struct.unpack_from("<IIQQQQQQ", pay, phoff + i * phent)
        if p_type != 1:
            continue
        check(p_va == p_pa and p_fsz == p_msz and p_align == PAGE and p_flags in (4, 5),
              f"payload PT_LOAD[{i}] W^X static ELF flags/alignment")
        payload_segs.append((p_va, p_off, p_fsz, p_flags))
        if p_flags & 1:
            check(b"\x0f\x05" not in pay[p_off:p_off + p_fsz],
                  f"no Linux syscall opcode in payload exec segment {p_va:#x}")
        # Image must hold exact payload bytes at same vaddr/flags.
        img_bytes = read(p_va, p_fsz)
        check(img_bytes == pay[p_off:p_off + p_fsz], f"payload bytes copied verbatim @{p_va:#x}")
    check(len(payload_segs) == 2, "kernel payload has two PT_LOAD segments (R, RX)")
    # Entry start stub/tail and aligned executable main target in the actual payload.
    entry_seg = next((s for s in payload_segs if s[0] <= entry < s[0] + s[2] and s[3] & 1), None)
    if entry_seg is None:
        check(False, "payload entry 0x402000 in executable PT_LOAD")
    else:
        va, off, size, fl = entry_seg
        eoff = off + entry - va
        stub = pay[eoff:eoff + 23]
        check(stub[:7] == bytes.fromhex("31ed4883e4f0e8") and
              stub[11:23] == bytes.fromhex("0f0bf4ebfe") + b"\xcc" * 7,
              "payload entry has pinned freestanding start stub/tail")
        rel = struct.unpack_from("<i", stub, 7)[0]
        main_va = entry + 11 + rel
        main_seg = next((s for s in payload_segs if s[0] <= main_va < s[0] + s[2] and s[3] & 1), None)
        check(rel > 0 and main_seg is not None and main_va >= entry + 23 and main_va % 16 == 0,
              f"payload aligned executable main target {main_va:#x}")

    # Exact page permissions across payload window must match each PT_LOAD page.
    expected_payload = {}
    for va, _off, size, flags in payload_segs:
        for i in range((size + PAGE - 1) // PAGE):
            expected_payload[va + i * PAGE] = (False, not bool(flags & 1))
    payload_ok = True
    for p in range(0x400000, 0x600000, PAGE):
        got = effective.get(p)
        if p in expected_payload:
            rw, nx = expected_payload[p]
            if got is None or got[0] is not rw or got[1] is not nx:
                payload_ok = False
        elif p in effective:
            payload_ok = False
    check(payload_ok, "PT_PAYLOAD entire window exact R/NX or RX pages and absent holes")

    # Executable whitelist: boot code page + RX payload pages only.
    expected_exec = {0x100000}
    for va, _off, size, flags in payload_segs:
        if flags & 1:
            for p in range(va, va + size, PAGE):
                expected_exec.add(p)
    check(exec_pages == expected_exec, "only boot RX and exact payload RX pages executable")

    # GDT/GDTR/IDTR/TSS64.
    glimit, gbase = struct.unpack("<HI", read(0x101040, 6))
    check((glimit, gbase) == (0x27, 0x101000), "GDTR limit 0x27 base 0x101000")
    ilimit, ibase = struct.unpack("<HI", read(0x101060, 6))
    check((ilimit, ibase) == (4095, 0x102000), "IDTR limit 4095 base 0x102000")
    code_desc = read(0x101008, 8)
    data_desc = read(0x101010, 8)
    check(code_desc == bytes.fromhex("ffff0000009aaf00"), "64-bit code descriptor L=1,D=0")
    check(data_desc == bytes.fromhex("ffff00000092cf00"), "flat data descriptor")
    tss_desc = read(0x101018, 16)
    limit, base_lo, base_mid, access, flags, base_hi, base_top, rsvd = struct.unpack("<HHBBBBII", tss_desc)
    tss_base = base_lo | (base_mid << 16) | (base_hi << 24) | (base_top << 32)
    check((limit, access, flags, rsvd, tss_base) == (0x67, 0x89, 0, 0, 0x101100),
          "16-byte TSS64 available descriptor at 0x101100 limit 0x67")
    check(q(0x101100 + 4, read) == 0x2004ff0, "TSS64 RSP0=0x2004ff0")
    check(q(0x101100 + 36, read) == 0x2013ff0, "TSS64 IST1=0x2013ff0")
    check(int.from_bytes(read(0x101100 + 102, 2), "little") == 0x68,
          "TSS64 I/O map base 0x68 > limit disables bitmap")
    check(q(0x101100 + 44, read) == 0 and q(0x101100 + 52, read) == 0 and
          q(0x101100 + 60, read) == 0, "other IST fields zero")

    # Handoff page v2 static fields/ranges.
    ho = read(0x2005000, PAGE)
    version, = struct.unpack_from("<I", ho, 4)
    magic, = struct.unpack_from("<I", ho, 16)
    count, = struct.unpack_from("<I", ho, 20)
    bitmap_base, bitmap_bytes, bitmap_words = struct.unpack_from("<QQQ", ho, 24)
    win_base, win_count = struct.unpack_from("<QQ", ho, 48)
    check((version, magic, bitmap_base, bitmap_bytes, bitmap_words, win_base, win_count) ==
          (2, 0x444f4c42, 0x2006000, 0x2000, 1024, 0, 32768), "handoff v2 fixed fields")
    ranges = [struct.unpack_from("<QQ", ho, 0x40 + i * 16) for i in range(count)]
    expected_ranges = [
        (0x100000, 0x103000), (0x1000000, 0x1007000),
        (0x2000000, 0x2005000), (0x2005000, 0x2006000),
        (0x2006000, 0x2008000), (0x2008000, 0x2009000), (0x200f000, 0x2014000),
    ] + [(va, va + sz) for va, _o, sz, _f in payload_segs]
    check(ranges == expected_ranges, "handoff reserved ranges exact (boot, tables, stack, mailbox, exc, payload)")
    check(read(0x2008000, 16) == struct.pack("<QQ", 0x2008040, 1), "serial mailbox slice header exact")
    check(struct.unpack_from("<QQ", ho, 0x180) == (0x2006000, 1024), "handoff mutable bitmap header")

    # IDT: five present IST1 interrupt gates; all other gates valid not-present gates.
    present_vecs = {}
    absent_bad = []
    for vec in range(256):
        raw = read(0x102000 + vec * 16, 16)
        off_lo, sel, ist, typ, off_mid, off_hi, rsvd = struct.unpack("<HHBBHII", raw)
        target = off_lo | (off_mid << 16) | (off_hi << 32)
        if vec in (6, 8, 11, 13, 14):
            present_vecs[vec] = (sel, ist, typ, target, rsvd)
        else:
            # P=0, DPL0, type 0xe interrupt gate, selector 8, reserved bytes zero.
            if (typ != 0x0e) or sel != 8 or rsvd != 0:
                absent_bad.append((vec, raw.hex()))
    check(not absent_bad, "all 251 other IDT gates valid not-present interrupt gates")
    expected_handlers = {6: 0x100360, 8: 0x100480, 11: 0x100450, 13: 0x100420, 14: 0x100380}
    for vec, target in expected_handlers.items():
        sel, ist, typ, got_t, rsvd = present_vecs.get(vec, (None, None, None, None, None))
        check((sel, ist, typ, got_t, rsvd) == (8, 1, 0x8e, target, 0),
              f"IDT[{vec}] present 64-bit interrupt gate selector8 IST1 -> {target:#x}")

    # Handlers exact code/ABI and leaf behavior.
    ud = read(0x100360, 10)
    check(ud == bytes.fromhex("89f866ba0105eff4ebfe"), "#UD handler mov eax,edi; out 0x501; hlt")
    for vec, val, name in [(13, 0x48, "GP"), (11, 0x46, "NP"), (8, 0x49, "DF")]:
        h = read(expected_handlers[vec], 13)
        check(h == bytes([0xb8]) + struct.pack("<I", val) + bytes.fromhex("66ba0105eff4ebfe"),
              f"#{name} handler exit value 0x{val:02x} on 0x501")

    pf_code = read(0x100380, 0x80)
    # Trim at the final jmp $ instruction (EB FE) after out/hlt.
    end = pf_code.index(bytes.fromhex("66ba0105eff4ebfe")) + 8
    pf_code = pf_code[:end]
    try:
        ins = decode_pf_handler(pf_code)
        check(True, "PF handler decodes completely as leaf machine code")
        # Verify no stack writes/calls/returns in decoded handler.
        check(all(n[0] in {"mov_eax_rsp", "test_al", "jcc", "jmp", "mov_eax_imm",
                           "mov_rdx_cr2", "mov_rcx_rdx", "shr_rcx_12", "cmp_rcx_imm",
                           "mov_dx_501", "out_dx_eax", "hlt"} for _, n in ins),
              "PF handler uses only leaf classification/output instructions")
        vectors = [
            # (error code, CR2, expected debug value, description)
            (0x00, 0x500000, 0x40, "P=0 not-present"),
            (0x00, 0x2000fe8, 0x43, "P=0 normal guard"),
            (0x00, 0x200f000, 0x43, "P=0 exception guard"),
            (0x00, 0x0000010002000000, 0x40, "64-bit CR2 high bits not guard"),
            (0x10, 0x500000, 0x40, "P=0 precedes I/D"),
            (0x08, 0x500000, 0x44, "P=0 RSVD"),
            (0x18, 0x500000, 0x44, "P=0 RSVD precedes I/D"),
            (0x11, 0x400000, 0x42, "P=1 I/D exec"),
            (0x13, 0x402000, 0x42, "P=1 I/D precedes W"),
            (0x03, 0x402000, 0x41, "P=1 W/R write"),
            (0x0b, 0x402000, 0x44, "P=1 RSVD precedes W"),
            (0x09, 0x500000, 0x44, "P=1 RSVD"),
            (0x05, 0x500000, 0x45, "P=1 other protection"),
        ]
        for ecode, cr2, want, desc in vectors:
            got, _ = emulate_pf(ins, ecode, cr2)
            check(got == want, f"PF oracle {desc}: ecode={ecode:#x} cr2={cr2:#x} -> {got:#x}")
        # Ensure guard compares are 64-bit and occur only after P=0 check.
        names = [n[0] for _, n in ins]
        check("shr_rcx_12" in names and names[:4] == ["mov_eax_rsp", "test_al", "jcc", "test_al"],
              "PF handler checks P=0 before I/D and uses 64-bit guard compare subset")
    except AssertionError as exc:
        check(False, f"PF handler decode/oracle: {exc}")

    # Verify saved boot setup instruction byte sequence (critical controls/order).
    setup_expected_prefix = bytes.fromhex(
        "faa3 00500002 891d08500002 0f011540101000 "  # save eax/ebx, lgdt
        "66b81000 8ed8 8ec0 8ed0 "                     # mov ax,0x10; ds/es/ss
        "66b81800 0f00d8 "                             # ltr 0x18 before paging
        "0f011d60101000 "                              # lidt
        "0f20e0 0d20020000 0f22e0 "                    # cr4 |= PAE|OSFXSR
        "b800000001 0f22d8 "                           # cr3 = PT_VADDR
        "b9800000c0 0f32 0d00090000 0f30 "            # efer |= LME|NXE
        "0f20c0 0d01000180 0f22c0 "                    # cr0 |= PG|WP|PE
        "ea00031000 0800"                              # far jmp 0x08:0x100300
    )
    check(read(0x100010, len(setup_expected_prefix)) == setup_expected_prefix,
          "boot setup key instructions/order exact (LTR before paging; NXE before PG)")
    tramp = read(0x100300, 0x40)
    check(tramp.startswith(bytes.fromhex("fcdbe3 48bc f04f0002 00000000 e9 ee010000")),
          "trampoline initializes stack and jumps to fixed RPC loop at 0x100500")
    rpc = read(0x100500, 0x105)
    exp = bytearray()
    labels: dict[str, int] = {}
    jumps: list[tuple[int, int, str]] = []

    def put(bs: bytes) -> None:
        exp.extend(bs)

    def label(name: str) -> None:
        labels[name] = len(exp)

    def jcc(cc: int, target: str) -> None:
        off = len(exp)
        put(bytes([0x0f, cc, 0, 0, 0, 0]))
        jumps.append((off, 2, target))

    def jmp(target: str) -> None:
        off = len(exp)
        put(bytes([0xe9, 0, 0, 0, 0]))
        jumps.append((off, 1, target))

    def exit_imm(v: int) -> None:
        put(bytes([0xb8]) + struct.pack("<I", v) + bytes.fromhex("66ba0105eff4ebfe"))

    label("loop")
    put(bytes.fromhex("48b8") + struct.pack("<Q", main_va))
    put(bytes.fromhex("ffd00fb6c0"))
    put(bytes.fromhex("48bf") + struct.pack("<Q", 0x2008040))
    put(bytes.fromhex("488b0f4885c9"))
    jcc(0x84, "final")
    put(bytes.fromhex("488b474048ffc048894740483d") + struct.pack("<I", 25800267))
    jcc(0x87, "fatal_limit")
    put(bytes.fromhex("4883f901")); jcc(0x84, "handle_in")
    put(bytes.fromhex("4883f902")); jcc(0x84, "handle_out")
    put(bytes.fromhex("4883f903")); jcc(0x84, "fatal_guest")
    jmp("fatal_unknown")
    label("handle_in")
    put(bytes.fromhex("488b4708483df8030000")); jcc(0x82, "fatal_port")
    put(bytes.fromhex("483dff030000")); jcc(0x87, "fatal_port")
    put(bytes.fromhex("6689c2ec0fb6c04889471848c70700000000"))
    jmp("loop")
    label("handle_out")
    put(bytes.fromhex("488b4708483df8030000")); jcc(0x82, "fatal_port")
    put(bytes.fromhex("483dff030000")); jcc(0x87, "fatal_port")
    put(bytes.fromhex("6689c28a4710ee48c70700000000"))
    jmp("loop")
    label("fatal_limit"); exit_imm(0x7d)
    label("fatal_unknown"); exit_imm(0x7f)
    label("fatal_port"); exit_imm(0x7e)
    label("fatal_guest"); exit_imm(0x7c)
    label("final")
    put(bytes.fromhex("85c0"))
    jcc(0x84, "fatal_guest")
    put(bytes.fromhex("66ba0105eff4ebfe"))
    for off, disp_off, target in jumps:
        delta = labels[target] - (off + (disp_off + 4))
        struct.pack_into("<i", exp, off + disp_off, delta)
    check(len(exp) == 261, f"independent RPC expected template length 261 (got {len(exp)})")
    check(rpc == bytes(exp), "actual 261-byte RPC loop matches independent full encoding/branch model")
    check(rpc.count(0xec) == 1 and rpc.count(0xee) == 1,
          "RPC loop has exactly one in and one out byte (no extra I/O)")

    # Probe control oracle from fixed fixture generator source (no writes).
    ns: dict = {}
    exec(compile((BOOT / "tests/hardening/make_probe_fixtures.py").read_text(),
                 "make_probe_fixtures.py", "exec"), ns)
    probes = ns["PROBES"]
    fault = json.loads((FIX / "fault_abi.json").read_text())
    controls = {c["id"]: c for c in fault["qemu_controls"]}
    required = set(controls) - {"FAULT-UD-OVERFLOW"}
    check(set(probes) == required and "FAULT-GP" in probes,
          "probe generator covers all fixed QEMU controls exactly")
    check(probes["FAULT-GP"][0].startswith(bytes.fromhex("66b828008ed8")),
          "FAULT-GP is out-of-limit DS selector 0x28 (not null SS)")
    check(probes["FAULT-STACK-OVERFLOW"][0] ==
          bytes.fromhex("4881ec00100000c6042400ebf3"),
          "stack-overflow probe steps 4KiB and writes [rsp]")
    # RSP at main entry = STACK_TOP - 8 (call push), four subtracts hits 0x2000fe8.
    check(0x2004ff0 - 8 - 4 * 0x1000 == 0x2000fe8 and
          controls["FAULT-STACK-OVERFLOW"].get("expected_cr2") == "0x2000fe8",
          "stack-overflow expected CR2 = 0x2000fe8 matches trampoline call/stack geometry")
    check(probes["FAULT-NP"][0] == bytes.fromhex("cd81") + ns["SUCCESS"] and
          probes["FAULT-DF"][0] == bytes.fromhex("cd81") + ns["SUCCESS"] and
          probes["FAULT-DF"][1] == "--fixture-df",
          "NP/DF probes use int 0x81; DF fixture mode clears IDT[11] only")
    check(probes["FAULT-RESERVED-PTE"][1] == "--fixture-rsvd" and
          fault["fault_handler_contract"]["reserved_fixture"]["pte_reserved_bit"] == 40,
          "reserved-PTE fixture pins reserved bit 40")
    # Check each generated probe ELF has exact fixed start stub/tail and no 0f05.
    bad_probe = []
    for cid, (code, _opt) in probes.items():
        blob = ns["build_elf"](code)
        if b"\x0f\x05" in blob[0x1000:0x1100]:
            bad_probe.append(cid)
        if blob[0x1000:0x1007] != bytes.fromhex("31ed4883e4f0e8") or \
           blob[0x100b:0x1017] != bytes.fromhex("0f0bf4ebfe") + b"\xcc" * 7 or \
           blob[0x1020:0x1020 + len(code)] != code:
            bad_probe.append(cid + ":stub")
    check(not bad_probe, "all fixed probe ELFs have pinned start stub/tail and no 0f05")

    # Independent check of source-level control script issue (static warning):
    test_sh = (BOOT / "test.sh").read_text()
    qemu_shell_status = 'timeout 8 "$QEMU"' in test_sh and "run_qemu_mem()" in test_sh
    print("INFO boot/test.sh QEMU wrappers still use shell timeout status (no WIFEXITED check):",
          "present" if qemu_shell_status else "absent")
    print(f"independent_v3_static: {len(FAILURES)} failure(s)")
    return 1 if FAILURES else 0


if __name__ == "__main__":
    sys.exit(main())
