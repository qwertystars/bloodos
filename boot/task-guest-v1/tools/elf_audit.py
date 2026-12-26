#!/usr/bin/env python3
"""Independent ELF, instruction-boundary and static-stack checks for guest payloads.

Stdlib-only.  Uses GNU objdump for disassembly-derived static frame sums, but
does not import or call guest-tasks/check_evidence.py and performs its own
ELF byte-copy, decoder and syscall-boundary checks.
"""
import bisect
import re
import struct
import subprocess
from pathlib import Path

PREFIX_LUT = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0,
    32, 32, 32, 32, 32, 32, 32, 32, 96, 96, 96, 96, 96, 96, 96, 96, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 1, 1, 2, 16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 4, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
]
OP1_LUT = [
    9, 9, 9, 9, 2, 6, 0, 0, 9, 9, 9, 9, 2, 6, 0, 14, 9, 9, 9, 9, 2, 6, 0, 0, 9, 9, 9, 9, 2, 6, 0, 0,
    9, 9, 9, 9, 2, 6, 9, 0, 9, 9, 9, 9, 2, 6, 9, 0, 9, 9, 9, 9, 2, 6, 9, 0, 9, 9, 9, 9, 2, 6, 9, 0,
    9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    0, 0, 0, 9, 9, 9, 9, 9, 6, 11, 2, 10, 1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    10, 11, 0, 10, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 20, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 1, 1, 1, 1, 1,
    7, 7, 7, 7, 1, 1, 1, 1, 2, 6, 1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 8, 8, 8, 8, 8, 8, 8, 8,
    10, 10, 3, 1, 0, 0, 10, 11, 4, 1, 3, 1, 1, 2, 0, 1, 9, 9, 9, 9, 0, 0, 0, 1, 9, 9, 9, 19, 9, 19, 9, 19,
    2, 2, 2, 2, 2, 2, 2, 2, 5, 5, 0, 2, 1, 1, 1, 1, 9, 1, 9, 9, 1, 1, 12, 13, 1, 1, 1, 1, 1, 1, 9, 9,
]
MODRM_LUT = [
    1, 1, 1, 1, 0, 5, 1, 1, 2, 2, 2, 2, 3, 2, 2, 2,
    5, 5, 5, 5, 6, 5, 5, 5, 1, 1, 1, 1, 1, 1, 1, 1,
]


class ElfError(ValueError):
    pass


def sha256(path: Path) -> str:
    import hashlib
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _modrm_bytes(code: bytes, at: int) -> int:
    if at >= len(code):
        return 0
    m = code[at]
    v = MODRM_LUT[(((m >> 3) & 0x18) | (m & 7))]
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


def decode_one(code: bytes, at: int = 0):
    """Return (length, status, opcode, (branch_kind, displacement)).

    branch_kind 1=rel8, 2=rel32; status Ok/Truncated/TooLong/Unsupported.
    Fail-closed for unsupported encodings; deliberately linear, not objdump-derived.
    """
    if at >= len(code):
        return 0, "Truncated", 0, None
    rem = len(code) - at
    plimit = len(code) if rem < 15 else at + 15
    p = at
    pf = 0
    while True:
        if p >= plimit:
            return 0, "TooLong", 0, None
        op = code[p]
        x = PREFIX_LUT[op]
        if x == 0:
            break
        add = (x & 64) if (x & 32) else x
        pf = ((pf & 0xBF) | add) & 0xFF
        p += 1
    prefix = p - at
    tag = OP1_LUT[op]
    if tag == 0:
        return 0, "Unsupported", op, None
    op16 = (pf & 66) == 2
    addr32 = bool(pf & 16)
    rexw = bool(pf & 64)
    branch_kind = 0
    branch_disp = 0
    if tag == 14:
        if p + 1 >= len(code):
            return 0, "Truncated", 0x0F00, None
        op2 = code[p + 1]
        opcode = 0x0F00 | op2
        k = _op2_tag(op2)
        if k == 0:
            return 0, "Unsupported", opcode, None
        if k == 3:
            body = 2
        elif k == 4:
            # Reject 66-prefixed near branches: Intel/AMD differ on rel16 vs rel32.
            if op16:
                return 0, "Unsupported", opcode, None
            body = 6
        else:
            m = _modrm_bytes(code, p + 2)
            if m == 0:
                return 0, "Truncated", opcode, None
            body = 2 + m + (1 if k == 2 else 0)
    else:
        opcode = op
        if (9 <= tag <= 13) or tag == 19:
            if op in (0xE8, 0xE9) and op16:
                return 0, "Unsupported", opcode, None
            m = _modrm_bytes(code, p + 1)
            if m == 0:
                return 0, "Truncated", opcode, None
            if tag in (9, 19):
                imm = 0
            elif tag == 10:
                imm = 1
            elif tag == 11:
                imm = 2 if op16 else 4
            elif ((code[p + 1] >> 3) & 7) <= 1:
                imm = 1 if tag == 12 else (2 if op16 else 4)
            else:
                imm = 0
            body = 1 + m + imm
        elif tag <= 5:
            if tag == 5 and op16:
                return 0, "Unsupported", opcode, None
            body = tag
        elif tag == 6:
            body = 3 if op16 else 5
        elif tag == 7:
            body = 5 if addr32 else 9
        elif tag == 8:
            body = 9 if rexw else (3 if op16 else 5)
        else:
            return 0, "Unsupported", opcode, None
    total = prefix + body
    if total > 15:
        return 0, "TooLong", opcode, None
    if total > rem:
        return 0, "Truncated", opcode, None
    if tag == 14 and 0x80 <= op2 <= 0x8F:
        branch_kind = 2
        branch_disp = _sign(struct.unpack_from("<I", code, p + 2)[0], 32)
    elif op in (0xE8, 0xE9):
        branch_kind = 2
        branch_disp = _sign(struct.unpack_from("<I", code, p + 1)[0], 32)
    elif op == 0xEB or 0x70 <= op <= 0x7F or 0xE0 <= op <= 0xE3:
        branch_kind = 1
        branch_disp = _sign(code[p + 1], 8)
    return total, "Ok", opcode, (branch_kind, branch_disp)


def scan_code(code: bytes, base: int):
    """Linear-decode one executable segment; reject syscalls/bad branch targets."""
    starts = []
    targets = []
    at = 0
    count = 0
    while at < len(code):
        ln, err, op, branch = decode_one(code, at)
        if err != "Ok":
            return {"status": err, "at": at + base, "instructions": count}
        if op == 0x0F05:
            return {"status": "Syscall", "at": at + base, "instructions": count}
        starts.append(at + base)
        if branch and branch[0] in (1, 2):
            targets.append(at + base + ln + branch[1])
        at += ln
        count += 1
    start_set = set(starts)
    for target in targets:
        if target < base or target >= base + len(code) or target not in start_set:
            return {"status": "BranchTarget", "at": target, "instructions": count}
    return {"status": "Ok", "at": None, "instructions": count}


def parse_elf64_loads(path: Path):
    b = path.read_bytes()
    if b[:4] != b"\x7fELF" or b[4] != 2 or b[5] != 1:
        raise ElfError("payload not ELF64 little-endian")
    e_type = struct.unpack_from("<H", b, 16)[0]
    if e_type != 2:
        raise ElfError("payload must be ET_EXEC")
    phoff = struct.unpack_from("<Q", b, 32)[0]
    phent, phnum = struct.unpack_from("<HH", b, 54)
    if phent != 56 or not (1 <= phnum <= 32):
        raise ElfError("unexpected ELF64 program header geometry")
    segs = []
    for i in range(phnum):
        off = phoff + i * phent
        p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = \
            struct.unpack_from("<IIQQQQQQ", b, off)
        if p_type == 2:
            raise ElfError("payload has PT_DYNAMIC")
        if p_type == 1:
            if p_vaddr != p_paddr or p_filesz != p_memsz or p_align != 4096:
                raise ElfError("payload PT_LOAD shape mismatch")
            if p_flags & 2:
                raise ElfError("payload has writable PT_LOAD")
            if p_offset % 4096 != 0 or p_offset + p_filesz > len(b):
                raise ElfError("payload PT_LOAD file range invalid")
            segs.append((p_flags, p_offset, p_vaddr, p_filesz))
    if not segs:
        raise ElfError("no payload PT_LOAD")
    for bad in (b"libc.so", b"ld-linux", b"glibc"):
        if bad in b:
            raise ElfError(f"foreign string {bad!r} in payload")
    return b, segs


def check_image(image_path: Path, payload_path: Path):
    img = image_path.read_bytes()
    pay, segs = parse_elf64_loads(payload_path)
    if img[:4] != b"\x7fELF" or img[4] != 1 or img[5] != 1:
        raise ElfError("image not ELF32 little-endian")
    phoff = struct.unpack_from("<I", img, 28)[0]
    phent, phnum = struct.unpack_from("<HH", img, 42)
    if phent != 32 or not (1 <= phnum <= 32):
        raise ElfError("unexpected ELF32 program header geometry")
    first = None
    img_segs = []
    for i in range(phnum):
        off = phoff + i * phent
        vals = struct.unpack_from("<IIIIIIII", img, off)
        p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = vals
        if p_type == 1:
            if p_offset % 4096 != 0 or p_filesz != p_memsz or p_vaddr != p_paddr:
                raise ElfError("image PT_LOAD shape mismatch")
            if p_offset + p_filesz > len(img):
                raise ElfError("image PT_LOAD file range invalid")
            if first is None:
                first = (p_offset, p_flags)
            img_segs.append((p_offset, p_vaddr, p_filesz, p_flags))
    if first != (0x1000, 5):
        raise ElfError("multiboot boot segment layout mismatch")
    magic, flags, checksum = struct.unpack_from("<III", img, 0x1000)
    if magic != 0x1BADB002 or flags != 2 or ((magic + flags + checksum) & 0xFFFFFFFF) != 0:
        raise ElfError("multiboot header invalid")
    by_va = {va: (off, size, fl) for off, va, size, fl in img_segs}
    count = 0
    for flags, off, va, size in segs:
        if va not in by_va:
            raise ElfError("payload segment missing from image")
        ioff, isize, iflags = by_va[va]
        if isize != size or iflags != flags:
            raise ElfError("payload/image segment flags or size differ")
        if img[ioff:ioff + isize] != pay[off:off + size]:
            raise ElfError("payload/image segment bytes differ")
        count += 1
    if count < 1:
        raise ElfError("no payload segments copied into image")
    for bad in (b"libc.so", b"ld-linux", b"glibc"):
        if bad in img:
            raise ElfError(f"foreign string {bad!r} in image")
    return {
        "payload_segments": len(segs),
        "image_segments": len(img_segs),
        "image_bytes": len(img),
        "payload_bytes": len(pay),
    }


def syscall_boundary_audit(payload_path: Path):
    """Independent decode + raw 0f05 location audit on all RX segments."""
    b, segs = parse_elf64_loads(payload_path)
    scans = []
    for flags, off, va, size in segs:
        if flags & 1:
            scans.append(scan_code(b[off:off + size], va))
    bad = [s for s in scans if s["status"] != "Ok"]
    if bad:
        raise ElfError(f"executable segment scan failed: {bad[0]}")
    # Raw 0f05 bytes must not occur at a decoded instruction boundary.
    decoded_starts = {}
    for flags, off, va, size in segs:
        if not (flags & 1):
            continue
        code = b[off:off + size]
        at = 0
        starts = set()
        while at < len(code):
            ln, err, op, _ = decode_one(code, at)
            if err != "Ok":
                raise ElfError(f"decode failed at {va + at}: {err}")
            starts.add(va + at)
            at += ln
        decoded_starts[va] = starts
    raw_hits = []
    for i in range(len(b) - 1):
        if b[i] == 0x0F and b[i + 1] == 0x05:
            va = None
            for flags, off, vaddr, size in segs:
                if off <= i < off + size:
                    va = vaddr + (i - off)
            if va is None:
                continue
            if va in decoded_starts.get(
                    next(v for f, o, v, s in segs if o <= i < o + s), set()):
                raise ElfError(f"0f05 at decoded instruction start {va:#x}")
            raw_hits.append(hex(i))
    return {
        "decoded_syscall_instructions": 0,
        "instructions": sum(s["instructions"] for s in scans),
        "raw_0f05_byte_offsets_noninstruction": sorted(raw_hits, key=lambda x: int(x, 16)),
    }


def objdump_disassembly(payload_path: Path):
    try:
        return subprocess.check_output(
            ["objdump", "-d", str(payload_path)], text=True, stderr=subprocess.DEVNULL)
    except (OSError, subprocess.CalledProcessError) as exc:
        raise ElfError(f"objdump disassembly failed: {exc}") from exc


def _parse_objdump(dis: str):
    insns = []
    for line in dis.splitlines():
        m = re.match(r"\s*([0-9a-f]+):\s+((?:[0-9a-f]{2} )+)\s*(.*)$", line)
        if m:
            insns.append((int(m.group(1), 16), m.group(2).strip(), m.group(3).strip()))
    return insns


def static_stack_analysis(payload_path: Path):
    """Recompute worst-case static frame sum from decode-derived call edges."""
    b = payload_path.read_bytes()
    shoff = struct.unpack_from("<Q", b, 40)[0]
    shents, shnum = struct.unpack_from("<HH", b, 58)
    secs = []
    for i in range(shnum):
        o = shoff + i * shents
        name, typ, flags, addr, off, size, link, info, align, entsize = \
            struct.unpack_from("<IIQQQQIIQQ", b, o)
        secs.append((addr, off, size))

    def read_vaddr(va: int, n: int):
        for addr, off, size in secs:
            if addr <= va < addr + size and off:
                fo = off + (va - addr)
                return b[fo:fo + n]
        return None

    insns = _parse_objdump(objdump_disassembly(payload_path))
    if not insns:
        raise ElfError("objdump produced no decoded instructions")
    starts = []
    for idx, (a, bs, asm) in enumerate(insns):
        if asm.startswith("push") and "%rbp" in asm and idx + 1 < len(insns):
            a2, _, asm2 = insns[idx + 1]
            if a2 == a + 1 and asm2.replace(" ", "").startswith("mov%rsp,%rbp"):
                starts.append(a)
    starts.sort()
    if not starts:
        raise ElfError("cannot locate function prologues")

    def frame_at(start):
        idx = next(i for i, (a, _, _) in enumerate(insns) if a == start)
        asms = [x[2] for x in insns[idx:idx + 20]]
        # Large frames may probe page-by-page before final sub rsp.
        if any("sub" in x and "$0x1000,%rsp" in x for x in asms):
            m = re.search(r"\$0x([0-9a-f]+),%r11", " ; ".join(asms))
            loop = int(m.group(1), 16) if m else 0
            for k in range(1, min(15, len(asms))):
                m2 = re.search(r"\$0x([0-9a-f]+),%rsp", asms[k])
                if m2 and asms[k].startswith("sub") and int(m2.group(1), 16) != 0x1000:
                    return loop + int(m2.group(1), 16)
            return loop
        for x in asms:
            m = re.search(r"sub\s+\$0x([0-9a-f]+),%rsp", x)
            if m:
                return int(m.group(1), 16)
        return 0

    frames = {s: frame_at(s) for s in starts}
    entry = struct.unpack_from("<Q", b, 24)[0]
    main_va = None
    for i, (a, _, _) in enumerate(insns):
        if a == entry:
            for k in range(1, 8):
                if insns[i + k][2].startswith("call"):
                    main_va = int(insns[i + k][2].split()[1], 16)
                    break
            break
    if main_va not in frames:
        raise ElfError("cannot locate decoded entry main")

    callmap = {s: set() for s in starts}
    for a, bs, asm in insns:
        if not asm.startswith("call"):
            continue
        f = starts[bisect.bisect_right(starts, a) - 1]
        tgt = None
        m = re.search(r"call\s+(?:0x)?([0-9a-f]+)", asm)
        if m and not asm.startswith("call *"):
            try:
                tgt = int(m.group(1), 16)
            except ValueError:
                tgt = None
        elif "#" in asm:
            mm = re.search(r"# 0x([0-9a-f]+)", asm)
            if mm:
                raw = read_vaddr(int(mm.group(1), 16), 8)
                if raw:
                    tgt = struct.unpack("<Q", raw)[0]
        if tgt in frames:
            callmap[f].add(tgt)

    def depth(f, active):
        if f in active:
            return 0, [], True
        active = active | {f}
        best = (frames.get(f, 0), [f], False)
        for c in sorted(callmap.get(f, ())):
            d, path, cyc = depth(c, active)
            if frames.get(f, 0) + d > best[0]:
                best = (frames.get(f, 0) + d, [f] + path, cyc)
            elif cyc:
                best = (best[0], best[1], True)
        return best

    total, path, saw_cycle = depth(main_va, set())
    available = 0x2004FF0 - 0x2001000
    return {
        "function_count": len(starts),
        "max_frame_sum_bytes": total,
        "path": [hex(x) for x in path],
        "path_frames_sub_rsp": [frames[x] for x in path],
        "estimated_call_overhead_bytes": 16 * (len(path) - 1),
        "estimated_reserved_upper_bytes": total + 16 * (len(path) - 1),
        "cyclic_call_edges_skipped": saw_cycle,
        "available_stack_bytes": available,
    }
