#!/usr/bin/env python3
"""Independent lightweight model of published VM/ELF/placement/memory contracts.

No Blood compiler, build, QEMU, host scope, Git write, or external scratch is used.
This oracle is intentionally separate from this overlay's `reference_model_test.py`
and models packed 2-bit bitmap words, ET_DYN bias placement, guard collisions, checked
overflow, unaligned zero-fill accounting, permission ceilings/W^X, and atomic rollback.
"""

from __future__ import annotations

import struct
import sys

PAGE = 0x1000
U64_MAX = 0xFFFFFFFFFFFFFFFF
USER_ADDR_LIMIT = 0x0000800000000000
MAX_GUARD_PAGES = 16
MAX_LOAD_SEGMENTS = 16
MAX_PROGRAM_HEADERS = 64
MAX_INTERPRETER_BYTES = 256
MAX_RESERVATIONS = 64
FRAMES_PER_WORD = 32
WORD_BYTES = 8
PT_LOAD = 1
PT_INTERP = 3
PF_X = 1
PF_W = 2
PF_R = 4
ET_EXEC = 2
ET_DYN = 3
STATE_UNAVAILABLE = 0
STATE_FREE = 1
STATE_ALLOCATED = 2


class ContractError(Exception):
    def __init__(self, name: str):
        super().__init__(name)
        self.name = name


def fail(name: str):
    raise ContractError(name)


def checked_add(a: int, b: int):
    return None if b > U64_MAX - a else a + b


def page_down(x: int) -> int:
    return x & ~(PAGE - 1) & U64_MAX


def page_up(x: int):
    if x > U64_MAX - (PAGE - 1):
        return None
    return (x + PAGE - 1) & ~(PAGE - 1) & U64_MAX


def is_power_of_two(x: int) -> bool:
    return x != 0 and (x & (x - 1)) == 0


def ranges_overlap(a0: int, a1: int, b0: int, b1: int) -> bool:
    return a0 < b1 and b0 < a1


def flags_supported(flags: int) -> bool:
    return (flags & ~(PF_R | PF_W | PF_X)) == 0


def flags_write_exec(flags: int) -> bool:
    return bool(flags & PF_W) and bool(flags & PF_X)


class ElfError(Exception):
    def __init__(self, name: str):
        super().__init__(name)
        self.name = name


def elf_fail(name: str):
    raise ElfError(name)


def elf_bytes(e_type: int, entry: int, phdrs: list[tuple[int, int, int, int, int, int, int]], size: int = 0x100) -> bytes:
    """Build a bounded ELF64 LE x86-64 metadata prefix with PT_LOAD headers.

    phdr tuple: (flags, offset, vaddr, filesz, memsz, align, p_type optional?)
    """
    b = bytearray(size)
    struct.pack_into("<I", b, 0, 0x464C457F)
    b[4], b[5], b[6], b[7] = 2, 1, 1, 0
    struct.pack_into("<H", b, 16, e_type)
    struct.pack_into("<H", b, 18, 62)
    struct.pack_into("<I", b, 20, 1)
    struct.pack_into("<Q", b, 24, entry)
    struct.pack_into("<Q", b, 32, 64)
    struct.pack_into("<Q", b, 40, 0)
    struct.pack_into("<I", b, 48, 0)
    struct.pack_into("<H", b, 52, 64)
    struct.pack_into("<H", b, 54, 56)
    struct.pack_into("<H", b, 56, len(phdrs))
    struct.pack_into("<H", b, 58, 64)
    struct.pack_into("<H", b, 60, 0)
    struct.pack_into("<H", b, 62, 0)
    for i, (flags, offset, vaddr, filesz, memsz, align) in enumerate(phdrs):
        at = 64 + i * 56
        struct.pack_into("<I", b, at, PT_LOAD)
        struct.pack_into("<I", b, at + 4, flags)
        struct.pack_into("<Q", b, at + 8, offset)
        struct.pack_into("<Q", b, at + 16, vaddr)
        struct.pack_into("<Q", b, at + 24, 0)
        struct.pack_into("<Q", b, at + 32, filesz)
        struct.pack_into("<Q", b, at + 40, memsz)
        struct.pack_into("<Q", b, at + 48, align)
    return bytes(b)


def validate_elf(b: bytes, file_len: int) -> dict:
    if file_len < 64:
        elf_fail("TruncatedHeader")
    if len(b) > file_len:
        elf_fail("InvalidFileLength")
    if len(b) < 64:
        elf_fail("MetadataTruncated")
    if b[0:4] != b"\x7fELF":
        elf_fail("BadMagic")
    if b[4] != 2 or b[5] != 1:
        elf_fail("NotElf64LittleEndian")
    if b[6] != 1:
        elf_fail("BadIdentVersion")
    if b[7] not in (0, 3) or b[8] != 0 or any(b[i] != 0 for i in range(9, 16)):
        elf_fail("UnsupportedOsAbi")
    e_type = struct.unpack_from("<H", b, 16)[0]
    if e_type not in (ET_EXEC, ET_DYN):
        elf_fail("UnsupportedType")
    if struct.unpack_from("<H", b, 18)[0] != 62:
        elf_fail("UnsupportedMachine")
    if struct.unpack_from("<I", b, 20)[0] != 1:
        elf_fail("UnsupportedVersion")
    entry = struct.unpack_from("<Q", b, 24)[0]
    phoff = struct.unpack_from("<Q", b, 32)[0]
    if struct.unpack_from("<I", b, 48)[0] != 0:
        elf_fail("UnsupportedFlags")
    if struct.unpack_from("<H", b, 52)[0] != 64:
        elf_fail("BadHeaderSize")
    if struct.unpack_from("<H", b, 54)[0] != 56:
        elf_fail("BadProgramHeaderSize")
    phnum = struct.unpack_from("<H", b, 56)[0]
    if phnum == 0:
        elf_fail("NoLoadSegments")
    if phnum > MAX_PROGRAM_HEADERS:
        elf_fail("TooManyProgramHeaders")
    if phoff < 64 or phoff > file_len:
        elf_fail("BadProgramHeaderRange")
    ph_bytes = phnum * 56
    if ph_bytes > file_len - phoff:
        elf_fail("BadProgramHeaderRange")
    ph_end = phoff + ph_bytes
    if ph_end > len(b):
        elf_fail("MetadataTruncated")
    segments = []
    interp = {"present": False, "file_offset": 0, "length": 0}
    for i in range(phnum):
        at = phoff + i * 56
        p_type = struct.unpack_from("<I", b, at)[0]
        p_flags = struct.unpack_from("<I", b, at + 4)[0]
        p_offset = struct.unpack_from("<Q", b, at + 8)[0]
        p_vaddr = struct.unpack_from("<Q", b, at + 16)[0]
        p_filesz = struct.unpack_from("<Q", b, at + 32)[0]
        p_memsz = struct.unpack_from("<Q", b, at + 40)[0]
        p_align = struct.unpack_from("<Q", b, at + 48)[0]
        if p_type == PT_LOAD:
            if len(segments) >= MAX_LOAD_SEGMENTS:
                elf_fail("TooManyLoadSegments")
            if not flags_supported(p_flags):
                elf_fail("BadSegmentPermissions")
            if flags_write_exec(p_flags):
                elf_fail("WritableExecutableSegment")
            if p_memsz == 0:
                elf_fail("EmptySegment")
            if p_filesz > p_memsz:
                elf_fail("BadSegmentSizes")
            if p_offset > U64_MAX - p_filesz:
                elf_fail("SegmentFileRange")
            if p_offset + p_filesz > file_len:
                elf_fail("SegmentFileRange")
            if p_vaddr > U64_MAX - p_memsz:
                elf_fail("SegmentAddressOverflow")
            vend = p_vaddr + p_memsz
            if vend > USER_ADDR_LIMIT:
                elf_fail("SegmentAddressLimit")
            if p_align not in (0, 1):
                if not is_power_of_two(p_align) or p_vaddr % p_align != p_offset % p_align:
                    elf_fail("MisalignedSegment")
            if (p_vaddr & (PAGE - 1)) != (p_offset & (PAGE - 1)):
                elf_fail("MisalignedSegment")
            if segments and segments[-1]["vaddr"] >= p_vaddr:
                elf_fail("UnsortedSegments")
            segments.append({
                "file_offset": p_offset, "vaddr": p_vaddr, "file_size": p_filesz,
                "mem_size": p_memsz, "align": p_align, "flags": p_flags,
            })
        elif p_type == PT_INTERP:
            if interp["present"]:
                elf_fail("DuplicateInterpreter")
            elf_fail("InterpreterUnsupportedInReviewFixtures")
    if not segments:
        elf_fail("NoLoadSegments")
    if not any(s["flags"] & PF_X for s in segments):
        elf_fail("NoExecutableSegment")
    for i, si in enumerate(segments):
        si_start = page_down(si["vaddr"])
        si_end = page_up(si["vaddr"] + si["mem_size"])
        for sj in segments[i + 1:]:
            sj_start = page_down(sj["vaddr"])
            sj_end = page_up(sj["vaddr"] + sj["mem_size"])
            if ranges_overlap(si_start, si_end, sj_start, sj_end):
                elf_fail("OverlappingSegments")
    has_entry = entry != 0
    if e_type == ET_EXEC:
        if not has_entry:
            elf_fail("MissingEntry")
        if not entry_in_exec_file_segment(entry, segments):
            elf_fail("EntryOutsideSegment")
    else:
        if interp["present"] and not has_entry:
            elf_fail("MissingEntry")
        if has_entry and not entry_in_exec_file_segment(entry, segments):
            elf_fail("EntryOutsideSegment")
    min_v = segments[0]["vaddr"]
    max_v = segments[0]["vaddr"] + segments[0]["mem_size"]
    total = 0
    for s in segments:
        min_v = min(min_v, s["vaddr"])
        max_v = max(max_v, s["vaddr"] + s["mem_size"])
        if s["mem_size"] > U64_MAX - total:
            elf_fail("SegmentAddressOverflow")
        total += s["mem_size"]
    span_start = page_down(min_v)
    span_end = page_up(max_v)
    if span_end is None:
        elf_fail("SegmentAddressOverflow")
    return {
        "kind": "Dyn" if e_type == ET_DYN else "Exec",
        "osabi": b[7], "entry": entry, "has_entry": has_entry, "interpreter": interp,
        "segment_count": len(segments), "segments": segments,
        "min_vaddr": min_v, "max_vaddr": max_v,
        "span_start": span_start, "span_end": span_end, "total_mem_bytes": total,
    }


def entry_in_exec_file_segment(entry: int, segments: list[dict]) -> bool:
    return any((s["flags"] & PF_X) and s["file_size"] > 0
               and s["vaddr"] <= entry < s["vaddr"] + s["file_size"]
               for s in segments)


def analyze_plan(plan: dict, file_len: int, require_file_backed: bool = True) -> dict:
    if plan["segment_count"] == 0 or plan["segment_count"] > MAX_LOAD_SEGMENTS:
        fail("InvalidPlan")
    if plan["osabi"] not in (0, 3):
        fail("InvalidPlan")
    # no interpreter fixtures; absent metadata must be zero
    interp = plan["interpreter"]
    if interp["present"] or interp["file_offset"] or interp["length"]:
        fail("InvalidPlan")
    if plan["kind"] == "Exec" and not plan["has_entry"]:
        fail("InvalidPlan")
    if plan["has_entry"] != (plan["entry"] != 0):
        fail("InvalidPlan")
    alignment = PAGE
    min_vaddr = U64_MAX
    max_vaddr = 0
    min_page = U64_MAX
    max_page = 0
    content_bytes = 0
    mapped_bytes = 0
    max_file_end = 0
    page_total = 0
    has_exec = False
    all_exec_file_backed = True
    page_counts = [0] * 16
    page_starts = [0] * 16
    page_flags = [0] * 16
    for i in range(plan["segment_count"]):
        s = plan["segments"][i]
        if s["mem_size"] == 0 or s["file_size"] > s["mem_size"]:
            fail("InvalidPlan")
        if not flags_supported(s["flags"]):
            fail("InvalidPlan")
        if flags_write_exec(s["flags"]):
            fail("WriteExecDenied")
        if s["flags"] & PF_X:
            has_exec = True
            if s["file_size"] == 0:
                if require_file_backed:
                    fail("ExecutableNotFileBacked")
                all_exec_file_backed = False
        if i > 0 and plan["segments"][i - 1]["vaddr"] >= s["vaddr"]:
            fail("InvalidPlan")
        if s["file_offset"] > U64_MAX - s["file_size"]:
            fail("ArithmeticOverflow")
        file_end = s["file_offset"] + s["file_size"]
        if file_end > file_len:
            fail("FileLengthMismatch")
        max_file_end = max(max_file_end, file_end)
        if s["vaddr"] > U64_MAX - s["mem_size"]:
            fail("ArithmeticOverflow")
        vend = s["vaddr"] + s["mem_size"]
        if vend > USER_ADDR_LIMIT:
            fail("InvalidPlan")
        if s["align"] not in (0, 1):
            if not is_power_of_two(s["align"]):
                fail("InvalidPlan")
            if s["vaddr"] % s["align"] != s["file_offset"] % s["align"]:
                fail("InvalidPlan")
            alignment = max(alignment, s["align"])
        if (s["vaddr"] & (PAGE - 1)) != (s["file_offset"] & (PAGE - 1)):
            fail("InvalidPlan")
        ps = page_down(s["vaddr"])
        pe = page_up(vend)
        if pe is None:
            fail("ArithmeticOverflow")
        if pe <= ps or (pe - ps) % PAGE:
            fail("InvalidPlan")
        seg_pages = (pe - ps) // PAGE
        min_page = min(min_page, ps)
        max_page = max(max_page, pe)
        min_vaddr = min(min_vaddr, s["vaddr"])
        max_vaddr = max(max_vaddr, vend)
        if mapped_bytes > U64_MAX - (pe - ps):
            fail("ArithmeticOverflow")
        mapped_bytes += pe - ps
        if content_bytes > U64_MAX - s["mem_size"]:
            fail("ArithmeticOverflow")
        content_bytes += s["mem_size"]
        if page_total > U64_MAX - seg_pages:
            fail("ArithmeticOverflow")
        page_total += seg_pages
        page_counts[i] = seg_pages
        page_starts[i] = ps
        page_flags[i] = s["flags"]
    if not has_exec:
        fail("InvalidPlan")
    for i in range(plan["segment_count"]):
        si = plan["segments"][i]
        si_start = page_down(si["vaddr"])
        si_end = page_up(si["vaddr"] + si["mem_size"])
        for j in range(i + 1, plan["segment_count"]):
            sj = plan["segments"][j]
            sj_start = page_down(sj["vaddr"])
            sj_end = page_up(sj["vaddr"] + sj["mem_size"])
            if ranges_overlap(si_start, si_end, sj_start, sj_end):
                fail("InvalidPlan")
    if plan["has_entry"] and not entry_in_exec_file_segment(plan["entry"], plan["segments"][:plan["segment_count"]]):
        fail("InvalidPlan")
    for i in range(plan["segment_count"], MAX_LOAD_SEGMENTS):
        s = plan["segments"][i] if i < len(plan["segments"]) else None
        if s is not None and any(s[k] != 0 for k in ("file_offset", "vaddr", "file_size", "mem_size", "align", "flags")):
            fail("InvalidPlan")
    if plan["span_start"] != min_page or plan["span_end"] != max_page or min_page >= max_page:
        fail("InvalidPlan")
    if plan["min_vaddr"] != min_vaddr or plan["max_vaddr"] != max_vaddr:
        fail("InvalidPlan")
    if plan["total_mem_bytes"] != content_bytes or max_file_end > file_len:
        fail("InvalidPlan")
    return {
        "alignment": alignment, "content_bytes": content_bytes, "mapped_bytes": mapped_bytes,
        "page_total": page_total, "page_counts": page_counts,
        "page_starts": page_starts, "page_flags": page_flags,
        "all_exec_file_backed": all_exec_file_backed,
    }


def place(plan: dict, file_len: int, window: tuple[int, int], policy: dict, reservations: list[tuple[int, int]]) -> dict:
    # Validate plan using the same checks as analyze_plan (subset needed by fixtures).
    facts = analyze_plan(plan, file_len, require_file_backed=False)
    w0, w1 = window
    if w0 >= w1 or (w0 & (PAGE - 1)) or (w1 & (PAGE - 1)) or w1 > USER_ADDR_LIMIT:
        fail("InvalidWindow")
    if len(reservations) > MAX_RESERVATIONS:
        fail("TooManyReservations")
    for r0, r1 in reservations:
        if r0 >= r1 or (r0 & (PAGE - 1)) or (r1 & (PAGE - 1)) or r1 > USER_ADDR_LIMIT:
            fail("InvalidReservation")
    if policy["executable"] == "RequireFileBacked" and not facts["all_exec_file_backed"]:
        fail("ExecutableNotFileBacked")
    if file_len > policy["max_file_bytes"]:
        fail("FileBudgetExceeded")
    if facts["content_bytes"] > policy["max_memory_bytes"] or facts["mapped_bytes"] > policy["max_memory_bytes"]:
        fail("MemoryBudgetExceeded")
    if plan["kind"] == "Exec":
        map_start, map_end = plan["span_start"], plan["span_end"]
        if map_start < w0 or map_end > w1:
            fail("OutOfWindow")
        for r0, r1 in reservations:
            if ranges_overlap(map_start, map_end, r0, r1):
                fail("FixedPlacementConflict")
        entry = plan["entry"] if plan["has_entry"] else 0
        if plan["has_entry"] and not (map_start <= entry < map_end):
            fail("InvalidPlan")
        return placement(map_start, map_end, entry, plan, file_len, facts, 0)

    if plan["span_end"] > w1 - w0:
        fail("WindowTooSmall")
    min_bias = w0
    max_bias = w1 - plan["span_end"]
    if min_bias > max_bias:
        fail("WindowTooSmall")
    if not is_power_of_two(facts["alignment"]):
        fail("UnplaceableAlignment")
    mask = facts["alignment"] - 1
    if min_bias > U64_MAX - mask:
        fail("UnplaceableAlignment")
    candidate = (min_bias + mask) & ~mask
    if candidate == 0:
        candidate = facts["alignment"]
    had_candidate = False
    placed_bias = None
    while candidate <= max_bias and placed_bias is None:
        had_candidate = True
        map_start = checked_add(candidate, plan["span_start"])
        map_end = checked_add(candidate, plan["span_end"])
        if map_start is None or map_end is None:
            fail("ArithmeticOverflow")
        if map_start < w0 or map_end > w1:
            fail("ArithmeticOverflow")
        blocked = False
        jump_target = 0
        for r0, r1 in reservations:
            if ranges_overlap(map_start, map_end, r0, r1):
                blocked = True
                target = r1 - plan["span_start"]
                jump_target = max(jump_target, target)
        if not blocked:
            placed_bias = candidate
        else:
            if jump_target > U64_MAX - mask:
                fail("ArithmeticOverflow")
            nxt = (jump_target + mask) & ~mask
            if nxt <= candidate:
                fail("ArithmeticOverflow")
            candidate = nxt
    if placed_bias is None:
        fail("NoFeasibleBias" if had_candidate else "UnplaceableAlignment")
    map_start = placed_bias + plan["span_start"]
    map_end = placed_bias + plan["span_end"]
    if plan["has_entry"]:
        entry = placed_bias + plan["entry"]
        if not (map_start <= entry < map_end):
            fail("InvalidPlan")
    else:
        entry = 0
    return placement(map_start, map_end, entry, plan, file_len, facts, placed_bias)


def placement(map_start: int, map_end: int, entry: int, plan: dict, file_len: int, facts: dict, bias: int) -> dict:
    return {
        "kind": plan["kind"], "alignment": facts["alignment"], "bias": bias,
        "entry": entry, "has_entry": plan["has_entry"], "map_start": map_start,
        "map_end": map_end, "file_bytes": file_len, "content_bytes": facts["content_bytes"],
        "mapped_bytes": facts["mapped_bytes"], "segment_count": plan["segment_count"],
    }


def verify_placement(plan: dict, placement: dict, layout: dict, file_len: int):
    if placement["file_bytes"] != file_len or placement["segment_count"] != plan["segment_count"]:
        fail("PlacementMismatch")
    if placement["content_bytes"] != layout["content_bytes"] or placement["mapped_bytes"] != layout["mapped_bytes"]:
        fail("PlacementMismatch")
    if placement["alignment"] != layout["alignment"] or placement["alignment"] < PAGE or not is_power_of_two(placement["alignment"]):
        fail("PlacementMismatch")
    if placement["has_entry"] != plan["has_entry"]:
        fail("PlacementMismatch")
    if (placement["map_start"] >= placement["map_end"]
            or (placement["map_start"] & (PAGE - 1)) or (placement["map_end"] & (PAGE - 1))):
        fail("PlacementMismatch")
    if plan["kind"] == "Exec":
        if placement["kind"] != "Exec":
            fail("PlacementMismatch")
        if placement["bias"] != 0:
            fail("PlacementMismatch")
        if placement["map_start"] != plan["span_start"] or placement["map_end"] != plan["span_end"]:
            fail("PlacementMismatch")
        if placement["entry"] != plan["entry"]:
            fail("PlacementMismatch")
        if plan["has_entry"] and not (placement["map_start"] <= placement["entry"] < placement["map_end"]):
            fail("PlacementMismatch")
    else:
        if placement["kind"] != "Dyn":
            fail("PlacementMismatch")
        bias = placement["bias"]
        if bias == 0 or bias % placement["alignment"] != 0:
            fail("PlacementMismatch")
        map_start = checked_add(bias, plan["span_start"])
        map_end = checked_add(bias, plan["span_end"])
        if map_start is None or map_end is None:
            fail("ArithmeticOverflow")
        if map_start != placement["map_start"] or map_end != placement["map_end"]:
            fail("PlacementMismatch")
        if bias >= placement["map_end"]:
            fail("PlacementMismatch")
        if plan["has_entry"]:
            mapped_entry = checked_add(bias, plan["entry"])
            if mapped_entry is None:
                fail("ArithmeticOverflow")
            if mapped_entry != placement["entry"] or not (placement["map_start"] <= placement["entry"] < placement["map_end"]):
                fail("PlacementMismatch")
        elif placement["entry"] != 0:
            fail("PlacementMismatch")


def blank_page():
    return {
        "vaddr": 0, "paddr": 0, "read": False, "write": False, "execute": False,
        "file_offset": 0, "file_bytes": 0, "zero_prefix": 0, "zero_suffix": 0,
    }


def blank_guard():
    return {"start": 0, "end": 0, "page_count": 0}


def permissions_from_flags(flags: int) -> dict:
    if not flags_supported(flags):
        fail("InvalidPlan")
    if flags_write_exec(flags):
        fail("WriteExecDenied")
    return {"read": bool(flags & PF_R), "write": bool(flags & PF_W), "execute": bool(flags & PF_X)}


def prepare(plan: dict, placement: dict, file_len: int, window: tuple[int, int],
            policy: dict, reservations: list[tuple[int, int]],
            pages: list[dict], guards: list[dict]) -> dict:
    if not flags_supported(policy["allowed_flags"]):
        fail("InvalidPolicy")
    before = policy["guard_before_pages"]
    after = policy["guard_after_pages"]
    if before > MAX_GUARD_PAGES or after > MAX_GUARD_PAGES:
        fail("GuardLimitExceeded")
    if before > U64_MAX - after:
        fail("ArithmeticOverflow")
    if before + after > MAX_GUARD_PAGES:
        fail("GuardLimitExceeded")
    layout = analyze_plan(plan, file_len)
    verify_placement(plan, placement, layout, file_len)
    w0, w1 = window
    if w0 >= w1 or (w0 & (PAGE - 1)) or (w1 & (PAGE - 1)) or w1 > USER_ADDR_LIMIT:
        fail("InvalidWindow")
    if len(reservations) > MAX_RESERVATIONS:
        fail("TooManyReservations")
    for r0, r1 in reservations:
        if r0 >= r1 or (r0 & (PAGE - 1)) or (r1 & (PAGE - 1)) or r1 > USER_ADDR_LIMIT:
            fail("InvalidReservation")
    if placement["map_start"] < w0 or placement["map_end"] > w1:
        fail("OutOfWindow")
    if plan["kind"] == "Dyn":
        if placement["bias"] < w0 or placement["bias"] >= w1:
            fail("OutOfWindow")
    for r0, r1 in reservations:
        if ranges_overlap(placement["map_start"], placement["map_end"], r0, r1):
            fail("ReservationConflict")
    for i in range(plan["segment_count"]):
        flags = layout["page_flags"][i]
        if (flags & policy["allowed_flags"]) != flags:
            fail("PermissionDenied")
        effective = flags & policy["allowed_flags"]
        if flags_write_exec(effective):
            fail("WriteExecDenied")
    if layout["page_total"] == 0:
        fail("InvalidPlan")
    if layout["page_total"] > policy["max_pages"]:
        fail("PageBudgetExceeded")
    if layout["page_total"] > len(pages):
        fail("OutputTooSmall")
    guard_count = int(before > 0) + int(after > 0)
    if guard_count > len(guards):
        fail("GuardBufferTooSmall")
    before_bytes = before * PAGE
    after_bytes = after * PAGE
    before_start = before_end = after_start = after_end = 0
    if before > 0:
        if before_bytes > placement["map_start"]:
            fail("GuardOutOfWindow")
        before_start = placement["map_start"] - before_bytes
        before_end = placement["map_start"]
        if before_start < w0:
            fail("GuardOutOfWindow")
    if after > 0:
        end = checked_add(placement["map_end"], after_bytes)
        if end is None:
            fail("ArithmeticOverflow")
        if end > w1:
            fail("GuardOutOfWindow")
        after_start = placement["map_end"]
        after_end = end
    for r0, r1 in reservations:
        if before > 0 and ranges_overlap(before_start, before_end, r0, r1):
            fail("GuardConflict")
        if after > 0 and ranges_overlap(after_start, after_end, r0, r1):
            fail("GuardConflict")

    # All checks passed; mutate outputs.
    new_pages = []
    for i in range(plan["segment_count"]):
        s = plan["segments"][i]
        effective = layout["page_flags"][i] & policy["allowed_flags"]
        perms = permissions_from_flags(effective)
        link_va = layout["page_starts"][i]
        page_va = placement["bias"] + link_va
        seg_file_end = s["vaddr"] + s["file_size"]
        for k in range(layout["page_counts"][i]):
            link_end = link_va + PAGE
            zero_prefix = s["vaddr"] - link_va if (k == 0 and s["vaddr"] > link_va) else 0
            file_start_va = s["vaddr"] if s["vaddr"] > link_va else link_va
            file_bytes = 0
            if not (seg_file_end <= file_start_va or file_start_va >= link_end):
                avail_file = seg_file_end - file_start_va
                avail_page = link_end - file_start_va
                file_bytes = min(avail_file, avail_page)
            zero_suffix = PAGE - zero_prefix - file_bytes
            file_offset = (s["file_offset"] + (file_start_va - s["vaddr"])) if file_bytes > 0 else 0
            new_pages.append({
                "vaddr": page_va, "paddr": 0,
                "read": perms["read"], "write": perms["write"], "execute": perms["execute"],
                "file_offset": file_offset, "file_bytes": file_bytes,
                "zero_prefix": zero_prefix, "zero_suffix": zero_suffix,
            })
            link_va += PAGE
            page_va += PAGE
    for i, p in enumerate(new_pages):
        pages[i] = p
    gi = 0
    if before > 0:
        guards[gi] = {"start": before_start, "end": before_end, "page_count": before}
        gi += 1
    if after > 0:
        guards[gi] = {"start": after_start, "end": after_end, "page_count": after}
        gi += 1
    return {
        "kind": plan["kind"], "bias": placement["bias"], "entry": placement["entry"],
        "has_entry": placement["has_entry"], "map_start": placement["map_start"],
        "map_end": placement["map_end"], "page_count": layout["page_total"],
        "guard_count": guard_count,
    }


def bitmap_words(frame_count: int) -> int:
    return frame_count // FRAMES_PER_WORD + (1 if frame_count % FRAMES_PER_WORD else 0)


def storage_bytes_for_words(words: int) -> int:
    if words > U64_MAX // WORD_BYTES:
        fail("StorageOverflow")
    return words * WORD_BYTES


def pages_for_bytes(n: int) -> int:
    pages, rem = divmod(n, PAGE)
    if rem == 0:
        return pages
    if pages == U64_MAX:
        fail("StorageOverflow")
    return pages + 1


def storage_for_words(base: int, words: int) -> dict:
    if base % PAGE != 0:
        fail("BadStorage")
    raw = storage_bytes_for_words(words)
    pages = pages_for_bytes(raw)
    if pages == 0:
        fail("BadStorage")
    if pages > U64_MAX // PAGE:
        fail("StorageOverflow")
    nbytes = pages * PAGE
    if base > U64_MAX - nbytes:
        fail("StorageOverflow")
    return {"base": base, "bytes": nbytes}


class MemoryAllocator:
    def __init__(self):
        self.base_addr = 0
        self.frame_total = 0
        self.free_total = 0
        self.allocated_total = 0
        self.cursor = 0
        self.ready = False

    def init_from_entries(self, state: list[int], base: int, frame_count: int, entries: list[tuple[int, int, int]]):
        if base % PAGE != 0 or frame_count == 0:
            fail("BadWindow")
        if frame_count > (U64_MAX - base) // PAGE:
            fail("WindowOverflow")
        if len(state) < bitmap_words(frame_count):
            fail("BitmapTooSmall")
        for eb, el, _ in entries:
            if el > U64_MAX - eb:
                fail("MapRangeOverflow")
        for i in range(len(state)):
            state[i] = 0
        self.base_addr = base
        self.frame_total = frame_count
        self.free_total = 0
        self.allocated_total = 0
        self.cursor = 0
        self.ready = True
        for eb, el, kind in entries:
            if kind != 1 or el == 0:
                continue
            end = eb + el
            first_abs = eb // PAGE + (1 if eb % PAGE else 0)
            end_abs = end // PAGE
            base_frame = self.base_addr // PAGE
            window_end = base_frame + self.frame_total
            lo = max(first_abs, base_frame)
            hi = min(end_abs, window_end)
            for abs_frame in range(lo, hi):
                idx = abs_frame - base_frame
                if self._get(state, idx) == STATE_UNAVAILABLE:
                    self._set(state, idx, STATE_FREE)
                    self.free_total += 1
        for eb, el, kind in entries:
            if kind == 1 or el == 0:
                continue
            end = eb + el
            first_abs = eb // PAGE
            end_abs = end // PAGE + (1 if end % PAGE else 0)
            base_frame = self.base_addr // PAGE
            window_end = base_frame + self.frame_total
            lo = max(first_abs, base_frame)
            hi = min(end_abs, window_end)
            for abs_frame in range(lo, hi):
                idx = abs_frame - base_frame
                if self._get(state, idx) == STATE_FREE:
                    self._set(state, idx, STATE_UNAVAILABLE)
                    self.free_total -= 1

    def is_initialized(self) -> bool:
        return self.ready

    def free_count(self) -> int:
        return self.free_total

    def allocated_count(self) -> int:
        return self.allocated_total

    def _check(self, state: list[int]):
        if not self.ready:
            fail("Uninitialized")
        if len(state) < bitmap_words(self.frame_total):
            fail("BitmapTooSmall")

    def _get(self, state: list[int], idx: int) -> int:
        word = idx // FRAMES_PER_WORD
        shift = (idx % FRAMES_PER_WORD) * 2
        return (state[word] >> shift) & 3

    def _set(self, state: list[int], idx: int, value: int):
        word = idx // FRAMES_PER_WORD
        shift = (idx % FRAMES_PER_WORD) * 2
        mask = U64_MAX ^ (3 << shift)
        state[word] = ((state[word] & mask) | ((value & 3) << shift)) & U64_MAX

    def _run_free(self, state: list[int], start: int, count: int) -> bool:
        return all(self._get(state, start + k) == STATE_FREE for k in range(count))

    def allocate_frames(self, state: list[int], count: int, align: int) -> int:
        self._check(state)
        if count == 0:
            fail("EmptyRequest")
        if align < PAGE or (align & (align - 1)) != 0:
            fail("BadAlignment")
        if count > self.free_total:
            fail("OutOfMemory")
        start_limit = self.frame_total - count
        idx = self.cursor
        scanned = 0
        while scanned < self.frame_total:
            candidate = self.base_addr + idx * PAGE
            if ((candidate & (align - 1)) == 0) and idx <= start_limit and self._run_free(state, idx, count):
                for k in range(count):
                    self._set(state, idx + k, STATE_ALLOCATED)
                self.allocated_total += count
                self.free_total -= count
                nxt = idx + count
                self.cursor = nxt if nxt < self.frame_total else 0
                return candidate
            idx = 0 if idx + 1 == self.frame_total else idx + 1
            scanned += 1
        fail("OutOfMemory")

    def allocate_frame(self, state: list[int]) -> int:
        return self.allocate_frames(state, 1, PAGE)

    def free_frame(self, state: list[int], addr: int):
        self._check(state)
        if addr % PAGE != 0:
            fail("UnalignedAddress")
        if addr < self.base_addr:
            fail("OutOfWindow")
        frame_off = (addr - self.base_addr) // PAGE
        if frame_off >= self.frame_total:
            fail("OutOfWindow")
        if self._get(state, frame_off) != STATE_ALLOCATED:
            fail("NotAllocated")
        self._set(state, frame_off, STATE_FREE)
        self.allocated_total -= 1
        self.free_total += 1
        if frame_off < self.cursor:
            self.cursor = frame_off

    def frame_state(self, state: list[int], addr: int) -> str:
        self._check(state)
        if addr % PAGE != 0:
            fail("UnalignedAddress")
        if addr < self.base_addr:
            fail("OutOfWindow")
        frame_off = (addr - self.base_addr) // PAGE
        if frame_off >= self.frame_total:
            fail("OutOfWindow")
        v = self._get(state, frame_off)
        return "Free" if v == STATE_FREE else "Allocated" if v == STATE_ALLOCATED else "Unavailable"


def mapping_allocate(plan: dict, pages: list[dict], alloc: MemoryAllocator, state: list[int]):
    if plan["page_count"] == 0 or plan["map_start"] >= plan["map_end"] \
            or (plan["map_start"] & (PAGE - 1)) or (plan["map_end"] & (PAGE - 1)):
        fail("InvalidPlan")
    if plan["page_count"] > len(pages):
        fail("OutputTooSmall")
    prev = 0
    for i in range(plan["page_count"]):
        pg = pages[i]
        if (pg["vaddr"] & (PAGE - 1)) or pg["vaddr"] < plan["map_start"] or pg["vaddr"] >= plan["map_end"]:
            fail("InvalidPlan")
        if i > 0 and prev >= pg["vaddr"]:
            fail("InvalidPlan")
        partial = checked_add(pg["file_bytes"], pg["zero_prefix"])
        if partial is None:
            fail("ArithmeticOverflow")
        total = checked_add(partial, pg["zero_suffix"])
        if total is None:
            fail("ArithmeticOverflow")
        if total != PAGE:
            fail("InvalidPlan")
        if pg["write"] and pg["execute"]:
            fail("WriteExecDenied")
        if pg["paddr"] != 0:
            fail("AlreadyMapped")
        prev = pg["vaddr"]
    if not alloc.ready:
        fail("AllocatorUninitialized")
    if alloc.free_total < plan["page_count"]:
        fail("OutOfMemory")
    idx = 0
    allocated = 0
    ok = True
    failure = "OutOfMemory"
    while idx < plan["page_count"] and ok:
        try:
            addr = alloc.allocate_frame(state)
            pages[idx]["paddr"] = addr
            idx += 1
            allocated += 1
            if addr == 0 or addr % PAGE != 0:
                ok = False
                failure = "BadFrame"
        except ContractError as e:
            ok = False
            failure = "OutOfMemory" if e.name == "OutOfMemory" else "AllocatorError"
    if not ok:
        rb_ok = True
        j = allocated
        while j > 0:
            j -= 1
            addr = pages[j]["paddr"]
            pages[j]["paddr"] = 0
            try:
                alloc.free_frame(state, addr)
            except ContractError:
                rb_ok = False
        if not rb_ok:
            fail("RollbackFailed")
        fail(failure)


# ---------------------------------------------------------------------------
# Deterministic fixtures and negative controls
# ---------------------------------------------------------------------------

def tiny_exec_plan(page_size_seg_mem: int = 0x1200) -> tuple[dict, int, bytes]:
    b = elf_bytes(ET_EXEC, 0x400000, [(PF_R | PF_X, 0, 0x400000, 0x100, page_size_seg_mem, 0x1000)])
    return validate_elf(b, 0x100), 0x100, b


def tiny_exec_placement(plan: dict, file_len: int, window=(0x300000, 0x500000),
                         reservations=((0x300000, 0x301000),)):
    return place(plan, file_len, window, {
        "max_file_bytes": file_len, "max_memory_bytes": 0x5000,
        "executable": "RequireFileBacked",
    }, list(reservations))


def expect_err(name: str, fn):
    try:
        fn()
    except ContractError as err:
        assert err.name == name, f"expected {name}, got {err.name}"
        return
    raise AssertionError(f"expected {name}, got success")


def sentinel_outputs(np=4, ng=2):
    pages = [blank_page() for _ in range(np)]
    guards = [blank_guard() for _ in range(ng)]
    pages[0].update(vaddr=0x11111000, paddr=0x22222000, read=True, write=True, execute=True,
                    file_offset=0x3333, file_bytes=0x11, zero_prefix=0x22, zero_suffix=0x33)
    guards[0].update(start=0x44444000, end=0x44445000, page_count=7)
    return pages, guards


def assert_sentinels(pages, guards):
    assert pages[0] == {
        "vaddr": 0x11111000, "paddr": 0x22222000, "read": True, "write": True, "execute": True,
        "file_offset": 0x3333, "file_bytes": 0x11, "zero_prefix": 0x22, "zero_suffix": 0x33,
    }
    assert guards[0] == {"start": 0x44444000, "end": 0x44445000, "page_count": 7}


def test_fixture_partial_allocation_across_bitmap_words():
    plan, file_len, _ = tiny_exec_plan(0x3000)
    placed = tiny_exec_placement(plan, file_len)
    pages = [blank_page() for _ in range(4)]
    guards = [blank_guard() for _ in range(2)]
    mp = prepare(plan, placed, file_len, (0x300000, 0x500000), {
        "allowed_flags": 7, "max_pages": 4, "guard_before_pages": 0, "guard_after_pages": 0,
    }, [(0x300000, 0x301000)], pages, guards)
    assert mp["page_count"] == 3 and mp["map_start"] == 0x400000 and mp["map_end"] == 0x403000

    alloc = MemoryAllocator()
    state = [0, 0]
    base, count = 0x1000, 36
    alloc.init_from_entries(state, base, count, [(base, count * PAGE, 1)])
    assert state == [0x5555555555555555, 0x55]
    assert alloc.free_count() == count and alloc.allocated_count() == 0
    # Corrupt the packed bitmap across BOTH words: only frame 31 (word 0) and frame 32
    # (word 1) remain marked free, while free_count still claims 36.
    state[0] = 1 << 62
    state[1] = 1
    corrupted = list(state)
    expect_err("OutOfMemory", lambda: mapping_allocate(mp, pages, alloc, state))
    # The guest must observe the rollback, not just the error code.
    assert state == corrupted, f"bitmap words not restored: {state} != {corrupted}"
    assert alloc.free_count() == 36 and alloc.allocated_count() == 0
    assert all(p["paddr"] == 0 for p in pages), "page paddr fields must all be cleared"
    assert alloc.frame_state(state, base + 31 * PAGE) == "Free"
    assert alloc.frame_state(state, base + 32 * PAGE) == "Free"
    assert alloc.frame_state(state, base + 0 * PAGE) == "Unavailable"
    assert alloc.frame_state(state, base + 33 * PAGE) == "Unavailable"


def test_fixture_placement_bias():
    window = (0x300000, 0x500000)
    reservation = [(0x300000, 0x301000)]
    # Positive ET_DYN bias: reservation at window start forces the first aligned bias
    # after it, and entry/page vaddrs must be bias + link-time addresses.
    b = elf_bytes(ET_DYN, 0x10, [(PF_R | PF_X, 0, 0, 0x100, 0x100, 0x1000)])
    plan = validate_elf(b, 0x100)
    assert plan["span_start"] == 0 and plan["span_end"] == 0x1000
    placed = place(plan, 0x100, window, {
        "max_file_bytes": 0x100, "max_memory_bytes": 0x1000, "executable": "RequireFileBacked",
    }, reservation)
    assert placed["bias"] == 0x301000 and placed["map_start"] == 0x301000
    assert placed["map_end"] == 0x302000 and placed["entry"] == 0x301010
    pages = [blank_page() for _ in range(4)]
    guards = [blank_guard() for _ in range(2)]
    mp = prepare(plan, placed, 0x100, window, {
        "allowed_flags": 7, "max_pages": 4, "guard_before_pages": 0, "guard_after_pages": 0,
    }, reservation, pages, guards)
    assert mp["kind"] == "Dyn" and mp["bias"] == 0x301000 and mp["entry"] == 0x301010
    assert mp["has_entry"] and mp["map_start"] == 0x301000 and mp["map_end"] == 0x302000
    assert mp["page_count"] == 1 and mp["guard_count"] == 0
    pg = pages[0]
    assert pg["vaddr"] == 0x301000, "ET_DYN page vaddr must include placement bias"
    assert pg["paddr"] == 0 and pg["read"] and pg["execute"] and not pg["write"]
    assert pg["file_offset"] == 0 and pg["file_bytes"] == 0x100
    assert pg["zero_prefix"] == 0 and pg["zero_suffix"] == 0xF00

    # 2 MiB segment alignment must produce a 2 MiB-aligned positive bias.
    b2 = elf_bytes(ET_DYN, 0, [(PF_R | PF_X, 0, 0, 0x100, 0x100, 0x200000)])
    plan2 = validate_elf(b2, 0x100)
    placed2 = place(plan2, 0x100, (0x300000, 0x800000), {
        "max_file_bytes": 0x100, "max_memory_bytes": 0x1000, "executable": "RequireFileBacked",
    }, [])
    assert placed2["alignment"] == 0x200000 and placed2["bias"] == 0x400000
    pages2 = [blank_page() for _ in range(4)]
    mp2 = prepare(plan2, placed2, 0x100, (0x300000, 0x800000), {
        "allowed_flags": 7, "max_pages": 4, "guard_before_pages": 0, "guard_after_pages": 0,
    }, [], pages2, [blank_guard() for _ in range(2)])
    assert mp2["bias"] == 0x400000 and pages2[0]["vaddr"] == 0x400000

    # Negative forged ET_DYN placements must fail PlacementMismatch atomically.
    for label, bad in (
        ("zero bias", {**placed, "bias": 0}),
        ("unaligned bias", {**placed, "bias": 0x301100}),
        ("wrong map_start", {**placed, "map_start": 0x302000}),
        ("wrong map_end", {**placed, "map_end": 0x303000}),
        ("wrong entry", {**placed, "entry": placed["entry"] + 1}),
        ("wrong kind", {**placed, "kind": "Exec"}),
    ):
        p, g = sentinel_outputs()
        expect_err("PlacementMismatch", lambda bad=bad: prepare(
            plan, bad, 0x100, window, {
                "allowed_flags": 7, "max_pages": 4,
                "guard_before_pages": 0, "guard_after_pages": 0,
            }, reservation, p, g))
        assert_sentinels(p, g)
        assert label

    # Forged bias + span_start overflow in placement verification.
    ob = elf_bytes(ET_DYN, 0, [(PF_R | PF_X, 0, 0x1000, 0x100, 0x1000, 0x1000)])
    oplan = validate_elf(ob, 0x100)
    # validate_elf keeps span_start=0x1000, span_end=0x2000, total=0x1000.
    bad_place = {
        "kind": "Dyn", "alignment": 0x1000, "bias": 0xFFFFFFFFFFFFF000,
        "entry": 0, "has_entry": False, "map_start": 0x1000, "map_end": 0x2000,
        "file_bytes": 0x100, "content_bytes": 0x1000, "mapped_bytes": 0x1000,
        "segment_count": 1,
    }
    p, g = sentinel_outputs()
    expect_err("ArithmeticOverflow", lambda: prepare(
        oplan, bad_place, 0x100, window, {
            "allowed_flags": 7, "max_pages": 4,
            "guard_before_pages": 0, "guard_after_pages": 0,
        }, reservation, p, g))
    assert_sentinels(p, g)


def test_fixture_guard_collisions():
    plan, file_len, _ = tiny_exec_plan()
    placed = tiny_exec_placement(plan, file_len)
    window = (0x300000, 0x500000)
    safe = [(0x300000, 0x301000)]

    # After-guard collision with a reservation; sentinel outputs unchanged.
    for label, before, after, reservations, w, want in (
        ("after guard conflict", 0, 2, [(0x403000, 0x404000)], window, "GuardConflict"),
        ("before guard conflict", 1, 0, [(0x3FF000, 0x400000)], window, "GuardConflict"),
        ("after guard window overflow", 0, 1, safe, (0x400000, 0x402000), "GuardOutOfWindow"),
        ("before guard window confinement", 1, 0, safe, (0x400000, 0x500000), "GuardOutOfWindow"),
    ):
        p, g = sentinel_outputs()
        expect_err(want, lambda before=before, after=after, reservations=reservations, w=w: prepare(
            plan, placed, file_len, w, {
                "allowed_flags": 7, "max_pages": 4,
                "guard_before_pages": before, "guard_after_pages": after,
            }, reservations, p, g))
        assert_sentinels(p, g)
        assert label

    # Boundary: total 16 guard pages accepted (8 before + 8 after).
    p = [blank_page() for _ in range(4)]
    g = [blank_guard() for _ in range(2)]
    mp = prepare(plan, placed, file_len, window, {
        "allowed_flags": 7, "max_pages": 4, "guard_before_pages": 8, "guard_after_pages": 8,
    }, safe, p, g)
    assert mp["guard_count"] == 2
    assert g[0] == {"start": 0x3F8000, "end": 0x400000, "page_count": 8}
    assert g[1] == {"start": 0x402000, "end": 0x40A000, "page_count": 8}

    # Total 17 and single-side 17 fail atomically.
    for before, after in ((9, 8), (17, 0), (0, 17)):
        p, g = sentinel_outputs()
        expect_err("GuardLimitExceeded", lambda before=before, after=after: prepare(
            plan, placed, file_len, window, {
                "allowed_flags": 7, "max_pages": 4,
                "guard_before_pages": before, "guard_after_pages": after,
            }, safe, p, g))
        assert_sentinels(p, g)

    # Guard underflow: map at 0x1000 with 2 guard pages before.
    lb = elf_bytes(ET_EXEC, 0x1000, [(PF_R | PF_X, 0, 0x1000, 0x100, 0x100, 0x1000)])
    low_plan = validate_elf(lb, 0x100)
    low_placed = place(low_plan, 0x100, (0, 0x10000), {
        "max_file_bytes": 0x100, "max_memory_bytes": 0x1000, "executable": "RequireFileBacked",
    }, [])
    p, g = sentinel_outputs()
    expect_err("GuardOutOfWindow", lambda: prepare(
        low_plan, low_placed, 0x100, (0, 0x10000), {
            "allowed_flags": 7, "max_pages": 4,
            "guard_before_pages": 2, "guard_after_pages": 0,
        }, [], p, g))
    assert_sentinels(p, g)

    # Output/guard buffers too small: sentinel outputs unchanged.
    p, g = sentinel_outputs(np=1, ng=2)
    expect_err("OutputTooSmall", lambda: prepare(
        plan, placed, file_len, window, {
            "allowed_flags": 7, "max_pages": 4, "guard_before_pages": 1, "guard_after_pages": 2,
        }, safe, p, g))
    assert_sentinels(p, g)
    p, g = sentinel_outputs(np=4, ng=1)
    expect_err("GuardBufferTooSmall", lambda: prepare(
        plan, placed, file_len, window, {
            "allowed_flags": 7, "max_pages": 4, "guard_before_pages": 1, "guard_after_pages": 2,
        }, safe, p, g))
    assert_sentinels(p, g)


def test_fixture_overflow():
    window = (0x300000, 0x500000)
    safe = [(0x300000, 0x301000)]
    policy = {"allowed_flags": 7, "max_pages": 4, "guard_before_pages": 0, "guard_after_pages": 0}
    # Forged plan file range overflow.
    segs = [{
        "file_offset": (U64_MAX - 0x100), "vaddr": 0, "file_size": 0x200, "mem_size": 0x200,
        "align": 0x1000, "flags": PF_R | PF_X,
    }]
    plan = {
        "kind": "Dyn", "osabi": 0, "entry": 0, "has_entry": False, "interpreter": {
            "present": False, "file_offset": 0, "length": 0},
        "segment_count": 1, "segments": segs,
        "min_vaddr": 0, "max_vaddr": 0x200, "span_start": 0, "span_end": 0x1000,
        "total_mem_bytes": 0x200,
    }
    p, g = sentinel_outputs()
    expect_err("ArithmeticOverflow", lambda: prepare(
        plan, {**placed_template(), "file_bytes": 0x1000}, 0x1000, window, policy, safe, p, g))
    assert_sentinels(p, g)

    # Forged plan vaddr + mem_size overflow.
    segs2 = [{
        "file_offset": 0, "vaddr": 0xFFFFFFFFFFFFF000, "file_size": 0x100, "mem_size": 0x2000,
        "align": 0x1000, "flags": PF_R | PF_X,
    }]
    plan2 = {
        "kind": "Dyn", "osabi": 0, "entry": 0, "has_entry": False, "interpreter": {
            "present": False, "file_offset": 0, "length": 0},
        "segment_count": 1, "segments": segs2,
        "min_vaddr": 0xFFFFFFFFFFFFF000, "max_vaddr": U64_MAX,
        "span_start": 0xFFFFFFFFFFFFF000, "span_end": 0,
        "total_mem_bytes": 0x2000,
    }
    p, g = sentinel_outputs()
    expect_err("ArithmeticOverflow", lambda: prepare(
        plan2, {**placed_template(), "file_bytes": 0x100}, 0x100, window, policy, safe, p, g))
    assert_sentinels(p, g)

    # Forged page descriptor sum overflow before allocation.
    pplan, pfile, _ = tiny_exec_plan()
    pplaced = tiny_exec_placement(pplan, pfile)
    pages = [blank_page() for _ in range(4)]
    guards = [blank_guard() for _ in range(2)]
    mp = prepare(pplan, pplaced, pfile, window, policy, safe, pages, guards)
    alloc = MemoryAllocator()
    state = [0]
    alloc.init_from_entries(state, 0x1000, 5, [(0x1000, 0x5000, 1)])
    state_before = list(state)
    pages[0]["file_bytes"] = U64_MAX
    pages[0]["zero_prefix"] = 1
    pages[0]["zero_suffix"] = 0
    expect_err("ArithmeticOverflow", lambda: mapping_allocate(mp, pages, alloc, state))
    assert state == state_before and alloc.free_count() == 5 and alloc.allocated_count() == 0
    assert all(pg["paddr"] == 0 for pg in pages)

    # Memory-contract overflow controls: storage rounding overflow and window overflow.
    expect_err("StorageOverflow", lambda: storage_for_words(0, U64_MAX // 8))
    alloc2 = MemoryAllocator()
    state2 = [0x123456789ABCDEF0]
    expect_err("WindowOverflow", lambda: alloc2.init_from_entries(
        state2, 0xFFFFFFFFFFFFF000, 2, [(0xFFFFFFFFFFFFF000, 0x1000, 1)]))
    assert state2 == [0x123456789ABCDEF0] and not alloc2.ready


def placed_template():
    return {
        "kind": "Dyn", "alignment": 0x1000, "bias": 0, "entry": 0, "has_entry": False,
        "map_start": 0, "map_end": 0x1000, "file_bytes": 0, "content_bytes": 0,
        "mapped_bytes": 0, "segment_count": 0,
    }


def test_fixture_zero_fill():
    window = (0x300000, 0x500000)
    safe = [(0x300000, 0x301000)]
    policy = {"allowed_flags": 7, "max_pages": 4, "guard_before_pages": 0, "guard_after_pages": 0}

    # Unaligned first page: non-zero zero_prefix, file_bytes, zero_suffix.
    b = elf_bytes(ET_EXEC, 0x400123, [(PF_R | PF_X, 0x123, 0x400123, 0x100, 0x200, 0x1000)])
    plan = validate_elf(b, 0x400)
    placed = place(plan, 0x400, window, {
        "max_file_bytes": 0x400, "max_memory_bytes": 0x1000, "executable": "RequireFileBacked",
    }, safe)
    pages = [blank_page() for _ in range(4)]
    guards = [blank_guard() for _ in range(2)]
    mp = prepare(plan, placed, 0x400, window, policy, safe, pages, guards)
    assert mp["page_count"] == 1 and mp["map_start"] == 0x400000
    pg = pages[0]
    assert pg["vaddr"] == 0x400000
    assert pg["read"] and pg["execute"] and not pg["write"]
    assert pg["file_offset"] == 0x123 and pg["file_bytes"] == 0x100
    assert pg["zero_prefix"] == 0x123 and pg["zero_suffix"] == 0xDDD
    assert pg["file_bytes"] + pg["zero_prefix"] + pg["zero_suffix"] == PAGE
    assert pg["vaddr"] % PAGE == 0

    # Multi-page crossing/tail/BSS with unaligned segment start.
    b2 = elf_bytes(ET_EXEC, 0x400100, [(PF_R | PF_X, 0x100, 0x400100, 0x1200, 0x2400, 0x1000)])
    plan2 = validate_elf(b2, 0x1300)
    placed2 = place(plan2, 0x1300, window, {
        "max_file_bytes": 0x1300, "max_memory_bytes": 0x3000, "executable": "RequireFileBacked",
    }, safe)
    pages2 = [blank_page() for _ in range(4)]
    mp2 = prepare(plan2, placed2, 0x1300, window, policy, safe, pages2, [blank_guard() for _ in range(2)])
    assert mp2["page_count"] == 3
    assert [pages2[i]["vaddr"] for i in range(3)] == [0x400000, 0x401000, 0x402000]
    assert (pages2[0]["file_offset"], pages2[0]["file_bytes"], pages2[0]["zero_prefix"],
            pages2[0]["zero_suffix"]) == (0x100, 0xF00, 0x100, 0)
    assert (pages2[1]["file_offset"], pages2[1]["file_bytes"], pages2[1]["zero_prefix"],
            pages2[1]["zero_suffix"]) == (0x1000, 0x300, 0, 0xD00)
    assert (pages2[2]["file_offset"], pages2[2]["file_bytes"], pages2[2]["zero_prefix"],
            pages2[2]["zero_suffix"]) == (0, 0, 0, 0x1000)
    for i in range(3):
        assert pages2[i]["file_bytes"] + pages2[i]["zero_prefix"] + pages2[i]["zero_suffix"] == PAGE

    # Negative forged zero-fill sums refuse allocation before mutation.
    pplan, pfile, _ = tiny_exec_plan()
    pplaced = tiny_exec_placement(pplan, pfile)
    for mutation in (
        {"zero_suffix": 0xF01},
        {"zero_prefix": 1, "zero_suffix": 0xF00},
        {"file_bytes": 0x101, "zero_suffix": 0xEFE},
    ):
        pages3 = [blank_page() for _ in range(4)]
        guards3 = [blank_guard() for _ in range(2)]
        mp3 = prepare(pplan, pplaced, pfile, window, policy, safe, pages3, guards3)
        alloc = MemoryAllocator()
        state = [0]
        alloc.init_from_entries(state, 0x1000, 5, [(0x1000, 0x5000, 1)])
        before = list(state)
        pages3[0].update(mutation)
        expect_err("InvalidPlan", lambda: mapping_allocate(mp3, pages3, alloc, state))
        assert state == before and alloc.free_count() == 5 and alloc.allocated_count() == 0
        assert all(pg["paddr"] == 0 for pg in pages3)


def test_fixture_permission_errors():
    window = (0x300000, 0x500000)
    safe = [(0x300000, 0x301000)]
    # Mixed RX + RW image.
    b = elf_bytes(ET_EXEC, 0x400000, [
        (PF_R | PF_X, 0, 0x400000, 0x100, 0x100, 0x1000),
        (PF_R | PF_W, 0x1000, 0x401000, 0x100, 0x100, 0x1000),
    ])
    plan = validate_elf(b, 0x1100)
    placed = place(plan, 0x1100, window, {
        "max_file_bytes": 0x1100, "max_memory_bytes": 0x2000, "executable": "RequireFileBacked",
    }, safe)
    for allowed in (PF_R | PF_X, PF_R | PF_W, 0, PF_R):
        p, g = sentinel_outputs()
        expect_err("PermissionDenied", lambda allowed=allowed: prepare(
            plan, placed, 0x1100, window, {
                "allowed_flags": allowed, "max_pages": 4,
                "guard_before_pages": 0, "guard_after_pages": 0,
            }, safe, p, g))
        assert_sentinels(p, g)
    # Invalid policy flag bits.
    p, g = sentinel_outputs()
    expect_err("InvalidPolicy", lambda: prepare(
        plan, placed, 0x1100, window, {
            "allowed_flags": PF_R | PF_W | PF_X | 8, "max_pages": 4,
            "guard_before_pages": 0, "guard_after_pages": 0,
        }, safe, p, g))
    assert_sentinels(p, g)
    # Exact ceiling admits and yields RX + RW descriptors.
    pages = [blank_page() for _ in range(4)]
    guards = [blank_guard() for _ in range(2)]
    mp = prepare(plan, placed, 0x1100, window, {
        "allowed_flags": PF_R | PF_W | PF_X, "max_pages": 4,
        "guard_before_pages": 0, "guard_after_pages": 0,
    }, safe, pages, guards)
    assert mp["page_count"] == 2
    assert pages[0]["read"] and pages[0]["execute"] and not pages[0]["write"]
    assert pages[1]["read"] and pages[1]["write"] and not pages[1]["execute"]

    # Direct permission helper refusals and values.
    expect_err("InvalidPlan", lambda: permissions_from_flags(8))
    expect_err("WriteExecDenied", lambda: permissions_from_flags(PF_R | PF_W | PF_X))
    expect_err("WriteExecDenied", lambda: permissions_from_flags(PF_W | PF_X))
    assert permissions_from_flags(PF_R | PF_X) == {"read": True, "write": False, "execute": True}

    # Forged W+X load plan and BSS-only executable metadata (even with placement opt-in).
    wx_plan = {
        "kind": "Dyn", "osabi": 0, "entry": 0, "has_entry": False, "interpreter": {
            "present": False, "file_offset": 0, "length": 0},
        "segment_count": 1,
        "segments": [{
            "file_offset": 0, "vaddr": 0, "file_size": 0x100, "mem_size": 0x100,
            "align": 0x1000, "flags": PF_R | PF_W | PF_X,
        }],
        "min_vaddr": 0, "max_vaddr": 0x100, "span_start": 0, "span_end": 0x1000,
        "total_mem_bytes": 0x100,
    }
    p, g = sentinel_outputs()
    expect_err("WriteExecDenied", lambda: prepare(
        wx_plan, {**placed_template(), "file_bytes": 0x1000}, 0x1000, window, {
            "allowed_flags": 7, "max_pages": 4,
            "guard_before_pages": 0, "guard_after_pages": 0,
        }, safe, p, g))
    assert_sentinels(p, g)

    bss_b = elf_bytes(ET_DYN, 0, [(PF_X, 0, 0, 0, 0x100, 0x1000)])
    bss_plan = validate_elf(bss_b, 0x100)
    bss_placed = place(bss_plan, 0x100, window, {
        "max_file_bytes": 0x100, "max_memory_bytes": 0x1000, "executable": "AllowBssOnlyExec",
    }, safe)
    p, g = sentinel_outputs()
    expect_err("ExecutableNotFileBacked", lambda: prepare(
        bss_plan, bss_placed, 0x100, window, {
            "allowed_flags": 7, "max_pages": 4,
            "guard_before_pages": 0, "guard_after_pages": 0,
        }, safe, p, g))
    assert_sentinels(p, g)

    # Forged W+X page descriptor refuses before any frame allocation.
    pplan, pfile, _ = tiny_exec_plan()
    pplaced = tiny_exec_placement(pplan, pfile)
    pagesx = [blank_page() for _ in range(4)]
    mpx = prepare(pplan, pplaced, pfile, window, {
        "allowed_flags": 7, "max_pages": 4,
        "guard_before_pages": 0, "guard_after_pages": 0,
    }, safe, pagesx, [blank_guard() for _ in range(2)])
    alloc = MemoryAllocator()
    state = [0]
    alloc.init_from_entries(state, 0x1000, 5, [(0x1000, 0x5000, 1)])
    before = list(state)
    pagesx[1]["write"] = True
    pagesx[1]["execute"] = True
    expect_err("WriteExecDenied", lambda: mapping_allocate(mpx, pagesx, alloc, state))
    assert state == before and alloc.free_count() == 5 and alloc.allocated_count() == 0
    assert all(pg["paddr"] == 0 for pg in pagesx)


TESTS = [
    ("fixture partial allocation rollback across bitmap words", test_fixture_partial_allocation_across_bitmap_words),
    ("fixture ET_DYN placement bias and forged placement refusals", test_fixture_placement_bias),
    ("fixture guard collisions, bounds, and atomic outputs", test_fixture_guard_collisions),
    ("fixture checked overflow and memory storage overflow", test_fixture_overflow),
    ("fixture zero-fill accounting and forged sums", test_fixture_zero_fill),
    ("fixture permission ceiling/W^X/BSS-only refusals", test_fixture_permission_errors),
]


def main() -> int:
    failed = 0
    for name, fn in TESTS:
        try:
            fn()
            print(f"PASS {name}")
        except Exception as err:  # noqa: BLE001 - report all fixture failures
            failed += 1
            print(f"FAIL {name}: {type(err).__name__}: {err}")
    print("scope=independent Python contract oracle only; no Blood compiler/build/QEMU/scope")
    print(f"review_model_tests={len(TESTS)} failed={failed}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
