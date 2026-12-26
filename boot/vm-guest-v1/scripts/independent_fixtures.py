#!/usr/bin/env python3
"""Independent lightweight fixtures for the team-vm-fix guest poststate contract.

No Blood compiler, guest run, QEMU, host scope, Git write, or external scratch is
used. This is intentionally separate from this overlay's reference_model_test.py and
model_tests.py; it models the published mapping-plan and packed-bitmap
contracts directly enough to check guest-visible poststate for rollback, ET_DYN
bias, zero-fill, guards, permissions, and checked overflow.
"""

from __future__ import annotations

import sys

PAGE = 0x1000
U64_MAX = 0xFFFFFFFFFFFFFFFF
USER_ADDR_LIMIT = 0x0000800000000000
PF_X, PF_W, PF_R = 1, 2, 4
ET_EXEC, ET_DYN = 2, 3
STATE_UNAVAILABLE, STATE_FREE, STATE_ALLOCATED = 0, 1, 2


class FixtureError(Exception):
    def __init__(self, name: str):
        super().__init__(name)
        self.name = name


def fail(name: str):
    raise FixtureError(name)


def checked_add(a: int, b: int) -> int:
    if b > U64_MAX - a:
        fail("ArithmeticOverflow")
    return a + b


def page_down(x: int) -> int:
    return x & ~(PAGE - 1)


def page_up(x: int) -> int:
    return checked_add(x, PAGE - 1) & ~(PAGE - 1)


def checked_mul(a: int, b: int) -> int:
    if a != 0 and b > U64_MAX // a:
        fail("ArithmeticOverflow")
    return a * b


def is_power_of_two(x: int) -> bool:
    return x != 0 and (x & (x - 1)) == 0


def overlap(a0: int, a1: int, b0: int, b1: int) -> bool:
    return a0 < b1 and b0 < a1


def sentinel_page() -> dict:
    return {
        "vaddr": 0x1111000, "paddr": 0x2222000,
        "permissions": {"read": True, "write": True, "execute": False},
        "file_offset": 0x333, "file_bytes": 0x444,
        "zero_prefix": 0x555, "zero_suffix": 0x666,
    }


def sentinel_guard() -> dict:
    return {"start": 0x7777000, "end": 0x7788000, "page_count": 3}


def blank_page() -> dict:
    return {
        "vaddr": 0, "paddr": 0,
        "permissions": {"read": False, "write": False, "execute": False},
        "file_offset": 0, "file_bytes": 0, "zero_prefix": 0, "zero_suffix": 0,
    }


def blank_guard() -> dict:
    return {"start": 0, "end": 0, "page_count": 0}


class BitmapAllocator:
    """Packed 2-bit frame states in caller-owned u64 words."""

    def __init__(self, frame_count: int, base: int = 0x1000):
        self.base = base
        self.frame_count = frame_count
        self.words = [0] * ((frame_count + 31) // 32)
        for i in range(frame_count):
            self.words[i // 32] |= STATE_FREE << ((i % 32) * 2)
        self.free_count = frame_count
        self.allocated_count = 0
        self.cursor = 0

    def state_at(self, idx: int) -> int:
        return (self.words[idx // 32] >> ((idx % 32) * 2)) & 3

    def set_state(self, idx: int, value: int) -> None:
        w = idx // 32
        shift = (idx % 32) * 2
        self.words[w] = (self.words[w] & (U64_MAX ^ (3 << shift))) | ((value & 3) << shift)

    def allocate_frame(self):
        if self.free_count <= 0:
            fail("OutOfMemory")
        for k in range(self.frame_count):
            idx = (self.cursor + k) % self.frame_count
            if self.state_at(idx) == STATE_FREE:
                self.set_state(idx, STATE_ALLOCATED)
                self.allocated_count += 1
                self.free_count -= 1
                self.cursor = (idx + 1) % self.frame_count
                return self.base + idx * PAGE
        fail("OutOfMemory")

    def free_frame(self, addr: int) -> None:
        if addr % PAGE != 0 or addr < self.base:
            fail("MemoryOutOfWindow")
        idx = (addr - self.base) // PAGE
        if idx < 0 or idx >= self.frame_count or self.state_at(idx) != STATE_ALLOCATED:
            fail("MemoryNotAllocated")
        self.set_state(idx, STATE_FREE)
        self.allocated_count -= 1
        self.free_count += 1
        if idx < self.cursor:
            self.cursor = idx

    def frame_state(self, addr: int) -> int:
        if addr % PAGE != 0 or addr < self.base:
            fail("MemoryOutOfWindow")
        idx = (addr - self.base) // PAGE
        if idx < 0 or idx >= self.frame_count:
            fail("MemoryOutOfWindow")
        return self.state_at(idx)


def make_segment(flags: int, offset: int, vaddr: int, filesz: int, memsz: int,
                 align: int = PAGE) -> dict:
    return {"flags": flags, "offset": offset, "vaddr": vaddr,
            "filesz": filesz, "memsz": memsz, "align": align}


def make_plan(segments: list[dict], kind=ET_EXEC, entry=0, has_entry=True,
              bss_only=False) -> dict:
    if not segments:
        fail("InvalidPlan")
    alignment = PAGE
    min_vaddr = U64_MAX
    max_vaddr = 0
    min_page = U64_MAX
    max_page = 0
    content = 0
    mapped = 0
    page_total = 0
    has_exec = False
    for i, s in enumerate(segments):
        if s["memsz"] == 0 or s["filesz"] > s["memsz"]:
            fail("InvalidPlan")
        if s["flags"] & ~7 or ((s["flags"] & PF_W) and (s["flags"] & PF_X)):
            fail("WriteExecDenied" if (s["flags"] & ~7) == 0 else "InvalidPlan")
        if i > 0 and segments[i - 1]["vaddr"] >= s["vaddr"]:
            fail("InvalidPlan")
        if s["offset"] > U64_MAX - s["filesz"]:
            fail("ArithmeticOverflow")
        if s["vaddr"] > U64_MAX - s["memsz"]:
            fail("ArithmeticOverflow")
        vend = s["vaddr"] + s["memsz"]
        if vend > USER_ADDR_LIMIT:
            fail("InvalidPlan")
        if s["flags"] & PF_X:
            has_exec = True
            if s["filesz"] == 0:
                if bss_only:
                    continue
                fail("ExecutableNotFileBacked")
        if s["align"] not in (0, 1):
            if not is_power_of_two(s["align"]) or s["vaddr"] % s["align"] != s["offset"] % s["align"]:
                fail("InvalidPlan")
            if s["align"] > alignment:
                alignment = s["align"]
        if (s["vaddr"] & (PAGE - 1)) != (s["offset"] & (PAGE - 1)):
            fail("InvalidPlan")
        ps = page_down(s["vaddr"])
        pe = page_up(vend)
        if pe <= ps or (pe - ps) % PAGE != 0:
            fail("InvalidPlan")
        min_vaddr = min(min_vaddr, s["vaddr"])
        max_vaddr = max(max_vaddr, vend)
        min_page = min(min_page, ps)
        max_page = max(max_page, pe)
        mapped += pe - ps
        content += s["memsz"]
        page_total += (pe - ps) // PAGE
    if not has_exec:
        fail("InvalidPlan")
    if has_entry and entry == 0:
        fail("InvalidPlan")
    return {
        "kind": kind, "entry": entry, "has_entry": has_entry,
        "segments": segments, "alignment": alignment,
        "span_start": min_page, "span_end": max_page,
        "min_vaddr": min_vaddr, "max_vaddr": max_vaddr,
        "content_bytes": content, "mapped_bytes": mapped,
        "page_total": page_total, "bss_only": bss_only,
    }


def place(plan: dict, file_len: int, window: tuple[int, int],
          reservations: list[tuple[int, int]], max_mem: int) -> dict:
    w0, w1 = window
    if w0 >= w1 or w0 % PAGE or w1 % PAGE or w1 > USER_ADDR_LIMIT:
        fail("InvalidWindow")
    if plan["kind"] == ET_EXEC:
        if plan["span_start"] < w0 or plan["span_end"] > w1:
            fail("OutOfWindow")
        for r0, r1 in reservations:
            if overlap(plan["span_start"], plan["span_end"], r0, r1):
                fail("FixedPlacementConflict")
        return {
            "kind": ET_EXEC, "alignment": plan["alignment"], "bias": 0,
            "entry": plan["entry"] if plan["has_entry"] else 0,
            "has_entry": plan["has_entry"],
            "map_start": plan["span_start"], "map_end": plan["span_end"],
            "file_bytes": file_len, "content_bytes": plan["content_bytes"],
            "mapped_bytes": plan["mapped_bytes"], "segment_count": len(plan["segments"]),
        }
    if plan["span_end"] > w1 - w0:
        fail("WindowTooSmall")
    candidate = max(PAGE, ((w0 + plan["alignment"] - 1) // plan["alignment"]) * plan["alignment"])
    if candidate == 0:
        candidate = plan["alignment"]
    max_bias = w1 - plan["span_end"]
    chosen = None
    while candidate <= max_bias:
        ms = checked_add(candidate, plan["span_start"])
        me = checked_add(candidate, plan["span_end"])
        if ms < w0 or me > w1:
            fail("ArithmeticOverflow")
        if not any(overlap(ms, me, r0, r1) for r0, r1 in reservations):
            chosen = candidate
            break
        candidate += plan["alignment"]
    if chosen is None:
        fail("NoFeasibleBias")
    ms = checked_add(chosen, plan["span_start"])
    me = checked_add(chosen, plan["span_end"])
    entry = checked_add(chosen, plan["entry"]) if plan["has_entry"] else 0
    return {
        "kind": ET_DYN, "alignment": plan["alignment"], "bias": chosen,
        "entry": entry, "has_entry": plan["has_entry"],
        "map_start": ms, "map_end": me,
        "file_bytes": file_len, "content_bytes": plan["content_bytes"],
        "mapped_bytes": plan["mapped_bytes"], "segment_count": len(plan["segments"]),
    }


def verify_placement(plan: dict, placement: dict, file_len: int) -> None:
    if placement["file_bytes"] != file_len or placement["segment_count"] != len(plan["segments"]):
        fail("PlacementMismatch")
    if placement["content_bytes"] != plan["content_bytes"] or placement["mapped_bytes"] != plan["mapped_bytes"]:
        fail("PlacementMismatch")
    if (placement["alignment"] != plan["alignment"] or placement["alignment"] < PAGE
            or not is_power_of_two(placement["alignment"])):
        fail("PlacementMismatch")
    if placement["has_entry"] != plan["has_entry"]:
        fail("PlacementMismatch")
    if (placement["map_start"] >= placement["map_end"]
            or placement["map_start"] % PAGE != 0 or placement["map_end"] % PAGE != 0):
        fail("PlacementMismatch")
    if plan["kind"] == ET_EXEC:
        if (placement["kind"] != ET_EXEC or placement["bias"] != 0
                or placement["map_start"] != plan["span_start"]
                or placement["map_end"] != plan["span_end"]
                or placement["entry"] != plan["entry"]):
            fail("PlacementMismatch")
        if plan["has_entry"] and not (placement["map_start"] <= placement["entry"] < placement["map_end"]):
            fail("PlacementMismatch")
    else:
        if placement["kind"] != ET_DYN:
            fail("PlacementMismatch")
        if placement["bias"] == 0 or placement["bias"] % placement["alignment"] != 0:
            fail("PlacementMismatch")
        ms = checked_add(placement["bias"], plan["span_start"])
        me = checked_add(placement["bias"], plan["span_end"])
        if ms != placement["map_start"] or me != placement["map_end"]:
            fail("PlacementMismatch")
        if placement["bias"] >= placement["map_end"]:
            fail("PlacementMismatch")
        if plan["has_entry"]:
            mapped_entry = checked_add(placement["bias"], plan["entry"])
            if (mapped_entry != placement["entry"]
                    or not (placement["map_start"] <= placement["entry"] < placement["map_end"])):
                fail("PlacementMismatch")
        elif placement["entry"] != 0:
            fail("PlacementMismatch")


def analyze_plan(plan: dict, file_len: int) -> dict:
    if plan["kind"] == ET_EXEC and not plan["has_entry"]:
        fail("InvalidPlan")
    if plan["has_entry"] != (plan["entry"] != 0):
        fail("InvalidPlan")
    max_file_end = 0
    for s in plan["segments"]:
        if s["flags"] & ~7:
            fail("InvalidPlan")
        if (s["flags"] & PF_W) and (s["flags"] & PF_X):
            fail("WriteExecDenied")
        if s["flags"] & PF_X and s["filesz"] == 0:
            fail("ExecutableNotFileBacked")
        if s["offset"] > U64_MAX - s["filesz"]:
            fail("ArithmeticOverflow")
        fe = s["offset"] + s["filesz"]
        if fe > max_file_end:
            max_file_end = fe
        if s["vaddr"] > U64_MAX - s["memsz"]:
            fail("ArithmeticOverflow")
        vend = s["vaddr"] + s["memsz"]
        if vend > USER_ADDR_LIMIT:
            fail("InvalidPlan")
        page_up(vend)
    if max_file_end > file_len:
        fail("FileLengthMismatch")
    return {"max_file_end": max_file_end}


def prepare(pages: list[dict], guards: list[dict], plan: dict, placement: dict,
            file_len: int, window: tuple[int, int],
            allowed: int = 7, before: int = 0, after: int = 0,
            max_pages: int = 4, reservations: list[tuple[int, int]] | None = None):
    reservations = [] if reservations is None else list(reservations)
    if allowed & ~7:
        fail("InvalidPolicy")
    if before > 16 or after > 16 or before + after > 16:
        fail("GuardLimitExceeded")
    analyze_plan(plan, file_len)
    verify_placement(plan, placement, file_len)
    w0, w1 = window
    if w0 >= w1 or w0 % PAGE or w1 % PAGE or w1 > USER_ADDR_LIMIT:
        fail("InvalidWindow")
    for r0, r1 in reservations:
        if r0 >= r1 or r0 % PAGE or r1 % PAGE or r1 > USER_ADDR_LIMIT:
            fail("InvalidReservation")
    if placement["map_start"] < w0 or placement["map_end"] > w1:
        fail("OutOfWindow")
    if plan["kind"] == ET_DYN and not (w0 <= placement["bias"] < w1):
        fail("OutOfWindow")
    for r0, r1 in reservations:
        if overlap(placement["map_start"], placement["map_end"], r0, r1):
            fail("ReservationConflict")
    for s in plan["segments"]:
        if (s["flags"] & allowed) != s["flags"]:
            fail("PermissionDenied")
        if (s["flags"] & PF_W) and (s["flags"] & PF_X):
            fail("WriteExecDenied")
    if plan["page_total"] == 0:
        fail("InvalidPlan")
    if plan["page_total"] > max_pages:
        fail("PageBudgetExceeded")
    if plan["page_total"] > len(pages):
        fail("OutputTooSmall")
    guard_count = int(before > 0) + int(after > 0)
    if guard_count > len(guards):
        fail("GuardBufferTooSmall")
    before_bytes = checked_mul(before, PAGE)
    after_bytes = checked_mul(after, PAGE)
    before_span = None
    after_span = None
    if before:
        if before_bytes > placement["map_start"]:
            fail("GuardOutOfWindow")
        before_span = (placement["map_start"] - before_bytes, placement["map_start"])
        if before_span[0] < w0:
            fail("GuardOutOfWindow")
    if after:
        end = checked_add(placement["map_end"], after_bytes)
        if end > w1:
            fail("GuardOutOfWindow")
        after_span = (placement["map_end"], end)
    for r0, r1 in reservations:
        for span in (before_span, after_span):
            if span is not None and overlap(span[0], span[1], r0, r1):
                fail("GuardConflict")

    new_pages = []
    out = 0
    for s in plan["segments"]:
        flags = s["flags"]
        perms = {"read": bool(flags & PF_R), "write": bool(flags & PF_W),
                 "execute": bool(flags & PF_X)}
        seg_file_end = s["vaddr"] + s["filesz"]
        ps = page_down(s["vaddr"])
        # Page-rounded span is computed from mem_size, matching the real owner.
        pe = page_up(s["vaddr"] + s["memsz"])
        link_va = ps
        page_va = placement["bias"] + link_va
        while link_va < pe:
            link_end = link_va + PAGE
            zero_prefix = s["vaddr"] - link_va if (link_va == ps and s["vaddr"] > link_va) else 0
            file_start = s["vaddr"] if s["vaddr"] > link_va else link_va
            file_bytes = 0
            if not (seg_file_end <= file_start or file_start >= link_end):
                avail_file = seg_file_end - file_start
                avail_page = link_end - file_start
                file_bytes = min(avail_file, avail_page)
            zero_suffix = PAGE - zero_prefix - file_bytes
            file_offset = s["offset"] + (file_start - s["vaddr"]) if file_bytes > 0 else 0
            new_pages.append({
                "vaddr": page_va, "paddr": 0, "permissions": perms,
                "file_offset": file_offset, "file_bytes": file_bytes,
                "zero_prefix": zero_prefix, "zero_suffix": zero_suffix,
            })
            link_va += PAGE
            page_va += PAGE
            out += 1
    new_guards = []
    if before_span is not None:
        new_guards.append({"start": before_span[0], "end": before_span[1], "page_count": before})
    if after_span is not None:
        new_guards.append({"start": after_span[0], "end": after_span[1], "page_count": after})
    for i, p in enumerate(new_pages):
        pages[i] = p
    for i, g in enumerate(new_guards):
        guards[i] = g
    return {
        "kind": placement["kind"], "bias": placement["bias"],
        "entry": placement["entry"], "has_entry": placement["has_entry"],
        "map_start": placement["map_start"], "map_end": placement["map_end"],
        "page_count": plan["page_total"], "guard_count": guard_count,
    }


def allocate(mp: dict, pages: list[dict], alloc: BitmapAllocator) -> None:
    if mp["page_count"] == 0 or mp["map_start"] >= mp["map_end"]:
        fail("InvalidPlan")
    if mp["page_count"] > len(pages):
        fail("OutputTooSmall")
    prev = 0
    for i in range(mp["page_count"]):
        pg = pages[i]
        if pg["vaddr"] % PAGE or not (mp["map_start"] <= pg["vaddr"] < mp["map_end"]):
            fail("InvalidPlan")
        if i > 0 and prev >= pg["vaddr"]:
            fail("InvalidPlan")
        partial = checked_add(pg["file_bytes"], pg["zero_prefix"])
        total = checked_add(partial, pg["zero_suffix"])
        if total != PAGE:
            fail("InvalidPlan")
        if pg["permissions"]["write"] and pg["permissions"]["execute"]:
            fail("WriteExecDenied")
        if pg["paddr"] != 0:
            fail("AlreadyMapped")
        prev = pg["vaddr"]
    if alloc.free_count < mp["page_count"]:
        fail("OutOfMemory")
    started = []
    try:
        for i in range(mp["page_count"]):
            addr = alloc.allocate_frame()
            if addr == 0 or addr % PAGE:
                fail("BadFrame")
            pages[i]["paddr"] = addr
            started.append(i)
    except FixtureError as err:
        for j in reversed(started):
            addr = pages[j]["paddr"]
            pages[j]["paddr"] = 0
            alloc.free_frame(addr)
        raise err


def expect_error(want: str, fn):
    try:
        fn()
    except FixtureError as err:
        assert err.name == want, f"expected {want}, got {err.name}"
        return
    raise AssertionError(f"expected {want}, got success")


def assert_page_untouched(p: dict, sentinel: dict, where: str) -> None:
    assert p == sentinel, f"{where}: page mutated: {p!r}"


def assert_guard_untouched(g: dict, sentinel: dict, where: str) -> None:
    assert g == sentinel, f"{where}: guard mutated: {g!r}"


def tiny_exec_plan():
    plan = make_plan([make_segment(PF_R | PF_X, 0, 0x400000, 0x100, 0x1200)],
                     ET_EXEC, 0x400000, True)
    return plan


def tiny_placement(plan, file_len=0x100):
    return place(plan, file_len, (0x300000, 0x500000), [(0x300000, 0x301000)], 0x2000)


def test_cross_word_rollback():
    plan = make_plan([make_segment(PF_R | PF_X, 0, 0x400000, 0x100, 0x3000)],
                     ET_EXEC, 0x400000, True)
    pl = place(plan, 0x100, (0x300000, 0x500000), [(0x300000, 0x301000)], 0x3000)
    pages = [blank_page() for _ in range(4)]
    guards = [blank_guard() for _ in range(2)]
    mp = prepare(pages, guards, plan, pl, 0x100, (0x300000, 0x500000),
                 reservations=[(0x300000, 0x301000)])
    assert mp["page_count"] == 3 and mp["map_end"] == 0x403000
    pages[3] = sentinel_page()
    p3 = dict(pages[3])
    alloc = BitmapAllocator(36)
    assert alloc.free_count == 36
    alloc.words = [1 << 62, 1]
    corrupted = list(alloc.words)
    expect_error("OutOfMemory", lambda: allocate(mp, pages, alloc))
    assert alloc.words == corrupted
    assert alloc.free_count == 36 and alloc.allocated_count == 0
    assert [p["paddr"] for p in pages[:3]] == [0, 0, 0]
    assert pages[3] == p3
    assert alloc.frame_state(0x1000 + 31 * PAGE) == STATE_FREE
    assert alloc.frame_state(0x1000 + 32 * PAGE) == STATE_FREE
    assert alloc.frame_state(0x1000) == STATE_UNAVAILABLE
    assert alloc.frame_state(0x1000 + 33 * PAGE) == STATE_UNAVAILABLE
    assert alloc.frame_state(0x1000 + 30 * PAGE) == STATE_UNAVAILABLE
    assert alloc.frame_state(0x1000 + 35 * PAGE) == STATE_UNAVAILABLE


def test_dyn_bias_and_forged_placements():
    plan = make_plan([make_segment(PF_R | PF_X, 0, 0, 0x100, 0x100)],
                     ET_DYN, 0x10, True)
    pl = place(plan, 0x100, (0x300000, 0x500000), [(0x300000, 0x301000)], 0x1000)
    assert pl["bias"] == 0x301000 and pl["map_start"] == 0x301000
    assert pl["map_end"] == 0x302000 and pl["entry"] == 0x301010
    pages = [blank_page() for _ in range(4)]
    guards = [sentinel_guard() for _ in range(2)]
    guard_copy = dict(guards[0])
    mp = prepare(pages, guards, plan, pl, 0x100, (0x300000, 0x500000),
                 reservations=[(0x300000, 0x301000)])
    assert mp["kind"] == ET_DYN and mp["bias"] == 0x301000
    assert mp["entry"] == 0x301010 and mp["has_entry"]
    assert pages[0]["vaddr"] == 0x301000 and pages[0]["paddr"] == 0
    assert pages[0]["permissions"] == {"read": True, "write": False, "execute": True}
    assert pages[0]["file_bytes"] == 0x100 and pages[0]["zero_prefix"] == 0
    assert pages[0]["zero_suffix"] == 0xF00 and guards[0] == guard_copy
    bads = [
        ("zero bias", {**pl, "bias": 0}),
        ("unaligned bias", {**pl, "bias": 0x301001}),
        ("wrong map_start", {**pl, "map_start": 0x302000}),
        ("wrong map_end", {**pl, "map_end": 0x303000}),
        ("wrong entry", {**pl, "entry": pl["entry"] + 1}),
        ("kind Exec", {**pl, "kind": ET_EXEC}),
    ]
    for label, bad in bads:
        p = [sentinel_page() for _ in range(4)]
        g = [sentinel_guard() for _ in range(2)]
        sp, sg = dict(p[0]), dict(g[0])
        expect_error("PlacementMismatch", lambda b=bad, pp=p, gg=g: prepare(
            pp, gg, plan, b, 0x100, (0x300000, 0x500000),
            reservations=[(0x300000, 0x301000)]))
        assert_page_untouched(p[0], sp, label)
        assert_guard_untouched(g[0], sg, label)


def test_zero_fill_accounting():
    upan = make_plan([make_segment(PF_R | PF_X, 0x123, 0x400123, 0x100, 0x200)],
                     ET_EXEC, 0x400123, True)
    upl = place(upan, 0x400, (0x300000, 0x500000), [(0x300000, 0x301000)], 0x1000)
    pages = [sentinel_page() for _ in range(4)]
    guards = [sentinel_guard() for _ in range(2)]
    up = prepare(pages, guards, upan, upl, 0x400, (0x300000, 0x500000),
                 reservations=[(0x300000, 0x301000)])
    assert up["page_count"] == 1 and up["guard_count"] == 0
    pg = pages[0]
    assert (pg["vaddr"], pg["paddr"]) == (0x400000, 0)
    assert pg["permissions"] == {"read": True, "write": False, "execute": True}
    assert (pg["file_offset"], pg["file_bytes"]) == (0x123, 0x100)
    assert (pg["zero_prefix"], pg["zero_suffix"]) == (0x123, 0xDDD)
    assert pg["file_bytes"] + pg["zero_prefix"] + pg["zero_suffix"] == PAGE
    assert pages[1] == sentinel_page()

    cpan = make_plan([make_segment(PF_R | PF_X, 0x100, 0x400100, 0x1200, 0x2400)],
                     ET_EXEC, 0x400100, True)
    cpl = place(cpan, 0x1300, (0x300000, 0x500000), [(0x300000, 0x301000)], 0x3000)
    cpages = [blank_page() for _ in range(4)]
    cguards = [sentinel_guard() for _ in range(2)]
    cp = prepare(cpages, cguards, cpan, cpl, 0x1300, (0x300000, 0x500000),
                 reservations=[(0x300000, 0x301000)])
    assert cp["page_count"] == 3 and cp["guard_count"] == 0
    expected = [
        (0x400000, 0x100, 0xF00, 0x100, 0),
        (0x401000, 0x1000, 0x300, 0, 0xD00),
        (0x402000, 0, 0, 0, 0x1000),
    ]
    for i, (va, off, fb, zp, zs) in enumerate(expected):
        p = cpages[i]
        assert p["vaddr"] == va and p["paddr"] == 0
        assert p["permissions"] == {"read": True, "write": False, "execute": True}
        assert (p["file_offset"], p["file_bytes"]) == (off, fb)
        assert (p["zero_prefix"], p["zero_suffix"]) == (zp, zs)
        assert fb + zp + zs == PAGE
    assert cpages[3] == blank_page()


def test_guard_poststate():
    plan = make_plan([make_segment(PF_R | PF_X, 0, 0x400000, 0x100, 0x3000)],
                     ET_EXEC, 0x400000, True)
    pl = place(plan, 0x100, (0x300000, 0x500000), [(0x300000, 0x301000)], 0x3000)
    p = [sentinel_page() for _ in range(4)]
    g = [sentinel_guard() for _ in range(2)]
    sp, sg = dict(p[0]), dict(g[0])
    expect_error("GuardConflict", lambda: prepare(
        p, g, plan, pl, 0x100, (0x300000, 0x500000), after=2, reservations=[(0x404000, 0x405000)]))
    assert_page_untouched(p[0], sp, "after-guard conflict")
    assert_guard_untouched(g[0], sg, "after-guard conflict")

    p16 = [blank_page() for _ in range(4)]
    g16 = [blank_guard() for _ in range(2)]
    mp16 = prepare(p16, g16, plan, pl, 0x100, (0x300000, 0x500000),
                   before=8, after=8, reservations=[(0x300000, 0x301000)])
    assert mp16["guard_count"] == 2 and mp16["page_count"] == 3
    assert g16[0] == {"start": 0x3F8000, "end": 0x400000, "page_count": 8}
    assert g16[1] == {"start": 0x403000, "end": 0x40B000, "page_count": 8}
    assert p16[0]["vaddr"] == 0x400000 and p16[2]["vaddr"] == 0x402000

    p17 = [sentinel_page() for _ in range(4)]
    g17 = [sentinel_guard() for _ in range(2)]
    sp17, sg17 = dict(p17[0]), dict(g17[0])
    expect_error("GuardLimitExceeded", lambda: prepare(
        p17, g17, plan, pl, 0x100, (0x300000, 0x500000), before=9, after=8,
        reservations=[(0x300000, 0x301000)]))
    assert_page_untouched(p17[0], sp17, "guard limit")
    assert_guard_untouched(g17[0], sg17, "guard limit")

    p_end = [sentinel_page() for _ in range(4)]
    g_end = [sentinel_guard() for _ in range(2)]
    spend, sgend = dict(p_end[0]), dict(g_end[0])
    expect_error("GuardOutOfWindow", lambda: prepare(
        p_end, g_end, plan, pl, 0x100, (0x300000, 0x403000), after=1,
        reservations=[(0x300000, 0x301000)]))
    assert_page_untouched(p_end[0], spend, "after window")
    assert_guard_untouched(g_end[0], sgend, "after window")

    dyn = make_plan([make_segment(PF_R | PF_X, 0, 0, 0x100, 0x100)], ET_DYN, 0x10, True)
    low_window = (0, 0x100000)
    low_pl = place(dyn, 0x100, low_window, [(0x300000, 0x301000)], 0x1000)
    assert low_pl["bias"] == 0x1000 and low_pl["map_start"] == 0x1000
    lp = [sentinel_page() for _ in range(4)]
    lg = [sentinel_guard() for _ in range(2)]
    slp, slg = dict(lp[0]), dict(lg[0])
    expect_error("GuardOutOfWindow", lambda: prepare(
        lp, lg, dyn, low_pl, 0x100, low_window, before=2,
        reservations=[(0x300000, 0x301000)]))
    assert_page_untouched(lp[0], slp, "low underflow")
    assert_guard_untouched(lg[0], slg, "low underflow")


def test_permission_poststate():
    plan = make_plan([
        make_segment(PF_R | PF_X, 0, 0x400000, 0x100, 0x100),
        make_segment(PF_R | PF_W, 0x1000, 0x401000, 0x100, 0x100),
    ], ET_EXEC, 0x400000, True)
    pl = place(plan, 0x1100, (0x300000, 0x500000), [(0x300000, 0x301000)], 0x2000)
    for allowed, label in ((PF_R | PF_X, "ceiling R|X"),
                           (PF_R | PF_W, "ceiling R|W"),
                           (0, "empty ceiling")):
        p = [sentinel_page() for _ in range(4)]
        g = [sentinel_guard() for _ in range(2)]
        sp, sg = dict(p[0]), dict(g[0])
        expect_error("PermissionDenied", lambda a=allowed, pp=p, gg=g: prepare(
            pp, gg, plan, pl, 0x1100, (0x300000, 0x500000), allowed=a,
            reservations=[(0x300000, 0x301000)]))
        assert_page_untouched(p[0], sp, label)
        assert_guard_untouched(g[0], sg, label)

    p = [blank_page() for _ in range(4)]
    g = [sentinel_guard() for _ in range(2)]
    mp = prepare(p, g, plan, pl, 0x1100, (0x300000, 0x500000),
                 reservations=[(0x300000, 0x301000)])
    assert mp["page_count"] == 2 and mp["guard_count"] == 0
    assert p[0]["vaddr"] == 0x400000 and p[0]["paddr"] == 0
    assert p[0]["permissions"] == {"read": True, "write": False, "execute": True}
    assert (p[0]["file_bytes"], p[0]["zero_suffix"]) == (0x100, 0xF00)
    assert p[1]["vaddr"] == 0x401000 and p[1]["paddr"] == 0
    assert p[1]["permissions"] == {"read": True, "write": True, "execute": False}
    assert (p[1]["file_offset"], p[1]["file_bytes"]) == (0x1000, 0x100)
    assert (p[1]["zero_prefix"], p[1]["zero_suffix"]) == (0, 0xF00)
    assert p[2] == blank_page()


def test_overflow_poststate():
    good = make_plan([make_segment(PF_R | PF_X, 0, 0, 0x100, 0x100)], ET_DYN, 0x10, True)
    good_pl = place(good, 0x100, (0x300000, 0x500000), [(0x300000, 0x301000)], 0x1000)

    file_over = {
        "kind": ET_DYN, "entry": 0, "has_entry": False,
        "segments": [make_segment(PF_R | PF_X, U64_MAX - 0x100, 0, 0x200, 0x200)],
    }
    for label, plan, pl, flen in (
        ("file overflow", file_over, good_pl, 0x1000),
        ("addr overflow", {
            "kind": ET_DYN, "entry": 0, "has_entry": False,
            "segments": [make_segment(PF_R | PF_X, 0, 0xFFFFFFFFFFFFF000, 0x100, 0x2000)],
        }, good_pl, 0x100),
        ("bias+span overflow", make_plan(
            [make_segment(PF_R | PF_X, 0, 0x1000, 0x100, 0x1000)], ET_DYN, 0, False),
         {
             "kind": ET_DYN, "alignment": PAGE, "bias": 0xFFFFFFFFFFFFF000,
             "entry": 0, "has_entry": False, "map_start": 0x1000, "map_end": 0x2000,
             "file_bytes": 0x100, "content_bytes": 0x1000, "mapped_bytes": 0x1000,
             "segment_count": 1,
         }, 0x100),
    ):
        pages = [sentinel_page() for _ in range(4)]
        guards = [sentinel_guard() for _ in range(2)]
        sp, sg = dict(pages[0]), dict(guards[0])
        expect_error("ArithmeticOverflow", lambda plan=plan, pl=pl, flen=flen, pages=pages, guards=guards: prepare(
            pages, guards, plan, pl, flen, (0x300000, 0x500000),
            reservations=[(0x300000, 0x301000)]))
        assert_page_untouched(pages[0], sp, label)
        assert_guard_untouched(guards[0], sg, label)

    plan = tiny_exec_plan()
    pl = tiny_placement(plan)
    pages = [blank_page() for _ in range(4)]
    guards = [blank_guard() for _ in range(2)]
    mp = prepare(pages, guards, plan, pl, 0x100, (0x300000, 0x500000),
                 reservations=[(0x300000, 0x301000)])
    alloc = BitmapAllocator(5)
    before = list(alloc.words)
    pages[0] = {
        "vaddr": 0x400000, "paddr": 0,
        "permissions": {"read": True, "write": False, "execute": True},
        "file_offset": 0, "file_bytes": U64_MAX, "zero_prefix": 1, "zero_suffix": 0,
    }
    page1 = dict(pages[1])
    expect_error("ArithmeticOverflow", lambda: allocate(mp, pages, alloc))
    assert alloc.words == before
    assert alloc.free_count == 5 and alloc.allocated_count == 0
    assert pages[0]["paddr"] == 0 and pages[1] == page1
    assert pages[1]["paddr"] == 0


FIXTURES = [
    ("cross-word packed bitmap rollback poststate", test_cross_word_rollback),
    ("ET_DYN positive bias and forged placement poststate", test_dyn_bias_and_forged_placements),
    ("unaligned and cross-page zero-fill accounting", test_zero_fill_accounting),
    ("guard collision, exact 16, after-window, low underflow", test_guard_poststate),
    ("mixed RX+RW permission ceiling and poststate", test_permission_poststate),
    ("checked overflow refusal and atomic poststate", test_overflow_poststate),
]


def main() -> int:
    failed = 0
    for name, fn in FIXTURES:
        try:
            fn()
            print(f"PASS {name}")
        except (AssertionError, FixtureError) as err:
            failed += 1
            print(f"FAIL {name}: {err}")
    print("scope=independent host-side Python fixtures only; no Blood compiler, guest, QEMU, or scope")
    print(f"independent_fixtures={len(FIXTURES)} failed={failed}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
