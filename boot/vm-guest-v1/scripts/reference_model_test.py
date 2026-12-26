#!/usr/bin/env python3
"""Lightweight host-side Python reference model for the guest mapping-plan scenarios.

This is an independent expected-behavior oracle for the source-level experiment in
`source/guest/vm_guest.blood`. It runs no Blood compiler, no guest code, and no QEMU;
it models the documented prepare/permission/guard/allocator/rollback contracts over
fixed synthetic inputs so the expected scenario outcomes can be checked cheaply now.
Known limits retained for owner follow-up: per-frame Python state list (not packed
2-bit bitmap words), fixed aligned zero-fill fields, and no checked-overflow model;
the independent oracle `scripts/model_tests.py` covers those.
"""

from __future__ import annotations

import sys

PAGE = 0x1000
U64_MAX = 0xFFFFFFFFFFFFFFFF


class VmError(Exception):
    def __init__(self, name: str):
        super().__init__(name)
        self.name = name


def checked_add(a: int, b: int) -> int:
    if b > U64_MAX - a:
        raise VmError("ArithmeticOverflow")
    return a + b


def overlap(a0: int, a1: int, b0: int, b1: int) -> bool:
    return a0 < b1 and b0 < a1


PLAN = {
    "kind": "Exec",
    "entry": 0x400000,
    "has_entry": True,
    "file_len": 0x100,
    "segment_count": 1,
    "content_bytes": 0x1200,
    "mapped_bytes": 0x2000,
    "span_start": 0x400000,
    "span_end": 0x402000,
}
PLACEMENT = {
    "kind": "Exec",
    "alignment": PAGE,
    "bias": 0,
    "entry": 0x400000,
    "has_entry": True,
    "map_start": 0x400000,
    "map_end": 0x402000,
    "file_bytes": 0x100,
    "content_bytes": 0x1200,
    "mapped_bytes": 0x2000,
    "segment_count": 1,
}
WINDOW = (0x300000, 0x500000)
SAFE_RES = [(0x300000, 0x301000)]


def blank_page():
    return {
        "vaddr": 0,
        "paddr": 0,
        "read": False,
        "write": False,
        "execute": False,
        "file_offset": 0,
        "file_bytes": 0,
        "zero_prefix": 0,
        "zero_suffix": 0,
    }


def blank_guard():
    return {"start": 0, "end": 0, "page_count": 0}


def prepare(pages, guards, *, allowed=7, before=0, after=0, max_pages=4,
            placement=None, reservations=None, window=WINDOW,
            plan=None, flags=5):
    placement = dict(PLACEMENT if placement is None else placement)
    reservations = list(SAFE_RES if reservations is None else reservations)
    plan = dict(PLAN if plan is None else plan)
    if allowed & ~7:
        raise VmError("InvalidPolicy")
    if before > 16 or after > 16 or before + after > 16:
        raise VmError("GuardLimitExceeded")
    if plan.get("bss_only"):
        raise VmError("ExecutableNotFileBacked")
    if (placement["has_entry"] != plan["has_entry"]
            or placement["file_bytes"] != plan["file_len"]
            or placement["content_bytes"] != plan["content_bytes"]
            or placement["mapped_bytes"] != plan["mapped_bytes"]
            or placement["segment_count"] != plan["segment_count"]):
        raise VmError("PlacementMismatch")
    if (placement["map_start"] >= placement["map_end"]
            or placement["map_start"] % PAGE != 0
            or placement["map_end"] % PAGE != 0):
        raise VmError("PlacementMismatch")
    if plan["kind"] == "Exec":
        if (placement["kind"] != "Exec"
                or placement["bias"] != 0
                or placement["map_start"] != plan["span_start"]
                or placement["map_end"] != plan["span_end"]
                or placement["entry"] != plan["entry"]):
            raise VmError("PlacementMismatch")
    elif plan["kind"] == "Dyn":
        if placement["kind"] != "Dyn":
            raise VmError("PlacementMismatch")
        if (placement["bias"] == 0 or placement["alignment"] < PAGE
                or placement["bias"] % placement["alignment"] != 0):
            raise VmError("PlacementMismatch")
        if (placement["map_start"] != placement["bias"] + plan["span_start"]
                or placement["map_end"] != placement["bias"] + plan["span_end"]):
            raise VmError("PlacementMismatch")
        expected_entry = placement["bias"] + plan["entry"] if plan["has_entry"] else 0
        if placement["entry"] != expected_entry:
            raise VmError("PlacementMismatch")
    else:
        raise VmError("InvalidPlan")
    if flags & ~7 or (flags & 2 and flags & 1):
        raise VmError("WriteExecDenied")
    if (flags & 1) and plan["file_len"] == 0:
        raise VmError("ExecutableNotFileBacked")
    w0, w1 = window
    if w0 >= w1 or w0 % PAGE or w1 % PAGE or w1 > 0x800000000000:
        raise VmError("InvalidWindow")
    for r0, r1 in reservations:
        if r0 >= r1 or r0 % PAGE or r1 % PAGE:
            raise VmError("InvalidReservation")
    if placement["map_start"] < w0 or placement["map_end"] > w1:
        raise VmError("OutOfWindow")
    for r0, r1 in reservations:
        if overlap(placement["map_start"], placement["map_end"], r0, r1):
            raise VmError("ReservationConflict")
    if (flags & allowed) != flags:
        raise VmError("PermissionDenied")
    page_total = plan["mapped_bytes"] // PAGE
    if page_total > max_pages:
        raise VmError("PageBudgetExceeded")
    if page_total > len(pages):
        raise VmError("OutputTooSmall")
    guard_count = int(before > 0) + int(after > 0)
    if guard_count > len(guards):
        raise VmError("GuardBufferTooSmall")
    before_span = None
    after_span = None
    if before:
        b_bytes = checked_add(0, before * PAGE)
        if b_bytes > placement["map_start"]:
            raise VmError("GuardOutOfWindow")
        before_span = (placement["map_start"] - b_bytes, placement["map_start"])
        if before_span[0] < w0:
            raise VmError("GuardOutOfWindow")
    if after:
        end = checked_add(placement["map_end"], after * PAGE)
        if end > w1:
            raise VmError("GuardOutOfWindow")
        after_span = (placement["map_end"], end)
    for r0, r1 in reservations:
        for span in (before_span, after_span):
            if span is not None and overlap(span[0], span[1], r0, r1):
                raise VmError("GuardConflict")

    # All checks passed; only now mutate caller buffers.
    new_pages = []
    for k in range(page_total):
        va = placement["map_start"] + k * PAGE
        file_bytes = 0x100 if k == 0 else 0
        new_pages.append({
            "vaddr": va,
            "paddr": 0,
            "read": bool(flags & 4),
            "write": bool(flags & 2),
            "execute": bool(flags & 1),
            "file_offset": 0 if file_bytes else 0,
            "file_bytes": file_bytes,
            "zero_prefix": 0,
            "zero_suffix": PAGE - file_bytes,
        })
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
        "kind": placement["kind"],
        "bias": placement["bias"],
        "entry": placement["entry"],
        "has_entry": placement["has_entry"],
        "map_start": placement["map_start"],
        "map_end": placement["map_end"],
        "page_count": page_total,
        "guard_count": guard_count,
    }


class Allocator:
    def __init__(self, frames=(), base=0x1000):
        self.base = base
        self.ready = frames != ()
        self.states = list(frames)
        self.free_count = sum(1 for s in self.states if s == 1)
        self.allocated_count = sum(1 for s in self.states if s == 2)
        self.cursor = 0

    @classmethod
    def init_frames(cls, count: int, base: int = 0x1000):
        return cls([1] * count, base)

    def allocate_frame(self):
        if not self.ready:
            raise VmError("AllocatorUninitialized")
        n = len(self.states)
        for k in range(n):
            idx = (self.cursor + k) % n
            if self.states[idx] == 1:
                self.states[idx] = 2
                self.cursor = (idx + 1) % n if (idx + 1) < n else 0
                self.allocated_count += 1
                self.free_count -= 1
                return self.base + idx * PAGE
        raise VmError("OutOfMemory")

    def free_frame(self, addr: int):
        if not self.ready:
            raise VmError("AllocatorUninitialized")
        idx = (addr - self.base) // PAGE
        if idx < 0 or idx >= len(self.states) or self.states[idx] != 2:
            raise VmError("AllocatorError")
        self.states[idx] = 1
        self.allocated_count -= 1
        self.free_count += 1
        if idx < self.cursor:
            self.cursor = idx


def allocate(plan, pages, alloc):
    if plan["page_count"] == 0 or plan["map_start"] >= plan["map_end"]:
        raise VmError("InvalidPlan")
    if plan["page_count"] > len(pages):
        raise VmError("OutputTooSmall")
    prev = 0
    for i in range(plan["page_count"]):
        pg = pages[i]
        if pg["vaddr"] % PAGE or pg["vaddr"] < plan["map_start"] or pg["vaddr"] >= plan["map_end"]:
            raise VmError("InvalidPlan")
        if i > 0 and prev >= pg["vaddr"]:
            raise VmError("InvalidPlan")
        if pg["file_bytes"] + pg["zero_prefix"] + pg["zero_suffix"] != PAGE:
            raise VmError("InvalidPlan")
        if pg["write"] and pg["execute"]:
            raise VmError("WriteExecDenied")
        if pg["paddr"] != 0:
            raise VmError("AlreadyMapped")
        prev = pg["vaddr"]
    if not alloc.ready:
        raise VmError("AllocatorUninitialized")
    if alloc.free_count < plan["page_count"]:
        raise VmError("OutOfMemory")
    allocated = []
    try:
        for i in range(plan["page_count"]):
            addr = alloc.allocate_frame()
            if addr == 0 or addr % PAGE:
                raise VmError("BadFrame")
            pages[i]["paddr"] = addr
            allocated.append(i)
    except VmError as err:
        for i in reversed(allocated):
            addr = pages[i]["paddr"]
            pages[i]["paddr"] = 0
            alloc.free_frame(addr)
        raise err


def expect_error(want: str, fn):
    try:
        fn()
    except VmError as err:
        assert err.name == want, f"expected {want}, got {err.name}"
        return
    raise AssertionError(f"expected {want}, got success")


def test_prepare():
    pages = [blank_page() for _ in range(4)]
    guards = [blank_guard() for _ in range(2)]
    mp = prepare(pages, guards, before=1, after=2)
    assert mp == {
        "kind": "Exec", "bias": 0, "entry": 0x400000, "has_entry": True,
        "map_start": 0x400000, "map_end": 0x402000, "page_count": 2, "guard_count": 2,
    }
    assert pages[0]["vaddr"] == 0x400000 and pages[0]["file_bytes"] == 0x100
    assert pages[0]["zero_suffix"] == 0xF00 and pages[0]["read"] and pages[0]["execute"]
    assert not pages[0]["write"]
    assert pages[1]["vaddr"] == 0x401000 and pages[1]["file_bytes"] == 0
    assert pages[1]["zero_suffix"] == PAGE and pages[1]["execute"]
    assert guards[0] == {"start": 0x3FF000, "end": 0x400000, "page_count": 1}
    assert guards[1] == {"start": 0x402000, "end": 0x404000, "page_count": 2}


def test_permissions():
    pages = [blank_page() for _ in range(4)]
    guards = [blank_guard() for _ in range(2)]
    expect_error("PermissionDenied", lambda: prepare(pages, guards, allowed=6))
    assert pages[0]["vaddr"] == 0 and guards[0]["start"] == 0
    expect_error("InvalidPolicy", lambda: prepare(pages, guards, allowed=8))
    expect_error("WriteExecDenied", lambda: prepare(pages, guards, flags=7))
    expect_error("ExecutableNotFileBacked", lambda: prepare(pages, guards, plan={**PLAN, "bss_only": True}))


def test_bounded_atomic():
    pages = [blank_page()]
    guards = [blank_guard() for _ in range(2)]
    expect_error("OutputTooSmall", lambda: prepare(pages, guards, before=1, after=2))
    assert pages[0]["vaddr"] == 0 and guards[0]["start"] == 0
    pages4 = [blank_page() for _ in range(4)]
    guards1 = [blank_guard()]
    expect_error("GuardBufferTooSmall", lambda: prepare(pages4, guards1, before=1, after=2))
    assert pages4[0]["vaddr"] == 0 and guards1[0]["start"] == 0
    expect_error("GuardLimitExceeded", lambda: prepare(pages4, guards1, before=17))
    expect_error("GuardLimitExceeded", lambda: prepare(pages4, guards1, before=9, after=8))
    expect_error("PageBudgetExceeded", lambda: prepare(pages4, guards1, max_pages=1))
    expect_error("GuardOutOfWindow", lambda: prepare(pages4, guards1, before=1, window=(0x400000, 0x500000)))
    expect_error("PlacementMismatch", lambda: prepare(pages4, guards1, placement={**PLACEMENT, "map_end": 0x403000}))
    expect_error("GuardConflict", lambda: prepare(
        pages4, guards1, before=1, reservations=[(0x3FF000, 0x400000)]))
    expect_error("ReservationConflict", lambda: prepare(
        pages4, guards1, reservations=[(0x400000, 0x401000)]))
    assert pages4[0]["vaddr"] == 0 and guards1[0]["start"] == 0


def make_plan_pages():
    pages = [blank_page() for _ in range(4)]
    guards = [blank_guard() for _ in range(2)]
    mp = prepare(pages, guards)
    return mp, pages, guards


def test_allocate_success_and_refusals():
    mp, pages, _ = make_plan_pages()
    alloc = Allocator.init_frames(5)
    allocate(mp, pages, alloc)
    assert [p["paddr"] for p in pages[:2]] == [0x1000, 0x2000]
    assert alloc.allocated_count == 2 and alloc.free_count == 3
    expect_error("AlreadyMapped", lambda: allocate(mp, pages, alloc))
    assert alloc.allocated_count == 2 and alloc.free_count == 3

    mp2, pages2, _ = make_plan_pages()
    small = Allocator.init_frames(1)
    err = None
    try:
        allocate(mp2, pages2, small)
    except VmError as e:
        err = e.name
    assert err == "OutOfMemory"
    assert small.allocated_count == 0 and small.free_count == 1
    assert pages2[0]["paddr"] == 0 and pages2[1]["paddr"] == 0

    uninit = Allocator()
    uninit.ready = False
    expect_error("AllocatorUninitialized", lambda: allocate(mp2, pages2, uninit))


def test_rollback_corrupted_bitmap():
    mp, pages, _ = make_plan_pages()
    alloc = Allocator.init_frames(5)
    for i in range(1, 5):
        alloc.states[i] = 0
    corrupted = list(alloc.states)
    assert alloc.free_count == 5 and corrupted == [1, 0, 0, 0, 0]
    expect_error("OutOfMemory", lambda: allocate(mp, pages, alloc))
    assert alloc.states == corrupted
    assert alloc.allocated_count == 0 and alloc.free_count == 5
    assert pages[0]["paddr"] == 0 and pages[1]["paddr"] == 0


def test_forged_pages_and_allocate_bounds():
    mp, pages, _ = make_plan_pages()
    alloc = Allocator.init_frames(5)
    forged = dict(pages[0], write=True, execute=True)
    pages[0] = forged
    expect_error("WriteExecDenied", lambda: allocate(mp, pages, alloc))
    assert alloc.allocated_count == 0 and pages[0]["paddr"] == 0
    pages[0] = dict(pages[0], write=False, zero_suffix=0)
    expect_error("InvalidPlan", lambda: allocate(mp, pages, alloc))
    assert alloc.allocated_count == 0
    tiny = [blank_page()]
    expect_error("OutputTooSmall", lambda: allocate(mp, tiny, alloc))
    assert alloc.allocated_count == 0


def test_dyn_bias_and_forged_placement():
    dyn_plan = {
        **PLAN, "kind": "Dyn", "entry": 0x10, "has_entry": True,
        "content_bytes": 0x100, "mapped_bytes": PAGE, "span_start": 0, "span_end": PAGE,
    }
    dyn_place = {
        **PLACEMENT, "kind": "Dyn", "bias": 0x301000, "entry": 0x301010,
        "has_entry": True, "map_start": 0x301000, "map_end": 0x302000,
        "file_bytes": 0x100, "content_bytes": 0x100, "mapped_bytes": PAGE,
    }
    pages = [blank_page() for _ in range(4)]
    guards = [blank_guard() for _ in range(2)]
    mp = prepare(pages, guards, allowed=7, before=0, after=0, max_pages=4,
                 placement=dyn_place, reservations=[], window=(0x300000, 0x500000),
                 plan=dyn_plan, flags=5)
    assert mp["kind"] == "Dyn" and mp["bias"] == 0x301000
    assert pages[0]["vaddr"] == 0x301000 and pages[0]["file_bytes"] == 0x100
    for bad in (
        {**dyn_place, "bias": 0},
        {**dyn_place, "bias": 0x301001},
        {**dyn_place, "map_start": 0x302000},
        {**dyn_place, "map_end": 0x303000},
        {**dyn_place, "entry": dyn_place["entry"] + 1},
        {**dyn_place, "kind": "Exec"},
    ):
        p = [blank_page() for _ in range(4)]
        g = [blank_guard() for _ in range(2)]
        expect_error("PlacementMismatch", lambda bad=bad: prepare(
            p, g, allowed=7, before=0, after=0, max_pages=4, placement=bad,
            reservations=[], window=(0x300000, 0x500000), plan=dyn_plan, flags=5))
        assert p[0]["vaddr"] == 0 and g[0]["start"] == 0


TESTS = [
    ("prepare descriptors and guards", test_prepare),
    ("permission ceiling and W^X", test_permissions),
    ("bounded buffers and guard bounds atomic", test_bounded_atomic),
    ("allocation success and prechecks", test_allocate_success_and_refusals),
    ("corrupted bitmap partial-allocation rollback", test_rollback_corrupted_bitmap),
    ("forged page and allocate buffer bounds", test_forged_pages_and_allocate_bounds),
    ("ET_DYN positive bias and forged placement refusals", test_dyn_bias_and_forged_placement),
]


def main() -> int:
    failed = 0
    for name, fn in TESTS:
        try:
            fn()
            print(f"PASS {name}")
        except AssertionError as err:
            failed += 1
            print(f"FAIL {name}: {err}")
    print("scope=host-side Python reference model only; no Blood compiler, guest, QEMU, or mapping")
    print(f"reference_model_tests={len(TESTS)} failed={failed}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
