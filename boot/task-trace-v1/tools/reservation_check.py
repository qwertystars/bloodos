#!/usr/bin/env python3
"""Deterministic lightweight checks for the task-guest scratch+trace reservation overlay.

Stdlib only. No compiler/emitter build, Blood VM execution, QEMU, heavy scope/scope
runner, network, external scratch, or Git write. Reads preserved tracked inputs
read-only and models the exact published `components/memory` two-bit-bitmap
allocator semantics. Scratch is confined to checkout
`.bloodos/work/team-trace-integration/`.

Checks:
- old handoff layout leaves [0x2008000, 0x200c000) free and actually allocatable;
- patched layout reserves the exact window before first allocation and excludes it;
- deterministic allocator cases: collision, exhaustion, partial reservation rollback,
  actual allocation exclusion;
- emitters preserve absent guards and RW+NX stack scratch mappings (no W^X change);
- cover patch source/test/doc anchors and preserved v2/v3/legacy archive hashes.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import trace_paths  # noqa: E402

PAGE = 0x1000
U64_MAX = (1 << 64) - 1
FRAMES_PER_WORD = 32
WORD_BYTES = 8
STATE_UNAVAILABLE = 0
STATE_FREE = 1
STATE_ALLOCATED = 2

SCRATCH_VADDR = 0x2008000
SCRATCH_PAGES = 4
SCRATCH_BYTES = SCRATCH_PAGES * PAGE
SCRATCH_END = SCRATCH_VADDR + SCRATCH_BYTES
TRACE_VADDR = 0x200c000
TRACE_PAGES = 2
TRACE_BYTES = TRACE_PAGES * PAGE
TRACE_END = TRACE_VADDR + TRACE_BYTES
GUEST_PAGES = SCRATCH_PAGES + TRACE_PAGES
HANDOFF_VADDR = 0x2005000
HANDOFF_BYTES = 0x1000
BITMAP_VADDR = 0x2006000
BITMAP_BYTES = 0x2000
WINDOW_BASE = 0
WINDOW_FRAMES = 32768
FRAME_WINDOW_BYTES = WINDOW_FRAMES * PAGE

# qemu/emitter handoff fixed ranges (excluding payload PT_LOAD segments).
HANDOFF_FIXED_OLD = [
    (0x100000, 0x103000),
    (0x1000000, 0x1007000),
    (0x2000000, 0x2005000),
    (0x2005000, 0x2006000),
    (0x2006000, 0x2008000),
    (0x200f000, 0x2014000),
]
HANDOFF_FIXED_PATCHED = [
    (0x100000, 0x103000),
    (0x1000000, 0x1007000),
    (0x2000000, 0x2005000),
    (0x2005000, 0x2006000),
    (0x2006000, 0x2008000),
    (SCRATCH_VADDR, SCRATCH_END),
    (TRACE_VADDR, TRACE_END),
    (0x200f000, 0x2014000),
]
LOW_POLICY_END = 0x100000

# Frozen public archive anchors (field-verified pin hashes, not live regenerated).
PRESERVED_ARCHIVE = {
    "boot/out/v3/boot-image.elf": "bd5be4d7888dc06d13a9ee994e9e6b7d8874f5bdc48e47e38d82fcaf73190988",
    "boot/out/v3/kernel-payload.elf": "67550f54014bd9b912189f5d5e02e71f7fc4b770f88b7f0af40bbd8917ba99a6",
    "boot/out/v3/SHA256SUMS": "321f39c9804e4aa9f41e1f9ce32a5cfac2c793468242b38b2f8d936f58355790",
    "boot/expected-sha256sums.v3": "321f39c9804e4aa9f41e1f9ce32a5cfac2c793468242b38b2f8d936f58355790",
    "boot/out/boot-image.elf": "809ddf3f7e2dc13acb41e4512986f200c2268050e7662275bcabab2345994340",
    "boot/out/kernel-payload.elf": "fa6144fd4a1ea88d5c0f8ccfc8e589a21ccce31b76d389273c83f5d0dc04dc5a",
    "boot/out/SHA256SUMS": "101e3b3b046b09c5eaaf6e1911b891bf732d42b42c9c14657efba507c57844f6",
    "boot/expected-sha256sums": "101e3b3b046b09c5eaaf6e1911b891bf732d42b42c9c14657efba507c57844f6",
    "boot/out/legacy-v1/SHA256SUMS": "256035dab7cb90b61c3c1b737889ca8ea66822187672cee11cfe79fc111474db",
    "boot/out/legacy-v1/boot-image.elf": "7d0b929708452763a9633f75fe48029721627c29780ed18889991143b698453c",
    "boot/out/legacy-v1/kernel-payload.elf": "56c97a2eaeb48b2d3e894275c538a9907d215165ef52a03d75ed7e532c8a18ea",
}
FROZEN_TASK_GUEST = {
    "boot/task-guest-v1/overlay/toolchain/boot_emit/main.blood": "2107671f6c812759c9732350b4ce1addd911e2577b9c05b953485c4712724f99",
    "boot/task-guest-v1/overlay/guest/source/guest/main.blood": "c9c5d3a5f44fdbde8aec03065d534cbdae400da95e0b7b6c3143c0c620a1eb68",
    "toolchain/guest-decoder-v1/overlay/toolchain/boot_emit/main.blood": "2107671f6c812759c9732350b4ce1addd911e2577b9c05b953485c4712724f99",
    "toolchain/guest-decoder-v1/overlay/toolchain/boot_emit/x86.blood": "1e481f0aa5b49783d0bc6a1d9d3166cdb50f9e82a3f0a3d23a81cd85703ffec5",
    "toolchain/guest-decoder-v1/overlay/toolchain/boot_emit/x86_decode_tests.blood": "7542b2cdd24cdd6a133b9bb34688ac00eb09a4c639cc29f88bfcf5ba424c3253",
}
PATCH_PATHS = [
    "boot/MEMORY-HANDOFF.md",
    "boot/hardening-fixtures/validate_fixtures.py",
    "boot/hardening-fixtures/wx_permissions.json",
    "boot/kernel/main.blood",
    "boot/tests/hardening/check_emitted_wx.py",
    "boot/tests/hardening/early_map_fixture_tests.py",
    "toolchain/boot_emit/main.blood",
]


class MemError(Exception):
    def __init__(self, kind: str):
        super().__init__(kind)
        self.kind = kind


class Allocator:
    """Exact semantic mirror of boot/kernel/memory.blood (two-bit bitmap)."""

    def __init__(self):
        self.ready = False
        self.base_addr = 0
        self.frame_total = 0
        self.free_total = 0
        self.allocated_total = 0
        self.cursor = 0
        self.words = None

    @staticmethod
    def bitmap_words(frame_count: int) -> int:
        return frame_count // FRAMES_PER_WORD + (1 if frame_count % FRAMES_PER_WORD else 0)

    def _check_ready(self):
        if not self.ready:
            raise MemError("Uninitialized")
        if self.words is None or len(self.words) < self.bitmap_words(self.frame_total):
            raise MemError("BitmapTooSmall")

    def _state_at(self, idx: int) -> int:
        word = idx // FRAMES_PER_WORD
        shift = (idx % FRAMES_PER_WORD) * 2
        return (self.words[word] >> shift) & 3

    def _set_state(self, idx: int, value: int):
        word = idx // FRAMES_PER_WORD
        shift = (idx % FRAMES_PER_WORD) * 2
        mask = U64_MAX ^ (3 << shift)
        self.words[word] = ((self.words[word] & mask) | ((value & 3) << shift)) & U64_MAX

    def init_from_entries(self, words, base: int, frame_count: int, entries):
        if base % PAGE != 0 or frame_count == 0:
            raise MemError("BadWindow")
        if frame_count > (U64_MAX - base) // PAGE:
            raise MemError("WindowOverflow")
        if len(words) < self.bitmap_words(frame_count):
            raise MemError("BitmapTooSmall")
        for e_base, e_length, _e_kind in entries:
            if e_length > U64_MAX - e_base:
                raise MemError("MapRangeOverflow")
        for i in range(len(words)):
            words[i] = 0
        self.ready = True
        self.base_addr = base
        self.frame_total = frame_count
        self.free_total = 0
        self.allocated_total = 0
        self.cursor = 0
        self.words = words
        base_frame = base // PAGE
        window_end = base_frame + frame_count
        # mark_available
        for e_base, e_length, e_kind in entries:
            if e_kind != 1 or e_length == 0:
                continue
            end = e_base + e_length
            first_abs = e_base // PAGE + (1 if e_base % PAGE else 0)
            end_abs = end // PAGE
            lo = max(first_abs, base_frame)
            hi = min(end_abs, window_end)
            for at in range(lo, hi):
                idx = at - base_frame
                if self._state_at(idx) == STATE_UNAVAILABLE:
                    self._set_state(idx, STATE_FREE)
                    self.free_total += 1
        # mask_unavailable
        for e_base, e_length, e_kind in entries:
            if e_kind == 1 or e_length == 0:
                continue
            end = e_base + e_length
            first_abs = e_base // PAGE
            end_abs = end // PAGE + (1 if end % PAGE else 0)
            lo = max(first_abs, base_frame)
            hi = min(end_abs, window_end)
            for at in range(lo, hi):
                idx = at - base_frame
                if self._state_at(idx) == STATE_FREE:
                    self._set_state(idx, STATE_UNAVAILABLE)
                    self.free_total -= 1
        return self

    def reserve_range(self, start: int, end: int):
        self._check_ready()
        if start > end:
            raise MemError("InvalidRange")
        if start == end:
            return
        first_abs = start // PAGE
        end_abs = end // PAGE + (1 if end % PAGE else 0)
        base_frame = self.base_addr // PAGE
        window_end = base_frame + self.frame_total
        lo = max(first_abs, base_frame)
        hi = min(end_abs, window_end)
        if lo >= hi:
            return
        for check in range(lo, hi):
            idx = check - base_frame
            if self._state_at(idx) == STATE_ALLOCATED:
                raise MemError("AlreadyAllocated")
        cleared = 0
        for at in range(lo, hi):
            idx = at - base_frame
            if self._state_at(idx) == STATE_FREE:
                self._set_state(idx, STATE_UNAVAILABLE)
                cleared += 1
        self.free_total -= cleared

    def _run_is_free(self, start: int, count: int) -> bool:
        return all(self._state_at(start + k) == STATE_FREE for k in range(count))

    def allocate_frames(self, count: int, align: int) -> int:
        self._check_ready()
        if count == 0:
            raise MemError("EmptyRequest")
        if align < PAGE or (align & (align - 1)) != 0:
            raise MemError("BadAlignment")
        if count > self.free_total:
            raise MemError("OutOfMemory")
        start_limit = self.frame_total - count
        found = False
        found_addr = 0
        done = False
        idx = self.cursor
        scanned = 0
        while not done:
            if scanned >= self.frame_total:
                done = True
            else:
                candidate = self.base_addr + idx * PAGE
                if candidate % align == 0 and idx <= start_limit and self._run_is_free(idx, count):
                    for k in range(count):
                        self._set_state(idx + k, STATE_ALLOCATED)
                    self.allocated_total += count
                    self.free_total -= count
                    nxt = idx + count
                    self.cursor = nxt if nxt < self.frame_total else 0
                    found = True
                    found_addr = candidate
                    done = True
                else:
                    idx = 0 if idx + 1 == self.frame_total else idx + 1
                    scanned += 1
        if not found:
            raise MemError("OutOfMemory")
        return found_addr

    def allocate_frame(self) -> int:
        return self.allocate_frames(1, PAGE)

    def free_frames(self, addr: int, count: int):
        self._check_ready()
        if count == 0:
            raise MemError("EmptyRequest")
        if addr % PAGE != 0:
            raise MemError("UnalignedAddress")
        if addr < self.base_addr:
            raise MemError("OutOfWindow")
        frame_off = (addr - self.base_addr) // PAGE
        if frame_off >= self.frame_total or count > self.frame_total - frame_off:
            raise MemError("OutOfWindow")
        for check in range(count):
            if self._state_at(frame_off + check) != STATE_ALLOCATED:
                raise MemError("NotAllocated")
        for k in range(count):
            self._set_state(frame_off + k, STATE_FREE)
        self.allocated_total -= count
        self.free_total += count
        if frame_off < self.cursor:
            self.cursor = frame_off

    def free_frame(self, addr: int):
        self.free_frames(addr, 1)

    def frame_state(self, addr: int) -> str:
        self._check_ready()
        if addr % PAGE != 0:
            raise MemError("UnalignedAddress")
        if addr < self.base_addr:
            raise MemError("OutOfWindow")
        frame_off = (addr - self.base_addr) // PAGE
        if frame_off >= self.frame_total:
            raise MemError("OutOfWindow")
        st = self._state_at(frame_off)
        return {STATE_FREE: "Free", STATE_ALLOCATED: "Allocated"}.get(st, "Unavailable")

    def unavailable_count(self) -> int:
        return self.frame_total - self.free_total - self.allocated_total


def expect_error(kind: str, fn):
    try:
        fn()
    except MemError as exc:
        assert exc.kind == kind, f"expected {kind}, got {exc.kind}"
        return
    raise AssertionError(f"expected {kind}, operation succeeded")


def test_old_layout_leaves_scratch_free_and_allocatable():
    state = [0] * 1024
    alloc = Allocator().init_from_entries(state, WINDOW_BASE, WINDOW_FRAMES, [(0, FRAME_WINDOW_BYTES, 1)])
    alloc.reserve_range(0, LOW_POLICY_END)
    for lo, hi in HANDOFF_FIXED_OLD:
        alloc.reserve_range(lo, hi)
    for i in range(SCRATCH_PAGES):
        assert alloc.frame_state(SCRATCH_VADDR + i * PAGE) == "Free"
    assert alloc.allocate_frame() == 0x103000
    hit = None
    for _ in range(WINDOW_FRAMES):
        try:
            addr = alloc.allocate_frame()
        except MemError as exc:
            assert exc.kind == "OutOfMemory"
            break
        if SCRATCH_VADDR <= addr < SCRATCH_END:
            hit = addr
            break
    assert hit == SCRATCH_VADDR, f"old layout did not allocate scratch (hit={hit!r})"
    return {"old_layout_allocated_scratch": hex(hit)}


def test_trace_gap_when_only_scratch_reserved():
    state = [0]
    alloc = Allocator().init_from_entries(
        state, SCRATCH_VADDR, GUEST_PAGES, [(SCRATCH_VADDR, GUEST_PAGES * PAGE, 1)])
    alloc.reserve_range(SCRATCH_VADDR, SCRATCH_END)
    for i in range(SCRATCH_PAGES):
        assert alloc.frame_state(SCRATCH_VADDR + i * PAGE) == "Unavailable"
    for i in range(TRACE_PAGES):
        assert alloc.frame_state(TRACE_VADDR + i * PAGE) == "Free"
    first = alloc.allocate_frame()
    assert first == TRACE_VADDR, f"trace gap did not allocate trace (hit={first!r})"
    return {"scratch_allocated_but_trace_gap_allocated": hex(first)}


def test_patched_full_window_actual_allocation_exclusion():
    state = [0] * 1024
    alloc = Allocator().init_from_entries(state, WINDOW_BASE, WINDOW_FRAMES, [(0, FRAME_WINDOW_BYTES, 1)])
    alloc.reserve_range(0, LOW_POLICY_END)
    for lo, hi in HANDOFF_FIXED_PATCHED:
        alloc.reserve_range(lo, hi)
    for i in range(GUEST_PAGES):
        assert alloc.frame_state(SCRATCH_VADDR + i * PAGE) == "Unavailable"
    free_after_reserve = alloc.free_total
    before_counts = (alloc.free_total, alloc.allocated_total, alloc.unavailable_count())
    alloc.reserve_range(SCRATCH_VADDR, TRACE_END)  # combined idempotent reservation
    assert (alloc.free_total, alloc.allocated_total, alloc.unavailable_count()) == before_counts
    first = alloc.allocate_frame()
    assert first == 0x103000
    allocated = [first]
    while True:
        try:
            allocated.append(alloc.allocate_frame())
        except MemError as exc:
            assert exc.kind == "OutOfMemory"
            break
    assert len(allocated) == free_after_reserve
    assert not any(SCRATCH_VADDR <= a < TRACE_END for a in allocated)
    assert alloc.allocated_total == free_after_reserve and alloc.free_total == 0
    assert alloc.unavailable_count() == WINDOW_FRAMES - free_after_reserve
    for i in range(GUEST_PAGES):
        assert alloc.frame_state(SCRATCH_VADDR + i * PAGE) == "Unavailable"
    return {"first": hex(first), "free_after_reserve": free_after_reserve,
            "allocated_frames": len(allocated), "scratch_allocated": 0,
            "trace_allocated": 0, "guest_reserved_pages": GUEST_PAGES}


def test_collision():
    state = [0]
    alloc = Allocator().init_from_entries(state, SCRATCH_VADDR, GUEST_PAGES,
                                          [(SCRATCH_VADDR, GUEST_PAGES * PAGE, 1)])
    assert alloc.free_total == GUEST_PAGES
    assert alloc.allocate_frame() == SCRATCH_VADDR
    word = state[0]
    counts = (alloc.free_total, alloc.allocated_total)
    expect_error("AlreadyAllocated", lambda: alloc.reserve_range(SCRATCH_VADDR, TRACE_END))
    assert state[0] == word and (alloc.free_total, alloc.allocated_total) == counts
    assert alloc.frame_state(SCRATCH_VADDR) == "Allocated"
    for i in range(1, GUEST_PAGES):
        assert alloc.frame_state(SCRATCH_VADDR + i * PAGE) == "Free"
    return {"collision_error": "AlreadyAllocated", "bitmap_unchanged": True,
            "window_states_checked": GUEST_PAGES}


def test_exhaustion():
    state = [0]
    alloc = Allocator().init_from_entries(state, SCRATCH_VADDR, GUEST_PAGES,
                                          [(SCRATCH_VADDR, GUEST_PAGES * PAGE, 1)])
    alloc.reserve_range(SCRATCH_VADDR, TRACE_END)
    assert alloc.free_total == 0 and alloc.allocated_total == 0
    word = state[0]
    alloc.reserve_range(SCRATCH_VADDR, TRACE_END)  # idempotent
    assert state[0] == word and alloc.free_total == 0
    expect_error("OutOfMemory", lambda: alloc.allocate_frame())
    assert state[0] == word and (alloc.free_total, alloc.allocated_total) == (0, 0)
    expect_error("NotAllocated", lambda: alloc.free_frame(SCRATCH_VADDR))
    assert state[0] == word
    for i in range(GUEST_PAGES):
        assert alloc.frame_state(SCRATCH_VADDR + i * PAGE) == "Unavailable"
    return {"exhaustion_error": "OutOfMemory", "free_frames": 0,
            "window_states_checked": GUEST_PAGES}


def test_partial_reservation_rollback():
    state = [0]
    alloc = Allocator().init_from_entries(state, SCRATCH_VADDR, GUEST_PAGES,
                                          [(SCRATCH_VADDR, GUEST_PAGES * PAGE, 1)])
    f0 = alloc.allocate_frame()
    f1 = alloc.allocate_frame()
    assert (f0, f1) == (SCRATCH_VADDR, SCRATCH_VADDR + PAGE)
    alloc.free_frame(f0)
    assert alloc.frame_state(f0) == "Free" and alloc.frame_state(f1) == "Allocated"
    word = state[0]
    counts = (alloc.free_total, alloc.allocated_total)
    expect_error("AlreadyAllocated", lambda: alloc.reserve_range(SCRATCH_VADDR, TRACE_END))
    assert state[0] == word and (alloc.free_total, alloc.allocated_total) == counts
    assert alloc.frame_state(f0) == "Free"
    assert alloc.frame_state(f1) == "Allocated"
    for i in range(2, GUEST_PAGES):
        assert alloc.frame_state(SCRATCH_VADDR + i * PAGE) == "Free"
    return {"rollback_mixed_range_unchanged": True, "free_frame0": True, "allocated_frame1": True}


def test_small_window_actual_allocation_exclusion():
    window_pages = GUEST_PAGES + 1
    state = [0]
    alloc = Allocator().init_from_entries(state, SCRATCH_VADDR, window_pages,
                                          [(SCRATCH_VADDR, window_pages * PAGE, 1)])
    assert alloc.free_total == window_pages
    alloc.reserve_range(SCRATCH_VADDR, TRACE_END)
    alloc.reserve_range(SCRATCH_VADDR, TRACE_END)  # idempotent
    assert alloc.free_total == 1 and alloc.allocated_total == 0
    for i in range(GUEST_PAGES):
        assert alloc.frame_state(SCRATCH_VADDR + i * PAGE) == "Unavailable"
    first = alloc.allocate_frame()
    assert first == TRACE_END
    assert (alloc.free_total, alloc.allocated_total) == (0, 1)
    expect_error("OutOfMemory", lambda: alloc.allocate_frame())
    alloc.free_frame(first)
    again = alloc.allocate_frame()
    assert again == TRACE_END
    for i in range(GUEST_PAGES):
        assert alloc.frame_state(SCRATCH_VADDR + i * PAGE) == "Unavailable"
    return {"first_alloc": hex(first), "realloc": hex(again), "scratch_allocated": 0,
            "trace_allocated": 0, "guest_reserved_pages": GUEST_PAGES}


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _lane_file(work: Path, rel: str) -> Path:
    p = work / rel
    assert p.is_file() and not p.is_symlink(), f"missing/symlink lane file {rel}"
    return p


def test_integrated_emitter_source(root: Path, work: Path):
    emitter = _lane_file(work, "overlay/toolchain/boot_emit/main.blood").read_text()
    for token in (
        "priv const GUEST_SCRATCH_VADDR: u64 = 0x2008000u64;",
        "priv const GUEST_SCRATCH_PAGES: u64 = 4u64;",
        "priv const GUEST_SCRATCH_BYTES: u64 = GUEST_SCRATCH_PAGES * PAGE_SIZE;",
        "priv const GUEST_TRACE_VADDR: u64 = 0x200c000u64;",
        "priv const GUEST_TRACE_PAGES: u64 = 2u64;",
        "priv const GUEST_TRACE_BYTES: u64 = GUEST_TRACE_PAGES * PAGE_SIZE;",
        "ranges.push(Segment { file_off: 0u64, vaddr: GUEST_SCRATCH_VADDR, size: GUEST_SCRATCH_BYTES, flags: 0u32 });",
        "ranges.push(Segment { file_off: 0u64, vaddr: GUEST_TRACE_VADDR, size: GUEST_TRACE_BYTES, flags: 0u32 });",
    ):
        assert token in emitter, token
    bitmap = emitter.index("vaddr: BITMAP_VADDR")
    scratch_at = emitter.index("vaddr: GUEST_SCRATCH_VADDR")
    trace_at = emitter.index("vaddr: GUEST_TRACE_VADDR")
    exc = emitter.index("vaddr: EXC_GUARD_VADDR")
    assert bitmap < scratch_at < trace_at < exc
    assert "if i != 0u64 && i != 15u64 {" in emitter
    assert "let paddr: u64 = STACK_GUARD_VADDR + i * PAGE_SIZE;" in emitter
    assert "pt.put_u64_le(3u64 * PAGE_SIZE + i * 8u64, paddr | 3u64 | NX_BIT);" in emitter
    for entry in range(8, 12):
        assert SCRATCH_VADDR <= 0x2000000 + entry * PAGE < SCRATCH_END
    for entry in range(12, 14):
        assert TRACE_VADDR <= 0x2000000 + entry * PAGE < TRACE_END
    assert 0 not in range(12, 14) and 15 not in range(12, 14)
    assert "if ranges.len() > HANDOFF_MAX_RANGES {" in emitter
    assert "x86.scan_segment" in emitter and "x86.validate_targets" in emitter
    assert "// Local experiment: raw 0f05 byte scan disabled" not in emitter
    # Parse the actual fixed handoff range table order emitted into the v3 image.
    table_start = emitter.index("let ranges: Vec<Segment> = Vec.new();")
    table_end = emitter.index("for i in 0..segs.len() {", table_start)
    table = emitter[table_start:table_end]
    actual_order = re.findall(
        r"ranges\.push\(Segment\s*\{\s*file_off:\s*0u64,\s*vaddr:\s*([A-Z0-9_]+),",
        table)
    expected_order = [
        "BOOT_VADDR", "PT_VADDR", "STACK_GUARD_VADDR", "HANDOFF_VADDR",
        "BITMAP_VADDR", "GUEST_SCRATCH_VADDR", "GUEST_TRACE_VADDR", "EXC_GUARD_VADDR",
    ]
    assert actual_order == expected_order, (actual_order, expected_order)
    return {"scratch_pt_stack_entries": [8, 9, 10, 11],
            "trace_pt_stack_entries": [12, 13], "guards": [0, 15],
            "handoff_order_bitmap_scratch_trace_guard": True,
            "handoff_actual_fixed_order": actual_order, "wx_unchanged": True,
            "strict_scan_present": True}


def test_integrated_guest_gate(work: Path):
    main = _lane_file(work, "overlay/guest/source/guest/main.blood").read_text()
    for token in (
        "priv const TRACE_VADDR: u64 = 0x200c000u64;",
        "priv const TRACE_BYTES: u64 = 0x2000u64;",
        "priv const TRACE_END: u64 = TRACE_VADDR + TRACE_BYTES;",
        "fn handoff_declares_reservations(ho: [u8]) -> bool",
        "if start == SCRATCH_VADDR && end == SCRATCH_END",
        "start < SCRATCH_END && SCRATCH_VADDR < end",
        "if start == TRACE_VADDR && end == TRACE_END",
        "start < TRACE_END && TRACE_VADDR < end",
        "exact_scratch && exact_trace",
    ):
        assert token in main, token
    gate_head = main.index("priv fn startup_gate")
    gate_end = main.index("pub fn main() -> u8")
    gate_body = main[gate_head:gate_end]
    assert "if !handoff_declares_reservations(ho)" in gate_body
    assert "return 101u8" in gate_body
    assert "set_slice_header(mut words, GUEST_BUF_ADDR" in main
    main_body = main.index("pub fn main() -> u8")
    startup_call = main.index("startup_gate()", main_body)
    fill_call = main.index("fill_canary()", main_body)
    run_call = main.index("run_scenario()", main_body)
    assert startup_call < fill_call < run_call
    run_body = main[main.index("priv fn run_scenario"):]
    assert run_body.index("guest.trace.init()") < run_body.index("guest.trace.init_sched(")
    assert run_body.index("guest.trace.init()") < run_body.index("guest.trace.init_ipc(")
    return {"handoff_check_before_first_scratch_and_trace_use": True,
            "scratch_vaddr": hex(SCRATCH_VADDR), "trace_vaddr": hex(TRACE_VADDR),
            "startup_gate_status": 101, "guest_regions": ["scratch", "trace"]}


def test_reservation_fixture_source(root: Path, work: Path):
    src = _lane_file(work, "reservation/guest/main.blood").read_text()
    pkg = _lane_file(work, "reservation/guest/package.blood").read_text()
    assert 'entry: "guest.reservation.main"' in pkg
    assert "pub const SCRATCH_VADDR: u64 = 0x2008000u64;" in src
    assert "pub const SCRATCH_BYTES: u64 = 0x4000u64;" in src
    assert "pub const TRACE_VADDR: u64 = 0x200c000u64;" in src
    assert "pub const TRACE_BYTES: u64 = 0x2000u64;" in src
    assert "pub fn handoff_declares_reservations(ho: [u8]) -> bool" in src
    gate = src.index("priv fn startup_gate")
    check = src.index("if !handoff_declares_reservations(ho)")
    touch = src.index("scratch[0] =")
    assert gate < check < touch
    assert "pub fn reserve_guest_regions" in src
    assert "a.reserve_range(mut state, SCRATCH_VADDR, TRACE_END)?" in src
    for token in ("scenario_collision", "scenario_exhaustion",
                  "scenario_partial_rollback", "scenario_allocation_exclusion",
                  "memory.Allocator.empty()", "memory.MemoryError.AlreadyAllocated",
                  "memory.MemoryError.OutOfMemory", "memory.MemoryError.NotAllocated"):
        assert token in src, token
    mem = root / "components/memory/memory.blood"
    assert mem.is_file() and "pub struct Allocator" in mem.read_text()
    assert "0f 05" not in src
    return {"fixture_scope": "standalone_static_not_kernel_integration",
            "uses_real_memory_allocator_api": True,
            "handoff_check_before_first_scratch_and_trace_use": True,
            "reserved_windows": ["scratch", "trace"]}


def test_preserved_archive_and_frozen_baseline(root: Path, work: Path):
    for rel, want in PRESERVED_ARCHIVE.items():
        path = root / rel
        assert path.is_file(), rel
        got = sha256_file(path)
        assert got == want, f"preserved archive drift {rel}: {got} != {want}"
    for rel, want in FROZEN_TASK_GUEST.items():
        path = root / rel
        assert path.is_file(), rel
        got = sha256_file(path)
        assert got == want, f"frozen published input drift {rel}: {got} != {want}"
    lane_overlay = work / "overlay"
    for path in lane_overlay.rglob("*"):
        if path.is_file():
            assert path.suffix not in (".elf", ".o", ".bin"), f"binary in overlay: {path}"
    return {"preserved_archive_unchanged": len(PRESERVED_ARCHIVE),
            "published_task_guest_and_decoder_bases_unchanged": len(FROZEN_TASK_GUEST),
            "overlay_source_only": True}


def run_all(root: Path, work: Path):
    results = {}
    results["old_layout_gap"] = test_old_layout_leaves_scratch_free_and_allocatable()
    results["trace_gap"] = test_trace_gap_when_only_scratch_reserved()
    results["patched_full_window_exclusion"] = test_patched_full_window_actual_allocation_exclusion()
    results["collision"] = test_collision()
    results["exhaustion"] = test_exhaustion()
    results["partial_rollback"] = test_partial_reservation_rollback()
    results["small_window_allocation_exclusion"] = test_small_window_actual_allocation_exclusion()
    results["integrated_emitter_source"] = test_integrated_emitter_source(root, work)
    results["integrated_guest_gate"] = test_integrated_guest_gate(work)
    results["reservation_fixture"] = test_reservation_fixture_source(root, work)
    results["archive_scope"] = test_preserved_archive_and_frozen_baseline(root, work)
    return results


def main():
    here = Path(__file__).resolve().parent
    work = here.parent
    root = trace_paths.find_root(here)
    scratch = trace_paths.validate_scratch_root(root)
    raw_tmp = Path(os.environ.get("TMPDIR") or (scratch / "tmp"))
    try:
        tmp = trace_paths.ensure_owned_output(raw_tmp, root, work, relative_to=scratch)
    except ValueError as exc:
        print(f"reservation_check: FAIL: {exc}", file=sys.stderr)
        return 2
    tmp.mkdir(parents=True, exist_ok=True)
    os.environ["TMPDIR"] = str(tmp)
    os.environ["TMP"] = str(tmp)
    os.environ["TEMP"] = str(tmp)
    results = run_all(root, work)
    summary = {
        "status": "PASS",
        "scope": "self-contained static allocator/source checks; no build, Blood VM, QEMU, heavy scope, Git write, or kernel integration claim",
        "checks": results,
    }
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
