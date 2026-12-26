#!/usr/bin/env python3
"""Independent Python oracle + generator for components/memory/ verification.

This model is written from the component's documented semantics (README.md and
memory.blood's public contract), NOT by calling or translating the Blood source.
It generates a Blood test file that asserts the actual component behavior against
expected counters, frame states, raw bitmap words, exact yielded addresses, and
error variants for adversarial/random maps and operation sequences.

Usage:
  python3 -B oracle_model.py --check   # verify checked-in generated test is current
  python3 -B oracle_model.py --write   # regenerate verification/memory/tests/oracle_generated_tests.blood
  python3 -B oracle_model.py --summary # print case/operation summary
"""

import argparse
import os
import random
import sys

PAGE = 4096
U64_MAX = (1 << 64) - 1
AVAILABLE = 1

UNAVAILABLE = 0
FREE = 1
ALLOCATED = 2

ERR_NAMES = {
    "uninitialized": "Uninitialized",
    "bad_window": "BadWindow",
    "window_overflow": "WindowOverflow",
    "bitmap_too_small": "BitmapTooSmall",
    "malformed_map": "MalformedMap",
    "map_range_overflow": "MapRangeOverflow",
    "unaligned_address": "UnalignedAddress",
    "invalid_range": "InvalidRange",
    "empty_request": "EmptyRequest",
    "bad_alignment": "BadAlignment",
    "out_of_memory": "OutOfMemory",
    "already_allocated": "AlreadyAllocated",
    "not_allocated": "NotAllocated",
    "out_of_window": "OutOfWindow",
}


class MemoryError(Exception):
    def __init__(self, name):
        super().__init__(name)
        self.name = name


class Oracle:
    """Independent model of the documented allocator semantics."""

    def __init__(self, base, frame_count):
        if base % PAGE != 0 or frame_count == 0:
            raise MemoryError("bad_window")
        if frame_count > (U64_MAX - base) // PAGE:
            raise MemoryError("window_overflow")
        self.base = base
        self.frames = frame_count
        self.states = [UNAVAILABLE] * frame_count
        self.cursor = 0
        self.ready = True

    @property
    def limit(self):
        return self.base + self.frames * PAGE

    def counts(self):
        free = sum(1 for s in self.states if s == FREE)
        alloc = sum(1 for s in self.states if s == ALLOCATED)
        return free, alloc, self.frames - free - alloc

    def words(self):
        nwords = self.frames // 32 + (1 if self.frames % 32 else 0)
        out = [0] * nwords
        for idx, state in enumerate(self.states):
            out[idx // 32] |= (state & 3) << ((idx % 32) * 2)
        return out

    def init_entries(self, entries):
        # Validate every entry's arithmetic before touching state.
        for base, length, _kind in entries:
            if length > U64_MAX - base:
                raise MemoryError("map_range_overflow")
        states = [UNAVAILABLE] * self.frames
        # Available entries: only whole frames fully inside [base, base+length).
        for base, length, kind in entries:
            if kind != AVAILABLE or length == 0:
                continue
            end = base + length
            first = (base + PAGE - 1) // PAGE
            last = end // PAGE  # exclusive
            lo = max(first, self.base // PAGE)
            hi = min(last, self.base // PAGE + self.frames)
            for af in range(lo, hi):
                states[af - self.base // PAGE] = FREE
        # Non-available entries reserve every overlapped frame and win.
        for base, length, kind in entries:
            if kind == AVAILABLE or length == 0:
                continue
            end = base + length
            first = base // PAGE
            last = (end + PAGE - 1) // PAGE  # exclusive
            lo = max(first, self.base // PAGE)
            hi = min(last, self.base // PAGE + self.frames)
            for af in range(lo, hi):
                states[af - self.base // PAGE] = UNAVAILABLE
        self.states = states
        self.cursor = 0
        return self.counts()

    def reserve(self, start, end):
        if start > end:
            raise MemoryError("invalid_range")
        if start == end:
            return
        first = start // PAGE
        last = end // PAGE + (1 if end % PAGE else 0)
        lo = max(first, self.base // PAGE)
        hi = min(last, self.base // PAGE + self.frames)
        if lo >= hi:
            return
        idxs = range(lo - self.base // PAGE, hi - self.base // PAGE)
        if any(self.states[i] == ALLOCATED for i in idxs):
            raise MemoryError("already_allocated")
        for i in idxs:
            self.states[i] = UNAVAILABLE

    def allocate_frames(self, count, align):
        if count == 0:
            raise MemoryError("empty_request")
        if align < PAGE or (align & (align - 1)) != 0:
            raise MemoryError("bad_alignment")
        free, _alloc, _unavail = self.counts()
        if count > free:
            raise MemoryError("out_of_memory")
        # Scan at most one full pass from the persistent cursor.
        idx = self.cursor
        for _ in range(self.frames):
            candidate = self.base + idx * PAGE
            if (candidate & (align - 1)) == 0 and idx + count <= self.frames:
                if all(self.states[idx + k] == FREE for k in range(count)):
                    for k in range(count):
                        self.states[idx + k] = ALLOCATED
                    nxt = idx + count
                    self.cursor = nxt if nxt < self.frames else 0
                    return candidate
            idx = 0 if idx + 1 == self.frames else idx + 1
        raise MemoryError("out_of_memory")

    def free_frames(self, addr, count):
        if count == 0:
            raise MemoryError("empty_request")
        if addr % PAGE != 0:
            raise MemoryError("unaligned_address")
        if addr < self.base:
            raise MemoryError("out_of_window")
        offset = (addr - self.base) // PAGE
        if offset >= self.frames or count > self.frames - offset:
            raise MemoryError("out_of_window")
        if any(self.states[offset + k] != ALLOCATED for k in range(count)):
            raise MemoryError("not_allocated")
        for k in range(count):
            self.states[offset + k] = FREE
        if offset < self.cursor:
            self.cursor = offset

    def state_at(self, addr):
        if addr % PAGE != 0:
            raise MemoryError("unaligned_address")
        if addr < self.base:
            raise MemoryError("out_of_window")
        off = (addr - self.base) // PAGE
        if off >= self.frames:
            raise MemoryError("out_of_window")
        return self.states[off]


def raw_map_bytes(entries):
    out = []
    for base, length, kind in entries:
        out += [20, 0, 0, 0]  # size = 20 little-endian
        out += [(base >> (8 * i)) & 0xff for i in range(8)]
        out += [(length >> (8 * i)) & 0xff for i in range(8)]
        out += [(kind >> (8 * i)) & 0xff for i in range(4)]
    return out


def generate():
    rng = random.Random(0xB100D05)
    cases = []

    # 1. Hand-constructed adversarial maps with overlaps, partial frames,
    # duplicates, and every kind class.
    cases.append(
        {
            "name": "generated overlapping partial-frame multikind map",
            "base": 0x100000,
            "frames": 48,
            "entries": [
                (0x100000, 0x5000, 1),
                (0x100000, 0x5000, 1),
                (0x103100, 0x2E00, 1),
                (0x104FFF, 0x1002, 2),  # partial reserve kills 0x104000 & 0x105000
                (0x108000, 0x5000, 1),
                (0x108000, 0x800, 3),   # reclaimable partial -> kill 0x108000
                (0x109FFF, 0x2002, 4),  # NVS unaligned -> kill 0x109000..0x10b000
                (0x10C000, 0, 1),
                (0x10C000, 0x1000, 1),
                (0x10D000, 0x4000, 7),  # unknown type wins
                (0x10F000, 0x4000, 1),  # available overlaps unknown 0x10D..0x110
                (0x10F000, 0x3000, 1),
                (0x110000, 0x2000, 1),
                (0x110000, 0x2000, 5),  # bad RAM wins
                (0x112000, 0x1000, 1),
                (0x112000, 0x1000, 0),  # kind 0 wins
                (0x113000, 0x1000, 1),
                (0x111FFF, 1, 0xFFFFFFFF),  # partial unknown -> frame 0x111000
                (0x100000, 0x1000, 2),  # earlier reserved overlapping first avail
            ],
            "raw": True,
            "ops": [
                ("reserve", 0x103200, 0x104200),
                ("alloc", 2, 0x2000),
                ("alloc", 1, PAGE),
                ("free", 0x104000, 1),
                ("free", 0x104000, 1),
                ("reserve", 0x104000, 0x105000),
                ("alloc", 1, 0x2000),
                ("free", 0x104000, 1),
                ("alloc", 3, PAGE),
                ("free", 0x100000, 2),
            ],
        }
    )

    # 2. Nonzero windows including top-of-u64 address arithmetic.
    cases.append(
        {
            "name": "generated top-of-u64 window arithmetic",
            "base": 0xFFFFFFFFFFFFE000,
            "frames": 1,
            "entries": [
                (0xFFFFFFFFFFFFE000, 0x1000, 1),
                (0xFFFFFFFFFFFFF000, 0x1000, 1),  # outside window; end would wrap
            ],
            "raw": False,
            "ops": [
                ("alloc", 1, PAGE),
                ("alloc", 1, 0x2000),
                ("free", 0xFFFFFFFFFFFFE000, 1),
                ("free", 0xFFFFFFFFFFFFE000, 1),
                ("reserve", 0xFFFFFFFFFFFFE000, 0xFFFFFFFFFFFFFFFF),
                ("alloc", 1, PAGE),
                ("reserve", 0xFFFFFFFFFFFFF000, 0xFFFFFFFFFFFFFFFF),
            ],
        }
    )

    # Note: entry 2 above would overflow base+length; replace with a valid
    # extreme entry that ends exactly at U64_MAX (no overflow).
    cases[1]["entries"] = [
        (0xFFFFFFFFFFFFE000, 0x1000, 1),
        (0xFFFFFFFFFFFFE000, 0x1FFF, 2),  # overlaps and masks the only frame
        (0xFFFFFFFFFFFFFFFE, 1, 1),  # partial last byte, no whole frame
    ]
    # Make this case exercise a free frame first, then extreme reservations.
    cases[1]["entries"] = [
        (0xFFFFFFFFFFFFE000, 0x1000, 1),
        (0xFFFFFFFFFFFFFFFE, 1, 1),  # partial byte outside frame
    ]

    # 3. Nonzero unaligned-base-ish window and alignment behavior.
    cases.append(
        {
            "name": "generated 4k-base alignment holes",
            "base": 0x1000,
            "frames": 16,
            "entries": [
                (0x1000, 0xE000, 1),
                (0x5000, 0x1000, 2),
                (0x7000, 0x1000, 3),
                (0xB000, 0x1000, 2),
                (0xD000, 0x1000, 4),
            ],
            "raw": True,
            "ops": [
                ("alloc", 2, 0x4000),
                ("alloc", 2, 0x4000),
                ("free", 0x4000, 1),
                ("alloc", 1, 0x4000),
                ("reserve", 0x3000, 0x6000),
                ("free", 0x5000, 1),
                ("alloc", 1, 0x2000),
                ("alloc", 16, PAGE),
                ("free", 0x9000, 1),
                ("alloc", 2, 0x2000),
            ],
        }
    )

    # 4. Randomized maps and deterministic operation sequences.
    bases = [0, 0x1000, 0x1FF000, 0x100000, 0x01000000, 0x7FFF000]
    frame_counts = [16, 24, 31, 32, 33, 48, 64]
    kinds = [1, 1, 1, 1, 2, 2, 3, 4, 5, 0, 7, 0x80000000]
    for case_i in range(16):
        base = bases[case_i % len(bases)]
        frames = frame_counts[(case_i * 3 + 1) % len(frame_counts)]
        window_end = base + frames * PAGE
        entries = []
        for _ in range(rng.randint(2, 8)):
            # Mix aligned/unaligned and inside/outside-window ranges.
            anchor = base + rng.randint(-2, frames + 2) * PAGE
            if anchor < 0:
                anchor = 0
            ebase = anchor + rng.choice([0, 0, 1, 0x123, 0x800, 0xFFF, 0x1001])
            if ebase > 0x7FFFF000:
                ebase = 0x7FFFF000
            max_len = 0x7FFFF000 - ebase
            length = rng.choice(
                [0, 1, 0xFF, 0x1000, 0x1800, 0x2000, 0x5000, rng.randint(1, 0x8000)]
            )
            if length > max_len:
                length = max_len
            entries.append((ebase, length, rng.choice(kinds)))
        # Ensure at least one recognizable available range in most cases.
        if case_i % 4 != 3:
            entries.append((base, frames * PAGE, 1))
        if case_i % 5 == 0:
            entries.append((base, frames * PAGE, 1))
        model = Oracle(base, frames)
        model.init_entries(entries)
        ops = []
        successful_allocs = []
        for step in range(12):
            choice = rng.randrange(10)
            if choice < 4:
                count = rng.choice([0, 1, 1, 2, 3, 4])
                align = rng.choice(
                    [PAGE, PAGE, 0x2000, 0x4000, 0x200000, 0, 2048, 4095, 6144, 1 << 63]
                )
                before = dict(model=model)
                try:
                    addr = model.allocate_frames(count, align)
                    expected = ("ok_addr", addr)
                    successful_allocs.append((addr, count))
                except MemoryError as e:
                    expected = ("err", e.name)
                ops.append(("alloc", count, align, expected))
            elif choice < 6:
                start_kind = rng.randrange(5)
                off = rng.randint(-2, frames + 2) * PAGE
                if start_kind == 0:
                    start = base + off
                elif start_kind == 1:
                    start = base + off + 1
                elif start_kind == 2:
                    start = base + off + 0xFFF
                elif start_kind == 3:
                    start = rng.choice([0, base, window_end, U64_MAX - 0xFFF])
                else:
                    start = base + rng.randrange(0, frames * PAGE + 1)
                if start < 0:
                    start = 0
                span = rng.choice([0, 1, PAGE, 2 * PAGE + 0x800, 5 * PAGE])
                if start > U64_MAX - span:
                    span = U64_MAX - start
                end = start + span
                if rng.randrange(12) == 0 and start > 0:
                    start, end = end, start  # reversed range
                if rng.randrange(20) == 0:
                    end = U64_MAX
                try:
                    model.reserve(start, end)
                    expected = ("ok",)
                except MemoryError as e:
                    expected = ("err", e.name)
                ops.append(("reserve", start, end, expected))
            elif choice < 8:
                # Free an allocated address (or sometimes double/unallocated).
                allocated = [
                    base + i * PAGE
                    for i, st in enumerate(model.states)
                    if st == ALLOCATED
                ]
                if allocated and rng.randrange(3) != 0:
                    addr = rng.choice(allocated)
                    if rng.randrange(8) == 0:
                        addr += 1  # unaligned
                else:
                    addr = base + rng.choice([-1, 0, frames // 2, frames, frames + 1]) * PAGE
                    if addr < 0:
                        addr = 0
                if rng.randrange(4) == 0:
                    count = 0
                else:
                    count = rng.choice([1, 1, 2, 3, 0xFFFFFFFFFFFFFFFF])
                try:
                    model.free_frames(addr, count)
                    expected = ("ok",)
                except MemoryError as e:
                    expected = ("err", e.name)
                ops.append(("free", addr, count, expected))
            else:
                addr = base + rng.choice(
                    [-1, 0, frames // 2, frames, frames + 1]
                ) * PAGE + rng.choice([0, 0, 1, 0xFFF])
                if addr < 0:
                    addr = 0
                try:
                    st = model.state_at(addr)
                    expected = ("ok_state", st)
                except MemoryError as e:
                    expected = ("err", e.name)
                ops.append(("state", addr, expected))
        cases.append(
            {
                "name": f"generated random map/ops seed-case {case_i}",
                "base": base,
                "frames": frames,
                "entries": entries,
                "raw": False,
                "ops": ops,
            }
        )

    return cases


def replay(case):
    """Replay a case and return snapshots after each op for emission/debug.

    Manual cases may omit the expected result; replay records the oracle's
    result into the normalized op tuple. Random cases include an expectation
    which is checked against the oracle to guard the generator itself.
    """
    model = Oracle(case["base"], case["frames"])
    model.init_entries(case["entries"])
    snapshots = []
    for raw_op in case["ops"]:
        tag = raw_op[0]
        if tag == "alloc":
            count, align = raw_op[1], raw_op[2]
            if len(raw_op) > 3:
                expected = raw_op[3]
            else:
                expected = None
            try:
                addr = model.allocate_frames(count, align)
                actual = ("ok_addr", addr)
            except MemoryError as e:
                actual = ("err", e.name)
            if expected is not None:
                assert actual == expected, (case["name"], raw_op, actual)
            op = ("alloc", count, align, actual)
        elif tag == "reserve":
            start, end = raw_op[1], raw_op[2]
            if len(raw_op) > 3:
                expected = raw_op[3]
            else:
                expected = None
            try:
                model.reserve(start, end)
                actual = ("ok",)
            except MemoryError as e:
                actual = ("err", e.name)
            if expected is not None:
                assert actual == expected, (case["name"], raw_op, actual)
            op = ("reserve", start, end, actual)
        elif tag == "free":
            addr, count = raw_op[1], raw_op[2]
            if len(raw_op) > 3:
                expected = raw_op[3]
            else:
                expected = None
            try:
                model.free_frames(addr, count)
                actual = ("ok",)
            except MemoryError as e:
                actual = ("err", e.name)
            if expected is not None:
                assert actual == expected, (case["name"], raw_op, actual)
            op = ("free", addr, count, actual)
        elif tag == "state":
            addr = raw_op[1]
            if len(raw_op) > 2:
                expected = raw_op[2]
            else:
                expected = None
            try:
                st = model.state_at(addr)
                actual = ("ok_state", st)
            except MemoryError as e:
                actual = ("err", e.name)
            if expected is not None:
                assert actual == expected, (case["name"], raw_op, actual)
            op = ("state", addr, actual)
        else:
            raise AssertionError(raw_op)
        free, alloc, unavail = model.counts()
        snapshots.append(
            {
                "op": op,
                "free": free,
                "allocated": alloc,
                "unavailable": unavail,
                "words": model.words(),
                "states": list(model.states),
            }
        )
    return model, snapshots


def emit_case(case, out):
    model_initial = Oracle(case["base"], case["frames"])
    model_initial.init_entries(case["entries"])
    free, alloc, unavail = model_initial.counts()
    nwords = case["frames"] // 32 + (1 if case["frames"] % 32 else 0)
    out.append(f'test "{case["name"]}" {{')
    out.append(f'    let entries = [')
    for base, length, kind in case["entries"]:
        out.append(
            f"        memory.MmapEntry {{ base: {base}u64, length: {length}u64, kind: {kind}u32 }},"
        )
    out.append(f"    ]")
    out.append(
        f"    let alloc = memory.Allocator.empty()"
    )
    out.append(f"    let state = [0u64; {nwords}]")
    if case["raw"]:
        raw = raw_map_bytes(case["entries"])
        rows = []
        for i in range(0, len(raw), 16):
            rows.append("        " + ", ".join(f"0x{b:02x}u8" for b in raw[i : i + 16]) + ",")
        out.append("    let raw = [")
        out.extend(rows)
        out.append("    ]")
        out.append(
            f"    match (try alloc.init_from_mmap(mut state, {case['base']}u64, {case['frames']}u64, raw, {len(raw)}u64)) {{"
        )
        out.append("        .Ok(_) => assert true,")
        out.append("        .Err(_) => assert false,")
        out.append("    }")
        out.append(
            f"    assert alloc.base() == {case['base']}u64"
        )
        out.append(
            f"    assert alloc.limit() == {model_initial.limit}u64"
        )
        # Also verify entries variant agrees for the same map.
        out.append(f"    let alloc2 = memory.Allocator.empty()")
        out.append(f"    let state2 = [0u64; {nwords}]")
        out.append(
            f"    match (try alloc2.init_from_entries(mut state2, {case['base']}u64, {case['frames']}u64, entries)) {{"
        )
        out.append("        .Ok(_) => assert true,")
        out.append("        .Err(_) => assert false,")
        out.append("    }")
        out.append(f"    expect_oracle_words(state2, state)")
    else:
        out.append(
            f"    match (try alloc.init_from_entries(mut state, {case['base']}u64, {case['frames']}u64, entries)) {{"
        )
        out.append("        .Ok(_) => assert true,")
        out.append("        .Err(_) => assert false,")
        out.append("    }")
    out.append(f"    assert alloc.is_initialized()")
    out.append(f"    assert alloc.frame_count() == {case['frames']}u64")
    out.append(f"    assert alloc.free_count() == {free}u64")
    out.append(f"    assert alloc.allocated_count() == {alloc}u64")
    out.append(f"    assert alloc.unavailable_count() == {unavail}u64")
    expected_words_init = ", ".join(f"0x{w:016x}u64" for w in model_initial.words())
    out.append(f"    expect_oracle_words(state, [{expected_words_init}])")
    out.append("    assert alloc.limit() == alloc.base() + alloc.frame_count() * memory.PAGE_SIZE")

    _model, snapshots = replay(case)
    for snap in snapshots:
        op = snap["op"]
        if op[0] == "alloc":
            _tag, count, align, expected = op
            out.append(
                f"    match (try alloc.allocate_frames(mut state, {count}u64, {align}u64)) {{"
            )
            if expected[0] == "ok_addr":
                out.append(f"        .Ok(v) => assert v == {expected[1]}u64,")
                out.append("        .Err(_) => assert false,")
            else:
                out.append("        .Ok(_) => assert false,")
                out.append(
                    f"        .Err(e) => assert e is memory.MemoryError.{ERR_NAMES[expected[1]]},"
                )
            out.append("    }")
        elif op[0] == "reserve":
            _tag, start, end, expected = op
            out.append(
                f"    match (try alloc.reserve_range(mut state, {start}u64, {end}u64)) {{"
            )
            if expected[0] == "ok":
                out.append("        .Ok(_) => assert true,")
                out.append("        .Err(_) => assert false,")
            else:
                out.append("        .Ok(_) => assert false,")
                out.append(
                    f"        .Err(e) => assert e is memory.MemoryError.{ERR_NAMES[expected[1]]},"
                )
            out.append("    }")
        elif op[0] == "free":
            _tag, addr, count, expected = op
            out.append(
                f"    match (try alloc.free_frames(mut state, {addr}u64, {count}u64)) {{"
            )
            if expected[0] == "ok":
                out.append("        .Ok(_) => assert true,")
                out.append("        .Err(_) => assert false,")
            else:
                out.append("        .Ok(_) => assert false,")
                out.append(
                    f"        .Err(e) => assert e is memory.MemoryError.{ERR_NAMES[expected[1]]},"
                )
            out.append("    }")
        elif op[0] == "state":
            _tag, addr, expected = op
            out.append(f"    match (try alloc.frame_state(state, {addr}u64)) {{")
            if expected[0] == "err":
                out.append("        .Ok(_) => assert false,")
                out.append(
                    f"        .Err(e) => assert e is memory.MemoryError.{ERR_NAMES[expected[1]]},"
                )
            else:
                st_name = {
                    UNAVAILABLE: "Unavailable",
                    FREE: "Free",
                    ALLOCATED: "Allocated",
                }[expected[1]]
                out.append(f"        .Ok(s) => assert s is memory.FrameState.{st_name},")
                out.append("        .Err(_) => assert false,")
            out.append("    }")
        else:
            raise AssertionError(op)
        out.append(f"    assert alloc.free_count() == {snap['free']}u64")
        out.append(f"    assert alloc.allocated_count() == {snap['allocated']}u64")
        out.append(f"    assert alloc.unavailable_count() == {snap['unavailable']}u64")
        words = ", ".join(f"0x{w:016x}u64" for w in snap["words"])
        out.append(f"    expect_oracle_words(state, [{words}])")
    # Final frame-state query for every frame via raw words already checked;
    # also spot-check API agreement at aligned addresses inside the window.
    spot = sorted(
        {
            0,
            case["frames"] // 2,
            case["frames"] - 1,
        }
    )
    for idx in spot:
        st = replay(case)[0].states[idx]
        st_name = {
            UNAVAILABLE: "Unavailable",
            FREE: "Free",
            ALLOCATED: "Allocated",
        }[st]
        addr = case["base"] + idx * PAGE
        out.append(
            f"    assert alloc.frame_state(state, {addr}u64)? is memory.FrameState.{st_name}"
        )
    out.append("}")
    out.append("")


def render(cases):
    lines = [
        "/// GENERATED by verification/memory/tools/oracle_model.py --write.",
        "/// Do not edit by hand; regenerate instead. Independent Python oracle",
        "/// expectations checked against components/memory/memory.blood public API.",
        "namespace memory.verify;",
        "",
        "priv fn expect_oracle_words(state: [u64], expected: [u64]) {",
        "    assert state.len() == expected.len()",
        "    for i in 0..expected.len() {",
        "        assert state[i] == expected[i]",
        "    }",
        "}",
        "",
    ]
    for case in cases:
        emit_case(case, lines)
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--summary", action="store_true")
    ap.add_argument(
        "--out",
        default=os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "tests",
            "oracle_generated_tests.blood",
        ),
    )
    args = ap.parse_args()
    cases = generate()
    # Replay all cases to ensure internal consistency of expected snapshots.
    total_ops = 0
    for case in cases:
        _model, snaps = replay(case)
        total_ops += len(snaps)
    text = render(cases)
    if args.summary:
        print(f"cases={len(cases)} ops={total_ops} lines={text.count(chr(10))}")
        for case in cases:
            print(
                f"  {case['name']}: frames={case['frames']} entries={len(case['entries'])} ops={len(case['ops'])} raw={case['raw']}"
            )
    if args.write:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(text)
        print(f"wrote {args.out}")
    if args.check:
        with open(args.out, "r", encoding="utf-8") as f:
            existing = f.read()
        if existing != text:
            print("oracle_generated_tests.blood is out of date", file=sys.stderr)
            return 1
        print(f"generated tests current: {len(cases)} cases, {total_ops} ops")
    return 0


if __name__ == "__main__":
    sys.exit(main())
