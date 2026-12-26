#!/usr/bin/env python3
"""Independent Python oracle + generator for the updated memory storage contract.

Checks the new BitmapStorage helpers and storage-aware initialization/reservation
semantics against an independently written model, not the Blood implementation.
Generates verification/memory/recheck/tests/storage_oracle_tests.blood.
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

ERR = {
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
    "storage_too_small": "StorageTooSmall",
    "storage_overflow": "StorageOverflow",
    "bad_storage": "BadStorage",
}


class OracleError(Exception):
    def __init__(self, name):
        super().__init__(name)
        self.name = name


def bitmap_words(frames):
    return frames // 32 + (1 if frames % 32 else 0)


def storage_bytes_for_words(words):
    if words > U64_MAX // 8:
        raise OracleError("storage_overflow")
    return words * 8


def bitmap_bytes(frames):
    return storage_bytes_for_words(bitmap_words(frames))


def pages_for_bytes(raw_bytes):
    return (raw_bytes + PAGE - 1) // PAGE


def bitmap_pages(frames):
    return pages_for_bytes(bitmap_bytes(frames))


def storage_for_words(base, words):
    if base % PAGE != 0:
        raise OracleError("bad_storage")
    raw_bytes = storage_bytes_for_words(words)
    pages = pages_for_bytes(raw_bytes)
    if pages == 0:
        raise OracleError("bad_storage")
    if pages > U64_MAX // PAGE:
        raise OracleError("storage_overflow")
    byte_count = pages * PAGE
    if base > U64_MAX - byte_count:
        raise OracleError("storage_overflow")
    return (base, byte_count)


def storage_for_window(base, frames):
    if frames == 0:
        raise OracleError("bad_storage")
    return storage_for_words(base, bitmap_words(frames))


def validate_storage_fields(frames, supplied_words, storage):
    base, byte_count = storage
    if base % PAGE != 0 or byte_count == 0 or byte_count % PAGE != 0:
        raise OracleError("bad_storage")
    if supplied_words < bitmap_words(frames):
        raise OracleError("bitmap_too_small")
    supplied_bytes = storage_bytes_for_words(supplied_words)
    if byte_count < supplied_bytes:
        raise OracleError("storage_too_small")
    if base > U64_MAX - byte_count:
        raise OracleError("storage_overflow")


class MapModel:
    def __init__(self, base, frames):
        self.base = base
        self.frames = frames
        self.states = [UNAVAILABLE] * frames

    def init_entries(self, entries):
        for ebase, length, _kind in entries:
            if length > U64_MAX - ebase:
                raise OracleError("map_range_overflow")
        # available whole frames
        for ebase, length, kind in entries:
            if kind != AVAILABLE or length == 0:
                continue
            end = ebase + length
            first = (ebase + PAGE - 1) // PAGE
            last = end // PAGE
            lo = max(first, self.base // PAGE)
            hi = min(last, self.base // PAGE + self.frames)
            for af in range(lo, hi):
                self.states[af - self.base // PAGE] = FREE
        # non-available overlapping frames win
        for ebase, length, kind in entries:
            if kind == AVAILABLE or length == 0:
                continue
            end = ebase + length
            first = ebase // PAGE
            last = (end + PAGE - 1) // PAGE
            lo = max(first, self.base // PAGE)
            hi = min(last, self.base // PAGE + self.frames)
            for af in range(lo, hi):
                self.states[af - self.base // PAGE] = UNAVAILABLE

    def reserve(self, start, end):
        first = start // PAGE
        last = end // PAGE + (1 if end % PAGE else 0)
        lo = max(first, self.base // PAGE)
        hi = min(last, self.base // PAGE + self.frames)
        for af in range(lo, hi):
            self.states[af - self.base // PAGE] = UNAVAILABLE

    def init_with_storage(self, entries, supplied_words, storage):
        validate_storage_fields(self.frames, supplied_words, storage)
        self.init_entries(entries)
        base, byte_count = storage
        self.reserve(base, base + byte_count)

    def counts(self):
        free = sum(1 for s in self.states if s == FREE)
        alloc = sum(1 for s in self.states if s == ALLOCATED)
        return free, alloc, self.frames - free - alloc

    def words(self):
        w = [0] * bitmap_words(self.frames)
        for i, s in enumerate(self.states):
            w[i // 32] |= s << ((i % 32) * 2)
        return w

    def free_addresses(self):
        return [
            self.base + i * PAGE
            for i, s in enumerate(self.states)
            if s == FREE
        ]


FRAME_CASES = [
    0, 1, 31, 32, 33, 1024, 16384, 16385, 32768, 0x40000000, U64_MAX
]
WORD_BOUNDARY = U64_MAX // 8


def helper_cases():
    return {
        "frames": FRAME_CASES,
        "frame_words": [bitmap_words(f) for f in FRAME_CASES],
        "frame_bytes": [bitmap_bytes(f) for f in FRAME_CASES],
        "frame_pages": [bitmap_pages(f) for f in FRAME_CASES],
        "word_ok": [0, 1, 511, 512, 513, 1024, WORD_BOUNDARY],
        "word_ok_bytes": [storage_bytes_for_words(w) for w in [0, 1, 511, 512, 513, 1024, WORD_BOUNDARY]],
        "word_overflow": [WORD_BOUNDARY + 1, U64_MAX],
    }


def generate_random_cases():
    rng = random.Random(0x5A0FEA7)
    cases = []
    bases = [0, 0x1000, 0x100000, 0x200000, 0x7FFF000]
    frame_choices = [8, 12, 16, 24, 31, 32, 33, 48, 64]
    kinds = [1, 1, 1, 2, 3, 4, 5, 0, 7]
    for idx in range(18):
        base = bases[idx % len(bases)]
        frames = frame_choices[(idx * 5 + 2) % len(frame_choices)]
        window_end = base + frames * PAGE
        entries = []
        # Guarantee at least one available region in most cases, plus random mixes.
        if idx % 5 != 4:
            entries.append((base, frames * PAGE, 1))
        for _ in range(rng.randint(1, 5)):
            anchor = base + rng.choice([-2, -1, 0, 0, 1, 2, frames // 2, frames - 1, frames, frames + 1]) * PAGE
            if anchor < 0:
                anchor = 0
            if anchor > 0x7FFFF000:
                anchor = 0x7FFFF000
            ebase = anchor + rng.choice([0, 0, 1, 0x123, 0x800, 0xFFF])
            if ebase > 0x7FFFF000:
                ebase = 0x7FFFF000
            max_len = 0x7FFFF000 - ebase
            length = rng.choice([0, 1, 0xFF, 0x1000, 0x1800, 0x3000, rng.randint(1, 0x8000)])
            if length > max_len:
                length = max_len
            entries.append((ebase, length, rng.choice(kinds)))
        required_words = bitmap_words(frames)
        extra_words = rng.choice([0, 0, 1, 2])
        supplied_words = required_words + extra_words
        supplied_bytes = supplied_words * 8
        min_pages = (supplied_bytes + PAGE - 1) // PAGE
        storage_pages = min_pages + rng.choice([0, 0, 1, 2])
        storage_bytes = storage_pages * PAGE
        category_roll = idx % 9
        if category_roll == 0:
            # In-window free area (may run past window end -> partial clipping).
            max_page_off = max(0, frames - 1)
            off = rng.randint(0, max_page_off)
            sbase = base + off * PAGE
        elif category_roll == 1:
            # Cross below window start.
            if base >= PAGE:
                sbase = base - PAGE
            else:
                sbase = 0
        elif category_roll == 2:
            # Cross above window end.
            sbase = window_end - PAGE
        elif category_roll == 3:
            # Reserved/unavailable region inside map, found from model if any.
            model_probe = MapModel(base, frames)
            model_probe.init_entries(entries)
            unavail = [
                base + i * PAGE
                for i, s in enumerate(model_probe.states)
                if s != FREE
            ]
            sbase = rng.choice(unavail) if unavail else window_end + PAGE
        elif category_roll == 4:
            # Completely below window.
            sbase = 0 if base == 0 else base - storage_pages * PAGE
        elif category_roll == 5:
            # Completely above window.
            sbase = window_end + rng.randint(1, 3) * PAGE
        elif category_roll == 6:
            # Unaligned base.
            sbase = base + 1
        elif category_roll == 7:
            # Bytes not page multiple.
            sbase = base
            storage_bytes = storage_bytes + 1
        else:
            # Conflicting odd storage placement but valid: at window end.
            sbase = window_end
        if category_roll not in (6, 7):
            if sbase % PAGE != 0:
                sbase = (sbase // PAGE) * PAGE
        storage = (sbase, storage_bytes)
        model = MapModel(base, frames)
        try:
            model.init_with_storage(entries, supplied_words, storage)
            expected = ("ok",)
        except OracleError as e:
            expected = ("err", e.name)
        cases.append(
            {
                "name": f"storage oracle random case {idx}",
                "base": base,
                "frames": frames,
                "entries": entries,
                "supplied_words": supplied_words,
                "storage": storage,
                "expected": expected,
            }
        )
    return cases


def replay_case(case):
    model = MapModel(case["base"], case["frames"])
    try:
        model.init_with_storage(case["entries"], case["supplied_words"], case["storage"])
        actual = ("ok",)
    except OracleError as e:
        actual = ("err", e.name)
    assert actual == case["expected"], (case["name"], actual, case["expected"])
    if actual[0] == "err":
        return model, None
    free, alloc, unavail = model.counts()
    init_states = list(model.states)
    words_after_init = model.words()
    free_before = free
    addrs = model.free_addresses()
    # Exhaustion: every free frame is allocated in ascending address order,
    # then allocation fails OutOfMemory.
    for addr in addrs:
        idx = (addr - case["base"]) // PAGE
        assert model.states[idx] == FREE
        model.states[idx] = ALLOCATED
    free2, alloc2, unavail2 = model.counts()
    assert free2 == 0 and alloc2 == free_before and unavail2 == unavail
    return model, {
        "free": free,
        "unavailable": unavail,
        "init_states": init_states,
        "init_words": words_after_init,
        "addrs": addrs,
        "final_words": model.words(),
    }


def emit_helper_test(out):
    h = helper_cases()
    out.append('test "generated checked storage helper boundaries" {')
    out.append("    let frames = [" + ", ".join(f"{x}u64" for x in h["frames"]) + "]")
    out.append("    let expected_words = [" + ", ".join(f"{x}u64" for x in h["frame_words"]) + "]")
    out.append("    let expected_bytes = [" + ", ".join(f"{x}u64" for x in h["frame_bytes"]) + "]")
    out.append("    let expected_pages = [" + ", ".join(f"{x}u64" for x in h["frame_pages"]) + "]")
    out.append("    for i in 0..frames.len() {")
    out.append("        let f = frames[i]")
    out.append("        assert memory.bitmap_words(f) == expected_words[i]")
    out.append("        match (try memory.bitmap_bytes(f)) {")
    out.append("            .Ok(v) => assert v == expected_bytes[i],")
    out.append("            .Err(_) => assert false,")
    out.append("        }")
    out.append("        match (try memory.bitmap_pages(f)) {")
    out.append("            .Ok(v) => assert v == expected_pages[i],")
    out.append("            .Err(_) => assert false,")
    out.append("        }")
    out.append("    }")
    out.append("    let words_ok = [" + ", ".join(f"{x}u64" for x in h["word_ok"]) + "]")
    out.append("    let bytes_ok = [" + ", ".join(f"{x}u64" for x in h["word_ok_bytes"]) + "]")
    out.append("    for i in 0..words_ok.len() {")
    out.append("        match (try memory.storage_bytes_for_words(words_ok[i])) {")
    out.append("            .Ok(v) => assert v == bytes_ok[i],")
    out.append("            .Err(_) => assert false,")
    out.append("        }")
    out.append("    }")
    out.append("    let words_over = [" + ", ".join(f"{x}u64" for x in h["word_overflow"]) + "]")
    out.append("    for i in 0..words_over.len() {")
    out.append("        match (try memory.storage_bytes_for_words(words_over[i])) {")
    out.append("            .Ok(_) => assert false,")
    out.append("            .Err(e) => assert e is memory.MemoryError.StorageOverflow,")
    out.append("        }")
    out.append("    }")
    # for_window / for_words cases
    fw = [
        (0, 1, "ok", 0, 4096),
        (0x1000, 0, "err", "bad_storage", 0),
        (0x1001, 1, "err", "bad_storage", 0),
        (0x1000, 1, "ok", 0x1000, 4096),
        (0x1000, 16384, "ok", 0x1000, 4096),
        (0x1000, 16385, "ok", 0x1000, 8192),
        (0x200000, 32768, "ok", 0x200000, 8192),
        (0xFFFFFFFFFFFFE000, 1, "ok", 0xFFFFFFFFFFFFE000, 4096),
        (0xFFFFFFFFFFFFF000, 1, "err", "storage_overflow", 0),
        (0xFFFFFFFFFFFFE000, 16385, "err", "storage_overflow", 0),
    ]
    for i, (base, frames, kind, eb, ebytes) in enumerate(fw):
        out.append(f"    match (try memory.BitmapStorage.for_window({base}u64, {frames}u64)) {{")
        if kind == "ok":
            out.append("        .Ok(s) => {")
            out.append(f"            assert s.base == {eb}u64")
            out.append(f"            assert s.bytes == {ebytes}u64")
            out.append("        },")
            out.append("        .Err(_) => assert false,")
        else:
            out.append("        .Ok(_) => assert false,")
            out.append(f"        .Err(e) => assert e is memory.MemoryError.{ERR[eb]},")
        out.append("    }")
    fwords = [
        (0x1000, 1, "ok", 4096),
        (0x1000, 512, "ok", 4096),
        (0x1000, 513, "ok", 8192),
        (0x1000, 0, "err", "bad_storage"),
        (0x1001, 1, "err", "bad_storage"),
        (0xFFFFFFFFFFFFD000, 1024, "ok", 8192),
        (0xFFFFFFFFFFFFE000, 1024, "err", "storage_overflow"),
        (0, 0x1FFFFFFFFFFFFE00, "ok", 0xFFFFFFFFFFFFF000),
        (0, 0x1FFFFFFFFFFFFE01, "err", "storage_overflow"),
        (0, WORD_BOUNDARY, "err", "storage_overflow"),
        (0, WORD_BOUNDARY + 1, "err", "storage_overflow"),
    ]
    for base, words, kind, value in fwords:
        out.append(f"    match (try memory.BitmapStorage.for_words({base}u64, {words}u64)) {{")
        if kind == "ok":
            out.append("        .Ok(s) => {")
            out.append(f"            assert s.base == {base}u64")
            out.append(f"            assert s.bytes == {value}u64")
            out.append("        },")
            out.append("        .Err(_) => assert false,")
        else:
            out.append("        .Ok(_) => assert false,")
            out.append(f"        .Err(e) => assert e is memory.MemoryError.{ERR[value]},")
        out.append("    }")
    out.append("}")


def emit_case(case, out):
    out.append(f'test "{case["name"]}" {{')
    out.append("    let entries = [")
    for base, length, kind in case["entries"]:
        out.append(
            f"        memory.MmapEntry {{ base: {base}u64, length: {length}u64, kind: {kind}u32 }},"
        )
    out.append("    ]")
    m, info = replay_case(case)
    sw = case["supplied_words"]
    if info is not None:
        state_init = "[0u64; " + str(sw) + "]"
    else:
        # Distinct sentinel per word to catch any partial write.
        sent = [
            (0x1111111111111111 * (i + 1)) & U64_MAX for i in range(sw)
        ]
        state_init = "[" + ", ".join(f"0x{x:016x}u64" for x in sent) + "]"
    out.append(f"    let state = {state_init}")
    sb, sbytes = case["storage"]
    out.append(f"    let storage = memory.BitmapStorage {{ base: {sb}u64, bytes: {sbytes}u64 }}")
    def pad_words(words):
        assert len(words) <= sw, (len(words), sw)
        return list(words) + [0] * (sw - len(words))

    out.append("    let alloc = memory.Allocator.empty()")
    out.append(
        f"    match (try alloc.init_from_entries_with_storage(mut state, {case['base']}u64, {case['frames']}u64, entries, storage)) {{"
    )
    if info is None:
        out.append("        .Ok(_) => assert false,")
        out.append(
            f"        .Err(e) => assert e is memory.MemoryError.{ERR[case['expected'][1]]},"
        )
        out.append("    }")
        out.append("    assert !alloc.is_initialized()")
        # Assert sentinel untouched
        sent = [
            (0x1111111111111111 * (i + 1)) & U64_MAX for i in range(sw)
        ]
        out.append(
            "    expect_storage_words(state, ["
            + ", ".join(f"0x{x:016x}u64" for x in sent)
            + "])"
        )
    else:
        out.append("        .Ok(_) => assert true,")
        out.append("        .Err(_) => assert false,")
        out.append("    }")
        out.append(f"    assert alloc.free_count() == {info['free']}u64")
        out.append("    assert alloc.allocated_count() == 0u64")
        out.append(f"    assert alloc.unavailable_count() == {info['unavailable']}u64")
        out.append(
            "    expect_storage_words(state, ["
            + ", ".join(f"0x{x:016x}u64" for x in pad_words(info["init_words"]))
            + "])"
        )
        addrs = info["addrs"]
        if addrs:
            out.append(
                "    let expected_addrs = ["
                + ", ".join(f"{a}u64" for a in addrs)
                + "]"
            )
            out.append("    for i in 0..expected_addrs.len() {")
            out.append("        match (try alloc.allocate_frame(mut state)) {")
            out.append("            .Ok(addr) => assert addr == expected_addrs[i],")
            out.append("            .Err(_) => assert false,")
            out.append("        }")
            out.append("    }")
        out.append("    match (try alloc.allocate_frame(mut state)) {")
        out.append("        .Ok(_) => assert false,")
        out.append("        .Err(e) => assert e is memory.MemoryError.OutOfMemory,")
        out.append("    }")
        out.append(f"    assert alloc.free_count() == 0u64")
        out.append(f"    assert alloc.allocated_count() == {len(addrs)}u64")
        out.append(
            "    expect_storage_words(state, ["
            + ", ".join(f"0x{x:016x}u64" for x in pad_words(info["final_words"]))
            + "])"
        )
        # Storage pages inside window must remain unavailable.
        sb, sbytes = case["storage"]
        first = max(sb, case["base"])
        # Iterate only if storage overlaps window.
        lo = max(sb // PAGE, case["base"] // PAGE)
        hi = min((sb + sbytes) // PAGE, case["base"] // PAGE + case["frames"])
        for af in range(lo, hi):
            addr = af * PAGE
            out.append(
                f"    assert alloc.frame_state(state, {addr}u64)? is memory.FrameState.Unavailable"
            )
    out.append("}")


def render():
    cases = generate_random_cases()
    lines = [
        "/// GENERATED by verification/memory/recheck/tools/storage_oracle.py --write.",
        "/// Do not edit by hand; regenerate instead.",
        "namespace memory.recheck.oracle;",
        "",
        "priv fn expect_storage_words(state: [u64], expected: [u64]) {",
        "    assert state.len() == expected.len()",
        "    for i in 0..expected.len() {",
        "        assert state[i] == expected[i]",
        "    }",
        "}",
        "",
    ]
    emit_helper_test(lines)
    lines.append("")
    for case in cases:
        emit_case(case, lines)
        lines.append("")
    return "\n".join(lines) + "\n", cases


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
            "storage_oracle_tests.blood",
        ),
    )
    args = ap.parse_args()
    text, cases = render()
    if args.summary:
        print(f"random_cases={len(cases)} lines={text.count(chr(10))}")
        for c in cases:
            print(f"  {c['name']}: base=0x{c['base']:x} frames={c['frames']} supplied_words={c['supplied_words']} storage=(0x{c['storage'][0]:x},0x{c['storage'][1]:x}) expected={c['expected']}")
    if args.write:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(text)
        print(f"wrote {args.out}")
    if args.check:
        with open(args.out, "r", encoding="utf-8") as f:
            existing = f.read()
        if existing != text:
            print("storage_oracle_tests.blood is out of date", file=sys.stderr)
            return 1
        print(f"generated storage tests current: {len(cases)} random cases + helper boundaries")
    return 0


if __name__ == "__main__":
    sys.exit(main())
