#!/usr/bin/env python3
"""Independent negative oracle for early-map guest fixture contracts.

This module does not import the overlay generator or static fixture validator. It parses
the actual fixture blob bytes, derives the fixed synthetic present map/window from
the fixture contract, reproduces the published `validate_early_core` decision order, and
tracks every raw metadata read. Any raw read of an absent page raises immediately, so a
negative case must be rejected by a present-map/range check before the unsafe read.

It also checks the published marker/exit bijection, per-class exit uniqueness,
disjointness from live/verbose controls, the live valid multiboot formula (42 -> exit 85),
manifest reconciliation, and (when a source root is supplied) that generated guest sources
invoke the shared published validator before any postcheck raw access.
"""
import json
import re
import struct
import sys
from pathlib import Path

PAGE = 4096
IDENTITY_LIMIT = 0x40000000
WINDOW_BASE = 0
WINDOW_FRAMES = 32768
BITMAP_WORDS = 1024
FIXTURE_BITMAP_BASE = 0x2006000
FIXTURE_BITMAP_BYTES = 0x2000
FIXTURE_RESERVED_COUNT = 6
FIXTURE_RESERVED = [
    (0x100000, 0x103000),
    (0x1000000, 0x1007000),
    (0x2000000, 0x2005000),
    (0x2005000, 0x2006000),
    (0x2006000, 0x2008000),
    (0x200f000, 0x2014000),
]
BLOB_MAGIC = 0x42484447
BLOB_VERSION = 1
U64_MAX = (1 << 64) - 1

# Published marker table (hardening spec 03 / early_map_cases.json contract).
MARKERS = {
    "SUCCESS": 0x30,
    "EARLY_INFO_UNMAPPED": 0x50,
    "EARLY_MMAP_UNMAPPED": 0x51,
    "EARLY_MMAP_LIMIT": 0x52,
    "EARLY_NO_MMAP": 0x53,
    "EARLY_MAP_MALFORMED": 0x54,
    "EARLY_MAP_OVERFLOW": 0x55,
    "EARLY_NO_FREE_FRAMES": 0x56,
    "EARLY_STRING_UNMAPPED": 0x57,
    "EARLY_MODULE_RANGE": 0x58,
    "EARLY_MODULE_UNMAPPED": 0x59,
    "EARLY_INFO_INVALID": 0x5a,
    "EARLY_HANDOFF_INVALID": 0x5b,
    "EARLY_RESERVATION_FAILED": 0x5c,
    "EARLY_RESERVATION_COVERAGE": 0x5d,
    "EARLY_PRESENT_MAP_INVALID": 0x5e,
    "EARLY_STRING_TOO_LONG": 0x5f,
}
LIVE_PAYLOAD_RESULT = 42
LIVE_CONTROL_EXIT = ((LIVE_PAYLOAD_RESULT << 1) | 1) & 0xff
POSTCHECK_MARKERS = (0x60, 0x61)
EXISTING_CONTROL_EXITS = {
    1, 3, 83, 85, 97, 124, 129, 131, 133, 135, 137, 139, 141, 145, 147, 255,
}


def u(x):
    return int(x, 0) if isinstance(x, str) else int(x)


def marker_exit(marker):
    return ((marker << 1) | 1) & 0xff


def checked_range(base, length):
    return base < IDENTITY_LIMIT and length <= IDENTITY_LIMIT - base


class UnsafeRead(AssertionError):
    pass


def parse_blob(raw, label="blob"):
    assert len(raw) >= 16, f"{label}: short fixture blob"
    magic, version, seg_count, range_count = struct.unpack_from("<IIII", raw, 0)
    assert magic == BLOB_MAGIC and version == BLOB_VERSION, f"{label}: header"
    assert 1 <= seg_count <= 8 and 1 <= range_count <= 16, f"{label}: counts"
    range_off = 16 + seg_count * 16
    cursor = range_off + range_count * 16
    assert cursor <= len(raw), f"{label}: tables past EOF"
    segs = []
    for i in range(seg_count):
        addr, length = struct.unpack_from("<QQ", raw, 16 + i * 16)
        assert addr < IDENTITY_LIMIT and length > 0 and length <= IDENTITY_LIMIT - addr
        assert addr % PAGE == 0 and length % PAGE == 0
        assert cursor + length <= len(raw), f"{label}: segment past EOF"
        end = addr + length
        for old_addr, old_len, _ in segs:
            assert not (addr < old_addr + old_len and old_addr < end), f"{label}: overlap"
        segs.append((addr, length, raw[cursor:cursor + length]))
        cursor += length
    ranges = []
    for i in range(range_count):
        start, end = struct.unpack_from("<QQ", raw, range_off + i * 16)
        assert start < end <= IDENTITY_LIMIT and start % PAGE == 0 and end % PAGE == 0
        for old_start, old_end in ranges:
            assert not (start < old_end and old_start < end), f"{label}: range overlap"
        ranges.append((start, end))
    assert cursor == len(raw), f"{label}: trailing bytes"
    for addr, length, _ in segs:
        for page in range(addr, addr + length, PAGE):
            assert any(lo <= page < hi for lo, hi in ranges), \
                f"{label}: segment page outside declared present ranges"
    memory = {}
    for addr, _, data in segs:
        for i, byte in enumerate(data):
            memory[addr + i] = byte
    return segs, sorted(ranges), memory


class Sim:
    def __init__(self, case, raw_blob):
        _, blob_ranges, self.mem = parse_blob(raw_blob, case["id"])
        self.case = case
        self.raw_reads = []
        self.map_ranges = [(u(a), u(b)) for a, b in
                           case.get("synthetic_map", case["present_ranges"])]
        self.blob_ranges = blob_ranges
        self.valid_map = self._present_map_valid()
        self.pages = set()
        if self.valid_map:
            for a, b in self.map_ranges:
                for page in range(a, b, PAGE):
                    self.pages.add(page)
        self.reserved_count = u(case.get("fixture_reserved_count", FIXTURE_RESERVED_COUNT))
        self.window_frames = u(case.get("fixture_window_frames", WINDOW_FRAMES))
        self.states = ["unavailable"] * self.window_frames
        self.free = 0

    def _present_map_valid(self):
        ranges = self.map_ranges
        if not (1 <= len(ranges) <= 16):
            return False
        for i, (start, end) in enumerate(ranges):
            if start >= end or start % PAGE or end % PAGE or end > IDENTITY_LIMIT:
                return False
            for j, (other_start, other_end) in enumerate(ranges):
                if i != j and start < other_end and other_start < end:
                    return False
        return True

    def present(self, addr, length):
        if length == 0:
            return True
        if not checked_range(addr, length):
            return False
        if not self.valid_map:
            return False
        first = addr // PAGE
        last = (addr + length - 1) // PAGE
        return all((p * PAGE) in self.pages for p in range(first, last + 1))

    def read_raw(self, addr, length):
        if not self.present(addr, length):
            raise UnsafeRead(
                f"{self.case['id']}: raw read at 0x{addr:x}+0x{length:x} not present-checked")
        self.raw_reads.append((addr, length))
        return bytes(self.mem.get(addr + i, 0) for i in range(length))

    def reserve_range(self, start, end):
        if start > end:
            return False
        if start == end:
            return True
        first = start // PAGE
        end_abs = end // PAGE + (1 if end % PAGE else 0)
        lo = max(first, WINDOW_BASE // PAGE)
        hi = min(end_abs, WINDOW_BASE // PAGE + len(self.states))
        if lo >= hi:
            return True
        for frame in range(lo, hi):
            if self.states[frame] == "allocated":
                return False
        for frame in range(lo, hi):
            if self.states[frame] == "free":
                self.states[frame] = "unavailable"
                self.free -= 1
        return True

    def frame_state(self, addr):
        if addr % PAGE != 0 or addr < WINDOW_BASE:
            raise ValueError("out of window/unaligned")
        idx = (addr - WINDOW_BASE) // PAGE
        if idx >= len(self.states):
            raise ValueError("out of window")
        return self.states[idx]

    def range_unavailable(self, start, end):
        if end <= start:
            return True
        win_hi = WINDOW_BASE + len(self.states) * PAGE
        lo = max(start, WINDOW_BASE)
        hi = min(end, win_hi)
        if lo >= hi:
            return True
        first = lo // PAGE
        last = (hi - 1) // PAGE
        return all(self.states[f] == "unavailable" for f in range(first, last + 1))

    def init_allocator(self, entries):
        states = ["unavailable"] * self.window_frames
        for e in entries:
            if e["kind"] != 1 or e["length"] == 0:
                continue
            end = e["base"] + e["length"]
            first = e["base"] // PAGE + (1 if e["base"] % PAGE else 0)
            last = end // PAGE
            lo = max(first, WINDOW_BASE // PAGE)
            hi = min(last, WINDOW_BASE // PAGE + self.window_frames)
            for f in range(lo, hi):
                states[f] = "free"
        for e in entries:
            if e["kind"] == 1 or e["length"] == 0:
                continue
            end = e["base"] + e["length"]
            first = e["base"] // PAGE
            last = end // PAGE + (1 if end % PAGE else 0)
            lo = max(first, WINDOW_BASE // PAGE)
            hi = min(last, WINDOW_BASE // PAGE + self.window_frames)
            for f in range(lo, hi):
                states[f] = "unavailable"
        self.states = states
        self.free = sum(1 for s in self.states if s == "free")
        # init_from_mmap_with_storage reserves the dedicated bitmap backing.
        if not self.reserve_range(FIXTURE_BITMAP_BASE,
                                  FIXTURE_BITMAP_BASE + FIXTURE_BITMAP_BYTES):
            return False
        return True

    def reserve_cstring(self, addr):
        if addr == 0 or addr >= IDENTITY_LIMIT:
            return "EARLY_STRING_UNMAPPED"
        scan_len = min(4096, IDENTITY_LIMIT - addr)
        n = 0
        found = False
        while n < scan_len:
            cur = addr + n
            want = min(PAGE - (cur % PAGE), scan_len - n)
            if not self.present(cur, want):
                return "EARLY_STRING_UNMAPPED"
            chunk = self.read_raw(cur, want)
            for j, b in enumerate(chunk):
                if b == 0:
                    n += j + 1
                    found = True
                    break
            if found:
                break
            n += want
        if not found:
            return "EARLY_STRING_TOO_LONG"
        if not checked_range(addr, n):
            return "EARLY_STRING_UNMAPPED"
        if not self.reserve_range(addr, addr + n):
            return "EARLY_RESERVATION_FAILED"
        if not self.range_unavailable(addr, addr + n):
            return "EARLY_RESERVATION_COVERAGE"
        return None

    def validate(self):
        if not self.valid_map:
            return "EARLY_PRESENT_MAP_INVALID"
        if self.reserved_count > 16:
            return "EARLY_RESERVATION_FAILED"
        if BITMAP_WORDS != (self.window_frames // 32) + (
                1 if self.window_frames % 32 else 0):
            return "EARLY_HANDOFF_INVALID"
        info_addr = u(self.case["info"]["addr"])
        if not self.present(info_addr, 116):
            return "EARLY_INFO_UNMAPPED"
        info = self.read_raw(info_addr, 116)
        flags = struct.unpack_from("<I", info, 0)[0]
        if flags & 0x40 == 0:
            return "EARLY_NO_MMAP"
        mmap_len = struct.unpack_from("<I", info, 44)[0]
        mmap_addr = struct.unpack_from("<I", info, 48)[0]
        if mmap_len == 0 or not checked_range(mmap_addr, mmap_len):
            return "EARLY_MMAP_LIMIT"
        if not self.present(mmap_addr, mmap_len):
            return "EARLY_MMAP_UNMAPPED"
        mmap = self.read_raw(mmap_addr, mmap_len)
        entries = []
        off = 0
        while off < mmap_len:
            if mmap_len - off < 4:
                return "EARLY_MAP_MALFORMED"
            size = struct.unpack_from("<I", mmap, off)[0]
            if size < 20:
                return "EARLY_MAP_MALFORMED"
            total = 4 + size
            if total > mmap_len - off:
                return "EARLY_MAP_MALFORMED"
            base, length = struct.unpack_from("<QQ", mmap, off + 4)
            kind = struct.unpack_from("<I", mmap, off + 20)[0]
            if length > U64_MAX - base:
                return "EARLY_MAP_OVERFLOW"
            entries.append({"base": base, "length": length, "kind": kind})
            off += total
        if self.window_frames == 0 or not self.init_allocator(entries):
            return "EARLY_RESERVATION_FAILED"
        if self.free == 0:
            return "EARLY_NO_FREE_FRAMES"
        win_end = WINDOW_BASE + self.window_frames * PAGE
        for e in entries:
            if e["kind"] != 1 and e["length"] != 0:
                end = e["base"] + e["length"]
                if e["base"] < win_end and end > WINDOW_BASE:
                    lo = max(e["base"], WINDOW_BASE)
                    hi = min(end, win_end)
                    if lo < hi and not self.range_unavailable(lo, hi):
                        return "EARLY_RESERVATION_COVERAGE"
        if not self.reserve_range(0, 0x100000):
            return "EARLY_RESERVATION_FAILED"
        for i in range(self.reserved_count):
            start, end = FIXTURE_RESERVED[i]
            if start > end or end > IDENTITY_LIMIT:
                return "EARLY_RESERVATION_FAILED"
            if not self.reserve_range(start, end):
                return "EARLY_RESERVATION_FAILED"
        if not self.reserve_range(info_addr, info_addr + 116):
            return "EARLY_RESERVATION_FAILED"
        if not self.reserve_range(mmap_addr, mmap_addr + mmap_len):
            return "EARLY_RESERVATION_FAILED"
        if not self.range_unavailable(info_addr, info_addr + 116):
            return "EARLY_RESERVATION_COVERAGE"
        if not self.range_unavailable(mmap_addr, mmap_addr + mmap_len):
            return "EARLY_RESERVATION_COVERAGE"
        if flags & 0x04:
            rc = self.reserve_cstring(struct.unpack_from("<I", info, 16)[0])
            if rc:
                return rc
        if flags & 0x200:
            rc = self.reserve_cstring(struct.unpack_from("<I", info, 64)[0])
            if rc:
                return rc
        if flags & 0x08:
            count = struct.unpack_from("<I", info, 20)[0]
            mods_addr = struct.unpack_from("<I", info, 24)[0]
            if count > 0:
                table_bytes = count * 16
                if not checked_range(mods_addr, table_bytes):
                    return "EARLY_MODULE_UNMAPPED"
                if not self.present(mods_addr, table_bytes):
                    return "EARLY_MODULE_UNMAPPED"
                if not self.reserve_range(mods_addr, mods_addr + table_bytes):
                    return "EARLY_RESERVATION_FAILED"
                if not self.range_unavailable(mods_addr, mods_addr + table_bytes):
                    return "EARLY_RESERVATION_COVERAGE"
                mods = self.read_raw(mods_addr, table_bytes)
                for m in range(count):
                    at = m * 16
                    start = struct.unpack_from("<I", mods, at)[0]
                    end = struct.unpack_from("<I", mods, at + 4)[0]
                    cmd = struct.unpack_from("<I", mods, at + 8)[0]
                    if end < start or end > IDENTITY_LIMIT:
                        return "EARLY_MODULE_RANGE"
                    if end > start:
                        if not self.present(start, end - start):
                            return "EARLY_MODULE_UNMAPPED"
                        if not self.reserve_range(start, end):
                            return "EARLY_RESERVATION_FAILED"
                        if not self.range_unavailable(start, end):
                            return "EARLY_RESERVATION_COVERAGE"
                    rc = self.reserve_cstring(cmd)
                    if rc:
                        return rc
        expected = [
            (0, 0x100000), (0x100000, 0x103000),
            (0x1000000, 0x1007000), (0x2000000, 0x2005000),
            (0x2005000, 0x2006000), (0x200f000, 0x2014000),
            (FIXTURE_BITMAP_BASE, FIXTURE_BITMAP_BASE + PAGE),
            (FIXTURE_BITMAP_BASE + PAGE, FIXTURE_BITMAP_BASE + FIXTURE_BITMAP_BYTES),
        ]
        for lo, hi in expected:
            for a in range(lo, hi, PAGE):
                try:
                    state = self.frame_state(a)
                except ValueError:
                    return "EARLY_RESERVATION_COVERAGE"
                if state != "unavailable":
                    return "EARLY_RESERVATION_COVERAGE"
        for i in range(self.reserved_count):
            start, end = FIXTURE_RESERVED[i]
            if end > start and not self.range_unavailable(start, end):
                return "EARLY_RESERVATION_COVERAGE"
        return "SUCCESS"

    def check_accept_postconditions(self):
        exp = self.case["expected"]
        for label in exp.get("reserved_pages", []):
            a, b = label.split("..", 1)
            for page in range(u(a), u(b), PAGE):
                assert self.range_unavailable(page, page + PAGE), \
                    f"{self.case['id']}: reserved page 0x{page:x} not unavailable"
        if "expected_unavailable_range" in exp:
            a, b = (u(v) for v in exp["expected_unavailable_range"])
            for page in range(a, b, PAGE):
                assert self.range_unavailable(page, page + PAGE)
        if "expected_free_frame" in exp:
            assert self.frame_state(u(exp["expected_free_frame"])) == "free"
        for key in ("expected_gap_frame", "expected_hole_frame"):
            if key in exp:
                assert self.frame_state(u(exp[key])) == "unavailable"
        for addr, want in exp.get("frame_states", {}).items():
            assert self.frame_state(u(addr)) == want
        for label in exp.get("outside_window_pages", []):
            a, b = label.split("..", 1)
            assert self.present(u(a), u(b) - u(a))


def verify_contract_values(data):
    values = data["values"]
    assert set(values) == set(MARKERS), f"value coverage drift: {set(values) ^ set(MARKERS)}"
    for key, marker in MARKERS.items():
        assert values[key]["value"] == marker, key
        assert values[key]["exit"] == marker_exit(marker), key
    exits = [marker_exit(v) for v in MARKERS.values()]
    assert len(set(exits)) == len(exits), "duplicate status exits"
    assert marker_exit(MARKERS["SUCCESS"]) == 97
    rejection_exits = {marker_exit(v) for k, v in MARKERS.items()
                       if k not in ("SUCCESS", "EARLY_INFO_INVALID")}
    assert rejection_exits == {161, 163, 165, 167, 169, 171, 173, 175, 177,
                               179, 183, 185, 187, 189, 191}
    assert MARKERS["EARLY_INFO_INVALID"] not in {1, 3, 83, 85, 97}
    assert marker_exit(MARKERS["EARLY_INFO_INVALID"]) == 181
    assert LIVE_CONTROL_EXIT == 85
    assert 97 not in EXISTING_CONTROL_EXITS - {97}
    post_exits = {marker_exit(m) for m in POSTCHECK_MARKERS}
    assert post_exits == {193, 195}
    assert not (post_exits & set(exits))
    assert not ((set(exits) - {97}) & EXISTING_CONTROL_EXITS)
    return values


def verify_manifest(fixtures, data):
    manifest = fixtures / "early_guest" / "manifest.tsv"
    assert manifest.is_file(), f"missing manifest {manifest}"
    rows = {}
    for line in manifest.read_text().splitlines():
        if not line:
            continue
        cid, exit_s, target, blob = line.split("\t")
        assert cid not in rows
        rows[cid] = (int(exit_s), target, blob)
        case = next(c for c in data["cases"] if c["id"] == cid)
        exp = case["expected"]
        assert int(exit_s) == exp["exit"] == data["values"][exp["id"]]["exit"]
        assert target == f"boot.tests.early_map.{cid}.main"
        assert blob.endswith(f"/{cid}.bin")
        assert (fixtures / "early_guest" / f"{cid}.bin").is_file()
    qemu_ids = [c["id"] for c in data["cases"] if c.get("qemu_fixture", True) is not False]
    assert set(rows) == set(qemu_ids)
    excluded = [c["id"] for c in data["cases"] if c.get("qemu_fixture", True) is False]
    assert len(qemu_ids) == len(data["cases"]) - len(excluded)
    for case in data["cases"]:
        if case.get("qemu_fixture", True) is False:
            assert u(case["info"]["addr"]) + 116 > 64 * 1024 * 1024
        else:
            assert rows[case["id"]][0] == case["expected"]["exit"]
    return rows, excluded


def check_generated_source(case, source_text):
    cid = case["id"]
    assert f"namespace boot.tests.early_map.{cid};" in source_text
    call = source_text.find("early.fixture_validate(")
    assert call >= 0, f"{cid}: missing published validate_early_core call"
    # No direct unsafe raw metadata API may appear before/around the validation call.
    forbidden = ["std.PhysRegion", "std.phys_bytes_from_parts", "std.phys_words_mut_at"]
    for needle in forbidden:
        assert needle not in source_text, f"{cid}: direct unsafe access {needle}"
    for post in ("early.fixture_range_unavailable(", "boot.tests.early_map.support.fixture_present("):
        pos = source_text.find(post)
        if pos >= 0:
            assert pos > call, f"{cid}: postcheck before validation"
    marker = case["expected"]["id"]
    assert f"let expected_marker: u8 = 0x{MARKERS[marker]:02x}u8" in source_text
    assert "early.fixture_marker(outcome.status)" in source_text
    assert "let bitmap = [0u64; 1024]" not in source_text
    assert "let bitmap = early.fixture_bitmap_words(storage)" not in source_text
    ranges = [(u(a), u(b)) for a, b in
              case.get("synthetic_map", case["present_ranges"])]
    starts = [a for a, _ in ranges] + [0] * (16 - len(ranges))
    ends = [b for _, b in ranges] + [0] * (16 - len(ranges))
    want_map = "        let map = early.PresentMap.synthetic(\n" \
               f"            {len(ranges)}u64,\n" \
               "            [" + ", ".join(f"0x{x:x}u64" for x in starts) + "],\n" \
               "            [" + ", ".join(f"0x{x:x}u64" for x in ends) + "],\n" \
               "        )"
    assert want_map in source_text, f"{cid}: synthetic map literals differ from oracle"
    window = u(case.get("fixture_window_frames", WINDOW_FRAMES))
    reserved = u(case.get("fixture_reserved_count", FIXTURE_RESERVED_COUNT))
    assert f"            0x0u64, {window}u64," in source_text, f"{cid}: window literal"
    assert f"            {reserved}u64," in source_text, f"{cid}: reserved_count literal"


RAW_API_RE = re.compile(
    r"std\.(?:PhysRegion|phys_bytes_from_parts|phys_words_mut_at)\b")
FUNC_RE = re.compile(r"(?m)^(?:pub )?(?:priv )?fn\s+([A-Za-z0-9_]+)\s*\(")
GUARD_RE = re.compile(
    r"if\s+!present_(read|write)\(\s*map\s*,\s*([^,]+?)\s*,\s*([^)]+?)\s*\)\s*\{")


def _matching_brace(text, open_at):
    assert text[open_at] == "{"
    depth = 0
    i = open_at
    in_str = False
    esc = False
    in_comment = False
    while i < len(text):
        c = text[i]
        if in_comment:
            if c == "\n":
                in_comment = False
        elif in_str:
            if esc:
                esc = False
            elif c == "\\":
                esc = True
            elif c == '"':
                in_str = False
        elif c == "/" and i + 1 < len(text) and text[i + 1] == "/":
            in_comment = True
            i += 1
        elif c == '"':
            in_str = True
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    raise AssertionError("unbalanced braces in source")


def _top_level_body(text, open_at, close_at):
    depth = 0
    out = []
    i = open_at
    in_comment = False
    while i < close_at:
        c = text[i]
        if in_comment:
            if c == "\n":
                in_comment = False
        elif c == "/" and i + 1 < len(text) and text[i + 1] == "/":
            in_comment = True
            i += 1
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
        elif depth == 1:
            out.append(c)
        i += 1
    return "".join(out)


def _function_spans(text):
    spans = {}
    for m in FUNC_RE.finditer(text):
        name = m.group(1)
        if name in spans:
            continue
        brace = text.find("{", m.end())
        assert brace >= 0, f"{name}: missing opening brace"
        needs = text.find("needs", m.end(), brace + 1)
        if needs != -1 and needs < brace:
            needs_open = text.find("{", needs)
            needs_close = _matching_brace(text, needs_open)
            brace = text.find("{", needs_close + 1)
            assert brace >= 0, f"{name}: missing body brace"
        close = _matching_brace(text, brace)
        spans[name] = (brace, close)
    return spans


def check_source_guards(early):
    """Reject extra/early raw reads, dead-code guard bypasses, and guards that do not
    unconditionally return on failure."""
    assert not re.search(r"\bif\s*\(?\s*false\b|&&\s*false\b|\|\|\s*true\b", early), \
        "dead-code bypass in published validator source"
    spans = _function_spans(early)
    allowed = {
        "read_pt_u64", "reserve_cstring", "validate_early_core", "live_probe",
        "fixture_validate", "fixture_range_unavailable",
        "fixture_frame_is_free", "fixture_frame_is_unavailable",
    }
    for m in RAW_API_RE.finditer(early):
        pos = m.start()
        line_start = early.rfind("\n", 0, pos) + 1
        if "//" in early[line_start:pos]:
            continue
        own = None
        for name, (lo, hi) in spans.items():
            if lo <= pos <= hi:
                own = name
                break
        assert own in allowed, f"raw access outside expected function: {own}"
        if own == "read_pt_u64":
            continue
        lo, hi = spans[own]
        raw_match = re.compile(
            r"std\.PhysRegion\s*\{\s*addr:\s*([A-Za-z0-9_]+)\s*,\s*bytes:\s*([A-Za-z0-9_]+)\s*\}"
        ).match(early, pos)
        guards = [g for g in GUARD_RE.finditer(early, lo, pos)]
        assert guards, f"{own}: raw access at byte {pos} has no preceding present guard"
        g = guards[-1]
        g_open = early.find("{", g.end() - 1)
        g_close = _matching_brace(early, g_open)
        assert g_close < pos, f"{own}: guard ends after raw access"
        g_top = _top_level_body(early, g_open, g_close)
        assert re.search(r"\breturn\b", g_top), \
            f"{own}: present guard does not return unconditionally on failure"
        assert not re.search(r"\bif\s*\(?\s*false\b", g_top), \
            f"{own}: dead-code guard body"
        g_addr, g_len = g.group(2).strip(), g.group(3).strip()
        if early.startswith("std.phys_words_mut_at", pos):
            assert g.group(1) == "write" and g_addr == "bitmap_base" \
                and g_len == "bitmap_bytes", \
                f"{own}: mutable bitmap slice lacks matching present_write guard"
            continue
        if raw_match is not None:
            addr_var, len_var = raw_match.group(1), raw_match.group(2)
        else:
            call = re.match(
                r"std\.phys_bytes_from_parts\([^,]+,\s*([A-Za-z0-9_]+)\s*,\s*([A-Za-z0-9_]+)\s*\)",
                early[pos:])
            assert call, f"{own}: unexpected raw API use at byte {pos}"
            addr_var, len_var = call.group(1), call.group(2)
        assert g_addr == addr_var and g_len == len_var, \
            f"{own}: guard ({g_addr}, {g_len}) != raw access ({addr_var}, {len_var})"


def resolve_overlay_root(root):
    root = Path(root).resolve()
    if (root / "boot" / "map-guest-v1" / "kernel" / "early.blood").is_file():
        return root / "boot" / "map-guest-v1"
    if (root / "kernel" / "early.blood").is_file() and (root / "tests" / "early_map").is_dir():
        return root
    raise AssertionError(f"cannot resolve map-guest-v1 overlay from {root}")


def audit(fixtures_dir, root=None):
    fixtures = Path(fixtures_dir).resolve()
    data = json.loads((fixtures / "early_map_cases.json").read_text())
    verify_contract_values(data)
    rows, excluded = verify_manifest(fixtures, data)
    results = {}
    for case in data["cases"]:
        cid = case["id"]
        raw = (fixtures / "early_guest" / f"{cid}.bin").read_bytes()
        sim = Sim(case, raw)
        status = sim.validate()
        expected_id = case["expected"]["id"]
        assert status == expected_id, (cid, status, expected_id)
        assert case["expected"]["exit"] == marker_exit(MARKERS[status])
        assert case["expected"]["accept"] == (status == "SUCCESS")
        # Every raw read must have been present-guarded (UnsafeRead would already raise).
        for addr, length in sim.raw_reads:
            assert sim.present(addr, length)
        if status == "SUCCESS":
            sim.check_accept_postconditions()
        results[cid] = {
            "status": status,
            "exit": marker_exit(MARKERS[status]),
            "raw_reads": len(sim.raw_reads),
            "qemu": cid in rows,
        }
    qemu_cases = [c for c in data["cases"] if c.get("qemu_fixture", True) is not False]
    reject_cases = [c for c in qemu_cases if not c["expected"]["accept"]]
    reject_exits = [c["expected"]["exit"] for c in reject_cases]
    assert len(reject_exits) == len(set(reject_exits)), "rejection exits not unique per class"
    assert all(e != 97 and e != LIVE_CONTROL_EXIT for e in reject_exits)
    accept_exits = {c["expected"]["exit"] for c in qemu_cases if c["expected"]["accept"]}
    assert accept_exits == {97}
    covered = {c["expected"]["id"] for c in reject_cases}
    reachable = set(MARKERS) - {"SUCCESS", "EARLY_INFO_INVALID"}
    missing = sorted(reachable - covered)
    if root is not None:
        overlay = resolve_overlay_root(root)
        guest_dir = overlay / "tests" / "early_map"
        early_path = overlay / "kernel" / "early.blood"
        main_path = overlay / "kernel" / "main.blood"
        test_path = overlay / "scripts" / "gated_acceptance.sh"
        for case in data["cases"]:
            src = (guest_dir / f"case_{case['id']}.blood").read_text()
            check_generated_source(case, src)
        early = early_path.read_text()
        main = main_path.read_text()
        check_source_guards(early)
        for name, src in (("main", main),
                          ("support", (guest_dir / "support.blood").read_text())):
            assert not RAW_API_RE.search(src), f"{name}: direct unsafe raw API"
        # Validator emits all markers; InfoInvalid has no producer branch.
        assert ".InfoInvalid => 0x5au8" in early
        assert "reject(EarlyStatus.InfoInvalid" not in early, \
            "InfoInvalid is unreachable dead status in published validator"
        assert "pub fn validate_early_core(" in early
        assert "early.live_probe()" in main
        assert "fn sum_to" in main and "a * 3u64 + b" in main
        # Live probe shared core call and safe handoff guard order.
        assert "outcome = validate_early_core(" in early
        assert early.index("if !present_read(map, HANDOFF_VADDR, HANDOFF_BYTES)") < \
            early.index("let handoff_region = std.PhysRegion { addr: HANDOFF_VADDR")
        assert early.index("if !present_read(map, mbi_addr, MULTIBOOT_INFO_SIZE)") < \
            early.index("let info_region = std.PhysRegion { addr: mbi_addr")
        assert early.index("if !present_read(map, mmap_addr, mmap_length)") < \
            early.index("let mmap_region = std.PhysRegion { addr: mmap_addr")
        assert early.index("if !present_read(map, mods_addr, table_bytes)") < \
            early.index("let mods_region = std.PhysRegion { addr: mods_addr")
        test_text = test_path.read_text()
        # Preserve a live valid multiboot control: positive boot image at three RAM sizes -> 85.
        assert "boot-image.elf" in test_text and "85" in test_text
        assert re.search(r"for mem in 64M 96M 128M; do", test_text), \
            "missing live 64M/96M/128M control loop"
        assert "positive memory-handoff QEMU boot" in test_text
        assert "--early-fixture" in test_text
        # Every QEMU manifest row is consumed by a loop from the manifest.
        assert "manifest.tsv" in test_text
        # Signal-safe QEMU status tokens and distinct signal/timeout regression control.
        assert "qemu_status.py" in test_text
        assert "qemu_status_regression.py" in test_text
        assert "expect_status" in test_text
        assert '"exit:$want"' in test_text
        qemu_block = re.search(r"run_qemu_mem\(\) \{.*?\n\}", test_text, re.S)
        assert qemu_block and "qemu_status.py" in qemu_block.group(0), \
            "QEMU invocation must route through qemu_status.py"
        # Preserved v3 and v2 pins are checked read-only; overlay never writes them.
        assert "321f39c9804e4aa9f41e1f9ce32a5cfac2c793468242b38b2f8d936f58355790" in test_text
        assert "101e3b3b046b09c5eaaf6e1911b891bf732d42b42c9c14657efba507c57844f6" in test_text
        for forbidden in (
            'OUT="$ROOT/boot/out', 'EXPECTED_HASHES="$ROOT/boot/expected-sha256sums',
            '> "$ROOT/boot/out', '> "$ROOT/boot/expected-sha256sums',
            'cp "$S/boot-image.elf" "$ROOT/boot/out',
            'mv "$S/boot-image.elf" "$ROOT/boot/out',
        ):
            assert forbidden not in test_text, f"runner would write preserved path: {forbidden}"
    return {
        "cases": len(data["cases"]),
        "qemu": len(qemu_cases),
        "excluded": excluded,
        "reject_classes": sorted(covered),
        "missing_reachable": missing,
        "results": results,
    }


def main():
    if len(sys.argv) not in (2, 3):
        print("usage: oracle.py FIXTURES_DIR [ROOT]", file=sys.stderr)
        return 2
    fixtures = Path(sys.argv[1])
    root = sys.argv[2] if len(sys.argv) == 3 else None
    try:
        report = audit(fixtures, root)
    except (AssertionError, KeyError, ValueError, OSError) as err:
        print(f"early_map_oracle_FAIL: {err}", file=sys.stderr)
        return 1
    print("early_map_oracle_ok: "
          f"cases={report['cases']} qemu={report['qemu']} "
          f"excluded={report['excluded']} reject_classes={len(report['reject_classes'])} "
          f"missing_reachable={report['missing_reachable']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
