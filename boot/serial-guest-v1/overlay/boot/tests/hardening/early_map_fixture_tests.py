#!/usr/bin/env python3
"""Fixed synthetic early-map validation fixture tests (offline reference harness).

Reads fixed bytes/addresses/present ranges from `early_map_cases.json`; never uses live
QEMU maps, compiler output, or repository artifacts. The model follows the early-map
contract: present-page checks before any raw slice, map structure/overflow validation,
allocator map semantics, fixed boot reservations, metadata/string/module reservation with
in-window coverage clipping, and expected fixture exits/states.
"""
import json
import struct
import sys
from pathlib import Path

PAGE = 4096
IDENTITY_LIMIT = 0x40000000
WINDOW_BASE = 0x0
WINDOW_FRAMES = 32768
U64_MAX = (1 << 64) - 1
FIXED_BOOT_RANGES = [
    (0x100000, 0x103000),
    (0x1000000, 0x1007000),
    (0x2000000, 0x2005000),
    (0x2005000, 0x2006000),
    (0x2006000, 0x2008000),
    (0x2008000, 0x2009000),
    (0x200f000, 0x2014000),
]

def u(x):
    return int(x, 0) if isinstance(x, str) else int(x)

def checked_range(base, length):
    return base < IDENTITY_LIMIT and length <= IDENTITY_LIMIT - base

class PresentMap:
    def __init__(self, ranges):
        self.ranges = []
        for a, b in ranges:
            a, b = u(a), u(b)
            assert 0 <= a < b <= IDENTITY_LIMIT and a % PAGE == 0 and b % PAGE == 0
            self.ranges.append((a, b))
        self.ranges.sort()
        for (a, b), (c, d) in zip(self.ranges, self.ranges[1:]):
            assert b <= c, "overlapping present ranges"
        self.pages = set()
        for a, b in self.ranges:
            for page in range(a, b, PAGE):
                self.pages.add(page)

    def present(self, addr, length):
        if length == 0:
            return True
        if addr >= IDENTITY_LIMIT or length > IDENTITY_LIMIT - addr:
            return False
        first = addr // PAGE
        last = (addr + length - 1) // PAGE
        return all(p * PAGE in self.pages for p in range(first, last + 1))

class FixtureBytes:
    def __init__(self):
        self.data = {}

    def write(self, addr, blob):
        for i, b in enumerate(blob):
            self.data[addr + i] = b

    def u8(self, addr):
        return self.data.get(addr, 0)

    def u32(self, addr):
        return struct.unpack("<I", bytes(self.u8(addr + i) for i in range(4)))[0]

    def u64(self, addr):
        return struct.unpack("<Q", bytes(self.u8(addr + i) for i in range(8)))[0]

class FrameModel:
    def __init__(self):
        self.base = WINDOW_BASE
        self.count = WINDOW_FRAMES
        self.states = ["unavailable"] * WINDOW_FRAMES

    def init_from_entries(self, entries):
        for e in entries:
            if e["kind"] != 1 or e["length"] == 0:
                continue
            end = e["base"] + e["length"]
            first = e["base"] // PAGE + (1 if e["base"] % PAGE else 0)
            last = end // PAGE
            lo = max(first, self.base // PAGE)
            hi = min(last, self.count)
            for f in range(lo, hi):
                self.states[f] = "free"
        for e in entries:
            if e["kind"] == 1 or e["length"] == 0:
                continue
            end = e["base"] + e["length"]
            first = e["base"] // PAGE
            last = end // PAGE + (1 if end % PAGE else 0)
            lo = max(first, self.base // PAGE)
            hi = min(last, self.count)
            for f in range(lo, hi):
                self.states[f] = "unavailable"

    def free_count(self):
        return sum(1 for s in self.states if s == "free")

    def index(self, addr):
        if addr < self.base or addr >= self.base + self.count * PAGE or addr % PAGE:
            raise ValueError("out of window/unaligned")
        return (addr - self.base) // PAGE

    def state(self, addr):
        return self.states[self.index(addr)]

    def reserve_range(self, start, end):
        if start > end:
            raise ValueError("invalid range")
        if start == end:
            return
        first = start // PAGE
        end_abs = end // PAGE + (1 if end % PAGE else 0)
        base_f = self.base // PAGE
        lim_f = base_f + self.count
        lo = max(first, base_f)
        hi = min(end_abs, lim_f)
        if lo >= hi:
            return
        for f in range(lo, hi):
            if self.states[f - base_f] == "allocated":
                raise ValueError("allocated")
        for f in range(lo, hi):
            if self.states[f - base_f] == "free":
                self.states[f - base_f] = "unavailable"

    def range_unavailable(self, start, end):
        if end <= start:
            return True
        win_lo = self.base
        win_hi = self.base + self.count * PAGE
        lo = max(start, win_lo)
        hi = min(end, win_hi)
        if lo >= hi:
            return True
        first = lo // PAGE
        last = (hi - 1) // PAGE
        return all(self.states[f - self.base // PAGE] == "unavailable"
                   for f in range(first, last + 1))

def build_bytes(case):
    mem = FixtureBytes()
    info = case["info"]
    block = bytearray(116)
    struct.pack_into("<I", block, 0, u(info["flags"]))
    struct.pack_into("<I", block, 16, u(info["cmdline"]))
    struct.pack_into("<I", block, 20, u(info["mods_count"]))
    struct.pack_into("<I", block, 24, u(info["mods_addr"]))
    struct.pack_into("<I", block, 44, case["mmap"]["length"])
    struct.pack_into("<I", block, 48, u(case["mmap"]["addr"]))
    struct.pack_into("<I", block, 64, u(info["bootloader"]))
    mem.write(u(info["addr"]), block)

    map_buf = bytearray(case["mmap"]["length"])
    off = 0
    for e in case["mmap"]["entries"]:
        size = u(e["size"])
        total = 4 + size
        if off + total > len(map_buf):
            break
        struct.pack_into("<I", map_buf, off, size)
        if size >= 20:
            struct.pack_into("<Q", map_buf, off + 4, u(e["base"]))
            struct.pack_into("<Q", map_buf, off + 12, u(e["length"]))
            struct.pack_into("<I", map_buf, off + 20, e["kind"])
        off += total
    mem.write(u(case["mmap"]["addr"]), map_buf)

    for s in case.get("strings", []):
        mem.write(u(s["addr"]), bytes.fromhex(s["bytes_hex"]))
    for e in case.get("module_entries", []):
        if e.get("cmd_bytes_hex"):
            mem.write(u(e["cmd"]), bytes.fromhex(e["cmd_bytes_hex"]))
    if case.get("module_entries"):
        mods_addr = u(info["mods_addr"])
        count = info["mods_count"]
        assert count == len(case["module_entries"])
        for i, e in enumerate(case["module_entries"]):
            mem.write(mods_addr + i * 16, struct.pack(
                "<IIII", u(e["start"]), u(e["end"]), u(e["cmd"]), 0))
    return mem

def parse_mmap(mem, map_addr, length):
    entries = []
    off = 0
    while off < length:
        if length - off < 4:
            return None, "EARLY_MAP_MALFORMED"
        size = mem.u32(map_addr + off)
        if size < 20:
            return None, "EARLY_MAP_MALFORMED"
        total = 4 + size
        if total > length - off:
            return None, "EARLY_MAP_MALFORMED"
        base = mem.u64(map_addr + off + 4)
        length_u = mem.u64(map_addr + off + 12)
        kind = mem.u32(map_addr + off + 20)
        if length_u > U64_MAX - base:
            return None, "EARLY_MAP_OVERFLOW"
        entries.append({"base": base, "length": length_u, "kind": kind})
        off += total
    return entries, None

def reserve_cstring(alloc, mem, present, addr):
    if addr == 0 or addr >= IDENTITY_LIMIT:
        return "EARLY_STRING_UNMAPPED"
    scan_len = min(4096, IDENTITY_LIMIT - addr)
    n = 0
    found = False
    while n < scan_len:
        cur = addr + n
        rem = PAGE - (cur % PAGE)
        want = min(rem, scan_len - n)
        if not present.present(cur, want):
            return "EARLY_STRING_UNMAPPED"
        j = 0
        while j < want:
            if mem.u8(cur + j) == 0:
                n = n + j + 1
                found = True
                break
            j += 1
        if found:
            break
        n += want
    if not found:
        return "EARLY_STRING_TOO_LONG"
    if not checked_range(addr, n):
        return "EARLY_STRING_UNMAPPED"
    try:
        alloc.reserve_range(addr, addr + n)
    except ValueError:
        return "EARLY_RESERVATION_FAILED"
    if not alloc.range_unavailable(addr, addr + n):
        return "EARLY_RESERVATION_COVERAGE"
    return None

def validate(case):
    present = PresentMap(case["present_ranges"])
    mem = build_bytes(case)
    info_addr = u(case["info"]["addr"])
    if not checked_range(info_addr, 116) or not present.present(info_addr, 116):
        return "EARLY_INFO_UNMAPPED", None, None
    flags = mem.u32(info_addr)
    if flags & 0x40 == 0:
        return "EARLY_NO_MMAP", None, None
    mmap_len = mem.u32(info_addr + 44)
    mmap_addr = mem.u32(info_addr + 48)
    if mmap_len == 0 or not checked_range(mmap_addr, mmap_len):
        return "EARLY_MMAP_LIMIT", None, None
    if not present.present(mmap_addr, mmap_len):
        return "EARLY_MMAP_UNMAPPED", None, None
    entries, err = parse_mmap(mem, mmap_addr, mmap_len)
    if err:
        return err, None, None
    alloc = FrameModel()
    alloc.init_from_entries(entries)
    if alloc.free_count() == 0:
        return "EARLY_NO_FREE_FRAMES", None, None
    # Map semantics: every overlapping frame of a non-type-1 entry is unavailable.
    for e in entries:
        if e["kind"] != 1 and e["length"] != 0:
            end = e["base"] + e["length"]
            win_end = WINDOW_BASE + WINDOW_FRAMES * PAGE
            if e["base"] < win_end and end > WINDOW_BASE:
                lo = max(e["base"], WINDOW_BASE)
                hi = min(end, win_end)
                if not alloc.range_unavailable(lo, hi):
                    return "EARLY_RESERVATION_COVERAGE", alloc, mem
    # Fixed boot reservations then dynamic multiboot metadata reservations.
    try:
        alloc.reserve_range(0, 0x100000)
        for lo, hi in FIXED_BOOT_RANGES:
            alloc.reserve_range(lo, hi)
        alloc.reserve_range(info_addr, info_addr + 116)
        alloc.reserve_range(mmap_addr, mmap_addr + mmap_len)
    except ValueError:
        return "EARLY_RESERVATION_FAILED", alloc, mem
    if not alloc.range_unavailable(info_addr, info_addr + 116):
        return "EARLY_RESERVATION_COVERAGE", alloc, mem
    if not alloc.range_unavailable(mmap_addr, mmap_addr + mmap_len):
        return "EARLY_RESERVATION_COVERAGE", alloc, mem
    if flags & 0x04:
        rc = reserve_cstring(alloc, mem, present, mem.u32(info_addr + 16))
        if rc:
            return rc, alloc, mem
    if flags & 0x200:
        rc = reserve_cstring(alloc, mem, present, mem.u32(info_addr + 64))
        if rc:
            return rc, alloc, mem
    if flags & 0x08:
        count = mem.u32(info_addr + 20)
        mods_addr = mem.u32(info_addr + 24)
        if count > 0:
            table_bytes = count * 16
            if not checked_range(mods_addr, table_bytes) or not present.present(mods_addr, table_bytes):
                return "EARLY_MODULE_UNMAPPED", alloc, mem
            try:
                alloc.reserve_range(mods_addr, mods_addr + table_bytes)
            except ValueError:
                return "EARLY_RESERVATION_FAILED", alloc, mem
            if not alloc.range_unavailable(mods_addr, mods_addr + table_bytes):
                return "EARLY_RESERVATION_COVERAGE", alloc, mem
            for m in range(count):
                at = mods_addr + m * 16
                start = mem.u32(at)
                end = mem.u32(at + 4)
                cmd = mem.u32(at + 8)
                if end < start or end > IDENTITY_LIMIT:
                    return "EARLY_MODULE_RANGE", alloc, mem
                if end > start:
                    if not present.present(start, end - start):
                        return "EARLY_MODULE_UNMAPPED", alloc, mem
                    try:
                        alloc.reserve_range(start, end)
                    except ValueError:
                        return "EARLY_RESERVATION_FAILED", alloc, mem
                    if not alloc.range_unavailable(start, end):
                        return "EARLY_RESERVATION_COVERAGE", alloc, mem
                rc = reserve_cstring(alloc, mem, present, cmd)
                if rc:
                    return rc, alloc, mem
    return "SUCCESS", alloc, mem

def parse_pages(labels):
    out = []
    for label in labels:
        a, b = label.split("..", 1)
        a, b = u(a), u(b)
        assert a % PAGE == 0 and b % PAGE == 0 and a < b
        for page in range(a, b, PAGE):
            out.append(page)
    return out

def run(fixtures_dir):
    data = json.loads((fixtures_dir / "early_map_cases.json").read_text())
    values = data["values"]
    assert len(data["cases"]) == 15
    for case in data["cases"]:
        present = PresentMap(case["present_ranges"])
        result, alloc, mem = validate(case)
        expected = case["expected"]
        assert result == expected["id"], (case["id"], result, expected["id"])
        assert expected["accept"] == (result == "SUCCESS"), case["id"]
        assert expected["exit"] == values[result]["exit"], case["id"]
        if result != "SUCCESS":
            continue
        for label in expected.get("reserved_pages", []):
            for page in parse_pages([label]):
                assert present.present(page, PAGE), (case["id"], hex(page), "not present")
                assert alloc.state(page) == "unavailable", (case["id"], hex(page))
        for label in expected.get("outside_window_pages", []):
            for page in parse_pages([label]):
                assert present.present(page, PAGE), (case["id"], hex(page))
                assert page >= WINDOW_BASE + WINDOW_FRAMES * PAGE or page < WINDOW_BASE
        for addr, want in expected.get("frame_states", {}).items():
            got = alloc.state(u(addr))
            assert got == want, (case["id"], addr, got, want)
        if "expected_free_frame" in expected:
            assert alloc.state(u(expected["expected_free_frame"])) == "free", case["id"]
        if "expected_gap_frame" in expected:
            assert alloc.state(u(expected["expected_gap_frame"])) == "unavailable", case["id"]
        if "expected_hole_frame" in expected:
            assert alloc.state(u(expected["expected_hole_frame"])) == "unavailable", case["id"]
        if "expected_unavailable_range" in expected:
            a, b = (u(v) for v in expected["expected_unavailable_range"])
            for page in range(a, b, PAGE):
                assert alloc.state(page) == "unavailable", (case["id"], hex(page))
    print(f"early_map_fixture_tests_ok: {len(data['cases'])} cases, {len(values)} status classes")
    return 0

if __name__ == "__main__":
    base = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parents[2] / "hardening-fixtures"
    sys.exit(run(base))
