#!/usr/bin/env python3
"""Static validation for version-separated map-guest-v1 early-map guest fixtures.

Checks the fixed JSON contract, generated freestanding case sources, emitter fixture
blobs, QEMU-compatible manifest, exact exit oracles, boot-emit fixture support, and
the additive opt-in runner integration. Reads only fixed overlay/fixture source; no
compiler, build, QEMU, or live input is used. A separate gated runner compiles and
boots the manifest fixtures through QEMU and checks the exact exits.
"""
import importlib.util
import json
import re
import struct
import sys
from pathlib import Path

PAGE = 4096
IDENTITY_LIMIT = 0x40000000
FIXTURE_RAM_BYTES = 64 * 1024 * 1024
BLOB_MAGIC = 0x42484447
BLOB_VERSION = 1
EXPECTED_BLOB_MAGIC = "0x42484447"
FIXED_BOOT_RANGES = [
    (0x100000, 0x103000),
    (0x1000000, 0x1007000),
    (0x2000000, 0x2005000),
    (0x2005000, 0x2006000),
    (0x2006000, 0x2008000),
    (0x200f000, 0x2014000),
]
EXPECTED_LEGACY_CODES = {
    10, 12, 13, 14, 15, 16, 17, 18, 20, 22, 23, 25, 26, 27, 28, 29, 30,
    31, 32, 33, 34, 37, 38, 40, 41, 43, 44, 46, 47, 48, 49, 50, 51, 52,
    53, 54, 55, 56, 57, 58, 60, 61, 62, 63, 64, 67, 68, 69, 70, 71, 72,
    73, 100,
}
EXISTING_CONTROL_EXITS = {
    1, 3, 83, 85, 97, 124, 129, 131, 133, 135, 137, 139, 141, 145, 147, 255,
}
STATUS_KEYS = {
    "Success": "SUCCESS",
    "HandoffInvalid": "EARLY_HANDOFF_INVALID",
    "InfoInvalid": "EARLY_INFO_INVALID",
    "InfoUnmapped": "EARLY_INFO_UNMAPPED",
    "NoMmap": "EARLY_NO_MMAP",
    "MmapLimit": "EARLY_MMAP_LIMIT",
    "MmapUnmapped": "EARLY_MMAP_UNMAPPED",
    "MapMalformed": "EARLY_MAP_MALFORMED",
    "MapOverflow": "EARLY_MAP_OVERFLOW",
    "NoFreeFrames": "EARLY_NO_FREE_FRAMES",
    "StringUnmapped": "EARLY_STRING_UNMAPPED",
    "StringTooLong": "EARLY_STRING_TOO_LONG",
    "ModuleRange": "EARLY_MODULE_RANGE",
    "ModuleUnmapped": "EARLY_MODULE_UNMAPPED",
    "ReservationFailed": "EARLY_RESERVATION_FAILED",
    "ReservationCoverage": "EARLY_RESERVATION_COVERAGE",
    "PresentMapInvalid": "EARLY_PRESENT_MAP_INVALID",
}


def u(x):
    return int(x, 0) if isinstance(x, str) else int(x)


def parse_blob(raw, label="blob"):
    """Independent parser/validator for the fixed fixture blob format."""
    assert len(raw) >= 16, f"{label}: shorter than fixture header"
    magic, version, seg_count, range_count = struct.unpack_from("<IIII", raw, 0)
    assert magic == BLOB_MAGIC, f"{label}: magic mismatch 0x{magic:08x}"
    assert version == BLOB_VERSION, f"{label}: unsupported version {version}"
    assert 1 <= seg_count <= 8, f"{label}: segment count {seg_count}"
    assert 1 <= range_count <= 16, f"{label}: present range count {range_count}"
    range_off = 16 + seg_count * 16
    data_start = range_off + range_count * 16
    assert data_start <= len(raw), f"{label}: descriptor table past EOF"
    segs = []
    cursor = data_start
    for i in range(seg_count):
        at = 16 + i * 16
        addr, length = struct.unpack_from("<QQ", raw, at)
        assert addr < IDENTITY_LIMIT and length > 0 and length <= IDENTITY_LIMIT - addr, \
            f"{label}: segment {i} addr/len invalid"
        assert addr % PAGE == 0 and length % PAGE == 0, f"{label}: segment {i} unaligned"
        assert cursor + length <= len(raw), f"{label}: segment {i} data past EOF"
        end = addr + length
        for old_addr, old_len, _, _ in segs:
            assert not (addr < old_addr + old_len and old_addr < end), \
                f"{label}: fixture segments overlap"
        segs.append((addr, length, cursor, raw[cursor:cursor + length]))
        cursor += length
    ranges = []
    for i in range(range_count):
        at = range_off + i * 16
        start, end = struct.unpack_from("<QQ", raw, at)
        assert start < end and end <= IDENTITY_LIMIT, f"{label}: range {i} invalid"
        assert start % PAGE == 0 and end % PAGE == 0, f"{label}: range {i} unaligned"
        for old_start, old_end in ranges:
            assert not (start < old_end and old_start < end), \
                f"{label}: present ranges overlap"
        ranges.append((start, end))
    assert cursor == len(raw), f"{label}: trailing bytes"
    ranges.sort()
    for addr, length, _, _ in segs:
        for page in range(addr, addr + length, PAGE):
            assert any(lo <= page < hi for lo, hi in ranges), \
                f"{label}: segment page 0x{page:x} outside declared present ranges"
    return {"magic": magic, "version": version, "segs": segs, "ranges": ranges}


def build_expected_bytes(case):
    """Independently derive fixed metadata bytes from the JSON contract."""
    mem = {}

    def write(addr, blob):
        for i, b in enumerate(blob):
            mem[addr + i] = b & 0xff

    info = case["info"]
    block = bytearray(116)
    struct.pack_into("<I", block, 0, u(info["flags"]))
    struct.pack_into("<I", block, 16, u(info["cmdline"]))
    struct.pack_into("<I", block, 20, u(info["mods_count"]))
    struct.pack_into("<I", block, 24, u(info["mods_addr"]))
    struct.pack_into("<I", block, 44, u(case["mmap"]["length"]))
    struct.pack_into("<I", block, 48, u(case["mmap"]["addr"]))
    struct.pack_into("<I", block, 64, u(info["bootloader"]))
    write(u(info["addr"]), block)

    map_buf = bytearray(u(case["mmap"]["length"]))
    off = 0
    for entry in case["mmap"]["entries"]:
        size = u(entry["size"])
        total = 4 + size
        if off + total > len(map_buf):
            break
        struct.pack_into("<I", map_buf, off, size)
        if size >= 20:
            struct.pack_into("<Q", map_buf, off + 4, u(entry["base"]))
            struct.pack_into("<Q", map_buf, off + 12, u(entry["length"]))
            struct.pack_into("<I", map_buf, off + 20, entry["kind"])
        off += total
    write(u(case["mmap"]["addr"]), map_buf)
    for s in case.get("strings", []):
        write(u(s["addr"]), bytes.fromhex(s["bytes_hex"]))
    for entry in case.get("module_entries", []):
        if entry.get("cmd_bytes_hex"):
            write(u(entry["cmd"]), bytes.fromhex(entry["cmd_bytes_hex"]))
    if case.get("module_entries"):
        mods_addr = u(info["mods_addr"])
        assert info["mods_count"] == len(case["module_entries"])
        for i, entry in enumerate(case["module_entries"]):
            write(mods_addr + i * 16, struct.pack(
                "<IIII", u(entry["start"]), u(entry["end"]), u(entry["cmd"]), 0))
    return mem


def present_pages(case):
    pages = set()
    for a, b in case["present_ranges"]:
        lo, hi = u(a), u(b)
        assert lo < hi and lo % PAGE == 0 and hi % PAGE == 0 and hi <= IDENTITY_LIMIT
        for page in range(lo, hi, PAGE):
            pages.add(page)
    return pages


def max_addressed_address(case):
    """Largest fixed address the validator or emitter can touch for this case."""
    info = case["info"]
    limit = u(info["addr"]) + 116
    flags = u(info["flags"])
    mmap_addr, mmap_len = u(case["mmap"]["addr"]), u(case["mmap"]["length"])
    if flags & 0x40 and mmap_addr < IDENTITY_LIMIT and mmap_len <= IDENTITY_LIMIT - mmap_addr:
        limit = max(limit, mmap_addr + mmap_len)
    if flags & 0x04:
        addr = u(info["cmdline"])
        if 0 < addr < IDENTITY_LIMIT:
            limit = max(limit, addr + min(4096, IDENTITY_LIMIT - addr))
    if flags & 0x200:
        addr = u(info["bootloader"])
        if 0 < addr < IDENTITY_LIMIT:
            limit = max(limit, addr + min(4096, IDENTITY_LIMIT - addr))
    if flags & 0x08:
        count = info["mods_count"]
        mods_addr = u(info["mods_addr"])
        if count > 0 and mods_addr < IDENTITY_LIMIT and count * 16 <= IDENTITY_LIMIT - mods_addr:
            limit = max(limit, mods_addr + count * 16)
            for entry in case.get("module_entries", []):
                start, end = u(entry["start"]), u(entry["end"])
                if start < end <= IDENTITY_LIMIT:
                    limit = max(limit, end)
                cmd = u(entry["cmd"])
                if 0 < cmd < IDENTITY_LIMIT:
                    limit = max(limit, cmd + min(4096, IDENTITY_LIMIT - cmd))
    return limit


def check_blob(case, raw):
    cid = case["id"]
    parsed = parse_blob(raw, cid)
    assert parsed["ranges"] == sorted((u(a), u(b)) for a, b in case["present_ranges"]), \
        f"{cid}: blob present ranges differ from JSON"
    pages = present_pages(case)
    mem = build_expected_bytes(case)
    expected_segments = {}
    used_pages = sorted({(addr // PAGE) * PAGE for addr in mem if (addr // PAGE) * PAGE in pages})
    if case["id"] != "info_above_window_but_mapped":
        used_pages = [p for p in used_pages if p <= 0x30000000]
    else:
        used_pages = [p for p in used_pages if p <= 0x30000000]
    for page in used_pages:
        expected_segments[page] = bytes(mem.get(page + i, 0) for i in range(PAGE))
    observed_pages = {}
    for addr, length, _, data in parsed["segs"]:
        for off in range(0, length, PAGE):
            page = addr + off
            assert page not in observed_pages, f"{cid}: duplicate blob page 0x{page:x}"
            observed_pages[page] = data[off:off + PAGE]
    assert set(observed_pages) == set(expected_segments), \
        f"{cid}: blob segment pages differ from expected metadata pages"
    for page, expected in expected_segments.items():
        assert observed_pages[page] == expected, f"{cid}: blob page 0x{page:x} bytes differ"
    return parsed


def expected_manifest_rows(data):
    rows = []
    for case in data["cases"]:
        if case.get("qemu_fixture", True) is False:
            continue
        cid = case["id"]
        exp = case["expected"]
        values = data["values"]
        assert exp["id"] in values and exp["exit"] == values[exp["id"]]["exit"]
        assert exp["exit"] == ((values[exp["id"]]["value"] << 1) | 1) & 0xff
        rows.append((cid, exp["exit"], f"boot.tests.early_map.{cid}.main",
                     f"boot/map-guest-v1/hardening-fixtures/early_guest/{cid}.bin"))
    return rows


def check_oracles(data):
    values = data["values"]
    assert values["SUCCESS"] == {"value": 0x30, "exit": 97}
    for key, entry in values.items():
        assert entry["exit"] == ((entry["value"] << 1) | 1) & 0xff, key
    reject = {k: v for k, v in values.items() if k != "SUCCESS"}
    assert sorted(v["value"] for v in reject.values()) == list(range(0x50, 0x60))
    assert sorted(v["exit"] for v in reject.values()) == list(range(161, 192, 2))
    assert {k for k in values} == set(STATUS_KEYS.values())
    assert not (EXISTING_CONTROL_EXITS & {v["exit"] for v in reject.values()})
    assert 0x60 != 0x61 and 0x60 not in {v["value"] for v in values.values()}
    assert 0x61 not in {v["value"] for v in values.values()}
    for marker in (0x60, 0x61):
        exit_code = ((marker << 1) | 1) & 0xff
        assert exit_code not in EXISTING_CONTROL_EXITS
        assert exit_code not in {v["exit"] for v in values.values()}
    assert data["fixture_magic"] == EXPECTED_BLOB_MAGIC
    assert data["schema"] == 1
    ids = [c["id"] for c in data["cases"]]
    assert len(ids) == 21 and len(set(ids)) == 21
    qemu = [c for c in data["cases"] if c.get("qemu_fixture", True) is not False]
    excluded = [c["id"] for c in data["cases"] if c.get("qemu_fixture", True) is False]
    assert len(qemu) == 20 and excluded == ["info_above_window_but_mapped"]
    for case in data["cases"]:
        exp = case["expected"]
        assert exp["id"] in values and exp["exit"] == values[exp["id"]]["exit"]
        assert exp["accept"] == (exp["id"] == "SUCCESS")
        limit = max_addressed_address(case)
        if case["id"] in excluded:
            assert limit > FIXTURE_RAM_BYTES, f"{case['id']}: excluded fixture addresses fit 64M"
            assert u(case["info"]["addr"]) >= FIXTURE_RAM_BYTES
        else:
            assert limit <= FIXTURE_RAM_BYTES, f"{case['id']}: reads past bounded QEMU RAM"
    assert [c for c in data["cases"] if c["id"] == "valid_minimal"][0]["expected"]["exit"] == 97
    covered = {c["expected"]["id"] for c in qemu if not c["expected"]["accept"]}
    reachable_rejects = set(STATUS_KEYS.values()) - {"SUCCESS", "EARLY_INFO_INVALID"}
    assert covered == reachable_rejects, \
        f"map-guest-v1 fixture rejection coverage drift: missing={sorted(reachable_rejects - covered)}"
    assert all(c["expected"]["id"] != "EARLY_INFO_INVALID" for c in data["cases"])
    reject_exits = [c["expected"]["exit"] for c in qemu if not c["expected"]["accept"]]
    assert len(reject_exits) == len(set(reject_exits)), "rejection exits not unique"
    return qemu


def check_manifest(fixtures, data):
    path = fixtures / "early_guest" / "manifest.tsv"
    assert path.is_file(), "missing early_guest/manifest.tsv"
    text = path.read_text()
    lines = [line.split("\t") for line in text.splitlines() if line]
    expected = [list(map(str, row)) for row in expected_manifest_rows(data)]
    assert lines == expected, "manifest.tsv rows differ from QEMU-compatible JSON cases"
    rows = {}
    for cid, exit_s, target, blob in lines:
        assert len((cid, exit_s, target, blob)) == 4
        assert cid not in rows
        exit_code = int(exit_s)
        case = next(c for c in data["cases"] if c["id"] == cid)
        exp = case["expected"]
        assert exit_code == exp["exit"] == data["values"][exp["id"]]["exit"]
        assert exit_code == ((data["values"][exp["id"]]["value"] << 1) | 1) & 0xff
        assert target == f"boot.tests.early_map.{cid}.main"
        assert blob == f"boot/map-guest-v1/hardening-fixtures/early_guest/{cid}.bin"
        blob_path = fixtures / "early_guest" / f"{cid}.bin"
        assert blob_path.is_file()
        parsed_blob = parse_blob(blob_path.read_bytes(), cid)
        for addr, length, _, _ in parsed_blob["segs"]:
            assert addr + length <= FIXTURE_RAM_BYTES, \
                f"{cid}: emitted fixture segment 0x{addr:x} exceeds 64M QEMU RAM"
        assert max_addressed_address(case) <= FIXTURE_RAM_BYTES
        if exp["accept"]:
            assert exit_code == 97
        else:
            assert exit_code >= 161 and exit_code % 2 == 1
            assert exit_code not in EXISTING_CONTROL_EXITS
        rows[cid] = exit_code
    assert rows["valid_minimal"] == 97
    assert set(rows) == {c["id"] for c in data["cases"]
                         if c.get("qemu_fixture", True) is not False}
    assert "info_above_window_but_mapped" not in rows
    return lines


def load_generator(overlay):
    path = overlay / "tests" / "hardening" / "generate_early_guest_tests.py"
    assert path.is_file(), f"missing generator {path}"
    spec = importlib.util.spec_from_file_location("early_guest_gen", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def check_generated_files(overlay, fixtures, data):
    gen = load_generator(overlay)
    _, sources, blobs, rows, manifest = gen.expected_artifacts(data)
    assert len(sources) == 21 and len(blobs) == 21 and len(rows) == 20
    guest_dir = overlay / "tests" / "early_map"
    blob_dir = fixtures / "early_guest"
    expected_sources = {f"case_{cid}.blood" for cid in sources}
    actual_sources = {p.name for p in guest_dir.glob("case_*.blood")}
    assert actual_sources == expected_sources, \
        f"case source set drift: extra={sorted(actual_sources - expected_sources)} " \
        f"missing={sorted(expected_sources - actual_sources)}"
    expected_blob_files = {f"{cid}.bin" for cid in blobs} | {"manifest.tsv"}
    actual_blob_files = {p.name for p in blob_dir.iterdir() if p.is_file()}
    assert actual_blob_files == expected_blob_files, \
        f"early_guest file set drift: extra={sorted(actual_blob_files - expected_blob_files)} " \
        f"missing={sorted(expected_blob_files - actual_blob_files)}"
    for cid in sources:
        assert (guest_dir / f"case_{cid}.blood").read_text() == sources[cid], \
            f"case source bytes differ from generator: {cid}"
        assert (blob_dir / f"{cid}.bin").read_bytes() == blobs[cid], \
            f"blob bytes differ from generator: {cid}"
    assert (blob_dir / "manifest.tsv").read_text() == manifest, \
        "manifest.tsv differs from generator"
    for case in data["cases"]:
        src = (guest_dir / f"case_{case['id']}.blood").read_text()
        exp = case["expected"]
        value = data["values"][exp["id"]]["value"]
        cid = case["id"]
        assert f"namespace boot.tests.early_map.{cid};" in src
        assert f"let expected_marker: u8 = 0x{value & 0xff:02x}u8" in src
        assert "early.fixture_marker(outcome.status)" in src
        assert "early.fixture_validate(" in src
        assert "mut alloc, storage" in src
        assert "base: 0x2006000u64, bytes: 0x2000u64," in src
        assert "boot.tests.early_map.support.fixture_reserved_starts(), boot.tests.early_map.support.fixture_reserved_ends()," in src
        assert "let bitmap = [0u64; 1024]" not in src
        assert "let bitmap = early.fixture_bitmap_words(storage)" not in src
        assert "early.FIXTURE_STATUS_MISMATCH" in src
        window = u(case.get("fixture_window_frames", 32768))
        reserved = u(case.get("fixture_reserved_count", 6))
        assert f"0x0u64, {window}u64," in src
        assert f"            {reserved}u64," in src
        for needle in ("std.PhysRegion", "std.phys_bytes_from_parts",
                       "std.phys_words_mut_at"):
            assert needle not in src, f"{cid}: direct unsafe metadata access {needle}"
        call_pos = src.index("early.fixture_validate(")
        for post in ("early.fixture_range_unavailable(", "boot.tests.early_map.support.fixture_present("):
            pos = src.find(post)
            if pos >= 0:
                assert pos > call_pos, f"{cid}: postcheck before validation"
        if case.get("qemu_fixture", True) is False:
            assert "Offline-only synthetic early-map control" in src
        else:
            assert f"(QEMU exit {exp['exit']})." in src
        map_ranges = case.get("synthetic_map", case.get("present_ranges", []))
        for lo, hi in map_ranges:
            if f"0x{u(lo):x}u64" not in src or f"0x{u(hi):x}u64" not in src:
                raise AssertionError(f"{cid}: map range literals missing in source")
        n_post = len(exp.get("reserved_pages", []))
        if "expected_unavailable_range" in exp:
            n_post += 1
        for key in ("expected_gap_frame", "expected_hole_frame"):
            if key in exp:
                n_post += 1
        for key in ("expected_free_frame",):
            if key in exp:
                n_post += 1
        n_post += len(exp.get("outside_window_pages", []))
        n_post += len(exp.get("frame_states", {}))
        assert src.count("early.FIXTURE_POSTCHECK_FAILED") == n_post, \
            f"{cid}: postcheck count drift {src.count('early.FIXTURE_POSTCHECK_FAILED')} != {n_post}"
    return sources, blobs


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


def check_guard_structure(early):
    """Every raw metadata read must be dominated by an unconditionally returning
    present_read/present_write guard with matching address/length, with no dead-code
    bypass around the guard. Extra/early raw accesses or nested returns are rejected."""
    assert not re.search(r"\bif\s*\(?\s*false\b|&&\s*false\b|\|\|\s*true\b", early), \
        "dead-code bypass in published validator source"
    spans = _function_spans(early)
    owned = []
    for m in RAW_API_RE.finditer(early):
        pos = m.start()
        # Ignore textual mentions inside line comments.
        line_start = early.rfind("\n", 0, pos) + 1
        if "//" in early[line_start:pos]:
            continue
        own = None
        for name, (lo, hi) in spans.items():
            if lo <= pos <= hi:
                own = name
                break
        assert own is not None, f"raw access outside a function at byte {pos}"
        owned.append((own, pos))
    allowed = {
        "read_pt_u64", "reserve_cstring", "validate_early_core", "live_probe",
        "fixture_validate", "fixture_range_unavailable",
        "fixture_frame_is_free", "fixture_frame_is_unavailable",
    }
    for own, pos in owned:
        assert own in allowed, f"raw access in unexpected function {own}"
    for own, pos in owned:
        if own == "read_pt_u64":
            continue
        lo, hi = spans[own]
        body = early[lo:hi + 1]
        before = early[lo:pos]
        raw_match = re.compile(
            r"std\.PhysRegion\s*\{\s*addr:\s*([A-Za-z0-9_]+)\s*,\s*bytes:\s*([A-Za-z0-9_]+)\s*\}"
        ).match(early, pos)
        # Find the nearest preceding present guard in the same function.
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
        g_addr = g.group(2).strip()
        g_len = g.group(3).strip()
        if early.startswith("std.phys_words_mut_at", pos):
            assert g.group(1) == "write" and g_addr == "bitmap_base" \
                and g_len == "bitmap_bytes", \
                f"{own}: mutable bitmap slice lacks matching present_write guard"
            continue
        if raw_match is not None:
            addr_var, len_var = raw_match.group(1), raw_match.group(2)
        else:
            # phys_bytes_from_parts(region, addr, len): compare following call.
            call = re.match(
                r"std\.phys_bytes_from_parts\([^,]+,\s*([A-Za-z0-9_]+)\s*,\s*([A-Za-z0-9_]+)\s*\)",
                early[pos:])
            assert call, f"{own}: unexpected raw API use at byte {pos}"
            addr_var, len_var = call.group(1), call.group(2)
            # Ensure the matching PhysRegion immediately precedes this slice call.
            prev = early.rfind("std.PhysRegion", lo, pos)
            assert prev >= 0 and prev < pos, f"{own}: unbacked phys_bytes slice"
        assert g_addr == addr_var and g_len == len_var, \
            f"{own}: guard ({g_addr}, {g_len}) != raw access ({addr_var}, {len_var})"


def check_early_sources(overlay, data):
    early = (overlay / "kernel" / "early.blood").read_text()
    main = (overlay / "kernel" / "main.blood").read_text()
    support = (overlay / "tests" / "early_map" / "support.blood").read_text()
    pkg = (overlay / "tests" / "early_map" / "package.blood").read_text()
    assert "pub fn fixture_marker(status: EarlyStatus) -> u8 {" in early
    marker_block = early.split("pub fn fixture_marker(status: EarlyStatus) -> u8 {", 1)[1]
    marker_block = marker_block.split("\n}\n", 1)[0]
    arms = dict(re.findall(r"\.(\w+) => 0x([0-9a-fA-F]+)u8", marker_block))
    assert set(arms) == set(STATUS_KEYS), f"fixture_marker variants drift: {set(arms) ^ set(STATUS_KEYS)}"
    for variant, key in STATUS_KEYS.items():
        want = data["values"][key]["value"]
        assert int(arms[variant], 16) == want, \
            f"fixture_marker {variant} = 0x{arms[variant]} != {key} 0x{want:02x}"
    assert "pub const FIXTURE_POSTCHECK_FAILED: u8 = 0x60u8;" in early
    assert "pub const FIXTURE_STATUS_MISMATCH: u8 = 0x61u8;" in early
    assert ".InfoInvalid => 0x5au8" in early
    assert "reject(EarlyStatus.InfoInvalid" not in early, \
        "published validator must not fabricate an InfoInvalid producer"
    assert "pub fn PresentMap.synthetic(" in early
    assert "pub fn validate_early_core(" in early
    assert "pub fn fixture_validate(" in early and "let bitmap: [u64] = std.phys_words_mut_at<u64>(HANDOFF_VADDR + HANDOFF_WORDS_HEADER_OFF)" in early
    assert "pub fn live_probe() -> u8 needs { std.Unsafe } {" in early
    workspace = (overlay / "workspace.blood").read_text()
    assert workspace.strip() == \
        'Workspace { members: ["kernel", "emitter", "tests/early_map"] }', \
        "map-guest-v1 workspace membership drift"
    assert "return reject(EarlyStatus.InfoUnmapped, 69u8)" in early
    guard_order = [
        ("if !present_read(map, HANDOFF_VADDR, HANDOFF_BYTES) {",
         "let handoff_region = std.PhysRegion { addr: HANDOFF_VADDR"),
        ("if !present_write(map, bitmap_base, bitmap_bytes) {",
         "std.phys_words_mut_at<u64>"),
        ("if !present_read(map, mbi_addr, MULTIBOOT_INFO_SIZE) {",
         "let info_region = std.PhysRegion { addr: mbi_addr"),
        ("if !present_read(map, mmap_addr, mmap_length) {",
         "let mmap_region = std.PhysRegion { addr: mmap_addr"),
        ("if !present_read(map, cur, want) {",
         "let chunk_region = std.PhysRegion { addr: cur"),
        ("if !present_read(map, mods_addr, table_bytes) {",
         "let mods_region = std.PhysRegion { addr: mods_addr"),
    ]
    for guard, access in guard_order:
        assert guard in early, f"missing present guard: {guard}"
        assert access in early, f"missing raw access: {access}"
        assert early.index(guard) < early.index(access), \
            f"present guard must precede raw access: {guard}"
    check_guard_structure(early)
    for name, src in (("main", main), ("support", support)):
        assert not RAW_API_RE.search(src), f"{name}: direct unsafe raw API"
    assert "early.live_probe()" in main
    assert "guest_memory_probe" not in main
    pat = re.compile(r"return\s+(?:reject\([^,]+,\s*)?(\d+)u8")
    combined_codes = {int(x) for x in pat.findall(early + "\n" + main)}
    assert EXPECTED_LEGACY_CODES <= combined_codes, \
        f"missing legacy live codes: {sorted(EXPECTED_LEGACY_CODES - combined_codes)}"
    assert combined_codes - EXPECTED_LEGACY_CODES <= {74}, \
        f"unexpected live codes: {sorted(combined_codes - EXPECTED_LEGACY_CODES)}"
    fail_pairs = set(re.findall(r"reject\(EarlyStatus\.(\w+), (\d+)u8\)", early))
    required_pairs = {
        ("PresentMapInvalid", "74"), ("HandoffInvalid", "20"),
        ("ReservationFailed", "26"), ("ReservationFailed", "33"),
        ("InfoUnmapped", "69"), ("NoMmap", "22"), ("MmapLimit", "23"),
        ("MmapUnmapped", "70"), ("MapMalformed", "25"), ("MapOverflow", "25"),
        ("NoFreeFrames", "27"), ("ReservationCoverage", "28"),
        ("ReservationCoverage", "29"), ("MapMalformed", "30"),
        ("ReservationCoverage", "31"), ("ReservationFailed", "32"),
        ("ReservationFailed", "34"), ("ReservationFailed", "61"),
        ("ReservationFailed", "62"), ("ReservationCoverage", "63"),
        ("ReservationCoverage", "64"), ("ModuleUnmapped", "37"),
        ("ModuleUnmapped", "72"), ("ReservationFailed", "38"),
        ("ReservationCoverage", "67"), ("ModuleRange", "40"),
        ("ModuleUnmapped", "73"), ("ReservationFailed", "41"),
        ("ReservationCoverage", "68"), ("ReservationCoverage", "43"),
        ("ReservationCoverage", "44"),
    }
    assert required_pairs <= fail_pairs, \
        f"live legacy status/code pairs drift: {sorted(required_pairs - fail_pairs)}"
    for call in [
        "reserve_cstring(map, mut alloc, mut bitmap, cmdline, 35u8)",
        "reserve_cstring(map, mut alloc, mut bitmap, bootloader, 36u8)",
        "reserve_cstring(map, mut alloc, mut bitmap, cmd, 42u8)",
    ]:
        assert call in early, f"live string legacy code missing: {call}"
    assert "sum_to(5u64)" in main and "mix(total - 2u64, 3u64)" in main
    starts = re.search(r"fixture_reserved_starts\(\) -> \[u64; 16\] \{(.*?)\}", support, re.S)
    ends = re.search(r"fixture_reserved_ends\(\) -> \[u64; 16\] \{(.*?)\}", support, re.S)
    assert starts and ends, "support reserved arrays missing"
    start_vals = [int(x, 0) for x in re.findall(r"0x[0-9a-fA-F]+(?=u64)", starts.group(1))]
    end_vals = [int(x, 0) for x in re.findall(r"0x[0-9a-fA-F]+(?=u64)", ends.group(1))]
    assert list(zip(start_vals[:6], end_vals[:6])) == FIXED_BOOT_RANGES
    assert "Dep { name: \"boot.kernel\", source: .Path { path: \"../../kernel\" }, allow_ffi: true }" in pkg
    assert "pub const FIXTURE_BITMAP_BASE: u64 = 0x2006000u64;" in support
    assert "pub const FIXTURE_BITMAP_BYTES: u64 = 0x2000u64;" in support
    assert "pub const FIXTURE_WINDOW_BASE: u64 = 0u64;" in support
    assert "pub const FIXTURE_WINDOW_FRAMES: u64 = 32768u64;" in support


def check_boot_emit(overlay, data):
    emit = (overlay / "emitter" / "main.blood").read_text()
    assert f"priv const FIXTURE_MAGIC: u32 = {data['fixture_magic']}u32;" in emit
    assert "priv const FIXTURE_VERSION: u32 = 1u32;" in emit
    assert "priv const FIXTURE_PAGE_BASE: u64 = 0x2100000u64;" in emit
    assert "priv const FIXTURE_PAGE_COUNT: u64 = 8u64;" in emit
    assert "priv const FIXTURE_MAX_RAW_BYTES: u64 = 0x10000u64;" in emit
    for needle in [
        "priv fn parse_fixture(raw: [u8], present: bool) -> FixtureBlob fails { EmitError }",
        "fixture blob magic mismatch",
        "fixture blob version mismatch",
        "fixture blob segment count out of range",
        "fixture blob present-range count out of range",
        "fixture blob descriptor table runs past the file",
        "fixture blob segment address/length invalid",
        "fixture blob segment data runs past the file",
        "fixture blob segments overlap",
        "fixture blob present range invalid",
        "fixture blob present ranges overlap",
        "fixture blob has trailing bytes",
        "fixture blob segment page outside declared present ranges",
        "fixture blob exceeds fixed raw size cap",
        "fixture blob segment overlaps fixed boot or payload ranges",
        "if fixture_ranges.len() > 0u64 {",
        "pt.put_u64_le(3u64 * PAGE_SIZE + idx * 8u64, 0u64);",
        "--early-fixture",
        "boot_emit: expected --early-fixture BLOB",
        "fixture_path == input_path || fixture_path == output_path",
    ]:
        assert needle in emit, f"boot_emit missing fixture contract: {needle}"
    assert emit.count("let covered: bool = false") >= 2
    assert emit.count("if !covered {") >= 2
    assert "for k in 0..fixture_ranges.len() {" in emit
    assert "if vaddr >= r.start && vaddr < r.end {" in emit
    assert "let fixture: FixtureBlob = parse_fixture(raw_fixture.view_of(), fixture_path != \"\")?;" in emit
    assert "page_tables(parsed.segs, reserved_pte, fixture.ranges.clone())?;" in emit


def check_boot_test(overlay, data):
    path = overlay / "scripts" / "gated_acceptance.sh"
    assert path.is_file(), f"missing {path}"
    text = path.read_text()
    for needle in [
        "early_guest_fixture_tests.py",
        "oracle.py",
        "early_guest/manifest.tsv",
        "check_early_guest_image.py",
        "--early-fixture",
        "tests/early_map",
        "\"$build_target\"",
        "for mem in 64M 96M; do",
        "boot/map-guest-v1/tests/early_map",
        "for mem in 64M 96M 128M; do",
        "positive memory-handoff QEMU boot",
        "boot/expected-sha256sums.v3",
        "321f39c9804e4aa9f41e1f9ce32a5cfac2c793468242b38b2f8d936f58355790",
        "boot/expected-sha256sums",
        "101e3b3b046b09c5eaaf6e1911b891bf732d42b42c9c14657efba507c57844f6",
        "qemu_status.py",
        "qemu_status_regression.py",
        "$OVERLAY/scripts/qemu_status.py",
        "$OVERLAY/scripts/qemu_status_regression.py",
    ]:
        assert needle in text, f"map-guest-v1 runner missing integration token: {needle}"
    # Additive opt-in runner must not write tracked v3/v2 pins or outputs. Read-only pin
    # verification (cd + sha256sum -c / cmp -s) is allowed and required.
    for forbidden in (
        'OUT="$ROOT/boot/out/v3"',
        'EXPECTED_HASHES="$ROOT/boot/expected-sha256sums.v3"',
        'OUT="$ROOT/boot/out"',
        'EXPECTED_HASHES="$ROOT/boot/expected-sha256sums"',
        '> "$ROOT/boot/out/v3',
        '> "$ROOT/boot/out/',
        '> "$ROOT/boot/expected-sha256sums',
        'cp "$S/boot-image.elf" "$ROOT/boot/out',
        'mv "$S/boot-image.elf" "$ROOT/boot/out',
        '> "$ROOT/boot/out/map-guest-v1',
        'mv "$S/boot-image.elf" "$ROOT/boot/out/map-guest-v1',
    ):
        assert forbidden not in text, f"runner would write preserved/versioned path: {forbidden}"


def resolve_overlay_root(root):
    root = Path(root).resolve()
    if (root / "boot" / "map-guest-v1" / "kernel" / "early.blood").is_file():
        return root / "boot" / "map-guest-v1"
    if (root / "kernel" / "early.blood").is_file() and (root / "tests" / "early_map").is_dir():
        return root
    raise AssertionError(f"cannot resolve map-guest-v1 overlay from {root}")


def run_checks(fixtures, root):
    fixtures = Path(fixtures).resolve()
    overlay = resolve_overlay_root(root)
    data = json.loads((fixtures / "early_map_cases.json").read_text())
    check_oracles(data)
    check_manifest(fixtures, data)
    check_generated_files(overlay, fixtures, data)
    gen = load_generator(overlay)
    _, _, blobs, _, _ = gen.expected_artifacts(data)
    for case in data["cases"]:
        cid = case["id"]
        raw = (fixtures / "early_guest" / f"{cid}.bin").read_bytes()
        assert raw == blobs[cid], f"{cid}: file blob differs from generator"
        check_blob(case, blobs[cid])
    check_early_sources(overlay, data)
    check_boot_emit(overlay, data)
    check_boot_test(overlay, data)
    return data


def main():
    overlay = Path(__file__).resolve().parents[2]
    if len(sys.argv) > 2:
        overlay = resolve_overlay_root(Path(sys.argv[2]))
    fixtures = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else overlay / "hardening-fixtures"
    try:
        data = run_checks(fixtures, overlay)
    except (AssertionError, FileNotFoundError, KeyError, ValueError) as err:
        print(f"early_guest_fixture_tests_FAIL: {err}", file=sys.stderr)
        return 1
    qemu = [c for c in data["cases"] if c.get("qemu_fixture", True) is not False]
    print("early_guest_fixture_tests_ok: "
          f"{len(data['cases'])} generated cases, {len(qemu)} QEMU fixtures "
          "(valid_minimal exit 97; 15 rejection classes 161..191 except unreachable 181)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
