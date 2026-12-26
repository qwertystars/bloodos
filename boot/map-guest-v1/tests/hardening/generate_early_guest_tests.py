#!/usr/bin/env python3
"""Generate fixed early-map guest case sources, fixture blobs and QEMU manifest.

Inputs are only this overlay's `hardening-fixtures/early_map_cases.json` and fixed
arithmetic layouts. Outputs (version-separated `map-guest-v1` tree):
  - `tests/early_map/case_<id>.blood` (21 freestanding Blood program entrypoints)
  - `hardening-fixtures/early_guest/<id>.bin` (fixed fixture blob for the emitter)
  - `hardening-fixtures/early_guest/manifest.tsv` (QEMU-compatible cases only:
    `case_id<TAB>expected_exit<TAB>build_target<TAB>blob_path`)

`info_above_window_but_mapped` is marked `qemu_fixture: false` in the JSON contract: its
info block sits at 0x30000000 (768 MiB), beyond the bounded `-m 64M/96M/128M` QEMU RAM
limit. It stays in the offline reference harness but is excluded from the guest manifest.

Fixture blob layout (little-endian, no host paths):
  +0x00 u32 magic 0x42484447 (from early_map_cases.json)
  +0x04 u32 version = 1
  +0x08 u32 segment_count
  +0x0c u32 present_range_count
  +0x10 segment descriptors: segment_count * (u64 addr, u64 length)
  followed by present ranges: present_range_count * (u64 start, u64 end)
  followed by page-aligned segment bytes concatenated in descriptor order.
"""
import json
import struct
import sys
from pathlib import Path

BOOT = Path(__file__).resolve().parents[2]
FIXTURES = BOOT / "hardening-fixtures"
GUEST_DIR = BOOT / "tests" / "early_map"
BLOB_DIR = FIXTURES / "early_guest"
PAGE = 4096
BLOB_VERSION = 1
MAX_FIXTURE_PAGE = 0x30000000  # info_above_window_but_mapped is offline-only (>128 MiB RAM)
FIXTURE_BITMAP_BASE = 0x2006000
FIXTURE_BITMAP_BYTES = 0x2000
FIXTURE_WINDOW_BASE = 0x0
FIXTURE_WINDOW_FRAMES = 32768
FIXTURE_RESERVED_COUNT = 6
FIXTURE_RESERVED = [
    (0x100000, 0x103000),
    (0x1000000, 0x1007000),
    (0x2000000, 0x2005000),
    (0x2005000, 0x2006000),
    (0x2006000, 0x2008000),
    (0x200f000, 0x2014000),
]
CASE_STATUS = {
    "valid_minimal": "SUCCESS",
    "missing_mmap_flag": "EARLY_NO_MMAP",
    "info_crosses_absent": "EARLY_INFO_UNMAPPED",
    "mmap_crosses_absent": "EARLY_MMAP_UNMAPPED",
    "mmap_limit_end": "EARLY_MMAP_LIMIT",
    "mmap_malformed_entry": "EARLY_MAP_MALFORMED",
    "mmap_range_overflow": "EARLY_MAP_OVERFLOW",
    "zero_free_frames": "EARLY_NO_FREE_FRAMES",
    "cstring_cross_page": "SUCCESS",
    "cstring_no_nul_unmapped": "EARLY_STRING_UNMAPPED",
    "modules_cross_page": "SUCCESS",
    "module_bad_range": "EARLY_MODULE_RANGE",
    "non_type1_hole": "SUCCESS",
    "partial_edges": "SUCCESS",
    "info_above_window_but_mapped": "SUCCESS",
    "present_map_overlap": "EARLY_PRESENT_MAP_INVALID",
    "handoff_bitmap_mismatch": "EARLY_HANDOFF_INVALID",
    "reservation_count_invalid": "EARLY_RESERVATION_FAILED",
    "reservation_coverage_missing": "EARLY_RESERVATION_COVERAGE",
    "cstring_no_nul_present": "EARLY_STRING_TOO_LONG",
    "module_image_unmapped": "EARLY_MODULE_UNMAPPED",
}
QEMU_FIXTURE_RAM_BYTES = 64 * 1024 * 1024
MANIFEST_NAME = "manifest.tsv"


def u(x):
    return int(x, 0) if isinstance(x, str) else int(x)


def hx(v):
    return f"0x{v:x}u64"


def load_cases():
    return json.loads((FIXTURES / "early_map_cases.json").read_text())


def build_bytes(case):
    """Fixed deterministic metadata bytes matching early_map_fixture_tests.build_bytes."""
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
    write(u(case["mmap"]["addr"]), map_buf)

    for s in case.get("strings", []):
        write(u(s["addr"]), bytes.fromhex(s["bytes_hex"]))
    for e in case.get("module_entries", []):
        if e.get("cmd_bytes_hex"):
            write(u(e["cmd"]), bytes.fromhex(e["cmd_bytes_hex"]))
    if case.get("module_entries"):
        mods_addr = u(info["mods_addr"])
        count = info["mods_count"]
        assert count == len(case["module_entries"])
        for i, e in enumerate(case["module_entries"]):
            write(mods_addr + i * 16, struct.pack(
                "<IIII", u(e["start"]), u(e["end"]), u(e["cmd"]), 0))
    return mem


def present_pages(case):
    pages = set()
    for a, b in case["present_ranges"]:
        a, b = u(a), u(b)
        assert a < b and a % PAGE == 0 and b % PAGE == 0 and b <= 0x40000000
        for page in range(a, b, PAGE):
            pages.add(page)
    return pages


def fixture_layout(case):
    """Return (sorted_present_ranges, [(addr, bytes), ...]) for one case blob."""
    ranges = sorted((u(a), u(b)) for a, b in case["present_ranges"])
    before = 0
    for a, b in ranges:
        assert before <= a
        before = b
    mem = build_bytes(case)
    pages = present_pages(case)
    used_pages = sorted({
        (addr // PAGE) * PAGE
        for addr in mem
        if (addr // PAGE) * PAGE in pages and (addr // PAGE) * PAGE <= MAX_FIXTURE_PAGE
    })
    segments = []
    i = 0
    while i < len(used_pages):
        start = used_pages[i]
        count = 1
        while i + count < len(used_pages) and used_pages[i + count] == start + count * PAGE:
            count += 1
        data = bytearray()
        for page in used_pages[i:i + count]:
            for addr in range(page, page + PAGE):
                data.append(mem.get(addr, 0))
        segments.append((start, bytes(data)))
        i += count
    return ranges, segments


def encode_blob(case):
    ranges, segments = fixture_layout(case)
    out = bytearray()
    out += struct.pack("<IIII", 0x42484447, BLOB_VERSION, len(segments), len(ranges))
    for addr, data in segments:
        out += struct.pack("<QQ", addr, len(data))
    for a, b in ranges:
        out += struct.pack("<QQ", a, b)
    for _, data in segments:
        out += data
    return bytes(out)


def labels_to_ranges(labels):
    out = []
    for label in labels:
        a, b = label.split("..", 1)
        out.append((u(a), u(b)))
    return out


def qemu_fixture(case):
    return case.get("qemu_fixture", True) is not False


def qemu_addressed_limit(case):
    """Largest fixed byte address the validator can read for this case (not merely declare present)."""
    info = case["info"]
    limit = u(info["addr"]) + 116
    flags = u(info["flags"])
    mmap_len = u(case["mmap"]["length"])
    mmap_addr = u(case["mmap"]["addr"])
    if flags & 0x40 and mmap_addr < 0x40000000 and mmap_len <= 0x40000000 - mmap_addr:
        limit = max(limit, mmap_addr + mmap_len)
    for key in ("cmdline", "bootloader"):
        if flags & (0x04 if key == "cmdline" else 0x200):
            addr = u(info[key])
            if 0 < addr < 0x40000000:
                limit = max(limit, addr + min(4096, 0x40000000 - addr))
    if flags & 0x08:
        count = info["mods_count"]
        mods_addr = u(info["mods_addr"])
        if count > 0 and mods_addr < 0x40000000 and count * 16 <= 0x40000000 - mods_addr:
            limit = max(limit, mods_addr + count * 16)
            for entry in case.get("module_entries", []):
                start, end = u(entry["start"]), u(entry["end"])
                if start < end <= 0x40000000:
                    limit = max(limit, end)
                cmd = u(entry["cmd"])
                if 0 < cmd < 0x40000000:
                    limit = max(limit, cmd + min(4096, 0x40000000 - cmd))
    for a, b in case.get("synthetic_map", []):
        limit = max(limit, u(b))
    _, segments = fixture_layout(case)
    for addr, data in segments:
        limit = max(limit, addr + len(data))
    return limit


def manifest_row(case, data):
    exp = case["expected"]
    values = data["values"]
    value = values[exp["id"]]["value"]
    assert values[exp["id"]]["exit"] == exp["exit"] == ((value << 1) | 1) & 0xff
    cid = case["id"]
    return (
        cid,
        exp["exit"],
        f"boot.tests.early_map.{cid}.main",
        f"boot/map-guest-v1/hardening-fixtures/early_guest/{cid}.bin",
    )


def render_case(case, data):
    cid = case["id"]
    exp = case["expected"]
    values = data["values"]
    value = values[exp["id"]]["value"]
    assert values[exp["id"]]["exit"] == exp["exit"] == ((value << 1) | 1) & 0xff
    # Blob/emitter presence always comes from the valid `present_ranges`; a negative
    # fixture may supply an invalid `synthetic_map` for the guest validator to reject.
    ranges = [(u(a), u(b)) for a, b in case.get("synthetic_map", case["present_ranges"])]
    assert 1 <= len(ranges) <= 16
    starts = [a for a, _ in ranges] + [0] * (16 - len(ranges))
    ends = [b for _, b in ranges] + [0] * (16 - len(ranges))
    window_frames = u(case.get("fixture_window_frames", FIXTURE_WINDOW_FRAMES))
    reserved_count = u(case.get("fixture_reserved_count", FIXTURE_RESERVED_COUNT))
    if qemu_fixture(case):
        assert qemu_addressed_limit(case) <= QEMU_FIXTURE_RAM_BYTES, cid
        doc = (
            f"/// Fixed synthetic early-map guest control `{cid}`; expected marker "
            f"0x{value & 0xff:02x} (QEMU exit {exp['exit']})."
        )
    else:
        assert qemu_addressed_limit(case) > QEMU_FIXTURE_RAM_BYTES, cid
        doc = (
            f"/// Offline-only synthetic early-map control `{cid}`; expected marker "
            f"0x{value & 0xff:02x}. Not in the QEMU guest manifest: fixed info address "
            "exceeds the bounded 64 MiB/96 MiB QEMU RAM fixture limit."
        )
    lines = [
        "// Generated by boot/map-guest-v1/tests/hardening/generate_early_guest_tests.py from",
        "// boot/map-guest-v1/hardening-fixtures/early_map_cases.json. Do not edit by hand.",
        f"namespace boot.tests.early_map.{cid};",
        "",
        doc,
        "pub fn main() -> u8 {",
        "    provide { std.Unsafe } {",
        "        let map = early.PresentMap.synthetic(",
        f"            {len(ranges)}u64,",
        "            [" + ", ".join(hx(x) for x in starts) + "],",
        "            [" + ", ".join(hx(x) for x in ends) + "],",
        "        )",
        "        let alloc = memory.Allocator.empty()",
        "        let storage = memory.BitmapStorage {",
        f"            base: {hx(FIXTURE_BITMAP_BASE)}, bytes: {hx(FIXTURE_BITMAP_BYTES)},",
        "        }",
        "        let outcome = early.fixture_validate(",
        f"            map, {hx(u(case['info']['addr']))}, mut alloc, storage,",
        f"            {hx(FIXTURE_WINDOW_BASE)}, {window_frames}u64,",
        f"            {reserved_count}u64,",
        "            boot.tests.early_map.support.fixture_reserved_starts(), boot.tests.early_map.support.fixture_reserved_ends(),",
        "        )",
        "        let got_marker: u8 = early.fixture_marker(outcome.status)",
        f"        let expected_marker: u8 = 0x{value & 0xff:02x}u8",
        "        if got_marker != expected_marker {",
        "            return early.FIXTURE_STATUS_MISMATCH",
        "        }",
    ]
    if exp["accept"]:
        assert value == 0x30
        for lo, hi in labels_to_ranges(exp.get("reserved_pages", [])):
            lines += [
                f"        if !early.fixture_range_unavailable(alloc, storage, {hx(lo)}, {hx(hi)}) {{",
                "            return early.FIXTURE_POSTCHECK_FAILED",
                "        }",
            ]
        if "expected_unavailable_range" in exp:
            lo, hi = (u(v) for v in exp["expected_unavailable_range"])
            lines += [
                f"        if !early.fixture_range_unavailable(alloc, storage, {hx(lo)}, {hx(hi)}) {{",
                "            return early.FIXTURE_POSTCHECK_FAILED",
                "        }",
            ]
        if "expected_free_frame" in exp:
            lines += [
                f"        if !boot.tests.early_map.support.fixture_frame_is_free(alloc, storage, {hx(u(exp['expected_free_frame']))}) {{",
                "            return early.FIXTURE_POSTCHECK_FAILED",
                "        }",
            ]
        for key in ("expected_gap_frame", "expected_hole_frame"):
            if key in exp:
                lines += [
                    f"        if !boot.tests.early_map.support.fixture_frame_is_unavailable(alloc, storage, {hx(u(exp[key]))}) {{",
                    "            return early.FIXTURE_POSTCHECK_FAILED",
                    "        }",
                ]
        for addr, state in exp.get("frame_states", {}).items():
            helper = {
                "unavailable": "fixture_frame_is_unavailable",
                "free": "fixture_frame_is_free",
            }[state]
            lines += [
                f"        if !boot.tests.early_map.support.{helper}(alloc, storage, {hx(u(addr))}) {{",
                "            return early.FIXTURE_POSTCHECK_FAILED",
                "        }",
            ]
        for lo, hi in labels_to_ranges(exp.get("outside_window_pages", [])):
            lines += [
                f"        if !boot.tests.early_map.support.fixture_present(map, {hx(lo)}, {hx(hi - lo)}) {{",
                "            return early.FIXTURE_POSTCHECK_FAILED",
                "        }",
            ]
    lines += [
        "        got_marker",
        "    }",
        "}",
        "",
    ]
    return "\n".join(lines)


def expected_artifacts(data=None):
    if data is None:
        data = load_cases()
    assert len(data["cases"]) == 21
    sources = {}
    blobs = {}
    manifest_rows = []
    for case in data["cases"]:
        cid = case["id"]
        assert CASE_STATUS[cid] == case["expected"]["id"]
        sources[cid] = render_case(case, data)
        blobs[cid] = encode_blob(case)
        if qemu_fixture(case):
            manifest_rows.append(manifest_row(case, data))
    assert len(manifest_rows) == 20, len(manifest_rows)
    assert "valid_minimal" in {row[0] for row in manifest_rows}
    manifest = "".join("\t".join(str(v) for v in row) + "\n" for row in manifest_rows)
    return data, sources, blobs, manifest_rows, manifest


def generate(write=True):
    data, sources, blobs, _, manifest = expected_artifacts()
    if write:
        GUEST_DIR.mkdir(parents=True, exist_ok=True)
        BLOB_DIR.mkdir(parents=True, exist_ok=True)
        for cid in sources:
            (GUEST_DIR / f"case_{cid}.blood").write_text(sources[cid])
            (BLOB_DIR / f"{cid}.bin").write_bytes(blobs[cid])
        (BLOB_DIR / MANIFEST_NAME).write_text(manifest)
    return sources


def check_artifacts():
    data, sources, blobs, rows, manifest = expected_artifacts()
    errors = []
    for cid in sources:
        path = GUEST_DIR / f"case_{cid}.blood"
        if not path.is_file() or path.read_text() != sources[cid]:
            errors.append(f"source mismatch: {path}")
        bpath = BLOB_DIR / f"{cid}.bin"
        if not bpath.is_file() or bpath.read_bytes() != blobs[cid]:
            errors.append(f"blob mismatch: {bpath}")
    mpath = BLOB_DIR / MANIFEST_NAME
    if not mpath.is_file() or mpath.read_text() != manifest:
        errors.append(f"manifest mismatch: {mpath}")
    expected_case_names = {f"case_{cid}.blood" for cid in sources}
    extra_cases = sorted(p.name for p in GUEST_DIR.glob("case_*.blood") if p.name not in expected_case_names)
    expected_blob_names = {f"{cid}.bin" for cid in blobs} | {MANIFEST_NAME}
    extra_blobs = sorted(p.name for p in BLOB_DIR.iterdir() if p.name not in expected_blob_names)
    if extra_cases:
        errors.append(f"stale source files: {extra_cases}")
    if extra_blobs:
        errors.append(f"stale blob files: {extra_blobs}")
    if errors:
        for err in errors:
            print(err, file=sys.stderr)
        return 1
    print(f"early_guest_artifacts_ok: {len(sources)} sources, {len(blobs)} blobs, {len(rows)} QEMU fixtures")
    return 0


def main():
    if len(sys.argv) > 2 or (len(sys.argv) == 2 and sys.argv[1] not in ("--check", "--write")):
        print("usage: generate_early_guest_tests.py [--check|--write]", file=sys.stderr)
        return 2
    if len(sys.argv) == 2 and sys.argv[1] == "--check":
        return check_artifacts()
    files = generate(write=True)
    print(f"generated_early_guest_tests: {len(files)} cases, {len(list(BLOB_DIR.glob('*.bin')))} blobs")
    return 0


if __name__ == "__main__":
    sys.exit(main())
