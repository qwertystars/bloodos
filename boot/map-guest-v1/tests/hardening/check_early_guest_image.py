#!/usr/bin/env python3
"""Static ELF32 check for an emitted early-map guest fixture image.

Usage: check_early_guest_image.py IMAGE.elf BLOB.bin

Verifies the emitter copied each fixed fixture blob segment into the multiboot ELF32
image at the declared address with RW+NX, that the fixture metadata page-table window
is present exactly for the declared synthetic present ranges and absent (masked) for
every other fixture metadata page, and that no PT_LOAD is writable+executable. No
compiler, build, QEMU, or live input is used.
"""
import struct
import sys
from pathlib import Path

PAGE = 4096
NX = 0x8000000000000000
RW_PRESENT_SUPER = 0x3
FIXTURE_PAGE_BASE = 0x2100000
FIXTURE_PAGE_COUNT = 8
STACK_TABLE_VADDR = 0x1003000
PT_VADDR = 0x1000000
PT_SIZE = 0x7000
BLOB_MAGIC = 0x42484447


def parse_blob(raw):
    assert len(raw) >= 16 and struct.unpack_from("<I", raw, 0)[0] == BLOB_MAGIC
    version, seg_count, range_count = struct.unpack_from("<III", raw, 4)
    assert version == 1 and 1 <= seg_count <= 8 and 1 <= range_count <= 16
    range_off = 16 + seg_count * 16
    cursor = range_off + range_count * 16
    assert cursor <= len(raw)
    segs = []
    for i in range(seg_count):
        addr, length = struct.unpack_from("<QQ", raw, 16 + i * 16)
        assert addr % PAGE == 0 and length > 0 and length % PAGE == 0
        assert cursor + length <= len(raw)
        segs.append((addr, length, raw[cursor:cursor + length]))
        cursor += length
    ranges = []
    for i in range(range_count):
        start, end = struct.unpack_from("<QQ", raw, range_off + i * 16)
        assert start < end and start % PAGE == 0 and end % PAGE == 0
        ranges.append((start, end))
    assert cursor == len(raw)
    return segs, ranges


def parse_elf32(image):
    assert image[:4] == b"\x7fELF" and image[4] == 1 and image[5] == 1 and image[6] == 1
    assert struct.unpack_from("<H", image, 16)[0] == 2
    assert struct.unpack_from("<H", image, 18)[0] == 3
    phoff = struct.unpack_from("<I", image, 28)[0]
    phent, phnum = struct.unpack_from("<HH", image, 42)
    assert phent == 32 and phnum > 0
    assert phoff + phnum * phent <= len(image)
    segs = []
    for i in range(phnum):
        at = phoff + i * phent
        p_type, p_off, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = \
            struct.unpack_from("<IIIIIIII", image, at)
        if p_type != 1:
            continue
        assert p_off % PAGE == 0 and p_filesz == p_memsz and p_vaddr == p_paddr, \
            "non-page-aligned or split ELF32 PT_LOAD"
        assert p_align == PAGE, "PT_LOAD alignment not 4 KiB"
        assert p_off + p_filesz <= len(image), "PT_LOAD past EOF"
        assert not ((p_flags & 2) and (p_flags & 1)), "writable+executable PT_LOAD"
        for old in segs:
            assert not (p_vaddr < old[1] + old[2] and old[1] < p_vaddr + p_filesz), \
                "overlapping ELF32 PT_LOAD segments"
        segs.append((p_off, p_vaddr, p_filesz, p_flags, image[p_off:p_off + p_filesz]))
    assert segs, "no PT_LOAD segments"
    return segs


def find_segment(segs, vaddr, size=None):
    hits = [s for s in segs if s[1] == vaddr and (size is None or s[2] == size)]
    assert len(hits) == 1, f"expected one PT_LOAD at 0x{vaddr:x}, got {len(hits)}"
    return hits[0]


def check_image(image, blob):
    fixture_segs, fixture_ranges = parse_blob(blob)
    segs = parse_elf32(image)
    boot = find_segment(segs, 0x100000, 0x3000)
    assert boot[3] == 5, "boot segment must be RX"
    multiboot = boot[4][0:12]
    magic, flags, checksum = struct.unpack_from("<III", multiboot, 0)
    assert magic == 0x1badb002 and flags == 2 and ((magic + flags + checksum) & 0xffffffff) == 0
    pt = find_segment(segs, PT_VADDR, PT_SIZE)
    assert pt[3] == 6, "page-table segment must be RW+NX"
    stack = find_segment(segs, 0x2001000)
    assert stack[3] == 6, "stack/handoff/bitmap segment must be RW+NX"
    exc = find_segment(segs, 0x2010000)
    assert exc[3] == 6, "exception stack segment must be RW+NX"

    # Fixture metadata pages: exact presence per synthetic ranges, absent pages masked.
    pt_table = pt[1] + (STACK_TABLE_VADDR - PT_VADDR)
    pt_file = pt[4]
    table_off = STACK_TABLE_VADDR - PT_VADDR
    for idx in (0, 15):
        pte = struct.unpack_from("<Q", pt_file, table_off + idx * 8)[0]
        assert pte == 0, f"guard PTE[{idx}] is present"
    for j in range(FIXTURE_PAGE_COUNT):
        page = FIXTURE_PAGE_BASE + j * PAGE
        idx = (page - 0x2000000) // PAGE
        pte = struct.unpack_from("<Q", pt_file, table_off + idx * 8)[0]
        present = any(lo <= page < hi for lo, hi in fixture_ranges)
        if present:
            want = page | RW_PRESENT_SUPER | NX
            assert pte == want, \
                f"fixture page 0x{page:x} PTE 0x{pte:x} != 0x{want:x}"
        else:
            assert pte == 0, f"fixture page 0x{page:x} not masked absent (PTE 0x{pte:x})"

    # Each fixture blob segment must be copied verbatim at its fixed address RW+NX.
    matched = set()
    for addr, length, data in fixture_segs:
        found = [s for s in segs if s[1] == addr and s[2] == length]
        assert len(found) == 1, \
            f"fixture segment 0x{addr:x}+0x{length:x} image copy count {len(found)}"
        seg = found[0]
        assert seg[3] == 6, f"fixture segment 0x{addr:x} flags {seg[3]} != RW+NX (6)"
        assert seg[4] == data, f"fixture segment 0x{addr:x} bytes differ from blob"
        matched.add(addr)
        for old in segs:
            if old is seg:
                continue
            assert not (addr < old[1] + old[2] and old[1] < addr + length), \
                f"fixture segment 0x{addr:x} overlaps another image segment"
    assert len(matched) == len(fixture_segs)
    return len(fixture_segs), len(fixture_ranges)


def main():
    if len(sys.argv) != 3:
        print("usage: check_early_guest_image.py IMAGE.elf BLOB.bin", file=sys.stderr)
        return 2
    try:
        image = Path(sys.argv[1]).read_bytes()
        blob = Path(sys.argv[2]).read_bytes()
        nseg, nrange = check_image(image, blob)
    except (AssertionError, OSError) as err:
        print(f"early_guest_image_check_FAIL: {err}", file=sys.stderr)
        return 1
    print(f"early_guest_image_check_ok: fixture_segments={nseg} present_ranges={nrange}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
