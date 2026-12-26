#!/usr/bin/env python3
"""Independent check of memory-lane guest handoff assumptions.

Parses:
  - components/memory/evidence/qemu-multiboot-map.txt (raw GDB transcript)
  - boot/out/boot-image.elf (direct ELF32 parse + SHA-256)
  - toolchain/boot_emit/main.blood (planned stack/page-table constants)

It reconstructs the observed multiboot info/map from raw bytes, derives the
pages occupied by the current boot image/metadata, and checks the documented
128 MiB bitmap workspace and current guest stack capacity. Read-only; no QEMU
run (the preserved transcript/artifact is reused per orchestration section 0).
"""

import hashlib
import re
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
TRANSCRIPT = ROOT / "components/memory/evidence/qemu-multiboot-map.txt"
IMAGE = ROOT / "boot/out/boot-image.elf"
EMITTER = ROOT / "toolchain/boot_emit/main.blood"
PAGE = 4096
WINDOW_BASE = 0
WINDOW_FRAMES = 32768  # 128 MiB
WINDOW_END = WINDOW_BASE + WINDOW_FRAMES * PAGE


def parse_transcript(text):
    m = re.search(r"EAX=(0x[0-9a-f]+)\s+EBX=(0x[0-9a-f]+)", text)
    if not m:
        raise SystemExit("missing EAX/EBX line")
    regs = {"EAX": int(m.group(1), 16), "EBX": int(m.group(2), 16)}
    image_line = re.search(r"^image: .* sha256=([0-9a-f]{64})$", text, re.M)
    if not image_line:
        raise SystemExit("missing image sha256 line")
    image_sha = image_line.group(1)

    def parse_dump(label, stop_label):
        start = text.index(label)
        end = text.index(stop_label, start)
        mem = {}
        for line in text[start:end].splitlines():
            lm = re.match(r"^(0x[0-9a-f]+):\s*(.*)$", line.strip())
            if not lm:
                continue
            addr = int(lm.group(1), 16)
            body = lm.group(2)
            if '"' in body:
                continue
            vals = re.findall(r"0x([0-9a-fA-F]{8})", body)
            for i, v in enumerate(vals):
                word = int(v, 16)
                base = addr + i * 4
                for j in range(4):
                    mem[base + j] = (word >> (8 * j)) & 0xFF
        return mem

    info_mem = parse_dump("multiboot_info @", "mmap table @")
    mmap_mem = parse_dump("mmap table @", "cmdline @")
    # helper to read little-endian fields from byte maps
    def dump_at(mem, addr, n):
        return bytes(mem[addr + i] for i in range(n))

    info_addr = regs["EBX"]
    # Locate the `multiboot_info @ 0x...` label and ensure EBX matches.
    mi = re.search(r"multiboot_info @ 0x([0-9a-fA-F]+)", text)
    if not mi or int(mi.group(1), 16) != info_addr:
        raise SystemExit("EBX does not match multiboot_info label")
    info = dump_at(info_mem, info_addr, 88)
    fields = {}
    fields["flags"] = struct.unpack_from("<I", info, 0)[0]
    fields["mem_lower_kib"] = struct.unpack_from("<I", info, 4)[0]
    fields["mem_upper_kib"] = struct.unpack_from("<I", info, 8)[0]
    fields["boot_device"] = struct.unpack_from("<I", info, 12)[0]
    fields["cmdline"] = struct.unpack_from("<I", info, 16)[0]
    fields["mods_count"] = struct.unpack_from("<I", info, 20)[0]
    fields["mods_addr"] = struct.unpack_from("<I", info, 24)[0]
    fields["mmap_length"] = struct.unpack_from("<I", info, 44)[0]
    fields["mmap_addr"] = struct.unpack_from("<I", info, 48)[0]
    fields["drives_length"] = struct.unpack_from("<I", info, 52)[0]
    fields["boot_loader_name"] = struct.unpack_from("<I", info, 64)[0]

    raw = dump_at(mmap_mem, fields["mmap_addr"], fields["mmap_length"])
    entries = []
    off = 0
    while off < len(raw):
        if len(raw) - off < 4:
            raise SystemExit("truncated entry size")
        size = struct.unpack_from("<I", raw, off)[0]
        total = 4 + size
        if size < 20 or total > len(raw) - off:
            raise SystemExit(f"malformed mmap entry at {off}")
        base, length = struct.unpack_from("<QQ", raw, off + 4)
        kind = struct.unpack_from("<I", raw, off + 20)[0]
        entries.append((base, length, kind))
        off += total
    if off != len(raw):
        raise SystemExit("mmap not exactly consumed")

    strings = {}
    for label, key in (
        ("cmdline @", "cmdline_text"),
        ("boot_loader_name @", "boot_loader_name_text"),
    ):
        start = text.index(label)
        line = text[start:].splitlines()[1] if False else ""
        seg = text[start:]
        sm = re.search(r'0x[0-9a-f]+:\s*"(.*)"', seg)
        if not sm:
            raise SystemExit(f"missing string for {label}")
        strings[key] = sm.group(1)
    return {
        "regs": regs,
        "image_sha": image_sha,
        "fields": fields,
        "entries": entries,
        "strings": strings,
        "raw_map_len": len(raw),
    }


def parse_elf32(image_path):
    data = image_path.read_bytes()
    if data[:4] != b"\x7fELF" or data[4] != 1 or data[5] != 1:
        raise SystemExit("boot image is not ELF32 little-endian")
    e_type, e_machine, e_version, e_entry, e_phoff = struct.unpack_from(
        "<HHII I", data, 16
    )
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 42)
    loads = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags = struct.unpack_from(
            "<IIIIIII", data, off
        )
        if p_type == 1:
            loads.append(
                {
                    "offset": p_offset,
                    "vaddr": p_vaddr,
                    "paddr": p_paddr,
                    "filesz": p_filesz,
                    "memsz": p_memsz,
                    "flags": p_flags,
                }
            )
    # multiboot1 header at first image vaddr (0x100000)
    mb_off = None
    for seg in loads:
        if seg["vaddr"] <= 0x100000 < seg["vaddr"] + seg["memsz"]:
            mb_off = seg["offset"] + (0x100000 - seg["vaddr"])
    if mb_off is None:
        raise SystemExit("no segment covers 0x100000")
    magic, flags, checksum = struct.unpack_from("<III", data, mb_off)
    return {
        "data": data,
        "entry": e_entry,
        "machine": e_machine,
        "type": e_type,
        "loads": loads,
        "mb_magic": magic,
        "mb_flags": flags,
        "mb_checksum": checksum,
        "mb_sum": (magic + flags + checksum) & 0xFFFFFFFF,
    }


def pages_for(rows):
    pages = set()
    for lo, hi in rows:
        first = lo // PAGE
        last = (hi + PAGE - 1) // PAGE
        for p in range(first, last):
            pages.add(p * PAGE)
    return sorted(pages)


def main():
    text = TRANSCRIPT.read_text(encoding="utf-8")
    info = parse_transcript(text)
    elf = parse_elf32(IMAGE)
    actual_sha = hashlib.sha256(elf["data"]).hexdigest()
    f = info["fields"]
    print("observed multiboot header:")
    print(
        f"  EAX=0x{info['regs']['EAX']:08x} EBX=0x{info['regs']['EBX']:08x} "
        f"flags=0x{f['flags']:x} mem_lower={f['mem_lower_kib']}KiB mem_upper={f['mem_upper_kib']}KiB"
    )
    print(
        f"  mmap_addr=0x{f['mmap_addr']:x} mmap_length=0x{f['mmap_length']:x} "
        f"cmdline=0x{f['cmdline']:x} boot_loader_name=0x{f['boot_loader_name']:x} "
        f"mods_count={f['mods_count']} mods_addr=0x{f['mods_addr']:x}"
    )
    assert info["regs"]["EAX"] == 0x2BADB002, "multiboot magic mismatch"
    assert f["flags"] & 0x40, "mmap flag missing"
    assert f["mmap_length"] == len(info["entries"]) * 24
    low_avail = [e for e in info["entries"] if e[2] == 1 and e[0] == 0]
    high_avail = [e for e in info["entries"] if e[2] == 1 and e[0] == 0x100000]
    assert low_avail and high_avail
    print("observed memory map:")
    for base, length, kind in info["entries"]:
        print(f"  0x{base:012x} len=0x{length:x} end=0x{base+length:012x} type={kind}")
    print(
        f"  mem_lower check: type1 low length=0x{low_avail[0][1]:x} vs mem_lower*1024=0x{f['mem_lower_kib']*1024:x}"
    )
    print(
        f"  mem_upper check: type1 high length=0x{high_avail[0][1]:x} vs mem_upper*1024=0x{f['mem_upper_kib']*1024:x}"
    )
    print(
        f"  cmdline={info['strings']['cmdline_text']!r} boot_loader_name={info['strings']['boot_loader_name_text']!r}"
    )

    print("boot image check:")
    print(
        f"  sha256={actual_sha} (transcript={info['image_sha']}) "
        f"type={elf['type']} machine={elf['machine']} entry=0x{elf['entry']:x}"
    )
    print(
        f"  multiboot magic=0x{elf['mb_magic']:08x} flags=0x{elf['mb_flags']:x} checksum_sum=0x{elf['mb_sum']:x}"
    )
    assert actual_sha == info["image_sha"], "boot image hash differs from transcript"
    assert elf["type"] == 2 and elf["machine"] == 3
    assert elf["mb_magic"] == 0x1BADB002 and elf["mb_sum"] == 0
    for seg in elf["loads"]:
        print(
            f"  PT_LOAD vaddr=0x{seg['vaddr']:x} memsz=0x{seg['memsz']:x} "
            f"flags=0x{seg['flags']:x} pages=[0x{seg['vaddr'] // PAGE * PAGE:x}, 0x{(seg['vaddr'] + seg['memsz'] + PAGE - 1) // PAGE * PAGE:x})"
        )

    load_pages = []
    for seg in elf["loads"]:
        load_pages.append((seg["vaddr"], seg["vaddr"] + seg["memsz"]))
    load_page_set = set(pages_for(load_pages))

    # Pages that must be reserved in the current observed configuration:
    # low 1 MiB policy + boot image pages + metadata pages (info/map/cmdline/name).
    required = set(range(0, 0x100000, PAGE))  # low 1 MiB policy
    required |= load_page_set
    info_pages = {f["mmap_addr"] // PAGE * PAGE} | {f["cmdline"] // PAGE * PAGE}
    info_pages |= {f["boot_loader_name"] // PAGE * PAGE}
    # multiboot_info struct itself page
    info_pages.add(info["regs"]["EBX"] // PAGE * PAGE)
    required |= info_pages
    print("required reserved pages (observed fixture, coalesced ranges):")
    sorted_req = sorted(required)
    ranges = []
    for p in sorted_req:
        if ranges and ranges[-1][1] + PAGE == p:
            ranges[-1] = (ranges[-1][0], p)
        else:
            ranges.append((p, p))
    for lo, hi in ranges:
        print(f"  [0x{lo:08x}, 0x{hi + PAGE:08x})")

    # Compare against the fixture reservation table in components/memory/tests/README
    # by computing the documented six ranges used in memory_tests.blood.
    fixture_ranges = [
        (0x0, 0x100000),
        (0x100000, 0x101000),
        (0x400000, 0x402000),
        (0x1000000, 0x1004000),
        (0x1004000, 0x1005000),
        (0x1800000, 0x1801000),
    ]
    fixture_pages = set()
    for lo, hi in fixture_ranges:
        fixture_pages |= set(range(lo, hi, PAGE))
    missing = sorted(required - fixture_pages - {0x1800000})
    extra = sorted(fixture_pages - required)
    print(f"fixture ranges page coverage: missing={[hex(p) for p in missing]} extra_bitmap={[hex(p) for p in extra]}")

    # Check bitmap workspace requirement for the documented 128 MiB window.
    bitmap_words = WINDOW_FRAMES // 32 + (1 if WINDOW_FRAMES % 32 else 0)
    bitmap_bytes = bitmap_words * 8
    bitmap_pages = (bitmap_bytes + PAGE - 1) // PAGE
    print("bitmap workspace check (documented 128 MiB window):")
    print(
        f"  frames={WINDOW_FRAMES} words={bitmap_words} bytes={bitmap_bytes} "
        f"pages_needed={bitmap_pages} fixture_reserved_pages=1 fixture_bytes=4096"
    )
    if bitmap_bytes > 4096:
        print(
            f"  WARN: documented fixture reserves one 4 KiB page for bitmap storage, "
            f"but needs {bitmap_bytes} bytes ({bitmap_pages} pages); a single page holds only "
            f"{4096 // 8} u64 words = {4096 // 8 * 32} frames = {(4096 // 8 * 32 * PAGE) // (1024 * 1024)} MiB window."
        )
    # Check fixture bitmap address is inside observed available high RAM.
    hi_start = high_avail[0][0]
    hi_end = high_avail[0][0] + high_avail[0][1]
    print(
        f"  fixture bitmap page 0x1800000 inside type-1 high RAM "
        f"[0x{hi_start:x},0x{hi_end:x}): {hi_start <= 0x1800000 < hi_end}"
    )

    # Stack capacity from planned boot emitter constants + artifact immediate.
    src = EMITTER.read_text(encoding="utf-8")
    consts = {}
    for name in ("PT_VADDR", "PT_SIZE"):
        m = re.search(rf"priv const {name}: u64 = 0x([0-9a-fA-F]+)u64;", src)
        if not m:
            raise SystemExit(f"missing {name}")
        consts[name] = int(m.group(1), 16)
    stack_top = consts["PT_VADDR"] + consts["PT_SIZE"] - 16
    imm = b"\x48\xbc" + stack_top.to_bytes(8, "little")
    present = imm in elf["data"]
    stack_page_start = stack_top // PAGE * PAGE
    stack_bytes = stack_top - stack_page_start
    print("guest stack check (planned boot layout):")
    print(
        f"  PT_VADDR=0x{consts['PT_VADDR']:x} PT_SIZE=0x{consts['PT_SIZE']:x} "
        f"STACK_TOP=0x{stack_top:x} (mov rsp immediate present in image: {present})"
    )
    print(
        f"  stack page [0x{stack_page_start:x},0x{stack_page_start+PAGE:x}) "
        f"downward capacity={stack_bytes} bytes; next lower page 0x{stack_page_start-PAGE:x} "
        f"is inside page-table segment={consts['PT_VADDR'] <= stack_page_start - PAGE < consts['PT_VADDR'] + consts['PT_SIZE']}"
    )
    if bitmap_bytes > stack_bytes:
        print(
            f"  WARN: local [u64; 1024] bitmap ({bitmap_bytes} bytes) cannot fit in the "
            f"{stack_bytes}-byte guest stack page and would overwrite the page-table page."
        )

    # Also inspect the standalone toolchain probe if its disassembly log was produced.
    print("handoff summary:")
    print(f"  metadata strings share cmdline page: {(f['cmdline'] // PAGE) == (f['boot_loader_name'] // PAGE)}")
    print(
        f"  mods_addr=0x{f['mods_addr']:x} with mods_count={f['mods_count']} "
        f"(pointer shares cmdline page: {(f['mods_addr'] // PAGE) == (f['cmdline'] // PAGE)})"
    )
    print(
        f"  required fixture omission vs README table: bitmap needs {bitmap_pages} pages, not 1; "
        f"local-array handoff example exceeds guest stack by >= {bitmap_bytes - stack_bytes} bytes"
    )
    if missing:
        print(f"  WARN: fixture reservation ranges omit required pages {[hex(p) for p in missing]}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
