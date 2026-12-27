#!/usr/bin/env python3
"""Per-image ELF geometry and QEMU 10.2.1 multiboot placement derivation.

Read-only stdlib helper.  It derives elf_low/elf_high from each image's own
PT_LOAD program headers using QEMU's load_elf semantics (p_paddr, p_memsz,
including QEMU's zero-filled-overlap truncation), then models
hw/i386/multiboot.c:

  mb_buf_phys   = elf_low
  mb_kernel_size = elf_high - elf_low
  offset_mbinfo = align_up(mb_kernel_size, 4096)
  metadata_start = mb_buf_phys + offset_mbinfo
  cmdline_len = len(kernel_filename)+1 + len(kernel_cmdline)+1
  final mb_buf_size = align_up(offset_mbinfo + cmdline_len
                               + 16*mods_avail + 5, 4096)

The option ROM (`pc-bios/optionrom/multiboot.S` read_fw_blob_dma(FW_CFG_KERNEL))
copies the final FW_CFG_KERNEL_SIZE bytes to FW_CFG_KERNEL_ADDR, so the tail
write footprint is [metadata_start, mb_buf_phys + mb_buf_size).  The cmdline is
written at metadata_start + 16*mods_avail and the "qemu\\0" bootloader name
immediately follows it.  No v3 or VFS-guest assumption is baked in.
"""
from __future__ import annotations

import hashlib
import re
import struct
from pathlib import Path

PAGE = 0x1000
BOOTLOADER = b"qemu\x00"
BOOTLOADER_LEN = len(BOOTLOADER)
PT_LOAD = 1
NO_MODS = 0
KERNEL_CMDLINE_LEN = 0


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(Path(path).read_bytes())


def align_up(value: int, alignment: int = PAGE) -> int:
    return (value + alignment - 1) // alignment * alignment


def overlaps(a, b) -> bool:
    return a[0] < b[1] and b[0] < a[1]


def contains(outer, inner) -> bool:
    return outer[0] <= inner[0] and inner[1] <= outer[1]


def parse_elf32(data: bytes) -> dict:
    """Parse ELF32 LE program headers and return all fields (not only vaddr)."""
    if len(data) < 52 or data[:4] != b"\x7fELF":
        raise ValueError("not an ELF image")
    if data[4] != 1 or data[5] != 1:
        raise ValueError("image is not ELF32 little-endian")
    e_type, e_machine = struct.unpack_from("<HH", data, 16)
    e_entry, e_phoff = struct.unpack_from("<II", data, 24)
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 42)
    # QEMU load_elf reads e_phnum * sizeof(Elf32_Phdr) bytes ignoring e_phentsize;
    # reject any non-32 stride so derived geometry cannot diverge from the loader.
    if e_phentsize != 32 or e_phoff + e_phentsize * e_phnum > len(data):
        raise ValueError("malformed ELF32 program-header table")
    segs = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        (p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz,
         p_flags, p_align) = struct.unpack_from("<IIIIIIII", data, off)
        if p_type != PT_LOAD:
            continue
        if p_offset + p_filesz > len(data):
            raise ValueError(f"PT_LOAD {i} file range outside image")
        segs.append({
            "index": i,
            "offset": p_offset,
            "vaddr": p_vaddr,
            "paddr": p_paddr,
            "filesz": p_filesz,
            "memsz": p_memsz,
            "flags": p_flags,
            "align": p_align,
        })
    if not segs:
        raise ValueError("image has no PT_LOAD segment")
    return {
        "sha256": sha256_bytes(data),
        "bytes": len(data),
        "e_type": e_type,
        "e_machine": e_machine,
        "e_entry": e_entry,
        "phoff": e_phoff,
        "phentsize": e_phentsize,
        "phnum": e_phnum,
        "loads": segs,
    }


def effective_memsz(loads: list[dict]) -> list[int]:
    """QEMU load_elf zero-init overlap rule: truncate memsz to filesz if the
    zero-fill span of this segment overlaps another PT_LOAD's [paddr,paddr+memsz)."""
    out = []
    for i, s in enumerate(loads):
        mem = s["memsz"]
        if mem > s["filesz"]:
            zlo, zhi = s["paddr"] + s["filesz"], s["paddr"] + s["memsz"]
            for j, other in enumerate(loads):
                if i == j:
                    continue
                olo = other["paddr"]
                ohi = other["paddr"] + other["memsz"]
                if not (olo >= zhi or zlo >= ohi):
                    mem = s["filesz"]
                    break
        out.append(mem)
    return out


def derive_qemu(image: bytes | dict, kernel_filename_len: int | None = None,
                kernel_cmdline_len: int = KERNEL_CMDLINE_LEN,
                mods_avail: int = NO_MODS) -> dict:
    """Derive metadata placement and bounds for one ELF image.

    If kernel_filename_len is None, content bounds are symbolic and the
    returned page footprint is the normal-length-path page (filename lengths
    whose cmdline+bootloader extra fits one page, i.e. len <= 4089).
    If given, exact cmdline/content/page footprint for that filename length.
    """
    parsed = parse_elf32(image) if isinstance(image, (bytes, bytearray)) else image
    loads = parsed["loads"]
    mems = effective_memsz(loads)
    low = min(s["paddr"] for s in loads)
    high = max(s["paddr"] + m for s, m in zip(loads, mems))
    delta = high - low
    aligned_kernel = align_up(delta)
    metadata_start = low + aligned_kernel
    base = {
        "image_sha256": parsed["sha256"],
        "image_bytes": parsed["bytes"],
        "elf_low": low,
        "elf_high": high,
        "mb_buf_phys": low,
        "mb_kernel_size": delta,
        "align": PAGE,
        "offset_mbinfo": aligned_kernel,
        "metadata_start": metadata_start,
        "metadata_start_page_aligned": metadata_start % PAGE == 0,
        "bootloader_bytes": BOOTLOADER_LEN,
        "mods_avail": mods_avail,
        "kernel_cmdline_len": kernel_cmdline_len,
        "pt_loads": [
            {k: s[k] for k in ("index", "offset", "vaddr", "paddr",
                               "filesz", "memsz", "flags", "align")}
            | {"qemu_effective_memsz": m}
            for s, m in zip(loads, mems)
        ],
    }
    if kernel_filename_len is None:
        # Minimum tail footprint for any sane path length >= 1 whose extra
        # fits the first metadata page; callers must pass actual length when
        # the invocation path is known.
        base.update({
            "filename_len": None,
            "cmdline_len": None,
            "cmdline_start": metadata_start + 16 * mods_avail,
            "bootloader_start": None,
            "content_end": None,
            "metadata_tail_page": [metadata_start, metadata_start + PAGE],
            "tail_page_condition": "metadata filename+bootloader extra <= 4096",
            "write_footprint": None,
        })
        return base
    if kernel_filename_len < 0 or kernel_cmdline_len < 0 or mods_avail < 0:
        raise ValueError("negative QEMU length")
    cmdline_len = kernel_filename_len + 1 + kernel_cmdline_len + 1
    cmdline_start = metadata_start + 16 * mods_avail
    bootloader_start = cmdline_start + cmdline_len
    content_end = bootloader_start + BOOTLOADER_LEN
    mb_buf_size = align_up(aligned_kernel + cmdline_len
                           + 16 * mods_avail + BOOTLOADER_LEN)
    write_end = low + mb_buf_size
    base.update({
        "filename_len": kernel_filename_len,
        "cmdline_len": cmdline_len,
        "cmdline_start": cmdline_start,
        "bootloader_start": bootloader_start,
        "content_end": content_end,
        "mb_buf_size": mb_buf_size,
        "write_footprint": [low, write_end],
        "metadata_tail": [metadata_start, write_end],
        "metadata_tail_page": [metadata_start, write_end],
        "metadata_tail_pages": (write_end - metadata_start) // PAGE,
    })
    return base


def read_va(image: bytes, parsed: dict, va: int, size: int) -> bytes | None:
    for s in parsed["loads"]:
        if s["vaddr"] <= va < s["vaddr"] + s["filesz"]:
            off = s["offset"] + (va - s["vaddr"])
            if off + size <= len(image):
                return image[off:off + size]
    return None


def derive_handoff(image: bytes, parsed: dict | None = None) -> dict:
    """Read pinned v3/VFS handoff page at 0x02005000 (read-only)."""
    parsed = parsed or parse_elf32(image)
    ho = read_va(image, parsed, 0x02005000, 0x200)
    if ho is None:
        raise ValueError("handoff page [0x02005000,0x02005200) not mapped")
    version = struct.unpack_from("<I", ho, 4)[0]
    magic = struct.unpack_from("<I", ho, 16)[0]
    count = struct.unpack_from("<I", ho, 20)[0]
    ranges = [list(struct.unpack_from("<QQ", ho, 0x40 + 16 * i))
              for i in range(count)]
    bootstrap_pair = list(struct.unpack_from("<QQ", ho, 0x98))
    return {
        "version": version,
        "magic": magic,
        "count": count,
        "ranges": ranges,
        "range5": ranges[5] if len(ranges) > 5 else None,
        "range6": ranges[6] if len(ranges) > 6 else None,
        "qwords_at_0x2005098": bootstrap_pair,
        "slice_header": list(struct.unpack_from("<QQ", ho, 0x180)),
    }


def derive_pt_stack(image: bytes, parsed: dict | None = None) -> dict:
    """Read 4 KiB PT_STACK page table at 0x01003000 and absent/present pages."""
    parsed = parsed or parse_elf32(image)
    pt_bytes = read_va(image, parsed, 0x01003000, PAGE)
    if pt_bytes is None:
        raise ValueError("PT_STACK table at 0x01003000 missing")
    entries = struct.unpack("<512Q", pt_bytes)
    base = 0x02000000
    absent = [i for i, v in enumerate(entries) if v == 0]
    guards = [[base + i * PAGE, base + (i + 1) * PAGE] for i in absent]
    present_ranges = []
    for i, v in enumerate(entries):
        if v == 0:
            continue
        lo, hi = base + i * PAGE, base + (i + 1) * PAGE
        if present_ranges and present_ranges[-1][1] == lo:
            present_ranges[-1][1] = hi
        else:
            present_ranges.append([lo, hi])
    return {"base": base, "absent_indices": absent, "guards": guards,
            "present_ranges": present_ranges, "entries": entries}


def loader_source_envelope(text: str) -> dict:
    """Parse the Blood boot-emitter source to bound any valid emitted image.

    This never substitutes for per-artifact derivation: it only records what
    the current loader source guarantees and flags source geometry drift.
    """
    names = (
        "PAGE_SIZE", "BOOT_VADDR", "PT_VADDR", "STACK_LOW_VADDR",
        "STACK_PAGES", "BITMAP_PAGES", "EXC_GUARD_VADDR",
        "EXC_STACK_VADDR", "EXC_STACK_PAGES", "PAYLOAD_WINDOW_BASE",
        "PAYLOAD_WINDOW_END",
    )
    vals = {}
    for name in names:
        m = re.search(rf"priv const {name}: u64 = (0x[0-9a-fA-F]+|[0-9]+)u64;", text)
        if not m:
            raise ValueError(f"loader constant {name} missing")
        vals[name] = int(m.group(1), 0)
    page = vals["PAGE_SIZE"]
    handoff_vaddr = vals["STACK_LOW_VADDR"] + vals["STACK_PAGES"] * page
    bitmap_vaddr = handoff_vaddr + page
    stack_seg_bytes = (vals["STACK_PAGES"] + 1 + vals["BITMAP_PAGES"]) * page
    stack_seg_end = vals["STACK_LOW_VADDR"] + stack_seg_bytes
    exc_end = vals["EXC_STACK_VADDR"] + vals["EXC_STACK_PAGES"] * page
    payload_end = vals["PAYLOAD_WINDOW_END"]
    # Known static segments emitted by boot_emit for current source:
    # boot_blob at BOOT_VADDR (<= 0x?0 pages), 7 page-table pages at PT_VADDR,
    # stack segment, exception stack, then payload PT_LOADs capped to window.
    fixed_candidates = {
        "stack_segment_end": stack_seg_end,
        "exception_stack_end": exc_end,
        "payload_window_end": payload_end,
    }
    dominant = max(fixed_candidates, key=fixed_candidates.get)
    expected_low = min(vals["BOOT_VADDR"], vals["PT_VADDR"],
                       vals["STACK_LOW_VADDR"], vals["EXC_STACK_VADDR"],
                       vals["PAYLOAD_WINDOW_BASE"])
    # Fixed segment ordering invariants of current loader.
    layout_ok = (
        vals["PAGE_SIZE"] == 0x1000
        and vals["BOOT_VADDR"] == 0x00100000
        and vals["PT_VADDR"] == 0x01000000
        and vals["STACK_LOW_VADDR"] == 0x02001000
        and vals["STACK_PAGES"] == 4 and vals["BITMAP_PAGES"] == 2
        and handoff_vaddr == 0x02005000
        and bitmap_vaddr == 0x02006000
        and vals["EXC_GUARD_VADDR"] == 0x0200F000
        and vals["EXC_STACK_VADDR"] == 0x02010000
        and vals["PAYLOAD_WINDOW_BASE"] == 0x00400000
        and vals["PAYLOAD_WINDOW_END"] == 0x00600000
        and vals["EXC_STACK_PAGES"] == 4 and exc_end == 0x02014000
    )
    return {
        "constants": vals,
        "handoff_vaddr": handoff_vaddr,
        "bitmap_vaddr": bitmap_vaddr,
        "stack_segment_end": stack_seg_end,
        "exception_stack_end": exc_end,
        "payload_window_end": payload_end,
        "expected_elf_low_if_loader_unchanged": expected_low,
        "expected_elf_high_if_loader_unchanged": fixed_candidates[dominant],
        "high_dominator": dominant,
        "fixed_candidates": fixed_candidates,
        "known_v3_layout": layout_ok,
    }


def parse_guest_source_constants(text: str) -> dict:
    out = {}
    for name in ("WORKSPACE_BASE", "WORKSPACE_BYTES", "WORKSPACE_END",
                 "WORKSPACE_ALIGN", "WORKSPACE_HEADER", "CELL_BASE",
                 "METADATA_WINDOW_START", "METADATA_WINDOW_END",
                 "HEADER_BOOTSTRAP", "HEADER_SLICE_BASE",
                 "STACK_LOW", "STACK_TOP", "CANARY_END"):
        m = re.search(rf"priv const {name}: u64 = (0x[0-9a-fA-F]+|[0-9]+)u64;", text)
        if m:
            out[name] = int(m.group(1), 0)
    m = re.search(r"priv const CANARY_BYTE: u8 = (0x[0-9a-fA-F]+|[0-9]+)u8;", text)
    if m:
        out["CANARY_BYTE"] = int(m.group(1), 0)
    return out


def _strip_comments_and_strings(text: str) -> str:
    out = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if c == '"':
            out.append('"')
            i += 1
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    i += 2
                elif text[i] == '"':
                    i += 1
                    break
                else:
                    i += 1
            out.append('"')
            continue
        out.append(c)
        i += 1
    return "".join(out)


def payload_window_controls_valid(controls: list[tuple[int, int]]) -> bool:
    """True iff payload control ranges contiguously cover [0x400000, 0x600000)."""
    cursor = 0x00400000
    for a, b in sorted(controls):
        if a != cursor or b <= a or b > 0x00600000:
            return False
        cursor = b
    return cursor == 0x00600000


def parse_guest_failure_codes(text: str) -> dict:
    """Parse every guest `need(..., code)` and main return/catch status code."""
    code = _strip_comments_and_strings(text)
    need_codes = []
    pos = 0
    while True:
        idx = code.find("need(", pos)
        if idx < 0:
            break
        start = idx + len("need(")
        depth, j = 1, start
        while j < len(code) and depth:
            if code[j] == "(":
                depth += 1
            elif code[j] == ")":
                depth -= 1
            j += 1
        inner = code[start:j - 1]
        pos = j
        m = re.search(r"(\d+)u8\s*$", inner.strip())
        if m:
            need_codes.append(int(m.group(1)))
    returns = sorted({int(x) for x in re.findall(r"\breturn\s+(\d+)u8\b", code)})
    catches = sorted({int(x) for x in re.findall(r"_ =>\s*(\d+)u8", code)})
    all_codes = sorted(set(need_codes) | set(returns) | set(catches))
    return {
        "need_codes": sorted(need_codes),
        "returns": returns,
        "catches": catches,
        "all": all_codes,
    }


def parse_emitter_fault_statuses(text: str) -> list[int]:
    """Extract safe-fault handler isa-debug-exit status values from pinned emitter."""
    m = re.search(r"copy_at\(mut boot, PF_HANDLER_OFF, \[(.*?)\]\);", text, re.S)
    if not m:
        raise ValueError("emitter PF handler block missing")
    raw = bytes(int(h, 16) for h in re.findall(r"0x([0-9a-fA-F]{2})u8", m.group(1)))
    vals = set()
    for i in range(len(raw) - 4):
        if raw[i] == 0xB8:  # mov eax, imm32
            imm = struct.unpack_from("<I", raw, i + 1)[0]
            if 0x40 <= imm <= 0x4F:
                vals.add(imm)
    for name in ("gp", "np", "df"):
        mm = re.search(
            rf"let {name} = .*?{name}\.push_byte\(0xb8u8\);\s*"
            rf"{name}\.push_u32_le\((0x[0-9a-fA-F]+)u32\);", text, re.S)
        if not mm:
            raise ValueError(f"emitter {name} handler status missing")
        vals.add(int(mm.group(1), 16))
    if not vals:
        raise ValueError("emitter safe-fault handler statuses missing")
    return sorted(vals)


def validate_image_layout(image: bytes, constants: dict,
                          kernel_filename_len: int | None = None) -> dict:
    """Validate guest source constants/workspace against THIS image's geometry.

    Raises ValueError with the earliest violated check. Used by lightweight
    changed-ELF tests and by the staged gated checkers.
    """
    parsed = parse_elf32(image)
    geom = derive_qemu(parsed, kernel_filename_len=kernel_filename_len)
    handoff = derive_handoff(image, parsed)
    pt = derive_pt_stack(image, parsed)
    meta_start = geom["metadata_start"]
    if kernel_filename_len is None:
        tail = geom["metadata_tail_page"]
    else:
        tail = geom["metadata_tail"]
    ws = (constants["WORKSPACE_BASE"], constants["WORKSPACE_END"])
    hdr = (constants["WORKSPACE_HEADER"], constants["WORKSPACE_HEADER"] + 16)
    cell = (constants["CELL_BASE"],
            constants["CELL_BASE"] + 0x6F00)
    payload_ranges = [
        (s["vaddr"], s["vaddr"] + s["filesz"])
        for s in parsed["loads"]
        if 0x00400000 <= s["vaddr"] < 0x00600000
    ]
    handoff_ranges = [tuple(r) for r in handoff["ranges"]]
    problems = []

    def require(ok, kind, detail):
        if not ok:
            problems.append({"kind": kind, "detail": detail})

    # QEMU loads at p_paddr, while handoff/PT_STACK inspection reads virtual
    # addresses. The guest/boot contract requires identity physical/virtual
    # mapping; a shifted PT_LOAD paddr must fail closed before QEMU.
    for load in parsed["loads"]:
        require(load["paddr"] == load["vaddr"],
                "segment_paddr_vaddr_mismatch",
                f"PT_LOAD {load['index']} paddr {load['paddr']:#x} != vaddr {load['vaddr']:#x}"
                if load["paddr"] != load["vaddr"] else "")
    # Handoff fixed six boot ranges are shared v3 system ranges; the tail ranges
    # are payload-specific: the emitter appends one range per input payload
    # PT_LOAD, so validate the tail against THIS image's payload segments.
    require(bool(payload_ranges), "handoff_payload_ranges_empty",
            "image has no PT_LOAD inside payload window [0x400000,0x600000)")
    require(all(0x00400000 <= a < b <= 0x00600000
                for a, b in payload_ranges),
            "payload_range_outside_window",
            f"payload ranges {payload_ranges!r}")
    for i in range(len(payload_ranges)):
        for j in range(i + 1, len(payload_ranges)):
            require(not overlaps(payload_ranges[i], payload_ranges[j]),
                    "payload_ranges_overlap",
                    f"{payload_ranges[i]} overlaps {payload_ranges[j]}")
    require(len(handoff_ranges) == 6 + len(payload_ranges)
            and handoff_ranges[6:] == payload_ranges,
            "handoff_payload_range_mismatch",
            f"handoff payload ranges {handoff_ranges[6:]!r} != image payload PT_LOADs {payload_ranges!r}")
    # Canary must sit inside the actual stack and be measurable from source.
    canary = {}
    for key in ("STACK_LOW", "STACK_TOP", "CANARY_END", "CANARY_BYTE"):
        require(key in constants, "canary_constant_missing",
                f"guest constant {key} missing")
    if all(k in constants for k in ("STACK_LOW", "STACK_TOP", "CANARY_END",
                                    "CANARY_BYTE")):
        c_low = constants["STACK_LOW"]
        c_top = constants["STACK_TOP"]
        c_end = constants["CANARY_END"]
        c_byte = constants["CANARY_BYTE"]
        canary = {
            "low": c_low, "top": c_top, "end": c_end, "byte": c_byte,
            "bytes": c_end - c_low,
        }
        require(c_low == 0x2001000, "canary_stack_low_drift",
                f"STACK_LOW={c_low:#x}")
        require(c_top == 0x2004FF0, "canary_stack_top_drift",
                f"STACK_TOP={c_top:#x}")
        require(c_end > c_low and c_end <= c_top, "canary_bounds_invalid",
                f"CANARY_END={c_end:#x} outside ({c_low:#x}, {c_top:#x}]")
        require(0 <= c_byte <= 0xFF, "canary_byte_invalid",
                f"CANARY_BYTE={c_byte}")
        if c_low < c_end <= c_top:
            min_used = c_top - (c_end - 1)
            min_bucket = (min_used + 511) // 512
            canary["min_used_bytes"] = min_used
            canary["min_bucket"] = min_bucket
            canary["min_status"] = 64 + min_bucket
    require(constants["METADATA_WINDOW_START"] == meta_start,
            "metadata_start_drift",
            f"source start {constants['METADATA_WINDOW_START']:#x} != derived {meta_start:#x}")
    require(constants["METADATA_WINDOW_END"] >= tail[1],
            "metadata_end_underbound",
            f"source end {constants['METADATA_WINDOW_END']:#x} < derived tail end {tail[1]:#x}")
    require(constants["METADATA_WINDOW_END"] == tail[1],
            "metadata_end_not_exact",
            f"source end {constants['METADATA_WINDOW_END']:#x} != derived tail end {tail[1]:#x}")
    require(not overlaps(ws, tuple(tail)), "workspace_overlaps_metadata",
            f"workspace={ws} metadata_tail={tail}")
    require(not overlaps(hdr, tuple(tail)), "header_overlaps_metadata",
            f"header={hdr} metadata_tail={tail}")
    require(not overlaps((constants["CELL_BASE"], constants["CELL_BASE"] + 16),
                         tuple(tail)), "cell_overlaps_metadata",
            f"cell={constants['CELL_BASE']:#x} metadata_tail={tail}")
    require(constants["HEADER_SLICE_BASE"] == handoff["qwords_at_0x2005098"][0],
            "bootstrap_pair_drift",
            f"HEADER_SLICE_BASE={constants['HEADER_SLICE_BASE']:#x} != handoff pair[0]"
            f" {handoff['qwords_at_0x2005098'][0]:#x}")
    require(constants["HEADER_BOOTSTRAP"] == 0x02005098,
            "bootstrap_addr_drift",
            f"HEADER_BOOTSTRAP={constants['HEADER_BOOTSTRAP']:#x}")
    # Header slice arithmetic works only when offset is nonnegative and inside
    # the handoff pair's bootstrap length in 8-byte words.
    delta_hdr = constants["WORKSPACE_HEADER"] - constants["HEADER_SLICE_BASE"]
    require(delta_hdr >= 0 and delta_hdr % 8 == 0 and delta_hdr // 8 + 2
            <= handoff["qwords_at_0x2005098"][1],
            "bootstrap_offset_out_of_range",
            f"delta={delta_hdr} len_words={handoff['qwords_at_0x2005098'][1]}")
    for r in handoff["ranges"]:
        require(not overlaps(ws, tuple(r)), "workspace_overlaps_handoff_range",
                f"workspace={ws} range={r}")
        require(not overlaps(tuple(tail), tuple(r)), "metadata_overlaps_handoff_range",
                f"metadata_tail={tail} range={r}")
    for g in pt["guards"]:
        require(not overlaps(ws, tuple(g)), "workspace_overlaps_guard",
                f"workspace={ws} guard={g}")
        require(not overlaps(tuple(tail), tuple(g)), "metadata_overlaps_guard",
                f"metadata_tail={tail} guard={g}")
    require(any(contains(tuple(p), ws) for p in pt["present_ranges"]),
            "workspace_not_mapped_present",
            f"workspace={ws} present={pt['present_ranges']}")
    require(any(contains(tuple(p), tuple(tail)) for p in pt["present_ranges"]),
            "metadata_not_mapped_present",
            f"metadata_tail={tail} present={pt['present_ranges']}")
    return {
        "ok": not problems,
        "problems": problems,
        "geometry": geom,
        "handoff": handoff,
        "payload_ranges": payload_ranges,
        "canary": canary,
        "pt_stack": {k: pt[k] for k in ("absent_indices", "guards", "present_ranges")},
        "constants": constants,
    }
