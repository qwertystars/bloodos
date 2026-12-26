#!/usr/bin/env python3
"""Independent oracle/generator for legacy v1 and provisional v2 layout fixtures.

Derives:
  - legacy v1 reserved pages from the preserved QEMU transcript's program headers,
    decoded multiboot metadata pointers, low-1 MiB policy, and documented two-page
    legacy bitmap backing at 0x01800000
  - proposed v2 reserved pages from current toolchain/boot_emit/main.blood constants
    plus the observed payload example pages, low-1 MiB policy, and v2 bitmap backing

It generates Blood tests that exercise components/memory with those ranges and
compares counters/states against this independent model. This is a host-only
reservation fixture check; it does not claim a v2 image or booted guest exists.
"""

import argparse
import os
import re
import sys
from pathlib import Path

PAGE = 4096
U64_MAX = (1 << 64) - 1
ROOT = Path(__file__).resolve().parents[4]
BASE_TOOL = ROOT / "verification/memory/tools/check_handoff.py"
TRANSCRIPT = ROOT / "components/memory/evidence/qemu-multiboot-map.txt"
EMITTER = ROOT / "toolchain/boot_emit/main.blood"
BOOT_IMAGE = ROOT / "boot/out/boot-image.elf"


def load_base():
    import importlib.util
    spec = importlib.util.spec_from_file_location("memory_base_handoff", BASE_TOOL)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def source_const(src, name):
    def eval_expr(expr):
        clean = re.sub(r"\b(0x[0-9a-fA-F]+|\d+)(u64|u32|u16)\b", r"\1", expr)
        tokens = re.findall(r"0x[0-9a-fA-F]+|\d+|[_A-Za-z][_A-Za-z0-9]*|[+*()-]", clean)
        out = []
        for tok in tokens:
            if tok in "+*()-":
                out.append(tok)
            elif tok.startswith("0x") or tok.isdigit():
                out.append(str(int(tok, 0)))
            else:
                m = re.search(rf"priv const {tok}: (?:u64|u32|u16) = ([^;]+);", src)
                if not m:
                    raise SystemExit(f"unknown constant {tok} in {name}")
                out.append(str(eval_expr(m.group(1))))
        return int(eval("".join(out), {"__builtins__": {}}, {}))
    m = re.search(rf"priv const {name}: (?:u64|u32|u16) = ([^;]+);", src)
    if not m:
        raise SystemExit(f"missing source constant {name}")
    return eval_expr(m.group(1))


def parse_v1_layout_from_transcript(text):
    info = load_base().parse_transcript(text)
    f = info["fields"]
    start = text.find("boot/out/boot-image.elf program headers")
    if start < 0:
        raise SystemExit("missing v1 program headers in transcript")
    seg = text[start:]
    loads = []
    for line in seg.splitlines():
        m = re.match(r"\s*LOAD\s+(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+)", line)
        if m:
            # off, vaddr, paddr, filesz, memsz
            vaddr = int(m.group(2), 16)
            memsz = int(m.group(5), 16)
            loads.append((vaddr, vaddr + memsz))
    if len(loads) != 4:
        raise SystemExit(f"expected 4 v1 LOAD segments, got {len(loads)}")
    return info, loads


def bitmap_words(frames):
    return frames // 32 + (1 if frames % 32 else 0)


def bitmap_bytes(frames):
    return bitmap_words(frames) * 8


def bitmap_pages(frames):
    raw = bitmap_bytes(frames)
    return (raw + PAGE - 1) // PAGE


class LayoutModel:
    def __init__(self, entries, base=0, frames=0x8000):
        self.base = base
        self.frames = frames
        self.states = [0] * frames
        # independently model multiboot map semantics
        for ebase, length, kind in entries:
            if length > U64_MAX - ebase:
                raise SystemExit("map range overflow")
            if kind != 1 or length == 0:
                continue
            end = ebase + length
            first = (ebase + PAGE - 1) // PAGE
            last = end // PAGE
            lo = max(first, base // PAGE)
            hi = min(last, base // PAGE + frames)
            for af in range(lo, hi):
                self.states[af - base // PAGE] = 1
        for ebase, length, kind in entries:
            if length > U64_MAX - ebase:
                raise SystemExit("map range overflow")
            if kind == 1 or length == 0:
                continue
            end = ebase + length
            first = ebase // PAGE
            last = (end + PAGE - 1) // PAGE
            lo = max(first, base // PAGE)
            hi = min(last, base // PAGE + frames)
            for af in range(lo, hi):
                self.states[af - base // PAGE] = 0

    def reserve(self, lo, hi):
        first = lo // PAGE
        last = (hi + PAGE - 1) // PAGE
        flo = max(first, self.base // PAGE)
        fhi = min(last, self.base // PAGE + self.frames)
        for af in range(flo, fhi):
            self.states[af - self.base // PAGE] = 0

    def free_count(self):
        return sum(1 for s in self.states if s == 1)

    def first_free(self):
        for i, s in enumerate(self.states):
            if s == 1:
                return self.base + i * PAGE
        return None

    def words(self):
        out = [0] * bitmap_words(self.frames)
        for i, s in enumerate(self.states):
            out[i // 32] |= s << ((i % 32) * 2)
        return out


def page_cover(lo, hi):
    a = (lo // PAGE) * PAGE
    b = ((hi + PAGE - 1) // PAGE) * PAGE
    return (a, b)


def merge_ranges(ranges):
    merged = []
    for lo, hi in sorted(ranges):
        if merged and lo <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
        else:
            merged.append((lo, hi))
    return merged


def build_fixtures():
    base = load_base()
    text = TRANSCRIPT.read_text(encoding="utf-8")
    info, v1_loads = parse_v1_layout_from_transcript(text)
    entries = info["entries"]
    frames = 0x8000
    storage_pages = bitmap_pages(frames)
    assert storage_pages == 2 and bitmap_words(frames) == 1024 and bitmap_bytes(frames) == 8192

    # Legacy v1 layout derived from preserved transcript artifact pages + metadata/policy.
    v1_artifact_ranges = merge_ranges([page_cover(lo, hi) for lo, hi in v1_loads])
    # cmdline/bootloader page from observed metadata (if not already covered by artifact/policy)
    v1_meta = []
    for ptr in (info["regs"]["EBX"], info["fields"]["mmap_addr"],
                info["fields"]["cmdline"], info["fields"]["boot_loader_name"]):
        v1_meta.append((ptr // PAGE * PAGE, ptr // PAGE * PAGE + PAGE))
    v1_low = [(0, 0x100000)]
    v1_boot = merge_ranges(v1_low + v1_artifact_ranges + v1_meta)
    # legacy fixture explicit reservations exclude low/artifact duplicates? Keep merged all.
    v1_storage = (0x01800000, 0x01800000 + storage_pages * PAGE)
    initial_model = LayoutModel(entries, 0, frames)
    free_before_storage = initial_model.free_count()
    v1_model = LayoutModel(entries, 0, frames)
    v1_model.reserve(*v1_storage)
    for lo, hi in v1_boot:
        v1_model.reserve(lo, hi)
    v1_fixture = {
        "name": "legacy v1",
        "entries": entries,
        "frames": frames,
        "storage": v1_storage,
        "ranges": v1_boot,
        "storage_auto": True,
        "free_before": free_before_storage,
        "free_after": v1_model.free_count(),
        "first_free": v1_model.first_free(),
        "free_frame": 0x300000,
        "free_after_sample": v1_model.free_count() - 65,
    }

    # Proposed v2 source-derived layout.
    src = EMITTER.read_text(encoding="utf-8")
    c = {n: source_const(src, n) for n in (
        "BOOT_VADDR", "BOOT_SEG_SIZE", "PT_VADDR", "PT_SIZE",
        "PAGE_SIZE", "STACK_GUARD_VADDR", "STACK_LOW_VADDR", "STACK_PAGES",
        "HANDOFF_VADDR", "BITMAP_VADDR", "BITMAP_PAGES", "BITMAP_BYTES",
        "BITMAP_WORDS", "FRAME_WINDOW_BASE", "FRAME_COUNT", "STACK_SEG_SIZE",
    )}
    assert c["PAGE_SIZE"] == PAGE
    assert c["FRAME_WINDOW_BASE"] == 0 and c["FRAME_COUNT"] == frames
    assert c["BITMAP_WORDS"] == bitmap_words(frames)
    assert c["BITMAP_BYTES"] == bitmap_bytes(frames)
    assert c["BITMAP_PAGES"] == storage_pages
    assert c["BITMAP_VADDR"] == c["HANDOFF_VADDR"] + PAGE
    assert c["STACK_LOW_VADDR"] == c["STACK_GUARD_VADDR"] + PAGE
    assert c["HANDOFF_VADDR"] == c["STACK_LOW_VADDR"] + c["STACK_PAGES"] * PAGE
    assert c["STACK_SEG_SIZE"] == (c["STACK_PAGES"] + 1 + c["BITMAP_PAGES"]) * PAGE
    # payload example pages from preserved observed v1 payload LOADs (0x400000..0x402000)
    payload_ranges = merge_ranges([
        page_cover(lo, hi) for lo, hi in v1_loads
        if lo >= 0x400000
    ])
    v2_boot = merge_ranges([
        (0, 0x100000),
        (c["BOOT_VADDR"], c["BOOT_VADDR"] + c["BOOT_SEG_SIZE"]),
        *payload_ranges,
        (c["PT_VADDR"], c["PT_VADDR"] + c["PT_SIZE"]),
        (c["STACK_GUARD_VADDR"], c["STACK_GUARD_VADDR"] + (c["STACK_PAGES"] + 1) * PAGE),
        (c["HANDOFF_VADDR"], c["HANDOFF_VADDR"] + PAGE),
        (c["BITMAP_VADDR"], c["BITMAP_VADDR"] + c["BITMAP_BYTES"]),
    ])
    v2_storage = (c["BITMAP_VADDR"], c["BITMAP_VADDR"] + c["BITMAP_BYTES"])
    v2_model = LayoutModel(entries, 0, frames)
    v2_model.reserve(*v2_storage)
    for lo, hi in v2_boot:
        v2_model.reserve(lo, hi)
    v2_fixture = {
        "name": "provisional v2",
        "entries": entries,
        "frames": frames,
        "storage": v2_storage,
        "ranges": v2_boot,
        "storage_auto": True,
        "free_before": free_before_storage,
        "free_after": v2_model.free_count(),
        "first_free": v2_model.first_free(),
        "free_frame": 0x300000,
        "free_after_sample": v2_model.free_count() - 65,
    }
    return [v1_fixture, v2_fixture], c, info


def emit_fixture_test(fx, out):
    out.append(f'test "independent {fx["name"]} layout fixture reservations" {{')
    out.append("    let entries = [")
    for b, l, k in fx["entries"]:
        out.append(f"        memory.MmapEntry {{ base: {b}u64, length: {l}u64, kind: {k}u32 }},")
    out.append("    ]")
    out.append(f"    let frames = {fx['frames']}u64")
    out.append(f"    let state = [0u64; {bitmap_words(fx['frames'])}]")
    sb, se = fx["storage"]
    out.append(f"    let storage = match (try memory.BitmapStorage.for_window({sb}u64, frames)) {{")
    out.append("        .Ok(s) => s,")
    out.append("        .Err(_) => {")
    out.append("            assert false")
    out.append("            memory.BitmapStorage { base: 0u64, bytes: 0u64 }")
    out.append("        },")
    out.append("    }")
    out.append(f"    assert storage.base == {sb}u64")
    out.append(f"    assert storage.bytes == {se - sb}u64")
    out.append("    let alloc = memory.Allocator.empty()")
    out.append(
        f"    match (try alloc.init_from_entries_with_storage(mut state, 0u64, frames, entries, storage)) {{"
    )
    out.append("        .Ok(_) => assert true,")
    out.append("        .Err(_) => assert false,")
    out.append("    }")
    out.append(f"    assert alloc.free_count() == {fx['free_before'] - bitmap_pages(fx['frames'])}u64")
    out.append("    let ranges = [")
    for lo, hi in fx["ranges"]:
        out.append(f"        ({lo}u64, {hi}u64),")
    out.append("    ]")
    out.append("    for i in 0..ranges.len() {")
    out.append("        let (lo, hi) = ranges[i]")
    out.append("        match (try alloc.reserve_range(mut state, lo, hi)) {")
    out.append("            .Ok(_) => assert true,")
    out.append("            .Err(_) => assert false,")
    out.append("        }")
    out.append("    }")
    out.append(f"    assert alloc.free_count() == {fx['free_after']}u64")
    out.append(f"    assert alloc.frame_state(state, {fx['free_frame']}u64)? is memory.FrameState.Free")
    # storage pages unavailable
    for page in range(sb, se, PAGE):
        out.append(f"    assert alloc.frame_state(state, {page}u64)? is memory.FrameState.Unavailable")
    # every page in boot/reserved ranges unavailable
    out.append("    for i in 0..ranges.len() {")
    out.append("        let (lo, hi) = ranges[i]")
    out.append("        let page = lo")
    out.append("        while page < hi {")
    out.append("            assert alloc.frame_state(state, page)? is memory.FrameState.Unavailable")
    out.append("            page = page + memory.PAGE_SIZE")
    out.append("        }")
    out.append("    }")
    out.append("    let first = match (try alloc.allocate_frame(mut state)) {")
    out.append("        .Ok(v) => v,")
    out.append("        .Err(_) => 0xffffffffffffffffu64,")
    out.append("    }")
    out.append(f"    assert first == {fx['first_free']}u64")
    out.append("    let n = 0u64")
    out.append("    while n < 64u64 {")
    out.append("        let addr = match (try alloc.allocate_frame(mut state)) {")
    out.append("            .Ok(v) => v,")
    out.append("            .Err(_) => 0xffffffffffffffffu64,")
    out.append("        }")
    out.append("        assert addr != 0xffffffffffffffffu64")
    out.append("        assert !(addr >= storage.base && addr < storage.base + storage.bytes)")
    out.append("        let in_ranges = false")
    out.append("        for i in 0..ranges.len() {")
    out.append("            let (lo, hi) = ranges[i]")
    out.append("            if addr >= lo && addr < hi {")
    out.append("                in_ranges = true")
    out.append("            }")
    out.append("        }")
    out.append("        assert !in_ranges")
    out.append("        n = n + 1u64")
    out.append("    }")
    out.append(f"    assert alloc.free_count() == {fx['free_after_sample']}u64")
    out.append("    assert alloc.allocated_count() == 65u64")
    out.append(f"    assert alloc.frame_state(state, {sb}u64)? is memory.FrameState.Unavailable")
    out.append(f"    assert alloc.frame_state(state, {se - PAGE}u64)? is memory.FrameState.Unavailable")
    out.append("}")
    out.append("")


def render():
    fixtures, src_consts, info = build_fixtures()
    lines = [
        "/// GENERATED by verification/memory/recheck/tools/fixture_layout_oracle.py --write.",
        "/// Do not edit by hand; regenerate instead. Host-only v1/provisional-v2 fixture checks.",
        "namespace memory.recheck.layout;",
        "",
    ]
    for fx in fixtures:
        emit_fixture_test(fx, lines)
    return "\n".join(lines) + "\n", fixtures, src_consts, info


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
            "layout_fixture_oracle_tests.blood",
        ),
    )
    args = ap.parse_args()
    text, fixtures, c, info = render()
    if args.summary:
        print("fixture layout oracle summary")
        print(f"observed map entries={len(info['entries'])} frames=32768 storage_pages=2")
        for fx in fixtures:
            print(
                f"  {fx['name']}: storage=0x{fx['storage'][0]:x}..0x{fx['storage'][1]:x} "
                f"ranges={[(hex(a), hex(b)) for a, b in fx['ranges']]} "
                f"free_after={fx['free_after']} first_free=0x{fx['first_free']:x} "
                f"free_after_65={fx['free_after_sample']}"
            )
        print(
            f"  v2 source constants: boot=0x{c['BOOT_VADDR']:x}..0x{c['BOOT_VADDR']+c['BOOT_SEG_SIZE']:x} "
            f"pt=0x{c['PT_VADDR']:x}..0x{c['PT_VADDR']+c['PT_SIZE']:x} "
            f"guard=0x{c['STACK_GUARD_VADDR']:x} stack=0x{c['STACK_LOW_VADDR']:x}..0x{c['HANDOFF_VADDR']:x} "
            f"top=0x{c['STACK_LOW_VADDR']+c['STACK_PAGES']*PAGE-16:x} handoff=0x{c['HANDOFF_VADDR']:x} "
            f"bitmap=0x{c['BITMAP_VADDR']:x}..0x{c['BITMAP_VADDR']+c['BITMAP_BYTES']:x} "
            f"words={c['BITMAP_WORDS']} bytes={c['BITMAP_BYTES']} pages={c['BITMAP_PAGES']}"
        )
        print(
            "  status: boot/out artifact is legacy v1 SHA-256 "
            f"{load_base().hashlib.sha256(BOOT_IMAGE.read_bytes()).hexdigest()}; "
            "v2 source layout is provisional/unbuilt"
        )
    if args.write:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(text)
        print(f"wrote {args.out}")
    if args.check:
        with open(args.out, "r", encoding="utf-8") as f:
            existing = f.read()
        if existing != text:
            print("layout_fixture_oracle_tests.blood is out of date", file=sys.stderr)
            return 1
        print(f"generated layout fixture tests current: {len(fixtures)} fixtures")
    return 0


if __name__ == "__main__":
    sys.exit(main())
