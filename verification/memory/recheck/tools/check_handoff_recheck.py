#!/usr/bin/env python3
"""Recheck guest-handoff metadata/layout and updated two-page storage contract.

Read-only. Reuses the transcript/ELF parsers from the original preserved
verification/memory/tools/check_handoff.py. It checks:
  - observed QEMU metadata and the boot/out/boot-image.elf artifact (still v1)
  - the updated components/memory/ two-page storage contract in README/tests
  - the v2 planned boot layout in toolchain/boot_emit/main.blood, which is newer
    than the built artifact/docs and has not yet appeared in boot/out
  - guest memory-map integration remains pending in boot/kernel/main.blood
"""

import importlib.util
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
BASE_TOOL = ROOT / "verification/memory/tools/check_handoff.py"
TRANSCRIPT = ROOT / "components/memory/evidence/qemu-multiboot-map.txt"
IMAGE = ROOT / "boot/out/boot-image.elf"
EMITTER = ROOT / "toolchain/boot_emit/main.blood"
COMPONENT_README = ROOT / "components/memory/README.md"
COMPONENT_TESTS = ROOT / "components/memory/memory_tests.blood"
BOOT_MAIN = ROOT / "boot/kernel/main.blood"
BOOT_HANDOFF_DOC = ROOT / "boot/MEMORY-HANDOFF.md"
PAGE = 4096


def load_base():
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
                m = re.search(rf"priv const {tok}: u64 = ([^;]+);", src)
                if not m:
                    raise SystemExit(f"unknown constant {tok} in {name}")
                out.append(str(eval_expr(m.group(1))))
        return int(eval("".join(out), {"__builtins__": {}}, {}))
    m = re.search(rf"priv const {name}: u64 = ([^;]+);", src)
    if not m:
        raise SystemExit(f"missing source constant {name}")
    return eval_expr(m.group(1))

def main():
    base = load_base()
    text = TRANSCRIPT.read_text(encoding="utf-8")
    info = base.parse_transcript(text)
    elf = base.parse_elf32(IMAGE)
    f = info["fields"]
    assert info["regs"]["EAX"] == 0x2BADB002
    assert f["flags"] & 0x40
    assert info["image_sha"] == base.hashlib.sha256(elf["data"]).hexdigest()
    assert len(info["entries"]) == 7 and f["mmap_length"] == 0xA8
    print("metadata: multiboot magic/mmap/flag fields and boot image hash match")
    print(
        f"  EBX=0x{info['regs']['EBX']:x} mmap=0x{f['mmap_addr']:x}/0x{f['mmap_length']:x} "
        f"cmdline=0x{f['cmdline']:x} name=0x{f['boot_loader_name']:x} mods_count={f['mods_count']} mods_addr=0x{f['mods_addr']:x}"
    )

    load_ranges = [(s["vaddr"], s["vaddr"] + s["memsz"]) for s in elf["loads"]]
    load_pages = set(base.pages_for(load_ranges))
    required = set(range(0, 0x100000, PAGE)) | load_pages
    required |= {
        f["mmap_addr"] // PAGE * PAGE,
        info["regs"]["EBX"] // PAGE * PAGE,
        f["cmdline"] // PAGE * PAGE,
        f["boot_loader_name"] // PAGE * PAGE,
    }
    fixture_ranges = [
        (0x0, 0x100000),
        (0x100000, 0x101000),
        (0x400000, 0x402000),
        (0x1000000, 0x1004000),
        (0x1004000, 0x1005000),
        (0x1800000, 0x1802000),
    ]
    fixture_pages = set()
    for lo, hi in fixture_ranges:
        fixture_pages |= set(range(lo, hi, PAGE))
    missing = sorted(required - fixture_pages)
    print(f"observed-artifact fixture coverage: missing_required_pages={[hex(p) for p in missing]}")
    assert not missing, missing

    # Bitmap math for documented 128 MiB window and updated two-page contract.
    frames = 32768
    words = frames // 32 + (1 if frames % 32 else 0)
    bytes_needed = words * 8
    pages_needed = (bytes_needed + PAGE - 1) // PAGE
    assert (words, bytes_needed, pages_needed) == (1024, 8192, 2)
    assert 0x1802000 - 0x1800000 == pages_needed * PAGE
    readme = COMPONENT_README.read_text(encoding="utf-8")
    tests = COMPONENT_TESTS.read_text(encoding="utf-8")
    assert "0x01800000..0x01802000" in readme
    assert "0x02006000..0x02008000" in readme
    assert "## Legacy v1 observed fixture" in readme
    assert "## Proposed v2 layout (source-only; not built or booted here)" in readme
    assert "StorageOverflow`, not `BadStorage`" in readme
    assert 'test "legacy v1 QEMU fixture' in tests
    assert 'test "proposed v2 boot layout' in tests
    assert "BitmapStorage.for_window(0x01800000u64, frames)" in tests
    assert "BitmapStorage.for_window(0x02006000u64, frames)" in tests
    assert "storage.bytes == 2u64 * memory.PAGE_SIZE" in tests
    assert "let bitmap = [0u64; 1024]" not in readme
    print("updated storage contract docs/fixture:")
    print("  README separates Legacy v1 observed fixture and Proposed v2 source-only layout")
    print("  README documents 2-page backing at 0x01800000..0x01802000 and 0x02006000..0x02008000")
    print("  README requires StorageOverflow at page-rounding overflow boundary")
    print("  memory_tests has both legacy v1 and proposed v2 fixture reservation tests")
    print("  old stack-local [u64; 1024] handoff snippet is gone")

    # Artifact is still v1 layout; emitter source is newer v2 layout.
    artifact_segments = [
        (s["vaddr"], s["vaddr"] + s["memsz"]) for s in elf["loads"]
    ]
    artifact_stack = None
    for i in range(len(elf["data"]) - 10):
        if elf["data"][i : i + 2] == b"\x48\xbc":
            imm = int.from_bytes(elf["data"][i + 2 : i + 10], "little")
            if 0x100000 <= imm <= 0x40000000:
                artifact_stack = imm
                break
    print(f"observed boot/out artifact layout (sha256 {info['image_sha']}):")
    for lo, hi in artifact_segments:
        print(f"  PT_LOAD [0x{lo:x}, 0x{hi:x})")
    print(f"  stack immediate in artifact: {hex(artifact_stack) if artifact_stack else 'not found'}")

    src = EMITTER.read_text(encoding="utf-8")
    v2 = {
        "BOOT_SEG_SIZE": source_const(src, "BOOT_SEG_SIZE"),
        "PT_VADDR": source_const(src, "PT_VADDR"),
        "PT_SIZE": source_const(src, "PT_SIZE"),
        "STACK_GUARD_VADDR": source_const(src, "STACK_GUARD_VADDR"),
        "STACK_LOW_VADDR": source_const(src, "STACK_LOW_VADDR"),
        "STACK_PAGES": source_const(src, "STACK_PAGES"),
        "STACK_TOP": source_const(src, "STACK_TOP"),
        "HANDOFF_VADDR": source_const(src, "HANDOFF_VADDR"),
        "STACK_SEG_SIZE": source_const(src, "STACK_SEG_SIZE"),
    }
    optional = {}
    for nm in ("BITMAP_VADDR", "BITMAP_PAGES", "BITMAP_BYTES", "BITMAP_WORDS", "HANDOFF_VERSION", "HANDOFF_MAGIC"):
        try:
            optional[nm] = source_const(src, nm)
        except SystemExit:
            optional[nm] = None
    has_bitmap = all(optional[k] is not None for k in ("BITMAP_VADDR", "BITMAP_BYTES", "BITMAP_WORDS"))
    print("toolchain/boot_emit/main.blood planned v2 layout (source newer than artifact):")
    print(
        f"  boot [0x100000,0x{0x100000 + v2['BOOT_SEG_SIZE']:x}) "
        f"PT [0x{v2['PT_VADDR']:x},0x{v2['PT_VADDR']+v2['PT_SIZE']:x}) "
        f"stack [0x{v2['STACK_LOW_VADDR']:x},0x{v2['STACK_LOW_VADDR']+v2['STACK_SEG_SIZE']:x}) "
        f"guard=0x{v2['STACK_GUARD_VADDR']:x} handoff=0x{v2['HANDOFF_VADDR']:x} STACK_TOP=0x{v2['STACK_TOP']:x}"
    )
    if has_bitmap:
        bwords = optional["BITMAP_WORDS"]
        bbytes = optional["BITMAP_BYTES"]
        bpages = optional["BITMAP_PAGES"]
        assert (bwords, bbytes, bpages) == (1024, 8192, 2)
        print(
            f"  v2 handoff/bitmap layout: stack guard+pages [0x{v2['STACK_GUARD_VADDR']:x},0x{v2['HANDOFF_VADDR']:x}), "
            f"handoff page [0x{v2['HANDOFF_VADDR']:x},0x{v2['HANDOFF_VADDR']+PAGE:x}), "
            f"bitmap [0x{optional['BITMAP_VADDR']:x},0x{optional['BITMAP_VADDR']+bbytes:x}) "
            f"= {bwords} words / {bbytes} bytes / {bpages} pages (matches storage contract)"
        )
    print(
        f"  v2 multiboot header flags=2 (memory info), handoff stores EAX/EBX at 0x{v2['HANDOFF_VADDR']:x}; "
        f"boot/MEMORY-HANDOFF.md present={BOOT_HANDOFF_DOC.exists()}"
    )
    stale = (
        artifact_stack != v2["STACK_TOP"]
        or not any(lo == v2["STACK_LOW_VADDR"] for lo, _ in artifact_segments)
        or not any(lo == v2["PT_VADDR"] and hi == v2["PT_VADDR"] + v2["PT_SIZE"] for lo, hi in artifact_segments)
    )
    print(f"  STALE-ARTIFACT-WARNING: {stale} (boot/out artifact and boot/README/evidence not rebuilt for v2 source)")
    print(
        f"  memory README legacy-v1 stack note 0x1003ff0={('0x1003ff0' in readme)}; "
        f"proposed-v2 stack note 0x02004ff0={('0x02004ff0' in readme)}"
    )
    # v2 local stack capacity: 4 pages = 0x4000, top at 0x2004ff0; still 0xff0 in top
    # page but 16368 bytes to stack segment base; probe needed 0x4070 -> guard page.
    below_top_to_low = v2["STACK_TOP"] - v2["STACK_LOW_VADDR"]
    print(
        f"  v2 stack space from STACK_TOP to stack segment base = {below_top_to_low} bytes; "
        f"standalone [u64;1024] probe prologue needs 0x4070=16496 bytes -> reaches guard page 0x{v2['STACK_GUARD_VADDR']:x}"
    )
    print(
        f"  v2 physical regions needing boot-owner reservation/handoff: "
        f"boot [0x100000,0x{(0x100000+v2['BOOT_SEG_SIZE']):x}), "
        f"PT [0x{v2['PT_VADDR']:x},0x{v2['PT_VADDR']+v2['PT_SIZE']:x}), "
        f"guard+stack+handoff+bitmap segment [0x{v2['STACK_LOW_VADDR']:x},0x{v2['STACK_LOW_VADDR']+v2['STACK_SEG_SIZE']:x}) "
        f"(guard page 0x{v2['STACK_GUARD_VADDR']:x} explicitly listed absent from PT_STACK)"
    )

    boot_main = BOOT_MAIN.read_text(encoding="utf-8")
    boot_mem = (ROOT / "boot/kernel/memory.blood").exists()
    source_probe = (
        "guest_memory_probe" in boot_main
        and "init_from_mmap_with_storage" in boot_main
        and boot_mem
    )
    boot_handoff_vaddr = None
    try:
        boot_handoff_vaddr = source_const(boot_main, "HANDOFF_VADDR")
    except SystemExit:
        pass
    boot_readme_path = ROOT / "boot/README.md"
    if boot_readme_path.exists():
        boot_readme = boot_readme_path.read_text(encoding="utf-8")
        boot_readme_lower = boot_readme.lower()
        boot_readme_v2 = ("memory-handoff" in boot_readme_lower) or ("proposed v2" in boot_readme_lower)
        boot_readme_present = True
    else:
        boot_readme_v2 = False
        boot_readme_present = False
    print("guest integration snapshot:")
    print(
        f"  boot/kernel/main.blood + boot/kernel/memory.blood guest memory probe source present={source_probe}; "
        f"its HANDOFF_VADDR={hex(boot_handoff_vaddr) if boot_handoff_vaddr else None} "
        f"matches emitter v2={boot_handoff_vaddr == v2['HANDOFF_VADDR'] if boot_handoff_vaddr else False}"
    )
    print(
        f"  boot/out artifact is still legacy v1 (stale vs v2 source)={stale}; "
        f"boot/README present={boot_readme_present} updated_v2={boot_readme_v2}; "
        f"boot/MEMORY-HANDOFF.md present={BOOT_HANDOFF_DOC.exists()}"
    )
    print(
        "  discrepancy: boot kernel source/toolchain emitter now describe v2 handoff+bitmap, "
        "but no v2 image is built/booted and boot docs/evidence/artifact remain v1"
    )
    print("scope: host fixture checks + preserved QEMU metadata/artifact; no booted-guest proof")
    return 0


if __name__ == "__main__":
    sys.exit(main())
