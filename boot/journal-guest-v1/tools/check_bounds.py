#!/usr/bin/env python3
"""Static bounded stack/storage checks against published v3 and source.

Scope: static host checks plus a direct parse of the pinned published v3 boot
image page table and TSS. It does NOT compile or run the guest, does not measure
compiled frame sizes or runtime stack headroom, and makes no disk/persistence
claim: the two 104-byte guest slots live only in volatile guest RAM.
"""
from __future__ import annotations

import argparse
import json
import re
import struct
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BASE / "tools"))
import overlay_common as C  # noqa: E402

NX = 1 << 63
PAGE = 0x1000


def hexint(value: str) -> int:
    return int(value, 16) if value.startswith(("0x", "0X")) else int(value)


def const_u64(code: str, name: str) -> int:
    m = re.search(
        rf"\b(?:pub|priv)\s+const\s+{re.escape(name)}\s*:\s*u64\s*=\s*(0x[0-9a-fA-F_]+|\d+)u64",
        code,
    )
    if not m:
        raise C.OverlayError(f"missing u64 constant {name}")
    return int(m.group(1).replace("_", ""), 0)


def const_u8(code: str, name: str) -> int:
    m = re.search(
        rf"\b(?:pub|priv)\s+const\s+{re.escape(name)}\s*:\s*u8\s*=\s*(0x[0-9a-fA-F_]+|\d+)u8",
        code,
    )
    if not m:
        raise C.OverlayError(f"missing u8 constant {name}")
    return int(m.group(1).replace("_", ""), 0)


def parse_elf32_segments(image: bytes):
    if image[:4] != b"\x7fELF" or image[4] != 1 or image[5] != 1:
        raise C.OverlayError("v3 image is not ELF32 little-endian")
    phoff = struct.unpack_from("<I", image, 28)[0]
    phent, phnum = struct.unpack_from("<HH", image, 42)
    segs = []
    for i in range(phnum):
        vals = struct.unpack_from("<IIIIIIII", image, phoff + i * phent)
        p_type, p_off, p_va, p_pa, p_filesz, p_memsz, p_flags, p_align = vals
        if p_type != 1:
            continue
        if p_va != p_pa or p_filesz != p_memsz or p_off % PAGE or p_align != PAGE:
            raise C.OverlayError(f"malformed v3 PT_LOAD {i}")
        segs.append((p_va, p_off, p_filesz, p_flags))
    if not segs:
        raise C.OverlayError("v3 image has no PT_LOAD segments")
    return segs


def make_reader(image: bytes, segs):
    def read(addr: int, length: int) -> bytes:
        for va, off, size, _flags in segs:
            if va <= addr and addr + length <= va + size:
                return image[off + (addr - va): off + (addr - va) + length]
        raise C.OverlayError(f"v3 image address {addr:#x}+{length:#x} not file-backed")

    return read


def check_v3_image(root: Path, pins: dict) -> dict:
    layout = pins["layout"]
    image = (root / "boot/out/v3/boot-image.elf").read_bytes()
    segs = parse_elf32_segments(image)
    read = make_reader(image, segs)
    pt_stack = hexint(layout["page_table_pt_stack_vaddr"])
    stack_base = hexint(layout["stack_guard"][0])
    checks = []

    guards = []
    for idx in (0, 15):
        entry = struct.unpack("<Q", read(pt_stack + idx * 8, 8))[0]
        if entry != 0:
            raise C.OverlayError(f"v3 PT_STACK guard entry {idx} is present: {entry:#x}")
        guards.append(idx)
    checks.append("v3_pt_stack_guards_absent")

    for i in range(512):
        if i in (0, 15):
            continue
        entry = struct.unpack("<Q", read(pt_stack + i * 8, 8))[0]
        want = (stack_base + i * PAGE) | 3 | NX
        if entry != want:
            raise C.OverlayError(f"v3 PT_STACK[{i}] {entry:#x} != RW+NX {want:#x}")
    checks.append("v3_pt_stack_all_non_guard_entries_rw_nx")

    scratch_lo = hexint(layout["scratch_window"][0])
    scratch_hi = hexint(layout["scratch_window"][1])
    scratch_entries = sorted({(scratch_lo - stack_base) // PAGE, (scratch_hi - 1 - stack_base) // PAGE})
    if scratch_entries != [8, 11]:
        raise C.OverlayError(f"scratch window does not map to PT_STACK entries 8..11: {scratch_entries}")
    checks.append("v3_scratch_window_maps_pt_stack_entries_8_11_rw_nx")

    tss = hexint(layout["tss_vaddr"])
    rsp0 = struct.unpack("<Q", read(tss + 4, 8))[0]
    ist1 = struct.unpack("<Q", read(tss + 36, 8))[0]
    iomap = struct.unpack("<H", read(tss + 102, 2))[0]
    if rsp0 != hexint(layout["rsp0"]):
        raise C.OverlayError(f"v3 TSS RSP0 {rsp0:#x} != {layout['rsp0']}")
    if ist1 != hexint(layout["ist1_top"]):
        raise C.OverlayError(f"v3 TSS IST1 {ist1:#x} != {layout['ist1_top']}")
    if iomap != layout["tss_iomap_base"]:
        raise C.OverlayError(f"v3 TSS I/O map base {iomap} != {layout['tss_iomap_base']}")
    checks.extend([
        "v3_tss_rsp0_matches_stack_layout",
        "v3_tss_ist1_matches_exception_stack",
        "v3_tss_iomap_base_matches",
    ])
    return {
        "image_sha256": C.sha256_file(root / "boot/out/v3/boot-image.elf"),
        "segment_count": len(segs),
        "pt_stack_guards_absent": guards,
        "scratch_pt_stack_entries": scratch_entries,
        "rsp0": f"{rsp0:#x}",
        "ist1": f"{ist1:#x}",
        "iomap_base": iomap,
        "checks": checks,
    }


def call_graph(funcs: dict[str, list[str]]) -> dict[str, set[str]]:
    call_re = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(")
    graph: dict[str, set[str]] = {name: set() for name in funcs}
    for name, bodies in funcs.items():
        for body in bodies:
            for m in call_re.finditer(body):
                callee = m.group(1)
                if callee in funcs:
                    graph[name].add(callee)
    return graph


def max_depth(graph: dict[str, set[str]], roots: list[str]) -> int:
    memo: dict[str, int] = {}

    def depth(node: str, visiting: set[str]) -> int:
        if node in visiting:
            return 0
        if node in memo:
            return memo[node]
        if not graph.get(node):
            memo[node] = 1
            return 1
        best = 1 + max(depth(child, visiting | {node}) for child in sorted(graph[node]))
        memo[node] = best
        return best

    return max((depth(root, set()) for root in roots), default=0)


def compute_doc(root: Path, base: Path | None = None) -> dict:
    base = Path(base) if base else BASE
    pins = C.load_pins(base)
    pinned = C.verify_pins(root, pins)
    layout = pins["layout"]
    checks: list[str] = []

    # Range and storage bounds from the shared layout pin record.
    named_ranges = {
        "stack_guard": layout["stack_guard"],
        "stack_mapped": layout["stack_mapped"],
        "handoff": layout["handoff"],
        "bitmap": layout["bitmap"],
        "scratch_window": layout["scratch_window"],
        "exception_guard": layout["exception_guard"],
        "ist1_stack": layout["ist1_stack"],
    }
    parsed_ranges = {name: (hexint(pair[0]), hexint(pair[1])) for name, pair in named_ranges.items()}
    for name, (lo, hi) in parsed_ranges.items():
        if not (0 <= lo < hi):
            raise C.OverlayError(f"invalid range {name}: {lo:#x}..{hi:#x}")
    names = sorted(parsed_ranges)
    for i, a in enumerate(names):
        for b in names[i + 1:]:
            alo, ahi = parsed_ranges[a]
            blo, bhi = parsed_ranges[b]
            if not (ahi <= blo or bhi <= alo):
                raise C.OverlayError(f"overlapping ranges {a} and {b}")
    checks.append("layout_ranges_disjoint")

    stack_lo, stack_hi = parsed_ranges["stack_mapped"]
    rsp0 = hexint(layout["rsp0"])
    entry_rsp = hexint(layout["entry_rsp"])
    if not (stack_lo <= entry_rsp < rsp0 <= stack_hi):
        raise C.OverlayError("entry RSP / RSP0 outside mapped stack")
    avail_entry = entry_rsp - stack_lo
    avail_rsp0 = rsp0 - stack_lo
    if avail_entry != layout["available_stack_bytes_entry"]:
        raise C.OverlayError("available entry stack bytes mismatch")
    if avail_rsp0 != layout["available_stack_bytes_rsp0"]:
        raise C.OverlayError("available RSP0 stack bytes mismatch")
    checks.extend(["rsp_bounded_in_stack", "stack_available_bytes_match"])
    guard_hi = parsed_ranges["stack_guard"][1]
    if guard_hi != stack_lo:
        raise C.OverlayError("stack guard does not end at mapped stack start")
    checks.append("stack_guard_adjacent_below_stack")

    scratch_lo, scratch_hi = parsed_ranges["scratch_window"]
    if scratch_hi - scratch_lo != hexint(layout["scratch_bytes"]):
        raise C.OverlayError("scratch window size mismatch")
    slot_offsets = layout["slot_offsets"]
    record_bytes = layout["record_bytes"]
    if len(slot_offsets) != layout["slot_count"]:
        raise C.OverlayError("slot count mismatch")
    max_end = max(off + record_bytes for off in slot_offsets)
    if min(slot_offsets) < 0 or max_end > scratch_hi - scratch_lo:
        raise C.OverlayError("guest slots exceed bounded scratch window")
    if max_end != layout["used_slot_bytes"]:
        raise C.OverlayError("used slot bytes mismatch")
    checks.extend(["slots_fit_bounded_scratch", "scratch_size_matches_pin"])

    main_src = (base / "source/guest/main.blood").read_text()
    code = C.strip_blood(main_src)
    code_no_comments = "\n".join(
        line for line in main_src.splitlines() if not line.lstrip().startswith("///")
    )
    constants = {
        "SLOT_A_OFF": const_u64(code_no_comments, "SLOT_A_OFF"),
        "SLOT_B_OFF": const_u64(code_no_comments, "SLOT_B_OFF"),
        "SCRATCH_BASE": const_u64(code_no_comments, "SCRATCH_BASE"),
        "SCRATCH_BYTES": const_u64(code_no_comments, "SCRATCH_BYTES"),
        "HANDOFF_SLICE_HEADER": const_u64(code_no_comments, "HANDOFF_SLICE_HEADER"),
        "BITMAP_VADDR": const_u64(code_no_comments, "BITMAP_VADDR"),
        "PASS_STATUS": const_u8(code_no_comments, "PASS_STATUS"),
    }
    want_consts = {
        "SLOT_A_OFF": slot_offsets[0],
        "SLOT_B_OFF": slot_offsets[1],
        "SCRATCH_BASE": scratch_lo,
        "SCRATCH_BYTES": scratch_hi - scratch_lo,
        "HANDOFF_SLICE_HEADER": hexint(layout["handoff"][0]) + 0x180,
        "BITMAP_VADDR": hexint(layout["bitmap"][0]),
        "PASS_STATUS": layout["pass_status"],
    }
    for name, want in want_consts.items():
        if constants[name] != want:
            raise C.OverlayError(f"source constant {name}={constants[name]:#x} != {want:#x}")
    checks.append("source_constants_match_pinned_layout")

    forbidden = (
        "Vec", "std.bytes", "std.os", "Libc", "std.sys", "syscall", "fsync",
        "file", "journal.append", "journal.begin", "journal.advance(",
        "journal.rollback(", "recovery.encode(", "recovery.simulate_torn_write(",
    )
    present = [tok for tok in forbidden if tok in code_no_comments]
    if present:
        raise C.OverlayError(f"forbidden allocation/host/storage tokens present: {present}")
    checks.append("guest_excludes_heap_host_and_disk_tokens")

    stripped = C.strip_blood(main_src)
    array_literals = re.findall(
        r"\blet\s+[A-Za-z_][A-Za-z0-9_]*\s*:\s*\[[^\]]+\]\s*=\s*\[", stripped
    )
    if array_literals:
        raise C.OverlayError(f"local stack array literals present: {array_literals}")
    checks.append("no_local_stack_array_literals")
    if not all(
        phrase in " ".join(
            line.lstrip("/ ").strip() for line in main_src.splitlines()
            if line.lstrip().startswith("///")
        )
        for phrase in ("only ordinary RAM bytes", "no block", "clearing RAM", "persistence")
    ):
        raise C.OverlayError("RAM vs disk/persistence scope labels missing")
    checks.append("ram_vs_disk_scope_labels_present")

    guest_funcs = C.parse_functions(main_src)
    staged_funcs: dict[str, list[str]] = {}
    for rel in ("guest/journal.blood", "guest/recovery.blood"):
        for name, bodies in C.parse_functions((base / "staging" / rel).read_text()).items():
            staged_funcs.setdefault(name, []).extend(bodies)
    guest_graph = call_graph(guest_funcs)
    guest_cycles = C.find_cycles(guest_graph)
    if guest_cycles:
        raise C.OverlayError(f"recursive guest call cycles: {guest_cycles}")
    combined = dict(guest_funcs)
    for name, bodies in staged_funcs.items():
        combined.setdefault(name, []).extend(bodies)
    combined_graph = call_graph(combined)
    call_re = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(")
    roots = sorted(guest_funcs)
    reachable: set[str] = set()
    queue = list(roots)
    while queue:
        node = queue.pop()
        if node in reachable:
            continue
        reachable.add(node)
        for m in call_re.finditer("\n".join(combined.get(node, []))):
            callee = m.group(1)
            if callee in combined and callee not in reachable:
                queue.append(callee)
    reachable_staged = sorted(n for n in reachable if n in staged_funcs)
    reachable_graph = {
        n: {c for c in combined_graph.get(n, set()) if c in reachable}
        for n in reachable
    }
    cycles = C.find_cycles(reachable_graph)
    if cycles:
        raise C.OverlayError(f"recursive reachable call cycles: {cycles}")
    checks.extend(["no_guest_call_cycles", "reachable_call_graph_acyclic"])
    if "run_scenario" not in guest_funcs or "main" not in guest_funcs:
        raise C.OverlayError("guest entry or scenario missing")

    image_info = check_v3_image(root, pins)
    checks.extend(image_info["checks"])

    pins_sha = C.sha256_file(base / "pins.json")
    storage_labels = layout["storage_scope"]
    return {
        "schema": "bloodos.journal-overlay.bounds.v1",
        "scope": {
            "kind": "static host checks plus published v3 boot-image page-table/TSS parse",
            "guest_runtime_verified": False,
            "compiled_frame_stack_verified": False,
            "deferred": "compiled guest frame sizes, runtime stack headroom, W^X emit check, "
                        "and QEMU exit 181 remain for the isolated gated run",
            "ram_vs_disk": "guest slots are volatile RAM only; no disk, block device, filesystem, "
                           "fsync ordering, reset persistence, or durability claim",
        },
        "pins_sha256": pins_sha,
        "pinned_files_checked": pinned,
        "layout": {
            "ranges_hex": {k: [f"{lo:#x}", f"{hi:#x}"] for k, (lo, hi) in parsed_ranges.items()},
            "rsp0": f"{rsp0:#x}",
            "entry_rsp": f"{entry_rsp:#x}",
            "available_stack_bytes_entry": avail_entry,
            "available_stack_bytes_rsp0": avail_rsp0,
            "scratch_bytes": scratch_hi - scratch_lo,
            "slot_offsets": slot_offsets,
            "slot_count": layout["slot_count"],
            "record_bytes": record_bytes,
            "used_slot_bytes": max_end,
            "source_constants": {k: f"{v:#x}" for k, v in constants.items()},
        },
        "storage": {
            "storage_scope": storage_labels,
            "slots": layout["slot_count"],
            "slot_bytes": record_bytes,
            "used_bytes": max_end,
            "scratch_bytes": scratch_hi - scratch_lo,
            "block_device": False,
            "filesystem": False,
            "fsync": False,
            "persistence_claim": False,
            "capacity_bound": "2 * 104 = 208 bytes inside 16384-byte non-stack scratch window",
        },
        "stack": {
            "guest_functions": len(guest_funcs),
            "max_guest_call_depth_functions": max_depth(guest_graph, roots),
            "reachable_staged_functions": len(reachable_staged),
            "recursive_cycles": [],
            "local_stack_array_literals": 0,
            "heap_or_allocation_tokens": [],
            "static_policy": "acyclic call graph, no local stack array literals, no heap/host/"
                             "disk tokens; runtime stack headroom deferred to gated run",
            "available_stack_bytes_rsp0": avail_rsp0,
            "available_stack_bytes_entry": avail_entry,
        },
        "v3_image": image_info,
        "checks_passed": len(checks),
        "checks": checks,
    }


def json_dump(doc: dict) -> str:
    return json.dumps(doc, indent=2, sort_keys=True) + "\n"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default=None)
    parser.add_argument("--base", default=None)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    try:
        base = Path(args.base).resolve() if args.base else BASE
        root = Path(args.root).resolve() if args.root else C.find_checkout_root(base)
        doc = compute_doc(root, base)
    except C.OverlayError as exc:
        print(f"check_bounds: FAIL: {exc}", file=sys.stderr)
        return 1
    out = BASE / "evidence/bounds.json"
    if args.check:
        if not out.is_file() or out.read_text() != json_dump(doc):
            print("check_bounds: FAIL: evidence/bounds.json stale or missing", file=sys.stderr)
            return 1
        print(
            "check_bounds: PASS "
            f"checks={doc['checks_passed']} storage_bytes={doc['storage']['used_bytes']}"
            f"/{doc['storage']['scratch_bytes']} "
            f"stack_available={doc['stack']['available_stack_bytes_entry']} "
            "scope=static+pinned-v3-layout RAM-only"
        )
        return 0
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json_dump(doc))
    print(
        f"check_bounds: wrote evidence/bounds.json checks={doc['checks_passed']} "
        f"storage_bytes={doc['storage']['used_bytes']}/{doc['storage']['scratch_bytes']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
