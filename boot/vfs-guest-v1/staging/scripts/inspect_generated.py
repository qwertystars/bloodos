#!/usr/bin/env python3
"""Pre-QEMU inspection of generated guest payload/disassembly and workspace/stack.

Additive overlay-local pre-QEMU inspection for boot/vfs-guest-v1. Fails closed on
missing or inconsistent generated artifacts, records actual decoded copy loops,
slice-header address references, bitmap/header write shape, derives QEMU 10.2.1
multiboot metadata placement independently from BOTH the actual generated guest
ELF image and the pinned v3 boot image, validates workspace/reservation-ledger
bounds, and checks reconciled static stack bounds BEFORE any QEMU run. No
compiler/QEMU/network is used here.
"""
from __future__ import annotations

import hashlib
import json
import re
import struct
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import geometry  # noqa: E402
import overlay_common as C  # noqa: E402

INSN_RE = re.compile(r"^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}\s)+)\s*(.*?)\s*$")


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def overlap(a, b):
    return a[0] < b[1] and b[0] < a[1]


def validate_cross_image_static(guest_handoff, guest_pt, v3_handoff, v3_pt) -> None:
    """Shared fixed boot ranges, bootstrap pair, and PT_STACK must match pinned v3.

    The final handoff ranges are payload-specific PT_LOAD spans (the boot emitter
    appends one range per input payload segment); they are validated against the
    guest image's own payload PT_LOADs, never pinned to the v3 kernel payload.
    """
    guest_ranges = [tuple(r) for r in guest_handoff["ranges"]]
    v3_ranges = [tuple(r) for r in v3_handoff["ranges"]]
    assert len(guest_ranges) >= 6 and len(v3_ranges) >= 6, \
        "handoff reserved range table shorter than fixed v3 system ranges"
    assert guest_ranges[:6] == v3_ranges[:6], \
        "guest ELF fixed handoff reserved ranges differ from v3"
    assert guest_handoff["qwords_at_0x2005098"] == \
        v3_handoff["qwords_at_0x2005098"], \
        "guest ELF handoff bootstrap pair differs from v3"
    assert guest_pt["absent_indices"] == v3_pt["absent_indices"], \
        "guest ELF PT_STACK absent guards differ from v3"
    assert [tuple(g) for g in guest_pt["guards"]] == \
        [tuple(g) for g in v3_pt["guards"]], \
        "guest ELF PT_STACK guards differ from v3"
    assert [tuple(r) for r in guest_pt["present_ranges"]] == \
        [tuple(r) for r in v3_pt["present_ranges"]], \
        "guest ELF PT_STACK present ranges differ from v3"


def inspect_bundle(base, art, payload_path, image_path, dis_path) -> dict:
    """Pure recomputable inspection; no writes. Returns the evidence document."""
    base = Path(base).resolve()
    art = Path(art).resolve()
    payload_path = Path(payload_path).resolve()
    image_path = Path(image_path).resolve()
    dis_path = Path(dis_path).resolve()
    for p in (payload_path, image_path, dis_path):
        assert p.is_file(), f"missing generated artifact {p}"

    root = base
    while root != Path("/") and not (root / "components" / "vfs" / "vfs.blood").is_file():
        root = root.parent
    assert (root / "boot/out/v3/boot-image.elf").is_file(), "checkout root not found"

    layout = json.loads((base / "fixtures/layout.json").read_text(encoding="utf-8"))
    dis = json.loads(dis_path.read_text(encoding="utf-8"))
    payload = payload_path.read_bytes()
    image = image_path.read_bytes()
    guest_src = (base / "source/guest/main.blood").read_text(encoding="utf-8")
    consts = geometry.parse_guest_source_constants(guest_src)

    # 1. Actual generated copies: every reachable constant copy loop.
    loops = [
        {"function": c["function"], "at": c["at"], "count": c["count"],
         "bytes": c["bytes"], "kind": c["kind"]}
        for c in dis["copy_loops"] if c["reachable"]
    ]
    loops.sort(key=lambda c: (-c["bytes"], c["function"], c["at"]))
    whole = [c for c in loops
             if c["bytes"] >= layout["disassembly_limits"]["whole_vfs_copy_min_bytes"]]
    assert not whole, f"whole-Vfs-scale reachable copy loops: {whole}"

    # 2. Slice operations / header and bitmap address references in decoded code.
    dis_text = subprocess.check_output(["objdump", "-d", str(payload_path)], text=True)
    insns = []
    for line in dis_text.splitlines():
        m = INSN_RE.match(line)
        if not m:
            continue
        addr = int(m.group(1), 16)
        raw = [int(x, 16) for x in m.group(2).split()]
        asm = m.group(3).strip()
        if asm:
            insns.append({"addr": addr, "raw": raw, "asm": asm})
    assert insns, "objdump produced no instructions"
    assert dis.get("decoded_syscall_instructions") == 0, "decoded syscall present"

    targets = {
        "bitmap_base_2006000": "0x2006000",
        "handoff_2005000": "0x2005000",
        "metadata_window": hex(consts["METADATA_WINDOW_START"]),
        "workspace_base_header": hex(consts["WORKSPACE_HEADER"]),
        "cell_base": hex(consts["CELL_BASE"]),
        "workspace_end": hex(consts["WORKSPACE_END"]),
    }
    refs = {k: [] for k in targets}
    for ins in insns:
        low = ins["asm"].lower()
        for name, lit in targets.items():
            if lit in low or lit[2:] in low.replace("0x", ""):
                refs[name].append({"at": hex(ins["addr"]), "asm": ins["asm"]})
        # Direct memory-immediate stores to reserved bitmap page are forbidden.
        if re.search(r"mov[a-z]*\s+\$?[-0-9a-fx%]+,\s*0x0*2006[0-9a-f]{3}", low):
            raise AssertionError(
                f"direct store to reserved bitmap page at {ins['addr']:#x}: {ins['asm']}")
        if re.search(r"stos[a-z]*", low) and "2006" in low:
            raise AssertionError(
                f"string store references bitmap at {ins['addr']:#x}: {ins['asm']}")

    # 3. Per-image geometry and source/fixture consistency (actual guest ELF).
    kernel_filename_len = len(str(image_path))
    guest_check = geometry.validate_image_layout(
        image, consts, kernel_filename_len=kernel_filename_len)
    assert guest_check["ok"], \
        f"guest image/geometry/source check failed: {guest_check['problems']}"
    guest_geom = guest_check["geometry"]
    guest_handoff = guest_check["handoff"]
    guest_pt = guest_check["pt_stack"]
    meta = tuple(guest_geom["metadata_tail"])
    meta_page = tuple(guest_geom["metadata_tail_page"])

    boot_path = root / "boot/out/v3/boot-image.elf"
    pins = {}
    for line in (root / "boot/expected-sha256sums.v3").read_text().splitlines():
        if line.strip():
            d, n = line.split(None, 1)
            pins[n.strip()] = d
    assert pins["boot-image.elf"] == sha(boot_path), "v3 image pin drift"
    v3_bytes = boot_path.read_bytes()
    v3_parsed = geometry.parse_elf32(v3_bytes)
    v3_geom = geometry.derive_qemu(v3_parsed)
    v3_handoff = geometry.derive_handoff(v3_bytes, v3_parsed)
    v3_pt = geometry.derive_pt_stack(v3_bytes, v3_parsed)
    validate_cross_image_static(guest_handoff, guest_pt, v3_handoff, v3_pt)
    assert v3_geom["metadata_tail_page"] == list(meta_page), \
        f"v3/guest metadata placement mismatch: {v3_geom} vs {guest_geom}"
    assert layout["metadata_window"]["start"] == hex(guest_geom["metadata_start"]), \
        "fixture metadata start does not match actual guest ELF geometry"
    assert layout["metadata_window"]["end"] == hex(meta[1]), \
        "fixture metadata end does not match actual guest ELF geometry"
    assert layout["workspace"]["base"] == hex(consts["WORKSPACE_BASE"]) and \
        layout["workspace"]["end"] == hex(consts["WORKSPACE_END"]), \
        "fixture workspace does not match guest source"
    wbase, wend = consts["WORKSPACE_BASE"], consts["WORKSPACE_END"]
    hdr = consts["WORKSPACE_HEADER"]
    cell = consts["CELL_BASE"]
    ws_span = (wbase, wend)
    hdr_span = (hdr, hdr + 16)
    assert not overlap(ws_span, meta), "workspace overlaps derived guest metadata tail"
    assert not overlap(hdr_span, meta), "header overlaps derived guest metadata tail"
    assert not overlap(ws_span, meta_page), "workspace overlaps derived metadata page"
    assert not overlap(hdr_span, meta_page), "header overlaps derived metadata page"
    for ranges, label in ((v3_handoff["ranges"], "v3"),
                          (guest_handoff["ranges"], "guest")):
        for r in ranges:
            assert not overlap(ws_span, tuple(r)), \
                f"workspace overlaps v3 reserved range {r}" if label == "v3" else \
                f"workspace overlaps guest reserved range {r}"
            assert not overlap(hdr_span, tuple(r)), \
                f"header overlaps v3 reserved range {r}" if label == "v3" else \
                f"header overlaps guest reserved range {r}"
        assert not any(overlap(meta, tuple(r)) for r in ranges), \
            f"derived metadata unexpectedly statically reserved in {label}"
    for guards, label in ((v3_pt["guards"], "v3"), (guest_pt["guards"], "guest")):
        for g in guards:
            assert not overlap(ws_span, tuple(g)), \
                f"workspace overlaps v3 absent guard {g}" if label == "v3" else \
                f"workspace overlaps guard {g}"
            assert not overlap(hdr_span, tuple(g)), \
                f"header overlaps v3 absent guard {g}" if label == "v3" else \
                f"header overlaps guard {g}"
    for present, label in ((v3_pt["present_ranges"], "v3"),
                           (guest_pt["present_ranges"], "guest")):
        assert any(geometry.contains(tuple(p), ws_span) for p in present), \
            f"workspace not present in {label} PT_STACK"
        assert any(geometry.contains(tuple(p), meta) for p in present), \
            f"metadata tail not present in {label} PT_STACK"

    # Header write shape: guest source writes two u64 LE words at workspace base
    # using the read-only handoff range-table pair bootstrap.
    src_controls_match = re.search(
        r"priv fn reserved_controls\(\)\s*->\s*\[vfs\.ReservedRange; 8\]\s*\{(.*?)\n\}",
        guest_src, re.S)
    src_control_pairs = [
        (int(a, 16), int(b, 16)) for a, b in re.findall(
            r"vfs\.ReservedRange \{ start: 0x([0-9a-fA-F]+)u64, end: 0x([0-9a-fA-F]+)u64 \}",
            src_controls_match.group(1) if src_controls_match else "")
    ]
    guest_controls_equal = (
        len(src_control_pairs) == 8
        and list(src_control_pairs[:6]) == [tuple(r) for r in v3_handoff["ranges"][:6]]
        and geometry.payload_window_controls_valid(src_control_pairs[6:])
    )
    assert guest_controls_equal, \
        "guest reserved_controls fixed system ranges differ from v3 or do not cover full payload window"
    assert "write_slice_header(WORKSPACE_HEADER, CELL_BASE, 1u64)" in guest_src
    assert "phys_words_mut_at<vfs.Vfs>(WORKSPACE_HEADER)" in guest_src
    assert "write_slice_header(WORKSPACE_HEADER, STACK_LOW, CANARY_LEN)" in guest_src
    assert "ReservationLedger.reserve(" in guest_src
    assert "ReservationLedger.rollback_to(" in guest_src
    assert "WorkspaceSpec.validate_with_ledger(" in guest_src
    assert consts["HEADER_SLICE_BASE"] == guest_handoff["qwords_at_0x2005098"][0]
    assert refs["workspace_base_header"], "workspace header address not materialized in code"
    assert refs["cell_base"], "cell base address not materialized in code"
    for bitmap_ref in refs["bitmap_base_2006000"]:
        a = bitmap_ref["asm"]
        assert not re.match(r"^mov[a-z]*\s+%[a-z0-9]+,\s*\(0x", a), \
            f"store to bitmap base at {bitmap_ref['at']}: {a}"

    # 4. Stack: static frame/outgoing/path bounds and reconciled v3 bases.
    frames = dis["frames"]
    reach = dis["reachable_frames"]
    max_frame = max(frames.values())
    max_reach_frame = max(reach.values())
    upper = dis["reachable_stack_sum_upper_bound_bytes"]
    limits = layout["disassembly_limits"]
    assert max_reach_frame <= limits["max_reachable_frame_bytes"]
    assert upper <= limits["max_reachable_stack_sum_bytes"]
    assert dis["cyclic_call_edges_skipped"] is False
    usable = layout["stack"]["usable_entry_bytes"]
    rsp0_span = layout["stack"]["rsp0_span_bytes"]
    assert usable == C.STACK_USABLE_ENTRY_BYTES == 16360
    assert rsp0_span == C.STACK_RSP0_SPAN_BYTES == 16368
    assert layout["stack"]["available_bytes"] == usable
    budget_upper = layout["runtime_stack_bucket"]["max_used_bytes"]
    acct = C.stack_accounting(upper, budget_upper)
    headroom = acct["static_headroom_entry_bytes"]
    assert headroom > 0, "static stack upper bound exceeds v3 stack"
    assert acct["static_stack_top_footprint_bytes"] <= rsp0_span, \
        "static stack footprint exceeds RSP0 span"
    assert acct["conservative_headroom_bytes"] >= \
        layout["runtime_stack_bucket"]["headroom_min_bytes"], \
        "conservative stack headroom below layout minimum"
    assert acct["runtime_headroom_bytes"] >= \
        layout["runtime_stack_bucket"]["headroom_min_bytes"], \
        "runtime stack headroom below layout minimum"
    big_frames = sorted(
        ({"function": k, "frame_bytes": frames[k],
          "outgoing": dis["frame_details"][k]["max_outgoing_stack_bytes"],
          "reserves": dis["frame_details"][k]["reserves"]}
         for k in frames if frames[k] >= 256),
        key=lambda d: (-d["frame_bytes"], d["function"]))

    # 5. Image/payload integrity summary.
    assert image[:4] == b"\x7fELF" and image[4] == 1
    assert payload[:4] == b"\x7fELF" and payload[4] == 2

    out = {
        "schema": 1,
        "scope": "pre-QEMU generated-artifact inspection; no execution",
        "payload_sha256": sha(payload_path),
        "image_sha256": sha(image_path),
        "disassembly_sha256": sha(dis_path),
        "decoded_syscall_instructions": dis["decoded_syscall_instructions"],
        "generated_copies": {
            "reachable_copy_loops": loops,
            "max_reachable_copy_loop_bytes": dis["max_reachable_copy_loop_bytes"],
            "max_all_copy_loop_bytes": dis["max_all_copy_loop_bytes"],
            "whole_vfs_scale_reachable": whole,
        },
        "slice_and_header": {
            "workspace_header": hex(hdr),
            "cell_base": hex(cell),
            "header_write_sites": refs["workspace_base_header"],
            "cell_base_ref_sites": refs["cell_base"],
            "bitmap_base_refs": refs["bitmap_base_2006000"],
            "handoff_refs": refs["handoff_2005000"],
            "metadata_window_refs": refs["metadata_window"],
            "workspace_end_refs": refs["workspace_end"],
            "direct_bitmap_writes": 0,
            "source_write_slice_header_literal": True,
        },
        "workspace_reservations": {
            "workspace": [hex(wbase), hex(wend)],
            "header": [hex(hdr), hex(hdr + 16)],
            "v3_reserved_ranges": [[hex(a), hex(b)] for a, b in v3_handoff["ranges"]],
            "guest_reserved_ranges": [
                [hex(a), hex(b)] for a, b in guest_handoff["ranges"]],
            "v3_absent_ground_guards": [[hex(a), hex(b)] for a, b in v3_pt["guards"]],
            "guest_absent_ground_guards": [
                [hex(a), hex(b)] for a, b in guest_pt["guards"]],
            "metadata_window": [hex(meta[0]), hex(meta[1])],
            "metadata_tail_page": [hex(meta_page[0]), hex(meta_page[1])],
            "metadata_geometry": {
                "source": "actual guest-vfs-image.elf + v3 boot-image.elf independently",
                "guest_elf_low": hex(guest_geom["elf_low"]),
                "guest_elf_high": hex(guest_geom["elf_high"]),
                "v3_elf_low": hex(v3_geom["elf_low"]),
                "v3_elf_high": hex(v3_geom["elf_high"]),
                "qemu_kernel_filename_len": kernel_filename_len,
                "guest_metadata_tail": [hex(x) for x in guest_geom["metadata_tail"]],
                "v3_metadata_tail_page": [hex(x) for x in v3_geom["metadata_tail_page"]],
            },
            "metadata_window_statically_reserved": False,
            "workspace_overlaps_reserved": False,
            "workspace_overlaps_guards": False,
            "workspace_overlaps_metadata_window": False,
            "guest_controls_equal_actual": guest_controls_equal,
            "reservation_ledger": {
                "capacity": 8,
                "collision_error": "Overlap",
                "rollback_error": "RollbackMismatch",
                "workspace_collision_error": "OverlapsReserved",
            },
        },
        "stack": {
            "function_count": dis["function_count"],
            "reachable_function_count": dis["reachable_function_count"],
            "max_frame_bytes": max_frame,
            "max_reachable_frame_bytes": max_reach_frame,
            "max_outgoing_stack_bytes": dis["max_outgoing_stack_bytes"],
            "reachable_stack_sum_upper_bound_bytes": upper,
            "static_entry_footprint_bytes": acct["static_entry_footprint_bytes"],
            "static_stack_top_footprint_bytes": acct["static_stack_top_footprint_bytes"],
            "reachable_stack_path": dis["reachable_stack_path"],
            "reachable_stack_path_frames": dis["reachable_stack_path_frames"],
            "estimated_call_overhead_bytes": dis["estimated_call_overhead_bytes"],
            "v3_stack_usable_entry_bytes": usable,
            "v3_stack_rsp0_span_bytes": rsp0_span,
            "v3_stack_available_bytes": usable,
            "entry_to_rsp0_bytes": C.STACK_ENTRY_TO_RSP0_BYTES,
            "static_headroom_bytes": headroom,
            "static_headroom_entry_bytes": acct["static_headroom_entry_bytes"],
            "static_headroom_rsp0_bytes": acct["static_headroom_rsp0_bytes"],
            "conservative_headroom_bytes": acct["conservative_headroom_bytes"],
            "runtime_bucket_uncertainty_bytes": 512,
            "runtime_budget_bucket_upper_rsp0_bytes": budget_upper,
            "runtime_budget_bucket_upper_entry_bytes":
                acct["runtime_bucket_upper_entry_bytes"],
            "explicit_usable_minus_rsp0_bucket_bytes":
                acct["explicit_usable_minus_rsp0_bucket_bytes"],
            "runtime_budget_headroom_bytes": acct["runtime_headroom_bytes"],
            "frames_ge_256": big_frames,
        },
        "pass": True,
    }
    return out


def main(argv):
    if len(argv) != 6:
        print("usage: inspect_generated.py BASE ART PAYLOAD IMAGE DISASSEMBLY", file=sys.stderr)
        return 2
    base = Path(argv[1]).resolve()
    art = Path(argv[2]).resolve()
    payload_path = Path(argv[3]).resolve()
    image_path = Path(argv[4]).resolve()
    dis_path = Path(argv[5]).resolve()
    dest = art / "inspection-before-qemu.json"
    # Never leave a stale PASS output from an earlier run if this run fails.
    if dest.exists():
        dest.unlink()
    tmp_dest = art / ".inspection-before-qemu.json.tmp"
    if tmp_dest.exists():
        tmp_dest.unlink()
    for p in (payload_path, image_path, dis_path):
        assert p.is_file(), f"missing generated artifact {p}"
    out = inspect_bundle(base, art, payload_path, image_path, dis_path)
    tmp_dest.write_text(
        json.dumps(out, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    tmp_dest.replace(dest)
    st = out["stack"]
    wr = out["workspace_reservations"]
    print("inspect_generated: PASS "
          f"copies={len(out['generated_copies']['reachable_copy_loops'])} "
          f"max_copy={out['generated_copies']['max_reachable_copy_loop_bytes']} "
          f"header_refs={len(out['slice_and_header']['header_write_sites'])} "
          f"bitmap_refs={len(out['slice_and_header']['bitmap_base_refs'])} "
          f"max_frame={st['max_reachable_frame_bytes']} "
          f"stack_upper={st['reachable_stack_sum_upper_bound_bytes']} "
          f"usable={st['v3_stack_usable_entry_bytes']} "
          f"headroom={st['static_headroom_bytes']} "
          f"metadata={wr['metadata_window'][0]}..{wr['metadata_window'][1]}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv))
    except AssertionError as exc:
        print(f"inspect_generated: FAIL: {exc}", file=sys.stderr)
        raise SystemExit(1)
