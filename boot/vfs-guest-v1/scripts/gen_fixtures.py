#!/usr/bin/env python3
"""Generate deterministic static negative/workspace fixtures for boot/vfs-guest-v1.

Lightweight, no Blood compiler/build/QEMU/Git/network/external scratch. The fixtures
model the pinned v3 reserved layout, derived per-image QEMU 10.2.1 multiboot
metadata tail page, bounded workspace validation with reservation ledger
(alignment/size/overflow/containment/overlap/collision), and failure-path ordering/
atomicity so the deferred gated build can be checked against stable expectations.
Supports --check (no writes).
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import geometry  # noqa: E402
import overlay_common as C  # noqa: E402

BASE = Path(__file__).resolve().parent.parent
FIX = BASE / "fixtures"
ROOT = BASE
while ROOT != Path("/") and not (ROOT / "components" / "vfs" / "vfs.blood").is_file():
    ROOT = ROOT.parent
if ROOT == Path("/"):
    raise SystemExit("gen_fixtures: checkout root not found")
GEN_REL = Path(__file__).resolve().relative_to(ROOT).as_posix()

U64_MAX = 0xFFFFFFFFFFFFFFFF
MIN_BYTES = 0x5000
MAX_BYTES = 0x7000
ALIGN = 16
CONTROLS = [
    (0x00100000, 0x00103000, "boot RX/RW/RX 3-page segment"),
    (0x01000000, 0x01007000, "page-table pages"),
    (0x02000000, 0x02005000, "normal absent guard + 4-page stack"),
    (0x02005000, 0x02006000, "handoff page"),
    (0x02006000, 0x02008000, "2-page bitmap backing"),
    (0x0200F000, 0x02014000, "exception absent guard + IST1 stack"),
    (0x00400000, 0x004012F0, "positive payload R segment"),
    (0x00402000, 0x00415D09, "positive payload RX segment"),
]
# Derive the QEMU 10.2.1 multiboot metadata tail page from the pinned v3 ELF's
# own PT_LOAD geometry (load_elf p_paddr/effective p_memsz + load_multiboot).
_V3_GEOM = geometry.derive_qemu((ROOT / "boot/out/v3/boot-image.elf").read_bytes())
_META_START, _META_END = _V3_GEOM["metadata_tail_page"]
assert (_META_START, _META_END) == (0x02014000, 0x02015000), _V3_GEOM
METADATA_CONTROLS = [
    (_META_START, _META_END,
     "actual QEMU multiboot metadata tail page (derived from pinned v3 ELF PT_LOAD geometry)"),
]
GUARD_PAGES = [
    ("0x02000000", "0x02001000", "normal stack absent guard"),
    ("0x0200F000", "0x02010000", "exception absent guard"),
]
# Derive canary/status bounds from the guest canary source and pinned emitter
# safe-fault handler statuses (the emitter source pin is checked here too).
GUEST_SRC = (BASE / "source" / "guest" / "main.blood").read_text(encoding="utf-8")
_EMITTER_SRC = (ROOT / "toolchain" / "boot_emit" / "main.blood").read_text(
    encoding="utf-8")
assert hashlib.sha256(_EMITTER_SRC.encode()).hexdigest() == \
    C.PRESERVED_V3["toolchain/boot_emit/main.blood"], "emitter source pin drift"
_CANARY = geometry.parse_guest_source_constants(GUEST_SRC)
CANARY_LOW = _CANARY["STACK_LOW"]
CANARY_TOP = _CANARY["STACK_TOP"]
CANARY_END = _CANARY["CANARY_END"]
CANARY_BYTE = _CANARY["CANARY_BYTE"]
assert (CANARY_LOW, CANARY_TOP) == (C.STACK_LOW, C.STACK_RSP0)
CANARY_MIN_USED = CANARY_TOP - (CANARY_END - 1)
CANARY_MIN_BUCKET = (CANARY_MIN_USED + 511) // 512
CANARY_MIN_STATUS = 64 + CANARY_MIN_BUCKET
_GUEST_FAILURES = geometry.parse_guest_failure_codes(GUEST_SRC)
assert _GUEST_FAILURES["need_codes"] == list(range(1, 68))
GUEST_FAILURE_MAX = max(_GUEST_FAILURES["all"])
FAULT_ALIAS_STATUSES = geometry.parse_emitter_fault_statuses(_EMITTER_SRC)
FAULT_ALIAS_MAX = max(FAULT_ALIAS_STATUSES)
# Statuses 65..73 alias guest failure/safe-fault classes or are below the
# canary-measurable minimum; only the alias-free band 74..80 is accepted.
MIN_PASS_STATUS = max(CANARY_MIN_STATUS, GUEST_FAILURE_MAX + 1,
                      FAULT_ALIAS_MAX + 1)
assert CANARY_MIN_STATUS == 68 and GUEST_FAILURE_MAX == 67
assert FAULT_ALIAS_MAX == 73 and MIN_PASS_STATUS == 74
# Corrected workspace: PT_STACK entries 32..38, above the exception guard+IST1
# stack and above the derived metadata tail page [0x02014000,0x02015000).
WS_BASE = 0x02020000
WS_END = 0x02027000
RESERVATION_CAPACITY = 8


def _int(v):
    return int(v, 16) if isinstance(v, str) else int(v)


def validate(ws: dict, controls: list[tuple[int, int, str]],
             metadata: list[tuple[int, int, str]] = ()):
    """Mirror of vfs.WorkspaceSpec.validate_with_ledger with deterministic ordering."""
    base = _int(ws["base"])
    nbytes = _int(ws["bytes"])
    align = _int(ws["alignment"])
    rs = _int(ws["reservation"]["start"])
    re_ = _int(ws["reservation"]["end"])
    if nbytes == 0:
        return "ZeroRange"
    if re_ <= rs:
        return "InvalidReservation"
    if align < ALIGN or (align & (align - 1)) != 0:
        return "InvalidAlignment"
    if (base & (align - 1)) != 0:
        return "UnalignedBase"
    if nbytes < MIN_BYTES:
        return "TooSmall"
    if nbytes > MAX_BYTES:
        return "TooLarge"
    if base > U64_MAX - nbytes:
        return "Overflow"
    end = base + nbytes
    if base < rs or end > re_:
        return "OutsideReservation"
    for start, stop, _ in controls:
        if stop <= start:
            return "InvalidReservedRange"
        if base < stop and start < end:
            return "OverlapsReserved"
    for start, stop, _ in metadata:
        if stop <= start:
            return "InvalidReservedRange"
        if base < stop and start < end:
            return "OverlapsReserved"
    return None


def spec(base=WS_BASE, nbytes=MAX_BYTES, alignment=ALIGN,
         res_start=WS_BASE, res_end=WS_END):
    return {
        "base": hex(base),
        "bytes": hex(nbytes),
        "alignment": hex(alignment),
        "reservation": {"start": hex(res_start), "end": hex(res_end)},
        "base_dec": base,
        "bytes_dec": nbytes,
        "alignment_dec": alignment,
        "reservation_dec": {"start": res_start, "end": res_end},
    }


def compact(s: dict) -> dict:
    return {k: s[k] for k in ("base", "bytes", "alignment", "reservation")}


def gen_workspace_cases():
    base = spec()
    cases = []

    def add(cid, ws, expected_error, note):
        exp = {"ok": True, "error": None} if expected_error is None else {
            "ok": False, "error": expected_error}
        got = validate(ws, CONTROLS, METADATA_CONTROLS)
        assert got == expected_error, (cid, got, expected_error)
        cases.append({"id": cid, "spec": compact(ws), "expected": exp, "note": note})

    add("valid_full_window", base, None,
        "full 7-page reserved workspace aligned 16")
    add("valid_minimal_span", spec(WS_BASE, MIN_BYTES, ALIGN, WS_BASE,
                                   WS_BASE + MIN_BYTES), None,
        "minimum conservative VFS span inside smaller explicit reservation")
    add("valid_page_alignment", spec(WS_BASE, MAX_BYTES, 0x1000),
        None, "alignment above minimum power-of-two accepted")

    add("zero_bytes", spec(nbytes=0), "ZeroRange", "zero-length range rejected first")
    add("alignment_zero", spec(alignment=0), "InvalidAlignment",
        "zero alignment rejected")
    add("alignment_below_min", spec(alignment=8), "InvalidAlignment",
        "alignment below 16 rejected")
    add("alignment_not_power_two", spec(alignment=24), "InvalidAlignment",
        "non-power-of-two alignment rejected")
    add("unaligned_base", spec(base=WS_BASE + 1), "UnalignedBase",
        "aligned required, base+1 rejected")
    add("too_small", spec(nbytes=MIN_BYTES - 1), "TooSmall",
        "one byte below conservative minimum rejected")
    add("too_large", spec(nbytes=MAX_BYTES + 1, res_end=WS_BASE + MAX_BYTES + 1),
        "TooLarge", "one byte above bounded maximum rejected")
    add("overflow", spec(base=0xFFFFFFFFFFFFFFF0, nbytes=MIN_BYTES,
                         res_start=0xFFFFFFFFFFFFFFF0, res_end=U64_MAX),
        "Overflow", "base + bytes wrap rejected before containment")
    add("invalid_reservation_empty", spec(res_start=WS_BASE, res_end=WS_BASE),
        "InvalidReservation", "empty reservation rejected")
    add("invalid_reservation_reversed", spec(res_start=WS_END, res_end=WS_BASE),
        "InvalidReservation", "reversed reservation rejected")
    add("outside_low", spec(base=0x02005000), "OutsideReservation",
        "workspace starts in handoff/reserved below reservation")
    add("outside_high", spec(res_start=WS_BASE, res_end=WS_BASE + MAX_BYTES - 0x1000),
        "OutsideReservation", "workspace end exceeds reservation end")

    for i, (start, stop, name) in enumerate(CONTROLS):
        add(f"overlap_control_{i}", spec(base=start, nbytes=MIN_BYTES,
                                         res_start=start, res_end=start + MIN_BYTES),
            "OverlapsReserved", f"aligned bounded span overlapping {name}")
    add("valid_abut_metadata_high", spec(base=0x02015000, nbytes=MIN_BYTES,
                                         res_start=0x02015000,
                                         res_end=0x02015000 + MIN_BYTES), None,
        "span abutting derived metadata tail page high end is accepted")
    add("metadata_start_overlap", spec(base=0x02014000, nbytes=MIN_BYTES,
                                       res_start=0x02014000,
                                       res_end=0x02014000 + MIN_BYTES),
        "OverlapsReserved", "span at actual metadata start rejected")
    add("normal_guard_overlap", spec(base=0x02000000, nbytes=MIN_BYTES,
                                     res_start=0x02000000, res_end=0x02000000 + MIN_BYTES),
        "OverlapsReserved", "workspace covering absent normal guard rejected")
    add("exception_guard_overlap", spec(base=0x0200F000, nbytes=MIN_BYTES,
                                        res_start=0x0200F000, res_end=0x0200F000 + MIN_BYTES),
        "OverlapsReserved", "workspace covering absent exception guard rejected")
    add("workspace_crosses_exception_guard",
        spec(base=0x0200A000, nbytes=0x7000, res_start=0x0200A000, res_end=0x02011000),
        "OverlapsReserved", "7-page span crossing absent exception guard rejected")
    add("bitmap_header_alias_overlap", spec(base=0x02006000, nbytes=MIN_BYTES,
                                            res_start=0x02006000, res_end=0x0200B000),
        "OverlapsReserved", "reserved bitmap/header page cannot host workspace/header")
    add("actual_metadata_alias", spec(base=0x02014000, nbytes=MAX_BYTES,
                                      res_start=0x02014000, res_end=0x0201B000),
        "OverlapsReserved", "workspace at actual metadata start aliases QEMU metadata")
    add("old_documented_window_free", spec(base=0x02008000, nbytes=MAX_BYTES,
                                           res_start=0x02008000, res_end=0x0200F000),
        None, "stale v2 documented window is free in v3; actual metadata is 0x02014000")
    add("metadata_window_partial_overlap", spec(base=0x02014ff0, nbytes=MIN_BYTES,
                                                res_start=0x02014ff0,
                                                res_end=0x02014ff0 + MIN_BYTES),
        "OverlapsReserved", "workspace overlapping metadata tail page end rejected")
    add("new_workspace_above_metadata_tail", spec(base=0x02020000, nbytes=MAX_BYTES,
                                                  res_start=0x02020000,
                                                  res_end=0x02027000), None,
        "new workspace lies above derived metadata tail page and avoids it")

    # Guest source controls reserve the full payload window via two static halves,
    # independent of per-image payload PT_LOADs; model that contract explicitly.
    guest_window_controls = CONTROLS[:6] + [
        (0x00400000, 0x00500000, "guest payload window lower half"),
        (0x00500000, 0x00600000, "guest payload window upper half"),
    ]
    gap_spec = spec(base=0x00420000, nbytes=MIN_BYTES, alignment=ALIGN,
                    res_start=0x00420000, res_end=0x00425000)
    got = validate(gap_spec, guest_window_controls, METADATA_CONTROLS)
    assert got == "OverlapsReserved", got
    cases.append({
        "id": "guest_source_full_window_payload_gap",
        "spec": compact(gap_spec),
        "controls_override": [[hex(a), hex(b), n] for a, b, n in guest_window_controls],
        "expected": {"ok": False, "error": "OverlapsReserved"},
        "note": "guest source full payload-window control reserves payload gaps beyond v3 exact payload segments",
    })

    # Invalid control table is accepted by the JSON schema via override; validated below.
    bad_controls = list(CONTROLS)
    bad_controls[0] = (0x1000, 0x1000, "invalid equal-end control")
    invalid_ctrl = base
    expected_error = validate(invalid_ctrl, bad_controls, METADATA_CONTROLS)
    assert expected_error == "InvalidReservedRange"
    cases.append({
        "id": "invalid_control_range",
        "spec": compact(invalid_ctrl),
        "controls_override": [[hex(a), hex(b), n] for a, b, n in bad_controls],
        "expected": {"ok": False, "error": "InvalidReservedRange"},
        "note": "invalid control range rejected deterministically",
    })

    return {
        "schema": 1,
        "lane": "vfs-guest-v1",
        "generator": GEN_REL,
        "constants": {
            "min_bytes": MIN_BYTES,
            "max_bytes": MAX_BYTES,
            "alignment": ALIGN,
            "control_count": len(CONTROLS),
            "metadata_control_count": len(METADATA_CONTROLS),
            "reservation_capacity": RESERVATION_CAPACITY,
        },
        "controls": [
            {"index": i, "start": hex(a), "end": hex(b), "note": n}
            for i, (a, b, n) in enumerate(CONTROLS)
        ],
        "metadata_controls": [
            {"index": i, "start": hex(a), "end": hex(b), "note": n}
            for i, (a, b, n) in enumerate(METADATA_CONTROLS)
        ],
        "precedence": [
            "ZeroRange", "InvalidReservation", "InvalidAlignment", "UnalignedBase",
            "TooSmall", "TooLarge", "Overflow", "OutsideReservation",
            "InvalidReservedRange", "OverlapsReserved",
        ],
        "cases": cases,
    }


def gen_layout():
    return {
        "schema": 1,
        "lane": "vfs-guest-v1",
        "generator": GEN_REL,
        "v3_pins": {
            "boot_expected_sha256sums": "321f39c9804e4aa9f41e1f9ce32a5cfac2c793468242b38b2f8d936f58355790",
            "boot_image_sha256": "bd5be4d7888dc06d13a9ee994e9e6b7d8874f5bdc48e47e38d82fcaf73190988",
            "kernel_payload_sha256": "67550f54014bd9b912189f5d5e02e71f7fc4b770f88b7f0af40bbd8917ba99a6",
            "toolchain_patch_sha256": "c2db3cd77746466da1dc0cbc3ac61bc13a0b77f99e3a80c8f4c6eb1a73c3e8e0",
        },
        "metadata_geometry": {
            "derivation": "QEMU 10.2.1 load_elf p_paddr/effective p_memsz + load_multiboot; option ROM final page-aligned FW_CFG_KERNEL_SIZE tail",
            "pinned_v3_elf_low": hex(_V3_GEOM["elf_low"]),
            "pinned_v3_elf_high": hex(_V3_GEOM["elf_high"]),
            "metadata_start": hex(_META_START),
            "metadata_tail_page": [hex(_META_START), hex(_META_END)],
            "filename_len_4089_pages": 1,
            "filename_len_4090_pages": 2,
        },
        "stack": {
            "low": "0x02001000",
            "rsp0": "0x02004ff0",
            "entry_rsp": "0x02004fe8",
            "top_rsp": "0x02004ff0",
            "rsp0_span_bytes": C.STACK_RSP0_SPAN_BYTES,
            "usable_entry_bytes": C.STACK_USABLE_ENTRY_BYTES,
            "entry_to_rsp0_bytes": C.STACK_ENTRY_TO_RSP0_BYTES,
            # Corrected payload-entry usable capacity (was 16368 RSP0 span in
            # frozen prior evidence, retained there unchanged).
            "available_bytes": C.STACK_USABLE_ENTRY_BYTES,
            "fixed_entry_root_overhead_bytes": C.STATIC_ENTRY_ROOT_OVERHEAD_BYTES,
            "fixed_stack_top_extra_bytes": C.STATIC_STACK_TOP_EXTRA_BYTES,
            "guard_below": ["0x02000000", "0x02001000"],
            "pages": 4,
        },
        "canary": {
            "low": hex(CANARY_LOW),
            "top": hex(CANARY_TOP),
            "end": hex(CANARY_END),
            "bytes": CANARY_END - CANARY_LOW,
            "byte": CANARY_BYTE,
        },
        "workspace": {
            "base": hex(WS_BASE),
            "end": hex(WS_END),
            "bytes": WS_END - WS_BASE,
            "alignment": ALIGN,
            "min_reserved_vfs_bytes": MIN_BYTES,
            "conservative_vfs_upper_bound_bytes": 19872,
            "headroom_min_bytes": WS_END - WS_BASE - 19872,
            "slice_header": {
                "addr": hex(WS_BASE),
                "bytes": 16,
                "overlaps_workspace_data": True,
                "overlaps_vfs_cell_data": False,
                "cell_base": hex(WS_BASE + 0x100),
                "note": "workspace-base 16-byte mutable slice header written via audited raw physical byte view; Vfs cell starts +0x100, disjoint from header; no reserved bitmap/handoff page alias",
            },
            "cell_base": hex(WS_BASE + 0x100),
            "cell_span_bytes": 0x7000 - 0x100,
            "pt_stack_entries": "32..38",
            "metadata_window_disjoint": True,
        },
        "metadata_window": {
            "start": hex(_META_START),
            "end": hex(_META_END),
            "note": METADATA_CONTROLS[0][2],
            "statically_reserved_by_v3": False,
            "reserved_by_ledger": True,
        },
        "reservation_ledger": {
            "capacity": RESERVATION_CAPACITY,
            "static_controls": len(CONTROLS),
            "metadata_controls": len(METADATA_CONTROLS),
            "workspace_reserved": True,
            "collision_error": "Overlap",
            "rollback_error": "RollbackMismatch",
            "workspace_collision_error": "OverlapsReserved",
        },
        "guard_pages": [
            {"start": a, "end": b, "note": n} for a, b, n in GUARD_PAGES
        ],
        "reserved_controls": [
            {"start": hex(a), "end": hex(b), "note": n} for a, b, n in CONTROLS
        ],
        "metadata_controls": [
            {"start": hex(a), "end": hex(b), "note": n} for a, b, n in METADATA_CONTROLS
        ],
        "actual_v3_reserved_source": "pinned boot/out/v3/boot-image.elf handoff page [0x2005000,0x2006000)+0x40 table; derived QEMU 10.2.1 metadata tail (stale v2 example in boot/MEMORY-HANDOFF.md:39 is not live placement)",
        "runtime_stack_bucket": {
            "encoding": "64 + ceil(used_bytes / 512)",
            "coordinate": "rsp0",
            # Genuine pass statuses must be canary-measurable (minimum 68) AND
            # disjoint from guest failure codes (need/main returns 1..67) and
            # boot safe-fault handler statuses (guard/PF/NP/GP/DF 64..70,72,73):
            "canary_min_status": CANARY_MIN_STATUS,
            "guest_failure_max_status": GUEST_FAILURE_MAX,
            "guest_failure_codes": _GUEST_FAILURES["all"],
            "fault_alias_statuses": FAULT_ALIAS_STATUSES,
            "fault_alias_max_status": FAULT_ALIAS_MAX,
            "alias_free_min_status": MIN_PASS_STATUS,
            "min_status": MIN_PASS_STATUS,
            "max_status": 80,
            "max_used_bytes": 16 * 512,
            "headroom_min_bytes":
                C.STACK_USABLE_ENTRY_BYTES - (16 * 512 - C.STACK_ENTRY_TO_RSP0_BYTES),
            "explicit_usable_minus_rsp0_bucket_upper_bytes":
                C.STACK_USABLE_ENTRY_BYTES - 16 * 512,
            "entry_coordinate_bucket_upper_bytes": 16 * 512 - C.STACK_ENTRY_TO_RSP0_BYTES,
            "basis_delta_bytes": C.STACK_ENTRY_TO_RSP0_BYTES,
        },
        "disassembly_limits": {
            "max_reachable_frame_bytes": 4096,
            "max_reachable_stack_sum_bytes": 8192,
            "max_copy_loop_bytes": 4096,
            "whole_vfs_copy_min_bytes": 17856,
            "require_zero_decoded_syscalls": True,
        },
    }


def gen_failure_paths():
    return {
        "schema": 1,
        "lane": "vfs-guest-v1",
        "generator": GEN_REL,
        "workspace_validation_before_access": True,
        "workspace_failures": [
            {"case": "zero_bytes", "error": "ZeroRange", "mutation": "none"},
            {"case": "invalid_reservation", "error": "InvalidReservation", "mutation": "none"},
            {"case": "bad_alignment", "error": "InvalidAlignment", "mutation": "none"},
            {"case": "unaligned_base", "error": "UnalignedBase", "mutation": "none"},
            {"case": "too_small", "error": "TooSmall", "mutation": "none"},
            {"case": "too_large", "error": "TooLarge", "mutation": "none"},
            {"case": "overflow", "error": "Overflow", "mutation": "none"},
            {"case": "outside_reservation", "error": "OutsideReservation", "mutation": "none"},
            {"case": "invalid_control", "error": "InvalidReservedRange", "mutation": "none"},
            {"case": "overlap_or_alias_control", "error": "OverlapsReserved", "mutation": "none"},
            {"case": "metadata_window_alias", "error": "OverlapsReserved", "mutation": "none"},
        ],
        "reservation_failures": [
            {"case": "invalid_range", "error": "InvalidRange", "preserves_ledger": True},
            {"case": "overlap_metadata", "error": "Overlap", "preserves_ledger": True},
            {"case": "overlap_static_control", "error": "Overlap", "preserves_ledger": True},
            {"case": "capacity_exhausted", "error": "Capacity", "preserves_ledger": True},
            {"case": "rollback_mismatch", "error": "RollbackMismatch", "preserves_ledger": True},
        ],
        "reservation_rollback": {
            "mark_restores_count": True,
            "clears_discarded_entries": True,
            "failed_reserve_leaves_ledger_unchanged": True,
            "workspace_reserve_rollback_re_reserve": True,
        },
        "init_in_place_failures": [
            {"condition": "owner == 0", "error": "InvalidPrincipal",
             "preserves_counts": True, "preserves_audit": True, "code": 60},
            {"condition": "invalid config limits", "error": "InvalidConfig",
             "preserves_counts": True, "preserves_audit": True, "code": 59},
        ],
        "init_in_place_preflight_order": [
            "validate owner != 0",
            "validate config bounds before mutation",
            "clear fixed tables in bounded loops",
            "install root mount/node/handle and counts 1/1/1",
        ],
        "operation_atomicity": {
            "mutating_ops": [
                "create_dir", "create_file", "create_symlink", "create_magic_link",
                "mount_dir", "grant", "close_handle", "open_path", "init_in_place",
            ],
            "preflight_before_first_mutation": True,
            "failed_operation_preserves_counts": True,
            "guard_errors": [
                "StaleHandle", "RevokedHandle", "WrongHolder", "RightMissing",
                "InvalidPrincipal", "InvalidRights", "RightsEscalation", "InvalidName",
                "NameTooLong", "InvalidSymlink", "InvalidPath", "PathTooLong",
                "AlreadyExists", "NodeLimit", "HandleLimit", "MountLimit",
                "GenerationExhausted", "InvalidConfig",
            ],
            "read_only_ops_never_mutate": [
                "counts_in_place", "config_in_place", "global_root_in_place",
                "resolve_path_in_place", "handle_info_in_place", "audit_in_place",
            ],
        },
        "aliasing_rules": [
            "workspace span rejected if overlapping actual v3 boot/tables/guard+stack/handoff/bitmap/exception guard+IST ranges; guest source reserves the full payload window [0x400000,0x600000) via two static halves while each image's handoff payload PT_LOAD tail is validated per image",
            "actual absent normal guard 0x02000000 and exception guard 0x0200f000 are excluded inside their reserved ranges; new workspace [0x02020000,0x02027000) lies above the derived metadata tail page [0x02014000,0x02015000)",
            "actual dynamic multiboot metadata tail page [0x02014000,0x02015000) is derived per ELF image from QEMU 10.2.1 load_multiboot placement (elf_low + TARGET_PAGE_ALIGN(elf_high - elf_low); option ROM copies final page-aligned FW_CFG_KERNEL_SIZE tail); the stale v2 example [0x02008000,0x0200f000) is free in v3; the reservation ledger reserves the derived tail page before workspace validation and rejects the actual metadata alias",
            "workspace-base 16-byte slice header and Vfs cell data (+0x100) are both inside caller workspace and disjoint; reserved bitmap/handoff pages are never used as slice-header aliases",
            "canary and Vfs sequential slice views share the workspace header address, never concurrently aliased",
            "single-level cells: [vfs.Vfs] direct slice storage avoids nested GuestCell field-projection copy lowering; Vfs values are borrowed in place, never copied by value",
            "reservation ledger reserve/rollback validate before mutation; failed collision/capacity/rollback leaves count and entries unchanged",
        ],
    }


def main(argv) -> int:
    check = "--check" in argv[1:]
    if any(a not in ("--check",) for a in argv[1:]):
        print("usage: gen_fixtures.py [--check]", file=sys.stderr)
        return 2
    outputs = {
        "workspace-cases.json": gen_workspace_cases(),
        "layout.json": gen_layout(),
        "failure-paths.json": gen_failure_paths(),
    }
    manifest = []
    rendered = {}
    for name, doc in outputs.items():
        data = json.dumps(doc, indent=2, sort_keys=False) + "\n"
        rendered[name] = data
        manifest.append(f"{hashlib.sha256(data.encode()).hexdigest()}  {name}")
    manifest_text = "\n".join(manifest) + "\n"
    if check:
        for name, data in rendered.items():
            path = FIX / name
            if not path.is_file() or path.read_text(encoding="utf-8") != data:
                print(f"gen_fixtures: FAIL fixture drift: {name}", file=sys.stderr)
                return 1
        mpath = FIX / "MANIFEST.sha256"
        if not mpath.is_file() or mpath.read_text(encoding="utf-8") != manifest_text:
            print("gen_fixtures: FAIL fixture manifest drift", file=sys.stderr)
            return 1
        print(f"gen_fixtures: CHECK PASS {len(outputs)} fixtures")
        return 0
    FIX.mkdir(parents=True, exist_ok=True)
    for name, data in rendered.items():
        (FIX / name).write_text(data, encoding="utf-8")
    (FIX / "MANIFEST.sha256").write_text(manifest_text, encoding="utf-8")
    print(f"gen_fixtures: wrote {len(outputs)} fixtures and MANIFEST.sha256")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
