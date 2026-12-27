#!/usr/bin/env python3
"""Generate deterministic negative mutation fixtures for boot/vfs-guest-v1 tests.

Host-side only; no Blood compiler/build/QEMU/Git/network. The generated JSON specs
describe concrete mutations that the layout/workspace-guard and disassembly/copy/
bitmap/guard validators must reject. Supports --check (no writes).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
OUT = BASE / "tests" / "negative-fixtures"


def layout_mutations() -> dict:
    return {
        "schema": 1,
        "target": "fixtures/layout.json -> check_evidence.validate_layout",
        "mutations": [
            {
                "id": "workspace_base_outside_scratch_window",
                "set": {"workspace.base": "0x2005000", "workspace.end": "0x200c000"},
                "expected_error": "workspace not moved above actual QEMU multiboot metadata window",
            },
            {
                "id": "workspace_bitmap_page_outside_scratch_window",
                "set": {"workspace.base": "0x2006000", "workspace.end": "0x200d000"},
                "expected_error": "workspace not moved above actual QEMU multiboot metadata window",
            },
            {
                "id": "workspace_overlaps_reserved_handoff_range",
                "mutate": "append_reserved_on_workspace",
                "range": ["0x201f000", "0x2021000"],
                "expected_error": "workspace overlaps actual v3 reserved range",
            },
            {
                "id": "workspace_overlaps_reserved_bitmap_range",
                "mutate": "append_reserved_on_workspace",
                "range": ["0x2026000", "0x2028000"],
                "expected_error": "workspace overlaps actual v3 reserved range",
            },
            {
                "id": "workspace_overlaps_reserved_exception_guard_stack",
                "mutate": "append_reserved_on_workspace",
                "range": ["0x201e000", "0x2022000"],
                "expected_error": "workspace overlaps actual v3 reserved range",
            },
            {
                "id": "workspace_overlaps_guard_without_reserved_overlap",
                "mutate": "append_guard_on_workspace",
                "range": ["0x2020000", "0x2021000"],
                "expected_error": "workspace overlaps actual v3 absent guard",
            },
            {
                "id": "header_aliases_reserved_bitmap",
                "set": {"workspace.slice_header.addr": "0x2006000"},
                "expected_error": "slice header must live at workspace base",
            },
            {
                "id": "header_aliases_cell_data",
                "set": {"workspace.cell_base": "0x2020080"},
                "expected_error": "cell base must be workspace base + 0x100",
            },
            {
                "id": "metadata_window_start_drift",
                "set": {"metadata_window.start": "0x2015000"},
                "expected_error": "layout metadata_window does not match actual derived metadata tail page",
            },
            {
                "id": "metadata_window_end_drift",
                "set": {"metadata_window.end": "0x2016000"},
                "expected_error": "layout metadata_window does not match actual derived metadata tail page",
            },
            {
                "id": "metadata_controls_drift",
                "set": {"metadata_controls.0.end": "0x2016000"},
                "expected_error": "layout metadata_controls != derived metadata tail page",
            },
            {
                "id": "metadata_window_reservation_flag_drift",
                "set": {"metadata_window.reserved_by_ledger": False},
                "expected_error": "layout metadata_window reservation flags drifted",
            },
            {
                "id": "metadata_window_static_flag_drift",
                "set": {"metadata_window.statically_reserved_by_v3": True},
                "expected_error": "layout metadata_window reservation flags drifted",
            },
            {
                "id": "reservation_ledger_capacity_drift",
                "set": {"reservation_ledger.capacity": 7},
                "expected_error": "layout reservation_ledger contract drift",
            },
            {
                "id": "guest_workspace_constant_drift",
                "mutate": "guest_constant_replace",
                "expected_error": "",
            },
            {
                "id": "guest_metadata_constant_drift",
                "mutate": "guest_metadata_constant_replace",
                "expected_error": "guest metadata window constants differ",
            },
            {
                "id": "guest_reservation_phase_missing",
                "mutate": "guest_remove_reservation_phase",
                "expected_error": "reservation validation not before first slice header write",
            },
            {
                "id": "guest_slice_header_callsite_aliases_bitmap",
                "mutate": "guest_slice_header_callsite_replace",
                "expected_error": "guest missing workspace-base header bootstrap call",
            },
            {
                "id": "guest_direct_vfs_slice_declaration_missing",
                "mutate": "guest_remove_cells_decl",
                "expected_error": "guest missing direct single-level [vfs.Vfs] slice declaration",
            },
            {
                "id": "guest_reserved_controls_missing_guard",
                "mutate": "guest_remove_control_entry",
                "expected_error": "guest reserved_controls != actual v3 handoff ranges",
            },
            {
                "id": "guard_fixture_drift",
                "mutate": "guard_pages_drift",
                "expected_error": "layout guard_pages != actual v3 PT_STACK absent guards",
            },
            {
                "id": "stack_rsp0_span_drift",
                "set": {"stack.rsp0_span_bytes": 16360},
                "expected_error": "stack rsp0 span drift",
            },
            {
                "id": "stack_usable_entry_drift",
                "set": {"stack.usable_entry_bytes": 16368},
                "expected_error": "stack usable entry capacity drift",
            },
            {
                "id": "stack_available_mixed_basis",
                "set": {"stack.available_bytes": 16368},
                "expected_error": "stack available_bytes must be payload usable entry capacity 16360",
            },
            {
                "id": "stack_fixed_entry_root_overhead_drift",
                "set": {"stack.fixed_entry_root_overhead_bytes": 24},
                "expected_error": "stack fixed entry root overhead drift",
            },
            {
                "id": "stack_fixed_stack_top_extra_drift",
                "set": {"stack.fixed_stack_top_extra_bytes": 16},
                "expected_error": "stack fixed STACK_TOP extra overhead drift",
            },
            {
                "id": "runtime_headroom_min_drift",
                "set": {"runtime_stack_bucket.headroom_min_bytes": 8184},
                "expected_error": "runtime headroom minimum drift",
            },
            {
                "id": "runtime_basis_delta_drift",
                "set": {"runtime_stack_bucket.basis_delta_bytes": 0},
                "expected_error": "runtime basis delta drift",
            },
        ],
    }


def disassembly_mutations(evidence_dis: dict) -> dict:
    frames = evidence_dis["frames"]
    reachable = evidence_dis["reachable_functions"]
    path = evidence_dis["reachable_stack_path"]
    non_path = next(f for f in reachable if f not in path)
    path_fn = next(f for f in path if frames[f] == min(frames[x] for x in path))
    return {
        "schema": 1,
        "target": "evidence/prior-attempt-20/disassembly.json -> check_evidence.validate_disassembly",
        "mutations": [
            {"id": "decoded_syscall_present", "op": "set",
             "path": ["decoded_syscall_instructions"], "value": 1,
             "expected_error": "decoded syscall instruction count nonzero"},
            {"id": "whole_vfs_scale_copy_reachable", "op": "append_copy_loop",
             "bytes": 17856, "expected_error": "copy loop"},
            {"id": "copy_loop_over_limit", "op": "append_copy_loop",
             "bytes": 4097, "expected_error": "copy loop"},
            {"id": "reachable_frame_over_limit", "op": "bump_frame", "function": non_path,
             "delta": 4097, "expected_error": "frame"},
            {"id": "reachable_stack_upper_over_limit", "op": "bump_frame", "function": path_fn,
             "delta": 800, "expected_error": "stack upper bound"},
            {"id": "cyclic_call_edges_skipped", "op": "set",
             "path": ["cyclic_call_edges_skipped"], "value": True,
             "expected_error": "cyclic call edges skipped"},
            {"id": "string_copy_hazard", "op": "set", "path": ["string_copy_hazards"],
             "value": [{"at": "0x0", "asm": "rep movsb"}],
             "expected_error": "string copy hazards present"},
            {"id": "unresolved_indirect_call", "op": "set",
             "path": ["unresolved_indirect_calls"], "value": ["0x0"],
             "expected_error": "unresolved indirect calls present"},
            {"id": "schema_drift", "op": "set", "path": ["schema"], "value": 1,
             "expected_error": "report schema must be 2"},
            {"id": "limits_drift", "op": "set", "path": ["limits", "max_copy_loop_bytes"],
             "value": 8192, "expected_error": "disassembly limits drift"},
            {"id": "frame_detail_sum_mismatch", "op": "set",
             "path": ["frame_details", path_fn, "frame_bytes"],
             "value": evidence_dis["frame_details"][path_fn]["frame_bytes"] + 1,
             "expected_error": "frame detail sum mismatch"},
            {"id": "reachable_frame_count_mismatch", "op": "set",
             "path": ["reachable_function_count"], "value": len(reachable) + 1,
             "expected_error": "reachable function"},
            {"id": "max_frame_arithmetic_mismatch", "op": "set",
             "path": ["max_frame_bytes"], "value": max(frames.values()) + 1,
             "expected_error": "max_frame_bytes not max"},
        ],
        "valid_control_anchors": {
            "function_count": len(frames),
            "reachable_function_count": len(reachable),
            "max_frame_bytes": max(frames.values()),
            "max_reachable_frame_bytes": max(evidence_dis["reachable_frames"].values()),
            "reachable_stack_sum_upper_bound_bytes":
                evidence_dis["reachable_stack_sum_upper_bound_bytes"],
            "max_reachable_copy_loop_bytes":
                evidence_dis["max_reachable_copy_loop_bytes"],
            "decoded_syscall_instructions": 0,
        },
    }


def main(argv) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv[1:])
    ev = BASE / "evidence" / "prior-attempt-20" / "disassembly.json"
    dis = json.loads(ev.read_text(encoding="utf-8"))
    docs = {
        "layout-mutations.json": layout_mutations(),
        "disassembly-mutations.json": disassembly_mutations(dis),
    }
    rendered = {k: json.dumps(v, indent=2, sort_keys=False) + "\n" for k, v in docs.items()}
    manifest = "\n".join(
        f"{hashlib.sha256(data.encode()).hexdigest()}  {name}"
        for name, data in sorted(rendered.items())) + "\n"
    if args.check:
        for name, data in rendered.items():
            p = OUT / name
            if not p.is_file() or p.read_text(encoding="utf-8") != data:
                print(f"gen_negative_fixtures: FAIL drift {name}", file=sys.stderr)
                return 1
        mp = OUT / "MANIFEST.sha256"
        if not mp.is_file() or mp.read_text(encoding="utf-8") != manifest:
            print("gen_negative_fixtures: FAIL manifest drift", file=sys.stderr)
            return 1
        print("gen_negative_fixtures: CHECK PASS")
        return 0
    OUT.mkdir(parents=True, exist_ok=True)
    for name, data in rendered.items():
        (OUT / name).write_text(data, encoding="utf-8")
    (OUT / "MANIFEST.sha256").write_text(manifest, encoding="utf-8")
    print(f"gen_negative_fixtures: wrote {len(rendered)} mutation fixtures and MANIFEST.sha256")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
