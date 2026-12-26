#!/usr/bin/env python3
"""Independent oracle and deterministic Blood test generator for components/vm.

This tool models the documented mapping-plan contract from
components/vm/README.md and components/vm/AGENTS.md without calling or translating
the Blood implementation in components/vm/vm.blood. It consumes the upstream
placement and ELF contracts through the independent verification/elf oracles and
generates host-process Blood VM tests that exercise the real staged
components/elf, components/elf/placement, components/memory, and components/vm
sources.

Covered areas requested by verification/vm:
  - rollback after partial physical-frame allocation (including cross-word bitmap);
  - page permissions ceiling, W^X, and file-backed executable policy;
  - ET_DYN placement bias and ET_EXEC fixed placement;
  - unaligned file/BSS page accounting and zero-fill descriptors;
  - bounded/aligned/window-confined/reservation-checked guard regions.

Usage:
  python3 -B verification/vm/tools/vm_oracle.py --write
  python3 -B verification/vm/tools/vm_oracle.py --check
  python3 -B verification/vm/tools/vm_oracle.py --summary
"""
from __future__ import annotations

import argparse
import copy
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
VERIF = HERE.parent
ROOT = VERIF.parents[1]
ELF_TOOLS = ROOT / "verification" / "elf" / "tools"
if str(ELF_TOOLS) not in sys.path:
    sys.path.insert(0, str(ELF_TOOLS))

import elf_oracle as eo  # noqa: E402
import placement_oracle as po  # noqa: E402

PAGE = 4096
USER_LIMIT = eo.USER_ADDR_LIMIT
U64_MAX = eo.U64_MAX
MAX_GUARD_PAGES = 16
MAX_RESERVATIONS = 64
PF_R = eo.PF_R
PF_W = eo.PF_W
PF_X = eo.PF_X
GENERATED = VERIF / "tests" / "vm_oracle_generated_tests.blood"


class VmOracleError(ValueError):
    pass


# ---------------------------------------------------------------------------
# Independent mapping-plan model (documented contract, not Blood translation).
# ---------------------------------------------------------------------------

def interp_consistent(ip: dict, file_len: int) -> bool:
    if not ip["present"]:
        return ip["file_offset"] == 0 and ip["length"] == 0
    if ip["length"] < 2 or ip["length"] > 255:
        return False
    if ip["file_offset"] > U64_MAX - (ip["length"] + 1):
        return False
    return ip["file_offset"] + ip["length"] + 1 <= file_len


def entry_in_exec_file_segment(entry: int, segments: list[dict], count: int) -> bool:
    for s in segments[:count]:
        if (s["flags"] & PF_X) and s["file_size"] > 0:
            if s["vaddr"] <= entry < s["vaddr"] + s["file_size"]:
                return True
    return False


def analyze_plan_vm(plan: dict, file_len: int) -> tuple[str | None, dict | None]:
    count = plan["segment_count"]
    if count == 0 or count > 16:
        return "InvalidPlan", None
    if plan["osabi"] not in (0, 3):
        return "InvalidPlan", None
    if not interp_consistent(plan["interpreter"], file_len):
        return "InvalidPlan", None
    if plan["kind"] == "Exec" and not plan["has_entry"]:
        return "InvalidPlan", None
    if plan["has_entry"] != (plan["entry"] != 0):
        return "InvalidPlan", None
    if plan["kind"] == "Dyn" and plan["interpreter"]["present"] and not plan["has_entry"]:
        return "InvalidPlan", None

    alignment = PAGE
    min_vaddr = U64_MAX
    max_vaddr = 0
    min_page = U64_MAX
    max_page = 0
    content_bytes = 0
    mapped_bytes = 0
    max_file_end = 0
    page_total = 0
    has_exec = False
    page_counts = [0] * 16
    page_starts = [0] * 16
    page_flags = [0] * 16
    segs = plan["segments"]
    for i in range(count):
        s = segs[i]
        if s["mem_size"] == 0 or s["file_size"] > s["mem_size"]:
            return "InvalidPlan", None
        if s["flags"] & ~0x7:
            return "InvalidPlan", None
        if (s["flags"] & PF_W) and (s["flags"] & PF_X):
            return "WriteExecDenied", None
        if s["flags"] & PF_X:
            has_exec = True
            if s["file_size"] == 0:
                return "ExecutableNotFileBacked", None
        if i > 0 and segs[i - 1]["vaddr"] >= s["vaddr"]:
            return "InvalidPlan", None
        if s["file_offset"] > U64_MAX - s["file_size"]:
            return "ArithmeticOverflow", None
        file_end = s["file_offset"] + s["file_size"]
        if file_end > file_len:
            return "FileLengthMismatch", None
        max_file_end = max(max_file_end, file_end)
        if s["vaddr"] > U64_MAX - s["mem_size"]:
            return "ArithmeticOverflow", None
        vend = s["vaddr"] + s["mem_size"]
        if vend > USER_LIMIT:
            return "InvalidPlan", None
        if s["align"] not in (0, 1):
            if not eo.is_power_of_two(s["align"]):
                return "InvalidPlan", None
            if s["vaddr"] % s["align"] != s["file_offset"] % s["align"]:
                return "InvalidPlan", None
            if s["align"] > alignment:
                alignment = s["align"]
        if (s["vaddr"] & (PAGE - 1)) != (s["file_offset"] & (PAGE - 1)):
            return "InvalidPlan", None
        ps = eo.page_down(s["vaddr"])
        pe = eo.page_up(vend)
        if pe is None:
            return "ArithmeticOverflow", None
        if pe <= ps or (pe - ps) % PAGE != 0:
            return "InvalidPlan", None
        seg_pages = (pe - ps) // PAGE
        min_page = min(min_page, ps)
        max_page = max(max_page, pe)
        min_vaddr = min(min_vaddr, s["vaddr"])
        max_vaddr = max(max_vaddr, vend)
        if mapped_bytes > U64_MAX - (pe - ps):
            return "ArithmeticOverflow", None
        mapped_bytes += pe - ps
        if content_bytes > U64_MAX - s["mem_size"]:
            return "ArithmeticOverflow", None
        content_bytes += s["mem_size"]
        if page_total > U64_MAX - seg_pages:
            return "ArithmeticOverflow", None
        page_total += seg_pages
        page_counts[i] = seg_pages
        page_starts[i] = ps
        page_flags[i] = s["flags"]
    if not has_exec:
        return "InvalidPlan", None
    for i in range(count):
        si = segs[i]
        si_start = eo.page_down(si["vaddr"])
        si_end = eo.page_up(si["vaddr"] + si["mem_size"])
        if si_end is None:
            return "ArithmeticOverflow", None
        for j in range(i + 1, count):
            sj = segs[j]
            sj_start = eo.page_down(sj["vaddr"])
            sj_end = eo.page_up(sj["vaddr"] + sj["mem_size"])
            if sj_end is None:
                return "ArithmeticOverflow", None
            if si_start < sj_end and sj_start < si_end:
                return "InvalidPlan", None
    if plan["has_entry"] and not entry_in_exec_file_segment(plan["entry"], segs, count):
        return "InvalidPlan", None
    for s in segs[count:]:
        if any(s[k] != 0 for k in ("file_offset", "vaddr", "file_size", "mem_size", "align", "flags")):
            return "InvalidPlan", None
    if plan["span_start"] != min_page or plan["span_end"] != max_page or min_page >= max_page:
        return "InvalidPlan", None
    if plan["min_vaddr"] != min_vaddr or plan["max_vaddr"] != max_vaddr:
        return "InvalidPlan", None
    if plan["total_mem_bytes"] != content_bytes or max_file_end > file_len:
        return "InvalidPlan", None
    return None, {
        "alignment": alignment,
        "content_bytes": content_bytes,
        "mapped_bytes": mapped_bytes,
        "page_total": page_total,
        "page_counts": page_counts,
        "page_starts": page_starts,
        "page_flags": page_flags,
    }


def verify_placement_vm(plan: dict, placement: dict, layout: dict, file_len: int) -> str | None:
    if placement["file_bytes"] != file_len or placement["segment_count"] != plan["segment_count"]:
        return "PlacementMismatch"
    if placement["content_bytes"] != layout["content_bytes"] or placement["mapped_bytes"] != layout["mapped_bytes"]:
        return "PlacementMismatch"
    if (placement["alignment"] != layout["alignment"] or placement["alignment"] < PAGE
            or not eo.is_power_of_two(placement["alignment"])):
        return "PlacementMismatch"
    if placement["has_entry"] != plan["has_entry"]:
        return "PlacementMismatch"
    if (placement["map_start"] >= placement["map_end"]
            or placement["map_start"] % PAGE != 0 or placement["map_end"] % PAGE != 0):
        return "PlacementMismatch"
    if plan["kind"] == "Exec":
        if placement["kind"] != "Exec":
            return "PlacementMismatch"
        if placement["bias"] != 0:
            return "PlacementMismatch"
        if placement["map_start"] != plan["span_start"] or placement["map_end"] != plan["span_end"]:
            return "PlacementMismatch"
        if placement["entry"] != plan["entry"]:
            return "PlacementMismatch"
        if plan["has_entry"] and not (placement["map_start"] <= placement["entry"] < placement["map_end"]):
            return "PlacementMismatch"
    else:
        if placement["kind"] != "Dyn":
            return "PlacementMismatch"
        if placement["bias"] == 0 or placement["bias"] % placement["alignment"] != 0:
            return "PlacementMismatch"
        map_start = placement["bias"] + plan["span_start"]
        map_end = placement["bias"] + plan["span_end"]
        if map_start > U64_MAX or map_end > U64_MAX:
            return "ArithmeticOverflow"
        if map_start != placement["map_start"] or map_end != placement["map_end"]:
            return "PlacementMismatch"
        if placement["bias"] >= placement["map_end"]:
            return "PlacementMismatch"
        if plan["has_entry"]:
            mapped_entry = placement["bias"] + plan["entry"]
            if mapped_entry > U64_MAX:
                return "ArithmeticOverflow"
            if (mapped_entry != placement["entry"]
                    or not (placement["map_start"] <= placement["entry"] < placement["map_end"])):
                return "PlacementMismatch"
        elif placement["entry"] != 0:
            return "PlacementMismatch"
    return None


def write_pages(plan: dict, layout: dict, bias: int, allowed_flags: int) -> list[dict]:
    pages: list[dict] = []
    for i in range(plan["segment_count"]):
        s = plan["segments"][i]
        effective = layout["page_flags"][i] & allowed_flags
        perms = {
            "read": bool(effective & PF_R),
            "write": bool(effective & PF_W),
            "execute": bool(effective & PF_X),
        }
        page_count = layout["page_counts"][i]
        seg_file_end = s["vaddr"] + s["file_size"]
        link_va = layout["page_starts"][i]
        page_va = bias + link_va
        for k in range(page_count):
            link_end = link_va + PAGE
            zero_prefix = s["vaddr"] - link_va if (k == 0 and s["vaddr"] > link_va) else 0
            file_start_va = s["vaddr"] if s["vaddr"] > link_va else link_va
            file_bytes = 0
            if not (seg_file_end <= file_start_va or file_start_va >= link_end):
                avail_file = seg_file_end - file_start_va
                avail_page = link_end - file_start_va
                file_bytes = min(avail_file, avail_page)
            zero_suffix = PAGE - zero_prefix - file_bytes
            file_offset = (s["file_offset"] + (file_start_va - s["vaddr"])) if file_bytes > 0 else 0
            if perms["write"] and perms["execute"]:
                raise VmOracleError("oracle produced W+X page")
            pages.append({
                "vaddr": page_va,
                "paddr": 0,
                "permissions": perms,
                "file_offset": file_offset,
                "file_bytes": file_bytes,
                "zero_prefix": zero_prefix,
                "zero_suffix": zero_suffix,
            })
            link_va += PAGE
            page_va += PAGE
    return pages


def vm_prepare_oracle(
    plan: dict,
    placement: dict,
    file_len: int,
    window: tuple[int, int],
    mpolicy: dict,
    reservations: list[tuple[int, int]],
    pages_cap: int = 64,
    guards_cap: int = 4,
) -> tuple[str | None, dict | None]:
    allowed = mpolicy["allowed_flags"]
    if allowed & ~0x7:
        return "InvalidPolicy", None
    before = mpolicy["guard_before_pages"]
    after = mpolicy["guard_after_pages"]
    if before > MAX_GUARD_PAGES or after > MAX_GUARD_PAGES:
        return "GuardLimitExceeded", None
    if before + after > U64_MAX:
        return "ArithmeticOverflow", None
    if before + after > MAX_GUARD_PAGES:
        return "GuardLimitExceeded", None

    err, layout = analyze_plan_vm(plan, file_len)
    if err is not None:
        return err, None
    assert layout is not None
    err = verify_placement_vm(plan, placement, layout, file_len)
    if err is not None:
        return err, None

    ws, we = window
    if ws >= we or ws % PAGE != 0 or we % PAGE != 0 or we > USER_LIMIT:
        return "InvalidWindow", None
    if len(reservations) > MAX_RESERVATIONS:
        return "TooManyReservations", None
    for rs, re in reservations:
        if rs >= re or rs % PAGE != 0 or re % PAGE != 0 or re > USER_LIMIT:
            return "InvalidReservation", None
    if placement["map_start"] < ws or placement["map_end"] > we:
        return "OutOfWindow", None
    if plan["kind"] == "Dyn":
        if placement["bias"] < ws or placement["bias"] >= we:
            return "OutOfWindow", None
    for rs, re in reservations:
        if placement["map_start"] < re and rs < placement["map_end"]:
            return "ReservationConflict", None

    for i in range(plan["segment_count"]):
        flags = layout["page_flags"][i]
        if (flags & allowed) != flags:
            return "PermissionDenied", None
        effective = flags & allowed
        if (effective & PF_W) and (effective & PF_X):
            return "WriteExecDenied", None

    if layout["page_total"] == 0:
        return "InvalidPlan", None
    if layout["page_total"] > mpolicy["max_pages"]:
        return "PageBudgetExceeded", None
    if layout["page_total"] > pages_cap:
        return "OutputTooSmall", None
    guard_count = (1 if before > 0 else 0) + (1 if after > 0 else 0)
    if guard_count > guards_cap:
        return "GuardBufferTooSmall", None
    before_bytes = before * PAGE
    after_bytes = after * PAGE
    before_start = 0
    before_end = 0
    after_start = 0
    after_end = 0
    if before > 0:
        if before_bytes > placement["map_start"]:
            return "GuardOutOfWindow", None
        before_start = placement["map_start"] - before_bytes
        before_end = placement["map_start"]
        if before_start < ws:
            return "GuardOutOfWindow", None
    if after > 0:
        end = placement["map_end"] + after_bytes
        if end > U64_MAX:
            return "ArithmeticOverflow", None
        if end > we:
            return "GuardOutOfWindow", None
        after_start = placement["map_end"]
        after_end = end
    for rs, re in reservations:
        if before > 0 and before_start < re and rs < before_end:
            return "GuardConflict", None
        if after > 0 and after_start < re and rs < after_end:
            return "GuardConflict", None

    pages = write_pages(plan, layout, placement["bias"], allowed)
    guards: list[dict] = []
    if before > 0:
        guards.append({"start": before_start, "end": before_end, "page_count": before})
    if after > 0:
        guards.append({"start": after_start, "end": after_end, "page_count": after})
    mapping = {
        "kind": plan["kind"],
        "bias": placement["bias"],
        "entry": placement["entry"],
        "has_entry": placement["has_entry"],
        "map_start": placement["map_start"],
        "map_end": placement["map_end"],
        "page_count": layout["page_total"],
        "guard_count": guard_count,
    }
    return None, {"mapping": mapping, "pages": pages, "guards": guards}


# ---------------------------------------------------------------------------
# Plan shapes used by the generated tests.
# ---------------------------------------------------------------------------

def shape_perm_mixed() -> dict:
    return po.make_plan(
        "Exec",
        [
            po.seg(0x1000, 0x400000, 0x100, 0x100, PAGE, PF_R),
            po.seg(0x2000, 0x401000, 0x100, 0x1200, PAGE, PF_R | PF_X),
            po.seg(0x3000, 0x403000, 0x200, 0x1200, PAGE, PF_R | PF_W),
        ],
        entry=0x401000,
    )


def shape_bss_exec() -> dict:
    return po.make_plan("Dyn", [po.seg(0, 0, 0, 0x100, PAGE, PF_X)])


def shape_wx_forged() -> dict:
    return po.make_plan("Dyn", [po.seg(0, 0, 0x100, 0x100, PAGE, PF_R | PF_W | PF_X)])


def shape_exec_small() -> dict:
    return po.make_plan(
        "Exec",
        [po.seg(0x1000, 0x1000, 0x100, 0x100, PAGE, PF_R | PF_X)],
        entry=0x1000,
    )


def shape_exec_3page() -> dict:
    return po.make_plan(
        "Exec",
        [po.seg(0x2000, 0x2000, 0x100, 0x2100, PAGE, PF_R | PF_X)],
        entry=0x2000,
    )


def shape_unaligned_rx_bss() -> dict:
    return po.make_plan(
        "Exec",
        [po.seg(0x123, 0x400123, 0x100, 0x200, PAGE, PF_R | PF_X)],
        entry=0x400123,
    )


def shape_unaligned_rx_spill() -> dict:
    return po.make_plan(
        "Exec",
        [po.seg(0x123, 0x400123, 0x100, 0x1000, PAGE, PF_R | PF_X)],
        entry=0x400123,
    )


def shape_unaligned_long_file() -> dict:
    return po.make_plan(
        "Exec",
        [po.seg(0x123, 0x500123, 0x1000, 0x1100, PAGE, PF_R | PF_X)],
        entry=0x500123,
    )


def shape_unaligned_tail_spill() -> dict:
    return po.make_plan(
        "Exec",
        [po.seg(0xF00, 0x600F00, 0x80, 0x200, PAGE, PF_R | PF_X)],
        entry=0x600F00,
    )


def shape_unaligned_multi() -> dict:
    return po.make_plan(
        "Exec",
        [
            po.seg(0x1000, 0x400000, 0x100, 0x100, PAGE, PF_R | PF_X),
            po.seg(0x123, 0x401123, 0x100, 0x200, PAGE, PF_R | PF_W),
        ],
        entry=0x400000,
    )


def shape_unaligned_bss_only_rw() -> dict:
    return po.make_plan(
        "Exec",
        [
            po.seg(0x123, 0x700123, 0, 0x100, PAGE, PF_R | PF_W),
            po.seg(0x1000, 0x701000, 0x100, 0x100, PAGE, PF_R | PF_X),
        ],
        entry=0x701000,
    )


def plan_file_len(plan: dict, minimum: int = 64) -> int:
    return max(minimum, po.max_file_end(plan))


def placement_budgets(plan: dict, file_len: int) -> tuple[int, int]:
    err, facts = po.analyze_plan(plan, file_len, strict=True)
    if err is not None:
        raise VmOracleError(f"test plan invalid: {err}")
    assert facts is not None
    return file_len, max(facts["content_bytes"], facts["mapped_bytes"])


def win(pages_start: int, pages_end: int) -> tuple[int, int]:
    return pages_start * PAGE, pages_end * PAGE


def policy(allowed_flags: int = PF_R | PF_W | PF_X, max_pages: int = 64,
           before: int = 0, after: int = 0) -> dict:
    return {
        "allowed_flags": allowed_flags,
        "max_pages": max_pages,
        "guard_before_pages": before,
        "guard_after_pages": after,
    }


def build_cases() -> dict:
    cases: list[dict] = []
    errors: list[dict] = []
    allocate_cases: list[dict] = []
    shapes = {
        "perm_mixed": shape_perm_mixed(),
        "bss_exec": shape_bss_exec(),
        "wx_forged": shape_wx_forged(),
        "small_exec": shape_exec_small(),
        "exec_3page": shape_exec_3page(),
        "unaligned_rx_bss": shape_unaligned_rx_bss(),
        "unaligned_rx_spill": shape_unaligned_rx_spill(),
        "unaligned_long_file": shape_unaligned_long_file(),
        "unaligned_tail_spill": shape_unaligned_tail_spill(),
        "unaligned_multi": shape_unaligned_multi(),
        "unaligned_bss_only_rw": shape_unaligned_bss_only_rw(),
    }
    shapes.update(po.valid_shapes())
    shapes["l_align_2m"] = po.make_plan(
        "Dyn", [po.seg(0, 0, 0x100, 0x100, 0x200000, PF_R | PF_X)]
    )
    shapes["o_top_exec"] = po.make_plan(
        "Exec",
        [po.seg(USER_LIMIT - PAGE, USER_LIMIT - PAGE, 0x100, 0x100, PAGE, PF_R | PF_X)],
        entry=USER_LIMIT - PAGE + 0x50,
    )
    file_lens = {name: plan_file_len(p) for name, p in shapes.items()}
    file_lens["perm_mixed"] = 0x4000
    for name in ("unaligned_rx_bss", "unaligned_rx_spill", "unaligned_long_file",
                 "unaligned_tail_spill", "unaligned_multi", "unaligned_bss_only_rw"):
        file_lens[name] = max(file_lens[name], 0x2000)

    def placement_for(plan_name: str, window: tuple[int, int], reservations: list[tuple[int, int]],
                      exec_policy: str = "RequireFileBacked", flen: int | None = None) -> dict:
        plan = shapes[plan_name]
        fl = file_lens[plan_name] if flen is None else flen
        _, mm = placement_budgets(plan, fl)
        err, placed = po.place_oracle(plan, fl, window, (fl, mm, exec_policy), reservations, strict=True)
        if err is not None or placed is None:
            raise VmOracleError(f"{plan_name}: placement failed: {err}")
        return placed

    def add_green(
        category: str,
        cid: str,
        plan_name: str,
        window: tuple[int, int],
        reservations: list[tuple[int, int]],
        mpolicy: dict,
        exec_policy: str = "RequireFileBacked",
        flen: int | None = None,
        pages_cap: int = 64,
        guards_cap: int = 4,
        direct_placement: dict | None = None,
        call_place: bool = True,
        note: str = "",
    ):
        plan = shapes[plan_name]
        fl = file_lens[plan_name] if flen is None else flen
        placed = direct_placement if direct_placement is not None else placement_for(
            plan_name, window, reservations, exec_policy, fl
        )
        err, result = vm_prepare_oracle(
            plan, placed, fl, window, mpolicy, reservations, pages_cap, guards_cap
        )
        if err is not None or result is None:
            raise VmOracleError(f"{cid}: expected success, got {err}")
        cases.append({
            "category": category,
            "id": cid,
            "plan_name": plan_name,
            "plan": plan,
            "file_len": fl,
            "window": window,
            "reservations": reservations,
            "exec_policy": exec_policy,
            "mapping_policy": mpolicy,
            "placement": placed,
            "call_place": call_place,
            "mapping": result["mapping"],
            "pages": result["pages"],
            "guards": result["guards"],
            "note": note,
        })

    def add_error(
        category: str,
        cid: str,
        plan_name: str,
        window: tuple[int, int],
        reservations: list[tuple[int, int]],
        mpolicy: dict,
        expected: str,
        exec_policy: str = "RequireFileBacked",
        flen: int | None = None,
        placement_mutator=None,
        direct_placement: dict | None = None,
        call_place: bool = True,
        pages_cap: int = 64,
        guards_cap: int = 4,
        placement_window: tuple[int, int] | None = None,
        placement_reservations: list[tuple[int, int]] | None = None,
        note: str = "",
    ):
        plan = shapes[plan_name]
        fl = file_lens[plan_name] if flen is None else flen
        pwin = window if placement_window is None else placement_window
        pres = reservations if placement_reservations is None else placement_reservations
        placed = direct_placement if direct_placement is not None else placement_for(
            plan_name, pwin, pres, exec_policy, fl
        )
        if placement_mutator is not None:
            placed = placement_mutator(copy.deepcopy(placed))
            call_place = False
        err, result = vm_prepare_oracle(
            plan, placed, fl, window, mpolicy, reservations, pages_cap, guards_cap
        )
        if err != expected:
            raise VmOracleError(f"{cid}: expected {expected}, oracle produced {err}")
        errors.append({
            "category": category,
            "id": cid,
            "plan_name": plan_name,
            "plan": plan,
            "file_len": fl,
            "window": window,
            "reservations": reservations,
            "placement_reservations": pres,
            "exec_policy": exec_policy,
            "mapping_policy": mpolicy,
            "placement": placed,
            "call_place": call_place,
            "placement_window": pwin,
            "error": expected,
            "pages_cap": pages_cap,
            "guards_cap": guards_cap,
            "note": note,
        })

    # Witness a real placement object for forged-placement mutations.
    a_min_win = win(0, 6)
    a_min_placed = placement_for("a_min", a_min_win, [])

    def mutate_placement(**changes):
        def fn(p: dict) -> dict:
            p.update(changes)
            return p
        return fn

    def mutate_map_end(p: dict) -> dict:
        p["map_end"] += PAGE
        return p

    # --- Placement bias and real placement consistency -------------------
    add_green(
        "placement_bias", "dyn_bias_basic", "a_min", a_min_win, [], policy(),
        note="ET_DYN page vaddr = placement.bias + link page start",
    )
    add_green(
        "placement_bias", "dyn_bias_skip_reservations", "a_min",
        win(0, 6),
        [(0, 2 * PAGE), (3 * PAGE, 4 * PAGE)],
        policy(),
        note="reservation skipping chooses later aligned bias",
    )
    add_green(
        "placement_bias", "dyn_bias_nonzero_span_entry", "c_gap_entry",
        win(16, 24), [], policy(),
        note="nonzero span_start and mapped entry use bias",
    )
    add_green(
        "placement_bias", "dyn_bias_align2_blocked", "d_align2",
        win(1, 8), [(2 * PAGE, 3 * PAGE)], policy(),
        note="alignment-2 candidate jump and page vaddr bias",
    )
    add_green(
        "placement_bias", "dyn_bias_2m", "l_align_2m",
        (0, 0x500000), [], policy(),
        note="2 MiB aligned ET_DYN bias",
    )
    add_green(
        "placement_bias", "dyn_bias_offset_span", "b_offset",
        win(32, 40), [], policy(),
        note="nonzero span_start shifts map_start relative to bias",
    )
    add_green(
        "placement_bias", "exec_fixed_zero_bias", "j_exec",
        (0x2000, 0x4000), [], policy(),
        note="ET_EXEC stays at link addresses with bias 0",
    )
    add_green(
        "placement_bias", "exec_top_of_user_range", "o_top_exec",
        (USER_LIMIT - PAGE, USER_LIMIT), [], policy(),
        note="ET_EXEC exact top-of-user-limit placement",
    )
    add_error(
        "placement_bias", "forged_dyn_bias_wrong", "a_min", a_min_win, [], policy(),
        "PlacementMismatch",
        placement_mutator=mutate_placement(bias=a_min_placed["bias"] + PAGE),
        note="consistent fields except bias fails bias/span equation",
    )
    add_error(
        "placement_bias", "forged_dyn_bias_zero", "a_min", a_min_win, [], policy(),
        "PlacementMismatch",
        placement_mutator=mutate_placement(bias=0),
        note="ET_DYN bias must be positive",
    )
    add_error(
        "placement_bias", "forged_dyn_link_entry", "c_gap_entry", win(16, 24), [], policy(),
        "PlacementMismatch",
        placement_mutator=lambda p: mutate_placement(entry=shapes["c_gap_entry"]["entry"])(p),
        note="link-time entry instead of bias+entry",
    )
    add_error(
        "placement_bias", "forged_exec_bias_nonzero", "j_exec", (0x2000, 0x4000), [], policy(),
        "PlacementMismatch",
        placement_mutator=mutate_placement(bias=PAGE),
        note="ET_EXEC bias must be zero",
    )
    add_error(
        "placement_bias", "forged_map_end_mismatch", "a_min", a_min_win, [], policy(),
        "PlacementMismatch",
        placement_mutator=mutate_map_end,
        note="map_end mismatches bias+span_end",
    )
    add_error(
        "placement_bias", "forged_exec_kind_dyn", "j_exec", (0x2000, 0x4000), [], policy(),
        "PlacementMismatch",
        placement_mutator=mutate_placement(kind="Dyn"),
        note="placement kind must match plan kind",
    )

    # --- Page permissions -------------------------------------------------
    perm_win = (0x300000, 0x500000)
    add_green(
        "page_permissions", "permissions_all_allowed", "perm_mixed", perm_win, [], policy(),
        note="R/RX/RW segment effective page permissions",
    )
    add_green(
        "page_permissions", "permissions_ceiling_exact_rx_rw", "perm_mixed", perm_win, [],
        policy(allowed_flags=PF_R | PF_W | PF_X),
        note="explicit ceiling admits all requested bits",
    )
    add_error(
        "page_permissions", "permissions_deny_write", "perm_mixed", perm_win, [],
        policy(allowed_flags=PF_R | PF_X), "PermissionDenied",
        note="RW segment cannot silently drop write",
    )
    add_error(
        "page_permissions", "permissions_deny_exec", "perm_mixed", perm_win, [],
        policy(allowed_flags=PF_R | PF_W), "PermissionDenied",
        note="RX segment cannot silently drop execute",
    )
    add_error(
        "page_permissions", "permissions_deny_read", "perm_mixed", perm_win, [],
        policy(allowed_flags=PF_W | PF_X), "PermissionDenied",
        note="R segment denied when read absent from ceiling",
    )
    add_error(
        "page_permissions", "permissions_empty_ceiling", "perm_mixed", perm_win, [],
        policy(allowed_flags=0), "PermissionDenied",
    )
    add_error(
        "page_permissions", "permissions_unknown_policy_bit", "perm_mixed", perm_win, [],
        policy(allowed_flags=PF_R | PF_W | PF_X | 8), "InvalidPolicy",
    )
    add_error(
        "page_permissions", "forged_plan_write_exec", "wx_forged", perm_win, [], policy(),
        "WriteExecDenied", direct_placement=po_zero_placement(), call_place=False,
    )
    add_error(
        "page_permissions", "bss_only_executable_refused", "bss_exec", perm_win, [],
        policy(), "ExecutableNotFileBacked",
        exec_policy="AllowBssOnlyExec",
        note="placement opts in but mapping layer always refuses BSS-only exec",
    )

    # --- Unaligned file/BSS page accounting ------------------------------
    add_green(
        "unaligned_file_bss", "unaligned_rx_bss_single_page", "unaligned_rx_bss",
        (0x300000, 0x500000), [], policy(),
        note="zero_prefix + file bytes + zero_suffix in one page",
    )
    add_green(
        "unaligned_file_bss", "unaligned_rx_bss_spill_page", "unaligned_rx_spill",
        (0x300000, 0x500000), [], policy(),
        note="BSS spill to second full zero page",
    )
    add_green(
        "unaligned_file_bss", "unaligned_long_file_cross_page", "unaligned_long_file",
        (0x300000, 0x600000), [], policy(),
        note="unaligned file crosses page boundary then BSS tail",
    )
    add_green(
        "unaligned_file_bss", "unaligned_tail_bss_spill", "unaligned_tail_spill",
        (0x300000, 0x700000), [], policy(),
        note="segment near page end spills BSS to next full page",
    )
    add_green(
        "unaligned_file_bss", "unaligned_multi_segment_pages", "unaligned_multi",
        (0x300000, 0x500000), [], policy(),
        note="aligned RX page followed by unaligned RW page accounting",
    )
    add_green(
        "unaligned_file_bss", "unaligned_bss_only_rw", "unaligned_bss_only_rw",
        (0x500000, 0x800000), [], policy(),
        note="BSS-only RW segment with unaligned start and zero file bytes",
    )

    add_error(
        "page_permissions", "permissions_out_of_window", "perm_mixed",
        (0x405000, 0x500000), [], policy(), "OutOfWindow",
        placement_window=perm_win,
        note="window excludes fixed ET_EXEC image",
    )

    # --- Guards -----------------------------------------------------------
    guards_cases = [
        ("guards_zero", 0, 0, win(0x3F0, 0x500), [], "RequireFileBacked"),
        ("guards_before_1", 1, 0, win(0x3F0, 0x500), [], "RequireFileBacked"),
        ("guards_after_2", 0, 2, win(0x3F0, 0x500), [], "RequireFileBacked"),
        ("guards_both_1_2", 1, 2, win(0x3F0, 0x500), [], "RequireFileBacked"),
        ("guards_both_8_8_total_16", 8, 8, win(0x3F0, 0x420), [], "RequireFileBacked"),
        ("guards_before_16", 16, 0, win(0x300, 0x500), [], "RequireFileBacked"),
        ("guards_after_16", 0, 16, win(0x3F0, 0x420), [], "RequireFileBacked"),
        ("guards_reservation_outside_window_ok", 1, 1, win(0x3F0, 0x500),
         [(PAGE, 2 * PAGE)], "RequireFileBacked"),
    ]
    for cid, before, after, gwin, resv, execp in guards_cases:
        add_green(
            "guards", cid, "perm_mixed", gwin, resv,
            policy(before=before, after=after), exec_policy=execp,
        )
    add_error(
        "guards", "guards_limit_before_17", "perm_mixed", win(0x3F0, 0x500), [],
        policy(before=17), "GuardLimitExceeded",
    )
    add_error(
        "guards", "guards_limit_after_17", "perm_mixed", win(0x3F0, 0x500), [],
        policy(after=17), "GuardLimitExceeded",
    )
    add_error(
        "guards", "guards_limit_total_17", "perm_mixed", win(0x3F0, 0x500), [],
        policy(before=9, after=8), "GuardLimitExceeded",
    )
    add_error(
        "guards", "guards_before_out_of_window", "perm_mixed", win(0x3FF, 0x500), [],
        policy(before=2), "GuardOutOfWindow",
    )
    add_error(
        "guards", "guards_after_out_of_window", "perm_mixed", (0x3F0000, 0x405000), [],
        policy(after=1), "GuardOutOfWindow",
    )
    add_error(
        "guards", "guards_before_underflow_map_start", "small_exec", (0, 0x10000), [],
        policy(before=2), "GuardOutOfWindow",
    )
    add_error(
        "guards", "guards_reservation_conflict_before", "perm_mixed", win(0x3F0, 0x500),
        [(0x3FF000, 0x400000)], policy(before=1), "GuardConflict",
    )
    add_error(
        "guards", "guards_reservation_conflict_after", "perm_mixed", win(0x3F0, 0x500),
        [(0x405000, 0x406000)], policy(after=1), "GuardConflict",
    )
    add_error(
        "guards", "guards_reservation_image_conflict", "perm_mixed", win(0x3F0, 0x500),
        [(0x401000, 0x402000)], policy(before=1, after=1), "ReservationConflict",
        placement_reservations=[],
        note="caller reservation overlaps mapped image",
    )
    add_error(
        "guards", "guards_max_pages_budget", "perm_mixed", win(0x3F0, 0x500), [],
        policy(max_pages=4, before=1, after=1), "PageBudgetExceeded",
    )

    # Narrow-buffer atomicity cases are emitted directly, not via generic helper.
    narrow = [
        {
            "id": "guards_buffer_too_small_atomic",
            "plan_name": "perm_mixed",
            "window": win(0x3F0, 0x500),
            "mapping_policy": policy(before=1, after=1),
            "pages_cap": 8,
            "guards_cap": 1,
            "error": "GuardBufferTooSmall",
        },
        {
            "id": "output_pages_too_small_atomic",
            "plan_name": "perm_mixed",
            "window": win(0x3F0, 0x500),
            "mapping_policy": policy(),
            "pages_cap": 4,
            "guards_cap": 4,
            "error": "OutputTooSmall",
        },
    ]
    for item in narrow:
        plan = shapes[item["plan_name"]]
        fl = file_lens[item["plan_name"]]
        placed = placement_for(item["plan_name"], item["window"], [])
        err, _ = vm_prepare_oracle(
            plan, placed, fl, item["window"], item["mapping_policy"], [],
            item["pages_cap"], item["guards_cap"],
        )
        if err != item["error"]:
            raise VmOracleError(f"{item['id']}: expected {item['error']}, got {err}")
        item.update(plan=plan, file_len=fl, placement=placed)

    # --- Allocation and rollback -----------------------------------------
    def alloc_plan(plan_name: str, window: tuple[int, int], mpolicy: dict) -> dict:
        plan = shapes[plan_name]
        fl = file_lens[plan_name]
        placed = placement_for(plan_name, window, [])
        err, result = vm_prepare_oracle(plan, placed, fl, window, mpolicy, [])
        if err is not None or result is None:
            raise VmOracleError(f"alloc prep {plan_name}: {err}")
        return {
            "plan_name": plan_name,
            "plan": plan,
            "file_len": fl,
            "window": window,
            "mapping_policy": mpolicy,
            "placement": placed,
            "pages": result["pages"],
            "mapping": result["mapping"],
        }

    prep5 = alloc_plan("perm_mixed", perm_win, policy())
    prep3 = alloc_plan("exec_3page", (0x2000, 0x5000), policy())

    allocate_cases.append({
        "id": "alloc_success_exact_frames",
        "setup": prep5,
        "base": 0x100000,
        "frames": 8,
        "state_words": 1,
        "corrupt_words": None,
        "operation": "success",
        "expected_error": None,
        "expected_frames": [0, 1, 2, 3, 4],
        "expect_second_allocate_error": "AlreadyMapped",
    })
    allocate_cases.append({
        "id": "alloc_oom_precheck_no_mutation",
        "setup": prep5,
        "base": 0x100000,
        "frames": 3,
        "state_words": 1,
        "corrupt_words": None,
        "operation": "error",
        "expected_error": "OutOfMemory",
        "expected_frames": [],
    })
    allocate_cases.append({
        "id": "alloc_uninitialized",
        "setup": prep5,
        "base": 0x100000,
        "frames": 8,
        "state_words": 1,
        "corrupt_words": None,
        "operation": "uninitialized",
        "expected_error": "AllocatorUninitialized",
        "expected_frames": [],
    })
    allocate_cases.append({
        "id": "alloc_already_mapped_precheck",
        "setup": prep5,
        "base": 0x100000,
        "frames": 8,
        "state_words": 1,
        "corrupt_words": None,
        "operation": "already_mapped",
        "expected_error": "AlreadyMapped",
        "expected_frames": [],
    })
    allocate_cases.append({
        "id": "alloc_forged_page_zero_sum",
        "setup": prep5,
        "base": 0x100000,
        "frames": 8,
        "state_words": 1,
        "corrupt_words": None,
        "operation": "bad_sum",
        "expected_error": "InvalidPlan",
        "expected_frames": [],
    })
    allocate_cases.append({
        "id": "alloc_forged_page_descending_vaddr",
        "setup": prep5,
        "base": 0x100000,
        "frames": 8,
        "state_words": 1,
        "corrupt_words": None,
        "operation": "descending",
        "expected_error": "InvalidPlan",
        "expected_frames": [],
    })
    allocate_cases.append({
        "id": "alloc_forged_page_wx_permissions",
        "setup": prep5,
        "base": 0x100000,
        "frames": 8,
        "state_words": 1,
        "corrupt_words": None,
        "operation": "wx_page",
        "expected_error": "WriteExecDenied",
        "expected_frames": [],
    })
    for k in range(0, 5):
        corrupt_word = sum(1 << (2 * i) for i in range(k))
        allocate_cases.append({
            "id": f"rollback_partial_after_{k}_frames",
            "setup": prep5,
            "base": 0x100000,
            "frames": 5,
            "state_words": 1,
            "corrupt_words": [corrupt_word],
            "operation": "rollback",
            "expected_error": "OutOfMemory",
            "expected_frames": [],
            "rollback_partial": k,
        })
    allocate_cases.append({
        "id": "rollback_cross_word_bitmap",
        "setup": prep3,
        "base": 0x100000,
        "frames": 40,
        "state_words": 2,
        "corrupt_words": [0x1, 0x1],
        "operation": "rollback",
        "expected_error": "OutOfMemory",
        "expected_frames": [],
        "rollback_partial": 2,
    })

    # DASH fixture case is generated specially in the renderer.
    return {
        "cases": cases,
        "errors": errors,
        "narrow": narrow,
        "allocate": allocate_cases,
        "plans": shapes,
        "file_lens": file_lens,
        "prep5": prep5,
        "prep3": prep3,
    }


def po_zero_placement() -> dict:
    return {
        "kind": "Dyn",
        "alignment": PAGE,
        "bias": 0,
        "entry": 0,
        "has_entry": False,
        "map_start": 0,
        "map_end": 0,
        "file_bytes": 0,
        "content_bytes": 0,
        "mapped_bytes": 0,
        "segment_count": 0,
    }


# ---------------------------------------------------------------------------
# Blood rendering helpers.
# ---------------------------------------------------------------------------

def hx(v: int) -> str:
    return f"0x{v:x}u64"


def permission_flags(p: dict) -> str:
    return f"{'true' if p['read'] else 'false'}, {'true' if p['write'] else 'false'}, {'true' if p['execute'] else 'false'}"


def placement_literal(p: dict) -> str:
    kind = "elf.ElfKind.Exec" if p["kind"] == "Exec" else "elf.ElfKind.Dyn"
    return (
        "elf.placement.Placement {\n"
        f"        kind: {kind},\n"
        f"        alignment: {hx(p['alignment'])},\n"
        f"        bias: {hx(p['bias'])},\n"
        f"        entry: {hx(p['entry'])},\n"
        f"        has_entry: {'true' if p['has_entry'] else 'false'},\n"
        f"        map_start: {hx(p['map_start'])},\n"
        f"        map_end: {hx(p['map_end'])},\n"
        f"        file_bytes: {hx(p['file_bytes'])},\n"
        f"        content_bytes: {hx(p['content_bytes'])},\n"
        f"        mapped_bytes: {hx(p['mapped_bytes'])},\n"
        f"        segment_count: {hx(p['segment_count'])},\n"
        "    }"
    )


def mapping_policy_literal(p: dict) -> str:
    return (
        "vm.MappingPolicy { "
        f"allowed_flags: 0x{p['allowed_flags']:x}u32, "
        f"max_pages: {hx(p['max_pages'])}, "
        f"guard_before_pages: {hx(p['guard_before_pages'])}, "
        f"guard_after_pages: {hx(p['guard_after_pages'])} }}"
    )


def reservations_literal(reservations: list[tuple[int, int]]) -> str:
    if not reservations:
        return "no_res"
    return "[" + ", ".join(
        f"elf.placement.Reservation {{ start: {hx(a)}, end: {hx(b)} }}"
        for a, b in reservations
    ) + "]"


def placement_policy_expr(exec_policy: str, file_len: int, plan: dict) -> str:
    _, mm = placement_budgets(plan, file_len)
    fn = "strict_policy" if exec_policy == "RequireFileBacked" else "allow_policy"
    return f"{fn}({hx(file_len)}, {hx(mm)})"


def emit_place_assert(p: dict, indent: str = "    ") -> list[str]:
    kind = "elf.ElfKind.Exec" if p["kind"] == "Exec" else "elf.ElfKind.Dyn"
    return [
        f"{indent}expect_place(placed, {kind}, {hx(p['alignment'])}, {hx(p['bias'])}, "
        f"{hx(p['entry'])}, {'true' if p['has_entry'] else 'false'}, {hx(p['map_start'])}, "
        f"{hx(p['map_end'])}, {hx(p['file_bytes'])}, {hx(p['content_bytes'])}, "
        f"{hx(p['mapped_bytes'])}, {hx(p['segment_count'])})",
    ]


def emit_mapping_assert(m: dict, indent: str = "    ") -> list[str]:
    kind = "elf.ElfKind.Exec" if m["kind"] == "Exec" else "elf.ElfKind.Dyn"
    return [
        f"{indent}expect_mapping(mp, {kind}, {hx(m['bias'])}, {hx(m['entry'])}, "
        f"{'true' if m['has_entry'] else 'false'}, {hx(m['map_start'])}, {hx(m['map_end'])}, "
        f"{hx(m['page_count'])}, {hx(m['guard_count'])})",
    ]


def emit_page_asserts(pages: list[dict], indent: str = "    ") -> list[str]:
    return [
        f"{indent}expect_page(pages[{i}], {hx(p['vaddr'])}, 0u64, {permission_flags(p['permissions'])}, "
        f"{hx(p['file_offset'])}, {hx(p['file_bytes'])}, {hx(p['zero_prefix'])}, {hx(p['zero_suffix'])})"
        for i, p in enumerate(pages)
    ]


def emit_guard_asserts(guards: list[dict], indent: str = "    ") -> list[str]:
    return [
        f"{indent}expect_guard(guards[{i}], {hx(g['start'])}, {hx(g['end'])}, {hx(g['page_count'])})"
        for i, g in enumerate(guards)
    ]


HEADER = """/// Generated deterministically by verification/vm/tools/vm_oracle.py.
/// Do not edit by hand. Host-process Blood VM mapping-plan tests only: they
/// consume the real staged elf/placement/memory sources and do not map pages,
/// install page tables, copy payloads, execute guest code, or boot QEMU.
namespace vm.verified;

priv fn no_res_len() -> u64 {
    0u64
}
"""


def render(data: dict) -> str:
    shapes = data["plans"]
    file_lens = data["file_lens"]
    lines: list[str] = [HEADER]
    lines += [
        "priv fn strict_policy(max_file: u64, max_mem: u64) -> elf.placement.PlacementPolicy {",
        "    elf.placement.PlacementPolicy {",
        "        max_file_bytes: max_file,",
        "        max_memory_bytes: max_mem,",
        "        executable: elf.placement.ExecutablePolicy.RequireFileBacked,",
        "    }",
        "}",
        "",
        "priv fn allow_policy(max_file: u64, max_mem: u64) -> elf.placement.PlacementPolicy {",
        "    elf.placement.PlacementPolicy {",
        "        max_file_bytes: max_file,",
        "        max_memory_bytes: max_mem,",
        "        executable: elf.placement.ExecutablePolicy.AllowBssOnlyExec,",
        "    }",
        "}",
        "",
        "priv fn zero_placement() -> elf.placement.Placement {",
        "    elf.placement.Placement {",
        "        kind: elf.ElfKind.Dyn,",
        "        alignment: 0x1000u64,",
        "        bias: 0u64,",
        "        entry: 0u64,",
        "        has_entry: false,",
        "        map_start: 0u64,",
        "        map_end: 0u64,",
        "        file_bytes: 0u64,",
        "        content_bytes: 0u64,",
        "        mapped_bytes: 0u64,",
        "        segment_count: 0u64,",
        "    }",
        "}",
        "",
        "priv fn place_ok(",
        "    plan: elf.LoadPlan, file_len: u64, win: elf.placement.AddressWindow,",
        "    ppolicy: elf.placement.PlacementPolicy, reservations: [elf.placement.Reservation],",
        ") -> elf.placement.Placement {",
        "    match (try elf.placement.Placement.place(plan, file_len, win, ppolicy, reservations)) {",
        "        .Ok(p) => p,",
        "        .Err(_) => {",
        "            assert false",
        "            zero_placement()",
        "        },",
        "    }",
        "}",
        "",
        "priv fn expect_place(",
        "    p: elf.placement.Placement, want_kind: elf.ElfKind, want_alignment: u64,",
        "    want_bias: u64, want_entry: u64, want_has_entry: bool,",
        "    want_map_start: u64, want_map_end: u64, want_file_bytes: u64,",
        "    want_content: u64, want_mapped: u64, want_count: u64,",
        ") {",
        "    assert p.kind == want_kind",
        "    assert p.alignment == want_alignment",
        "    assert p.bias == want_bias",
        "    assert p.entry == want_entry",
        "    assert p.has_entry == want_has_entry",
        "    assert p.map_start == want_map_start && p.map_end == want_map_end",
        "    assert p.file_bytes == want_file_bytes",
        "    assert p.content_bytes == want_content",
        "    assert p.mapped_bytes == want_mapped",
        "    assert p.segment_count == want_count",
        "}",
        "",
        "priv fn expect_mapping(",
        "    mp: vm.MappingPlan, want_kind: elf.ElfKind, want_bias: u64,",
        "    want_entry: u64, want_has_entry: bool, want_map_start: u64,",
        "    want_map_end: u64, want_page_count: u64, want_guard_count: u64,",
        ") {",
        "    assert mp.kind == want_kind",
        "    assert mp.bias == want_bias",
        "    assert mp.entry == want_entry",
        "    assert mp.has_entry == want_has_entry",
        "    assert mp.map_start == want_map_start && mp.map_end == want_map_end",
        "    assert mp.page_count == want_page_count",
        "    assert mp.guard_count == want_guard_count",
        "}",
        "",
        "priv fn expect_page(",
        "    pg: vm.MapPage, want_vaddr: u64, want_paddr: u64,",
        "    want_r: bool, want_w: bool, want_x: bool,",
        "    want_file_offset: u64, want_file_bytes: u64,",
        "    want_zero_prefix: u64, want_zero_suffix: u64,",
        ") {",
        "    assert pg.vaddr == want_vaddr",
        "    assert pg.paddr == want_paddr",
        "    assert pg.permissions.read == want_r",
        "    assert pg.permissions.write == want_w",
        "    assert pg.permissions.execute == want_x",
        "    assert !pg.permissions.is_write_exec()",
        "    assert pg.permissions.is_wx_safe()",
        "    assert pg.file_offset == want_file_offset",
        "    assert pg.file_bytes == want_file_bytes",
        "    assert pg.zero_prefix == want_zero_prefix",
        "    assert pg.zero_suffix == want_zero_suffix",
        "    assert pg.file_bytes + pg.zero_prefix + pg.zero_suffix == elf.PAGE_SIZE",
        "    assert pg.zero_bytes() == want_zero_prefix + want_zero_suffix",
        "    assert pg.covers_page()",
        "}",
        "",
        "priv fn expect_guard(g: vm.GuardRegion, want_start: u64, want_end: u64, want_pages: u64) {",
        "    assert g.start == want_start && g.end == want_end",
        "    assert g.page_count == want_pages",
        "    assert g.start % elf.PAGE_SIZE == 0u64 && g.end % elf.PAGE_SIZE == 0u64",
        "    assert g.end - g.start == g.page_count * elf.PAGE_SIZE",
        "}",
        "",
        "priv fn sentinel_pages() -> vm.MapPage {",
        "    vm.MapPage {",
        "        vaddr: 0xdead000u64, paddr: 0u64,",
        "        permissions: vm.Permissions.none(),",
        "        file_offset: 0u64, file_bytes: 0u64,",
        "        zero_prefix: 0u64, zero_suffix: 0u64,",
        "    }",
        "}",
        "",
        "priv fn expect_prepare_err(",
        "    plan: elf.LoadPlan, placed: elf.placement.Placement, file_len: u64,",
        "    win: elf.placement.AddressWindow, mpolicy: vm.MappingPolicy,",
        "    reservations: [elf.placement.Reservation], want: vm.VmError,",
        ") {",
        "    let pages = [vm.MapPage.empty(); 64]",
        "    pages[0] = sentinel_pages()",
        "    let guards = [vm.GuardRegion.empty(); 4]",
        "    guards[0] = vm.GuardRegion { start: 0xdead000u64, end: 0xdead000u64, page_count: 7u64 }",
        "    match (try vm.MappingPlan.prepare(",
        "        plan, placed, file_len, win, mpolicy, reservations, mut pages, mut guards,",
        "    )) {",
        "        .Ok(_) => assert false,",
        "        .Err(e) => assert e == want,",
        "    }",
        "    assert pages[0].vaddr == 0xdead000u64 && pages[0].zero_suffix == 0u64",
        "    assert guards[0].start == 0xdead000u64 && guards[0].page_count == 7u64",
        "}",
        "",
    ]

    # Unique plan helper functions.
    all_plans: dict[str, dict] = {}
    for item in data["cases"] + data["errors"] + data["narrow"] + data["allocate"]:
        plan = item["setup"]["plan"] if "setup" in item else item["plan"]
        key = po._plan_key(plan)
        if key not in all_plans:
            all_plans[key] = plan
    plan_names: dict[str, str] = {}
    for idx, (key, plan) in enumerate(all_plans.items()):
        name = f"P_{idx}"
        plan_names[key] = name
        lines.append(f"priv fn {name}() -> elf.LoadPlan {{")
        lines.append(po._plan_literal(plan))
        lines.append("}")
        lines.append("")

    def plan_fn(plan: dict) -> str:
        return plan_names[po._plan_key(plan)] + "()"

    # --- Per-case success tests (detailed page/guard assertions) ----------
    for c in data["cases"]:
        lines += [f'test "vm oracle {c["category"]}: {c["id"]}" {{']
        win_s = f"elf.placement.AddressWindow {{ start: {hx(c['window'][0])}, end: {hx(c['window'][1])} }}"
        if c["reservations"]:
            lines.append(f"    let reservations = {reservations_literal(c['reservations'])}")
        else:
            lines.append("    let no_res: [elf.placement.Reservation] = []")
        res_name = "reservations" if c["reservations"] else "no_res"
        if c["call_place"]:
            lines.append(
                f"    let placed = place_ok({plan_fn(c['plan'])}, {hx(c['file_len'])}, {win_s}, "
                f"{placement_policy_expr(c['exec_policy'], c['file_len'], c['plan'])}, {res_name})"
            )
            lines += emit_place_assert(c["placement"])
        else:
            lines.append(f"    let placed = {placement_literal(c['placement'])}")
        pages_len = max(16, len(c["pages"]) + 2)
        guards_len = max(4, len(c["guards"]) + 2)
        lines.append(f"    let pages = [vm.MapPage.empty(); {pages_len}]")
        lines.append(f"    let guards = [vm.GuardRegion.empty(); {guards_len}]")
        lines.append(
            "    let mp = match (try vm.MappingPlan.prepare("
        )
        lines.append(
            f"        {plan_fn(c['plan'])}, placed, {hx(c['file_len'])}, {win_s}, "
            f"{mapping_policy_literal(c['mapping_policy'])}, {res_name}, mut pages, mut guards,"
        )
        lines.append("    )) {")
        lines.append("        .Ok(v) => v,")
        lines.append("        .Err(_) => {")
        lines.append("            assert false")
        lines.append("            return")
        lines.append("        },")
        lines.append("    }")
        lines += emit_mapping_assert(c["mapping"])
        lines += emit_page_asserts(c["pages"])
        lines += emit_guard_asserts(c["guards"])
        lines.append("}")
        lines.append("")

    # --- Real pinned DASH fixture test ------------------------------------
    fixtures = eo.verify_pinned_fixtures()
    dash = next(f for f in fixtures if f["id"] == "dash")
    dash_plan = copy.deepcopy(dash["plan"])
    dash_len = dash["item"]["elf_bytes"]
    dash_win = (0x10000000, 0x10200000)
    dash_budget_mem = placement_budgets(dash_plan, dash_len)[1]
    dash_placed_err, dash_placed = po.place_oracle(
        dash_plan, dash_len, dash_win,
        (dash_len, dash_budget_mem, "RequireFileBacked"), [], strict=True,
    )
    if dash_placed_err is not None or dash_placed is None:
        raise VmOracleError(f"dash placement failed: {dash_placed_err}")
    dash_mpolicy = policy(max_pages=64, before=0, after=1)
    dash_vm_err, dash_result = vm_prepare_oracle(
        dash_plan, dash_placed, dash_len, dash_win, dash_mpolicy, []
    )
    if dash_vm_err is not None or dash_result is None:
        raise VmOracleError(f"dash vm prepare failed: {dash_vm_err}")
    lines += [
        'test "vm oracle placement_bias: real_dash_fixture" {',
        "    let no_res: [elf.placement.Reservation] = []",
        "    let plan = match (try elf.LoadPlan.validate(elf.fixtures.DASH_METADATA, elf.fixtures.DASH_FILE_LEN)) {",
        "        .Ok(p) => p,",
        "        .Err(_) => {",
        "            assert false",
        "            return",
        "        },",
        "    }",
        "    let win = elf.placement.AddressWindow { start: 0x10000000u64, end: 0x10200000u64 }",
        f"    let placed = place_ok(plan, elf.fixtures.DASH_FILE_LEN, win, strict_policy(elf.fixtures.DASH_FILE_LEN, {hx(dash_budget_mem)}), no_res)",
    ]
    lines += emit_place_assert(dash_placed)
    lines += [
        "    let pages = [vm.MapPage.empty(); 64]",
        "    let guards = [vm.GuardRegion.empty(); 4]",
        "    let mp = match (try vm.MappingPlan.prepare(",
        "        plan, placed, elf.fixtures.DASH_FILE_LEN, win,",
        f"        {mapping_policy_literal(dash_mpolicy)}, no_res, mut pages, mut guards,",
        "    )) {",
        "        .Ok(v) => v,",
        "        .Err(_) => {",
        "            assert false",
        "            return",
        "        },",
        "    }",
    ]
    lines += emit_mapping_assert(dash_result["mapping"])
    lines += emit_page_asserts(dash_result["pages"])
    lines += emit_guard_asserts(dash_result["guards"])
    lines += ["}", ""]

    # --- Error tests grouped by category --------------------------------
    by_cat: dict[str, list[dict]] = {}
    for e in data["errors"]:
        by_cat.setdefault(e["category"], []).append(e)
    for cat, items in by_cat.items():
        lines.append(f'test "vm oracle {cat}: refusal and atomic output tests" {{')
        lines.append("    let no_res: [elf.placement.Reservation] = []")
        for idx, e in enumerate(items):
            win_s = f"elf.placement.AddressWindow {{ start: {hx(e['window'][0])}, end: {hx(e['window'][1])} }}"
            if e["reservations"]:
                rname = f"r{idx}"
                lines.append(f"    let {rname} = {reservations_literal(e['reservations'])}")
            else:
                rname = "no_res"
            if e["call_place"]:
                pwin = e["placement_window"]
                pwin_s = f"elf.placement.AddressWindow {{ start: {hx(pwin[0])}, end: {hx(pwin[1])} }}"
                prname = rname
                if e["placement_reservations"] != e["reservations"]:
                    if e["placement_reservations"]:
                        prname = f"pr{idx}"
                        lines.append(f"    let {prname} = {reservations_literal(e['placement_reservations'])}")
                    else:
                        prname = "no_res"
                lines.append(
                    f"    let placed{idx} = place_ok({plan_fn(e['plan'])}, {hx(e['file_len'])}, {pwin_s}, "
                    f"{placement_policy_expr(e['exec_policy'], e['file_len'], e['plan'])}, {prname})"
                )
                lines += [f"    {line.strip()}" for line in emit_place_assert(e["placement"], indent="")]
                # emit_place_assert uses 'placed'; rewrite to placed{idx}
                lines[-len(emit_place_assert(e["placement"])):] = [
                    line.replace("expect_place(placed,", f"expect_place(placed{idx},")
                    for line in emit_place_assert(e["placement"])
                ]
            else:
                lines.append(f"    let placed{idx} = {placement_literal(e['placement'])}")
            lines.append(
                f"    expect_prepare_err({plan_fn(e['plan'])}, placed{idx}, {hx(e['file_len'])}, "
                f"{win_s}, {mapping_policy_literal(e['mapping_policy'])}, {rname}, "
                f"vm.VmError.{e['error']})"
            )
        lines.append("}")
        lines.append("")

    # --- Narrow-buffer atomic error tests --------------------------------
    for item in data["narrow"]:
        plan = item["plan"]
        win_s = f"elf.placement.AddressWindow {{ start: {hx(item['window'][0])}, end: {hx(item['window'][1])} }}"
        lines += [
            f'test "vm oracle guards: {item["id"]}" {{',
            "    let no_res: [elf.placement.Reservation] = []",
            f"    let placed = place_ok({plan_fn(plan)}, {hx(item['file_len'])}, {win_s}, "
            f"{placement_policy_expr('RequireFileBacked', item['file_len'], plan)}, no_res)",
        ]
        lines += emit_place_assert(item["placement"])
        lines += [
            f"    let pages = [vm.MapPage.empty(); {item['pages_cap']}]",
            f"    let guards = [vm.GuardRegion.empty(); {item['guards_cap']}]",
            "    pages[0] = sentinel_pages()",
            "    match (try vm.MappingPlan.prepare(",
            f"        {plan_fn(plan)}, placed, {hx(item['file_len'])}, {win_s}, "
            f"{mapping_policy_literal(item['mapping_policy'])}, no_res, mut pages, mut guards,",
            "    )) {",
            "        .Ok(_) => assert false,",
            f"        .Err(e) => assert e == vm.VmError.{item['error']},",
            "    }",
            "    assert pages[0].vaddr == 0xdead000u64",
            "    assert guards[0].start == 0u64",
            "}",
            "",
        ]

    # --- Allocation and rollback tests -----------------------------------
    for a in data["allocate"]:
        setup = a["setup"]
        plan = setup["plan"]
        fl = setup["file_len"]
        win_s = f"elf.placement.AddressWindow {{ start: {hx(setup['window'][0])}, end: {hx(setup['window'][1])} }}"
        page_count = setup["mapping"]["page_count"]
        pages_len = max(8, page_count + 2)
        lines += [
            f'test "vm oracle rollback: {a["id"]}" {{',
            "    let no_res: [elf.placement.Reservation] = []",
            f"    let placed = place_ok({plan_fn(plan)}, {hx(fl)}, {win_s}, "
            f"{placement_policy_expr('RequireFileBacked', fl, plan)}, no_res)",
        ]
        lines += emit_place_assert(setup["placement"])
        lines += [
            f"    let pages = [vm.MapPage.empty(); {pages_len}]",
            "    let guards = [vm.GuardRegion.empty(); 4]",
            "    let mp = match (try vm.MappingPlan.prepare(",
            f"        {plan_fn(plan)}, placed, {hx(fl)}, {win_s}, "
            f"{mapping_policy_literal(setup['mapping_policy'])}, no_res, mut pages, mut guards,",
            "    )) {",
            "        .Ok(v) => v,",
            "        .Err(_) => {",
            "            assert false",
            "            return",
            "        },",
            "    }",
        ]
        lines += emit_mapping_assert(setup["mapping"])
        lines.append(f"    let entries = [memory.MmapEntry {{ base: {hx(a['base'])}, length: {hx(a['frames'] * PAGE)}, kind: 1u32 }}]")
        lines.append(f"    let state = [0u64; {a['state_words']}]")
        if a["operation"] == "uninitialized":
            lines.append("    let alloc = memory.Allocator.empty()")
            lines.append("    let state_before = state[0]")
            lines.append(
                f"    assert (try mp.allocate(mut pages, mut alloc, mut state)) is .Err(vm.VmError.{a['expected_error']})"
            )
            lines.append("    assert state[0] == state_before && alloc.allocated_count() == 0u64")
            for i in range(page_count):
                lines.append(f"    assert pages[{i}].paddr == 0u64")
            lines += ["}", ""]
            continue
        lines.append("    let alloc = memory.Allocator.empty()")
        lines.append(
            f"    match (try alloc.init_from_entries(mut state, {hx(a['base'])}, {hx(a['frames'])}, entries)) {{"
        )
        lines += [
            "        .Ok(_) => {},",
            "        .Err(_) => {",
            "            assert false",
            "            return",
            "        },",
            "    }",
        ]
        if a["corrupt_words"] is not None:
            for wi, word in enumerate(a["corrupt_words"]):
                lines.append(f"    state[{wi}] = {hx(word)}")
        lines.append("    let state_before = state[0]" if a["state_words"] == 1 else "    let state0_before = state[0]\n    let state1_before = state[1]")
        if a["operation"] == "bad_sum":
            lines.append("    pages[0].zero_suffix = pages[0].zero_suffix - 1u64")
        elif a["operation"] == "descending":
            lines.append("    pages[1].vaddr = pages[0].vaddr")
        elif a["operation"] == "wx_page":
            lines.append("    pages[0].permissions = vm.Permissions { read: true, write: true, execute: true }")
        elif a["operation"] == "already_mapped":
            lines.append(f"    pages[2].paddr = {hx(a['base'])}")
        if a["expected_error"] is not None:
            lines.append(
                f"    match (try mp.allocate(mut pages, mut alloc, mut state)) {{"
            )
            lines += [
                "        .Ok(_) => assert false,",
                f"        .Err(e) => assert e == vm.VmError.{a['expected_error']},",
                "    }",
            ]
        else:
            lines.append(
                "    match (try mp.allocate(mut pages, mut alloc, mut state)) {"
            )
            lines += [
                "        .Ok(_) => {},",
                "        .Err(_) => {",
                "            assert false",
                "            return",
                "        },",
                "    }",
            ]
        if a["operation"] == "success":
            lines.append(f"    assert alloc.allocated_count() == {hx(page_count)}")
            lines.append(f"    assert alloc.free_count() == {hx(a['frames'] - page_count)}")
            for i, frame_idx in enumerate(a["expected_frames"]):
                addr = a["base"] + frame_idx * PAGE
                lines.append(f"    assert pages[{i}].paddr == {hx(addr)}")
            lines.append(f"    let state_after = state[0]")
            lines.append("    let free_before = alloc.free_count()")
            lines.append("    let allocated_before = alloc.allocated_count()")
            lines.append(
                "    assert (try mp.allocate(mut pages, mut alloc, mut state)) is .Err(vm.VmError.AlreadyMapped)"
            )
            lines.append("    assert alloc.free_count() == free_before && alloc.allocated_count() == allocated_before")
            lines.append("    assert state[0] == state_after")
        elif a["operation"] == "rollback":
            lines.append("    assert alloc.allocated_count() == 0u64")
            lines.append(f"    assert alloc.free_count() == {hx(a['frames'])}")
            if a["state_words"] == 1:
                lines.append("    assert state[0] == state_before")
            else:
                lines.append("    assert state[0] == state0_before && state[1] == state1_before")
            for i in range(page_count):
                lines.append(f"    assert pages[{i}].paddr == 0u64")
            # Check every frame state after restore.
            if a["frames"] <= 8:
                for i in range(a["frames"]):
                    addr = a["base"] + i * PAGE
                    want = "Free" if i < a["rollback_partial"] else "Unavailable"
                    lines.append(
                        f"    assert alloc.frame_state(state, {hx(addr)})? is memory.FrameState.{want}"
                    )
            else:
                lines.append(f"    assert alloc.frame_state(state, {hx(a['base'])})? is memory.FrameState.Free")
                lines.append(f"    assert alloc.frame_state(state, {hx(a['base'] + 32 * PAGE)})? is memory.FrameState.Free")
                for i in (1, 31, 33, 39):
                    addr = a["base"] + i * PAGE
                    lines.append(
                        f"    assert alloc.frame_state(state, {hx(addr)})? is memory.FrameState.Unavailable"
                    )
        else:
            lines.append("    assert alloc.allocated_count() == 0u64")
            lines.append(f"    assert alloc.free_count() == {hx(a['frames'])}")
            if a["state_words"] == 1:
                lines.append("    assert state[0] == state_before")
            else:
                lines.append("    assert state[0] == state0_before && state[1] == state1_before")
            if a["operation"] == "already_mapped":
                lines.append(f"    assert pages[2].paddr == {hx(a['base'])}")
            else:
                for i in range(page_count):
                    lines.append(f"    assert pages[{i}].paddr == 0u64")
        lines += ["}", ""]

    return "\n".join(lines).rstrip() + "\n"


def build_all() -> dict:
    return build_cases()


def cmd_write() -> int:
    data = build_all()
    source = render(data)
    GENERATED.parent.mkdir(parents=True, exist_ok=True)
    GENERATED.write_text(source, encoding="utf-8")
    print(f"wrote {GENERATED.relative_to(ROOT)} ({len(source.splitlines())} lines)")
    return 0


def cmd_check() -> int:
    data = build_all()
    source = render(data)
    current = GENERATED.read_text(encoding="utf-8") if GENERATED.exists() else ""
    if current != source:
        print(f"FAIL: {GENERATED.relative_to(ROOT)} is not current; run --write", file=sys.stderr)
        return 1
    print(
        f"vm oracle check ok: {len(data['cases'])} prepare success cases, "
        f"{len(data['errors'])} refusal cases, {len(data['narrow'])} buffer cases, "
        f"{len(data['allocate'])} allocation/rollback cases"
    )
    return 0


def cmd_summary() -> int:
    data = build_all()
    out = {
        "prepare_success": len(data["cases"]),
        "prepare_errors": len(data["errors"]),
        "narrow_buffers": len(data["narrow"]),
        "allocate_rollback": len(data["allocate"]),
        "categories": {},
    }
    for item in data["cases"] + data["errors"]:
        cat = item["category"]
        out["categories"][cat] = out["categories"].get(cat, 0) + 1
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--write", action="store_true")
    group.add_argument("--check", action="store_true")
    group.add_argument("--summary", action="store_true")
    args = parser.parse_args(argv)
    if args.write:
        return cmd_write()
    if args.check:
        return cmd_check()
    return cmd_summary()


if __name__ == "__main__":
    raise SystemExit(main())
