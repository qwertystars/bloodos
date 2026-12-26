#!/usr/bin/env python3
"""Independent bounded exhaustive placement oracle for verification/elf.

This verification tooling reads pinned metadata statically, never executes package
payloads, maintainer scripts, extracted binaries, or guest code. It independently
models `components/elf/placement.blood` policy from the documented contract and
generates deterministic Blood conformance tests over:

  - bounded exhaustive windows and aligned ET_DYN bias search,
  - unordered/overlapping reservations (single and pair combinations),
  - alignment normalization and unplaceable alignments,
  - inclusive file/memory budgets and file-length checks,
  - forged/inconsistent LoadPlan controls,
  - real static LoadPlans from hash-pinned Ubuntu headers.

Usage:
  python3 -B verification/elf/tools/placement_oracle.py --write
  python3 -B verification/elf/tools/placement_oracle.py --check
  python3 -B verification/elf/tools/placement_oracle.py --summary
"""
from __future__ import annotations

import argparse
import copy
import gzip
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import elf_oracle as eo  # noqa: E402

ROOT = eo.ROOT
VERIF = eo.VERIF
GENERATED = VERIF / "tests" / "placement_generated_tests.blood"
PAGE = 4096
USER_LIMIT = eo.USER_ADDR_LIMIT
U64_MAX = eo.U64_MAX
MAX_RESERVATIONS = 64
MAX_LOAD_SEGMENTS = 16


class PlacementOracleError(ValueError):
    pass


def page_down(x: int) -> int:
    return x & ~(PAGE - 1) & U64_MAX


def page_up(x: int) -> int | None:
    if x > U64_MAX - (PAGE - 1):
        return None
    return (x + PAGE - 1) & ~(PAGE - 1) & U64_MAX


def is_power_of_two(x: int) -> bool:
    return x != 0 and (x & (x - 1)) == 0


def seg(off: int, va: int, fs: int, ms: int, al: int = PAGE, flags: int = 0) -> dict:
    return {
        "file_offset": off,
        "vaddr": va,
        "file_size": fs,
        "mem_size": ms,
        "align": al,
        "flags": flags,
    }


def make_plan(
    kind: str,
    segments: list[dict],
    entry: int = 0,
    has_entry: bool | None = None,
    interpreter_present: bool = False,
    osabi: int = 0,
) -> dict:
    if has_entry is None:
        has_entry = entry != 0
    min_vaddr = min(s["vaddr"] for s in segments)
    max_vaddr = max(s["vaddr"] + s["mem_size"] for s in segments)
    min_page = min(page_down(s["vaddr"]) for s in segments)
    max_page = max(page_up(s["vaddr"] + s["mem_size"]) for s in segments)
    total = sum(s["mem_size"] for s in segments)
    return {
        "kind": kind,
        "osabi": osabi,
        "entry": entry,
        "has_entry": has_entry,
        "interpreter": {"present": interpreter_present, "file_offset": 0, "length": 0},
        "segment_count": len(segments),
        "segments": [dict(s) for s in segments],
        "min_vaddr": min_vaddr,
        "max_vaddr": max_vaddr,
        "span_start": min_page,
        "span_end": max_page,
        "total_mem_bytes": total,
    }


def canonical_plan(plan: dict) -> dict:
    """Pad a plan to the 16-slot fixed array shape used by Blood literals."""
    out = copy.deepcopy(plan)
    segs = out["segments"]
    while len(segs) < MAX_LOAD_SEGMENTS:
        segs.append(seg(0, 0, 0, 0, 0, 0))
    return out


def max_file_end(plan: dict) -> int:
    end = 0
    for s in plan["segments"][: plan["segment_count"]]:
        end = max(end, s["file_offset"] + s["file_size"])
    return end


def page_ranges(plan: dict) -> list[tuple[int, int]]:
    out = []
    for s in plan["segments"][: plan["segment_count"]]:
        out.append((page_down(s["vaddr"]), page_up(s["vaddr"] + s["mem_size"])))
    return out


def strict_plan_error(plan: dict, file_len: int) -> str | None:
    """Return InvalidPlan for forged plans violating validated LoadPlan invariants.

    These are properties guaranteed by `elf.LoadPlan.validate` and relied on by any
    consumer of a validated plan; the placement policy explicitly claims to reject
    inconsistent plans. Kept separate from documented local checks so tests can
    characterize exactly which checks are present/absent.
    """
    count = plan["segment_count"]
    if count == 0 or count > MAX_LOAD_SEGMENTS:
        return "InvalidPlan"
    if plan["kind"] == "Exec" and not plan["has_entry"]:
        return "InvalidPlan"
    if plan["kind"] not in ("Exec", "Dyn"):
        return "InvalidPlan"
    if plan["has_entry"] != (plan["entry"] != 0):
        return "InvalidPlan"
    if plan["kind"] == "Dyn" and plan["interpreter"]["present"] and not plan["has_entry"]:
        return "InvalidPlan"
    segs = plan["segments"][:count]
    if plan["has_entry"]:
        ok_entry = False
        for s in segs:
            if (s["flags"] & eo.PF_X) and s["file_size"] > 0:
                if s["vaddr"] <= plan["entry"] < s["vaddr"] + s["file_size"]:
                    ok_entry = True
        if not ok_entry:
            return "InvalidPlan"
    # Page-rounded segment intervals must not overlap (validator invariant, W^X-safe).
    intervals = []
    for s in segs:
        if s["mem_size"] == 0:
            return "InvalidPlan"
        st = page_down(s["vaddr"])
        en = page_up(s["vaddr"] + s["mem_size"])
        if en is None:
            return "ArithmeticOverflow"
        intervals.append((st, en))
    for i in range(len(intervals)):
        for j in range(i + 1, len(intervals)):
            if intervals[i][0] < intervals[j][1] and intervals[j][0] < intervals[i][1]:
                return "InvalidPlan"
    return None


def analyze_plan(plan: dict, file_len: int, strict: bool = False) -> tuple[str | None, dict | None]:
    count = plan["segment_count"]
    if count == 0 or count > MAX_LOAD_SEGMENTS:
        return "InvalidPlan", None
    if plan["kind"] == "Exec" and not plan["has_entry"]:
        return "InvalidPlan", None
    if plan["kind"] not in ("Exec", "Dyn"):
        return "InvalidPlan", None
    if strict:
        strict_err = strict_plan_error(plan, file_len)
        if strict_err is not None:
            return strict_err, None
    alignment = PAGE
    min_vaddr = U64_MAX
    max_vaddr = 0
    min_page = U64_MAX
    max_page = 0
    content_bytes = 0
    mapped_bytes = 0
    max_file = 0
    has_exec = False
    all_exec_file_backed = True
    segs = plan["segments"][:count]
    for i, s in enumerate(segs):
        if s["mem_size"] == 0 or s["file_size"] > s["mem_size"]:
            return "InvalidPlan", None
        if s["flags"] & ~0x7:
            return "InvalidPlan", None
        if (s["flags"] & (eo.PF_W | eo.PF_X)) == (eo.PF_W | eo.PF_X):
            return "InvalidPlan", None
        if i > 0 and segs[i - 1]["vaddr"] >= s["vaddr"]:
            return "InvalidPlan", None
        if s["file_offset"] > U64_MAX - s["file_size"]:
            return "ArithmeticOverflow", None
        file_end = s["file_offset"] + s["file_size"]
        max_file = max(max_file, file_end)
        if s["vaddr"] > U64_MAX - s["mem_size"]:
            return "ArithmeticOverflow", None
        vend = s["vaddr"] + s["mem_size"]
        if vend > USER_LIMIT:
            return "InvalidPlan", None
        if s["align"] not in (0, 1):
            if not is_power_of_two(s["align"]):
                return "InvalidPlan", None
            if s["vaddr"] % s["align"] != s["file_offset"] % s["align"]:
                return "InvalidPlan", None
            if s["align"] > alignment:
                alignment = s["align"]
        if (s["vaddr"] & (PAGE - 1)) != (s["file_offset"] & (PAGE - 1)):
            return "InvalidPlan", None
        ps = page_down(s["vaddr"])
        pe = page_up(vend)
        if pe is None:
            return "ArithmeticOverflow", None
        min_page = min(min_page, ps)
        max_page = max(max_page, pe)
        min_vaddr = min(min_vaddr, s["vaddr"])
        max_vaddr = max(max_vaddr, vend)
        seg_pages = pe - ps
        if mapped_bytes > U64_MAX - seg_pages or content_bytes > U64_MAX - s["mem_size"]:
            return "ArithmeticOverflow", None
        mapped_bytes += seg_pages
        content_bytes += s["mem_size"]
        if s["flags"] & eo.PF_X:
            has_exec = True
            if s["file_size"] == 0:
                all_exec_file_backed = False
    if not has_exec:
        return "InvalidPlan", None
    if plan["span_start"] != min_page or plan["span_end"] != max_page or min_page >= max_page:
        return "InvalidPlan", None
    if plan["min_vaddr"] != min_vaddr or plan["max_vaddr"] != max_vaddr:
        return "InvalidPlan", None
    if content_bytes != plan["total_mem_bytes"]:
        return "InvalidPlan", None
    if strict:
        # Extra fixed-array consistency: unused slots are zeroed in validated plans.
        for s in plan["segments"][count:]:
            if any(s[k] != 0 for k in ("file_offset", "vaddr", "file_size", "mem_size", "align", "flags")):
                return "InvalidPlan", None
    if file_len < max_file:
        return "FileLengthMismatch", None
    return None, {
        "alignment": alignment,
        "span_start": min_page,
        "span_end": max_page,
        "span_bytes": max_page - min_page,
        "content_bytes": content_bytes,
        "mapped_bytes": mapped_bytes,
        "all_exec_file_backed": all_exec_file_backed,
    }


def ranges_overlap(a0: int, a1: int, b0: int, b1: int) -> bool:
    return a0 < b1 and b0 < a1


def _first_aligned_ge_pos(start: int, alignment: int) -> int | None:
    if not is_power_of_two(alignment):
        return None
    if start == 0:
        return alignment
    c = ((start + alignment - 1) // alignment) * alignment
    if c >= (1 << 64):
        return None
    return c


def place_oracle(
    plan: dict,
    file_len: int,
    window: tuple[int, int],
    policy: tuple[int, int, str],
    reservations: list[tuple[int, int]],
    strict: bool = True,
) -> tuple[str | None, dict | None]:
    """Brute-force bounded placement oracle.

    For ET_DYN, enumerates every aligned candidate bias in the feasible bounded window
    and chooses the first whose mapped span is reservation-free. No jump optimization
    is assumed, so this independently checks the component's ascending/jump search.
    """
    err, facts = analyze_plan(plan, file_len, strict=strict)
    if err is not None:
        return err, None
    ws, we = window
    max_file, max_mem, exec_policy = policy
    if ws >= we or (ws & (PAGE - 1)) != 0 or (we & (PAGE - 1)) != 0 or we > USER_LIMIT:
        return "InvalidWindow", None
    if len(reservations) > MAX_RESERVATIONS:
        return "TooManyReservations", None
    for rs, re in reservations:
        if rs >= re or (rs & (PAGE - 1)) != 0 or (re & (PAGE - 1)) != 0 or re > USER_LIMIT:
            return "InvalidReservation", None
    if exec_policy == "RequireFileBacked" and not facts["all_exec_file_backed"]:
        return "ExecutableNotFileBacked", None
    if file_len > max_file:
        return "FileBudgetExceeded", None
    if facts["content_bytes"] > max_mem or facts["mapped_bytes"] > max_mem:
        return "MemoryBudgetExceeded", None
    span_start = facts["span_start"]
    span_end = facts["span_end"]
    if plan["kind"] == "Exec":
        map_start = plan["span_start"]
        map_end = plan["span_end"]
        if map_start < ws or map_end > we:
            return "OutOfWindow", None
        if any(ranges_overlap(map_start, map_end, rs, re) for rs, re in reservations):
            return "FixedPlacementConflict", None
        entry = plan["entry"] if plan["has_entry"] else 0
        if plan["has_entry"] and (entry < map_start or entry >= map_end):
            if strict:
                return "InvalidPlan", None
            return "InvalidPlan", None
        return None, {
            "kind": plan["kind"],
            "alignment": facts["alignment"],
            "bias": 0,
            "entry": entry,
            "has_entry": plan["has_entry"],
            "map_start": map_start,
            "map_end": map_end,
            "file_bytes": file_len,
            "content_bytes": facts["content_bytes"],
            "mapped_bytes": facts["mapped_bytes"],
            "segment_count": plan["segment_count"],
        }
    if span_end > we - ws:
        return "WindowTooSmall", None
    max_bias = we - span_end
    alignment = facts["alignment"]
    candidate = _first_aligned_ge_pos(ws, alignment)
    if candidate is None or candidate > max_bias:
        return "UnplaceableAlignment", None
    chosen = None
    # Brute-force bounded enumeration (bounded by test windows; caller supplies small
    # windows or large alignment for real headers).
    while candidate <= max_bias:
        map_start = candidate + span_start
        map_end = candidate + span_end
        if not (ws <= map_start < map_end <= we):
            return "ArithmeticOverflow", None
        if not any(ranges_overlap(map_start, map_end, rs, re) for rs, re in reservations):
            chosen = candidate
            break
        candidate += alignment
    if chosen is None:
        return "NoFeasibleBias", None
    map_start = chosen + span_start
    map_end = chosen + span_end
    entry = 0
    if plan["has_entry"]:
        entry = chosen + plan["entry"]
        if entry < map_start or entry >= map_end:
            return "ArithmeticOverflow", None
    return None, {
        "kind": plan["kind"],
        "alignment": alignment,
        "bias": chosen,
        "entry": entry,
        "has_entry": plan["has_entry"],
        "map_start": map_start,
        "map_end": map_end,
        "file_bytes": file_len,
        "content_bytes": facts["content_bytes"],
        "mapped_bytes": facts["mapped_bytes"],
        "segment_count": plan["segment_count"],
    }


# ---------------------------------------------------------------------------
# Plan shapes and bounded exhaustive cases.
# ---------------------------------------------------------------------------

def valid_shapes() -> dict[str, dict]:
    shapes = {}
    shapes["a_min"] = make_plan(
        "Dyn",
        [seg(0, 0, 0x100, 0x100, PAGE, eo.PF_R | eo.PF_X)],
    )
    shapes["b_offset"] = make_plan(
        "Dyn",
        [seg(0x1000, 0x1000, 0x100, 0x100, PAGE, eo.PF_R | eo.PF_X)],
    )
    shapes["c_gap_entry"] = make_plan(
        "Dyn",
        [
            seg(0, 0, 0x100, 0x100, PAGE, eo.PF_R),
            seg(0x2000, 0x2000, 0x100, 0x200, PAGE, eo.PF_R | eo.PF_X),
        ],
        entry=0x2050,
    )
    shapes["d_align2"] = make_plan(
        "Dyn",
        [seg(0, 0, 0x100, 0x100, 2 * PAGE, eo.PF_R | eo.PF_X)],
    )
    shapes["e_align0"] = make_plan(
        "Dyn",
        [seg(0, 0, 0x100, 0x100, 0, eo.PF_R | eo.PF_X)],
    )
    shapes["f_align1"] = make_plan(
        "Dyn",
        [seg(0, 0, 0x100, 0x100, 1, eo.PF_R | eo.PF_X)],
    )
    shapes["g_bss_exec"] = make_plan(
        "Dyn",
        [seg(0, 0, 0, 0x100, PAGE, eo.PF_X)],
    )
    shapes["h_mixed_exec"] = make_plan(
        "Dyn",
        [
            seg(0, 0, 0x100, 0x100, PAGE, eo.PF_R | eo.PF_X),
            seg(0x1000, 0x1000, 0, 0x100, PAGE, eo.PF_X),
        ],
    )
    shapes["i_offset_align"] = make_plan(
        "Dyn",
        [seg(0x2000, 0x2000, 0x100, 0x100, 2 * PAGE, eo.PF_R | eo.PF_X)],
    )
    shapes["j_exec"] = make_plan(
        "Exec",
        [seg(0x2000, 0x2000, 0x100, 0x200, PAGE, eo.PF_R | eo.PF_X)],
        entry=0x2050,
    )
    shapes["k_exec_two"] = make_plan(
        "Exec",
        [
            seg(0x1000, 0x1000, 0x100, 0x100, PAGE, eo.PF_R),
            seg(0x3000, 0x3000, 0x100, 0x200, PAGE, eo.PF_R | eo.PF_X),
        ],
        entry=0x3050,
    )
    return shapes


def plan_file_len(plan: dict, extra: int = 0) -> int:
    return max(64, max_file_end(plan) + extra)


def plan_budgets(plan: dict) -> tuple[int, int]:
    fl = plan_file_len(plan)
    err, facts = analyze_plan(plan, fl, strict=True)
    if err is not None:
        raise PlacementOracleError(f"test shape invalid: {err}")
    assert facts is not None
    return fl, max(facts["content_bytes"], facts["mapped_bytes"])


def window(page_start: int, page_end: int) -> tuple[int, int]:
    return page_start * PAGE, page_end * PAGE


def reserve(pages: list[tuple[int, int]]) -> list[tuple[int, int]]:
    return [(a * PAGE, b * PAGE) for a, b in pages]


def build_placement_cases() -> tuple[list[dict], list[dict]]:
    """Return (green cases, forged/inconsistent probe cases)."""
    shapes = valid_shapes()
    green: list[dict] = []

    def add_green(
        cid: str,
        group: str,
        plan_name: str,
        file_len: int,
        win: tuple[int, int],
        policy: tuple[int, int, str],
        reservations: list[tuple[int, int]],
        strict: bool = True,
    ):
        plan = shapes[plan_name] if isinstance(plan_name, str) else plan_name
        err, placed = place_oracle(plan, file_len, win, policy, reservations, strict=strict)
        green.append(
            {
                "id": cid,
                "group": group,
                "plan": plan,
                "file_len": file_len,
                "window": win,
                "policy": policy,
                "reservations": reservations,
                "error": err,
                "placement": placed,
            }
        )

    # 1. Exhaustive bounded windows (pages 0..7) for all valid plan shapes.
    for name, plan in shapes.items():
        fl = plan_file_len(plan)
        mf, mm = plan_budgets(plan)
        policy = (mf, mm, "RequireFileBacked") if name not in ("g_bss_exec", "h_mixed_exec") else (mf, mm, "AllowBssOnlyExec")
        for ws in range(0, 7):
            for we in range(ws + 1, 9):
                add_green(
                    f"window_{name}_{ws}_{we}",
                    "windows",
                    name,
                    fl,
                    window(ws, we),
                    policy,
                    [],
                )

    # 2. Unordered/overlapping reservation exhaustiveness over a 6-page universe.
    # All page intervals [i, j) with 0 <= i < j <= 6.
    intervals = [(i, j) for i in range(6) for j in range(i + 1, 7)]
    for idx, one in enumerate(intervals):
        plan = shapes["a_min"]
        mf, mm = plan_budgets(plan)
        add_green(
            f"res_single_{idx}",
            "reservations_single",
            "a_min",
            plan_file_len(plan),
            window(0, 6),
            (mf, mm, "RequireFileBacked"),
            reserve([one]),
        )
    # All ordered pairs with repetition (includes ascending, reversed/unordered,
    # overlapping, containment, duplicates, and disjoint cases).
    for idx, i in enumerate(intervals):
        for jdx, j in enumerate(intervals):
            plan = shapes["a_min"]
            mf, mm = plan_budgets(plan)
            add_green(
                f"res_pair_a_{idx}_{jdx}",
                "reservations_pairs",
                "a_min",
                plan_file_len(plan),
                window(0, 6),
                (mf, mm, "RequireFileBacked"),
                reserve([i, j]),
            )
    # Same ordered pair universe against a 3-page span with an internal gap and offset entry.
    for idx, i in enumerate(intervals):
        for jdx, j in enumerate(intervals):
            plan = shapes["c_gap_entry"]
            mf, mm = plan_budgets(plan)
            add_green(
                f"res_pair_c_{idx}_{jdx}",
                "reservations_pairs",
                "c_gap_entry",
                plan_file_len(plan),
                window(0, 6),
                (mf, mm, "RequireFileBacked"),
                reserve([i, j]),
            )
    # Alignment-2 probe with all single intervals and a slice of unordered pairs
    # across a 8-page universe (tests alignment rounding + reservation jump).
    intervals8 = [(i, j) for i in range(8) for j in range(i + 1, 9)]
    for idx in range(0, len(intervals8), 2):
        plan = shapes["d_align2"]
        mf, mm = plan_budgets(plan)
        add_green(
            f"res_single_align2_{idx}",
            "reservations_single",
            "d_align2",
            plan_file_len(plan),
            window(0, 8),
            (mf, mm, "RequireFileBacked"),
            reserve([intervals8[idx]]),
        )
    # Nonzero span-start + nonzero alignment with overlapping/unordered pair chains.
    for idx in range(0, len(intervals8), 3):
        for jdx in range(idx, len(intervals8), 5):
            plan = shapes["i_offset_align"]
            mf, mm = plan_budgets(plan)
            add_green(
                f"res_pair_i_{idx}_{jdx}",
                "reservations_pairs",
                "i_offset_align",
                plan_file_len(plan),
                window(0, 8),
                (mf, mm, "RequireFileBacked"),
                reserve([intervals8[jdx], intervals8[idx]]),
            )

    # 3. Window/reservation syntax and count bounds.
    base = shapes["a_min"]
    mf, mm = plan_budgets(base)
    fl = plan_file_len(base)
    pol = (mf, mm, "RequireFileBacked")
    for cid, win in (
        ("win_zero", (0, 0)),
        ("win_reversed", (0x2000, 0x1000)),
        ("win_unaligned_start", (1, 0x2000)),
        ("win_unaligned_end", (0, 0x2001)),
        ("win_limit_plus", (0, USER_LIMIT + PAGE)),
        ("win_u64max_end", (0, U64_MAX)),
        ("win_exact_limit", (USER_LIMIT - 8 * PAGE, USER_LIMIT)),
        ("win_start_zero_end_limit", (0, USER_LIMIT)),
    ):
        add_green(cid, "syntax", "a_min", fl, win, pol, [])
    invalid_res = [
        ("res_unaligned_start", [(1, PAGE)]),
        ("res_unaligned_end", [(0, PAGE + 1)]),
        ("res_empty", [(PAGE, PAGE)]),
        ("res_reversed", [(2 * PAGE, PAGE)]),
        ("res_limit_plus", [(0, USER_LIMIT + PAGE)]),
        ("res_start_limit", [(USER_LIMIT, U64_MAX)]),
    ]
    for cid, rs in invalid_res:
        add_green(cid, "syntax", "a_min", fl, window(0, 6), pol, rs)
    # Valid reservation exactly at the user limit and outside the window.
    add_green("res_at_limit_outside", "syntax", "a_min", fl, window(0, 6), pol, [(USER_LIMIT - PAGE, USER_LIMIT)])
    # 64 identical reservations accepted; 65 refused before syntax use.
    rs64 = [(0, PAGE)] * 64
    add_green("res_64_duplicates", "syntax", "a_min", fl, window(0, 6), pol, rs64)
    rs65 = [(0, PAGE)] * 65
    add_green("res_65_refused", "syntax", "a_min", fl, window(0, 6), pol, rs65)

    # 4. Alignment boundaries (2 MiB, 2^63, 4-page, huge window scan bounded).
    shapes_extra = {
        "l_align_2m": make_plan(
            "Dyn",
            [seg(0, 0, 0x100, 0x100, 0x200000, eo.PF_R | eo.PF_X)],
        ),
        "m_align_2p63": make_plan(
            "Dyn",
            [seg(0, 0, 0x100, 0x100, 0x8000000000000000, eo.PF_R | eo.PF_X)],
        ),
        "n_align_4p": make_plan(
            "Dyn",
            [seg(0, 0, 0x100, 0x100, 4 * PAGE, eo.PF_R | eo.PF_X)],
        ),
        "o_top_exec": make_plan(
            "Exec",
            [seg(USER_LIMIT - PAGE, USER_LIMIT - PAGE, 0x100, 0x100, PAGE, eo.PF_R | eo.PF_X)],
            entry=USER_LIMIT - PAGE + 0x50,
        ),
        "p_top_dyn": make_plan(
            "Dyn",
            [seg(0, 0, 0x100, 0x100, PAGE, eo.PF_R | eo.PF_X)],
        ),
        "q_high_dyn": make_plan(
            "Dyn",
            [seg(USER_LIMIT - PAGE, USER_LIMIT - PAGE, 0x100, 0x100, PAGE, eo.PF_R | eo.PF_X)],
        ),
    }
    shapes.update(shapes_extra)
    for name in ("l_align_2m", "m_align_2p63", "n_align_4p"):
        plan = shapes[name]
        fl2 = plan_file_len(plan)
        mf2, mm2 = plan_budgets(plan)
        pol2 = (mf2, mm2, "RequireFileBacked")
        for cid, win in (
            (f"{name}_w0", window(0, 8)),
            (f"{name}_w1", window(1, 8)),
            (f"{name}_w2", window(0, 4)),
            (f"{name}_wbig", (0, 0x500000)),
        ):
            add_green(cid, "alignment", name, fl2, win, pol2, [])
    # 2 MiB alignment with reservation at first 2 MiB-aligned candidate.
    plan = shapes["l_align_2m"]
    fl2 = plan_file_len(plan)
    mf2, mm2 = plan_budgets(plan)
    pol2 = (mf2, mm2, "RequireFileBacked")
    add_green("align_2m_blocked_first", "alignment", "l_align_2m", fl2, (0, 0x500000), pol2, [(0x200000, 0x201000)])
    add_green("align_2m_blocked_two", "alignment", "l_align_2m", fl2, (0, 0x700000), pol2, [(0x400000, 0x401000), (0x200000, 0x201000)])
    add_green("align_2m_no_space", "alignment", "l_align_2m", fl2, (0x1000, 0x1FF000), pol2, [])
    # Exact top-of-user-range placement.
    add_green("top_exec_exact", "arithmetic", "o_top_exec", plan_file_len(shapes["o_top_exec"]), (USER_LIMIT - PAGE, USER_LIMIT), (plan_budgets(shapes["o_top_exec"])[0], plan_budgets(shapes["o_top_exec"])[1], "RequireFileBacked"), [])
    add_green("top_dyn_exact_window", "arithmetic", "p_top_dyn", plan_file_len(shapes["p_top_dyn"]), (USER_LIMIT - PAGE, USER_LIMIT), (plan_budgets(shapes["p_top_dyn"])[0], plan_budgets(shapes["p_top_dyn"])[1], "RequireFileBacked"), [])
    add_green("high_dyn_unplaceable", "arithmetic", "q_high_dyn", plan_file_len(shapes["q_high_dyn"]), (0, USER_LIMIT), (plan_budgets(shapes["q_high_dyn"])[0], plan_budgets(shapes["q_high_dyn"])[1], "RequireFileBacked"), [])

    # 5. Inclusive file/memory budgets and file-length sufficiency.
    for name in ("a_min", "c_gap_entry", "g_bss_exec", "h_mixed_exec"):
        plan = shapes[name]
        maxf, maxm = plan_budgets(plan)
        f_end = max_file_end(plan)
        fl_base = max(64, f_end)
        # Use Allow policy here so BSS shapes reach budgets; strict is tested separately.
        pol_b = (max(maxf, fl_base + 0x100), max(maxm, 0x4000), "AllowBssOnlyExec")
        win_b = window(0, 8)
        for cid, flv in (
            (f"{name}_flen_below", max(0, fl_base - 1)),
            (f"{name}_flen_exact", fl_base),
            (f"{name}_flen_plus", fl_base + 0x100),
        ):
            add_green(cid, "budgets", name, flv, win_b, pol_b, [], strict=False)
        for cid, p in (
            (f"{name}_file_exact", (fl_base, maxm, "AllowBssOnlyExec")),
            (f"{name}_file_below", (max(0, fl_base - 1), maxm, "AllowBssOnlyExec")),
            (f"{name}_file_budget_below_len", (fl_base - 1, maxm, "AllowBssOnlyExec")),
            (f"{name}_mem_below_content", (fl_base, max(0, plan["total_mem_bytes"] - 1), "AllowBssOnlyExec")),
            (f"{name}_mem_at_content", (fl_base, plan["total_mem_bytes"], "AllowBssOnlyExec")),
            (f"{name}_mem_exact", (fl_base, maxm, "AllowBssOnlyExec")),
            (f"{name}_mem_below_mapped", (fl_base, max(0, maxm - 1), "AllowBssOnlyExec")),
        ):
            add_green(cid, "budgets", name, fl_base, win_b, p, [], strict=False)
    # Strict executable policy on normal, BSS-only, mixed-X plans.
    for name in ("a_min", "g_bss_exec", "h_mixed_exec"):
        plan = shapes[name]
        maxf, maxm = plan_budgets(plan)
        add_green(f"{name}_strict", "policy", name, plan_file_len(plan), window(0, 6), (maxf, maxm, "RequireFileBacked"), [])
        add_green(f"{name}_allow", "policy", name, plan_file_len(plan), window(0, 6), (maxf, maxm, "AllowBssOnlyExec"), [])

    # 6. Deterministic refusal order combinations.
    add_green("order_filelen_before_window", "order", "a_min", max(0, max_file_end(base) - 1), (1, 0), pol, [])
    add_green("order_window_before_res", "order", "g_bss_exec", plan_file_len(shapes["g_bss_exec"]), (1, 0), (plan_budgets(shapes["g_bss_exec"])[0], plan_budgets(shapes["g_bss_exec"])[1], "RequireFileBacked"), [(1, PAGE)])
    add_green("order_res_before_policy", "order", "g_bss_exec", plan_file_len(shapes["g_bss_exec"]), window(0, 6), (plan_budgets(shapes["g_bss_exec"])[0], plan_budgets(shapes["g_bss_exec"])[1], "RequireFileBacked"), [(1, PAGE)])
    add_green("order_policy_before_budget", "order", "g_bss_exec", plan_file_len(shapes["g_bss_exec"]), window(0, 6), (0, 0, "RequireFileBacked"), [])
    add_green("order_file_budget_before_mem", "order", "a_min", 0x101, window(0, 6), (0x100, 0, "RequireFileBacked"), [])

    # 7. Real pinned headers (static LoadPlans from hash-verified metadata).
    real_plans = load_real_plans()
    for name, plan in real_plans.items():
        fl = plan["_file_len"]
        maxf, maxm = plan["_max_file"], plan["_max_memory"]
        win = plan_window(plan)
        res = plan_reservations(plan)
        add_green(
            f"real_{name}",
            "real",
            plan,
            fl,
            win,
            (maxf, maxm, "RequireFileBacked"),
            res,
            strict=True,
        )
        # Exact-budget-minus-one controls for real plans.
        add_green(
            f"real_{name}_tight_mem",
            "real",
            plan,
            fl,
            win,
            (maxf, max(0, maxm - 1), "RequireFileBacked"),
            [],
            strict=True,
        )

    # 8. Forged / inconsistent plan controls and strict-invariant gaps.
    gaps = []
    observations = []
    local_control_ids = {
        "f_count_zero", "f_count_17", "f_mem_zero", "f_filesz_gt_memsz",
        "f_bad_flags", "f_wx", "f_no_exec", "f_align_nonpow2", "f_page_misalign",
        "f_file_overflow", "f_vaddr_overflow", "f_vaddr_limit",
        "f_span_start_bad", "f_span_end_bad", "f_min_bad", "f_max_bad",
        "f_total_bad", "f_unsorted", "f_exec_no_entry",
    }
    gap_ids = {
        "f_overlap_same_page_wx", "f_overlap_same_page_rx_r",
        "f_entry_in_nonexec", "f_entry_in_bss", "f_exec_entry_zero_has",
        "f_dyn_interp_no_entry", "f_stale_entry_false", "f_entry_outside_span",
        "f_placeholder_nonzero",
    }
    observe_ids = {"f_osabi_invalid", "f_interp_meta_inconsistent"}
    forged_plans = forged_plan_mutations(shapes)
    seen_forged = set()
    for cid, plan, note in forged_plans:
        seen_forged.add(cid)
        fl = U64_MAX
        win = window(0, 9)
        pol = (U64_MAX, U64_MAX, "AllowBssOnlyExec")
        if cid in local_control_ids:
            # Local documented plan checks: include in the green suite exactly as
            # the independent oracle specifies.
            err, placed = place_oracle(plan, fl, win, pol, [], strict=True)
            green.append(
                {
                    "id": cid,
                    "group": "forged_local_controls",
                    "plan": plan,
                    "file_len": fl,
                    "window": win,
                    "policy": pol,
                    "reservations": [],
                    "error": err,
                    "placement": placed,
                }
            )
        elif cid in gap_ids:
            err, placed = place_oracle(plan, fl, win, pol, [], strict=True)
            gaps.append(
                {
                    "id": cid,
                    "plan": plan,
                    "file_len": fl,
                    "window": win,
                    "policy": pol,
                    "reservations": [],
                    "expected_error": err,
                    "placement": placed,
                    "note": note,
                }
            )
        elif cid in observe_ids:
            err, placed = place_oracle(plan, fl, win, pol, [], strict=True)
            observations.append(
                {
                    "id": cid,
                    "plan": plan,
                    "file_len": fl,
                    "window": win,
                    "policy": pol,
                    "reservations": [],
                    "oracle_error": err,
                    "placement": placed,
                    "note": note,
                }
            )
        else:
            raise PlacementOracleError(f"unclassified forged case {cid}")
    if seen_forged != local_control_ids | gap_ids | observe_ids:
        raise PlacementOracleError("forged case classification mismatch")
    return green, gaps, observations


def forged_plan_mutations(shapes: dict[str, dict]) -> list[tuple[str, dict, str]]:
    out = []
    base = copy.deepcopy(shapes["a_min"])

    def mut(cid: str, note: str, fn):
        p = copy.deepcopy(base)
        fn(p)
        out.append((cid, p, note))

    mut("f_count_zero", "segment_count=0", lambda p: p.__setitem__("segment_count", 0))
    mut("f_count_17", "segment_count=17", lambda p: p.__setitem__("segment_count", 17))
    mut("f_mem_zero", "segment mem_size=0", lambda p: p["segments"][0].__setitem__("mem_size", 0))
    mut("f_filesz_gt_memsz", "segment file_size>mem_size", lambda p: p["segments"][0].__setitem__("file_size", 0x200))
    mut("f_bad_flags", "unknown segment flag bit", lambda p: p["segments"][0].__setitem__("flags", 8))
    mut("f_wx", "W+X segment flags", lambda p: p["segments"][0].__setitem__("flags", eo.PF_R | eo.PF_W | eo.PF_X))
    mut("f_no_exec", "no executable segment", lambda p: p["segments"][0].__setitem__("flags", eo.PF_R))
    mut("f_align_nonpow2", "p_align non-power-of-two", lambda p: p["segments"][0].__setitem__("align", 3 * PAGE))
    mut("f_page_misalign", "page congruence mismatch", lambda p: (p["segments"][0].__setitem__("file_offset", 0x100), p.__setitem__("max_vaddr", 0x100)))
    mut("f_file_overflow", "file_offset+file_size wraps", lambda p: p["segments"][0].__setitem__("file_offset", U64_MAX - 0x10))
    mut("f_vaddr_overflow", "vaddr+mem_size wraps", lambda p: p["segments"][0].__setitem__("vaddr", U64_MAX - 0x10))
    mut("f_vaddr_limit", "vaddr+mem_size > USER_ADDR_LIMIT", lambda p: (p["segments"][0].__setitem__("vaddr", USER_LIMIT), p["segments"][0].__setitem__("file_offset", USER_LIMIT)))
    mut("f_span_start_bad", "span_start inconsistent", lambda p: p.__setitem__("span_start", PAGE))
    mut("f_span_end_bad", "span_end inconsistent", lambda p: p.__setitem__("span_end", 2 * PAGE))
    mut("f_min_bad", "min_vaddr inconsistent", lambda p: p.__setitem__("min_vaddr", PAGE))
    mut("f_max_bad", "max_vaddr inconsistent", lambda p: p.__setitem__("max_vaddr", 0x200))
    mut("f_total_bad", "total_mem_bytes inconsistent", lambda p: p.__setitem__("total_mem_bytes", 0x101))
    mut("f_unsorted", "descending vaddr", lambda p: _make_unsorted(p))
    mut("f_exec_no_entry", "ET_EXEC with has_entry=false", lambda p: _make_exec_no_entry(p))

    # Overlapping segments sorted by vaddr, same page, conflicting RW/RX and
    # self-consistent aggregate fields (component currently accepts these).
    overlap = make_plan(
        "Dyn",
        [
            seg(0x1000, 0x1000, 0x100, 0x100, PAGE, eo.PF_R | eo.PF_W),
            seg(0x1100, 0x1100, 0x100, 0x100, PAGE, eo.PF_R | eo.PF_X),
        ],
    )
    out.append(("f_overlap_same_page_wx", overlap, "sorted segments overlap same page with RW+RX"))
    overlap_exact = make_plan(
        "Dyn",
        [
            seg(0x1000, 0x1000, 0x100, 0x100, PAGE, eo.PF_R | eo.PF_X),
            seg(0x1100, 0x1100, 0x100, 0x100, PAGE, eo.PF_R),
        ],
    )
    out.append(("f_overlap_same_page_rx_r", overlap_exact, "sorted segments overlap same page"))
    # Forged entry/has_entry/interpreter invariants.
    forged_entry = make_plan(
        "Dyn",
        [
            seg(0, 0, 0x100, 0x100, PAGE, eo.PF_R | eo.PF_X),
            seg(0x2000, 0x2000, 0x100, 0x100, PAGE, eo.PF_R),
        ],
        entry=0x2050,
        has_entry=True,
    )
    out.append(("f_entry_in_nonexec", forged_entry, "entry points into non-exec segment"))
    forged_bss = make_plan(
        "Exec",
        [seg(0x2000, 0x2000, 0x100, 0x200, PAGE, eo.PF_R | eo.PF_X)],
        entry=0x2180,
        has_entry=True,
    )
    out.append(("f_entry_in_bss", forged_bss, "entry points into BSS beyond filesz"))
    forged_exec_zero = make_plan(
        "Exec",
        [seg(0, 0, 0x100, 0x100, PAGE, eo.PF_R | eo.PF_X)],
        entry=0,
        has_entry=True,
    )
    out.append(("f_exec_entry_zero_has", forged_exec_zero, "Exec has_entry=true but entry=0"))
    forged_dyn_interp = make_plan(
        "Dyn",
        [seg(0, 0, 0x100, 0x100, PAGE, eo.PF_R | eo.PF_X)],
        entry=0,
        has_entry=False,
        interpreter_present=True,
    )
    out.append(("f_dyn_interp_no_entry", forged_dyn_interp, "Dyn interpreter present but has_entry=false"))
    forged_stale = make_plan(
        "Dyn",
        [seg(0, 0, 0x100, 0x100, PAGE, eo.PF_R | eo.PF_X)],
        entry=0x1050,
        has_entry=False,
    )
    out.append(("f_stale_entry_false", forged_stale, "has_entry=false with nonzero entry"))
    forged_outside = make_plan(
        "Dyn",
        [seg(0, 0, 0x100, 0x100, PAGE, eo.PF_R | eo.PF_X)],
        entry=0x9000,
        has_entry=True,
    )
    out.append(("f_entry_outside_span", forged_outside, "Dyn entry outside span"))
    forged_placeholder = canonical_plan(shapes["a_min"])
    forged_placeholder["segments"][1]["vaddr"] = 0x5000
    out.append(("f_placeholder_nonzero", forged_placeholder, "unused segment slot nonzero"))
    forged_osabi = copy.deepcopy(base)
    forged_osabi["osabi"] = 255
    out.append(("f_osabi_invalid", forged_osabi, "forged invalid OSABI in plan"))
    forged_interp_loc = copy.deepcopy(shapes["a_min"])
    forged_interp_loc["interpreter"] = {"present": False, "file_offset": 0x200, "length": 5}
    out.append(("f_interp_meta_inconsistent", forged_interp_loc, "interpreter absent with nonzero metadata"))
    return out


def _make_unsorted(p: dict):
    other = make_plan(
        "Dyn",
        [seg(0x1000, 0x1000, 0x100, 0x100, PAGE, eo.PF_R | eo.PF_X),
         seg(0, 0, 0x100, 0x100, PAGE, eo.PF_R)],
    )
    p.clear()
    p.update(other)


def _make_exec_no_entry(p: dict):
    other = make_plan(
        "Exec",
        [seg(0x2000, 0x2000, 0x100, 0x100, PAGE, eo.PF_R | eo.PF_X)],
        entry=0,
        has_entry=False,
    )
    p.clear()
    p.update(other)


def load_real_plans() -> dict[str, dict]:
    plans: dict[str, dict] = {}
    fixtures = eo.verify_pinned_fixtures()
    for rec in fixtures:
        p = copy.deepcopy(rec["plan"])
        stored = rec["item"]
        p["_file_len"] = stored["elf_bytes"]
        p["_max_file"] = stored["elf_bytes"]
        facts_err, facts = analyze_plan(p, stored["elf_bytes"], strict=True)
        if facts_err is not None:
            raise PlacementOracleError(f"{rec['id']} real plan invalid: {facts_err}")
        p["_max_memory"] = max(facts["content_bytes"], facts["mapped_bytes"])
        plans[rec["id"]] = p
    # Additional pinned real plans from the independent ELF oracle selection.
    records = eo.load_component_records()
    for rec in records:
        if rec["plan"] is None:
            continue
        cid = rec["id"]
        if cid in plans:
            continue
        p = copy.deepcopy(rec["plan"])
        p["_file_len"] = rec["file_len"]
        p["_max_file"] = rec["file_len"]
        facts_err, facts = analyze_plan(p, rec["file_len"], strict=True)
        if facts_err is not None:
            raise PlacementOracleError(f"{cid} real plan invalid: {facts_err}")
        p["_max_memory"] = max(facts["content_bytes"], facts["mapped_bytes"])
        plans[cid] = p
    # Full pinned libc.so.6 plan (PT_INTERP near end of file; validate full bytes).
    lock = eo.load_lock()
    libc_rec = None
    with gzip.open(ROOT / "compatibility" / "dist" / "elf.jsonl.gz", "rt", encoding="utf-8") as handle:
        for line in handle:
            item = json.loads(line)
            if item["package"] == "libc6" and item["path"] == "/usr/lib/x86_64-linux-gnu/libc.so.6":
                libc_rec = item
                break
    if libc_rec is None:
        raise PlacementOracleError("pinned libc.so.6 record missing")
    deb = eo.read_deb(lock[libc_rec["inventory_id"]])
    payloads = eo.read_deb_payloads(deb, {libc_rec["path"]})
    elf = payloads[libc_rec["path"]]
    if len(elf) != libc_rec["bytes"] or eo.sha256(elf) != libc_rec["sha256"]:
        raise PlacementOracleError("pinned libc.so.6 ELF pin mismatch")
    err, plan = eo.validate(elf, len(elf))
    if err is not None:
        raise PlacementOracleError(f"pinned libc.so.6 invalid: {err}")
    p = copy.deepcopy(plan)
    p["_file_len"] = len(elf)
    p["_max_file"] = len(elf)
    facts_err, facts = analyze_plan(p, len(elf), strict=True)
    if facts_err is not None:
        raise PlacementOracleError(f"libc full plan invalid: {facts_err}")
    p["_max_memory"] = max(facts["content_bytes"], facts["mapped_bytes"])
    plans["libc_full"] = p
    return plans


def plan_window(plan: dict) -> tuple[int, int]:
    span = plan["span_end"] - plan["span_start"]
    # Leave enough room for nonzero span_start/bias semantics and two aligned slots.
    width = max(span * 2, plan["span_end"] + 0x400000)
    width = ((width + 0xFFFFF) // 0x100000) * 0x100000
    start = 0x40000000
    while start + width > USER_LIMIT:
        start = (start // 2) & ~(PAGE - 1)
        width = max(span * 2, 0x20000)
    return start, start + width


def plan_reservations(plan: dict) -> list[tuple[int, int]]:
    # Reserve two pages at the window start to force bias skipping; add an overlapping
    # duplicate and an unordered later reservation outside/inside candidate range.
    ws, _ = plan_window(plan)
    return [(ws + 0x1000, ws + 0x2000), (ws, ws + 0x1000), (ws + 0x1000, ws + 0x3000)]


# ---------------------------------------------------------------------------
# Blood source rendering.
# ---------------------------------------------------------------------------

def _hx(v: int) -> str:
    return f"0x{v:x}u64"


def _bseg(s: dict) -> str:
    return (
        f"elf.LoadSegment {{ file_offset: {_hx(s['file_offset'])}, vaddr: {_hx(s['vaddr'])}, "
        f"file_size: {_hx(s['file_size'])}, mem_size: {_hx(s['mem_size'])}, "
        f"align: {_hx(s['align'])}, flags: 0x{s['flags']:x}u32 }}"
    )


def _plan_literal(plan: dict, indent: str = "    ") -> str:
    cp = canonical_plan(plan)
    segs = ",\n".join(f"{indent}        {_bseg(s)}" for s in cp["segments"])
    ip = cp["interpreter"]
    kind = "elf.ElfKind.Exec" if cp["kind"] == "Exec" else "elf.ElfKind.Dyn"
    return (
        "elf.LoadPlan {\n"
        f"{indent}    kind: {kind},\n"
        f"{indent}    osabi: {cp['osabi']}u8,\n"
        f"{indent}    entry: {_hx(cp['entry'])},\n"
        f"{indent}    has_entry: {'true' if cp['has_entry'] else 'false'},\n"
        f"{indent}    interpreter: elf.Interpreter {{ present: {'true' if ip['present'] else 'false'}, "
        f"file_offset: {_hx(ip['file_offset'])}, length: {_hx(ip['length'])} }},\n"
        f"{indent}    segment_count: {_hx(cp['segment_count'])},\n"
        f"{indent}    segments: [\n{segs}\n{indent}    ],\n"
        f"{indent}    min_vaddr: {_hx(cp['min_vaddr'])},\n"
        f"{indent}    max_vaddr: {_hx(cp['max_vaddr'])},\n"
        f"{indent}    span_start: {_hx(cp['span_start'])},\n"
        f"{indent}    span_end: {_hx(cp['span_end'])},\n"
        f"{indent}    total_mem_bytes: {_hx(cp['total_mem_bytes'])},\n"
        f"{indent}}}"
    )


def _plan_key(plan: dict) -> str:
    return (
        f"{plan['kind']}_{plan['osabi']}_{plan['entry']}_{plan['has_entry']}_"
        f"{plan['interpreter']['present']}_{plan['interpreter']['file_offset']}_{plan['interpreter']['length']}_"
        f"{plan['segment_count']}_{plan['min_vaddr']}_{plan['max_vaddr']}_{plan['span_start']}_{plan['span_end']}_{plan['total_mem_bytes']}_"
        + "_".join(
            f"{s['file_offset']}.{s['vaddr']}.{s['file_size']}.{s['mem_size']}.{s['align']}.{s['flags']}"
            for s in canonical_plan(plan)["segments"]
        )
    )


def render_generated(green: list[dict], forged: list[dict]) -> str:
    # Register unique plan helpers.
    plan_helpers: dict[str, str] = {}
    plan_literals: dict[str, str] = {}
    for case in green + forged:
        plan = case["plan"]
        key = _plan_key(plan)
        if key not in plan_helpers:
            name = f"P_{len(plan_helpers)}"
            plan_helpers[key] = name
            plan_literals[name] = _plan_literal(plan)
    # Also helper for real plans with underscore metadata removed.
    lines = [
        "/// Generated deterministically by verification/elf/tools/placement_oracle.py.",
        "/// Do not edit by hand. Host-process Blood VM policy tests only: no mapping,",
        "/// relocation, loader, guest, or package-code execution is claimed.",
        "namespace elf.placement.verified;",
        "",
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
        "priv fn expect_place(",
        "    plan: elf.LoadPlan, file_len: u64, win: elf.placement.AddressWindow,",
        "    policy: elf.placement.PlacementPolicy, reservations: [elf.placement.Reservation],",
        "    want_kind: elf.ElfKind, want_alignment: u64, want_bias: u64, want_entry: u64,",
        "    want_has_entry: bool, want_map_start: u64, want_map_end: u64,",
        "    want_file_bytes: u64, want_content: u64, want_mapped: u64, want_count: u64,",
        ") {",
        "    match (try elf.placement.Placement.place(plan, file_len, win, policy, reservations)) {",
        "        .Ok(p) => {",
        "            assert p.kind == want_kind",
        "            assert p.alignment == want_alignment",
        "            assert p.bias == want_bias",
        "            assert p.entry == want_entry",
        "            assert p.has_entry == want_has_entry",
        "            assert p.map_start == want_map_start",
        "            assert p.map_end == want_map_end",
        "            assert p.file_bytes == want_file_bytes",
        "            assert p.content_bytes == want_content",
        "            assert p.mapped_bytes == want_mapped",
        "            assert p.segment_count == want_count",
        "        },",
        "        .Err(_) => assert false,",
        "    }",
        "}",
        "",
        "priv fn expect_place_err(",
        "    plan: elf.LoadPlan, file_len: u64, win: elf.placement.AddressWindow,",
        "    policy: elf.placement.PlacementPolicy, reservations: [elf.placement.Reservation],",
        "    want: elf.placement.PlacementError,",
        ") {",
        "    match (try elf.placement.Placement.place(plan, file_len, win, policy, reservations)) {",
        "        .Ok(_) => assert false,",
        "        .Err(e) => assert e == want,",
        "    }",
        "}",
        "",
    ]
    for name in sorted(plan_helpers.values(), key=lambda x: int(x[2:])):
        lines.append(f"priv fn {name}() -> elf.LoadPlan {{")
        lines.append(plan_literals[name])
        lines.append("}")
        lines.append("")
    # Emit cases grouped by category; split tests to keep each function moderate.
    def emit_policy(policy: tuple[int, int, str]) -> str:
        fn = "strict_policy" if policy[2] == "RequireFileBacked" else "allow_policy"
        return f"{fn}({_hx(policy[0])}, {_hx(policy[1])})"
    def emit_res(rs: list[tuple[int, int]]) -> str:
        if not rs:
            return "no_res"
        inner = ", ".join(
            f"elf.placement.Reservation {{ start: {_hx(a)}, end: {_hx(b)} }}" for a, b in rs
        )
        return f"[{inner}]"
    groups: dict[str, list[dict]] = {}
    for c in green:
        groups.setdefault(c["group"], []).append(c)
    chunk_counter = 0
    for group, items in groups.items():
        # split into chunks of 24 cases to keep local frames bounded
        for start in range(0, len(items), 24):
            chunk = items[start : start + 24]
            chunk_counter += 1
            lines.append(f'test "placement oracle: {group} chunk {chunk_counter}" {{')
            lines.append("    let no_res: [elf.placement.Reservation] = []")
            for k, c in enumerate(chunk):
                pname = plan_helpers[_plan_key(c["plan"])]
                win = c["window"]
                pol = c["policy"]
                rs = c["reservations"]
                rname = "no_res"
                if rs:
                    rname = f"r{k}"
                    lines.append(f"    let {rname} = {emit_res(rs)}")
                if c["error"] is not None:
                    lines.append(
                        f"    expect_place_err({pname}(), {_hx(c['file_len'])}, "
                        f"elf.placement.AddressWindow {{ start: {_hx(win[0])}, end: {_hx(win[1])} }}, "
                        f"{emit_policy(pol)}, {rname}, elf.placement.PlacementError.{c['error']})"
                    )
                else:
                    pl = c["placement"]
                    kind = "elf.ElfKind.Exec" if pl["kind"] == "Exec" else "elf.ElfKind.Dyn"
                    lines.append(
                        f"    expect_place({pname}(), {_hx(c['file_len'])}, "
                        f"elf.placement.AddressWindow {{ start: {_hx(win[0])}, end: {_hx(win[1])} }}, "
                        f"{emit_policy(pol)}, {rname}, {kind}, {_hx(pl['alignment'])}, {_hx(pl['bias'])}, "
                        f"{_hx(pl['entry'])}, {'true' if pl['has_entry'] else 'false'}, {_hx(pl['map_start'])}, "
                        f"{_hx(pl['map_end'])}, {_hx(pl['file_bytes'])}, {_hx(pl['content_bytes'])}, "
                        f"{_hx(pl['mapped_bytes'])}, {_hx(pl['segment_count'])})"
                    )
            lines.append("}")
            lines.append("")
    # Forged probes are emitted into a separate file? Include expectations as green
    # characterization only when the strict oracle matches; mismatches are written to
    # placement_counterexample_tests.blood by the generator.
    return "\n".join(lines)


def render_counterexamples(gaps: list[dict]) -> str:
    # Expected-red tests: assert the independent strict-validator plan expectation.
    # These are expected to fail on the current component and are run separately.
    lines = [
        "/// Generated expected-red counterexamples for forged/inconsistent plans.",
        "/// Each asserts the independent strict plan-consistency expectation; failures",
        "/// on the current component document concrete gaps verified by run_placement.sh.",
        "namespace elf.placement.counterexample;",
        "",
        "priv fn allow_policy() -> elf.placement.PlacementPolicy {",
        "    elf.placement.PlacementPolicy {",
        "        max_file_bytes: 0xffffffffffffffffu64,",
        "        max_memory_bytes: 0xffffffffffffffffu64,",
        "        executable: elf.placement.ExecutablePolicy.AllowBssOnlyExec,",
        "    }",
        "}",
        "",
    ]
    plan_helpers: dict[str, str] = {}
    plan_literals: dict[str, str] = {}
    for item in gaps:
        plan = item["plan"]
        key = _plan_key(plan)
        if key not in plan_helpers:
            name = f"C_{len(plan_helpers)}"
            plan_helpers[key] = name
            plan_literals[name] = _plan_literal(plan)
    for name in sorted(plan_helpers.values(), key=lambda x: int(x[2:])):
        lines.append(f"priv fn {name}() -> elf.LoadPlan {{")
        lines.append(plan_literals[name])
        lines.append("}")
        lines.append("")
    for item in gaps:
        pname = plan_helpers[_plan_key(item["plan"])]
        win = item["window"]
        expected = item["expected_error"]
        lines.append(f'test "strict forged plan {item["id"]} expects {expected}" {{')
        lines.append("    let no_res: [elf.placement.Reservation] = []")
        lines.append(
            f"    match (try elf.placement.Placement.place({pname}(), {_hx(item['file_len'])}, "
            f"elf.placement.AddressWindow {{ start: {_hx(win[0])}, end: {_hx(win[1])} }}, "
            f"allow_policy(), no_res)) {{"
        )
        lines.append("        .Ok(_) => assert false,")
        lines.append(
            f"        .Err(e) => assert e == elf.placement.PlacementError.{expected},"
        )
        lines.append("    }")
        lines.append("}")
        lines.append("")
    return "\n".join(lines)


def render_observations(observations: list[dict]) -> str:
    lines = [
        "/// Generated characterization tests for forged fields placement does not recheck.",
        "/// Passing tests document current behavior; they are not conformance promises.",
        "namespace elf.placement.observation;",
        "",
        "priv fn allow_policy() -> elf.placement.PlacementPolicy {",
        "    elf.placement.PlacementPolicy {",
        "        max_file_bytes: 0xffffffffffffffffu64,",
        "        max_memory_bytes: 0xffffffffffffffffu64,",
        "        executable: elf.placement.ExecutablePolicy.AllowBssOnlyExec,",
        "    }",
        "}",
        "",
    ]
    plan_helpers: dict[str, str] = {}
    plan_literals: dict[str, str] = {}
    for item in observations:
        key = _plan_key(item["plan"])
        if key not in plan_helpers:
            name = f"D_{len(plan_helpers)}"
            plan_helpers[key] = name
            plan_literals[name] = _plan_literal(item["plan"])
    for name in sorted(plan_helpers.values(), key=lambda x: int(x[2:])):
        lines.append(f"priv fn {name}() -> elf.LoadPlan {{")
        lines.append(plan_literals[name])
        lines.append("}")
        lines.append("")
    for item in observations:
        if item["oracle_error"] is not None:
            continue
        pname = plan_helpers[_plan_key(item["plan"])]
        win = item["window"]
        lines.append(f'test "observation: forged {item["id"]} is currently accepted" {{')
        lines.append("    let no_res: [elf.placement.Reservation] = []")
        lines.append(
            f"    match (try elf.placement.Placement.place({pname}(), {_hx(item['file_len'])}, "
            f"elf.placement.AddressWindow {{ start: {_hx(win[0])}, end: {_hx(win[1])} }}, "
            f"allow_policy(), no_res)) {{"
        )
        lines.append("        .Ok(_) => assert true,")
        lines.append("        .Err(_) => assert false,")
        lines.append("    }")
        lines.append("}")
        lines.append("")
    return "\n".join(lines)


def build_all() -> tuple[list[dict], list[dict], list[dict]]:
    return build_placement_cases()


def cmd_write() -> int:
    green, gaps, observations = build_all()
    GENERATED.parent.mkdir(parents=True, exist_ok=True)
    GENERATED.write_text(render_generated(green, []), encoding="utf-8", newline="\n")
    ce = VERIF / "tests" / "placement_counterexamples.blood"
    ce.write_text(render_counterexamples(gaps), encoding="utf-8", newline="\n")
    obs = VERIF / "tests" / "placement_observations.blood"
    obs.write_text(render_observations(observations), encoding="utf-8", newline="\n")
    print(
        f"wrote {GENERATED.relative_to(ROOT)}: {len(green)} green cases; "
        f"{ce.relative_to(ROOT)}: {len(gaps)} strict gaps; "
        f"{obs.relative_to(ROOT)}: {len(observations)} observations"
    )
    return 0


def cmd_check() -> int:
    green, gaps, observations = build_all()
    expected = render_generated(green, [])
    if GENERATED.read_text(encoding="utf-8") != expected:
        print(f"{GENERATED} is stale; run --write", file=sys.stderr)
        return 1
    ce = VERIF / "tests" / "placement_counterexamples.blood"
    if ce.read_text(encoding="utf-8") != render_counterexamples(gaps):
        print(f"{ce} is stale; run --write", file=sys.stderr)
        return 1
    obs = VERIF / "tests" / "placement_observations.blood"
    if obs.read_text(encoding="utf-8") != render_observations(observations):
        print(f"{obs} is stale; run --write", file=sys.stderr)
        return 1
    from collections import Counter

    counts = Counter((c["group"], c["error"] or "OK") for c in green)
    print(f"placement oracle green cases: {len(green)}")
    for key in sorted(counts):
        print(f"  {key[0]}: {key[1]} x{counts[key]}")
    print(f"strict forged gaps (expected-red): {len(gaps)}")
    for item in gaps:
        print(f"  {item['id']}: strict={item['expected_error']} ({item['note']})")
    print(f"forged field observations: {len(observations)}")
    for item in observations:
        print(f"  {item['id']}: strict={item['oracle_error']} ({item['note']})")
    return 0


def cmd_summary() -> int:
    green, gaps, observations = build_all()
    print(
        json.dumps(
            {"green": len(green), "strict_gaps": len(gaps), "observations": len(observations)},
            indent=2,
        )
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--summary", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.write:
            return cmd_write()
        if args.check:
            return cmd_check()
        return cmd_summary()
    except (PlacementOracleError, eo.OracleError, OSError, KeyError, ValueError, json.JSONDecodeError) as exc:
        print(f"placement_oracle: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
