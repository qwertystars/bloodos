#!/usr/bin/env python3
"""Lightweight offline consistency checks for boot-hardening fixtures.

Runs only static file/JSON/ELF arithmetic checks. No builds, QEMU, heavy gate,
live QEMU map, live compiler output, or repository writes.
"""
import hashlib
import json
import struct
import sys
from pathlib import Path

BR = Path(__file__).resolve().parent
NX = 0x8000000000000000
US = 0x4
FIXED_BOOT_RANGES = [
    (0x100000, 0x103000), (0x1000000, 0x1007000),
    (0x2000000, 0x2005000), (0x2005000, 0x2006000),
    (0x2006000, 0x2008000), (0x2008000, 0x2009000), (0x200f000, 0x2014000),
]

def fixture_dir():
    d = BR / "fixtures"
    return d if (d / "wx_permissions.json").exists() else BR

def load(name):
    return json.loads((fixture_dir() / name).read_text())

def u(x):
    return int(x, 0) if isinstance(x, str) else int(x)

def pte_addr(pte):
    return pte & 0x000ffffffffff000

def pte_present(pte):
    return bool(pte & 1)

def pte_rw(pte):
    return bool(pte & 2)

def pte_nx(pte):
    return bool(pte & NX)

def pte_ps(pte):
    return bool(pte & 0x80)

def pte_exec(pte):
    return pte_present(pte) and not pte_nx(pte)

def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def parse_page_ranges(labels):
    pages = []
    for label in labels:
        a, b = label.split("..", 1)
        a, b = u(a), u(b)
        assert a % 4096 == 0 and b % 4096 == 0 and a < b, label
        for page in range(a, b, 4096):
            pages.append(page)
    return pages

def present_pages(ranges):
    pages = set()
    for a, b in ranges:
        a, b = u(a), u(b)
        for page in range(a, b, 4096):
            pages.add(page)
    return pages

def check_synthetic_payload(wx):
    path = fixture_dir() / wx["fixture"]
    assert sha256(path) == wx["fixture_sha256"], "synthetic payload sha drift"
    b = path.read_bytes()
    assert b[:4] == b"\x7fELF" and b[4] == 2 and b[5] == 1
    e_type, e_machine, e_version, entry, phoff, shoff, flags, ehsize, phent, phnum, shent, shnum, shstr = \
        struct.unpack_from("<HHIQQQIHHHHHH", b, 16)
    assert (e_type, e_machine, e_version, phoff, shoff, flags, ehsize, phent, phnum, shent, shnum, shstr) == \
        (2, 62, 1, 64, 0, 0, 64, 56, 2, 0, 0, 0)
    assert entry == 0x402000 and ehsize + phent * phnum <= len(b)
    segs = []
    for i in range(phnum):
        vals = struct.unpack_from("<IIQQQQQQ", b, 64 + i * phent)
        p_type, p_flags, p_off, p_va, p_pa, p_filesz, p_memsz, p_align = vals
        assert p_type == 1 and p_va == p_pa and p_filesz == p_memsz and p_align == 4096
        segs.append((p_flags, p_off, p_va, p_filesz))
    assert segs == [(4, 0x200, 0x400000, 0x100), (5, 0x1000, 0x402000, 0x100)]
    text = b[0x1000:0x1100]
    assert text[:7] == bytes([0x31, 0xed, 0x48, 0x83, 0xe4, 0xf0, 0xe8])
    rel = struct.unpack_from("<i", text, 7)[0]
    main = entry + 11 + rel
    assert main == 0x402020 and main % 16 == 0 and main >= entry + 23
    assert text[11:23] == bytes([0x0f, 0x0b, 0xf4, 0xeb, 0xfe] + [0xcc] * 7)
    assert text[32:35] == bytes([0x31, 0xc0, 0xc3])
    assert b"\x0f\x05" not in text
    wxf = wx["fixture_segments"]
    assert len(wxf) == 2 and u(wxf[0]["vaddr"]) == 0x400000 and u(wxf[1]["vaddr"]) == 0x402000

def check_wx(wx, fault):
    check_synthetic_payload(wx)
    expected = [
        ("low_memory", 0, 0x100000, False, False, 0x9000),
        ("boot_code", 0x100000, 0x101000, False, True, 0x100000),
        ("gdt_tss", 0x101000, 0x102000, True, False, 0x101000),
        ("idt", 0x102000, 0x103000, False, False, 0x102000),
        ("boot_data", 0x103000, 0x200000, True, False, 0x103000),
    ]
    have = {x["name"]: x for x in wx["boot_layout"]}
    assert set(have) == {e[0] for e in expected}
    for name, start, end, rw, ex, sample in expected:
        x = have[name]
        assert (u(x["start"]), u(x["end"])) == (start, end)
        assert (x["present"], x["rw"], x["exec"], x["nx"]) == (True, rw, ex, not ex)
        p = u(x["sample_pte"])
        assert pte_present(p) and pte_rw(p) == rw and pte_exec(p) == ex
        assert pte_addr(p) == sample
        assert (p & US) == 0, f"{name}: user-accessible sample_pte"
    for item in wx["stack_layout"]:
        if item["present"]:
            assert item["rw"] and not item["exec"] and item["nx"]
        else:
            assert u(item["pte"]) == 0
    guards = {x["name"]: u(x["page"]) for x in wx["stack_layout"] if not x["present"]}
    assert guards == {"normal_guard": 0x2000000, "exc_guard": 0x200f000}
    mailbox = next(x for x in wx["stack_layout"] if x["name"] == "serial_mailbox")
    assert (u(mailbox["start"]), u(mailbox["end"])) == (0x2008000, 0x2009000)
    assert mailbox["present"] and mailbox["rw"] and mailbox["nx"] and not mailbox["exec"]
    exc = next(x for x in wx["stack_layout"] if x["name"] == "exc_stack")
    assert exc["ist_top"] == "0x2013ff0" and (u(exc["start"]), u(exc["end"])) == (0x2010000, 0x2014000)
    assert wx["invariants"]["only_executable_ranges"] == [
        ["0x100000", "0x101000"], ["0x402000", "0x403000"],
    ]
    sel = wx["selected_entries"]
    for key, val in sel.items():
        if key in ("pml4", "pdpt"):
            for _, raw in val.items():
                p = u(raw)
                assert pte_present(p) and pte_rw(p) and not pte_nx(p) and not pte_ps(p)
                assert (p & US) == 0, f"user-accessible {key} pointer"
            continue
        for idx, raw in val.items():
            p = u(raw)
            if not pte_present(p):
                assert p == 0
                continue
            assert (p & US) == 0, f"{key}[{idx}]: user-accessible entry"
            if key == "pd" and idx in ("0", "2", "8", "16"):
                # Non-leaf table pointer: RW=1 for writable leaves, NX=0, not PS.
                assert pte_present(p) and pte_rw(p) and not pte_nx(p) and not pte_ps(p)
                continue
            assert not (pte_rw(p) and pte_exec(p)), f"W+X at {key}[{idx}]"
            if key == "pd":
                assert pte_ps(p) and pte_nx(p) and not pte_exec(p)
    assert u(sel["pd"]["0"]) == 0x1005003
    assert u(sel["pd"]["2"]) == 0x1004003
    assert u(sel["pd"]["8"]) == 0x1006003
    assert u(sel["pd"]["16"]) == 0x1003003
    assert u(sel["pd"]["1"]) == (0x200000 | 0x83 | NX)
    assert u(sel["pd"]["511"]) == (0x3fe00000 | 0x83 | NX)
    assert u(sel["pt_boot"]["256"]) == 0x100001
    assert u(sel["pt_boot"]["257"]) == (0x101000 | 3 | NX)
    assert u(sel["pt_boot"]["258"]) == (0x102000 | 1 | NX)
    assert u(sel["pt_boot"]["259"]) == (0x103000 | 3 | NX)
    assert u(sel["pt_payload"]["0x400000"]) == (0x400000 | 1 | NX)
    assert u(sel["pt_payload"]["0x402000"]) == 0x402001
    assert u(sel["pt_payload"]["0x500000"]) == 0
    assert u(sel["pt_stack"]["0"]) == 0 and u(sel["pt_stack"]["15"]) == 0
    assert u(sel["pt_stack"]["16"]) == (0x2010000 | 3 | NX)
    assert u(sel["pt_stack"]["8"]) == (0x2008000 | 3 | NX)
    assert u(sel["pt_tables"]["0"]) == (0x1000000 | 3 | NX)
    assert u(sel["pt_tables"]["6"]) == (0x1006000 | 3 | NX)
    assert u(sel["pt_tables"]["7"]) == (0x1007000 | 3 | NX)
    # Effective permissions across all levels for selected leaves.
    roots = [u(sel["pml4"]["0"]), u(sel["pdpt"]["0"])]
    root_rw = all(pte_rw(p) for p in roots)
    root_nx = any(pte_nx(p) for p in roots)
    for table_key, pdi in (("pt_boot", "0"), ("pt_payload", "2"),
                           ("pt_stack", "16"), ("pt_tables", "8")):
        pde = u(sel["pd"][pdi])
        assert pte_present(pde) and pte_rw(pde) and not pte_nx(pde) and not pte_ps(pde)
        for idx, raw in sel[table_key].items():
            p = u(raw)
            if not pte_present(p):
                continue
            eff_rw = root_rw and pte_rw(pde) and pte_rw(p)
            eff_nx = root_nx or pte_nx(pde) or pte_nx(p)
            assert not (eff_rw and not eff_nx), f"effective W+X at {table_key}[{idx}]"
            if eff_rw:
                assert pte_nx(p), f"effective writable leaf without NX {table_key}[{idx}]"
    rr = [(u(a), u(b)) for a, b in wx["reserved_ranges"]]
    assert rr == [
        (0x100000, 0x103000), (0x1000000, 0x1007000),
        (0x2000000, 0x2009000), (0x200f000, 0x2014000),
    ]
    assert wx["invariants"]["no_present_wx_anywhere"]
    assert wx["invariants"]["all_supervisor"]
    assert set(wx["invariants"]["absent_pages"]) == {"0x2000000", "0x200f000", "0x500000"}
    assert set(wx["page_table_pages"]) == {"pml4", "pdpt", "pd", "pt_stack", "pt_payload", "pt_boot", "pt_tables"}
    assert u(wx["page_table_size"]) == 0x7000
    contract = fault["fault_handler_contract"]
    assert {g["vector"] for g in contract["gates"]} == {6, 8, 11, 13, 14}
    assert all(g["ist"] == 1 for g in contract["gates"])
    assert u(contract["exception_stack_top"]) == u(exc["ist_top"])
    assert [u(x) for x in contract["exception_stack_range"]] == [0x2010000, 0x2014000]
    assert [u(x) for x in contract["exception_guard"]] == [0x200f000, 0x2010000]
    assert [u(x) for x in contract["normal_guard"]] == [0x2000000, 0x2001000]

def check_fault(fault):
    assert fault["success_exit"] == (fault["success_value"] << 1) | 1 == 97
    contract = fault["fault_handler_contract"]
    order = contract["pf_check_order"]
    assert order[0].startswith("P=0"), "PF handler must check P=0 before I/D"
    assert any("I/D" in x for x in order) and any("W/R" in x for x in order)
    assert any("RSVD" in x for x in order) and any("other" in x for x in order)
    assert contract["cr2_guard_pages"] == ["0x2000", "0x200f"]
    assert contract["guard_compare_width_bits"] == 64
    assert contract["reserved_fixture"]["pte_reserved_bit"] == 40
    assert "P=0" in contract["reserved_fixture"]["note"]
    faults = {f["id"]: f for f in fault["faults"]}
    assert "UD-OVERFLOW" in faults and faults["UD-OVERFLOW"]["exit"] == 3
    assert faults["UD-UNEXPECTED"]["exit"] == 255 and faults["UD-UNEXPECTED"]["value"] == 0x7f
    seen_values = {}
    for f in fault["faults"]:
        val, ex = f["value"], f["exit"]
        assert isinstance(val, int) and 0 <= val <= 255
        assert ex == ((val << 1) | 1) & 0xff
        if f["id"].startswith("PF-") or f["id"] in ("NP", "GP", "DF"):
            seen_values.setdefault(val, []).append(f["id"])
    for val, ids in seen_values.items():
        assert len(ids) == 1, f"duplicate fault debug value {val}: {ids}"
    assert seen_values[0x40] == ["PF-NOTPRESENT"]
    assert seen_values[0x41] == ["PF-WRITE"]
    assert seen_values[0x42] == ["PF-EXEC"]
    assert seen_values[0x43] == ["PF-GUARD-READ"]
    assert seen_values[0x44] == ["PF-RSVD"]
    assert seen_values[0x45] == ["PF-PROT-OTHER"]
    assert seen_values[0x46] == ["NP"]
    assert seen_values[0x48] == ["GP"]
    assert seen_values[0x49] == ["DF"]
    assert faults["PF-RSVD"]["detection"].startswith("RSVD=1")
    assert "bit 40" in faults["PF-RSVD"]["probe"]
    assert "out-of-limit" in faults["GP"]["probe"] and "null" not in faults["GP"]["probe"].lower()
    assert "out-of-limit" in faults["GP"]["detection"]
    assert "absent" in faults["NP"]["probe"] and "0x81" in faults["NP"]["probe"]
    assert "IDT[11]" in faults["DF"]["probe"] and "#NP" in faults["DF"]["probe"] and "#DF" in faults["DF"]["probe"]
    for f in fault["faults"]:
        if f["id"] != "UD-OVERFLOW":
            assert f["exit"] not in (1, 3, 83, 85, 124), (f["id"], f["exit"])
    ctrls = {c["id"]: c for c in fault["qemu_controls"]}
    assert len(ctrls) == len(fault["qemu_controls"]), "duplicate control id"
    for c in fault["qemu_controls"]:
        eid = c["expected_id"]
        if eid == "success":
            assert c["exit"] == 97
        else:
            assert eid in faults and c["exit"] == faults[eid]["exit"], c
        if c["id"] == "FAULT-GP":
            assert "out-of-limit" in c["action"] and "0x28" in c["action"]
            assert "null" not in c["action"].lower()
        if c["id"] == "FAULT-STACK-OVERFLOW":
            assert c.get("expected_cr2") == "0x2000fe8", c
            assert "0x2000fe8" in c["action"]
        if c["id"] == "FAULT-EXC-GUARD":
            assert c.get("expected_cr2") == "0x200f000"
        if c["id"] == "FAULT-RESERVED-PTE":
            assert c.get("expected_cr2") == "0x500000" and "bit 40" in c["action"]
    required = {
        "WX-BOOT-WRITE", "WX-GDT-EXEC", "WX-IDT-WRITE", "WX-IDT-EXEC", "WX-PT-EXEC",
        "WX-LOW-WRITE", "WX-LOW-EXEC", "WX-RODATA-WRITE", "WX-RODATA-EXEC", "WX-TEXT-WRITE",
        "WX-STACK-WRITE", "WX-STACK-EXEC", "WX-HANDOFF-EXEC", "WX-BITMAP-EXEC",
        "WX-EXCSTACK-EXEC", "WX-HIGH-DATA-EXEC", "WX-PAYLOAD-HOLE-READ", "WX-GUARD-NORMAL-READ",
        "WX-GUARD-EXC-READ", "WX-ALLOWED-SMOKE", "FAULT-UD-OVERFLOW", "FAULT-PF-NOTPRESENT",
        "FAULT-PF-WRITE", "FAULT-PF-EXEC", "FAULT-STACK-OVERFLOW", "FAULT-EXC-GUARD",
        "FAULT-NP", "FAULT-GP", "FAULT-DF", "FAULT-RESERVED-PTE",
    }
    assert required <= set(ctrls), sorted(required - set(ctrls))

def check_early(early):
    vals = {k: (v["value"], v["exit"]) for k, v in early["values"].items()}
    assert vals["SUCCESS"] == (0x30, 97)
    reject_vals = [v for k, v in vals.items() if k != "SUCCESS"]
    assert sorted(v for v, _ in reject_vals) == list(range(0x50, 0x60))
    for k, (v, ex) in vals.items():
        assert ex == ((v << 1) | 1) & 0xff
        if k != "SUCCESS":
            assert ex not in (1, 3, 83, 85, 97, 124, 129, 131, 133, 135, 137, 139, 145, 147, 255)
    ids = set()
    for c in early["cases"]:
        cid = c["id"]
        assert cid not in ids
        ids.add(cid)
        exp = c["expected"]
        assert exp["id"] in vals and exp["exit"] == vals[exp["id"]][1], cid
        assert exp["accept"] == (exp["id"] == "SUCCESS"), cid
        if exp["accept"]:
            assert exp["exit"] == 97
        else:
            assert exp["exit"] >= 161
        ranges = []
        for a, b in c["present_ranges"]:
            a, b = u(a), u(b)
            assert 0 <= a < b <= 0x40000000 and a % 4096 == 0 and b % 4096 == 0, (cid, hex(a), hex(b))
            ranges.append((a, b))
        ranges.sort()
        for (a, b), (c2, d) in zip(ranges, ranges[1:]):
            assert b <= c2, f"overlapping present ranges in {cid}"
        pages = present_pages(ranges)
        info = c["info"]
        flags = u(info["flags"])
        info_addr = u(info["addr"])
        assert 0 < info_addr < 0x40000000
        map_addr = u(c["mmap"]["addr"])
        if cid != "missing_mmap_flag":
            assert flags & 0x40, cid
        strings = {u(s["addr"]): bytes.fromhex(s["bytes_hex"]) for s in c.get("strings", [])}
        for addr, raw in strings.items():
            for i in range(len(raw)):
                assert ((addr + i) // 4096) * 4096 in pages, (cid, hex(addr), "string byte absent")
        if flags & 0x04:
            cmdline = u(info["cmdline"])
            assert cmdline != 0 and cmdline in strings, (cid, "cmdline string/flag mismatch")
            if cid != "cstring_no_nul_unmapped":
                assert strings[cmdline].endswith(b"\x00"), cid
        else:
            assert u(info["cmdline"]) not in strings, (cid, "cmdline string without flag")
            assert u(info["cmdline"]) == 0 or cid not in ("missing_mmap_flag",), cid
        if flags & 0x200:
            bootloader = u(info["bootloader"])
            assert bootloader != 0 and bootloader in strings, (cid, "bootloader string/flag mismatch")
            assert strings[bootloader].endswith(b"\x00"), cid
        else:
            assert u(info["bootloader"]) not in strings, (cid, "bootloader string without flag")
        mods = c.get("module_entries", [])
        if flags & 0x08:
            assert c["info"]["mods_count"] == len(mods) > 0, cid
            for m in mods:
                if m.get("cmd_bytes_hex"):
                    cmd = u(m["cmd"])
                    assert (cmd // 4096) * 4096 in pages, (cid, hex(cmd))
        else:
            assert not mods and c["info"]["mods_count"] == 0, cid
        if "reserved_pages" in exp:
            for page in parse_page_ranges(exp["reserved_pages"]):
                assert page in pages, (cid, hex(page), "reserved page not present")
        if cid == "valid_minimal":
            assert flags & 0x04 and flags & 0x200
            assert [p for p in parse_page_ranges(exp["reserved_pages"])] == [0x2100000, 0x2101000, 0x2102000]
        if cid == "info_crosses_absent":
            assert info_addr + 116 > 0x2101000 and max(b for _, b in ranges) == 0x2101000
            assert exp["id"] == "EARLY_INFO_UNMAPPED"
        if cid == "mmap_crosses_absent":
            assert map_addr + c["mmap"]["length"] > 0x2102000 and max(b for _, b in ranges) == 0x2102000
            assert exp["id"] == "EARLY_MMAP_UNMAPPED"
        if cid == "cstring_cross_page":
            s = strings[u(c["strings"][0]["addr"])]
            assert u(c["strings"][0]["addr"]) == 0x2102ff8 and s.endswith(b"\x00")
            assert 0x2102ff8 + len(s) > 0x2103000
            assert any(a <= 0x2102000 and b >= 0x2104000 for a, b in ranges) and exp["accept"]
            assert len(parse_page_ranges(exp["reserved_pages"])) == 4
        if cid == "cstring_no_nul_unmapped":
            s = strings[u(c["strings"][0]["addr"])]
            assert b"\x00" not in s and 0x2103ff0 + len(s) == 0x2104000
            assert max(b for _, b in ranges) == 0x2104000
            assert exp["id"] == "EARLY_STRING_UNMAPPED"
        if cid == "modules_cross_page":
            assert flags & 0x24c == 0x24c
            assert c["info"]["mods_count"] == 2
            assert u(c["info"]["mods_addr"]) == 0x2104ff0
            assert 0x2104ff0 + 2 * 16 > 0x2105000
            assert exp["accept"]
            reserved = set(parse_page_ranges(exp["reserved_pages"]))
            assert reserved == {0x2100000, 0x2101000, 0x2102000, 0x2104000, 0x2105000,
                                0x2106000, 0x2107000}, sorted(hex(x) for x in reserved)
            assert set(range(0x2104000, 0x2108000, 4096)) <= pages
        if cid == "module_bad_range":
            assert flags & 0x08 and c["info"]["mods_count"] == 1
            m = c["module_entries"][0]
            assert u(m["end"]) < u(m["start"])
            assert exp["id"] == "EARLY_MODULE_RANGE"
            assert 0x2106000 in pages and 0x2104000 in pages
        if cid == "non_type1_hole":
            ent = c["mmap"]["entries"]
            assert any(e["kind"] == 1 and u(e["base"]) <= 0x180000 and u(e["base"]) + u(e["length"]) >= 0x280000 for e in ent)
            assert any(e["kind"] == 2 and u(e["base"]) == 0x180000 and u(e["length"]) == 0x100000 for e in ent)
            free = u(exp["expected_free_frame"])
            assert u(exp["expected_hole_frame"]) in range(0x180000, 0x280000)
            assert not (0x180000 <= free < 0x280000), "free frame inside non-type-1 hole"
            assert any(e["kind"] == 1 and u(e["base"]) <= free and free + 4096 <= u(e["base"]) + u(e["length"]) for e in ent)
            assert not (u(exp["expected_gap_frame"]) in range(0x100000, 0x500000))
            assert exp["expected_unavailable_range"] == ["0x180000", "0x280000"]
        if cid == "partial_edges":
            e = c["mmap"]["entries"][0]
            base, length = u(e["base"]), u(e["length"])
            end = base + length
            first_abs = base // 4096 + (1 if base % 4096 else 0)
            end_abs = end // 4096
            free_pages = {hex(x * 4096) for x in range(first_abs, end_abs)}
            assert free_pages == {"0x3001000"}, free_pages
            states = exp["frame_states"]
            assert {a for a, s in states.items() if s == "free"} == free_pages
            assert states["0x3000000"] == "unavailable" and states["0x3002000"] == "unavailable"
            for p in free_pages:
                addr = u(p)
                assert not any(lo <= addr < hi for lo, hi in FIXED_BOOT_RANGES), "partial-edge free frame in fixed boot range"
        if cid == "zero_free_frames":
            assert all(e["kind"] != 1 for e in c["mmap"]["entries"])
            assert exp["id"] == "EARLY_NO_FREE_FRAMES"
        if cid == "mmap_malformed_entry":
            assert c["mmap"]["entries"][0]["size"] < 20
            assert exp["id"] == "EARLY_MAP_MALFORMED"
        if cid == "mmap_range_overflow":
            e = c["mmap"]["entries"][0]
            assert u(e["base"]) + u(e["length"]) > (1 << 64) - 1
            assert exp["id"] == "EARLY_MAP_OVERFLOW"
        if cid == "mmap_limit_end":
            assert map_addr + c["mmap"]["length"] > 0x40000000
            assert exp["id"] == "EARLY_MMAP_LIMIT"
        if cid == "missing_mmap_flag":
            assert flags & 0x40 == 0
            assert exp["id"] == "EARLY_NO_MMAP"
        if cid == "info_above_window_but_mapped":
            assert c["qemu_fixture"] is False
            assert info_addr >= 0x8000000
            assert (info_addr // 4096) * 4096 in pages and 0x2101000 in pages
            assert exp["reserved_pages"] == ["0x2101000..0x2102000"]
            assert exp["outside_window_pages"] == ["0x30000000..0x30001000"]
            assert u(info["cmdline"]) == 0 and u(info["bootloader"]) == 0 and not strings
    assert len(early["cases"]) == 15

def check_docs():
    candidates = [BR / "specs", BR.parent / "hardening-specs"]
    docs = next((d for d in candidates if (d / "01-full-wx-page-permissions.md").exists()), None)
    assert docs is not None, "specs directory not found"
    texts = {}
    for name in [
        "01-full-wx-page-permissions.md", "02-exception-stack-safe-faults.md",
        "03-early-map-validation.md", "04-qemu-controls.md",
    ]:
        s = (docs / name).read_text()
        texts[name] = s
        assert len(s) > 1000 and "fixture" in s
    assert "WX-BOOT-WRITE" in texts["04-qemu-controls.md"]
    assert "#NP" in texts["02-exception-stack-safe-faults.md"]
    assert "0x2013ff0" in texts["02-exception-stack-safe-faults.md"]
    assert "0x2100000" in texts["03-early-map-validation.md"]
    assert "out-of-limit" in texts["02-exception-stack-safe-faults.md"]
    assert "out-of-limit" in texts["04-qemu-controls.md"]
    assert "0x2000fe8" in texts["02-exception-stack-safe-faults.md"]
    assert "0x2000fe8" in texts["04-qemu-controls.md"]
    assert "P=0" in texts["02-exception-stack-safe-faults.md"]
    assert "64-bit" in texts["02-exception-stack-safe-faults.md"]
    assert "0x30000000" in texts["03-early-map-validation.md"]
    assert "0x3000800" in texts["03-early-map-validation.md"]
    assert "early_map_fixture_tests.py" in texts["03-early-map-validation.md"] or "early_map_fixture_tests.py" in texts["04-qemu-controls.md"]

def main():
    wx = load("wx_permissions.json")
    fault = load("fault_abi.json")
    early = load("early_map_cases.json")
    check_wx(wx, fault)
    check_fault(fault)
    check_early(early)
    check_docs()
    print("fixtures_static_ok: synthetic_payload_sha256=" + wx["fixture_sha256"])
    print("wx_entries=%d fault_controls=%d early_cases=%d early_values=%d" % (
        sum(len(v) for v in wx["selected_entries"].values()),
        len(fault["qemu_controls"]), len(early["cases"]), len(early["values"])))
    return 0

if __name__ == "__main__":
    sys.exit(main())
