#!/usr/bin/env python3
"""Generate deterministic decoder-oracle fixtures under package fixtures/oracle/.

All fixtures are fixed ELF64 payloads with the pinned freestanding start stub and
aligned main entry. No compiler/QEMU/build step runs here.
"""
from __future__ import annotations

import hashlib
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parents[1] / "oracle"
CASES = HERE / "cases"

ENTRY = 0x402000
MAIN = 0x402020
MAIN_OFF = MAIN - ENTRY
TEXT_OFF = 0x1000
RO_OFF = 0x400
RO_VADDR = 0x400000
RX_B_OFF = 0x2000
RX_B_VADDR = 0x404000


def start_stub() -> bytes:
    stub = bytearray([0xCC] * MAIN_OFF)
    stub[0:7] = bytes([0x31, 0xED, 0x48, 0x83, 0xE4, 0xF0, 0xE8])
    rel = MAIN - (ENTRY + 11)
    stub[7:11] = struct.pack("<I", rel & 0xFFFFFFFF)
    stub[11:23] = bytes([0x0F, 0x0B, 0xF4, 0xEB, 0xFE] + [0xCC] * 7)
    return bytes(stub)


def make_text(main_bytes: bytes, *, exact_end: bool = False, size: int | None = None) -> bytes:
    if size is None:
        size = MAIN_OFF + len(main_bytes) if exact_end else max(0x100, MAIN_OFF + len(main_bytes))
    text = bytearray([0xCC] * size)
    stub = start_stub()
    text[0 : len(stub)] = stub
    text[MAIN_OFF : MAIN_OFF + len(main_bytes)] = main_bytes
    return bytes(text)


def make_ro(size: int = 0x400, writes: dict[int, bytes] | None = None) -> bytes:
    data = bytearray([0x00] * size)
    for off, payload in (writes or {}).items():
        data[off : off + len(payload)] = payload
    return bytes(data)


def make_rx(size: int = 0x100, code: bytes = b"") -> bytes:
    data = bytearray([0xCC] * size)
    data[0 : len(code)] = code
    return bytes(data)


def build_elf(regions: list[tuple[str, int, int, int, bytes]], phdr_order=None) -> bytes:
    by_name = {r[0]: r for r in regions}
    ordered = [by_name[n] for n in phdr_order] if phdr_order else sorted(regions, key=lambda r: r[3])
    ehdr = bytearray(64)
    ehdr[0:16] = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8)
    struct.pack_into(
        "<HHIQQQIHHHHHH",
        ehdr,
        16,
        2,
        62,
        1,
        ENTRY,
        64,
        0,
        0,
        64,
        56,
        len(ordered),
        0,
        0,
        0,
    )
    phdrs = bytearray()
    end = 64 + len(ordered) * 56
    for _name, flags, off, vaddr, data in ordered:
        phdrs += struct.pack("<IIQQQQQQ", 1, flags, off, vaddr, vaddr, len(data), len(data), 4096)
        end = max(end, off + len(data))
    blob = bytearray(end)
    blob[0:64] = ehdr
    blob[64 : 64 + len(phdrs)] = phdrs
    for _name, _flags, off, _vaddr, data in ordered:
        blob[off : off + len(data)] = data
    return bytes(blob)


def got_call_bytes(slot_va: int, call_va: int = MAIN, prefix: bytes = b"") -> bytes:
    ln = len(prefix) + 6
    disp = slot_va - (call_va + ln)
    return prefix + b"\xff\x15" + struct.pack("<i", disp)


def case_one(name: str, main_bytes: bytes, *, expect: str, error: str, category: str, note: str,
             exact_end: bool = False, ro_size: int | None = None, ro_writes: dict[int, bytes] | None = None,
             extra_rx: bytes | None = None, phdr_order=None, known_prefix_gap: bool = False,
             objdump_comparable: bool = True):
    text = make_text(main_bytes, exact_end=exact_end)
    regions = [("text", 5, TEXT_OFF, ENTRY, text)]
    if ro_size is not None or ro_writes is not None:
        regions.append(("ro", 4, RO_OFF, RO_VADDR, make_ro(ro_size or 0x400, ro_writes)))
    if extra_rx is not None:
        regions.append(("rxb", 5, RX_B_OFF, RX_B_VADDR, make_rx(code=extra_rx)))
    blob = build_elf(regions, phdr_order=phdr_order)
    (CASES / name).write_bytes(blob)
    return {
        "file": f"cases/{name}",
        "expect": expect,
        "expect_error": error,
        "category": category,
        "note": note,
        "sha256": hashlib.sha256(blob).hexdigest(),
        "objdump_comparable": objdump_comparable,
        **({"known_prefix_gap_before_fix": True} if known_prefix_gap else {}),
    }


def main() -> int:
    CASES.mkdir(parents=True, exist_ok=True)
    for old in CASES.glob("*.elf"):
        old.unlink()
    cases = []

    # --- GOT relocation fixtures -------------------------------------------
    slot1 = RO_VADDR + 0x100
    slot2 = RO_VADDR + 0x108
    ret_after_call = MAIN + 6
    canonical = got_call_bytes(slot1) + b"\xc3"
    cases.append(case_one(
        "positive_got_canonical.elf", canonical,
        expect="accept", error="ok", category="got",
        note="canonical ff15 RIP-relative call resolved from non-exec RO slot to next C3 boundary",
        ro_writes={slot1 - RO_VADDR: struct.pack("<Q", ret_after_call)},
    ))
    cases.append(case_one(
        "positive_got_slot_exact_end.elf", canonical,
        expect="accept", error="ok", category="got",
        note="GOT slot has exactly 8 file-backed bytes before RO segment end",
        ro_size=0x108,
        ro_writes={slot1 - RO_VADDR: struct.pack("<Q", ret_after_call)},
    ))
    rex_call = got_call_bytes(slot1, prefix=b"\x48") + b"\xc3"
    cases.append(case_one(
        "positive_got_rex_prefix.elf", rex_call,
        expect="accept", error="ok", category="got_prefix",
        note="REX-only prefix does not change RIP-relative FF15 semantics; slot resolves to C3 boundary",
        ro_writes={slot1 - RO_VADDR: struct.pack("<Q", MAIN + 7)},
    ))
    cases.append(case_one(
        "positive_got_cross_rx.elf", canonical,
        expect="accept", error="ok", category="got_cross_segment",
        note="GOT slot in RO points to boundary 0 in a second RX segment",
        ro_writes={slot1 - RO_VADDR: struct.pack("<Q", RX_B_VADDR)},
        extra_rx=b"\xc3",
    ))
    call2_va = MAIN + 6
    ret_after_two_calls = MAIN + 12
    two_calls = (
        got_call_bytes(slot1, MAIN)
        + got_call_bytes(slot2, call2_va)
        + b"\xc3"
    )
    cases.append(case_one(
        "positive_got_multiple.elf", two_calls,
        expect="accept", error="ok", category="got",
        note="two canonical GOT call slots both resolve to the same C3 boundary",
        ro_writes={
            slot1 - RO_VADDR: struct.pack("<Q", ret_after_two_calls),
            slot2 - RO_VADDR: struct.pack("<Q", ret_after_two_calls),
        },
    ))
    cases.append(case_one(
        "negative_got_slot_in_exec.elf", got_call_bytes(MAIN + 0x10) + b"\xc3",
        expect="reject", error="unresolved_indirect", category="got",
        note="GOT slot address falls inside RX segment; only non-exec file-backed slots resolve",
    ))
    cases.append(case_one(
        "negative_got_slot_not_filebacked.elf", got_call_bytes(RO_VADDR + 0xFC) + b"\xc3",
        expect="reject", error="unresolved_indirect", category="got",
        note="slot starts 4 bytes before RO segment end; fewer than 8 file-backed bytes remain",
        ro_size=0x100,
    ))
    cases.append(case_one(
        "negative_got_pointer_nonexec.elf", canonical,
        expect="reject", error="branch_target", category="got",
        note="slot resolves but pointer targets RO data address outside executable boundary set",
        ro_writes={slot1 - RO_VADDR: struct.pack("<Q", slot1)},
    ))
    inside_imm = (
        got_call_bytes(slot1)
        + b"\x48\xb8\x00\x00\x00\x0f\x05\x00\x00\x00"
        + b"\xc3"
    )
    cases.append(case_one(
        "negative_got_pointer_inside_immediate.elf", inside_imm,
        expect="reject", error="branch_target", category="got",
        note="GOT pointer targets VA inside movabs immediate containing 0f05 bytes (not a boundary)",
        ro_writes={slot1 - RO_VADDR: struct.pack("<Q", MAIN + 11)},
    ))
    cases.append(case_one(
        "negative_got_second_slot_unresolved.elf",
        got_call_bytes(slot1, MAIN) + got_call_bytes(MAIN + 0x20, call2_va) + b"\xc3",
        expect="reject", error="unresolved_indirect", category="got",
        note="first GOT slot resolves; second slot is inside RX segment and must reject",
        ro_writes={slot1 - RO_VADDR: struct.pack("<Q", MAIN + 12)},
    ))

    # Prefixes on FF15: only plain/REX-only prefixes preserve canonical RIP-relative GOT form.
    for prefix_hex, fname in (
        ("67", "negative_got_prefix_67.elf"),
        ("64", "negative_got_prefix_fs64.elf"),
        ("2e", "negative_got_prefix_cs2e.elf"),
        ("66", "negative_got_prefix_66.elf"),
        ("f0", "negative_got_prefix_lock_f0.elf"),
        ("f2", "negative_got_prefix_bnd_f2.elf"),
    ):
        prefix = bytes.fromhex(prefix_hex)
        call_len = len(prefix) + 6
        main_bytes = got_call_bytes(slot1, prefix=prefix) + b"\xc3"
        cases.append(case_one(
            fname, main_bytes,
            expect="reject", error="indirect_branch", category="got_prefix",
            note=(
                f"legacy prefix {prefix_hex} on ff15 changes addressing/operand/branch semantics; "
                "must reject instead of treating as canonical RIP-relative GOT call"
            ),
            ro_writes={slot1 - RO_VADDR: struct.pack("<Q", MAIN + call_len)},
            known_prefix_gap=True,
        ))

    # --- Prefix fixtures ---------------------------------------------------
    cases.append(case_one(
        "positive_prefix_66_mov_ax.elf", bytes.fromhex("66 b8 34 12 c3"),
        expect="accept", error="ok", category="prefix",
        note="66-prefixed B8 consumes imm16 (length 4) before C3",
    ))
    cases.append(case_one(
        "positive_prefix_rex_legacy_order.elf", bytes.fromhex("48 66 b8 00 00 c3"),
        expect="accept", error="ok", category="prefix",
        note="legacy 66 after REX clears REX.W; B8 consumes imm16 (length 5); GNU objdump splits the ignored REX as a pseudo-line so this fixture is decode-oracle only",
        objdump_comparable=False,
    ))
    cases.append(case_one(
        "positive_prefix_legacy_rex_order.elf",
        bytes.fromhex("66 48 b8 00 00 00 0f 05 00 00 00 c3"),
        expect="accept", error="ok", category="prefix",
        note="REX.W after 66 makes B8 consume imm64 (length 11); 0f05 bytes are immediate data",
    ))
    cases.append(case_one(
        "positive_prefix_rex_no_w_b8.elf", bytes.fromhex("41 b8 34 12 00 00 c3"),
        expect="accept", error="ok", category="prefix",
        note="REX.B without REX.W keeps B8 at imm32 width (length 6)",
    ))
    cases.append(case_one(
        "positive_prefix_67_moffs.elf", bytes.fromhex("67 a1 00 00 00 00 c3"),
        expect="accept", error="ok", category="prefix",
        note="67-prefixed A1 moffs consumes disp32 (length 6), not disp64",
    ))
    fifteen = bytes([0xF3] * 10) + b"\xb8" + bytes.fromhex("34 12 00 00") + b"\xc3"
    cases.append(case_one(
        "positive_prefix_exact_15.elf", fifteen,
        expect="accept", error="ok", category="prefix",
        note="10 legacy prefixes + B8 + imm32 totals exactly 15 bytes before C3 boundary",
    ))
    cases.append(case_one(
        "negative_prefix_truncated_67.elf", bytes.fromhex("67"),
        expect="reject", error="truncated", category="prefix", exact_end=True,
        note="lone 67 address-size prefix at exact segment EOF is truncated",
    ))
    cases.append(case_one(
        "negative_prefix_f2_syscall.elf", bytes.fromhex("f2 0f 05 c3"),
        expect="reject", error="syscall", category="prefix",
        note="F2-prefixed syscall is still an actual syscall instruction",
    ))
    cases.append(case_one(
        "negative_prefix_67_syscall.elf", bytes.fromhex("67 0f 05 c3"),
        expect="reject", error="syscall", category="prefix",
        note="67-prefixed syscall is still an actual syscall instruction",
    ))
    cases.append(case_one(
        "negative_prefix_overlong_0f05.elf",
        bytes([0x66] * 14) + bytes.fromhex("0f 05 c3"),
        expect="reject", error="overlong", category="prefix",
        note="14 prefixes + two-byte 0f05 escape exceeds 15-byte maximum and rejects as overlong",
    ))
    cases.append(case_one(
        "negative_prefix_66_e9_ambiguous.elf", bytes.fromhex("66 e9 00 00 00 00 c3"),
        expect="reject", error="ambiguous66", category="prefix",
        note="66-prefixed E9 near branch has vendor-dependent rel16/rel32 boundary",
    ))

    # --- Cross-segment fixtures -------------------------------------------
    rel_to_b = RX_B_VADDR - (MAIN + 5)
    roundtrip_a = b"\xe9" + struct.pack("<i", rel_to_b)
    rel_back_to_a = (MAIN + 5) - (RX_B_VADDR + 5)
    roundtrip_b = b"\xe9" + struct.pack("<i", rel_back_to_a)
    cases.append(case_one(
        "positive_cross_rx_branch_roundtrip.elf", roundtrip_a,
        expect="accept", error="ok", category="cross_segment",
        note="direct branch from RX A into RX B and back into A's C3/int3 boundary padding",
        extra_rx=roundtrip_b,
    ))
    rel_to_imm_b = (RX_B_VADDR + 4) - (MAIN + 5)
    cases.append(case_one(
        "negative_cross_rx_branch_into_immediate.elf", b"\xe9" + struct.pack("<i", rel_to_imm_b),
        expect="reject", error="branch_target", category="cross_segment",
        note="branch from RX A targets VA inside movabs immediate in RX B (embedded 0f05 bytes)",
        extra_rx=bytes.fromhex("48 b8 00 00 0f 05 00 00 00 00 c3"),
    ))
    cases.append(case_one(
        "negative_cross_rx_second_syscall.elf", b"\xc3",
        expect="reject", error="syscall", category="cross_segment",
        note="second RX segment contains actual 0f05 even though first RX segment is clean",
        extra_rx=bytes.fromhex("0f 05 c3"),
    ))
    unordered_call = b"\xe8" + struct.pack("<i", RX_B_VADDR - (MAIN + 5)) + b"\xc3"
    cases.append(case_one(
        "positive_cross_rx_unordered_phdrs.elf", unordered_call,
        expect="accept", error="ok", category="cross_segment",
        note="PT_LOAD phdrs listed in non-ascending VA order still scan by sorted VA with global boundaries",
        extra_rx=b"\xc3", phdr_order=["rxb", "ro", "text"],
        ro_size=0x100,
    ))
    rel_to_ro = (RO_VADDR + 0x100) - (MAIN + 5)
    cases.append(case_one(
        "negative_cross_rx_branch_to_ro.elf", b"\xe9" + struct.pack("<i", rel_to_ro),
        expect="reject", error="branch_target", category="cross_segment",
        note="branch from RX A targets non-executable RO data address, not an instruction boundary",
        ro_size=0x400,
    ))

    manifest = {
        "generator": "make_oracle_fixtures.py",
        "note": "Deterministic oracle fixtures; expectations target corrected behavior. "
                "known_prefix_gap_before_fix cases currently fail in the candidate decoder/eval scanner.",
        "cases": cases,
    }
    (HERE / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    print(f"generated oracle fixtures: {len(cases)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
