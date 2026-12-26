#!/usr/bin/env python3
"""Deterministic generator for the independent guest-decoder-v1 fixtures.

The fixtures are independent of the package's 82 fixture set: each ELF64 is
built here from fixed code/rodata bytes with its own layout and expected
decisions.  No compiler, QEMU, package script, or network is used.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import struct
import sys
from pathlib import Path

sys.dont_write_bytecode = True

CODE_VA = 0x400000
CODE_OFF = 0x1000
DATA_VA = 0x401080
DATA_OFF = 0x1080
EXTRA_VA = 0x402000
EXTRA_OFF = 0x2000


def elf64(code: bytes, *, rodata: bytes | None = None, extra_text: bytes | None = None) -> bytes:
    if len(code) > DATA_OFF - CODE_OFF:
        raise ValueError("code overlaps rodata file offset")
    phdrs = []
    code_flags = 5  # PF_R | PF_X
    phdrs.append((1, code_flags, CODE_OFF, CODE_VA, len(code), len(code), 0x1000))
    if rodata is not None:
        phdrs.append((1, 4, DATA_OFF, DATA_VA, len(rodata), len(rodata), 0x1000))
    if extra_text is not None:
        phdrs.append((1, code_flags, EXTRA_OFF, EXTRA_VA, len(extra_text), len(extra_text), 0x1000))
    phoff = 64
    ehdr = bytearray(64)
    ehdr[:16] = b"\x7fELF\x02\x01\x01\x00" + bytes(8)
    struct.pack_into(
        "<HHIQQQIHHHHHH", ehdr, 16,
        2, 62, 1, CODE_VA, phoff, 0, 0,
        64, 56, len(phdrs), 0, 0, 0,
    )
    ph = b"".join(
        struct.pack("<IIQQQQQQ", p_type, flags, off, va, va, filesz, memsz, align)
        for p_type, flags, off, va, filesz, memsz, align in phdrs
    )
    end = max(
        [phoff + len(ph), CODE_OFF + len(code)]
        + ([DATA_OFF + len(rodata)] if rodata is not None else [])
        + ([EXTRA_OFF + len(extra_text)] if extra_text is not None else [])
    )
    blob = bytearray(end)
    blob[:64] = ehdr
    blob[phoff:phoff + len(ph)] = ph
    blob[CODE_OFF:CODE_OFF + len(code)] = code
    if rodata is not None:
        blob[DATA_OFF:DATA_OFF + len(rodata)] = rodata
    if extra_text is not None:
        blob[EXTRA_OFF:EXTRA_OFF + len(extra_text)] = extra_text
    return bytes(blob)


def got_case(prefix: bytes = b"", *, pointer: int | None = None, rodata_len: int = 16):
    code_base = CODE_VA + len(prefix)
    slot = DATA_VA
    disp = slot - (code_base + 6)
    code = prefix + b"\xff\x15" + struct.pack("<i", disp) + b"\xc3"
    if pointer is None:
        pointer = code_base + 6  # C3 after the call is an instruction boundary
    rodata = struct.pack("<Q", pointer) + bytes([0xCC]) * max(0, rodata_len - 8)
    return elf64(code, rodata=rodata)


def make_cases():
    cases = []

    def add(name, category, expect, error, blob, *, instructions=None, note="", objdump=True):
        case = {
            "name": name,
            "category": category,
            "file": f"cases/{name}.elf",
            "expect": expect,
            "expect_error": error,
            "sha256": hashlib.sha256(blob).hexdigest(),
            "objdump_comparable": bool(objdump),
            "note": note,
        }
        if instructions is not None:
            case["instructions"] = instructions
        cases.append((case, blob))

    # Startup tail: ud2; hlt; jmp $ is three instructions, never four.
    add("positive_startup_tail", "startup_tail", "accept", "ok",
        elf64(bytes.fromhex("0f0bf4ebfe")), instructions=3,
        note="0f0b f4 eb fe decodes as ud2; hlt; jmp $ = 3 instructions")

    # Canonical GOT call and every REX-only prefix.
    add("positive_got_canonical", "got_prefix", "accept", "ok", got_case(),
        instructions=2, note="plain ff15 RIP-relative call resolves non-exec slot")
    for b in range(0x40, 0x50):
        add(f"positive_got_rex_{b:02x}", "got_prefix", "accept", "ok",
            got_case(bytes([b])), instructions=2,
            note=f"REX-only prefix {b:#04x} preserves canonical RIP-relative ff15")

    # All legacy prefix bytes and representative mixed orders must reject.
    legacy = [0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65, 0x66, 0x67, 0xF0, 0xF2, 0xF3]
    names = {
        0x26: "es26", 0x2E: "cs2e", 0x36: "ss36", 0x3E: "ds3e",
        0x64: "fs64", 0x65: "gs65", 0x66: "opsize66", 0x67: "addr67",
        0xF0: "lockf0", 0xF2: "repnef2", 0xF3: "repf3",
    }
    for b in legacy:
        add(f"negative_got_prefix_{names[b]}", "got_prefix", "reject", "indirect_branch",
            got_case(bytes([b])), note=f"legacy prefix {b:#04x} on ff15 is noncanonical")
    for seq in (
        b"\x48\x67", b"\x67\x48", b"\x48\x66", b"\x66\x48",
        b"\x64\x48", b"\xf0\xf3", b"\x66\x67",
    ):
        tag = "_".join(f"{x:02x}" for x in seq)
        add(f"negative_got_mixed_{tag}", "got_prefix", "reject", "indirect_branch",
            got_case(seq), note="mixed legacy/REX prefix sequence on ff15 rejects")

    # Guard scope: legacy-prefixed non-GOT instructions stay accepted.
    for name, code in (
        ("positive_nongot_66_nop", b"\x66\x90"),
        ("positive_nongot_67_nop", b"\x67\x90"),
        ("positive_nongot_fs64_nop", b"\x64\x90"),
    ):
        add(name, "got_scope", "accept", "ok", elf64(code), instructions=1,
            note="legacy prefix on non-FF15 instruction is not rejected by GOT guard")

    for name, code in (
        ("negative_indirect_jmp_rax", b"\xff\xe0"),
        ("negative_indirect_call_rax", b"\xff\xd0"),
        ("negative_indirect_jmp_mem_rax", b"\xff\x20"),
        ("negative_noncanonical_got_modrm", b"\xff\x10\xc3"),
    ):
        add(name, "indirect", "reject", "indirect_branch", elf64(code),
            note="unsupported/noncanonical indirect control transfer")

    # Syscall rejection at instruction boundaries, with prefixes.
    for name, code in (
        ("negative_syscall", b"\x0f\x05"),
        ("negative_syscall_66", b"\x66\x0f\x05"),
        ("negative_syscall_f2", b"\xf2\x0f\x05"),
        ("negative_syscall_f3", b"\xf3\x0f\x05"),
        ("negative_syscall_67", b"\x67\x0f\x05"),
        ("negative_syscall_48", b"\x48\x0f\x05"),
    ):
        add(name, "syscall", "reject", "syscall", elf64(code),
            note="decoded 0f05 syscall instruction rejects")

    add("positive_false_positive_imm", "false_positive", "accept", "ok",
        elf64(bytes.fromhex("48b8000f050000000000c3")), instructions=2,
        note="0f05 bytes inside movabs imm64 are data")

    for name, code in (
        ("negative_branch_into_immediate", bytes.fromhex("e902000000bf000f05000f0bc3")),
        ("negative_branch_outside", bytes.fromhex("e910000000c3")),
    ):
        add(name, "branch_target", "reject", "branch_target", elf64(code),
            note="direct branch target is not an instruction boundary in an RX segment")

    for name, code in (
        ("negative_ambiguous66_call", bytes.fromhex("66e800000000c3")),
        ("negative_ambiguous66_jmp", bytes.fromhex("66e900000000c3")),
        ("negative_ambiguous66_jcc", bytes.fromhex("660f8400000000c3")),
        ("negative_ambiguous66_jcc_syscall", bytes.fromhex("660f84000000000f05c3")),
    ):
        add(name, "ambiguous66", "reject", "ambiguous66", elf64(code),
            note="66-prefixed near branch is vendor-ambiguous and fails closed")

    for name, code, err in (
        ("negative_truncated_prefix", b"\x66", "truncated"),
        ("negative_truncated_escape", b"\x0f", "truncated"),
        ("negative_truncated_movabs", b"\x48\xb8\x00\x00\x00", "truncated"),
        ("negative_overlong_16", b"\x66" * 15 + b"\xc3", "overlong"),
    ):
        add(name, "length", "reject", err, elf64(code),
            note="truncated/overlong encoding fails closed")
    add("positive_max_length_15", "length", "accept", "ok", elf64(b"\x66" * 14 + b"\xc3"),
        instructions=1, objdump=False,
        note="15-byte instruction accepted; GNU objdump 2.46 splits repeated-66 prefixes")

    for name, code in (
        ("negative_invalid_lea_reg", b"\x8d\xc0\xc3"),
        ("negative_invalid_pop_group", b"\x8f\xc8\xc3"),
        ("negative_invalid_c6_group", b"\xc6\xc8\x00"),
        ("negative_invalid_fe_group", b"\xfe\xd0"),
        ("negative_invalid_0f1f_group", b"\x0f\x1f\xc8"),
    ):
        add(name, "invalid_form", "reject", "invalid_form", elf64(code),
            note="reserved/invalid ModRM group form rejected")

    for name, code, err in (
        ("negative_unsupported_vex3", bytes.fromhex("c4e2791800"), "unsupported"),
        ("negative_unsupported_vex2", bytes.fromhex("c5f877"), "unsupported"),
        ("negative_unsupported_evex", bytes.fromhex("62f17c4858c0"), "unsupported"),
        ("negative_xop_like_8f", bytes.fromhex("8fe87800c0"), "invalid_form"),
        ("negative_unsupported_0f38", bytes.fromhex("0f38f0c0"), "unsupported"),
        ("negative_unsupported_0f3a", bytes.fromhex("0f3a0fc000"), "unsupported"),
        ("negative_unsupported_sysenter", bytes.fromhex("0f34"), "unsupported"),
        ("negative_unsupported_sysret", bytes.fromhex("0f07"), "unsupported"),
        ("negative_unsupported_cpuid", bytes.fromhex("0fa2"), "unsupported"),
        ("negative_unsupported_rdtsc", bytes.fromhex("0f31"), "unsupported"),
    ):
        add(name, "unsupported_isa", "reject", err, elf64(code),
            note="ISA outside supported baseline subset fails closed")

    # GOT slot resolution boundaries.
    unresolved_disp = 0x2000
    add("negative_got_unresolved", "got_resolution", "reject", "unresolved_indirect",
        elf64(b"\xff\x15" + struct.pack("<i", unresolved_disp) + b"\xc3"),
        note="slot address is not file-backed in a non-executable segment")
    add("negative_got_slot_in_exec", "got_resolution", "reject", "unresolved_indirect",
        elf64(b"\xff\x15" + struct.pack("<i", 0) + b"\xc3"),
        note="slot address lies in RX segment and is not resolved")
    add("negative_got_pointer_not_boundary", "got_resolution", "reject", "branch_target",
        got_case(pointer=CODE_VA + 1),
        note="GOT pointer targets byte 1 inside the ff15 instruction, not a boundary")
    add("positive_got_slot_exact_end", "got_resolution", "accept", "ok",
        got_case(rodata_len=8), instructions=2,
        note="GOT slot has exactly 8 file-backed bytes at the end of RO segment")
    add("positive_got_cross_rx", "got_resolution", "accept", "ok",
        elf64(
            b"\xff\x15" + struct.pack("<i", DATA_VA - (CODE_VA + 6)) + b"\xc3",
            rodata=struct.pack("<Q", EXTRA_VA),
            extra_text=b"\xc3",
        ),
        instructions=3, note="RO GOT slot points to boundary in a second RX segment")

    add("positive_call_boundary", "direct_control", "accept", "ok",
        elf64(b"\xe8\x00\x00\x00\x00\xc3"), instructions=2,
        note="direct call rel32 target is next C3 instruction boundary")
    add("static_limit_dynamic_ret", "static_limit", "accept", "ok",
        elf64(b"\xc3"), instructions=1,
        note="C3 return accepted; dynamic return target is intentionally not tracked")

    return cases


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir", default=str(Path(__file__).resolve().parents[1] / "fixtures"))
    args = ap.parse_args()
    out = Path(args.out_dir)
    cases_dir = out / "cases"
    if cases_dir.exists():
        shutil.rmtree(cases_dir)
    cases_dir.mkdir(parents=True)
    built = make_cases()
    entries = []
    for case, blob in built:
        p = out / case["file"]
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(blob)
        entries.append(case)
    manifest = {
        "schema": 1,
        "generator": "verification/toolchain/guest-decoder-v1/scripts/make_fixtures.py",
        "note": "Independent fixture set; not copied from toolchain/guest-decoder-v1/fixtures.",
        "case_count": len(entries),
        "cases": sorted(entries, key=lambda c: c["name"]),
    }
    manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    (out / "manifest.json").write_bytes(manifest_bytes)
    sums = []
    for rel in ["manifest.json"] + sorted(c["file"] for c in entries):
        data = (out / rel).read_bytes()
        sums.append(f"{hashlib.sha256(data).hexdigest()}  {rel}")
    (out / "SHA256SUMS").write_text("\n".join(sums) + "\n")
    print(f"generated {len(entries)} independent decoder fixtures in {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
