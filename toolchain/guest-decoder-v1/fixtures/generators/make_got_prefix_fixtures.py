#!/usr/bin/env python3
"""Generate deterministic GOT legacy-prefix regression ELF fixtures.

Writes only under the package fixtures/got_prefix/ directory. No compiler/QEMU runs.
"""
from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parents[1] / "got_prefix"
CASES = HERE / "cases"
ENTRY = 0x402000
MAIN = 0x402020
MAIN_OFF = MAIN - ENTRY
TEXT_OFF = 0x1000
RO_OFF = 0x200
RO_VADDR = 0x400000
RO_SIZE = 0x400
SLOT_VA = RO_VADDR + 0x100
RO_SLOT = SLOT_VA - RO_VADDR

LEGACY_PREFIXES = {
    "es26": 0x26,
    "cs2e": 0x2E,
    "ss36": 0x36,
    "ds3e": 0x3E,
    "fs64": 0x64,
    "gs65": 0x65,
    "opsize66": 0x66,
    "addr67": 0x67,
    "lockf0": 0xF0,
    "repnef2": 0xF2,
    "repf3": 0xF3,
}


def start_stub() -> bytes:
    stub = bytearray([0xCC] * MAIN_OFF)
    stub[0:7] = bytes([0x31, 0xED, 0x48, 0x83, 0xE4, 0xF0, 0xE8])
    rel = (MAIN - (ENTRY + 11)) & 0xFFFFFFFF
    stub[7:11] = struct.pack("<I", rel)
    stub[11:23] = bytes([0x0F, 0x0B, 0xF4, 0xEB, 0xFE] + [0xCC] * 7)
    return bytes(stub)


def build_elf(code: bytes, ro_writes: dict[int, bytes]) -> bytes:
    text = bytearray([0xCC] * max(0x100, MAIN_OFF + len(code)))
    stub = start_stub()
    text[0:len(stub)] = stub
    text[MAIN_OFF:MAIN_OFF + len(code)] = code
    ro = bytearray([0x00] * RO_SIZE)
    for off, payload in ro_writes.items():
        ro[off:off + len(payload)] = payload
    ehdr = bytearray(64)
    ehdr[0:16] = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8)
    struct.pack_into("<HHIQQQIHHHHHH", ehdr, 16, 2, 62, 1, ENTRY, 64, 0, 0, 64, 56, 2, 0, 0, 0)
    phdrs = bytearray()
    phdrs += struct.pack("<IIQQQQQQ", 1, 4, RO_OFF, RO_VADDR, RO_VADDR, len(ro), len(ro), 4096)
    phdrs += struct.pack("<IIQQQQQQ", 1, 5, TEXT_OFF, ENTRY, ENTRY, len(text), len(text), 4096)
    blob = bytearray(TEXT_OFF + len(text))
    blob[0:64] = ehdr
    blob[64:64 + len(phdrs)] = phdrs
    blob[RO_OFF:RO_OFF + len(ro)] = ro
    blob[TEXT_OFF:TEXT_OFF + len(text)] = text
    return bytes(blob)


def got_call(prefix: bytes = b"") -> bytes:
    # call *disp32(%rip) + ret; slot points to the C3 boundary after the call.
    total = len(prefix) + 6
    disp = SLOT_VA - (MAIN + total)
    return prefix + b"\xFF\x15" + struct.pack("<i", disp) + b"\xC3"


def main() -> int:
    CASES.mkdir(parents=True, exist_ok=True)
    for old in CASES.glob("*.elf"):
        old.unlink()
    specs = []
    # Canonical plain and every REX-only prefix preserve RIP-relative semantics.
    for label, prefix in (
        ("canonical", b""),
        ("rex40", b"\x40"),
        ("rex41", b"\x41"),
        ("rex48", b"\x48"),
        ("rex4f", b"\x4F"),
    ):
        specs.append((f"positive_got_{label}.elf", prefix, "accept", "ok", "got_prefix"))
    # Every legacy prefix byte on FF15 must fail closed as noncanonical.
    for label, byte in LEGACY_PREFIXES.items():
        specs.append((f"negative_got_{label}.elf", bytes([byte]), "reject", "indirect_branch", "got_prefix"))
    # Mixed legacy/REX or multiple legacy prefixes stay rejected in either order.
    for label, prefix in (
        ("66_48", b"\x66\x48"),
        ("48_66", b"\x48\x66"),
        ("66_67", b"\x66\x67"),
        ("f0_f3", b"\xF0\xF3"),
    ):
        specs.append((f"negative_got_{label}.elf", prefix, "reject", "indirect_branch", "got_prefix"))
    # Guard must not reject ordinary legacy-prefixed non-GOT instructions.
    for label, code in (
        ("66_nop", b"\x66\x90\xC3"),
        ("67_nop", b"\x67\x90\xC3"),
        ("fs_nop", b"\x64\x90\xC3"),
    ):
        specs.append((f"positive_nongot_{label}.elf", code, "accept", "ok", "nongot_legacy"))

    manifest = []
    for name, payload, expect, expect_error, category in specs:
        if category == "got_prefix":
            code = got_call(payload)
            call_len = len(payload) + 6
            blob = build_elf(code, {RO_SLOT: struct.pack("<Q", MAIN + call_len)})
        else:
            blob = build_elf(payload, {})
            if "nongot" in name:
                # nongot entries are complete code; do not add a GOT call.
                pass
        (CASES / name).write_bytes(blob)
        manifest.append({
            "file": f"cases/{name}",
            "category": category,
            "prefix_hex": payload.hex(),
            "expect": expect,
            "expect_error": expect_error,
            "sha256": hashlib.sha256(blob).hexdigest(),
        })
    (HERE / "manifest.json").write_text(
        json.dumps({"cases": manifest}, indent=2, sort_keys=True) + "\n"
    )
    print(f"generated_got_prefix_fixtures: {len(manifest)} cases")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
