#!/usr/bin/env python3
"""Static parser/checker for emitted boot image full W^X and fixed boot layout.

Usage: check_emitted_wx.py IMAGE [--fixture-payload]
Only fixed addresses/fixture expectations; no QEMU/live input.

Permission checks are effective, not just raw leaf checks: every present entry must be
supervisor (U/S=0), non-leaf pointers must keep RW=1/NX=0/PS=0, effective RW is the AND
across PML4/PDPT/PD/leaf levels, and executable mappings are checked for effective NX.
"""
import struct
import sys

NX = 1 << 63
PAGE = 0x1000
PT = 0x1000000
BOOT = 0x100000
STACK = 0x2000000
EXC_GUARD = 0x200f000
EXC_STACK = 0x2010000
P = 1
RW = 2
US = 4
PS = 0x80

def fail(msg):
    raise AssertionError(msg)

def main():
    if len(sys.argv) not in (2, 3):
        print(__doc__, file=sys.stderr)
        return 2
    fixture_payload = len(sys.argv) == 3 and sys.argv[2] == "--fixture-payload"
    img = open(sys.argv[1], "rb").read()
    if img[:4] != b"\x7fELF" or img[4] != 1 or img[5] != 1:
        fail("not ELF32 little-endian")
    phoff = struct.unpack_from("<I", img, 28)[0]
    phent, phnum = struct.unpack_from("<HH", img, 42)
    segs = []
    for i in range(phnum):
        vals = struct.unpack_from("<IIIIIIII", img, phoff + i * phent)
        p_type, p_off, p_va, p_pa, p_filesz, p_memsz, p_flags, p_align = vals
        if p_type != 1:
            continue
        if p_va != p_pa or p_filesz != p_memsz or p_off % PAGE or p_align != PAGE:
            fail(f"bad PT_LOAD {i}: {vals}")
        segs.append((p_va, p_off, p_filesz, p_flags))
    segs.sort()
    if len(segs) != 7:
        fail(f"expected 7 PT_LOADs for fixture image, got {len(segs)}")

    def read(addr, n):
        for va, off, size, _flags in segs:
            if va <= addr and addr + n <= va + size:
                return img[off + (addr - va): off + (addr - va) + n]
        fail(f"address range {addr:#x}+{n:#x} not file-backed")

    def q(addr):
        return struct.unpack("<Q", read(addr, 8))[0]

    def require_supervisor(entry, where):
        if entry & US:
            fail(f"{where}: user-accessible U/S=1 entry {entry:#x}")

    def check_present_entry(entry, where):
        if not (entry & P):
            fail(f"{where}: not present {entry:#x}")
        require_supervisor(entry, where)

    def check_leaf(entry, where, ancestor_rw, ancestor_nx):
        """Check one present 4 KiB leaf with effective permissions across all levels."""
        check_present_entry(entry, where)
        if entry & PS:
            fail(f"{where}: unexpected PS bit on 4 KiB leaf {entry:#x}")
        raw_rw = bool(entry & RW)
        raw_nx = bool(entry & NX)
        effective_rw = ancestor_rw and raw_rw
        effective_nx = ancestor_nx or raw_nx
        if raw_rw and not raw_nx:
            fail(f"{where}: raw writable+executable PTE {entry:#x}")
        if effective_rw and not effective_nx:
            fail(f"{where}: effective writable+executable mapping {entry:#x}")
        if effective_rw and not (entry & NX):
            fail(f"{where}: effective writable leaf missing NX {entry:#x}")
        return effective_rw, (not effective_nx)

    # Root non-leaf pointers: present, supervisor, RW=1, NX=0, not PS.
    pml4 = q(PT)
    check_present_entry(pml4, "PML4[0]")
    if pml4 != (PT + PAGE) | 3:
        fail(f"PML4[0] {pml4:#x}")
    if (pml4 & (NX | PS)) != 0:
        fail(f"PML4[0] must be non-leaf NX=0/PS=0, got {pml4:#x}")
    pml4_rw, pml4_nx = bool(pml4 & RW), bool(pml4 & NX)

    pdpt = q(PT + PAGE)
    check_present_entry(pdpt, "PDPT[0]")
    if pdpt != (PT + 2 * PAGE) | 3:
        fail(f"PDPT[0] {pdpt:#x}")
    if (pdpt & (NX | PS)) != 0:
        fail(f"PDPT[0] must be non-leaf NX=0/PS=0, got {pdpt:#x}")
    pdpt_rw, pdpt_nx = bool(pdpt & RW), bool(pdpt & NX)
    upper_rw = pml4_rw and pdpt_rw
    upper_nx = pml4_nx or pdpt_nx

    pd_addr = PT + 2 * PAGE
    expected_pt = {0: PT + 5 * PAGE, 2: PT + 4 * PAGE, 8: PT + 6 * PAGE, 16: PT + 3 * PAGE}
    for i in range(512):
        pde = q(pd_addr + i * 8)
        if i in expected_pt:
            if pde != expected_pt[i] | 3:
                fail(f"PD[{i}] {pde:#x}, want pointer {expected_pt[i]:#x}|3")
            check_present_entry(pde, f"PD[{i}]")
            if (pde & (PS | NX)) != 0:
                fail(f"PD[{i}] non-leaf pointer must keep PS=0/NX=0, got {pde:#x}")
        else:
            want = (i * 0x200000) | 0x83 | NX
            if pde != want:
                fail(f"PD[{i}] {pde:#x}, want RW+NX 2MiB {want:#x}")
            check_present_entry(pde, f"PD[{i}]")
            if not (pde & PS):
                fail(f"PD[{i}]: 2 MiB leaf missing PS {pde:#x}")
            if not (pde & NX):
                fail(f"PD[{i}]: 2 MiB data leaf missing NX {pde:#x}")
            if not (pde & RW):
                fail(f"PD[{i}]: 2 MiB identity leaf not writable {pde:#x}")
            eff_rw = upper_rw and bool(pde & RW)
            eff_nx = upper_nx or bool(pde & NX)
            if eff_rw and not eff_nx:
                fail(f"PD[{i}]: effective writable+executable 2 MiB page {pde:#x}")

    def table_context(pdi):
        pde = q(pd_addr + pdi * 8)
        check_present_entry(pde, f"PD[{pdi}]")
        if (pde & (PS | NX)) != 0:
            fail(f"PD[{pdi}] table pointer must be PS=0/NX=0 {pde:#x}")
        return upper_rw and bool(pde & RW), upper_nx or bool(pde & NX)

    executable_pages = set()

    def note_exec(where, effective_exec):
        if effective_exec:
            executable_pages.add(where)

    # PT_BOOT exact permissions/paddrs: only index 0x100 executes.
    pt_boot = PT + 5 * PAGE
    boot_rw, boot_nx = table_context(0)
    for i in range(512):
        e = q(pt_boot + i * 8)
        paddr = i * PAGE
        if i == 0x100:
            want = paddr | 1
            check_leaf(e, f"PT_BOOT[{i:#x}]", boot_rw, boot_nx)
            if e & (RW | NX):
                fail(f"PT_BOOT[{i:#x}] must be RX {e:#x}")
            note_exec(f"PT_BOOT[{i:#x}]", True)
        elif i == 0x101:
            want = paddr | 3 | NX
            check_leaf(e, f"PT_BOOT[{i:#x}]", boot_rw, boot_nx)
            if e != want:
                fail(f"PT_BOOT[{i:#x}] {e:#x} != {want:#x}")
        elif i == 0x102:
            want = paddr | 1 | NX
            check_leaf(e, f"PT_BOOT[{i:#x}]", boot_rw, boot_nx)
            if e != want:
                fail(f"PT_BOOT[{i:#x}] {e:#x} != {want:#x}")
        elif i < 0x100:
            want = paddr | 1 | NX
            check_leaf(e, f"PT_BOOT[{i:#x}]", boot_rw, boot_nx)
            if e != want:
                fail(f"PT_BOOT[{i:#x}] {e:#x} != {want:#x}")
        else:
            want = paddr | 3 | NX
            check_leaf(e, f"PT_BOOT[{i:#x}]", boot_rw, boot_nx)
            if e != want:
                fail(f"PT_BOOT[{i:#x}] {e:#x} != {want:#x}")

    # PT_TABLES all RW+NX identity (hardware A/D writes; never executable).
    pt_tables = PT + 6 * PAGE
    tables_rw, tables_nx = table_context(8)
    for i in range(512):
        want = (PT + i * PAGE) | 3 | NX
        e = q(pt_tables + i * 8)
        eff_rw, eff_ex = check_leaf(e, f"PT_TABLES[{i}]", tables_rw, tables_nx)
        note_exec(f"PT_TABLES[{i}]", eff_ex)
        if e != want or not eff_rw or eff_ex:
            fail(f"PT_TABLES[{i}] mismatch/ineffective permission {e:#x} want {want:#x}")

    # PT_STACK two absent guards (normal page 0, exception page 15), rest RW+NX identity.
    pt_stack = PT + 3 * PAGE
    stack_rw, stack_nx = table_context(16)
    for i in range(512):
        e = q(pt_stack + i * 8)
        where = f"PT_STACK[{i}]"
        if i in (0, 15):
            if e != 0:
                fail(f"{where}: guard page present {e:#x}")
            continue
        want = (STACK + i * PAGE) | 3 | NX
        eff_rw, eff_ex = check_leaf(e, where, stack_rw, stack_nx)
        note_exec(where, eff_ex)
        if e != want or not eff_rw or eff_ex:
            fail(f"{where} mismatch/ineffective permission {e:#x} want {want:#x}")

    # PT_PAYLOAD: fixture exact R/NX and RX pages, holes absent; generic no W+X/supervisor.
    pt_payload = PT + 4 * PAGE
    payload_rw, payload_nx = table_context(2)
    if fixture_payload:
        for i in range(512):
            e = q(pt_payload + i * 8)
            where = f"PT_PAYLOAD[{i}]"
            if i == 0:  # 0x400000 rodata R+NX
                eff_rw, eff_ex = check_leaf(e, where, payload_rw, payload_nx)
                note_exec(where, eff_ex)
                if e != (0x400000 | 1 | NX) or eff_rw or eff_ex:
                    fail(f"PT_PAYLOAD[0] {e:#x}")
            elif i == 2:  # 0x402000 text RX
                eff_rw, eff_ex = check_leaf(e, where, payload_rw, payload_nx)
                note_exec(where, eff_ex)
                if e != (0x402000 | 1) or eff_rw or not eff_ex:
                    fail(f"PT_PAYLOAD[2] {e:#x}")
            else:
                if e != 0:
                    fail(f"{where} hole present {e:#x}")
    else:
        for i in range(512):
            e = q(pt_payload + i * 8)
            if e == 0:
                continue
            where = f"PT_PAYLOAD[{i}]"
            eff_rw, eff_ex = check_leaf(e, where, payload_rw, payload_nx)
            note_exec(where, eff_ex)
            if eff_rw or (e & RW):
                fail(f"{where} writable payload mapping {e:#x}")

    # Only white-listed executable mappings may exist anywhere in the identity map.
    if fixture_payload:
        allowed_exec = {"PT_BOOT[0x100]", "PT_PAYLOAD[2]"}
        bad_exec = executable_pages - allowed_exec
        if bad_exec:
            fail(f"unexpected executable mappings: {sorted(bad_exec)}")
        if executable_pages != allowed_exec:
            fail(f"fixture executable pages {sorted(executable_pages)} != {sorted(allowed_exec)}")
    else:
        bad_exec = {p for p in executable_pages
                    if p != "PT_BOOT[0x100]" and not p.startswith("PT_PAYLOAD[")}
        if bad_exec:
            fail(f"unexpected executable mappings: {sorted(bad_exec)}")

    # Boot page layout: GDT/TSS/IDT tables and exception stack.
    # GDTR descriptor (6 bytes at 0x101040): limit 0x27, base 0x101000
    gdtr = read(0x101040, 6)
    glimit, gbase = struct.unpack("<HI", gdtr)
    if glimit != 0x27 or gbase != 0x101000:
        fail(f"GDTR {gdtr.hex()}")
    idtr = read(0x101060, 6)
    ilimit, ibase = struct.unpack("<HI", idtr)
    if ilimit != 4095 or ibase != 0x102000:
        fail(f"IDTR {idtr.hex()}")
    tss_desc = read(0x101018, 16)
    limit, base_lo, base_mid, access, grand, base_hi, base_top, reserved = struct.unpack("<HHBBBBII", tss_desc)
    if limit != 0x67 or access != 0x89 or grand != 0:
        fail(f"TSS descriptor {tss_desc.hex()}")
    tss_base = base_lo | (base_mid << 16) | (base_hi << 24) | (base_top << 32)
    if tss_base != 0x101100:
        fail(f"TSS base {tss_base:#x}")
    if q(0x101100 + 36) != 0x2013ff0:
        fail("TSS IST1 mismatch")
    if struct.unpack_from("<H", read(0x101100 + 102, 2))[0] != 0x68:
        fail("TSS I/O map base mismatch")
    # IDT gates: only 6,8,11,13,14 present, IST1, type 0x8e, selector 8; targets distinct.
    expected_vectors = {6, 8, 11, 13, 14}
    targets = {}
    for vec in range(256):
        raw = read(0x102000 + vec * 16, 16)
        off_lo, sel, ist, typ, off_mid, off_hi, rsvd = struct.unpack("<HHBBHII", raw)
        if vec not in expected_vectors:
            # Absent gates remain valid not-present interrupt gates so INT n raises #NP
            # (not #GP from a malformed/zero gate) and #NP delivery failure raises #DF.
            if (typ & 0x80) != 0 or (typ & 0x1f) != 0x0e or sel != 8 or rsvd != 0:
                fail(f"absent IDT gate {vec} is not a valid not-present gate: {raw.hex()}")
            continue
        if sel != 8 or ist != 1 or typ != 0x8e or rsvd != 0:
            fail(f"IDT gate {vec} {raw.hex()}")
        targets[vec] = off_lo | (off_mid << 16) | (off_hi << 32)
        if not (BOOT + 0x10 <= targets[vec] < BOOT + 0x1000):
            fail(f"IDT gate {vec} target {targets[vec]:#x}")
    if len(set(targets.values())) != len(expected_vectors):
        fail(f"IDT handlers not distinct: {targets}")
    # Handoff page static header/ranges (version 2): seven fixed ranges plus every payload
    # PT_LOAD segment range. Derive payload ranges from the emitted ELF32 PT_LOADs so both
    # the real positive image and the fixed --fixture-payload synthetic image validate.
    payload_ranges = sorted(
        (va, va + size) for va, _off, size, _flags in segs
        if 0x400000 <= va < 0x600000
    )
    if fixture_payload and payload_ranges != [(0x400000, 0x400100), (0x402000, 0x402100)]:
        fail(f"fixture payload ranges {payload_ranges} != fixed synthetic payload")
    if not payload_ranges:
        fail("emitted image has no payload PT_LOAD range")
    want_ranges = [
        (0x100000, 0x103000), (0x1000000, 0x1007000),
        (0x2000000, 0x2005000), (0x2005000, 0x2006000),
        (0x2006000, 0x2008000), (0x2008000, 0x2009000), (0x200f000, 0x2014000),
    ] + payload_ranges
    expected_count = len(want_ranges)
    handoff = read(0x2005000, PAGE)
    version, = struct.unpack_from("<I", handoff, 4)
    magic, = struct.unpack_from("<I", handoff, 16)
    count, = struct.unpack_from("<I", handoff, 20)
    bitmap_base, = struct.unpack_from("<Q", handoff, 24)
    bitmap_bytes, = struct.unpack_from("<Q", handoff, 32)
    bitmap_words, = struct.unpack_from("<Q", handoff, 40)
    if (version, magic, count, bitmap_base, bitmap_bytes, bitmap_words) != (2, 0x444f4c42, expected_count, 0x2006000, 0x2000, 1024):
        fail(f"handoff header mismatch {(version,magic,count,bitmap_base,bitmap_bytes,bitmap_words)} expected count {expected_count}")
    ranges = [struct.unpack_from("<QQ", handoff, 0x40 + i * 16) for i in range(count)]
    if ranges != want_ranges:
        fail(f"handoff ranges {ranges} != {want_ranges}")
    if struct.unpack_from("<QQ", handoff, 0x180) != (0x2006000, 1024):
        fail("handoff mutable bitmap header mismatch")
    if struct.unpack_from("<QQ", read(0x2008000, 16)) != (0x2008040, 1):
        fail("serial mailbox slice header mismatch")
    print("emitted_wx_static_ok: full no-W+X, effective permissions, page tables, GDT/TSS/IDT, handoff v2 ranges (real/fixture mode)")
    return 0

if __name__ == "__main__":
    sys.exit(main())
