#!/usr/bin/env python3
"""Independent lightweight preservation checks for frozen guards, W^X, and static UNKNOWN.

Read-only, stdlib-only, no builds/QEMU/GDB. This overlay must not weaken frozen page-table
W^X, absent guard pages, guard exit behavior, or the conservative static UNKNOWN. The bounded
trace region must be present RW+NX supervisor, handoff-reserved beside the scratch window,
and disjoint from stack/handoff/bitmap/scratch/guard/exception regions.
"""
from __future__ import annotations

import hashlib
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import trace_lib  # noqa: E402
import trace_paths  # noqa: E402

ROOT = trace_paths.find_root(trace_paths.lane_from_tools(HERE))
REL_TASK_GUEST = "boot/task-guest-v1"
EXPECTED_FROZEN_ARTIFACTS = {
    "guest-tasks-payload.elf": "c468ed9f0b171104d018c19fa10944355357dd5ce0b00299e13f55bca5ba5fe2",
    "guest-tasks-image.elf": "027fa9b6d2ef215fa3dd3a872d3dc0a74c858b9b1c7484645b35960d2baab9e8",
    "guest-guard-payload.elf": "ff231d094a82bf6e27fe4a3b863990e14619439fff274d7f05a5cd0079f85089",
    "guest-guard-image.elf": "fea03e95a6f93b74d5ac12062f30287ab2aac576e100b501224b0928c60858fa",
}
# Preserved v3/v2/legacy published archives must also never be accepted as a fresh
# capture image or as a capture comparison artifact.
FROZEN_PRESERVED_ARCHIVE_IMAGES = {
    "boot/out/v3/boot-image.elf": "bd5be4d7888dc06d13a9ee994e9e6b7d8874f5bdc48e47e38d82fcaf73190988",
    "boot/out/v3/kernel-payload.elf": "67550f54014bd9b912189f5d5e02e71f7fc4b770f88b7f0af40bbd8917ba99a6",
    "boot/out/boot-image.elf": "809ddf3f7e2dc13acb41e4512986f200c2268050e7662275bcabab2345994340",
    "boot/out/kernel-payload.elf": "fa6144fd4a1ea88d5c0f8ccfc8e589a21ccce31b76d389273c83f5d0dc04dc5a",
    "boot/out/legacy-v1/boot-image.elf": "7d0b929708452763a9633f75fe48029721627c29780ed18889991143b698453c",
    "boot/out/legacy-v1/kernel-payload.elf": "56c97a2eaeb48b2d3e894275c538a9907d215165ef52a03d75ed7e532c8a18ea",
}
FROZEN_IMAGE_SHA256 = frozenset(
    list(EXPECTED_FROZEN_ARTIFACTS.values())
    + list(FROZEN_PRESERVED_ARCHIVE_IMAGES.values()))
EXPECTED_FROZEN_QEMU = {
    "guest64a": "exit:179",
    "guest64b": "exit:179",
    "guest128": "exit:179",
    "guard64": "exit:135",
}
EXPECTED_STATIC_STACK = {
    "status": "UNKNOWN",
    "reason": "unresolved_reachable_stack_or_call_unknown",
    "known_allocation_lower_bound_bytes": 12399,
    "max_stack_memory_reference_bytes": 12391,
    "unknown_reachable_count": 5,
    "available_bytes": 16360,
    "headroom_bytes": 3961,
    "full_stack_safety_pass": False,
}
PF_EXIT_SEQ = bytes.fromhex("b84300000066ba0105eff4ebfe")
CR2_GUARD_NORMAL = bytes.fromhex("4881f900200000")
CR2_GUARD_EXCEPTION = bytes.fromhex("4881f90f200000")


class CheckError(AssertionError):
    pass


def require(ok, msg):
    if not ok:
        raise CheckError(msg)


def sha_file(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def parse_elf32_image(path: Path):
    path = Path(path)
    require(path.is_file() and not path.is_symlink(), f"missing/symlink image {path.name}")
    b = path.read_bytes()
    require(b[:4] == b"\x7fELF" and b[4] == 1 and b[5] == 1,
            f"not ELF32 little-endian: {path.name}")
    phoff = struct.unpack_from("<I", b, 28)[0]
    phent, phnum = struct.unpack_from("<HH", b, 42)
    require(phent == 32 and 1 <= phnum <= 32, f"bad ELF32 phdr geometry: {path.name}")
    segs = []
    for i in range(phnum):
        p_type, p_off, p_va, p_pa, p_filesz, p_memsz, p_flags, p_align = struct.unpack_from(
            "<IIIIIIII", b, phoff + i * phent)
        if p_type != 1:
            continue
        require(p_off % 4096 == 0 and p_filesz == p_memsz and p_va == p_pa
                and p_off + p_filesz <= len(b), f"bad image PT_LOAD in {path.name}")
        segs.append((p_va, p_off, p_filesz, p_flags))
    segs.sort()
    require(len(segs) == 6, f"expected 6 image PT_LOADs in {path.name}, got {len(segs)}")
    return b, segs


def parse_elf64_payload(path: Path):
    path = Path(path)
    require(path.is_file() and not path.is_symlink(), f"missing/symlink payload {path.name}")
    b = path.read_bytes()
    require(b[:4] == b"\x7fELF" and b[4] == 2 and b[5] == 1,
            f"not ELF64 little-endian: {path.name}")
    require(struct.unpack_from("<H", b, 16)[0] == 2, f"not ET_EXEC: {path.name}")
    phoff = struct.unpack_from("<Q", b, 32)[0]
    phent, phnum = struct.unpack_from("<HH", b, 54)
    require(phent == 56 and 1 <= phnum <= 32, f"bad payload phdr geometry: {path.name}")
    segs = []
    for i in range(phnum):
        p_type, p_flags, p_off, p_va, p_pa, p_filesz, p_memsz, p_align = struct.unpack_from(
            "<IIQQQQQQ", b, phoff + i * phent)
        if p_type == 2:
            raise CheckError(f"payload has PT_DYNAMIC: {path.name}")
        if p_type != 1:
            continue
        require(p_va == p_pa and p_filesz == p_memsz and p_align == 4096
                and p_off % 4096 == 0 and p_off + p_filesz <= len(b),
                f"bad payload PT_LOAD: {path.name}")
        require((p_flags & 2) == 0, f"payload has writable PT_LOAD: {path.name}")
        segs.append((p_flags, p_off, p_va, p_filesz))
    require(segs, f"payload has no PT_LOAD: {path.name}")
    for bad in (b"libc.so", b"ld-linux", b"glibc"):
        require(bad not in b, f"foreign string {bad!r} in payload {path.name}")
    return b, segs


def check_image_pair(image_path: Path, payload_path: Path, trace_base: int, trace_bytes: int):
    img, img_segs = parse_elf32_image(image_path)
    pay, pay_segs = parse_elf64_payload(payload_path)
    for bad in (b"libc.so", b"ld-linux", b"glibc"):
        require(bad not in img, f"foreign string {bad!r} in image {image_path.name}")
    by_va = {va: (off, size, flags) for va, off, size, flags in img_segs}
    for flags, off, va, size in pay_segs:
        require(va in by_va, f"payload segment {va:#x} missing from image {image_path.name}")
        ioff, isize, iflags = by_va[va]
        require(isize == size and iflags == flags
                and img[ioff:ioff + isize] == pay[off:off + size],
                f"payload/image segment mismatch at {va:#x}")

    def read(addr, n):
        for va, off, size, _flags in img_segs:
            if va <= addr and addr + n <= va + size:
                return img[off + addr - va:off + addr - va + n]
        raise CheckError(f"address range {addr:#x}+{n:#x} not file-backed")

    def qword(addr):
        return struct.unpack("<Q", read(addr, 8))[0]

    PT = 0x1000000
    NX, RW, US, P, PS = 1 << 63, 2, 4, 1, 0x80
    pml4, pdpt = qword(PT), qword(PT + 0x1000)
    require(pml4 == (PT + 0x1000) | 3 and pdpt == (PT + 0x2000) | 3,
            f"root page-table pointers mismatch in {image_path.name}")
    for label, entry in (("PML4[0]", pml4), ("PDPT[0]", pdpt)):
        require((entry & US) == 0 and (entry & P) != 0, f"{label} supervisor/present")
        require((entry & (NX | PS)) == 0 and (entry & RW) != 0,
                f"{label} non-leaf W^X invariant")
    pd_addr = PT + 0x2000
    table_ptr = {0: PT + 0x5000, 2: PT + 0x4000, 8: PT + 0x6000, 16: PT + 0x3000}
    present_leaves = 0
    for i in range(512):
        pde = qword(pd_addr + i * 8)
        require((pde & P) != 0 and (pde & US) == 0, f"PD[{i}] supervisor/present")
        if i in table_ptr:
            require(pde == table_ptr[i] | 3 and (pde & (PS | NX)) == 0,
                    f"PD[{i}] table pointer invariant")
        else:
            want = (i * 0x200000) | 0x83 | NX
            require(pde == want and (pde & PS) != 0 and (pde & RW) != 0
                    and (pde & NX) != 0, f"PD[{i}] 2MiB data leaf invariant")
            require(not ((pde & RW) and not (pde & NX)), f"PD[{i}] 2MiB W+X")

    expected_payload_pages = {}
    for va, off, size, flags in img_segs:
        if 0x400000 <= va < 0x600000:
            for pa in range(va, va + size, 0x1000):
                expected_payload_pages[pa] = bool(flags & 1)
    require(expected_payload_pages, f"image has no payload PT_LOAD: {image_path.name}")

    for pdi, table_va in table_ptr.items():
        for pti in range(512):
            leaf = qword(table_va + pti * 8)
            addr = pdi * 0x200000 + pti * 0x1000
            if (leaf & P) == 0:
                if pdi == 16 and pti in (0, 15):
                    require(leaf == 0, "guard page entry must be absent")
                if pdi == 2:
                    require(addr not in expected_payload_pages,
                            f"PT_PAYLOAD[{pti}] expected payload page {addr:#x} absent")
                    require(leaf == 0, f"PT_PAYLOAD[{pti}] unexpected present hole")
                    continue
                if pdi == 16:
                    continue
                if pdi == 0 and pti < 0x100:
                    raise CheckError(f"PT_BOOT[{pti:#x}] low page unexpectedly absent")
                if pdi == 0 and pti == 0x100:
                    raise CheckError("boot RX page missing")
                if pdi == 8:
                    raise CheckError(f"PT_TABLES[{pti}] page unexpectedly absent")
                raise CheckError(f"unexpected absent page {addr:#x}")
            present_leaves += 1
            require((leaf & US) == 0, f"leaf {addr:#x} must be supervisor")
            require((leaf & PS) == 0, f"leaf {addr:#x} unexpected PS")
            require(not ((leaf & RW) and not (leaf & NX)), f"leaf {addr:#x} raw/effective W+X")
            if pdi == 0:
                if pti == 0x100:
                    require(leaf == addr | P, f"boot RX PTE mismatch at {addr:#x}")
                elif pti == 0x101:
                    require(leaf == addr | 3 | NX, f"boot GDT/TSS PTE mismatch at {addr:#x}")
                elif pti == 0x102:
                    require(leaf == addr | P | NX, f"boot IDT PTE mismatch at {addr:#x}")
                elif pti < 0x100:
                    require(leaf == addr | P | NX, f"low R+NX PTE mismatch at {addr:#x}")
                else:
                    require(leaf == addr | 3 | NX, f"boot data PTE mismatch at {addr:#x}")
            elif pdi == 8:
                require(leaf == (PT + pti * 0x1000) | 3 | NX,
                        f"PT_TABLES[{pti}] PTE mismatch")
            elif pdi == 16:
                require(leaf == addr | 3 | NX, f"PT_STACK[{pti}] PTE mismatch at {addr:#x}")
            elif pdi == 2:
                if addr not in expected_payload_pages:
                    raise CheckError(f"PT_PAYLOAD[{pti}] unexpected present page {addr:#x}")
                if expected_payload_pages[addr]:
                    require((leaf & NX) == 0 and (leaf & RW) == 0,
                            f"payload RX PTE mismatch at {addr:#x}")
                else:
                    require((leaf & NX) != 0 and (leaf & RW) == 0,
                            f"payload R+NX PTE mismatch at {addr:#x}")
    require(expected_payload_pages, "payload whitelist empty")
    # Trace region must be mapped RW+NX supervisor and absent guards remain absent.
    trace_pages = trace_bytes // 0x1000
    require(trace_base % 0x1000 == 0 and trace_bytes % 0x1000 == 0,
            "trace region not page aligned")
    require(0x2000000 <= trace_base and trace_base + trace_bytes <= 0x200f000,
            "trace region outside v3 stack-window data pages")
    require(trace_base + trace_bytes <= 0x200f000 and trace_base >= 0x200c000,
            "trace region overlaps frozen guest scratch or exception guard")
    trace_ptes = []
    for page in range(trace_pages):
        pti = ((trace_base - 0x2000000) // 0x1000) + page
        leaf = qword(PT + 0x3000 + pti * 8)
        addr = trace_base + page * 0x1000
        require(leaf == addr | 3 | NX, f"trace page {addr:#x} not mapped RW+NX supervisor")
        trace_ptes.append(leaf)
    guard_absent = qword(PT + 0x3000) == 0 and qword(PT + 0x3000 + 15 * 8) == 0
    require(guard_absent, f"guard page present in {image_path.name}")

    # Guard exception handler preserves safe-fault exit 0x43 and both CR2 guard compares.
    idt14 = read(0x102000 + 14 * 16, 16)
    lo, sel, ist, typ, mid, hi, rsvd = struct.unpack("<HHBBHII", idt14)
    require(sel == 8 and ist == 1 and typ == 0x8e and rsvd == 0,
            f"IDT[14] gate attributes mismatch in {image_path.name}")
    target = lo | (mid << 16) | (hi << 32)
    handler = read(target, 128)
    require(PF_EXIT_SEQ in handler, f"PF handler missing guarded exit 0x43 in {image_path.name}")
    require(CR2_GUARD_NORMAL in handler and CR2_GUARD_EXCEPTION in handler,
            f"PF handler missing 64-bit guard CR2 compares in {image_path.name}")
    return {
        "image": image_path.name,
        "image_sha256": hashlib.sha256(img).hexdigest(),
        "payload_sha256": hashlib.sha256(pay).hexdigest(),
        "present_leaf_pages_checked": present_leaves,
        "wx_ok": True,
        "guard_pages_absent": guard_absent,
        "guard_exit_value": 0x43,
        "guard_handler_ok": True,
        "trace_region_rw_nx_pages": len(trace_ptes),
        "trace_region_mapped_rw_nx": len(trace_ptes) == trace_pages,
    }


def parse_qemu_status_file(path: Path) -> dict:
    path = Path(path)
    require(path.is_file() and not path.is_symlink(), f"missing qemu-status {path}")
    lines = [x for x in path.read_text().splitlines() if x.strip()]
    require(lines and lines[0].startswith("qemu_version "), "qemu-status missing version")
    require(trace_lib.qemu_version_matches(lines[0][len("qemu_version "):]),
            f"QEMU version not pinned 10.2.1: {lines[0]!r}")
    statuses = {}
    for line in lines[1:]:
        parts = line.split(None, 1)
        require(len(parts) == 2, f"malformed qemu-status line: {line!r}")
        label, token = parts[0], parts[1].strip()
        require(label not in statuses, f"duplicate qemu-status label: {label}")
        require(token == EXPECTED_FROZEN_QEMU.get(label),
                f"frozen QEMU status mismatch for {label}: {token}")
        statuses[label] = token
    require(statuses == EXPECTED_FROZEN_QEMU,
            f"frozen QEMU status set mismatch: {sorted(statuses)}")
    # Guest raw exit 179 vs guest status 89 must stay explicitly separate.
    guest_raw = int(statuses["guest64a"].split(":", 1)[1])
    guest_decoded = trace_lib.decode_qemu_exit(guest_raw)
    require(guest_decoded["raw_qemu_exit"] == 179
            and guest_decoded["guest_status"] == 89
            and guest_decoded["raw_qemu_exit"] != guest_decoded["guest_status"],
            "raw QEMU exit 179 / guest status 89 distinction broken")
    require(guest_decoded["stack_bucket_bytes"] == 12800
            and guest_decoded["stack_measured_bounds"] == [12289, 12800],
            "guest status 89 stack bucket/bounds mismatch")
    guard_raw = int(statuses["guard64"].split(":", 1)[1])
    guard_decoded = trace_lib.decode_qemu_exit(guard_raw)
    require(guard_raw == 135 and guard_decoded["guest_status"] == 0x43 == 67,
            "guard raw QEMU exit 135 / encoded 0x43 distinction broken")
    return {
        "qemu_version": lines[0],
        "statuses": statuses,
        "guest_raw_qemu_exit": guest_raw,
        "guest_status": guest_decoded["guest_status"],
        "raw_vs_guest_status_distinct": True,
        "guest_stack_bucket_bytes": guest_decoded["stack_bucket_bytes"],
        "guest_stack_measured_bounds": guest_decoded["stack_measured_bounds"],
        "guard_raw_qemu_exit": guard_raw,
        "guard_encoded_value": guard_decoded["guest_status"],
    }


def validate_abi_reservations(abi: dict) -> list[tuple[int, int, str]]:
    """Validate exact complete ABI reservation metadata (shared with trace_lib)."""
    trace_lib._validate_abi_invariants(abi)
    ranges = []
    for item in abi["reserved_memory"]["disjoint_ranges"]:
        ranges.append((int(item[0], 0), int(item[1], 0), str(item[2])))
    handoff = abi["handoff_reservations"]
    require(handoff.get("required_exact_entries") is True
            and handoff.get("guest_check_before_first_scratch_use") is True
            and handoff.get("guest_check_before_first_trace_use") is True,
            "ABI handoff pre-use exact-entry checks not all enabled")
    require(len(ranges) == 7, "ABI must declare exactly 7 complete disjoint ranges")
    return ranges

def verify_frozen_task_guest(root: Path, abi: dict) -> dict:
    root = Path(root).resolve()
    frozen = root / REL_TASK_GUEST
    require(frozen.is_dir() and not frozen.is_symlink(), "published task-guest-v1 missing/symlink")
    arts = frozen / "overlay/guest/artifacts"
    logs = frozen / "overlay/guest/evidence/logs"
    base = int(abi["reserved_memory"]["base"], 0)
    size = int(abi["reserved_memory"]["bytes"])
    for name, want in EXPECTED_FROZEN_ARTIFACTS.items():
        path = arts / name
        require(path.is_file() and not path.is_symlink(), f"missing frozen artifact {name}")
        require(sha_file(path) == want, f"frozen task-guest artifact drifted: {name}")
    guest = check_image_pair(arts / "guest-tasks-image.elf",
                             arts / "guest-tasks-payload.elf", base, size)
    guard = check_image_pair(arts / "guest-guard-image.elf",
                             arts / "guest-guard-payload.elf", base, size)
    qemu = parse_qemu_status_file(logs / "qemu-status.txt")
    for label in sorted(EXPECTED_FROZEN_QEMU):
        err = logs / f"qemu-{label}.err"
        require(err.is_file() and not err.is_symlink(), f"missing qemu stderr log {err.name}")
        require(err.read_text() == "", f"frozen qemu stderr not empty: {err.name}")
    stack_path = frozen / "evidence/runtime/stack.json"
    require(stack_path.is_file() and not stack_path.is_symlink(), "frozen stack.json missing")
    stack = json.loads(stack_path.read_text())
    require(stack.get("status") == EXPECTED_STATIC_STACK["status"],
            "frozen static stack status must remain UNKNOWN")
    require(stack.get("reason") == EXPECTED_STATIC_STACK["reason"],
            "frozen static stack reason mismatch")
    require(stack.get("full_stack_safety_pass", False) is False,
            "frozen static stack safety must remain false/UNKNOWN, never PASS")
    require(stack.get("input", {}).get("sha256") == guest["payload_sha256"],
            "frozen stack input payload hash mismatch")
    analysis = stack.get("analysis", {})
    bounds = stack.get("bounds", {})
    for key, field in (
        ("known_allocation_lower_bound_bytes", "max_stack_allocation_bytes"),
        ("max_stack_memory_reference_bytes", "max_stack_memory_reference_bytes"),
        ("unknown_reachable_count", "unknown_reachable_count"),
        ("available_bytes", "available_stack_bytes"),
        ("headroom_bytes", "headroom_bytes"),
    ):
        require(analysis.get(field) == EXPECTED_STATIC_STACK[key],
                f"frozen static stack bound changed: {key}")
    require(bounds.get("available_bytes") == EXPECTED_STATIC_STACK["available_bytes"]
            and bounds.get("headroom_bytes") == EXPECTED_STATIC_STACK["headroom_bytes"],
            "frozen stack layout bounds changed")
    wx_text = (logs / "wx-check.log").read_text()
    require(wx_text.count("emitted_wx_static_ok") == 2 and "FAIL" not in wx_text,
            "frozen W^X static log incomplete")
    return {
        "scope": "published boot/task-guest-v1 frozen artifacts/evidence (baseline-only)",
        "guest_image": guest,
        "guard_image": guard,
        "wx_preserved": bool(guest["wx_ok"] and guard["wx_ok"]),
        "guard_pages_preserved_absent": bool(
            guest["guard_pages_absent"] and guard["guard_pages_absent"]),
        "guard_handler_preserved": bool(
            guest["guard_handler_ok"] and guard["guard_handler_ok"]),
        "frozen_qemu_evidence": qemu,
        "static_stack": {
            "status": "UNKNOWN",
            "reason": EXPECTED_STATIC_STACK["reason"],
            "full_stack_safety_pass": False,
            "known_allocation_lower_bound_bytes": EXPECTED_STATIC_STACK[
                "known_allocation_lower_bound_bytes"],
            "max_stack_memory_reference_bytes": EXPECTED_STATIC_STACK[
                "max_stack_memory_reference_bytes"],
            "unknown_reachable_count": EXPECTED_STATIC_STACK["unknown_reachable_count"],
            "available_bytes": EXPECTED_STATIC_STACK["available_bytes"],
            "headroom_bytes": EXPECTED_STATIC_STACK["headroom_bytes"],
            "runtime_trace_resolves_static_unknown": False,
        },
    }


def verify_built_artifacts(abi: dict, guest_image: Path, guest_payload: Path,
                           guard_image: Path, guard_payload: Path,
                           stack_json: Path | None = None) -> dict:
    base = int(abi["reserved_memory"]["base"], 0)
    size = int(abi["reserved_memory"]["bytes"])
    guest = check_image_pair(Path(guest_image), Path(guest_payload), base, size)
    guard = check_image_pair(Path(guard_image), Path(guard_payload), base, size)
    result = {
        "scope": "freshly built integrated artifacts static preservation check",
        "guest_image": guest,
        "guard_image": guard,
        "wx_preserved": bool(guest["wx_ok"] and guard["wx_ok"]),
        "guard_pages_preserved_absent": bool(
            guest["guard_pages_absent"] and guard["guard_pages_absent"]),
        "guard_handler_preserved": bool(
            guest["guard_handler_ok"] and guard["guard_handler_ok"]),
        "trace_region_preserved_rw_nx": bool(
            guest["trace_region_mapped_rw_nx"] and guard["trace_region_mapped_rw_nx"]),
    }
    if stack_json is not None:
        stack_path = Path(stack_json)
        require(stack_path.is_file() and not stack_path.is_symlink(), "stack JSON missing/symlink")
        stack = json.loads(stack_path.read_text())
        require(stack.get("status") == "UNKNOWN"
                and stack.get("full_stack_safety_pass", False) is False,
                "fresh static stack check must remain honest UNKNOWN")
        result["static_stack"] = {
            "status": stack.get("status"),
            "reason": stack.get("reason"),
            "full_stack_safety_pass": bool(stack.get("full_stack_safety_pass", False)),
            "runtime_trace_resolves_static_unknown": False,
        }
    return result


def verify_preserved(root: Path, runtime: Path | None = None, abi: dict | None = None) -> dict:
    root = Path(root).resolve()
    abi = abi or trace_lib.load_abi()
    ranges = validate_abi_reservations(abi)
    frozen = verify_frozen_task_guest(root, abi)
    return {
        "status": "PASS",
        "scope": "portable integrated preservation check: ABI no-overlap + published frozen baseline",
        **frozen,
        "trace_region_preserved_rw_nx": bool(
            frozen["guest_image"]["trace_region_mapped_rw_nx"]
            and frozen["guard_image"]["trace_region_mapped_rw_nx"]),
        "trace_reservation": {
            "base": abi["reserved_memory"]["base"],
            "bytes": abi["reserved_memory"]["bytes"],
            "scratch_handoff_base": abi["handoff_reservations"]["scratch"]["base"],
            "scratch_handoff_bytes": abi["handoff_reservations"]["scratch"]["bytes"],
            "trace_handoff_base": abi["handoff_reservations"]["trace"]["base"],
            "trace_handoff_bytes": abi["handoff_reservations"]["trace"]["bytes"],
            "scratch_and_trace_handoff_reserved": True,
            "disjoint_ranges_checked": len(ranges),
            "overlap_free": True,
            "bitmap_and_guards_named": True,
        },
        "note": "published baseline stack UNKNOWN and W^X/guards preserved; new integrated artifacts were not built or run here",
    }


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=str(ROOT))
    ap.add_argument("--json", default=None)
    args = ap.parse_args(argv)
    try:
        root = Path(args.root).resolve()
        result = verify_preserved(root)
        if args.json:
            try:
                out = trace_paths.ensure_owned_output(
                    Path(args.json), root, trace_paths.lane_from_tools(HERE),
                    relative_to=Path.cwd())
            except ValueError as exc:
                raise CheckError(str(exc)) from exc
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
        print("preserve: PASS wx=True guards_absent=True "
              "static_stack=UNKNOWN raw_qemu_exit=179 guest_status=89 "
              "trace_reserved_bitmap_guard_free=True scratch_and_trace_reserved=True")
        return 0
    except (CheckError, trace_lib.TraceError, OSError, ValueError, KeyError) as exc:
        print(f"preserve: FAIL: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
