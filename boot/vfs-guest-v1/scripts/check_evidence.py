#!/usr/bin/env python3
"""Validate gated guest-model build/emit/QEMU evidence for boot/vfs-guest-v1.

Runs only post-run, without build/QEMU/Git/network/external scratch. Fails closed on
missing/mismatched pins, staged source parity, input/artifact hashes, stage markers,
host VM test/lint logs, W^X, decoded syscalls, disassembly/report consistency,
copy/bitmap/guard inspection, per-image derived dynamic multiboot metadata window
bounds, reservation-ledger invariants, indirect/string copy hazards, cyclic call
graphs, runtime stack bucket/guard checks, and actual v3 reserved/guard/workspace
exclusions derived from the pinned v3 boot image. Writes only to a caller-supplied
results path under checkout `.bloodos/work/vfs-guest-v1/` scratch.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import re
import struct
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
import geometry  # noqa: E402
import overlay_common as C  # noqa: E402


def load_module(name: str, filename: str):
    path = SCRIPT_DIR / filename
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None, f"cannot load {filename}"
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


WX_SUCCESS_LINE = (
    "emitted_wx_static_ok: full no-W+X, effective permissions, page tables, "
    "GDT/TSS/IDT, handoff v2 ranges (real/fixture mode)"
)
HOST_TEST_SUCCESS_LINE = (
    "ok listed=0 picked=10 executed=10 passed=10 failed=0 skipped=0 refused=0"
)
PRE_FINAL_STAGES = [
    "pins", "host_check", "host_lint", "host_test_vm", "guest_check",
    "build_guest", "build_emit", "emit_image", "wx_check",
    "disassembly_check", "inspect_generated", "qemu",
]
FINAL_STAGES = PRE_FINAL_STAGES + ["check_evidence"]
REQUIRED_STAGES = FINAL_STAGES

REQUIRED_V3_PIN_RELS = (
    "boot/expected-sha256sums.v3",
    "boot/out/v3/boot-image.elf",
    "boot/out/v3/kernel-payload.elf",
    "boot/out/v3/SHA256SUMS",
    "toolchain/patches/blood-freestanding.patch",
    "toolchain/boot_emit/main.blood",
    "toolchain/boot_emit/package.blood",
    "boot/test.sh",
    "components/vfs/vfs_tests.blood",
    "components/vfs/demo.blood",
)


def locate_root(start: Path) -> Path:
    p = start.resolve()
    for _ in range(12):
        if (p / "components" / "vfs" / "vfs.blood").is_file() \
                and (p / "coordination" / "scripts" / "heavy_job.py").is_file():
            return p
        if p.parent == p:
            break
        p = p.parent
    return Path("/")


OVERLAY_REL = "boot/vfs-guest-v1"
SCRATCH_REL = ".bloodos/work/vfs-guest-v1"

OVERLAY_STAGED_INPUTS = (
    "source/vfs.blood",
    "source/guest/main.blood",
    "source/guest/package.blood",
    "source/guest/vfs.blood",
    "source/host/vfs_tests.blood",
    "source/host/package.blood",
    "source/host/blood-lint.json",
    "source/published-vfs.sha256",
    "source/v3-pins.sha256",
    "fixtures/layout.json",
    "fixtures/workspace-cases.json",
    "fixtures/failure-paths.json",
    "fixtures/MANIFEST.sha256",
    "patches/vfs-inplace.patch",
    "scripts/check_disassembly.py",
    "scripts/check_evidence.py",
    "scripts/check_warm_cache.py",
    "scripts/gen_fixtures.py",
    "scripts/geometry.py",
    "scripts/inspect_generated.py",
    "scripts/overlay_common.py",
    "scripts/run_gated.sh",
)

OWNER_STAGED_INPUTS = (
    "components/vfs/vfs.blood",
    "components/vfs/vfs_tests.blood",
    "components/vfs/demo.blood",
    "components/vfs/package.blood",
    "components/vfs/blood-lint.json",
    "toolchain/boot_emit/main.blood",
    "toolchain/boot_emit/package.blood",
)


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def parse_sha_lines(path: Path) -> dict:
    """Parse sha256sum-style pins, rejecting malformed or duplicate entries."""
    out = {}
    for lineno, line in enumerate(
            path.read_text(encoding="utf-8").splitlines(), 1):
        raw = line.strip()
        if not raw:
            continue
        parts = raw.split(None, 1)
        assert len(parts) == 2, f"malformed pin line {path}:{lineno}"
        digest, name = parts[0], parts[1].strip()
        assert re.fullmatch(r"[0-9a-f]{64}", digest), \
            f"malformed pin digest {path}:{lineno}"
        assert name and name not in out, \
            f"invalid or duplicate pin name {name!r} in {path}:{lineno}"
        out[name] = digest
    return out


def validate_input_pins(inputs: dict, expected_inputs: dict, digest_of) -> dict:
    """Fail closed on missing or stale staged input pins, including geometry.py."""
    geometry_keys = [k for k in expected_inputs
                     if k.endswith("/scripts/geometry.py")]
    assert geometry_keys, "expected input pins missing scripts/geometry.py geometry pin"
    for key in sorted(expected_inputs):
        assert key in inputs, f"missing staged input pin {key}"
        actual = digest_of(key, expected_inputs[key])
        assert inputs[key] == actual, \
            f"stale staged input pin {key}: input mismatch"
    return {k: inputs[k] for k in sorted(expected_inputs)}


def validate_required_pins(pins: dict, required=REQUIRED_V3_PIN_RELS,
                           digest_of=None) -> None:
    """Fail closed on empty/missing geometry-critical pin entries or drift."""
    assert pins, "empty v3 pins"
    missing = sorted(set(required) - set(pins))
    assert not missing, f"missing v3/geometry pin entries: {missing}"
    if digest_of is not None:
        for rel, digest in pins.items():
            assert digest == digest_of(rel), f"v3/input pin drift: {rel}"


def parse_inspection_json(text: str):
    try:
        return json.loads(text)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AssertionError(
            f"malformed pre-QEMU inspection JSON: {type(exc).__name__}: {exc}") \
            from exc


def validate_inspection_output(inspection, expected_image_sha: str,
                               expected_payload_sha: str,
                               expected_disassembly_sha: str,
                               guest_actual: dict) -> dict:
    """Fail closed on malformed, stale, or mismatched pre-QEMU inspection JSON."""
    assert isinstance(inspection, dict), \
        "malformed pre-QEMU inspection output: root must be a JSON object"
    assert type(inspection.get("schema")) is int and inspection["schema"] == 1, \
        "malformed pre-QEMU inspection schema"
    assert inspection.get("pass") is True, "pre-QEMU inspection not pass"
    for field, expected, label in (
            ("image_sha256", expected_image_sha, "image hash drift"),
            ("payload_sha256", expected_payload_sha, "payload hash drift"),
            ("disassembly_sha256", expected_disassembly_sha,
             "disassembly hash drift")):
        value = inspection.get(field)
        assert isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value), \
            f"malformed pre-QEMU inspection {field}"
        assert value == expected, f"pre-QEMU inspection {label}"
    dec = inspection.get("decoded_syscall_instructions")
    assert type(dec) is int and dec == 0, \
        "malformed or nonzero pre-QEMU inspection decoded syscall field"
    copies = inspection.get("generated_copies")
    assert isinstance(copies, dict), \
        "malformed pre-QEMU inspection generated_copies"
    assert copies.get("whole_vfs_scale_reachable") == [], \
        "pre-QEMU inspection reports whole-Vfs scale reachable copy"
    wr = inspection.get("workspace_reservations")
    assert isinstance(wr, dict), \
        "malformed pre-QEMU inspection workspace_reservations"
    assert wr.get("workspace") == [hex(x) for x in guest_actual["workspace"]], \
        "pre-QEMU inspection workspace bounds drift"
    assert wr.get("header") == [hex(x) for x in guest_actual["header"]], \
        "pre-QEMU inspection workspace header bounds drift"
    assert wr.get("metadata_window") == \
        [hex(x) for x in guest_actual["metadata_tail"]], \
        "pre-QEMU inspection metadata window drift"
    assert wr.get("metadata_tail_page") == \
        [hex(x) for x in guest_actual["metadata_tail_page"]], \
        "pre-QEMU inspection metadata tail page drift"
    assert wr.get("guest_reserved_ranges") == \
        [[hex(a), hex(b)] for a, b in guest_actual["handoff_ranges"]], \
        "pre-QEMU inspection guest reserved ranges drift"
    assert wr.get("workspace_overlaps_metadata_window") is False, \
        "malformed or failing pre-QEMU inspection workspace_overlaps_metadata_window"
    for field in ("metadata_window_statically_reserved",
                  "workspace_overlaps_reserved", "workspace_overlaps_guards"):
        assert wr.get(field) is False, \
            f"malformed or failing pre-QEMU inspection {field}"
    assert wr.get("guest_controls_equal_actual") is True, \
        "malformed or failing pre-QEMU inspection guest control equality"
    mg = wr.get("metadata_geometry")
    assert isinstance(mg, dict), \
        "malformed pre-QEMU inspection metadata_geometry"
    assert mg.get("guest_elf_low") == hex(guest_actual["elf_low"]) and \
        mg.get("guest_elf_high") == hex(guest_actual["elf_high"]) and \
        mg.get("guest_metadata_tail") == \
        [hex(x) for x in guest_actual["metadata_tail"]], \
        "pre-QEMU inspection derived geometry drift"
    flen = mg.get("qemu_kernel_filename_len")
    assert type(flen) is int and \
        flen == guest_actual["qemu_kernel_filename_len"], \
        "malformed pre-QEMU inspection qemu_kernel_filename_len"
    ledger = wr.get("reservation_ledger")
    assert isinstance(ledger, dict) and ledger.get("capacity") == 8 and \
        ledger.get("collision_error") == "Overlap" and \
        ledger.get("rollback_error") == "RollbackMismatch" and \
        ledger.get("workspace_collision_error") == "OverlapsReserved", \
        "malformed pre-QEMU inspection reservation_ledger"
    return {
        "pass": True,
        "image_sha256": inspection["image_sha256"],
        "payload_sha256": inspection["payload_sha256"],
        "disassembly_sha256": inspection["disassembly_sha256"],
        "metadata_window": [hex(x) for x in guest_actual["metadata_tail"]],
        "workspace": [hex(x) for x in guest_actual["workspace"]],
    }


def parse_elf64_payload(path: Path):
    b = path.read_bytes()
    assert b[:4] == b"\x7fELF" and b[4] == 2 and b[5] == 1, "payload not ELF64 LE"
    e_type = struct.unpack_from("<H", b, 16)[0]
    assert e_type == 2, "payload must be ET_EXEC"
    phoff = struct.unpack_from("<Q", b, 32)[0]
    phent, phnum = struct.unpack_from("<HH", b, 54)
    segs = []
    for i in range(phnum):
        off = phoff + i * phent
        p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = \
            struct.unpack_from("<IIQQQQQQ", b, off)
        assert p_type != 2, "payload has PT_DYNAMIC"
        if p_type == 1:
            assert p_vaddr == p_paddr and p_filesz == p_memsz, "payload load mapping mismatch"
            assert (p_flags & 2) == 0, "payload has writable PT_LOAD"
            assert (p_flags & 3) != 3, "payload has W+X PT_LOAD"
            segs.append((p_flags, p_offset, p_vaddr, p_filesz))
    assert segs, "payload has no PT_LOAD"
    for bad in (b"libc.so", b"ld-linux", b"glibc"):
        assert bad not in b, f"foreign string {bad!r} in payload"
    return b, segs


def parse_elf32_image(path: Path):
    img = path.read_bytes()
    assert img[:4] == b"\x7fELF" and img[4] == 1 and img[5] == 1, "image not ELF32 LE"
    phoff = struct.unpack_from("<I", img, 28)[0]
    phent, phnum = struct.unpack_from("<HH", img, 42)
    segs = []
    for i in range(phnum):
        off = phoff + i * phent
        p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = \
            struct.unpack_from("<IIIIIIII", img, off)
        if p_type == 1:
            assert p_offset % 4096 == 0 and p_filesz == p_memsz, "image segment misaligned"
            assert p_vaddr == p_paddr, "image vaddr/paddr mismatch"
            segs.append((p_offset, p_vaddr, p_filesz, p_flags))
    assert segs, "image has no PT_LOAD"
    return img, segs


def image_read(img, segs, va: int, n: int):
    for off, vaddr, size, _flags in segs:
        if vaddr <= va < vaddr + size:
            fo = off + (va - vaddr)
            if fo + n <= len(img):
                return img[fo:fo + n]
    return None


def parse_trampoline_bytes(t: bytes):
    """Decode the pinned boot trampoline: cld; fninit; movabs rsp,RSP0; movabs rax,target; call rax."""
    assert len(t) >= 0x19, "boot trampoline truncated"
    assert t[:3] == bytes.fromhex("fcdbe3"), "boot trampoline prologue drift"
    assert t[3:5] == bytes.fromhex("48bc"), "boot trampoline RSP0 load drift"
    rsp0 = struct.unpack_from("<Q", t, 5)[0]
    assert t[13:15] == bytes.fromhex("48b8"), "boot trampoline target load drift"
    target = struct.unpack_from("<Q", t, 15)[0]
    assert t[23:25] == bytes.fromhex("ffd0"), "boot trampoline call rax drift"
    return rsp0, target


def parse_boot_trampoline(image_path: Path):
    img, segs = parse_elf32_image(image_path)
    t = image_read(img, segs, 0x100300, 0x19)
    assert t is not None, "boot trampoline at 0x100300 not mapped"
    return parse_trampoline_bytes(t)


def validate_boot_trampoline(tramp_rsp0: int, tramp_target: int,
                             layout: dict, dis: dict) -> dict:
    """Require the boot trampoline to call main directly, bypassing the payload entry stub."""
    assert tramp_rsp0 == int(layout["stack"]["rsp0"], 16) == C.STACK_RSP0, \
        "boot trampoline RSP0 drift"
    assert tramp_target == int(dis["main"], 16), \
        "boot trampoline does not call main directly"
    assert tramp_target != int(dis["entry"], 16), \
        "boot trampoline calls payload entry stub instead of main"
    return {
        "rsp0": hex(tramp_rsp0),
        "target": hex(tramp_target),
        "calls_main_directly": True,
        "payload_entry_stub_bypassed": True,
    }


def derive_actual_v3(root: Path) -> dict:
    """Derive actual v3 handoff reserved ranges, guards, and present windows."""
    boot_rel = "boot/out/v3/boot-image.elf"
    payload_rel = "boot/out/v3/kernel-payload.elf"
    pin_rel = "boot/expected-sha256sums.v3"
    pins = parse_sha_lines(root / pin_rel)
    assert pins.get("boot-image.elf") == sha(root / boot_rel), \
        "v3 boot image pin mismatch (actual layout)"
    assert pins.get("kernel-payload.elf") == sha(root / payload_rel), \
        "v3 payload pin mismatch (actual layout)"
    img, segs = parse_elf32_image(root / boot_rel)
    assert len(segs) >= 6, "v3 image segment count drifted"
    assert segs[0][0] == 0x1000 and segs[0][3] == 5, "multiboot boot segment layout drifted"
    ho = image_read(img, segs, 0x2005000, 0x200)
    assert ho is not None, "v3 handoff page not mapped in image"
    version, = struct.unpack_from("<I", ho, 4)
    magic, = struct.unpack_from("<I", ho, 16)
    count, = struct.unpack_from("<I", ho, 20)
    bitmap_base, = struct.unpack_from("<Q", ho, 24)
    bitmap_bytes, = struct.unpack_from("<Q", ho, 32)
    bitmap_words, = struct.unpack_from("<Q", ho, 40)
    assert (version, magic) == (2, 0x444F4C42), "handoff header version/magic drifted"
    assert (bitmap_base, bitmap_bytes, bitmap_words) == (0x2006000, 0x2000, 1024), \
        "handoff bitmap descriptor drifted"
    assert struct.unpack_from("<QQ", ho, 0x180) == (0x2006000, 1024), \
        "handoff mutable bitmap header drifted"
    bootstrap_pair = struct.unpack_from("<QQ", ho, 0x98)
    assert bootstrap_pair == (0x2014000, 0x400000), \
        "v3 handoff bootstrap pair drifted"
    ranges = [struct.unpack_from("<QQ", ho, 0x40 + i * 16) for i in range(count)]
    fixed = [
        (0x100000, 0x103000),
        (0x1000000, 0x1007000),
        (0x2000000, 0x2005000),
        (0x2005000, 0x2006000),
        (0x2006000, 0x2008000),
        (0x200F000, 0x2014000),
    ]
    payload_segs = sorted(
        (va, va + size) for off, va, size, flags in segs
        if 0x400000 <= va < 0x600000
    )
    assert payload_segs == [(0x400000, 0x4012F0), (0x402000, 0x415D09)], \
        f"v3 payload segment ranges drifted: {payload_segs}"
    assert ranges == fixed + payload_segs, \
        f"v3 handoff reserved ranges drifted: {ranges!r}"
    # Page table derivation: PML4/PDPT/PD/PT_STACK/PT_PAYLOAD/PT_BOOT/PT_TABLES
    # at 0x01000000; PT_STACK is the 4th 4 KiB table at 0x01003000.
    assert segs[1][1] == 0x1000000 and segs[1][2] == 0x7000, \
        "v3 page-table segment drifted"
    pt_bytes = image_read(img, segs, 0x1003000, 4096)
    assert pt_bytes is not None, "PT_STACK table missing"
    pt = struct.unpack("<512Q", pt_bytes)
    absent_idx = [i for i, e in enumerate(pt) if e == 0]
    assert absent_idx == [0, 15], f"v3 PT_STACK absent entries drifted: {absent_idx}"
    assert all((pt[i] & 1) == 1 and (pt[i] & 2) == 2 and (pt[i] & (1 << 63)) != 0
               for i in (1, 8, 14, 16, 19)), "v3 PT_STACK present permissions drifted"
    guards = [
        (0x2000000, 0x2001000),
        (0x200F000, 0x2010000),
    ]
    page_ranges = [(0x2000000 + i * 0x1000, 0x2000000 + (i + 1) * 0x1000)
                   for i, e in enumerate(pt) if e != 0]
    stack_present = []
    for lo, hi in page_ranges:
        if stack_present and stack_present[-1][1] == lo:
            stack_present[-1] = (stack_present[-1][0], hi)
        else:
            stack_present.append((lo, hi))
    assert (0x2001000, 0x200F000) in stack_present
    assert any(lo <= 0x2010000 and 0x2014000 <= hi for lo, hi in stack_present), \
        "v3 PT_STACK does not map exception IST stack window"
    assert any(lo <= 0x2020000 and 0x2027000 <= hi for lo, hi in stack_present), \
        "v3 PT_STACK does not map corrected workspace [0x02020000,0x02027000)"
    # Per-image QEMU 10.2.1 multiboot metadata placement from this pinned ELF.
    gparsed = geometry.parse_elf32(img)
    for load in gparsed["loads"]:
        assert load["paddr"] == load["vaddr"] and \
            load["filesz"] == load["memsz"], "v3 PT_LOAD paddr/vaddr or size mismatch"
    qgeom = geometry.derive_qemu(gparsed)
    elf_low, elf_high = qgeom["elf_low"], qgeom["elf_high"]
    metadata_start = qgeom["metadata_start"]
    meta_base, meta_end = qgeom["metadata_tail_page"]
    assert (metadata_start, meta_base, meta_end) == \
        (0x2014000, 0x2014000, 0x2015000), \
        f"QEMU multiboot metadata placement drifted: {qgeom}"
    emitter_rel = "toolchain/boot_emit/main.blood"
    emitter_path = root / emitter_rel
    assert emitter_path.is_file() and not emitter_path.is_symlink(), \
        "pinned emitter source missing/symlink"
    assert sha(emitter_path) == C.PRESERVED_V3[emitter_rel], \
        "pinned emitter source hash drift"
    fault_alias_statuses = geometry.parse_emitter_fault_statuses(
        emitter_path.read_text(encoding="utf-8"))
    ws_base, ws_end = 0x2020000, 0x2027000
    meta_window = [meta_base, meta_end]
    return {
        "boot_image_sha256": sha(root / boot_rel),
        "payload_sha256": sha(root / payload_rel),
        "reserved_ranges": ranges,
        "guard_pages": guards,
        "stack": {
            "low": 0x2001000,
            "rsp0": 0x2004FF0,
            "entry_rsp": 0x2004FE8,
            "rsp0_span_bytes": 0x2004FF0 - 0x2001000,
            "usable_entry_bytes": 0x2004FE8 - 0x2001000,
            "entry_to_rsp0_bytes": 0x2004FF0 - 0x2004FE8,
            # Corrected payload-entry usable capacity (frozen prior evidence
            # retains its recorded 16368 RSP0-span value unchanged).
            "available_bytes": 0x2004FE8 - 0x2001000,
            "guard_below": [0x2000000, 0x2001000],
            "pages": 4,
        },
        "stack_present_ranges": stack_present,
        "elf_low": elf_low,
        "elf_high": elf_high,
        "qemu_multiboot_metadata_start": metadata_start,
        "qemu_multiboot_metadata_page": [meta_base, meta_end],
        "metadata_window": meta_window,
        "metadata_window_mapped_present": [[lo, hi] for lo, hi in stack_present
                                           if lo <= meta_base and meta_end <= hi],
        "metadata_window_statically_reserved": any(
            meta_base < r[1] and r[0] < meta_end for r in ranges),
        "workspace_mapped_present": [[lo, hi] for lo, hi in stack_present
                                     if lo <= ws_base and ws_end <= hi],
        "handoff_present": [[0x2005000, 0x2006000]],
        "bitmap_present": [[0x2006000, 0x2008000]],
        "handoff_bootstrap_pair": list(bootstrap_pair),
        "fault_alias_statuses": fault_alias_statuses,
    }


def derive_actual_guest(root: Path, image_path: Path, guest_text: str) -> dict:
    """Derive QEMU metadata placement/bounds from the actual guest artifact.

    Deliberately does NOT reuse derive_actual_v3: the frozen attempt-20 VFS
    guest ELF and future builds are distinct artifacts whose own PT_LOAD
    geometry determines placement. Fails closed on changed geometry or stale
    source/fixture constants.
    """
    img = image_path.read_bytes()
    parsed = geometry.parse_elf32(img)
    # The gated runner invokes `-kernel "$ART/guest-vfs-image.elf"` where ART
    # is RUN/artifacts; keep only its length in retained evidence (privacy).
    kernel_filename_len = len(str(image_path.resolve()))
    qgeom = geometry.derive_qemu(parsed, kernel_filename_len=kernel_filename_len)
    consts = geometry.parse_guest_source_constants(guest_text)
    checked = geometry.validate_image_layout(
        img, consts, kernel_filename_len=kernel_filename_len)
    assert checked["ok"], \
        f"guest image/source geometry check failed: {checked['problems']}"
    handoff = checked["handoff"]
    tail = qgeom["metadata_tail"]
    assert tail[0] == qgeom["metadata_start"] and tail[1] > tail[0], \
        "guest metadata tail bounds invalid"
    assert not any(geometry.overlaps(tuple(tail), tuple(r))
                   for r in handoff["ranges"]), \
        "guest metadata tail unexpectedly statically reserved"
    assert sha(image_path) == qgeom["image_sha256"], "guest image sha drift"
    return {
        "image_sha256": qgeom["image_sha256"],
        "image_bytes": qgeom["image_bytes"],
        "elf_low": qgeom["elf_low"],
        "elf_high": qgeom["elf_high"],
        "qemu_kernel_filename_len": kernel_filename_len,
        "qemu_multiboot_metadata_start": qgeom["metadata_start"],
        "metadata_tail": tail,
        "metadata_tail_page": qgeom["metadata_tail_page"],
        "content_end": qgeom["content_end"],
        "workspace": [consts["WORKSPACE_BASE"], consts["WORKSPACE_END"]],
        "header": [consts["WORKSPACE_HEADER"], consts["WORKSPACE_HEADER"] + 16],
        "cell_base": consts["CELL_BASE"],
        "header_slice_base": consts["HEADER_SLICE_BASE"],
        "handoff_bootstrap_pair": handoff["qwords_at_0x2005098"],
        "handoff_ranges": handoff["ranges"],
        "payload_ranges": checked.get("payload_ranges", []),
        "guard_pages": checked["pt_stack"]["guards"],
        "workspace_mapped_present": [
            r for r in checked["pt_stack"]["present_ranges"]
            if r[0] <= consts["WORKSPACE_BASE"] and
            consts["WORKSPACE_END"] <= r[1]],
        "geometry_ok": True,
    }


def check_image(image: Path, payload_path: Path):
    img = image.read_bytes()
    pay, segs = parse_elf64_payload(payload_path)
    assert img[:4] == b"\x7fELF" and img[4] == 1 and img[5] == 1, "image not ELF32 LE"
    phoff = struct.unpack_from("<I", img, 28)[0]
    phent, phnum = struct.unpack_from("<HH", img, 42)
    first = None
    img_segs = []
    for i in range(phnum):
        off = phoff + i * phent
        p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = \
            struct.unpack_from("<IIIIIIII", img, off)
        if p_type == 1:
            assert p_offset % 4096 == 0 and p_filesz == p_memsz, "image segment misaligned"
            assert p_vaddr == p_paddr, "image vaddr/paddr mismatch"
            if first is None:
                first = (p_offset, p_flags)
            img_segs.append((p_offset, p_vaddr, p_filesz, p_flags))
    assert first == (0x1000, 5), "multiboot boot segment layout drifted"
    magic, flags, checksum = struct.unpack_from("<III", img, 0x1000)
    assert magic == 0x1BADB002 and flags == 2, "multiboot header magic/flags drifted"
    assert ((magic + flags + checksum) & 0xFFFFFFFF) == 0, "multiboot checksum invalid"
    by_va = {va: (off, size, flags) for off, va, size, flags in img_segs}
    count = 0
    for flags, off, va, size in segs:
        assert va in by_va, "payload load not copied into image at same vaddr"
        ioff, isize, iflags = by_va[va]
        assert isize == size and iflags == flags, "payload/image segment mismatch"
        assert img[ioff:ioff + isize] == pay[off:off + size], "payload bytes not copied"
        count += 1
    assert count >= 1, "image contains no payload segments"
    for bad in (b"libc.so", b"ld-linux", b"glibc"):
        assert bad not in img, f"foreign string {bad!r} in image"
    return {
        "payload_segments": len(segs),
        "image_segments": len(img_segs),
        "image_bytes": len(img),
        "payload_bytes": len(pay),
    }


def parse_guest_constants(text: str) -> dict:
    out = {}
    for name in ("WORKSPACE_BASE", "WORKSPACE_BYTES", "WORKSPACE_END",
                 "WORKSPACE_ALIGN", "WORKSPACE_HEADER", "CELL_BASE",
                 "METADATA_WINDOW_START", "METADATA_WINDOW_END",
                 "HEADER_BOOTSTRAP", "HEADER_SLICE_BASE",
                 "STACK_LOW", "STACK_TOP", "CANARY_END"):
        m = re.search(rf"priv const {name}: u64 = (0x[0-9a-fA-F]+|[0-9]+)u64;", text)
        if not m:
            raise AssertionError(f"guest constant {name} missing")
        out[name] = int(m.group(1), 0)
    m = re.search(r"priv const CANARY_BYTE: u8 = (0x[0-9a-fA-F]+|[0-9]+)u8;", text)
    if not m:
        raise AssertionError("guest constant CANARY_BYTE missing")
    out["CANARY_BYTE"] = int(m.group(1), 0)
    return out


def parse_guest_controls(text: str):
    m = re.search(r"priv fn reserved_controls\(\)\s*->\s*\[vfs\.ReservedRange; 8\]\s*\{(.*?)\n\}",
                  text, re.S)
    assert m, "guest reserved_controls() block missing"
    pairs = re.findall(
        r"vfs\.ReservedRange \{ start: 0x([0-9a-fA-F]+)u64, end: 0x([0-9a-fA-F]+)u64 \}",
        m.group(1))
    return [(int(a, 16), int(b, 16)) for a, b in pairs]


def contained(span, outer):
    return outer[0] <= span[0] and span[1] <= outer[1]


def overlaps(a, b):
    return a[0] < b[1] and b[0] < a[1]


def validate_layout(layout: dict, actual: dict, guest_text: str,
                    guest_actual: dict | None = None):
    controls = [(int(c["start"], 16), int(c["end"], 16))
                for c in layout["reserved_controls"]]
    assert controls == actual["reserved_ranges"], \
        f"layout reserved_controls != actual v3 handoff ranges: {controls} vs {actual['reserved_ranges']}"
    guard_pages = [(int(g["start"], 16), int(g["end"], 16))
                   for g in layout["guard_pages"]]
    assert guard_pages == actual["guard_pages"], \
        f"layout guard_pages != actual v3 PT_STACK absent guards: {guard_pages}"
    st = layout["stack"]
    assert int(st["low"], 16) == actual["stack"]["low"]
    assert int(st["rsp0"], 16) == actual["stack"]["rsp0"]
    assert int(st["entry_rsp"], 16) == actual["stack"]["entry_rsp"]
    assert int(st["top_rsp"], 16) == actual["stack"]["rsp0"]
    assert st["rsp0_span_bytes"] == actual["stack"]["rsp0_span_bytes"] == 16368, \
        "stack rsp0 span drift"
    assert st["usable_entry_bytes"] == actual["stack"]["usable_entry_bytes"] == 16360, \
        "stack usable entry capacity drift"
    assert st["entry_to_rsp0_bytes"] == actual["stack"]["entry_to_rsp0_bytes"] == 8, \
        "stack entry/RSP0 coordinate delta drift"
    assert st["available_bytes"] == actual["stack"]["usable_entry_bytes"] == 16360, \
        "stack available_bytes must be payload usable entry capacity 16360"
    assert st["fixed_entry_root_overhead_bytes"] == 8, \
        "stack fixed entry root overhead drift"
    assert st["fixed_stack_top_extra_bytes"] == 8, \
        "stack fixed STACK_TOP extra overhead drift"
    assert [int(x, 16) for x in st["guard_below"]] == actual["stack"]["guard_below"]
    assert st["pages"] == 4
    ws = layout["workspace"]
    wbase, wend = int(ws["base"], 16), int(ws["end"], 16)
    wbytes = ws["bytes"]
    assert wend - wbase == wbytes == 0x7000, "workspace span drifted"
    assert ws["alignment"] == 16 and wbase % 16 == 0
    assert wbase == 0x2020000 and wend == 0x2027000, \
        "workspace not moved above actual QEMU multiboot metadata window"
    span = (wbase, wend)
    meta = tuple(actual["metadata_window"])
    assert meta == (0x2014000, 0x2015000), \
        f"actual QEMU multiboot metadata window drifted: {meta}"
    assert layout["metadata_window"]["start"] == hex(meta[0]) and \
        layout["metadata_window"]["end"] == hex(meta[1]), \
        "layout metadata_window does not match actual derived metadata tail page"
    assert layout["metadata_window"]["statically_reserved_by_v3"] is False and \
        layout["metadata_window"]["reserved_by_ledger"] is True, \
        "layout metadata_window reservation flags drifted"
    mwc = [(int(c["start"], 16), int(c["end"], 16))
           for c in layout.get("metadata_controls", [])]
    assert mwc == [meta], "layout metadata_controls != derived metadata tail page"
    ledger = layout.get("reservation_ledger", {})
    assert ledger.get("capacity") == 8 and ledger.get("workspace_reserved") is True \
        and ledger.get("collision_error") == "Overlap" \
        and ledger.get("rollback_error") == "RollbackMismatch" \
        and ledger.get("workspace_collision_error") == "OverlapsReserved", \
        "layout reservation_ledger contract drift"
    # Actual exclusions: reserved ranges, guards, metadata window, mapped-present.
    for r in actual["reserved_ranges"]:
        assert not overlaps(span, r), f"workspace overlaps actual v3 reserved range {r}"
    for g in actual["guard_pages"]:
        assert not overlaps(span, g), f"workspace overlaps actual v3 absent guard {g}"
    assert not overlaps(span, meta), \
        "workspace overlaps actual QEMU multiboot metadata window"
    assert actual["metadata_window_statically_reserved"] is False, \
        "metadata window unexpectedly statically reserved"
    assert any(contained(meta, p) for p in actual["metadata_window_mapped_present"]), \
        "metadata window not wholly inside present PT_STACK mapped window"
    assert any(contained(span, p) for p in actual["workspace_mapped_present"]), \
        "workspace not wholly inside present PT_STACK mapped window"
    if guest_actual is not None:
        guest_g = [tuple(r) for r in guest_actual["handoff_ranges"]]
        assert len(guest_g) >= 6 and guest_g[:6] == \
            [tuple(r) for r in actual["reserved_ranges"][:6]], \
            "guest ELF fixed handoff reserved ranges differ from actual v3 handoff"
        guest_payload = [tuple(r) for r in guest_actual.get("payload_ranges", [])]
        assert guest_payload and guest_g[6:] == guest_payload, \
            "guest ELF handoff payload ranges differ from guest image payload PT_LOADs"
        assert [tuple(g) for g in guest_actual["guard_pages"]] == \
            [tuple(g) for g in actual["guard_pages"]], \
            "guest ELF absent guards differ from actual v3 PT_STACK"
        assert guest_actual["handoff_bootstrap_pair"] == actual["handoff_bootstrap_pair"], \
            "guest ELF handoff bootstrap pair differs from actual v3 handoff"
        gmeta = tuple(guest_actual["metadata_tail"])
        assert gmeta == meta, \
            f"v3 and active guest metadata bounds differ; derive per image: {meta} vs {gmeta}"
        assert guest_actual["metadata_tail_page"] == list(meta), \
            "guest metadata tail page differs from derived v3 metadata page"
        assert guest_actual["workspace"] == [wbase, wend], \
            "guest source workspace differs from fixture"
        assert not overlaps(span, gmeta), \
            "workspace overlaps actual guest QEMU multiboot metadata tail"
        assert not overlaps(tuple(guest_actual["header"]), gmeta), \
            "guest header overlaps derived guest metadata tail"
        assert any(contained(span, p) for p in guest_actual["workspace_mapped_present"]), \
            "workspace not mapped present in actual guest image"
    hdr = ws["slice_header"]
    haddr, hbytes = int(hdr["addr"], 16), hdr["bytes"]
    cell_base = int(ws.get("cell_base", hdr.get("cell_base", "0")), 16)
    assert hbytes == 16 and haddr == wbase, "slice header must live at workspace base"
    assert cell_base == wbase + 0x100, "cell base must be workspace base + 0x100"
    assert contained((haddr, haddr + hbytes), span), "slice header outside workspace"
    assert contained((cell_base, cell_base + ws["conservative_vfs_upper_bound_bytes"]), span)
    assert haddr + hbytes <= cell_base, "slice header aliases Vfs cell data"
    assert not hdr.get("overlaps_vfs_cell_data", False)
    for r in actual["reserved_ranges"]:
        assert not overlaps((haddr, haddr + hbytes), r), \
            f"workspace slice header aliases reserved v3 range {r}"
    for g in actual["guard_pages"]:
        assert not overlaps((haddr, haddr + hbytes), g), \
            "workspace slice header aliases absent guard"
    assert not overlaps((haddr, haddr + hbytes), meta), \
        "workspace slice header aliases actual QEMU multiboot metadata window"
    gc = parse_guest_constants(guest_text)
    assert gc["WORKSPACE_BASE"] == wbase and gc["WORKSPACE_END"] == wend
    assert gc["WORKSPACE_BYTES"] == wbytes and gc["WORKSPACE_ALIGN"] == 16
    assert gc["WORKSPACE_HEADER"] == haddr and gc["CELL_BASE"] == cell_base
    assert gc["METADATA_WINDOW_START"] == meta[0] and gc["METADATA_WINDOW_END"] == meta[1], \
        "guest metadata window constants differ from derived metadata tail page"
    assert gc["HEADER_BOOTSTRAP"] == 0x2005098, "header bootstrap pair moved"
    assert gc["HEADER_SLICE_BASE"] == 0x2014000, "header slice base drifted"
    if guest_actual is not None:
        assert guest_actual["header_slice_base"] == gc["HEADER_SLICE_BASE"]
        assert guest_actual["handoff_bootstrap_pair"][0] == gc["HEADER_SLICE_BASE"]
    src_controls = parse_guest_controls(guest_text)
    assert len(src_controls) == 8 and src_controls[:6] == \
        actual["reserved_ranges"][:6], \
        "guest reserved_controls != actual v3 handoff ranges"
    assert geometry.payload_window_controls_valid(src_controls[6:]), \
        "guest reserved_controls payload ranges must cover full payload window [0x400000,0x600000)"
    assert "ReservationLedger.reserve(" in guest_text \
        and "ReservationLedger.rollback_to(" in guest_text \
        and "WorkspaceSpec.validate_with_ledger(" in guest_text, \
        "guest reservation ledger collision/rollback checks missing"
    assert "phase_reservations()?" in guest_text \
        and guest_text.find("phase_reservations()?") < \
        guest_text.find("write_slice_header(WORKSPACE_HEADER"), \
        "reservation validation not before first slice header write"
    assert ("dynamic multiboot metadata" in guest_text
            and "metadata window" in guest_text), \
        "guest metadata window documentation missing"
    assert "BITMAP_VADDR" not in guest_text and "HANDOFF_SLICE_HEADER" not in guest_text, \
        "guest still aliases reserved bitmap/handoff pages as slice header"
    assert "GuestCell" not in guest_text and "cells[0].vfs" not in guest_text, \
        "guest still uses nested GuestCell field projection (whole-Vfs copy hazard)"
    assert "phys_words_mut_at<vfs.Vfs>" in guest_text
    assert "let cells: [vfs.Vfs] = std.phys_words_mut_at<vfs.Vfs>(WORKSPACE_HEADER)" \
        in guest_text, "guest missing direct single-level [vfs.Vfs] slice declaration"
    assert "write_slice_header(WORKSPACE_HEADER, CELL_BASE, 1u64)" in guest_text, \
        "guest missing workspace-base header bootstrap call"
    lim = layout["disassembly_limits"]
    assert lim["max_reachable_frame_bytes"] <= 4096
    assert lim["max_reachable_stack_sum_bytes"] <= 8192
    assert lim["max_copy_loop_bytes"] <= 4096
    assert lim["whole_vfs_copy_min_bytes"] >= 17856
    assert lim.get("require_zero_decoded_syscalls") is True
    # Guest canary constants/measurement source coupling.
    canary_guest = geometry.parse_guest_source_constants(guest_text)
    can = layout.get("canary", {})
    for key in ("STACK_LOW", "STACK_TOP", "CANARY_END", "CANARY_BYTE"):
        assert key in canary_guest, f"guest canary constant {key} missing"
    c_low = canary_guest["STACK_LOW"]
    c_top = canary_guest["STACK_TOP"]
    c_end = canary_guest["CANARY_END"]
    c_byte = canary_guest["CANARY_BYTE"]
    c_len = c_end - c_low
    assert "priv const CANARY_LEN: u64 = CANARY_END - STACK_LOW;" in guest_text, \
        "guest CANARY_LEN must derive from CANARY_END - STACK_LOW"
    assert c_low == actual["stack"]["low"] == int(can["low"], 16), \
        "guest/layout canary stack low drift"
    assert c_top == actual["stack"]["rsp0"] == int(can["top"], 16), \
        "guest STACK_TOP/RSP0 drift"
    assert c_end == int(can["end"], 16) and c_byte == can["byte"] and \
        c_len == c_end - c_low == can["bytes"], \
        "guest/layout canary end/byte/length drift"
    assert c_low < c_end <= c_top, "guest canary bounds invalid"
    assert "return STACK_TOP - (STACK_LOW + i)" in guest_text, \
        "guest canary measurement formula drift"
    assert "let bucket: u64 = (used + 511u64) / 512u64" in guest_text, \
        "guest pass bucket encoding drift"
    assert "64u8 + bucket.to_u8()" in guest_text, \
        "guest pass status base drift"
    canary_min_used = c_top - (c_end - 1)
    canary_min_bucket = (canary_min_used + 511) // 512
    canary_min_status = 64 + canary_min_bucket
    assert canary_min_status == 68, \
        "canary-measurable minimum pass status must be 68"
    # Check every guest failure code (need codes + main return/catch) against
    # the accepted pass band; status 67 also aliases guard #PF 0x43.
    failures = geometry.parse_guest_failure_codes(guest_text)
    assert failures["need_codes"] == list(range(1, 68)), \
        "guest need codes must be unique contiguous 1..67"
    failure_codes = failures["all"]
    assert failure_codes and max(failure_codes) == 67, \
        "guest failure code maximum drift"
    fault_statuses = list(actual.get("fault_alias_statuses", []))
    assert fault_statuses, "actual safe-fault alias status set missing"
    rtb = layout["runtime_stack_bucket"]
    assert rtb.get("canary_min_status") == canary_min_status, \
        "runtime canary_min_status field drift"
    assert rtb.get("guest_failure_max_status") == max(failure_codes), \
        "runtime guest_failure_max_status field drift"
    assert rtb.get("guest_failure_codes") == failure_codes, \
        "runtime guest_failure_codes field drift"
    assert rtb.get("fault_alias_statuses") == fault_statuses, \
        "runtime fault_alias_statuses field drift"
    assert rtb.get("fault_alias_max_status") == max(fault_statuses), \
        "runtime fault_alias_max_status field drift"
    expected_min_status = max(canary_min_status, max(failure_codes) + 1,
                              max(fault_statuses) + 1)
    assert expected_min_status == 74, \
        "alias-free canary-measurable minimum pass status must be 74"
    assert rtb["min_status"] == expected_min_status, \
        "runtime stack min_status must be alias-free canary-measurable minimum (74)"
    assert rtb["min_status"] >= canary_min_status, \
        "runtime stack min_status below canary-measurable minimum"
    assert rtb["min_status"] > max(failure_codes), \
        "runtime pass band aliases guest failure codes"
    assert all(s < rtb["min_status"] for s in fault_statuses), \
        "runtime pass band aliases safe-fault handler statuses"
    assert rtb["min_status"] <= rtb["max_status"] <= 80
    assert rtb["max_used_bytes"] <= 8192
    assert rtb.get("coordinate") == "rsp0", "runtime stack bucket coordinate drift"
    acct = C.stack_accounting(7744, rtb["max_used_bytes"])
    assert rtb["headroom_min_bytes"] == acct["runtime_headroom_bytes"] == 8176, \
        "runtime headroom minimum drift (must reconcile 16360-8184 = 16368-8192 = 8176)"
    assert rtb["explicit_usable_minus_rsp0_bucket_upper_bytes"] == 8168, \
        "explicit 16360 - 8192 reconciliation field drift"
    assert rtb["entry_coordinate_bucket_upper_bytes"] == 8184, \
        "payload-entry coordinate bucket upper drift"
    assert rtb["basis_delta_bytes"] == 8, "runtime basis delta drift"
    return {"controls": controls, "guards": guard_pages, "workspace": [wbase, wend],
            "metadata_window": list(meta)}


def validate_disassembly(dis: dict, layout: dict, payload_sha: str):
    limits = layout["disassembly_limits"]
    assert dis.get("schema") == 2, "disassembly report schema must be 2"
    assert dis.get("pass") is True, "disassembly report not pass"
    assert dis["payload_sha256"] == payload_sha, "disassembly report payload hash mismatch"
    assert dis["limits"] == limits, "disassembly limits drift from fixture"
    assert dis["decoded_syscall_instructions"] == 0, "decoded syscall instruction count nonzero"
    assert isinstance(dis.get("raw_0f05_noninstruction_offsets"), list)
    assert dis["raw_0f05_noninstruction_offsets"] == [], \
        "raw non-instruction 0f05 bytes present despite strict emitter raw scan"
    assert dis["reachable_function_count"] > 0 and dis["function_count"] > 0
    frames = dis["frames"]
    reach_frames = dis["reachable_frames"]
    assert isinstance(frames, dict) and frames
    assert len(frames) == dis["function_count"], "frames map count != function_count"
    for k, v in frames.items():
        assert isinstance(v, int) and v >= 0, f"invalid frame {k}={v}"
    reachable = dis["reachable_functions"]
    assert len(reachable) == dis["reachable_function_count"] == len(reach_frames), \
        "reachable function count/list mismatch"
    assert set(reachable) == set(reach_frames), "reachable functions/frames mismatch"
    assert set(reachable) <= set(frames), "reachable function missing from frames"
    assert dis["main"] in reachable, "main not reachable"
    for k, v in reach_frames.items():
        assert reach_frames[k] == frames[k], f"reachable frame mismatch for {k}"
    assert dis["max_frame_bytes"] == max(frames.values()), "max_frame_bytes not max(frames)"
    assert dis["max_reachable_frame_bytes"] == max(reach_frames.values()), \
        "max_reachable_frame_bytes not max(reachable_frames)"
    fd = dis.get("frame_details")
    assert isinstance(fd, dict) and set(fd) == set(frames), "frame_details keys mismatch"
    for k, d in fd.items():
        assert d["frame_bytes"] + d["max_outgoing_stack_bytes"] == frames[k], \
            f"frame detail sum mismatch for {k}"
    assert dis["max_outgoing_stack_bytes"] == max(
        [fd[k]["max_outgoing_stack_bytes"] for k in reach_frames] or [0])
    path = dis["reachable_stack_path"]
    pf = dis["reachable_stack_path_frames"]
    assert path and len(path) == len(pf), "stack path length mismatch"
    assert all(p in reachable for p in path), "stack path uses unreachable function"
    assert pf == [frames[p] for p in path], "stack path frames mismatch"
    assert dis["estimated_call_overhead_bytes"] == 16 * (len(path) - 1)
    assert dis["reachable_stack_sum_upper_bound_bytes"] == \
        sum(pf) + dis["estimated_call_overhead_bytes"], "stack upper bound arithmetic mismatch"
    assert dis["cyclic_call_edges_skipped"] is False, "cyclic call edges skipped"
    assert dis.get("string_copy_hazards", []) == [], "string copy hazards present"
    assert dis.get("unresolved_indirect_calls", []) == [], "unresolved indirect calls present"
    loops = dis.get("copy_loops", [])
    assert isinstance(loops, list)
    for c in loops:
        assert isinstance(c.get("bytes"), int) and c["bytes"] >= 0
        assert c.get("function") in frames
        assert isinstance(c.get("reachable"), bool)
    max_reach_copy = max([c["bytes"] for c in loops if c["reachable"]] or [0])
    max_all_copy = max([c["bytes"] for c in loops] or [0])
    assert dis["max_reachable_copy_loop_bytes"] == max_reach_copy
    assert dis["max_all_copy_loop_bytes"] == max_all_copy
    assert dis["max_reachable_frame_bytes"] <= limits["max_reachable_frame_bytes"], \
        f"reachable frame {dis['max_reachable_frame_bytes']} B exceeds limit {limits['max_reachable_frame_bytes']} B"
    assert dis["reachable_stack_sum_upper_bound_bytes"] <= limits["max_reachable_stack_sum_bytes"], \
        "reachable stack upper bound exceeds limit"
    assert dis["max_reachable_copy_loop_bytes"] <= limits["max_copy_loop_bytes"], \
        f"reachable copy loop {dis['max_reachable_copy_loop_bytes']} B exceeds limit {limits['max_copy_loop_bytes']} B"
    whole_scale_reachable = [
        c for c in loops
        if c.get("reachable") and c["bytes"] >= limits["whole_vfs_copy_min_bytes"]]
    assert not whole_scale_reachable, \
        f"reachable whole-Vfs-scale copy loop(s): {whole_scale_reachable}"
    return {
        "function_count": dis["function_count"],
        "reachable_function_count": dis["reachable_function_count"],
        "max_frame_bytes": dis["max_frame_bytes"],
        "max_reachable_frame_bytes": dis["max_reachable_frame_bytes"],
        "max_outgoing_stack_bytes": dis["max_outgoing_stack_bytes"],
        "reachable_stack_sum_upper_bound_bytes": dis["reachable_stack_sum_upper_bound_bytes"],
        "max_reachable_copy_loop_bytes": dis["max_reachable_copy_loop_bytes"],
        "decoded_syscall_instructions": 0,
        "raw_0f05_noninstruction_offsets": dis["raw_0f05_noninstruction_offsets"],
        "cyclic_call_edges_skipped": dis["cyclic_call_edges_skipped"],
        "trap_stub_calls": dis.get("trap_stub_calls", []),
    }


def validate_inspection(inspection: dict, layout: dict, actual: dict,
                       payload_sha: str, image_sha: str, dis_sha: str,
                       expected: dict | None = None,
                       guest_actual: dict | None = None) -> dict:
    if expected is not None:
        assert inspection == expected, \
            "pre-QEMU inspection differs from independent recomputation"
    assert inspection.get("schema") == 1, "inspection schema drift"
    assert inspection.get("pass") is True, "pre-QEMU inspection did not pass"
    assert inspection.get("payload_sha256") == payload_sha, "inspection payload hash mismatch"
    assert inspection.get("image_sha256") == image_sha, "inspection image hash mismatch"
    assert inspection.get("disassembly_sha256") == dis_sha, "inspection disassembly hash mismatch"
    assert inspection.get("decoded_syscall_instructions") == 0, "inspection decoded syscall nonzero"
    limits = layout["disassembly_limits"]
    copies = inspection.get("generated_copies", {})
    loops = copies.get("reachable_copy_loops", [])
    assert isinstance(loops, list), "inspection copy loop list missing"
    for c in loops:
        assert c.get("bytes", 0) <= limits["max_copy_loop_bytes"], "inspection copy loop over limit"
        assert c.get("bytes", 0) < limits["whole_vfs_copy_min_bytes"], \
            "inspection reachable whole-Vfs-scale copy loop"
    assert copies.get("max_reachable_copy_loop_bytes", -1) <= limits["max_copy_loop_bytes"], \
        "inspection max copy loop over limit"
    assert copies.get("whole_vfs_scale_reachable") == [], \
        "inspection reachable whole-Vfs copy present"
    sh = inspection.get("slice_and_header", {})
    assert sh.get("workspace_header") == "0x2020000", "inspection workspace header drift"
    assert sh.get("cell_base") == "0x2020100", "inspection cell base drift"
    assert sh.get("direct_bitmap_writes") == 0, "inspection direct bitmap writes nonzero"
    assert sh.get("source_write_slice_header_literal") is True, \
        "inspection missing literal workspace slice header write"
    wr = inspection.get("workspace_reservations", {})
    assert wr.get("workspace") == ["0x2020000", "0x2027000"], "inspection workspace range drift"
    assert wr.get("header") == ["0x2020000", "0x2020010"], "inspection header range drift"
    assert wr.get("metadata_window") == [hex(x) for x in actual["metadata_window"]], \
        "inspection metadata window drift"
    assert wr.get("metadata_tail_page") == [hex(x) for x in actual["metadata_window"]], \
        "inspection metadata tail page drift"
    assert wr.get("workspace_overlaps_reserved") is False, \
        "inspection workspace overlaps v3 reserved range"
    assert wr.get("workspace_overlaps_guards") is False, \
        "inspection workspace overlaps v3 absent guard"
    assert wr.get("workspace_overlaps_metadata_window") is False, \
        "inspection workspace overlaps actual QEMU multiboot metadata window"
    assert wr.get("metadata_window_statically_reserved") is False, \
        "inspection metadata window unexpectedly statically reserved"
    assert wr.get("guest_controls_equal_actual") is True, \
        "inspection guest reserved controls differ from actual v3 ranges"
    assert wr.get("v3_reserved_ranges") == [[hex(a), hex(b)] for a, b in actual["reserved_ranges"]], \
        "inspection v3 reserved ranges differ from actual handoff table"
    assert wr.get("guest_reserved_ranges") == [[hex(a), hex(b)] for a, b in actual["reserved_ranges"]] \
        if guest_actual is None else \
        wr.get("guest_reserved_ranges") == [[hex(a), hex(b)] for a, b in guest_actual["handoff_ranges"]], \
        "inspection guest reserved ranges differ from actual guest handoff table"
    if guest_actual is not None:
        assert [tuple(r) for r in guest_actual["handoff_ranges"]][:6] == \
            [tuple(r) for r in actual["reserved_ranges"]][:6], \
            "inspection guest fixed reserved ranges differ from actual v3 handoff"
        assert [tuple(r) for r in guest_actual["handoff_ranges"]][6:] == \
            [tuple(r) for r in guest_actual.get("payload_ranges", [])], \
            "inspection guest handoff payload ranges differ from guest payload PT_LOADs"
    assert wr.get("v3_absent_ground_guards") == [[hex(a), hex(b)] for a, b in actual["guard_pages"]], \
        "inspection v3 absent guards differ from actual PT_STACK"
    if guest_actual is not None:
        assert wr.get("guest_absent_ground_guards") == \
            [[hex(a), hex(b)] for a, b in guest_actual["guard_pages"]], \
            "inspection guest absent guards differ from actual guest PT_STACK"
    stack = inspection.get("stack", {})
    assert stack.get("reachable_stack_sum_upper_bound_bytes", -1) <= \
        limits["max_reachable_stack_sum_bytes"], "inspection stack upper bound over limit"
    assert stack.get("max_reachable_frame_bytes", -1) <= \
        limits["max_reachable_frame_bytes"], "inspection reachable frame over limit"
    upper = stack.get("reachable_stack_sum_upper_bound_bytes", -1)
    assert isinstance(upper, int) and upper >= 0
    acct = C.stack_accounting(upper, layout["runtime_stack_bucket"]["max_used_bytes"])
    assert stack.get("v3_stack_usable_entry_bytes") == actual["stack"]["usable_entry_bytes"], \
        "inspection payload-entry usable stack drift"
    assert stack.get("v3_stack_rsp0_span_bytes") == actual["stack"]["rsp0_span_bytes"], \
        "inspection RSP0 span drift"
    assert stack.get("v3_stack_available_bytes") == actual["stack"]["usable_entry_bytes"], \
        "inspection v3 stack availability drift"
    assert stack.get("static_headroom_bytes") == acct["static_headroom_entry_bytes"], \
        "inspection static headroom differs from actual candidate stack accounting"
    assert stack["static_entry_footprint_bytes"] == acct["static_entry_footprint_bytes"], \
        "inspection entry footprint drift"
    assert stack["static_stack_top_footprint_bytes"] == acct["static_stack_top_footprint_bytes"], \
        "inspection STACK_TOP footprint drift"
    assert stack["runtime_budget_bucket_upper_rsp0_bytes"] == \
        layout["runtime_stack_bucket"]["max_used_bytes"]
    assert stack["runtime_budget_bucket_upper_entry_bytes"] == \
        acct["runtime_bucket_upper_entry_bytes"]
    assert stack["explicit_usable_minus_rsp0_bucket_bytes"] == \
        acct["explicit_usable_minus_rsp0_bucket_bytes"]
    assert stack["runtime_budget_headroom_bytes"] == acct["runtime_headroom_bytes"]
    assert stack["conservative_headroom_bytes"] == acct["conservative_headroom_bytes"], \
        "inspection conservative headroom mismatch"
    assert stack["static_headroom_bytes"] > 0, "inspection static headroom nonpositive"
    assert acct["static_stack_top_footprint_bytes"] <= acct["rsp0_span_bytes"], \
        "inspection static footprint exceeds RSP0 span"
    assert stack["conservative_headroom_bytes"] >= \
        layout["runtime_stack_bucket"]["headroom_min_bytes"], \
        "inspection conservative headroom below layout minimum"
    return {
        "max_reachable_copy_loop_bytes": copies.get("max_reachable_copy_loop_bytes"),
        "direct_bitmap_writes": sh.get("direct_bitmap_writes"),
        "workspace_overlaps_reserved": wr.get("workspace_overlaps_reserved"),
        "workspace_overlaps_guards": wr.get("workspace_overlaps_guards"),
        "workspace_overlaps_metadata_window": wr.get("workspace_overlaps_metadata_window"),
        "metadata_window": wr.get("metadata_window"),
        "guest_controls_equal_actual": wr.get("guest_controls_equal_actual"),
        "stack_upper": stack.get("reachable_stack_sum_upper_bound_bytes"),
        "static_headroom": stack.get("static_headroom_bytes"),
    }


def validate_wx_log(text: str) -> None:
    assert text.strip() == WX_SUCCESS_LINE, \
        f"W^X static log not PASS: {text.strip()[:200]!r}"
    assert "fail" not in text.lower() and text.count("emitted_wx_static_ok") == 1, \
        "W^X static log suspect"


def validate_host_test_log(text: str) -> None:
    assert text.strip() == HOST_TEST_SUCCESS_LINE, \
        f"host VM test log did not match exact success counters: {text.strip()[:200]}"


def validate_disassembly_recomputed(dis: dict, recomputed: dict) -> None:
    assert dis == recomputed, \
        "disassembly report differs from independent ELF recomputation"


def parse_stage_markers(stage_log_text: str, *, pre_final: bool = False) -> dict:
    markers = {}
    for raw in stage_log_text.splitlines():
        line = raw.strip()
        if not line:
            continue
        assert "=" in line, f"malformed stage line {line!r}"
        k, v = line.split("=", 1)
        assert k not in markers, f"duplicate stage marker {k}"
        markers[k] = v
    expected = PRE_FINAL_STAGES if pre_final else FINAL_STAGES
    assert list(markers) == expected, f"stage order/set drift: {list(markers)}"
    for stage in expected:
        assert markers[stage] == "PASS", f"stage {stage} missing PASS marker"
    return markers


def validate_stage_markers(stage_log_text: str,
                           required_stages: list[str] | None = None) -> dict:
    """Validate exact ordered PASS stage markers (inspect_generated required)."""
    stages = list(required_stages or REQUIRED_STAGES)
    markers = {}
    for raw in stage_log_text.splitlines():
        line = raw.strip()
        if not line:
            continue
        assert "=" in line, f"malformed stage line {line!r}"
        k, v = line.split("=", 1)
        assert k not in markers, f"duplicate stage marker {k}"
        markers[k] = v
    emitted = [k for k in markers if k != "check_evidence"]
    assert emitted == stages[:-1], \
        f"stage order/set drift: {emitted}"
    for stage in stages:
        if stage == "check_evidence":
            continue
        assert markers.get(stage) == "PASS", f"stage {stage} missing PASS marker"
    assert markers.get("check_evidence", "PASS") == "PASS"
    return markers


def verify_live_input_pins(root: Path, overlay: Path, prov: dict) -> dict:
    """Bind overlay pins, provenance inputs, and all live pinned inputs."""
    inputs_path = overlay / "provenance" / "inputs.sha256"
    pins_path = overlay / "pins.json"
    for p in (inputs_path, pins_path):
        assert p.is_file() and not p.is_symlink(), \
            f"overlay pin provenance missing/symlink: {p.name}"
    inputs_text = inputs_path.read_text(encoding="utf-8")
    assert prov.get("inputs_sha256_text") == inputs_text, \
        "PROVENANCE inputs_sha256_text differs from provenance/inputs.sha256"
    inputs_manifest = parse_sha_lines(inputs_path)
    assert inputs_manifest == C.INPUT_PINS, \
        "provenance/inputs.sha256 differs from pinned overlay input set"
    pins = json.loads(pins_path.read_text(encoding="utf-8"))
    assert pins.get("schema") == 1 and pins.get("overlay") == OVERLAY_REL, \
        "pins.json schema/overlay drift"
    assert set(pins.get("files", {})) == set(C.INPUT_PINS) and all(
        pins["files"][rel].get("sha256") == digest
        for rel, digest in C.INPUT_PINS.items()), "pins.json files drift"
    assert pins.get("v3_pins") == C.PRESERVED_V3 and \
        pins.get("v2_pins") == C.PRESERVED_V2 and \
        pins.get("owner_pins") == C.SUPPORT_PINS, "pins.json pin group drift"
    assert prov.get("preserved_v3") == C.PRESERVED_V3 and \
        prov.get("preserved_v2") == C.PRESERVED_V2 and \
        prov.get("upstream_owner_pins") == C.SUPPORT_PINS, \
        "PROVENANCE pin groups drift"
    live_hashes = {}
    for rel, digest in sorted(inputs_manifest.items()):
        p = root / rel
        assert p.is_file() and not p.is_symlink(), \
            f"pinned live input missing/symlink: {rel}"
        actual = sha(p)
        assert actual == digest, f"pinned live input drift: {rel}"
        live_hashes[rel] = actual
    return live_hashes


def heavy_gate_pin_record(root: Path) -> dict:
    """Return the observed live heavy-gate identity, fail closed on drift."""
    gate_rel = "coordination/scripts/heavy_job.py"
    p = root / gate_rel
    assert p.is_file() and not p.is_symlink(), \
        f"pinned live input missing/symlink: {gate_rel}"
    actual = sha(p)
    pinned = C.SUPPORT_PINS[gate_rel]
    assert actual == pinned, f"pinned live input drift: {gate_rel}"
    return {
        "path": gate_rel,
        "sha256": actual,
        "pinned_sha256": pinned,
        "matches_pinned_input": True,
    }


def verify_overlay_provenance(root: Path, overlay: Path) -> dict:
    prov_path = overlay / "PROVENANCE.json"
    manifest_path = overlay / "provenance" / "overlay-files.sha256"
    assert prov_path.is_file() and not prov_path.is_symlink(), \
        "overlay PROVENANCE.json missing/symlink"
    assert manifest_path.is_file() and not manifest_path.is_symlink(), \
        "overlay provenance manifest missing/symlink"
    prov = json.loads(prov_path.read_text(encoding="utf-8"))
    manifest = parse_sha_lines(manifest_path)
    assert prov.get("schema") == 1 and prov.get("overlay_root") == OVERLAY_REL, \
        "overlay provenance schema/location drift"
    assert prov.get("overlay_files") == manifest, \
        "overlay file hashes differ between PROVENANCE.json and manifest"
    expected_files = set(C.overlay_source_files(overlay))
    assert set(manifest) == expected_files, \
        "overlay provenance file set drift"
    for rel, digest in manifest.items():
        p = overlay / rel
        assert p.is_file() and not p.is_symlink(), f"overlay provenance file missing/symlink: {rel}"
        assert sha(p) == digest, f"overlay provenance hash drift: {rel}"
    for rel, want in C.FROZEN_SOURCE_ANCHORS.items():
        p = overlay / rel
        assert p.is_file() and not p.is_symlink(), f"frozen source anchor missing: {rel}"
        assert sha(p) == want, f"frozen source anchor drift: {rel}"
    verify_live_input_pins(root, overlay, prov)
    return manifest


def parse_qemu_status(text: str):
    qver = None
    qstatus = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        assert len(parts) == 2, f"malformed qemu status line {line!r}"
        key, value = parts[0], parts[1].strip()
        if key == "qemu_version":
            assert qver is None, "duplicate qemu_version line"
            qver = value
        else:
            assert key not in qstatus, f"duplicate qemu status key {key}"
            qstatus[key] = value
    assert qver is not None and re.fullmatch(
        r"QEMU emulator version 10\.2\.1(?:\s.*|\(.*)?", qver), \
        f"unexpected QEMU version line: {qver!r}"
    assert set(qstatus) == {"guest64a", "guest64b", "guest96", "guest128"}, \
        f"unexpected guest status keys: {sorted(qstatus)}"
    exits = [qstatus[k] for k in ("guest64a", "guest64b", "guest96", "guest128")]
    assert len(set(exits)) == 1, f"guest runs differ: {exits}"
    assert not exits[0].startswith(("signal:", "timeout")), \
        f"non-exit guest status {exits[0]}"
    m = re.fullmatch(r"exit:(0|[1-9][0-9]*)", exits[0])
    assert m, f"non-exit guest status {exits}"
    qexit = int(m.group(1))
    if qexit == 135:
        raise AssertionError(
            "ambiguous guest status 67 (raw exit:135): raw isa-debug-exit 135 encodes "
            "status 67, which aliases handled absent-stack-guard #PF (0x43), guest "
            "failure need code 67, and a bucket-3 pass; cannot accept as clean pass")
    assert qexit % 2 == 1, f"isa-debug-exit status must be odd: {qexit}"
    status = (qexit - 1) // 2
    return qver, qstatus, status


def validate_qemu_stack(status: int, layout: dict, actual: dict, dis: dict) -> dict:
    bucket_limits = layout["runtime_stack_bucket"]
    min_status = bucket_limits["min_status"]
    max_status = bucket_limits["max_status"]
    if not (min_status <= status <= max_status):
        aliases = []
        if status <= bucket_limits.get("guest_failure_max_status", -1):
            aliases.append("guest failure code/return")
        if status in bucket_limits.get("fault_alias_statuses", []):
            aliases.append("safe-fault handler status")
        elif status <= bucket_limits.get("fault_alias_max_status", -1):
            aliases.append("within safe-fault handler alias ceiling")
        if status < bucket_limits.get("canary_min_status", min_status):
            aliases.append("below canary-measurable minimum")
        detail = ("; aliases " + ", ".join(aliases)) if aliases else ""
        raise AssertionError(
            f"guest status {status} cannot be accepted: outside alias-free "
            f"canary-measurable pass range {min_status}..{max_status}{detail}")
    bucket = status - 64
    measured_hi = bucket * 512
    assert measured_hi <= bucket_limits["max_used_bytes"], \
        f"measured stack bucket {bucket} exceeds limit"
    assert measured_hi >= dis["max_reachable_frame_bytes"], \
        f"canary bucket upper {measured_hi} below max static frame {dis['max_reachable_frame_bytes']}"
    acct = C.stack_accounting(dis["reachable_stack_sum_upper_bound_bytes"], measured_hi)
    lo = (bucket - 1) * 512 + 1
    # The static stack bound is a conservative upper bound; runtime canary
    # buckets may measure a smaller used stack (lower status / higher headroom).
    # Require the static plan to fit the stack and enough runtime headroom,
    # not that the measured bucket contains the static footprint.
    assert acct["static_headroom_entry_bytes"] > 0, \
        "static stack upper bound exhausts stack"
    assert acct["static_stack_top_footprint_bytes"] <= acct["rsp0_span_bytes"], \
        "corrected static footprint exceeds RSP0 span"
    assert acct["runtime_headroom_bytes"] > 0, "runtime stack headroom nonpositive"
    assert acct["runtime_headroom_bytes"] == acct["runtime_headroom_rsp0_bytes"], \
        "runtime stack headroom coordinate mismatch"
    assert acct["runtime_headroom_bytes"] == 16368 - measured_hi, \
        "runtime stack headroom arithmetic mismatch"
    assert acct["runtime_headroom_bytes"] >= bucket_limits["headroom_min_bytes"], \
        "runtime stack headroom below layout minimum"
    assert acct["conservative_headroom_bytes"] >= bucket_limits["headroom_min_bytes"], \
        "conservative stack headroom below layout minimum"
    assert acct["explicit_usable_minus_rsp0_bucket_bytes"] == 16360 - measured_hi, \
        "explicit 16360 - rsp0 bucket arithmetic mismatch"
    assert (acct["explicit_usable_minus_rsp0_bucket_bytes"]
            + acct["entry_to_rsp0_bytes"] == acct["runtime_headroom_bytes"]), \
        "16360 - 8192 reconciliation with entry/RSP0 coordinate delta failed"
    return {
        "bucket": bucket,
        "measured_hi": measured_hi,
        "measured_bounds": [lo, measured_hi],
        **acct,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--bundle", default=None)
    parser.add_argument("--logs", default=None)
    parser.add_argument("--artifacts", default=None)
    parser.add_argument("--out", default=None)
    parser.add_argument("--pre-final", action="store_true",
                        help="first runner phase before echo check_evidence=PASS")
    args = parser.parse_args()

    overlay = Path(__file__).resolve().parent.parent
    root = locate_root(overlay)
    assert root != Path("/"), "checkout root not found"
    assert overlay == root / OVERLAY_REL, "unexpected overlay script location"
    scratch = (root / SCRATCH_REL).resolve()
    bundle = Path(args.bundle).resolve() if args.bundle else overlay
    log = Path(args.logs).resolve() if args.logs else bundle / "evidence" / "logs"
    art = Path(args.artifacts).resolve() if args.artifacts else bundle / "artifacts"
    out_path = Path(args.out).resolve() if args.out else bundle / "evidence" / "results.json"
    assert bundle.is_dir(), "bundle directory missing"
    assert log.is_dir(), "logs directory missing"
    assert art.is_dir(), "artifacts directory missing"
    assert scratch in out_path.parents, "results output must stay under checkout lane scratch"
    assert not out_path.is_symlink(), "results output is a symlink"
    fix = bundle / "fixtures"
    result = {}

    # Immutable overlay provenance/source anchors plus live pinned inputs
    # (independent of mutable logs); record the actual result gate identity.
    provenance_files = verify_overlay_provenance(root, overlay)
    result["heavy_gate_pin"] = heavy_gate_pin_record(root)
    result["pinned_live_inputs_verified"] = len(C.INPUT_PINS)

    # Path-safe input hashes keyed to canonical overlay/owner relative paths.
    inputs = {}
    for line in (log / "input-sha256.txt").read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        d, key = line.split(None, 1)
        key = key.strip()
        assert key not in inputs, f"duplicate input key {key}"
        assert re.fullmatch(r"[0-9a-f]{64}", d), f"malformed input hash {key}"
        inputs[key] = d
    expected_keys = set(OWNER_STAGED_INPUTS) | {
        f"{OVERLAY_REL}/{rel}" for rel in OVERLAY_STAGED_INPUTS}
    assert set(inputs) == expected_keys, \
        f"input key set drift: extra={sorted(set(inputs) - expected_keys)} missing={sorted(expected_keys - set(inputs))}"
    for rel in OWNER_STAGED_INPUTS:
        assert inputs[rel] == sha(root / rel), f"owner pin/input drift: {rel}"
    for rel in OVERLAY_STAGED_INPUTS:
        key = f"{OVERLAY_REL}/{rel}"
        root_overlay = root / OVERLAY_REL / rel
        staged = bundle / rel
        assert root_overlay.is_file() and not root_overlay.is_symlink(), f"overlay input missing: {rel}"
        assert staged.is_file() and not staged.is_symlink(), f"staged copy missing: {rel}"
        digest = inputs[key]
        assert digest == provenance_files.get(rel), \
            f"input hash differs from pinned overlay provenance: {rel}"
        assert digest == sha(root_overlay), f"overlay input drift: {rel}"
        assert digest == sha(staged), f"staged source parity mismatch: {rel}"
    for rel, want in C.FROZEN_SOURCE_ANCHORS.items():
        assert inputs[f"{OVERLAY_REL}/{rel}"] == want, \
            f"staged frozen source anchor drift: {rel}"
    result["input_hashes"] = {k: inputs[k] for k in sorted(inputs)}

    # Staged published-owner copies and host mirrors must be byte-identical.
    assert sha(bundle / "source" / "host" / "vfs_tests.blood") == \
        inputs["components/vfs/vfs_tests.blood"], "staged host vfs_tests != published owner"
    assert sha(bundle / "source" / "host" / "package.blood") == \
        inputs["components/vfs/package.blood"], "staged host package != published owner"
    assert sha(bundle / "source" / "host" / "blood-lint.json") == \
        inputs["components/vfs/blood-lint.json"], "staged host lint != published owner"
    assert sha(bundle / "source" / "host" / "demo.blood") == \
        inputs["components/vfs/demo.blood"], "staged host demo != published owner"
    assert sha(bundle / "emit" / "main.blood") == \
        inputs["toolchain/boot_emit/main.blood"], "staged emitter main != tracked owner"
    assert sha(bundle / "emit" / "package.blood") == \
        inputs["toolchain/boot_emit/package.blood"], "staged emitter package != tracked owner"
    for rel in ("source/host/vfs_tests.blood", "source/host/package.blood",
                "source/host/blood-lint.json"):
        owner_rel = "components/vfs/" + rel.rsplit("/", 1)[1]
        assert sha(root / OVERLAY_REL / rel) == inputs[owner_rel], \
            f"overlay host mirror != published owner: {rel}"
    result["staged_source_parity"] = True

    # Pins: published VFS pin + v3/toolchain pins.
    pin_line = (bundle / "source" / "published-vfs.sha256").read_text(encoding="utf-8").strip()
    pin_digest, pin_rel = pin_line.split(None, 1)
    assert pin_rel == "components/vfs/vfs.blood", "published pin path unexpected"
    assert pin_digest == inputs["components/vfs/vfs.blood"], \
        "published VFS pin does not match owner input hash"
    v3_pins = parse_sha_lines(bundle / "source" / "v3-pins.sha256")
    validate_required_pins(v3_pins, REQUIRED_V3_PIN_RELS,
                           lambda rel: sha(root / rel))
    assert len(v3_pins) == 10, f"unexpected v3/input pin count {len(v3_pins)}"
    result["published_vfs_pin"] = pin_digest
    result["v3_pin_count"] = len(v3_pins)

    # Stage markers: exact order, no duplicates/default PASS blind spot.
    stage_log = (log / "stage-status.log").read_text(encoding="utf-8")
    markers = parse_stage_markers(stage_log, pre_final=args.pre_final)
    result["stages"] = markers

    # Cheapest-first stage logs: exact expected contents/counts.
    pin_log = (log / "pin-check.log").read_text(encoding="utf-8")
    pin_lines = [x.strip() for x in pin_log.splitlines() if x.strip()]
    assert len(pin_lines) == 11 and all(x.endswith(": OK") for x in pin_lines), \
        "pin-check log incomplete/non-OK"
    pin_paths = [x[:-4] for x in pin_lines]
    assert len(set(pin_paths)) == 11, "duplicate pin-check path"
    expected_pin_paths = {pin_rel} | set(v3_pins)
    assert set(pin_paths) == expected_pin_paths, \
        f"pin-check path set drift: {sorted(set(pin_paths) ^ expected_pin_paths)}"
    assert (log / "host-check.log").read_text(encoding="utf-8").strip() == "ok: check", \
        "host check log drift"
    assert (log / "host-lint.log").read_text(encoding="utf-8").strip() == \
        "ok: 0 lint findings", "host lint log drift"
    validate_host_test_log((log / "host-test-vm.log").read_text(encoding="utf-8"))
    result["host_vm_tests"] = {"passed": 10, "failed": 0}
    assert (log / "guest-check.log").read_text(encoding="utf-8").strip() == "ok: check", \
        "guest check log drift"
    assert (log / "check-emit.log").read_text(encoding="utf-8").strip() == "ok: check", \
        "emitter check log drift"
    assert re.fullmatch(
        r"ok: built guest\.vfs\.main -> .*/artifacts/guest-vfs-payload\.elf",
        (log / "build-guest.log").read_text(encoding="utf-8").strip()), \
        "guest build log unexpected"
    assert re.fullmatch(
        r"ok: built boot\.emit\.main -> .*/artifacts/boot-emit",
        (log / "build-emit.log").read_text(encoding="utf-8").strip()), \
        "emitter build log unexpected"
    assert (log / "emit-image.log").read_text(encoding="utf-8") == "", \
        "emit-image log not empty"

    # Strict tracked emitter raw-scan invariant: no local relaxation; build source
    # must be byte-identical to tracked/staged owner files.
    assert not (log / "emitter-relaxation.patch").exists(), \
        "local emitter relaxation patch unexpectedly present"
    expected_emit_source = (
        f"{inputs['toolchain/boot_emit/main.blood']}  main.blood\n"
        f"{inputs['toolchain/boot_emit/package.blood']}  package.blood\n")
    assert (log / "emitter-source-sha256.txt").read_text(encoding="utf-8") == \
        expected_emit_source, "emitter build source hashes differ from tracked owner"
    assert sha(root / "toolchain/boot_emit/main.blood") == \
        inputs["toolchain/boot_emit/main.blood"], "tracked emitter changed during run"
    result["emitter_strict_raw_scan"] = {
        "raw_scan_enabled": True,
        "local_relaxation_absent": True,
        "tracked_emitter_unchanged": True,
        "build_source_byte_identical": True,
        "verified_by": ["emitter_source_sha256", "decoded_instruction_syscall_check",
                        "raw_0f05_zero", "inspection_before_qemu"],
    }

    # Fixtures and actual v3 reserved/guard/workspace exclusions.
    layout = json.loads((fix / "layout.json").read_text(encoding="utf-8"))
    actual = derive_actual_v3(root)
    guest_text = (bundle / "source" / "guest" / "main.blood").read_text(encoding="utf-8")
    guest_actual = derive_actual_guest(
        root, art / "guest-vfs-image.elf", guest_text)
    actual_checked = validate_layout(layout, actual, guest_text, guest_actual)
    wc_manifest = parse_sha_lines(fix / "MANIFEST.sha256")
    assert set(wc_manifest) == {"workspace-cases.json", "layout.json", "failure-paths.json"}, \
        "fixture manifest key set drift"
    for name, digest in wc_manifest.items():
        assert digest == sha(fix / name), f"fixture manifest drift {name}"
    result["actual_v3"] = {
        "reserved_ranges": actual["reserved_ranges"],
        "guard_pages": actual["guard_pages"],
        "layout_matches_actual": True,
        "workspace": actual_checked["workspace"],
        "workspace_header": [0x2020000, 0x2020010],
        "workspace_guards_excluded": True,
        "qemu_multiboot_metadata_start": actual["qemu_multiboot_metadata_start"],
        "metadata_window": actual_checked["metadata_window"],
        "metadata_window_excluded": True,
        "reservation_ledger": {
            "capacity": 8,
            "collision_error": "Overlap",
            "rollback_error": "RollbackMismatch",
            "workspace_collision_error": "OverlapsReserved",
        },
    }
    result["actual_guest"] = {
        "image_sha256": guest_actual["image_sha256"],
        "elf_low": guest_actual["elf_low"],
        "elf_high": guest_actual["elf_high"],
        "qemu_kernel_filename_len": guest_actual["qemu_kernel_filename_len"],
        "qemu_multiboot_metadata_start": guest_actual["qemu_multiboot_metadata_start"],
        "metadata_tail": guest_actual["metadata_tail"],
        "metadata_tail_page": guest_actual["metadata_tail_page"],
        "workspace": guest_actual["workspace"],
        "header": guest_actual["header"],
        "handoff_bootstrap_pair": guest_actual["handoff_bootstrap_pair"],
        "geometry_ok": True,
    }

    # Artifacts and hashes.
    artifact_hashes = parse_sha_lines(log / "artifact-sha256.txt")
    assert set(artifact_hashes) == {
        "guest-vfs-payload.elf", "guest-vfs-image.elf", "boot-emit", "disassembly.json"}, \
        f"artifact hash key set drift: {sorted(artifact_hashes)}"
    for name, digest in artifact_hashes.items():
        ap = art / name
        assert ap.is_file() and not ap.is_symlink(), f"missing artifact {name}"
        assert digest == sha(ap), f"artifact hash drift {name}"
    result["artifact_hashes"] = artifact_hashes
    result["image_check"] = check_image(
        art / "guest-vfs-image.elf", art / "guest-vfs-payload.elf")

    # Static W^X check: exact success line, never merely token count.
    validate_wx_log((log / "wx-check.log").read_text(encoding="utf-8"))
    result["v3_emitted_wx_static_check"] = True

    # Decoded disassembly report independently recomputed from the payload ELF.
    dis_path = art / "disassembly.json"
    assert dis_path.is_file() and not dis_path.is_symlink(), "missing artifact disassembly.json"
    dis = json.loads(dis_path.read_text(encoding="utf-8"))
    dis_mod = load_module("vfs_check_disassembly", "check_disassembly.py")
    recomputed_dis = dis_mod.analyze(
        art / "guest-vfs-payload.elf", layout["disassembly_limits"])
    validate_disassembly_recomputed(dis, recomputed_dis)
    tramp_rsp0, tramp_target = parse_boot_trampoline(art / "guest-vfs-image.elf")
    result["boot_trampoline"] = validate_boot_trampoline(
        tramp_rsp0, tramp_target, layout, dis)
    result["disassembly"] = validate_disassembly(
        dis, layout, sha(art / "guest-vfs-payload.elf"))
    expected_dislog = (
        f"check_disassembly: PASS functions={dis['function_count']} "
        f"reachable={dis['reachable_function_count']} "
        f"max_reach_frame={dis['max_reachable_frame_bytes']} "
        f"stack_upper={dis['reachable_stack_sum_upper_bound_bytes']} "
        f"max_copy_loop={dis['max_reachable_copy_loop_bytes']}")
    assert (log / "disassembly-check.log").read_text(encoding="utf-8").strip() == \
        expected_dislog, "disassembly check log drift"

    # Pre-QEMU inspection recomputed from actual generated artifacts.
    ins_path = art / "inspection-before-qemu.json"
    assert ins_path.is_file() and not ins_path.is_symlink(), \
        "missing artifact inspection-before-qemu.json"
    inspection = parse_inspection_json(
        ins_path.read_text(encoding="utf-8"))
    ins_mod = load_module("vfs_inspect_generated", "inspect_generated.py")
    expected_inspection = ins_mod.inspect_bundle(
        bundle, art, art / "guest-vfs-payload.elf",
        art / "guest-vfs-image.elf", art / "disassembly.json")
    result["inspection_before_qemu"] = validate_inspection_output(
        inspection,
        sha(art / "guest-vfs-image.elf"),
        sha(art / "guest-vfs-payload.elf"),
        sha(art / "disassembly.json"),
        guest_actual,
    )
    validate_inspection(
        inspection, layout, actual, sha(art / "guest-vfs-payload.elf"),
        sha(art / "guest-vfs-image.elf"), sha(art / "disassembly.json"),
        expected=expected_inspection, guest_actual=guest_actual)
    estack = expected_inspection["stack"]
    ewr = expected_inspection["workspace_reservations"]
    expected_inslog = (
        f"inspect_generated: PASS "
        f"copies={len(expected_inspection['generated_copies']['reachable_copy_loops'])} "
        f"max_copy={expected_inspection['generated_copies']['max_reachable_copy_loop_bytes']} "
        f"header_refs={len(expected_inspection['slice_and_header']['header_write_sites'])} "
        f"bitmap_refs={len(expected_inspection['slice_and_header']['bitmap_base_refs'])} "
        f"max_frame={estack['max_reachable_frame_bytes']} "
        f"stack_upper={estack['reachable_stack_sum_upper_bound_bytes']} "
        f"usable={estack['v3_stack_usable_entry_bytes']} "
        f"headroom={estack['static_headroom_bytes']} "
        f"metadata={ewr['metadata_window'][0]}..{ewr['metadata_window'][1]}")
    assert (log / "inspect-before-qemu.log").read_text(encoding="utf-8").strip() == \
        expected_inslog, "pre-QEMU inspection log drift"

    # Runtime QEMU statuses: repeated 64M + 128M identical, no guard fault, bounded stack.
    qver, qstatus, status = parse_qemu_status(
        (log / "qemu-status.txt").read_text(encoding="utf-8"))
    qacct = validate_qemu_stack(status, layout, actual, dis)
    result["qemu_status"] = {"qemu_version": qver, **qstatus}
    result["guest_status"] = status
    result["stack_bucket_bytes"] = qacct["measured_hi"]
    result["stack_measured_bounds"] = qacct["measured_bounds"]
    result["stack_available_bytes"] = qacct["usable_entry_bytes"]
    result["stack_usable_entry_bytes"] = qacct["usable_entry_bytes"]
    result["stack_rsp0_span_bytes"] = qacct["rsp0_span_bytes"]
    result["stack_entry_to_rsp0_bytes"] = qacct["entry_to_rsp0_bytes"]
    result["stack_headroom_upper_bound_bytes"] = qacct["runtime_headroom_bytes"]
    result["stack_explicit_16360_minus_8192_bytes"] = \
        qacct["explicit_usable_minus_rsp0_bucket_bytes"]
    result["stack_entry_coordinate_bucket_upper_bytes"] = \
        qacct["runtime_bucket_upper_entry_bytes"]
    result["stack_basis_reconciliation"] = {
        "usable_entry_bytes": qacct["usable_entry_bytes"],
        "rsp0_span_bytes": qacct["rsp0_span_bytes"],
        "entry_to_rsp0_bytes": qacct["entry_to_rsp0_bytes"],
        "bucket_upper_rsp0_bytes": qacct["runtime_bucket_upper_rsp0_bytes"],
        "bucket_upper_entry_bytes": qacct["runtime_bucket_upper_entry_bytes"],
        "explicit_16360_minus_8192_bytes":
            qacct["explicit_usable_minus_rsp0_bucket_bytes"],
        "runtime_headroom_entry_bytes": qacct["runtime_headroom_entry_bytes"],
        "runtime_headroom_rsp0_bytes": qacct["runtime_headroom_rsp0_bytes"],
        "runtime_headroom_bytes": qacct["runtime_headroom_bytes"],
        "reconciled": True,
    }
    result["static_path_bound_raw_bytes"] = dis["reachable_stack_sum_upper_bound_bytes"]
    result["static_entry_footprint_bytes"] = qacct["static_entry_footprint_bytes"]
    result["static_stack_top_footprint_bytes"] = qacct["static_stack_top_footprint_bytes"]
    result["static_headroom_bytes"] = qacct["static_headroom_entry_bytes"]
    result["conservative_headroom_bytes"] = qacct["conservative_headroom_bytes"]
    result["workspace"] = {
        "base": layout["workspace"]["base"],
        "end": layout["workspace"]["end"],
        "bytes": layout["workspace"]["bytes"],
        "slice_header": layout["workspace"]["slice_header"]["addr"],
        "cell_base": layout["workspace"]["cell_base"],
        "metadata_window": layout["metadata_window"],
        "reservation_ledger": layout["reservation_ledger"],
        "bounds_checked": True,
    }

    # Post-run check-evidence log must be a real PASS record (validated after
    # the runner appends the final check_evidence=PASS stage marker).
    if not args.pre_final:
        celog = (log / "check-evidence.log").read_text(encoding="utf-8").strip()
        assert celog.startswith("check_evidence: PASS "), \
            f"check_evidence log not PASS: {celog[:160]!r}"

    result["evidence_scope"] = (
        "own-isolated-gated-run; independent review/reproduction pending; not booted-OS")
    result["independent_reproduction"] = "pending"
    result["published"] = False
    result["check_evidence"] = "PASS"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print("check_evidence: PASS", json.dumps({
        "status": status,
        "stack_bucket_bytes": qacct["measured_hi"],
        "headroom_upper_bound": qacct["runtime_headroom_bytes"],
        "max_reachable_frame": dis["max_reachable_frame_bytes"],
        "reachable_stack_upper": dis["reachable_stack_sum_upper_bound_bytes"],
        "max_copy_loop": dis["max_reachable_copy_loop_bytes"],
        "stack_usable_entry_bytes": qacct["usable_entry_bytes"],
        "stack_explicit_16360_minus_8192_bytes":
            qacct["explicit_usable_minus_rsp0_bucket_bytes"],
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except AssertionError as exc:
        print(f"check_evidence: FAIL: {exc}", file=sys.stderr)
        raise SystemExit(1)
    except Exception as exc:
        print(f"check_evidence: ERROR: {type(exc).__name__}: {exc}", file=sys.stderr)
        raise SystemExit(1)
