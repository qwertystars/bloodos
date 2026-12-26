#!/usr/bin/env python3
"""Self-contained public-safe verification of the frozen decoder release package.

Reads only this package's overlay/patches/fixtures and a clean published v3 source
root. No sibling .bloodos/work lane, private path, Git write, compiler, or QEMU is
used. Writes evidence only to the requested evidence directory.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import re
import shutil
import struct
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE / "scripts"))
import package_lib as pl
import strict_check as sc

OVERLAY = HERE / "overlay"
PATCHES = HERE / "patches"
FIXTURES = HERE / "fixtures"
EVIDENCE = HERE / "evidence"
X86 = OVERLAY / "toolchain/boot_emit/x86.blood"
SCANNER = OVERLAY / "evaluation/bloodos_eval/x86_code_purity.py"
REAL_GUEST = FIXTURES / "candidate/real_guest_tasks_payload.elf"
REAL_GUARD = FIXTURES / "real/guest-guard-payload.elf"
ROOT = pl.find_checkout(HERE)
REAL_V2 = ROOT / "boot/out/kernel-payload.elf"
REAL_V3 = ROOT / "boot/out/v3/kernel-payload.elf"
HAVE_OBJDUMP = shutil.which("objdump") is not None


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_path(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def load_scanner():
    spec = importlib.util.spec_from_file_location("integrated_code_purity", SCANNER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


X86_TEXT = X86.read_text()
SCANNER_TEXT = SCANNER.read_text()


def table(name: str) -> list[int]:
    m = re.search(r"const " + name + r": \[u8; \d+\] = \[(.*?)\]", X86_TEXT, re.S)
    if not m:
        raise RuntimeError(f"missing table {name}")
    return [int(x) for x in re.findall(r"(\d+)u8", m.group(1))]


PREF = table("PREFIX_LUT")
OP1 = table("OP1_LUT")
MOD = table("MODRM_LUT")


def verify_source_contract() -> list[str]:
    problems = []
    guard = (
        "if modrm_val != 0x15u8 || (pflags & 0x1fu8) != 0u8 {\n"
        "                        return decode_fail(.IndirectBranch, opcode)\n"
        "                    }"
    )
    if guard not in X86_TEXT:
        problems.append("x86.blood legacy-prefix guard missing or altered")
    if "modrm_reg == 2u8" not in X86_TEXT:
        problems.append("x86.blood FF/2 branch missing")
    if "if modrm_val != 0x15 or (pf & 0x1F):" not in SCANNER_TEXT:
        problems.append("x86_code_purity.py legacy-prefix guard missing")
    if 'return 0, "indirect_branch", opcode, None' not in SCANNER_TEXT:
        problems.append("x86_code_purity.py guard error return missing")
    tests_text = (OVERLAY / "toolchain/boot_emit/x86_decode_tests.blood").read_text()
    if "legacy-prefixed FF15 indirect calls reject as noncanonical" not in tests_text:
        problems.append("Blood unit test for legacy-prefixed FF15 missing")
    if "assert scan_tail.instructions == 3u64" not in tests_text:
        problems.append("Blood startup-tail correction assertion 3u64 missing")
    if "assert scan_tail.instructions == 4u64" in tests_text:
        problems.append("Blood stale startup-tail assertion 4u64 present")
    # Prefix flag bit contract: bits 0..4 are legacy prefixes, REX is bit 5/6.
    legacy = {0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65, 0x66, 0x67, 0xF0, 0xF2, 0xF3}
    for b in legacy:
        if (PREF[b] & 0x1F) == 0:
            problems.append(f"prefix {b:#x} has no legacy flag bit")
    for b in list(range(0x40, 0x50)) + [0x48, 0x4F]:
        if PREF[b] & 0x1F:
            problems.append(f"REX byte {b:#x} sets a legacy flag bit")
    return problems


def modrm_bytes(code: bytes, at: int) -> int:
    if at >= len(code):
        return 0
    m = code[at]
    v = MOD[((m >> 3) & 0x18) | (m & 7)]
    if v:
        if (m & 7) == 4 and m < 0xC0 and at + 1 >= len(code):
            return 0
        return v
    if at + 1 >= len(code):
        return 0
    return 6 if (code[at + 1] & 7) == 5 else 2


def op2_tag(op: int) -> int:
    if op in (0x05, 0x0B) or 0xC8 <= op <= 0xCF:
        return 3
    if 0x80 <= op <= 0x8F:
        return 4
    if (
        (0x10 <= op <= 0x17) or op == 0x1F or (0x28 <= op <= 0x2F)
        or (0x40 <= op <= 0x4F) or (0x50 <= op <= 0x5F)
        or op in (0x6E, 0x6F, 0x7E, 0x7F) or (0x90 <= op <= 0x9F)
        or op in (0xA3, 0xA5, 0xAB, 0xAD, 0xAE, 0xAF, 0xB0, 0xB1,
                  0xB3, 0xB6, 0xB7, 0xBB, 0xBC, 0xBD, 0xBE, 0xBF, 0xC0, 0xC1)
    ):
        return 1
    if (0x70 <= op <= 0x73) or op in (0xA4, 0xAC, 0xBA, 0xC2, 0xC4, 0xC5, 0xC6):
        return 2
    return 0


def sign(value: int, bits: int) -> int:
    return value - (1 << bits) if value >= (1 << (bits - 1)) else value


def decode_blood(code: bytes, at: int = 0):
    """Source model of the integrated x86.blood decoder (guard verified above)."""
    if at >= len(code):
        return 0, "Truncated", 0, None
    rem = len(code) - at
    p = at
    pf = 0
    while True:
        if p >= len(code):
            return 0, "Truncated", 0, None
        if p - at >= 15:
            return 0, "TooLong", 0, None
        op = code[p]
        x = PREF[op]
        if x == 0:
            break
        add = (x & 64) if (x & 32) else x
        pf = ((pf & 0xBF) | add) & 0xFF
        p += 1
    prefix = p - at
    tag = OP1[op]
    if tag == 0:
        return 0, "Unsupported", op, None
    op16 = (pf & 66) == 2
    addr32 = bool(pf & 16)
    rexw = bool(pf & 64)
    branch_kind = 0
    branch_disp = 0
    has_modrm = False
    modrm_at = 0
    modrm_val = 0
    modrm_reg = 0
    op2 = 0
    if tag == 14:
        if p + 1 >= len(code):
            return 0, "Truncated", 0x0F00, None
        op2 = code[p + 1]
        opcode = 0x0F00 | op2
        k = op2_tag(op2)
        if k == 0:
            return 0, "Unsupported", opcode, None
        if k == 3:
            body = 2
        elif k == 4:
            body = 6
        else:
            m = modrm_bytes(code, p + 2)
            if m == 0:
                return 0, "Truncated", opcode, None
            modrm_at = p + 2
            modrm_val = code[modrm_at]
            modrm_reg = (modrm_val >> 3) & 7
            has_modrm = True
            body = 2 + m + (1 if k == 2 else 0)
    else:
        opcode = op
        if (9 <= tag <= 13) or tag in (19, 20):
            m = modrm_bytes(code, p + 1)
            if m == 0:
                return 0, "Truncated", opcode, None
            modrm_at = p + 1
            modrm_val = code[modrm_at]
            modrm_reg = (modrm_val >> 3) & 7
            has_modrm = True
            if tag in (9, 19, 20):
                imm = 0
            elif tag == 10:
                imm = 1
            elif tag == 11:
                imm = 2 if op16 else 4
            elif modrm_reg <= 1:
                imm = 1 if tag == 12 else (2 if op16 else 4)
            else:
                imm = 0
            body = 1 + m + imm
        elif tag <= 5:
            body = tag
        elif tag == 6:
            body = 3 if op16 else 5
        elif tag == 7:
            body = 5 if addr32 else 9
        elif tag == 8:
            body = 9 if rexw else (3 if op16 else 5)
        else:
            return 0, "Unsupported", opcode, None
    total = prefix + body
    if total > 15:
        return 0, "TooLong", opcode, None
    if total > rem:
        return 0, "Truncated", opcode, None
    if has_modrm:
        if tag == 14:
            if op2 == 0x1F and modrm_reg != 0:
                return 0, "InvalidForm", opcode, None
            if op2 == 0xBA and modrm_reg < 4:
                return 0, "InvalidForm", opcode, None
        else:
            if op == 0x8D and modrm_val >= 0xC0:
                return 0, "InvalidForm", opcode, None
            if op == 0x8F and modrm_reg != 0:
                return 0, "InvalidForm", opcode, None
            if op in (0xC6, 0xC7) and modrm_reg != 0:
                return 0, "InvalidForm", opcode, None
            if op == 0xFE and modrm_reg > 1:
                return 0, "InvalidForm", opcode, None
            if op == 0xFF:
                if modrm_reg in (4, 5):
                    return 0, "IndirectBranch", opcode, None
                if modrm_reg == 2:
                    if modrm_val != 0x15 or (pf & 0x1F):
                        return 0, "IndirectBranch", opcode, None
                elif modrm_reg not in (0, 1, 6):
                    return 0, "Unsupported", opcode, None
    if tag == 14:
        if 0x80 <= op2 <= 0x8F and (pf & 2):
            return 0, "Ambiguous66", opcode, None
    elif op in (0xE8, 0xE9) and (pf & 2):
        return 0, "Ambiguous66", opcode, None
    if op in (0xC2, 0xCA, 0xCB, 0xCF):
        return 0, "Unsupported", opcode, None
    if tag == 14 and 0x80 <= op2 <= 0x8F:
        branch_kind = 2
        branch_disp = sign(struct.unpack_from("<I", code, p + 2)[0], 32)
    elif op in (0xE8, 0xE9):
        branch_kind = 2
        branch_disp = sign(struct.unpack_from("<I", code, p + 1)[0], 32)
    elif op == 0xEB or 0x70 <= op <= 0x7F or 0xE0 <= op <= 0xE3:
        branch_kind = 1
        branch_disp = sign(code[p + 1], 8)
    elif op == 0xFF and modrm_val == 0x15:
        branch_kind = 3
        branch_disp = sign(struct.unpack_from("<I", code, modrm_at + 1)[0], 32)
    return total, "Ok", opcode, (branch_kind, branch_disp)


ERR_MAP = {
    "ok": "ok", "unsupported": "unsupported", "invalidform": "invalid_form",
    "invalid_form": "invalid_form", "ambiguous66": "ambiguous66",
    "indirectbranch": "indirect_branch", "indirect_branch": "indirect_branch",
    "truncated": "truncated", "toolong": "overlong", "overlong": "overlong",
    "syscall": "syscall", "branchtarget": "branch_target",
    "branch_target": "branch_target", "unresolvedindirect": "unresolved_indirect",
    "unresolved_indirect": "unresolved_indirect",
}


def norm(err: str) -> str:
    key = (err or "").strip().lower().replace("_", "")
    if key not in ERR_MAP:
        raise ValueError(f"unknown error {err!r}")
    return ERR_MAP[key]


def parse_elf_loads(blob: bytes):
    if len(blob) < 64 or blob[:6] != b"\x7fELF\x02\x01":
        raise ValueError("not ELF64 LE")
    e_type, e_machine, e_version, _entry, e_phoff = struct.unpack_from("<HHIQQ", blob, 16)
    if (e_type, e_machine, e_version) != (2, 62, 1):
        raise ValueError("not x86-64 ET_EXEC")
    e_phentsize, e_phnum = struct.unpack_from("<HH", blob, 54)
    if e_phentsize != 56 or e_phnum == 0:
        raise ValueError("bad phdr table")
    segs = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_flags, p_offset, p_vaddr, _paddr, p_filesz, _memsz, _align = struct.unpack_from(
            "<IIQQQQQQ", blob, off
        )
        if p_type != 1:
            continue
        if p_offset + p_filesz > len(blob):
            raise ValueError("segment past EOF")
        segs.append({
            "index": i, "flags": p_flags, "offset": p_offset,
            "vaddr": p_vaddr, "filesz": p_filesz,
        })
    return segs


def parse_elf32_loads(blob: bytes):
    if len(blob) < 52 or blob[:5] != b"\x7fELF\x01" or blob[5] != 1:
        raise ValueError("not ELF32 LE")
    e_type, e_machine, e_version, _entry, e_phoff = struct.unpack_from("<HHIII", blob, 16)
    if (e_type, e_machine, e_version) != (2, 3, 1):
        raise ValueError("not i386 ET_EXEC")
    e_phentsize, e_phnum = struct.unpack_from("<HH", blob, 42)
    if e_phentsize != 32 or e_phnum == 0:
        raise ValueError("bad ELF32 phdr table")
    segs = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_offset, p_vaddr, _paddr, p_filesz, _memsz, p_flags, _align = struct.unpack_from(
            "<IIIIIIII", blob, off
        )
        if p_type != 1:
            continue
        if p_offset + p_filesz > len(blob):
            raise ValueError("ELF32 segment past EOF")
        segs.append({
            "index": i, "flags": p_flags & 7, "offset": p_offset,
            "vaddr": p_vaddr, "filesz": p_filesz,
        })
    return segs


def payload_u64_at(blob: bytes, segs, addr: int):
    for s in segs:
        if not (s["flags"] & 1) and s["vaddr"] <= addr < s["vaddr"] + s["filesz"]:
            avail = s["vaddr"] + s["filesz"] - addr
            pos = s["offset"] + (addr - s["vaddr"])
            if avail >= 8 and len(blob) - pos >= 8:
                return struct.unpack_from("<Q", blob, pos)[0], True
    return 0, False


def scan_blood(blob: bytes, segs):
    starts, targets, slots = [], [], []
    for s in sorted((x for x in segs if x["flags"] & 1), key=lambda x: x["vaddr"]):
        code = blob[s["offset"]:s["offset"] + s["filesz"]]
        at = 0
        while at < len(code):
            ln, err, op, branch = decode_blood(code, at)
            if err != "Ok":
                return {"accepted": False, "error": norm(err), "starts": [], "slots": [], "targets": []}
            if op == 0x0F05:
                return {"accepted": False, "error": "syscall", "starts": [], "slots": [], "targets": []}
            va = s["vaddr"] + at
            starts.append(va)
            if branch and branch[0] in (1, 2):
                targets.append(va + ln + branch[1])
            elif branch and branch[0] == 3:
                slots.append(va + ln + branch[1])
            at += ln
    for slot in slots:
        target, ok = payload_u64_at(blob, segs, slot)
        if not ok:
            return {"accepted": False, "error": "unresolved_indirect", "starts": starts, "slots": slots, "targets": targets}
        targets.append(target)
    boundaries = set(starts)
    for target in targets:
        if target not in boundaries:
            return {"accepted": False, "error": "branch_target", "starts": starts, "slots": slots, "targets": targets}
    return {"accepted": True, "error": "ok", "starts": starts, "slots": slots, "targets": targets}


def scan_eval(scanner, blob: bytes, segs):
    issues = scanner.scan_segments(blob, segs)
    starts, targets, slots = [], [], []
    detail_err = None
    for s in sorted((x for x in segs if x["flags"] & 1), key=lambda x: x["vaddr"]):
        code = blob[s["offset"]:s["offset"] + s["filesz"]]
        err, st, dt, sl = scanner._scan_segment(code, s["vaddr"])
        if err != "ok":
            detail_err = norm(err)
            break
        starts.extend(st)
        targets.extend(dt)
        slots.extend(sl)
    if issues:
        err = norm(issues[0][0])
        if detail_err is not None and detail_err != err:
            raise RuntimeError(f"eval scanner detail mismatch {detail_err} vs {err}")
        return {"accepted": False, "error": err, "starts": [], "slots": slots, "targets": targets}
    if detail_err is not None:
        raise RuntimeError("eval scanner disabled detail error")
    return {"accepted": True, "error": "ok", "starts": starts, "slots": slots, "targets": targets}


DIAG = {
    "syscall": "payload executable segment contains a Linux syscall opcode",
    "ambiguous66": "payload executable segment contains an ambiguous 66-prefixed near branch (unsupported instruction)",
    "invalid_form": "payload executable segment contains an invalid instruction form (unsupported instruction)",
    "indirect_branch": "payload executable segment contains an unsupported indirect branch",
    "unsupported": "payload executable segment contains an unsupported instruction",
    "truncated": "payload executable segment contains a truncated instruction",
    "overlong": "payload executable segment contains an overlong instruction",
    "branch_target": "payload executable target is not an instruction boundary",
    "unresolved_indirect": "payload executable indirect call target slot is not file-backed",
}


def classify_blood(blob: bytes):
    segs = parse_elf_loads(blob)
    r = scan_blood(blob, segs)
    if r["accepted"]:
        return True, ""
    return False, DIAG[r["error"]]


def decode_boundaries_blood(blob: bytes, segs):
    out = []
    for s in sorted((x for x in segs if x["flags"] & 1), key=lambda x: x["vaddr"]):
        code = blob[s["offset"]:s["offset"] + s["filesz"]]
        at = 0
        while at < len(code):
            ln, err, _op, _br = decode_blood(code, at)
            if err != "Ok":
                break
            out.append((s["vaddr"] + at, ln))
            at += ln
    return out


def decode_boundaries_eval(scanner, blob: bytes, segs):
    out = []
    for s in sorted((x for x in segs if x["flags"] & 1), key=lambda x: x["vaddr"]):
        code = blob[s["offset"]:s["offset"] + s["filesz"]]
        at = 0
        while at < len(code):
            ln, err, _op, _br = scanner.decode_instruction(code, at)
            if err != "ok":
                break
            out.append((s["vaddr"] + at, ln))
            at += ln
    return out


def objdump_raw_boundaries(blob: bytes, segs):
    """Disassemble RX segment bytes with GNU objdump binary mode (no section headers)."""
    tmp = pl.scratch_path(f"objdump-tmp-{__import__('os').getpid()}.bin")
    out = []
    try:
        for s in sorted((x for x in segs if x["flags"] & 1), key=lambda x: x["vaddr"]):
            code = blob[s["offset"]:s["offset"] + s["filesz"]]
            tmp.write_bytes(code)
            text = subprocess.check_output(
                ["objdump", "-D", "-b", "binary", "-m", "i386:x86-64", "--insn-width=16", str(tmp)],
                text=True,
            )
            for line in text.splitlines():
                m = re.match(r"^\s*([0-9a-f]+):\t((?:[0-9a-f]{2} )+)\s*(.*)$", line)
                if m:
                    out.append((s["vaddr"] + int(m.group(1), 16), len(m.group(2).split())))
    finally:
        if tmp.exists():
            tmp.unlink()
    return out


def objdump_path(path: Path):
    out = subprocess.check_output(["objdump", "-d", "--insn-width=16", str(path)], text=True)
    entries = []
    for line in out.splitlines():
        m = re.match(r"^  ([0-9a-f]+):\t((?:[0-9a-f]{2} )+)\s*(.*)$", line)
        if m:
            entries.append({
                "va": int(m.group(1), 16),
                "len": len(m.group(2).split()),
                "bytes": bytes.fromhex(m.group(2).replace(" ", "")),
                "text": m.group(3).strip(),
            })
    return entries


def display_path(path: Path) -> str:
    for base, prefix in ((ROOT, ""), (HERE, "package/")):
        try:
            rel = path.resolve().relative_to(base.resolve()).as_posix()
        except ValueError:
            continue
        return prefix + rel
    return path.name


def check_manifest(label: str, manifest_path: Path, expect_errors: bool):
    cases = json.loads(manifest_path.read_text())["cases"]
    rows, failures = [], []
    for case in cases:
        path = manifest_path.parent / case["file"]
        blob = path.read_bytes()
        sha = case.get("sha256")
        problems = []
        if sha and sha != sha256_bytes(blob):
            problems.append("sha256_manifest_mismatch")
        segs = parse_elf_loads(blob)
        b = scan_blood(blob, segs)
        e = scan_eval(scanner, blob, segs)
        expect_accept = case["expect"] == "accept"
        if b["accepted"] != expect_accept:
            problems.append(f"blood_decision={b['accepted']} expect={expect_accept}")
        if e["accepted"] != expect_accept:
            problems.append(f"eval_decision={e['accepted']} expect={expect_accept}")
        if b["error"] != e["error"] or b["accepted"] != e["accepted"]:
            problems.append(
                f"blood_eval_disagreement blood={b['accepted']}/{b['error']} "
                f"eval={e['accepted']}/{e['error']}"
            )
        if expect_errors and case.get("expect_error") and b["error"] != case["expect_error"]:
            problems.append(f"blood_error={b['error']} expect={case['expect_error']}")
        if not expect_accept:
            accepted, diag = classify_blood(blob)
            if accepted:
                problems.append("classify_accept_unexpected")
            elif "diagnostic_any" in case:
                if case["diagnostic_any"] and not any(t in diag for t in case["diagnostic_any"]):
                    problems.append(f"diagnostic_mismatch={diag!r}")
            elif case.get("diagnostic") and case["diagnostic"] not in diag:
                problems.append(f"diagnostic_mismatch={diag!r}")
        else:
            if b["starts"] != e["starts"]:
                problems.append("boundary_mismatch_between_blood_eval")
            known_objdump_quirk = case["file"].endswith("positive_max_length_15.elf")
            comparable = case.get("objdump_comparable", True) and not known_objdump_quirk
            if comparable and HAVE_OBJDUMP:
                obj = objdump_raw_boundaries(blob, segs)
                if obj != decode_boundaries_blood(blob, segs):
                    problems.append("blood_objdump_mismatch")
                if obj != decode_boundaries_eval(scanner, blob, segs):
                    problems.append("eval_objdump_mismatch")
        rows.append({
            "file": case["file"],
            "expect": case["expect"],
            "objdump_comparable": (
                case.get("objdump_comparable", True)
                and not case["file"].endswith("positive_max_length_15.elf")
            ) if case["expect"] == "accept" else None,
            "blood": {"accepted": b["accepted"], "error": b["error"], "instructions": len(b["starts"])},
            "eval": {"accepted": e["accepted"], "error": e["error"], "instructions": len(e["starts"])},
            "pass": not problems,
            "problems": problems,
        })
        if problems:
            failures.append({"manifest": label, "file": case["file"], "problems": problems})
    return rows, failures


def check_actual_payloads():
    rows, failures = [], []
    payloads = [
        ("guest-tasks-payload.elf", REAL_GUEST, True, "package-real-fixture"),
        ("v3-kernel-payload.elf", REAL_V3, True, "published-v3"),
        ("guest-guard-payload.elf", REAL_GUARD, False, "package-real-fixture"),
        ("v2-kernel-payload.elf", REAL_V2, False, "preserved-v2"),
    ]
    for label, path, primary, version_label in payloads:
        blob = path.read_bytes()
        segs = parse_elf_loads(blob)
        obj = objdump_path(path) if HAVE_OBJDUMP else None
        b = scan_blood(blob, segs)
        e = scan_eval(scanner, blob, segs)
        bdec = decode_boundaries_blood(blob, segs)
        edec = decode_boundaries_eval(scanner, blob, segs)
        problems = []
        if not b["accepted"] or not e["accepted"]:
            problems.append(f"rejected blood={b} eval={e}")
        if b["starts"] != e["starts"]:
            problems.append("blood_eval_boundary_mismatch")
        if bdec != edec:
            problems.append("blood_eval_decode_boundary_mismatch")
        obj_pairs = [(x["va"], x["len"]) for x in obj] if obj is not None else None
        if obj is not None:
            if obj_pairs != bdec:
                problems.append("blood_objdump_boundary_mismatch")
            if obj_pairs != edec:
                problems.append("eval_objdump_boundary_mismatch")
        raw_hits = []
        for s in sorted((x for x in segs if x["flags"] & 1), key=lambda x: x["vaddr"]):
            code = blob[s["offset"]:s["offset"] + s["filesz"]]
            pos = 0
            while True:
                idx = code.find(b"\x0f\x05", pos)
                if idx < 0:
                    break
                raw_hits.append({
                    "va": hex(s["vaddr"] + idx),
                    "file_offset": hex(s["offset"] + idx),
                })
                pos = idx + 1
        model_syscalls = 0
        for s in sorted((x for x in segs if x["flags"] & 1), key=lambda x: x["vaddr"]):
            code = blob[s["offset"]:s["offset"] + s["filesz"]]
            at = 0
            while at < len(code):
                ln, err, op, _br = decode_blood(code, at)
                if err != "Ok":
                    break
                if op == 0x0F05:
                    model_syscalls += 1
                at += ln
        if obj is not None:
            obj_syscalls = [x for x in obj if x["text"].startswith("syscall")]
            if obj_syscalls:
                problems.append(f"objdump_syscalls={len(obj_syscalls)}")
        if model_syscalls:
            problems.append(f"model_syscalls={model_syscalls}")
        special = None
        if label == "guest-tasks-payload.elf":
            if raw_hits != [{"va": "0x435b62", "file_offset": "0x35b62"}]:
                problems.append(f"unexpected_raw_hits={raw_hits}")
            cover = []
            if obj is not None:
                cover = [x for x in obj if x["va"] <= 0x435B62 < x["va"] + x["len"]]
                if (
                    len(cover) != 1 or cover[0]["va"] != 0x435B61
                    or cover[0]["bytes"] != bytes.fromhex("e90f050000")
                    or not cover[0]["text"].startswith("jmp")
                ):
                    problems.append(f"bad_false_positive_cover={cover}")
            special = {
                "raw_0f05_noninstruction": raw_hits,
                "covering_instruction": {
                    "va": hex(cover[0]["va"]) if cover else None,
                    "bytes": cover[0]["bytes"].hex() if cover else None,
                    "text": cover[0]["text"] if cover else None,
                } if cover else None,
            }
        rows.append({
            "label": label,
            "primary": primary,
            "version": version_label,
            "path": display_path(path),
            "sha256": sha256_bytes(blob),
            "instructions": len(b["starts"]),
            "got_slots": len(b["slots"]),
            "objdump_instructions": len(obj) if obj is not None else None,
            "raw_0f05_hits": raw_hits,
            "decoded_syscalls": model_syscalls,
            "special": special,
            "pass": not problems,
            "problems": problems,
        })
        if problems:
            failures.append(rows[-1])
    return rows, failures


def check_boot_images(scanner):
    rows, failures = [], []
    for label, path, version_label in (
        ("v2-boot-image", ROOT / "boot/out/boot-image.elf", "preserved-v2"),
        ("v3-boot-image", ROOT / "boot/out/v3/boot-image.elf", "published-v3"),
    ):
        blob = path.read_bytes()
        segs = parse_elf32_loads(blob)
        all_issues = scanner.scan_segments(blob, segs)
        window = [s for s in segs if s["vaddr"] >= 0x400000]
        win_issues = scanner.scan_segments(blob, window)
        problems = []
        if win_issues:
            problems.append(f"payload_window_issues={win_issues}")
        if not all_issues:
            problems.append("expected_nonpayload_bridge_rejection_missing")
        rows.append({
            "label": label,
            "version": version_label,
            "sha256": sha256_bytes(blob),
            "payload_window_segments": [[hex(s["vaddr"]), hex(s["filesz"]), s["flags"]] for s in window],
            "payload_window_issues": win_issues,
            "full_image_issues": all_issues,
            "pass": not problems,
            "problems": problems,
        })
        if problems:
            failures.append(rows[-1])
    return rows, failures


ASSUMPTIONS = [
    ("canonical_ret_c3", "c3", "ok"),
    ("ret_imm16_c2", "c20800", "unsupported"),
    ("retf_cb", "cb", "unsupported"),
    ("retf_imm16_ca", "ca0800", "unsupported"),
    ("iret_cf", "cf", "unsupported"),
    ("indirect_jmp_rax_ffe0", "ffe0", "indirect_branch"),
    ("indirect_jmp_mem_ff25", "ff2500000000", "indirect_branch"),
    ("far_jmp_mem_ff2d", "ff2d00000000", "indirect_branch"),
    ("far_call_mem_ff1d", "ff1d00000000", "unsupported"),
    ("got_canonical_ff15", "ff1500000000", "ok"),
    ("got_67_ff15", "67ff1500000000", "indirect_branch"),
    ("got_fs64_ff15", "64ff1500000000", "indirect_branch"),
    ("got_66_ff15", "66ff1500000000", "indirect_branch"),
    ("got_lock_ff15", "f0ff1500000000", "indirect_branch"),
    ("got_rex48_ff15", "48ff1500000000", "ok"),
    ("syscall_0f05", "0f05", "ok"),
    ("sysenter_0f34", "0f34", "unsupported"),
    ("sysexit_0f35", "0f35", "unsupported"),
    ("sysret_0f07", "0f07", "unsupported"),
    ("rdtsc_0f31", "0f31", "unsupported"),
    ("cpuid_0fa2", "0fa2", "unsupported"),
    ("prefetch_0f18", "0f1800", "unsupported"),
    ("endbr64_f30f1efa", "f30f1efa", "unsupported"),
    ("vex2_c5f877", "c5f877", "unsupported"),
    ("vex3_c4e2791800", "c4e2791800", "unsupported"),
    ("evex_62f17c4858c0", "62f17c4858c0", "unsupported"),
    ("xop_8fe87800c0", "8fe87800c0", "invalid_form"),
    ("map_0f38", "0f38f0c0", "unsupported"),
    ("map_0f3a", "0f3a0fc000", "unsupported"),
    ("int80_cd80", "cd80", "ok"),
    ("ud2_0f0b", "0f0b", "ok"),
    ("lock_add_f00100", "f00100", "ok"),
    ("pop_8fc0", "8fc0", "ok"),
    ("lea_reg_8dc0", "8dc0", "invalid_form"),
    ("lea_mem_8d00", "8d00", "ok"),
    ("max15_prefix14_c3", "66" * 14 + "c3", "ok"),
    ("overlong16_prefix15_c3", "66" * 15 + "c3", "overlong"),
    ("truncated_lone_66", "66", "truncated"),
]


def check_assumptions():
    rows, failures = [], []
    for name, hex_bytes, expected in ASSUMPTIONS:
        code = bytes.fromhex(hex_bytes)
        _bl, berr, bop, _bb = decode_blood(code, 0)
        el, eerr, eop, _eb = scanner.decode_instruction(code, 0)
        bnorm = norm(berr)
        enorm = norm(eerr)
        problems = []
        if bnorm != expected:
            problems.append(f"blood={bnorm} expected={expected}")
        if enorm != expected:
            problems.append(f"eval={enorm} expected={expected}")
        if bnorm != enorm:
            problems.append("blood_eval_disagreement")
        if name == "syscall_0f05" and (bop != 0x0F05 or eop != 0x0F05):
            problems.append(f"syscall_opcode blood={bop:#x} eval={eop:#x}")
        rows.append({
            "name": name, "bytes": hex_bytes, "expected": expected,
            "blood": {"len": _bl, "error": bnorm, "opcode": bop},
            "eval": {"len": el, "error": enorm, "opcode": eop},
            "pass": not problems, "problems": problems,
        })
        if problems:
            failures.append(rows[-1])
    return rows, failures


def check_history():
    result = {"failures": [], "controls": [], "patches": {}, "artifacts": {}}
    manifest = pl.load_manifest()
    if (ROOT / ".git").exists():
        try:
            head = subprocess.check_output(
                ["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True
            ).strip()
            result["git_head"] = head
            result["source_mode"] = "git-checkout"
            if head != manifest["base_git_head"]:
                result["failures"].append("base_commit_mismatch")
        except Exception:
            result["failures"].append("git_head_unreadable")
    else:
        result["source_mode"] = "clean-source-export"
        result["git_head"] = None

    markers = {
        "architecture/check_references.py": [
            'if b"\\x0f\\x05" in pdata or b"\\x0f\\x05" in data:',
            'if b"\\x0f\\x05" not in legacy_payload.read_bytes():',
        ],
        "verification/boot/v3/verify_static.py": [
            'check(b"\\x0f\\x05" not in pay[p_off:p_off + p_fsz],',
            'if b"\\x0f\\x05" in blob[0x1000:0x1100]:',
        ],
        "boot/hardening-fixtures/validate_fixtures.py": ['assert b"\\x0f\\x05" not in text'],
        "boot/tests/hardening/make_probe_fixtures.py": ['assert b"\\x0f\\x05" not in blob[0x1000:0x1100]'],
        "toolchain/patches/blood-freestanding.patch": [
            "if bytes[i] == 0x0fu8 && bytes[i + 1u64] == 0x05u8 { has_syscall = true }",
        ],
    }
    for rel in manifest["historical_controls"]:
        path = ROOT / rel
        data = path.read_bytes()
        markers_ok = all(m in path.read_text() for m in markers[rel])
        ok = (
            sha256_bytes(data) == manifest["historical_controls"][rel]["sha256"]
            and pl.git_blob_sha1(data) == manifest["historical_controls"][rel]["git_blob_sha1"]
            and markers_ok
        )
        result["controls"].append({
            "path": rel,
            "sha256": sha256_bytes(data),
            "matches_pinned_baseline": ok,
            "markers_ok": markers_ok,
        })
        if not ok:
            result["failures"].append(f"historical_control:{rel}")

    expected_targets = sc.EXPECTED_PATCH_TARGETS
    historical_set = set(manifest["historical_controls"])
    for patch in sorted(PATCHES.glob("*.patch")):
        targets = set()
        for line in patch.read_text().splitlines():
            if line.startswith("+++ b/") or line.startswith("--- a/"):
                rel = line[6:].strip()
                if rel != "/dev/null":
                    targets.add(rel)
        result["patches"][patch.name] = {
            "sha256": sha256_path(patch),
            "targets": sorted(targets),
            "touches_historical": sorted(targets & historical_set),
        }
        if targets & historical_set:
            result["failures"].append(f"patch_historical:{patch.name}")
        if patch.name != "00-03-integrated.patch" and not targets <= expected_targets:
            result["failures"].append(f"patch_target_outside:{patch.name}")
    combined_targets = set(result["patches"]["00-03-integrated.patch"]["targets"])
    if combined_targets != expected_targets:
        result["failures"].append("combined_patch_target_set_mismatch")

    legacy = (ROOT / "boot/out/legacy-v1/kernel-payload.elf").read_bytes()
    v2 = REAL_V2.read_bytes()
    v3 = REAL_V3.read_bytes()
    result["artifacts"] = {
        "legacy_v1_has_historical_0f05_tail": b"\x0f\x05" in legacy,
        "v2_payload_literal_0f05": b"\x0f\x05" in v2,
        "v3_payload_literal_0f05": b"\x0f\x05" in v3,
        "v2_sha256": sha256_bytes(v2),
        "v3_sha256": sha256_bytes(v3),
        "legacy_v1_sha256": sha256_bytes(legacy),
    }
    if not result["artifacts"]["legacy_v1_has_historical_0f05_tail"]:
        result["failures"].append("legacy_v1_tail_missing")
    if result["artifacts"]["v2_payload_literal_0f05"] or result["artifacts"]["v3_payload_literal_0f05"]:
        result["failures"].append("v2_or_v3_payload_literal_0f05")

    run_logs = {}
    for label, argv, logname in (
        ("verify_static_v3", ["python3", "-B", "verification/boot/v3/verify_static.py"], "historical-verify-static.log"),
        ("architecture_lightweight", ["python3", "-B", "architecture/check_references.py", "--mode", "public-metadata-only", "--lightweight"], "historical-architecture-check.log"),
    ):
        proc = subprocess.run(
            argv, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, timeout=120,
        )
        sanitized = proc.stdout.replace(str(ROOT.resolve()), "<source-root>").replace(
            str(HERE.resolve()), "<package>"
        )
        (EVIDENCE / logname).write_text(sanitized)
        tail = sanitized.strip().splitlines()[-1] if sanitized.strip() else ""
        run_logs[label] = {"rc": proc.returncode, "tail": tail, "log": logname}
        if proc.returncode != 0:
            result["failures"].append(f"historical_run:{label}:{proc.returncode}")
    result["historical_runs"] = run_logs
    return result


def check_reproducibility():
    scratch = pl.fresh_scratch("verify-release-repro")
    targets = sc.EXPECTED_PATCH_TARGETS
    manifest = pl.load_manifest()

    def baseline_tree(dst: Path):
        for rel in targets:
            src = ROOT / rel
            if not src.exists():
                continue
            p = dst / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(src.read_bytes())

    def apply_series(dst: Path):
        logs = []
        for patch in sorted(PATCHES.glob("*.patch")):
            if patch.name == "00-03-integrated.patch":
                continue
            proc = subprocess.run(
                ["patch", "-p1", "--batch", "--forward", "-i", str(patch)],
                cwd=dst, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            )
            logs.append({"patch": patch.name, "rc": proc.returncode, "output": proc.stdout})
            if proc.returncode != 0:
                raise RuntimeError(f"series patch failed: {patch.name}: {proc.stdout}")
        return logs

    result = {
        "failures": [],
        "applications": {},
        "fixture_regeneration": {},
        "combined_patch_matches_regenerated": False,
        "objdump_available": HAVE_OBJDUMP,
    }
    series = scratch / "series"
    combined = scratch / "combined"
    for tree in (series, combined):
        tree.mkdir()
        baseline_tree(tree)
    try:
        logs = apply_series(series)
        result["applications"]["series"] = logs
        proc = subprocess.run(
            ["patch", "-p1", "--batch", "--forward", "-i", str(PATCHES / "00-03-integrated.patch")],
            cwd=combined, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        result["applications"]["combined"] = {"rc": proc.returncode, "output": proc.stdout}
        if proc.returncode != 0:
            result["failures"].append("combined_patch_apply_failed")
        for rel in sorted(targets):
            want = manifest["overlay_files"][rel]["sha256"]
            for label, tree in (("series", series), ("combined", combined)):
                got_path = tree / rel
                got = sha256_path(got_path) if got_path.exists() else None
                if got != want:
                    result["failures"].append(f"reproduce_mismatch:{label}:{rel}")
            result.setdefault("overlay_sha256", {})[rel] = want
        for rel in ("evaluation/bloodos_eval/blood_smoke.py", "evaluation/bloodos_eval/x86_code_purity.py"):
            proc = subprocess.run(
                ["python3", "-B", "-c",
                 "import sys; compile(open(sys.argv[1]).read(), sys.argv[1], 'exec')",
                 str(OVERLAY / rel)],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            )
            if proc.returncode != 0:
                result["failures"].append(f"python_syntax:{rel}")

        # Deterministic combined patch regeneration check (in-memory diff against clean baseline).
        chunks = []
        for rel in manifest["target_root_relative_paths"]:
            src = ROOT / rel
            new = OVERLAY / rel
            if src.exists():
                old = series.parent / "baseline-diff" / rel
                old.parent.mkdir(parents=True, exist_ok=True)
                old.write_bytes(src.read_bytes())
                if old.read_bytes() == new.read_bytes():
                    continue
                old_path, old_label = old, f"a/{rel}"
            else:
                old_path, old_label = Path("/dev/null"), "/dev/null"
            diff = subprocess.run(
                ["diff", "-u", "--label", old_label, "--label", f"b/{rel}",
                 str(old_path), str(new)],
                stdout=subprocess.PIPE, text=True,
            )
            if diff.returncode not in (0, 1):
                result["failures"].append(f"combined_diff_failed:{rel}")
            chunks.append(diff.stdout)
        regenerated = "".join(chunks)
        result["combined_patch_matches_regenerated"] = (
            regenerated == (PATCHES / "00-03-integrated.patch").read_text()
        )
        if not result["combined_patch_matches_regenerated"]:
            result["failures"].append("combined_patch_not_deterministic")

        # Deterministic fixture regeneration in an isolated copy of package fixtures.
        fscr = scratch / "fixtures-regen"
        shutil.copytree(FIXTURES, fscr, symlinks=False)
        regen = subprocess.run(
            ["python3", "-B", str(fscr / "generators/regenerate_fixtures.py")],
            cwd=HERE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            timeout=120,
        )
        result["fixture_regeneration"] = {"rc": regen.returncode, "tail": regen.stdout.strip().splitlines()[-1] if regen.stdout.strip() else ""}
        if regen.returncode != 0:
            result["failures"].append(f"fixture_regen_failed:{regen.returncode}")
        else:
            frozen_files = {
                p.relative_to(FIXTURES).as_posix(): sha256_path(p)
                for p in FIXTURES.rglob("*") if p.is_file()
            }
            regen_files = {
                p.relative_to(fscr).as_posix(): sha256_path(p)
                for p in fscr.rglob("*") if p.is_file()
            }
            if frozen_files != regen_files:
                diff_keys = sorted(
                    set(frozen_files) ^ set(regen_files)
                    | {k for k in set(frozen_files) & set(regen_files) if frozen_files[k] != regen_files[k]}
                )
                result["failures"].append(f"fixture_regen_mismatch:{diff_keys[:5]}")
                result["fixture_regeneration"]["mismatches"] = diff_keys[:20]
            else:
                result["fixture_regeneration"]["byte_identical_files"] = len(frozen_files)
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    return result


scanner = None


def main() -> int:
    global ROOT, EVIDENCE, REAL_V2, REAL_V3, scanner
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=None, help="clean published v3 source root")
    ap.add_argument("--evidence-dir", default=None, help="evidence directory (default package evidence/)")
    ap.add_argument("--basename", default="release-verify", help="evidence basename")
    args = ap.parse_args()
    ROOT = Path(args.root).resolve() if args.root else pl.find_checkout(HERE)
    EVIDENCE = Path(args.evidence_dir).resolve() if args.evidence_dir else HERE / "evidence"
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    REAL_V2 = ROOT / "boot/out/kernel-payload.elf"
    REAL_V3 = ROOT / "boot/out/v3/kernel-payload.elf"
    scanner = load_scanner()

    pkg_problems = pl.verify_package_pins()
    strict_problems = []
    strict_problems.extend(sc.check_patch_targets())
    strict_problems.extend(sc.check_contract())
    strict_problems.extend(sc.check_root(ROOT, require_clean=True))
    report = {
        "source_contract_failures": verify_source_contract(),
        "package_pin_failures": pkg_problems,
        "strict_check_failures": strict_problems,
    }
    if pkg_problems:
        failures = [{"section": "package_pins", "problem": p} for p in pkg_problems]
        report["failures"] = failures
        report["summary"] = {"package_pins_pass": False, "failures": len(failures)}
        (EVIDENCE / f"{args.basename}.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
        (EVIDENCE / f"{args.basename}.log").write_text(
            f"package_pins_pass=false failures={len(failures)}\n"
            + "".join(f"FAILURE {f}\n" for f in failures)
        )
        print(f"package_pins_pass=false failures={len(failures)}")
        return 1

    existing_rows, existing_fail = check_manifest("candidate", FIXTURES / "candidate/manifest.json", False)
    review_rows, review_fail = check_manifest("review", FIXTURES / "review/manifest.json", False)
    oracle_rows, oracle_fail = check_manifest("oracle", FIXTURES / "oracle/manifest.json", True)
    own_rows, own_fail = check_manifest("got_prefix", FIXTURES / "got_prefix/manifest.json", True)
    assumption_rows, assumption_fail = check_assumptions()
    actual_rows, actual_fail = check_actual_payloads()
    image_rows, image_fail = check_boot_images(scanner)
    history = check_history()
    repro = check_reproducibility()

    failures = []
    failures += [{"section": "source", "problem": p} for p in report["source_contract_failures"]]
    failures += [{"section": "strict", "problem": p} for p in strict_problems if p not in pkg_problems]
    failures += [{"section": "candidate", **f} for f in existing_fail]
    failures += [{"section": "review", **f} for f in review_fail]
    failures += [{"section": "oracle", **f} for f in oracle_fail]
    failures += [{"section": "got_prefix", **f} for f in own_fail]
    failures += [{"section": "assumptions", **f} for f in assumption_fail]
    failures += [{"section": "actual", **f} for f in actual_fail]
    failures += [{"section": "boot_images", **f} for f in image_fail]
    failures += [{"section": "history", "problem": f} for f in history["failures"]]
    failures += [{"section": "repro", "problem": f} for f in repro["failures"]]

    report.update({
        "candidate_cases": existing_rows,
        "review_cases": review_rows,
        "oracle_fixtures": oracle_rows,
        "got_prefix_fixtures": own_rows,
        "assumption_rows": assumption_rows,
        "actual_payloads": actual_rows,
        "boot_images": image_rows,
        "history": history,
        "reproducibility": repro,
        "failures": failures,
    })
    summary = {
        "candidate": f"{sum(r['pass'] for r in existing_rows)}/{len(existing_rows)}",
        "review": f"{sum(r['pass'] for r in review_rows)}/{len(review_rows)}",
        "oracle": f"{sum(r['pass'] for r in oracle_rows)}/{len(oracle_rows)}",
        "got_prefix": f"{sum(r['pass'] for r in own_rows)}/{len(own_rows)}",
        "assumptions": f"{sum(r['pass'] for r in assumption_rows)}/{len(assumption_rows)}",
        "actual": f"{sum(r['pass'] for r in actual_rows)}/{len(actual_rows)}",
        "boot_images": f"{sum(r['pass'] for r in image_rows)}/{len(image_rows)}",
        "history_controls": f"{sum(c['matches_pinned_baseline'] for c in history['controls'])}/{len(history['controls'])}",
        "failure_count": len(failures),
    }
    report["summary"] = summary
    (EVIDENCE / f"{args.basename}.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    lines = [f"summary {json.dumps(summary, sort_keys=True)}"]
    lines.append(f"objdump_available={HAVE_OBJDUMP} source_mode={history.get('source_mode')}")
    for row in existing_rows + review_rows + oracle_rows + own_rows:
        if not row["pass"]:
            lines.append(f"FAIL {row['file']}: {row['problems']}")
    for row in assumption_rows:
        if not row["pass"]:
            lines.append(f"FAIL assumption {row['name']}: {row['problems']}")
    for row in actual_rows + image_rows:
        lines.append(
            f"actual {row['label']} ({row.get('version')}): pass={row['pass']} "
            f"instructions={row.get('instructions')} objdump={row.get('objdump_instructions')} "
            f"got_slots={row.get('got_slots')} raw={row.get('raw_0f05_hits')} "
            f"decoded_syscalls={row.get('decoded_syscalls')} problems={row['problems']}"
        )
    for label, info in history.get("historical_runs", {}).items():
        lines.append(f"history_run {label}: rc={info['rc']} tail={info['tail']}")
    lines.append(
        f"fixture_regeneration rc={repro['fixture_regeneration'].get('rc')} "
        f"byte_identical={repro['fixture_regeneration'].get('byte_identical_files')}"
    )
    lines.append(
        f"combined_patch_matches_regenerated={repro['combined_patch_matches_regenerated']}"
    )
    lines.append(f"TOTAL FAILURES={len(failures)}")
    for f in failures:
        lines.append(f"FAILURE {f}")
    (EVIDENCE / f"{args.basename}.log").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
